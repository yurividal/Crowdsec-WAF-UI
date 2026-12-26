"""CrowdSec WAF UI: manage CrowdSec AppSec (WAF) rule sets, rules and custom rules.

How it talks to CrowdSec
  - `cscli` and `crowdsec -t` are run inside the CrowdSec container through the Docker socket.
  - Rule overrides and custom rules are plain files in the CrowdSec config directory
    (mounted at /etc/crowdsec so hub symlinks resolve):
      appsec-configs/waf-ui-managed.yaml   name: custom/waf-ui   (generated, never hand-edited)
      appsec-rules/wafui-<slug>.yaml       name: custom/wafui-<slug>
  - Nothing takes effect until "deploy": validate with `crowdsec -t`, then restart CrowdSec.
"""
from __future__ import annotations

import base64
import fnmatch
import hmac
import json
import os
import re
import secrets
import sqlite3
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

import docker
import yaml
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool
from starlette.middleware.sessions import SessionMiddleware

# --------------------------------------------------------------------------- settings
CONTAINER = os.environ.get("CROWDSEC_CONTAINER", "crowdsec")
CONF = Path(os.environ.get("CROWDSEC_CONFIG_DIR", "/etc/crowdsec"))
DATA = Path(os.environ.get("WAFUI_DATA_DIR", "/data"))
USERNAME = os.environ.get("WAFUI_USERNAME", "admin")
PASSWORD = os.environ.get("WAFUI_PASSWORD", "")
SNAPSHOT_SECONDS = int(os.environ.get("WAFUI_SNAPSHOT_SECONDS", "300"))
API_TOKEN = os.environ.get("WAFUI_API_TOKEN", "")  # optional: read-only access to /api/summary
SERVER_NAME = os.environ.get("WAFUI_SERVER_NAME", "").strip() or "This server"
PEER_TOKEN = os.environ.get("WAFUI_PEER_TOKEN", "")  # optional: full access for another instance of this UI


def _load_remotes(raw: str) -> dict[str, dict]:
    """WAFUI_REMOTES: JSON list of {"id", "name", "url", "token"}, one per remote instance of this UI."""
    if not raw.strip():
        return {}
    try:
        items = json.loads(raw)
        out: dict[str, dict] = {}
        for it in items:
            rid, url = str(it["id"]), str(it["url"]).rstrip("/")
            if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,31}", rid) or rid == "local" or rid in out:
                raise ValueError(f"bad or duplicate id '{rid}'")
            if not re.match(r"https?://[^/@?#]+$", url):
                raise ValueError(f"url of '{rid}' must look like http://host:port")
            out[rid] = {"name": str(it.get("name") or rid), "url": url, "token": str(it["token"])}
        return out
    except (ValueError, KeyError, TypeError) as exc:
        raise SystemExit(f"WAFUI_REMOTES is not valid: {exc}") from exc


REMOTES = _load_remotes(os.environ.get("WAFUI_REMOTES", ""))
if PEER_TOKEN and len(PEER_TOKEN) < 24:
    raise SystemExit("WAFUI_PEER_TOKEN is too short; use at least 24 characters.")

MANAGED_NAME = "custom/waf-ui"
MANAGED_FILE = CONF / "appsec-configs" / "waf-ui-managed.yaml"
RULE_PREFIX = "custom/wafui-"
RULES_DIR = CONF / "appsec-rules"
STATIC = Path(__file__).parent / "static"

ZONES = ["URI", "URI_FULL", "ARGS", "ARGS_NAMES", "BODY_ARGS", "BODY_ARGS_NAMES", "HEADERS",
         "HEADERS_NAMES", "METHOD", "PROTOCOL", "RAW_BODY", "FILENAMES"]
KEYED_ZONES = ["ARGS", "BODY_ARGS", "HEADERS"]
MATCH_TYPES = ["contains", "equals", "startsWith", "endsWith", "regex", "libinjectionSQL",
               "libinjectionXSS", "gt", "lt", "gte", "lte"]
TRANSFORMS = ["lowercase", "uppercase", "urldecode", "b64decode", "trim", "normalizepath",
              "htmlentitydecode", "length"]
REMEDIATIONS = ["ban", "captcha", "allow"]  # "allow" = match is recorded, request passes (log only)

if not PASSWORD:
    raise SystemExit("WAFUI_PASSWORD is not set; refusing to start without a password.")
DATA.mkdir(parents=True, exist_ok=True)


def _session_secret() -> str:
    """Stable random secret so sessions survive a container restart."""
    f = DATA / "session.secret"
    if not f.exists():
        f.write_text(secrets.token_hex(32))
        f.chmod(0o600)
    return f.read_text().strip()


# --------------------------------------------------------------------------- crowdsec access
class CSError(Exception):
    pass


_docker = docker.from_env()
_exec_lock = threading.Lock()  # hub operations must not interleave


def cs_exec(cmd: list[str]) -> tuple[int, str, str]:
    """Run a command inside the CrowdSec container. Returns (exit code, stdout, stderr)."""
    try:
        code, (out, err) = _docker.containers.get(CONTAINER).exec_run(cmd, demux=True)
    except docker.errors.DockerException as exc:
        raise CSError(f"cannot reach the '{CONTAINER}' container: {exc}") from exc
    return code, (out or b"").decode("utf-8", "replace"), (err or b"").decode("utf-8", "replace")


def cscli(*args: str) -> str:
    code, out, err = cs_exec(["cscli", *args])
    if code != 0:
        raise CSError(_last_error(err or out) or f"cscli {' '.join(args)} failed")
    return out


def cscli_json(*args: str) -> Any:
    out = cscli(*args, "-o", "json")
    try:
        return json.loads(out) if out.strip() else None
    except json.JSONDecodeError as exc:
        raise CSError(f"unexpected output from cscli {' '.join(args)}") from exc


def _last_error(text: str) -> str:
    """Pull the human-readable part out of CrowdSec's logfmt error lines."""
    lines = [l for l in text.splitlines() if re.search(r"level=(error|fatal)", l)] or text.strip().splitlines()[-3:]
    msgs = []
    for l in lines[-4:]:
        m = re.search(r'msg="((?:[^"\\]|\\.)*)"', l)
        msgs.append(m.group(1).replace('\\"', '"') if m else l.strip())
    return " | ".join(msgs)


def validate_config() -> tuple[bool, str]:
    """`crowdsec -t` loads every acquisition source, appsec config and rule without starting."""
    code, out, err = cs_exec(["crowdsec", "-c", "/etc/crowdsec/config.yaml", "-t"])
    return (True, "") if code == 0 else (False, _last_error(err + out))


# --------------------------------------------------------------------------- tiny TTL cache
_cache: dict[str, tuple[float, Any]] = {}
_cache_lock = threading.Lock()


def cached(key: str, ttl: float, fn: Callable[[], Any]) -> Any:
    now = time.time()
    with _cache_lock:
        hit = _cache.get(key)
        if hit and now - hit[0] < ttl:
            return hit[1]
    val = fn()
    with _cache_lock:
        _cache[key] = (time.time(), val)
    return val


def invalidate(*prefixes: str) -> None:
    with _cache_lock:
        for k in list(_cache):
            if not prefixes or k.startswith(prefixes):
                _cache.pop(k, None)


# --------------------------------------------------------------------------- pending changes
PENDING_FILE = DATA / "pending.json"
_pending_lock = threading.Lock()


def pending_list() -> list[dict]:
    try:
        return json.loads(PENDING_FILE.read_text())
    except (OSError, ValueError):
        return []


def pending_add(text: str) -> None:
    with _pending_lock:
        items = pending_list()
        items.append({"ts": int(time.time()), "text": text})
        PENDING_FILE.write_text(json.dumps(items))


def pending_clear() -> None:
    with _pending_lock:
        PENDING_FILE.write_text("[]")


# --------------------------------------------------------------------------- reading crowdsec state
def hub_index() -> dict:
    f = CONF / "hub" / ".index.json"
    return cached(f"hubindex:{f.stat().st_mtime if f.exists() else 0}", 3600,
                  lambda: json.loads(read_conf(f)) if f.exists() else {})


def appsec_sources() -> list[dict]:
    """Every `source: appsec` acquisition document (acquis.yaml and acquis.d/*)."""
    docs: list[dict] = []
    files = [CONF / "acquis.yaml", *sorted((CONF / "acquis.d").glob("*.y*ml"))] if (CONF / "acquis.d").exists() else [CONF / "acquis.yaml"]
    for f in files:
        try:
            for d in yaml.safe_load_all(read_conf(f)):
                if isinstance(d, dict) and d.get("source") == "appsec":
                    docs.append(d)
        except (OSError, yaml.YAMLError):
            continue
    return docs


_conf_cache: dict[str, tuple[float, str]] = {}


def read_conf(path: Path) -> str:
    """Read a file from the CrowdSec config tree.

    Hub items are written by cscli as root with mode 600, so this process (uid 1000) cannot open
    them. Those are read through the CrowdSec container instead, cached by modification time.
    """
    try:
        return path.read_text()
    except PermissionError:
        pass
    mtime = path.stat().st_mtime
    hit = _conf_cache.get(str(path))
    if hit and hit[0] == mtime:
        return hit[1]
    try:
        code, out, err = cs_exec(["cat", str(path)])
    except CSError as exc:
        raise OSError(str(exc)) from exc
    if code != 0:
        raise OSError(err.strip() or f"cannot read {path}")
    _conf_cache[str(path)] = (mtime, out)
    return out


def config_files() -> dict[str, Path]:
    """appsec-config name -> file (hub items are symlinks, local ones plain files)."""
    out: dict[str, Path] = {}
    for f in sorted((CONF / "appsec-configs").glob("*.y*ml")):
        try:
            d = yaml.safe_load(read_conf(f))
        except (OSError, yaml.YAMLError):
            continue
        if isinstance(d, dict) and d.get("name"):
            out[d["name"]] = f
    return out


def loaded_configs() -> list[dict]:
    """The appsec configs the engine actually loads, in order, with their rule globs."""
    files = config_files()
    names: list[str] = []
    for src in appsec_sources():
        for n in (src.get("appsec_configs") or ([src["appsec_config"]] if src.get("appsec_config") else [])):
            if n not in names:
                names.append(n)
    out = []
    for n in names:
        f = files.get(n)
        d: dict = {}
        if f:
            try:
                d = yaml.safe_load(read_conf(f)) or {}
            except (OSError, yaml.YAMLError):
                d = {}
        out.append({
            "name": n, "found": bool(f), "local": bool(f) and not f.is_symlink(),
            "inband_rules": [s.strip() for s in d.get("inband_rules") or []],
            "outofband_rules": [s.strip() for s in d.get("outofband_rules") or []],
            "default_remediation": d.get("default_remediation"),
            "hooks": [k for k in ("on_load", "pre_eval", "post_eval", "on_match", "inband", "outofband", "challenge") if d.get(k)],
        })
    return out


def rule_band(name: str, configs: list[dict]) -> str | None:
    for c in configs:
        if any(fnmatch.fnmatchcase(name, g) for g in c["inband_rules"]):
            return "inband"
    for c in configs:
        if any(fnmatch.fnmatchcase(name, g) for g in c["outofband_rules"]):
            return "outofband"
    return None


# --------------------------------------------------------------------------- managed overrides
_RM_IN = re.compile(r'^RemoveInBandRuleByName\("([^"]+)"\)$')
_RM_OUT = re.compile(r'^RemoveOutBandRuleByName\("([^"]+)"\)$')
_SET = re.compile(r'^SetRemediationByName\("([^"]+)",\s*"([a-z]+)"\)$')
_managed_lock = threading.Lock()


def read_overrides() -> dict:
    """{'disabled': {rule: 'inband'|'outofband'}, 'remediation': {rule: remediation}} from the managed file."""
    ov: dict = {"disabled": {}, "remediation": {}}
    try:
        d = yaml.safe_load(MANAGED_FILE.read_text()) or {}
    except (OSError, yaml.YAMLError):
        return ov
    for hook in d.get("on_load") or []:
        for expr in (hook or {}).get("apply") or []:
            expr = str(expr).strip()
            if m := _RM_IN.match(expr):
                ov["disabled"][m.group(1)] = "inband"
            elif m := _RM_OUT.match(expr):
                ov["disabled"][m.group(1)] = "outofband"
            elif m := _SET.match(expr):
                ov["remediation"][m.group(1)] = m.group(2)
    return ov


def write_overrides(ov: dict) -> None:
    """Regenerate the managed appsec config from the overrides."""
    apply: list[str] = []
    for name, band in sorted(ov["disabled"].items()):
        apply.append(f'{"RemoveOutBandRuleByName" if band == "outofband" else "RemoveInBandRuleByName"}("{name}")')
    for name, rem in sorted(ov["remediation"].items()):
        if name not in ov["disabled"]:
            apply.append(f'SetRemediationByName("{name}", "{rem}")')
    doc: dict = {"name": MANAGED_NAME}
    if custom_rule_files():
        doc["inband_rules"] = [RULE_PREFIX + "*"]  # only when at least one custom rule exists
    if apply:
        doc["on_load"] = [{"apply": apply}]
    text = ("# Managed by crowdsec-waf-ui. Do not edit by hand: it is regenerated on every change.\n"
            + yaml.safe_dump(doc, sort_keys=False, default_flow_style=False, width=1000))
    _atomic_write(MANAGED_FILE, text)


def _atomic_write(path: Path, text: str) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text)
    os.replace(tmp, path)


def managed_is_loaded() -> bool:
    return any(c["name"] == MANAGED_NAME for c in loaded_configs())


_NAME_OK = re.compile(r"^[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+$")


def check_item_name(name: str) -> str:
    if not _NAME_OK.match(name):
        raise HTTPException(400, "invalid item name")
    return name


# --------------------------------------------------------------------------- metrics + history
def live_metrics() -> dict:
    def load() -> dict:
        d = cscli_json("metrics", "show", "appsec") or {}
        eng = next(iter((d.get("appsec-engine") or {}).values()), {}) or {}
        rules = next(iter((d.get("appsec-rule") or {}).values()), {}) or {}
        ch = next(iter(((d.get("appsec-challenge") or {}).get("funnel") or {}).values()), {}) or {}
        return {"engine": eng, "rules": {k: int((v or {}).get("triggered", 0)) for k, v in rules.items()}, "challenge": ch}
    return cached("metrics", 15, load)


def _db() -> sqlite3.Connection:
    c = sqlite3.connect(DATA / "history.db", timeout=20)
    c.execute("CREATE TABLE IF NOT EXISTS hits(ts INTEGER NOT NULL, rule TEXT NOT NULL, n INTEGER NOT NULL)")
    c.execute("CREATE INDEX IF NOT EXISTS hits_ts ON hits(ts)")
    c.execute("CREATE TABLE IF NOT EXISTS last(rule TEXT PRIMARY KEY, v INTEGER NOT NULL)")
    return c


def snapshot_once() -> None:
    """Store how much each counter grew since the previous snapshot (Prometheus counters reset on restart)."""
    m = live_metrics()
    cur = dict(m["rules"])
    cur["__processed"] = int(m["engine"].get("processed", 0))
    cur["__blocked"] = int(m["engine"].get("blocked", 0))
    try:
        for name, st in bouncer_metrics().items():
            cur[f"bouncer:{name}:dropped"] = st["dropped"]
            cur[f"bouncer:{name}:processed"] = st["processed"]
    except CSError:
        pass
    now = int(time.time())
    with _db() as c:
        prev = dict(c.execute("SELECT rule, v FROM last").fetchall())
        first_run = not prev
        for rule, v in cur.items():
            if not first_run:
                # a lower value means CrowdSec restarted and the counter began again from zero
                delta = v - prev[rule] if rule in prev and v >= prev[rule] else v
                if rule.startswith("bouncer:") and rule not in prev:
                    delta = 0  # first sight of a bouncer: its total is not activity of this interval
                if delta > 0:
                    c.execute("INSERT INTO hits VALUES (?,?,?)", (now, rule, delta))
            c.execute("INSERT INTO last(rule, v) VALUES (?,?) ON CONFLICT(rule) DO UPDATE SET v=excluded.v", (rule, v))
        c.execute("DELETE FROM hits WHERE ts < ?", (now - 400 * 86400,))


def _snapshot_loop() -> None:
    while True:
        try:
            invalidate("metrics")
            snapshot_once()
        except Exception as exc:  # noqa: BLE001 - keep the collector alive whatever happens
            print(f"[snapshot] {exc}", flush=True)
        time.sleep(SNAPSHOT_SECONDS)


RANGES = {"1h": (3600, 300), "24h": (86400, 3600), "7d": (7 * 86400, 6 * 3600), "30d": (30 * 86400, 86400)}


def history(range_key: str) -> dict:
    span, step = RANGES[range_key]
    now = int(time.time())
    start = (now - span) // step * step + step
    buckets = list(range(start, now + 1, step))
    idx = {b: i for i, b in enumerate(buckets)}
    series: dict[str, list[int]] = {}
    with _db() as c:
        first = c.execute("SELECT MIN(ts) FROM hits").fetchone()[0]
        for ts, rule, n in c.execute("SELECT ts, rule, n FROM hits WHERE ts >= ?", (start,)):
            b = ts // step * step
            if b in idx:
                series.setdefault(rule, [0] * len(buckets))[idx[b]] += n
    return {"buckets": buckets, "step": step, "series": series, "collecting_since": first}


# --------------------------------------------------------------------------- alerts (WAF events)
def waf_events(range_key: str) -> list[dict]:
    """In-band WAF matches recorded by CrowdSec (LAPI keeps alerts for a limited time)."""
    def load() -> list[dict]:
        raw = cscli_json("alerts", "list", "--since", range_key, "-l", "5000") or []
        out = []
        for a in raw:
            if a.get("kind") != "waf":
                continue
            meta = {m.get("key"): m.get("value") for m in (a.get("meta") or [])}
            ev = {}
            for e in (a.get("events") or [])[:1]:
                ev = {m.get("key"): m.get("value") for m in (e.get("meta") or [])}
            src = a.get("source") or {}

            def first(v: Any) -> str:
                # alert meta values are JSON arrays encoded as strings
                if isinstance(v, str) and v.startswith("["):
                    try:
                        arr = json.loads(v)
                        return str(arr[0]) if arr else ""
                    except ValueError:
                        return v
                return "" if v is None else str(v)

            out.append({
                "id": a.get("id"), "time": a.get("created_at") or a.get("start_at"),
                "rule": a.get("scenario") or "", "message": a.get("message") or "",
                "ip": src.get("ip") or src.get("value") or "", "country": src.get("cn") or "",
                "as_name": src.get("as_name") or "", "as_number": src.get("as_number") or "",
                "host": first(meta.get("target_host") or ev.get("target_host") or meta.get("target_fqdn") or ev.get("target_fqdn")),
                "uri": first(meta.get("target_uri") or ev.get("target_uri")),
                "method": first(meta.get("method") or ev.get("method")),
                "user_agent": first(meta.get("user_agent") or ev.get("user_agent")),
                "banned": bool(a.get("decisions")),
            })
        out.sort(key=lambda e: e["time"] or "", reverse=True)
        return out
    return cached(f"events:{range_key}", 45, load)


def _epoch(iso: str | None) -> int:
    try:
        return int(datetime.fromisoformat(iso or "").timestamp())
    except ValueError:
        return 0


# --------------------------------------------------------------------------- rules
def rule_file_info(path: str) -> dict:
    """Labels and source of an installed rule (hub rules are symlinks under /etc/crowdsec/hub)."""
    p = Path(path)
    try:
        st = p.stat()
    except OSError:
        return {}

    def load() -> dict:
        try:
            text = read_conf(p)
            d = yaml.safe_load(text) or {}
        except (OSError, yaml.YAMLError):
            return {}
        lab = d.get("labels") or {}
        cls = [str(x) for x in (lab.get("classification") or [])]
        return {"yaml": text, "cves": [x.split("cve.", 1)[1].upper() for x in cls if x.lower().startswith("cve.")],
                "confidence": lab.get("confidence"), "behavior": lab.get("behavior"), "label": lab.get("label"),
                "seclang": bool(d.get("seclang_rules") or d.get("seclang_files_rules"))}
    return cached(f"rulefile:{path}:{st.st_mtime_ns}", 3600, load)


def rule_sets_of() -> dict[str, list[str]]:
    """rule name -> collections that ship it."""
    def load() -> dict[str, list[str]]:
        out: dict[str, list[str]] = {}
        for cname, c in (hub_index().get("collections") or {}).items():
            for r in c.get("appsec-rules") or []:
                out.setdefault(r, []).append(cname)
        return out
    return cached("rulesets", 600, load)


def all_rules() -> list[dict]:
    items = cached("ruleslist", 20, lambda: (cscli_json("appsec-rules", "list", "-a") or {}).get("appsec-rules") or [])
    configs = loaded_configs()
    ov = read_overrides()
    live = live_metrics()["rules"]
    sets = rule_sets_of()
    out = []
    for it in items:
        name = it["name"]
        status = it.get("status") or ""
        installed = status.startswith("enabled")
        info = rule_file_info(it.get("local_path") or "") if installed else {}
        band = rule_band(name, configs) if installed else None
        out.append({
            "name": name, "description": it.get("description") or info.get("label") or "",
            "installed": installed, "custom": name.startswith(RULE_PREFIX),
            "local": "local" in status, "tainted": "tainted" in status, "update_available": "update-available" in status,
            "band": band, "sets": sets.get(name, []),
            "disabled": name in ov["disabled"], "remediation": ov["remediation"].get(name),
            "cves": info.get("cves", []), "confidence": info.get("confidence"), "seclang": info.get("seclang", False),
            "hits_live": live.get(name, 0),
        })
    return out


# --------------------------------------------------------------------------- custom rules
class Condition(BaseModel):
    zones: list[str] = Field(min_length=1)
    variables: list[str] = []
    transform: list[str] = []
    match_type: str
    value: str
    negate: bool = False


class CustomRule(BaseModel):
    slug: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{0,58}[a-z0-9]$|^[a-z0-9]$")
    description: str = Field(default="", max_length=300)
    remediation: str | None = None       # None = engine default (block)
    mode: str = "builder"                # "builder" | "yaml"
    logic: str = "and"
    conditions: list[Condition] = []
    yaml_text: str | None = None


def custom_rule_files() -> list[Path]:
    return sorted(RULES_DIR.glob("wafui-*.yaml"))


def build_rule_doc(r: CustomRule) -> dict:
    if not r.conditions:
        raise HTTPException(400, "add at least one condition")
    conds = []
    for c in r.conditions:
        bad = [z for z in c.zones if z not in ZONES]
        if bad:
            raise HTTPException(400, f"unknown zone: {bad[0]}")
        if c.match_type not in MATCH_TYPES:
            raise HTTPException(400, f"unknown match type: {c.match_type}")
        if any(t not in TRANSFORMS for t in c.transform):
            raise HTTPException(400, "unknown transform")
        if c.value == "" and not c.match_type.startswith("libinjection"):
            raise HTTPException(400, "a condition has an empty value")
        d: dict = {"zones": list(c.zones)}
        if c.variables:
            d["variables"] = [v for v in c.variables if v]
        if c.transform:
            d["transform"] = list(c.transform)
        m: dict = {"type": c.match_type, "value": c.value}
        if c.negate:
            m["not"] = True
        d["match"] = m
        conds.append(d)
    if len(conds) == 1:
        rules = conds
    else:
        rules = [{("and" if r.logic == "and" else "or"): conds}]
    label = r.description or r.slug
    return {"name": RULE_PREFIX + r.slug, "description": label, "rules": rules,
            "labels": {"type": "exploit", "service": "http", "behavior": "http:exploit", "confidence": 3,
                       "spoofable": 0, "label": label, "classification": ["attack.T1190"]}}


def rule_text(r: CustomRule) -> str:
    if r.mode == "yaml":
        try:
            d = yaml.safe_load(r.yaml_text or "")
        except yaml.YAMLError as exc:
            raise HTTPException(400, f"YAML error: {exc}") from exc
        if not isinstance(d, dict) or not (d.get("rules") or d.get("seclang_rules")):
            raise HTTPException(400, "the YAML must be a rule with a `rules` section")
        d["name"] = RULE_PREFIX + r.slug   # the file name and rule name are always derived from the slug
        d.setdefault("description", r.description or r.slug)
        return yaml.safe_dump(d, sort_keys=False, default_flow_style=False, width=1000, allow_unicode=True)
    return yaml.safe_dump(build_rule_doc(r), sort_keys=False, default_flow_style=False, width=1000, allow_unicode=True)


def parse_custom(path: Path) -> dict:
    """Read a custom rule back; `builder` is None when it uses syntax the form cannot represent."""
    text = read_conf(path)
    slug = path.stem[len("wafui-"):]
    out: dict = {"slug": slug, "name": RULE_PREFIX + slug, "yaml_text": text, "description": "", "builder": None}
    try:
        d = yaml.safe_load(text) or {}
    except yaml.YAMLError:
        return out
    out["description"] = d.get("description") or ""
    rules = d.get("rules")
    logic, conds = "and", None
    if isinstance(rules, list) and len(rules) == 1 and isinstance(rules[0], dict) and set(rules[0]) <= {"and", "or"} and len(rules[0]) == 1:
        logic = next(iter(rules[0]))
        conds = rules[0][logic]
    elif isinstance(rules, list) and all(isinstance(x, dict) and "match" in x for x in rules):
        logic, conds = "or", rules
    if conds is not None and all(isinstance(c, dict) and set(c) <= {"zones", "variables", "transform", "match"} and isinstance(c.get("match"), dict) for c in conds):
        out["builder"] = {"logic": logic, "conditions": [{
            "zones": c.get("zones") or [], "variables": [str(v) for v in c.get("variables") or []],
            "transform": c.get("transform") or [], "match_type": c["match"].get("type", "contains"),
            "value": str(c["match"].get("value", "")), "negate": bool(c["match"].get("not"))} for c in conds]}
    return out


# --------------------------------------------------------------------------- web app
app = FastAPI(title="CrowdSec WAF UI", version="0.4.0", docs_url=None, redoc_url=None, openapi_url=None)


# ---- other servers
# Requests that carry `X-WAFUI-Server: <id>` are answered by that remote instance of this UI. The browser only
# ever talks to this one, and the remote's token never leaves the backend.
LOCAL_ONLY = {"/api/login", "/api/logout", "/api/me", "/api/meta", "/api/servers", "/api/summary"}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_: Any, **__: Any) -> None:
        return None  # following one could hand the token to another host


_remote_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)


def _call_remote(remote: dict, method: str, target: str, body: bytes) -> tuple[int, bytes]:
    req = urllib.request.Request(remote["url"] + target, method=method, data=body if method != "GET" else None,
                                 headers={"X-WAFUI-Peer": remote["token"], "Content-Type": "application/json"})
    try:
        with _remote_opener.open(req, timeout=20 if method == "GET" else 180) as res:
            return res.status, res.read()
    except urllib.error.HTTPError as exc:
        if exc.code == 401 or 300 <= exc.code < 400:  # a 401 would make the page think our own session ended
            return 502, json.dumps({"detail": f"{remote['name']} refused the connection (HTTP {exc.code}). Check its peer token."}).encode()
        return exc.code, exc.read()
    except OSError as exc:
        return 502, json.dumps({"detail": f"{remote['name']} is not reachable: {getattr(exc, 'reason', exc)}"}).encode()


@app.middleware("http")
async def _forward_to_remote(request: Request, call_next: Callable) -> Response:
    sid = request.headers.get("x-wafui-server", "local")
    path = request.url.path
    if sid == "local" or not path.startswith("/api/") or path in LOCAL_ONLY:
        return await call_next(request)
    try:
        require_user(request)
    except HTTPException as exc:
        return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)
    if sid not in REMOTES:
        return JSONResponse({"detail": "unknown server"}, status_code=404)
    if request.method not in ("GET", "POST"):
        return JSONResponse({"detail": "method not allowed"}, status_code=405)
    target = path + (f"?{request.url.query}" if request.url.query else "")
    code, data = await run_in_threadpool(_call_remote, REMOTES[sid], request.method, target, await request.body())
    return Response(data, status_code=code, media_type="application/json")


# added after the forwarder, so it wraps it and the session is available there
app.add_middleware(SessionMiddleware, secret_key=_session_secret(), session_cookie="wafui_session",
                   max_age=12 * 3600, same_site="strict", https_only=False)

_fails: dict[str, list[float]] = {}


def require_user(request: Request) -> str:
    peer = request.headers.get("x-wafui-peer", "")
    is_peer = bool(PEER_TOKEN and peer) and hmac.compare_digest(peer.encode(), PEER_TOKEN.encode())
    if not is_peer and request.session.get("user") != USERNAME:
        raise HTTPException(401, "not signed in")
    # state-changing calls must be JSON from our own page (blocks cross-site form posts)
    if request.method not in ("GET", "HEAD") and "application/json" not in request.headers.get("content-type", ""):
        raise HTTPException(415, "JSON required")
    return USERNAME


@app.exception_handler(CSError)
async def _cs_error(_: Request, exc: CSError) -> JSONResponse:
    return JSONResponse({"detail": str(exc)}, status_code=502)


class Login(BaseModel):
    username: str
    password: str


@app.post("/api/login")
def login(body: Login, request: Request) -> dict:
    ip = request.client.host if request.client else "?"
    now = time.time()
    recent = [t for t in _fails.get(ip, []) if now - t < 600]
    if len(recent) >= 8:
        raise HTTPException(429, "too many failed attempts, wait 10 minutes")
    ok = hmac.compare_digest(body.username.encode(), USERNAME.encode()) & hmac.compare_digest(body.password.encode(), PASSWORD.encode())
    if not ok:
        _fails[ip] = recent + [now]
        time.sleep(0.6)
        raise HTTPException(401, "wrong username or password")
    _fails.pop(ip, None)
    request.session["user"] = USERNAME
    return {"user": USERNAME}


@app.post("/api/logout")
def logout(request: Request) -> dict:
    request.session.clear()
    return {}


@app.get("/api/me")
def me(user: str = Depends(require_user)) -> dict:
    return {"user": user}


@app.get("/api/servers")
def servers(_: str = Depends(require_user)) -> dict:
    return {"servers": [{"id": "local", "name": SERVER_NAME}, *({"id": k, "name": v["name"]} for k, v in REMOTES.items())]}


@app.get("/api/meta")
def meta(_: str = Depends(require_user)) -> dict:
    return {"zones": ZONES, "keyed_zones": KEYED_ZONES, "match_types": MATCH_TYPES, "transforms": TRANSFORMS,
            "remediations": REMEDIATIONS, "rule_prefix": RULE_PREFIX}


@app.get("/api/status")
def status(_: str = Depends(require_user)) -> dict:
    """Cheap call used by the top bar on every page."""
    try:
        c = _docker.containers.get(CONTAINER)
        running, started = c.status == "running", c.attrs["State"].get("StartedAt")
    except docker.errors.DockerException:
        running, started = False, None
    return {"crowdsec_running": running, "crowdsec_started": started, "managed_loaded": managed_is_loaded(),
            "managed_name": MANAGED_NAME, "pending": pending_list()}


@app.get("/api/overview")
def overview(rng: str = Query("24h", alias="range"), _: str = Depends(require_user)) -> dict:
    if rng not in RANGES:
        raise HTTPException(400, "bad range")
    m = live_metrics()
    rules = all_rules()
    active = [r for r in rules if r["installed"] and r["band"] and not r["disabled"]]
    events = waf_events("7d" if rng == "30d" else rng)
    span, step = RANGES[rng]
    now = int(time.time())
    start = (now - span) // step * step + step
    buckets = list(range(start, now + 1, step))
    blocked = [0] * len(buckets)
    by_rule: dict[str, int] = {}
    by_ip: dict[str, dict] = {}
    by_host: dict[str, int] = {}
    by_cn: dict[str, int] = {}
    for e in events:
        t = _epoch(e["time"])
        if t < start:
            continue
        i = (t // step * step - start) // step
        if 0 <= i < len(buckets):
            blocked[i] += 1
        by_rule[e["rule"]] = by_rule.get(e["rule"], 0) + 1
        d = by_ip.setdefault(e["ip"], {"ip": e["ip"], "country": e["country"], "as_name": e["as_name"], "n": 0})
        d["n"] += 1
        if e["host"]:
            by_host[e["host"]] = by_host.get(e["host"], 0) + 1
        if e["country"]:
            by_cn[e["country"]] = by_cn.get(e["country"], 0) + 1
    top = lambda d: sorted(({"key": k, "n": v} for k, v in d.items()), key=lambda x: -x["n"])[:8]
    return {
        "engine": m["engine"], "challenge": m["challenge"], "live_rules": m["rules"],
        "counts": {"installed": sum(1 for r in rules if r["installed"]), "active": len(active),
                   "inband": sum(1 for r in active if r["band"] == "inband"),
                   "outofband": sum(1 for r in active if r["band"] == "outofband"),
                   "disabled": sum(1 for r in rules if r["disabled"]),
                   "custom": sum(1 for r in rules if r["custom"])},
        "buckets": buckets, "step": step, "blocked_series": blocked, "events_total": sum(blocked),
        "top_rules": top(by_rule), "top_hosts": top(by_host), "top_countries": top(by_cn),
        "top_ips": sorted(by_ip.values(), key=lambda x: -x["n"])[:8],
        "recent": events[:12],
    }


# ---- rule sets (collections)
def _pinned() -> set[str]:
    """Collections listed in the container's COLLECTIONS env are reinstalled at every start."""
    try:
        env = _docker.containers.get(CONTAINER).attrs["Config"].get("Env") or []
    except docker.errors.DockerException:
        return set()
    for e in env:
        if e.startswith("COLLECTIONS="):
            return set(e.split("=", 1)[1].split())
    return set()


@app.get("/api/sets")
def sets(_: str = Depends(require_user)) -> dict:
    idx = hub_index().get("collections") or {}
    listing = cached("collections", 20, lambda: (cscli_json("collections", "list", "-a") or {}).get("collections") or [])
    rules = {r["name"]: r for r in all_rules()}
    pinned = _pinned()
    out = []
    for it in listing:
        c = idx.get(it["name"]) or {}
        rnames = c.get("appsec-rules") or []
        cfgs = c.get("appsec-configs") or []
        is_waf = bool(rnames or cfgs or "appsec" in it["name"])
        st = it.get("status") or ""
        installed = st.startswith("enabled")
        member = [rules[n] for n in rnames if n in rules]
        out.append({
            "name": it["name"], "description": it.get("description") or c.get("description") or "",
            "version": it.get("local_version") or c.get("version") or "", "hub_version": c.get("version") or "",
            "installed": installed, "update_available": "update-available" in st and installed, "tainted": "tainted" in st,
            "pinned": it["name"] in pinned, "rules_total": len(rnames), "configs": cfgs,
            "rules_active": sum(1 for r in member if r["installed"] and r["band"] and not r["disabled"]),
            "rules_disabled": sum(1 for r in member if r["disabled"]),
            "rules_not_loaded": sum(1 for r in member if r["installed"] and not r["band"]),
            "hits_live": sum(r["hits_live"] for r in member),
            # collections without WAF content: log parsers and detection scenarios for one service
            "parsers": len(c.get("parsers") or []) + len(c.get("postoverflows") or []),
            "scenarios": len(c.get("scenarios") or []), "includes": len(c.get("collections") or []),
            "kind": "logs" if not is_waf else
                    "bot" if "bot-challenge" in it["name"] else ("crs" if "crs" in it["name"] else "rules"),
        })
    out.sort(key=lambda s: (not s["installed"], s["name"]))
    return {"sets": out}


class SetAction(BaseModel):
    name: str
    action: str  # install | remove | upgrade


@app.post("/api/sets/action")
def set_action(body: SetAction, _: str = Depends(require_user)) -> dict:
    name = check_item_name(body.name)
    if body.action not in ("install", "remove", "upgrade"):
        raise HTTPException(400, "bad action")
    if body.action == "remove" and name in _pinned():
        raise HTTPException(409, "This collection is listed in the COLLECTIONS variable of the CrowdSec compose file, "
                                 "so CrowdSec reinstalls it at every start. Remove it there first.")
    with _exec_lock:
        if body.action == "remove":
            cscli("collections", "remove", name)
            ok, err = validate_config()
            if not ok:
                # something still loaded depends on it: put it back so CrowdSec can restart safely
                cscli("collections", "install", name)
                invalidate()
                raise HTTPException(409, f"Removing it would break the running configuration, so it was restored. CrowdSec said: {err}")
        elif body.action == "install":
            cscli("collections", "install", name)
        else:
            cscli("collections", "upgrade", name)
    invalidate()
    pending_add(f"{body.action.capitalize()} collection {name}")
    return {"ok": True}


# ---- rules
@app.get("/api/rules")
def rules_list(rng: str = Query("24h", alias="range"), _: str = Depends(require_user)) -> dict:
    if rng not in RANGES:
        raise HTTPException(400, "bad range")
    rules = all_rules()
    h = history(rng)
    ev_counts: dict[str, int] = {}
    span = RANGES[rng][0]
    cutoff = time.time() - span
    for e in waf_events("7d" if rng == "30d" else rng):
        if _epoch(e["time"]) >= cutoff:
            ev_counts[e["rule"]] = ev_counts.get(e["rule"], 0) + 1
    for r in rules:
        s = h["series"].get(r["name"])
        # history covers every rule but only since this UI was installed; alerts cover in-band matches only
        r["hits"] = max(sum(s) if s else 0, ev_counts.get(r["name"], 0))
        r["spark"] = s or []
    return {"rules": rules, "range": rng, "collecting_since": h["collecting_since"],
            "managed_loaded": managed_is_loaded()}


class RuleState(BaseModel):
    name: str
    enabled: bool | None = None
    remediation: str | None = None   # "default" clears the override


@app.post("/api/rules/state")
def rule_state(body: RuleState, _: str = Depends(require_user)) -> dict:
    name = check_item_name(body.name)
    rule = next((r for r in all_rules() if r["name"] == name), None)
    if not rule or not rule["installed"]:
        raise HTTPException(404, "rule is not installed")
    with _managed_lock:
        ov = read_overrides()
        if body.enabled is not None:
            if body.enabled:
                ov["disabled"].pop(name, None)
                pending_add(f"Enable rule {name}")
            else:
                ov["disabled"][name] = rule["band"] or "inband"
                pending_add(f"Disable rule {name}")
        if body.remediation is not None:
            if body.remediation == "default":
                ov["remediation"].pop(name, None)
            elif body.remediation in REMEDIATIONS:
                if rule["band"] != "inband":
                    raise HTTPException(409, "only in-band rules have an action")
                ov["remediation"][name] = body.remediation
            else:
                raise HTTPException(400, "bad action")
            pending_add(f"Set action of {name} to {body.remediation}")
        write_overrides(ov)
    return {"ok": True}


@app.get("/api/rules/detail")
def rule_detail(name: str, _: str = Depends(require_user)) -> dict:
    name = check_item_name(name)
    rule = next((r for r in all_rules() if r["name"] == name), None)
    if not rule:
        raise HTTPException(404, "unknown rule")
    text = ""
    items = cached("ruleslist", 20, lambda: (cscli_json("appsec-rules", "list", "-a") or {}).get("appsec-rules") or [])
    path = next((i.get("local_path") for i in items if i["name"] == name), "")
    if path:
        text = rule_file_info(path).get("yaml", "")
    if not text:
        # not installed: the hub index carries the rule body
        content = ((hub_index().get("appsec-rules") or {}).get(name) or {}).get("content")
        if content:
            try:
                text = base64.b64decode(content).decode("utf-8", "replace")
            except ValueError:
                text = ""
    events = [e for e in waf_events("7d") if e["rule"] == name][:25]
    return {"rule": rule, "yaml": text, "events": events, "history": history("7d")["series"].get(name, []),
            "history_buckets": history("7d")["buckets"]}


# ---- custom rules
@app.get("/api/custom")
def custom_list(_: str = Depends(require_user)) -> dict:
    ov = read_overrides()
    live = live_metrics()["rules"]
    out = []
    for f in custom_rule_files():
        d = parse_custom(f)
        d["disabled"] = d["name"] in ov["disabled"]
        d["remediation"] = ov["remediation"].get(d["name"])
        d["hits_live"] = live.get(d["name"], 0)
        d["modified"] = int(f.stat().st_mtime)
        out.append(d)
    return {"rules": out, "managed_loaded": managed_is_loaded()}


@app.post("/api/custom/preview")
def custom_preview(body: CustomRule, _: str = Depends(require_user)) -> dict:
    return {"yaml": rule_text(body)}


@app.post("/api/custom/save")
def custom_save(body: CustomRule, create: bool = False, _: str = Depends(require_user)) -> dict:
    path = RULES_DIR / f"wafui-{body.slug}.yaml"
    name = RULE_PREFIX + body.slug
    if create and path.exists():
        raise HTTPException(409, "a custom rule with this name already exists")
    if body.remediation not in (None, "default", *REMEDIATIONS):
        raise HTTPException(400, "bad action")
    text = rule_text(body)
    with _exec_lock, _managed_lock:
        old_rule = path.read_text() if path.exists() else None
        old_managed = MANAGED_FILE.read_text() if MANAGED_FILE.exists() else None
        _atomic_write(path, text)
        ov = read_overrides()
        if body.remediation in REMEDIATIONS:
            ov["remediation"][name] = body.remediation
        else:
            ov["remediation"].pop(name, None)
        write_overrides(ov)
        ok, err = validate_config()
        if not ok:
            # roll both files back so a broken rule can never reach a reload
            if old_rule is None:
                path.unlink(missing_ok=True)
            else:
                _atomic_write(path, old_rule)
            if old_managed is None:
                MANAGED_FILE.unlink(missing_ok=True)
            else:
                _atomic_write(MANAGED_FILE, old_managed)
            raise HTTPException(422, f"CrowdSec rejected the rule, nothing was saved. {err}")
    invalidate()
    pending_add(f"{'Create' if old_rule is None else 'Update'} custom rule {name}")
    return {"ok": True, "name": name}


class Slug(BaseModel):
    slug: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{0,59}$")


@app.post("/api/custom/delete")
def custom_delete(body: Slug, _: str = Depends(require_user)) -> dict:
    path = RULES_DIR / f"wafui-{body.slug}.yaml"
    if not path.exists():
        raise HTTPException(404, "no such custom rule")
    name = RULE_PREFIX + body.slug
    with _exec_lock, _managed_lock:
        path.unlink()
        ov = read_overrides()
        ov["disabled"].pop(name, None)
        ov["remediation"].pop(name, None)
        write_overrides(ov)
    invalidate()
    pending_add(f"Delete custom rule {name}")
    return {"ok": True}


# ---- events, configuration, deploy
@app.get("/api/events")
def events(rng: str = Query("24h", alias="range"), _: str = Depends(require_user)) -> dict:
    if rng not in ("1h", "24h", "7d"):
        raise HTTPException(400, "bad range")
    return {"events": waf_events(rng)[:1500], "range": rng}


@app.get("/api/config")
def config_view(_: str = Depends(require_user)) -> dict:
    srcs = appsec_sources()
    return {"configs": loaded_configs(), "managed_name": MANAGED_NAME, "managed_loaded": managed_is_loaded(),
            "managed_yaml": MANAGED_FILE.read_text() if MANAGED_FILE.exists() else "",
            "listen_addr": (srcs[0].get("listen_addr") if srcs else None), "pinned": sorted(_pinned()),
            "snapshot_seconds": SNAPSHOT_SECONDS}


@app.post("/api/deploy")
def deploy(_: str = Depends(require_user)) -> dict:
    """Validate, then restart CrowdSec and wait until the WAF is answering again.

    A SIGHUP reload would avoid the restart, but CrowdSec 1.8.3 crashed (Go runtime panic in
    native code) after a handful of consecutive reloads here, so a clean restart is used instead.
    """
    with _exec_lock:
        ok, err = validate_config()
        if not ok:
            raise HTTPException(422, f"Not deployed. CrowdSec rejected the configuration: {err}")
        try:
            container = _docker.containers.get(CONTAINER)
            t0 = int(time.time())
            container.restart(timeout=30)
        except docker.errors.DockerException as exc:
            raise HTTPException(502, f"could not restart CrowdSec: {exc}") from exc
        # The local API answers before the WAF does. Requests arriving in between pass unchecked,
        # so only report success once the WAF runners say they are ready.
        deadline = time.time() + 120
        up = False
        expect_waf = bool(appsec_sources())
        while time.time() < deadline:
            time.sleep(2)
            try:
                logs = container.logs(since=t0).decode("utf-8", "replace")
            except docker.errors.DockerException:
                continue
            if expect_waf and "Appsec Runner ready to process event" not in logs:
                continue
            code, _o, _e = cs_exec(["cscli", "lapi", "status"])
            if code == 0:
                up = True
                break
    invalidate()
    if not up:
        raise HTTPException(502, "CrowdSec was restarted but the WAF did not report ready within 2 minutes. Check `docker logs crowdsec`.")
    pending_clear()
    return {"ok": True}


@app.post("/api/pending/discard")
def pending_discard(_: str = Depends(require_user)) -> dict:
    """Forget the list only; files already written stay as they are."""
    pending_clear()
    return {"ok": True}


# ---- scenarios, parsers, hub
_SCENARIO_NAME = re.compile(r"^[A-Za-z0-9_.\-]+(/[A-Za-z0-9_.\-]+)?$")  # local scenarios have no author part
SIMULATION_FILE = CONF / "simulation.yaml"


def check_scenario_name(name: str) -> str:
    if not _SCENARIO_NAME.match(name):
        raise HTTPException(400, "invalid scenario name")
    return name


def simulation_state() -> dict:
    """simulation.yaml: `simulation` is the global switch, `exclusions` lists the scenarios that differ from it."""
    try:
        d = yaml.safe_load(read_conf(SIMULATION_FILE)) or {}
    except (OSError, yaml.YAMLError):
        d = {}
    return {"global": bool(d.get("simulation")), "exclusions": [str(x) for x in d.get("exclusions") or []]}


def _is_simulated(name: str, sim: dict) -> bool:
    return (name in sim["exclusions"]) != sim["global"]


def _members(kind: str) -> dict[str, list[str]]:
    """Item name -> installed collections that contain it."""
    idx = hub_index().get("collections") or {}
    installed = {c["name"] for c in cached("collections", 20, lambda: (cscli_json("collections", "list", "-a") or {})
                                           .get("collections") or []) if (c.get("status") or "").startswith("enabled")}
    out: dict[str, list[str]] = {}
    for cname, c in idx.items():
        if cname in installed:
            for item in c.get(kind) or []:
                out.setdefault(item, []).append(cname)
    return out


def _metric(kind: str) -> dict:
    return cached(f"metric:{kind}", 20, lambda: (cscli_json("metrics", "show", kind) or {}).get(kind) or {})


@app.get("/api/scenarios")
def scenarios_list(_: str = Depends(require_user)) -> dict:
    listing = cached("scenarios", 30, lambda: (cscli_json("scenarios", "list", "-a") or {}).get("scenarios") or [])
    sim = simulation_state()
    member = _members("scenarios")
    alerts, live = _metric("alerts"), _metric("scenarios")
    out = []
    for it in listing:
        st = it.get("status") or ""
        installed = st.startswith("enabled")
        name = it["name"]
        lv = live.get(name) or {}
        out.append({
            "name": name, "description": it.get("description") or "", "installed": installed,
            "local": "local" in st, "tainted": "tainted" in st, "update_available": installed and "update-available" in st,
            "version": it.get("local_version") or "", "collections": member.get(name, []),
            "simulated": installed and _is_simulated(name, sim),
            "alerts": int(alerts.get(name, 0)) if installed else 0,
            "events": int(lv.get("pour", 0)), "overflows": int(lv.get("overflow", 0)),
        })
    out.sort(key=lambda x: (not x["installed"], -x["alerts"], x["name"].lower()))
    return {"scenarios": out, "simulation_global": sim["global"]}


@app.get("/api/scenarios/detail")
def scenario_detail(name: str, _: str = Depends(require_user)) -> dict:
    name = check_scenario_name(name)
    listing = cached("scenarios", 30, lambda: (cscli_json("scenarios", "list", "-a") or {}).get("scenarios") or [])
    it = next((x for x in listing if x["name"] == name), None)
    if not it:
        raise HTTPException(404, "unknown scenario")
    text = ""
    if it.get("local_path"):
        try:
            text = read_conf(Path(it["local_path"]))
        except OSError:
            text = ""
    if not text:
        content = ((hub_index().get("scenarios") or {}).get(name) or {}).get("content")
        if content:
            try:
                text = base64.b64decode(content).decode("utf-8", "replace")
            except ValueError:
                text = ""
    recent = []
    if (it.get("status") or "").startswith("enabled"):
        for a in cscli_json("alerts", "list", "-s", name, "-l", "25") or []:
            src = a.get("source") or {}
            dec = (a.get("decisions") or [{}])[0]
            recent.append({"id": a.get("id"), "time": a.get("created_at"), "value": src.get("value") or src.get("ip") or "",
                           "country": src.get("cn") or "", "as_name": src.get("as_name") or "",
                           "events": a.get("events_count") or 0, "simulated": bool(a.get("simulated")),
                           "decision": f"{dec.get('type')} {dec.get('duration')}" if dec.get("type") else ""})
    return {"yaml": text, "alerts": recent}


class ScenarioAction(BaseModel):
    name: str
    action: str  # install | remove | upgrade


class ScenarioSim(BaseModel):
    name: str
    simulated: bool


@app.post("/api/scenarios/action")
def scenario_action(body: ScenarioAction, _: str = Depends(require_user)) -> dict:
    name = check_scenario_name(body.name)
    if body.action not in ("install", "remove", "upgrade"):
        raise HTTPException(400, "bad action")
    with _exec_lock:
        if body.action == "remove":
            owners = _members("scenarios").get(name, [])
            if owners:
                raise HTTPException(409, f"This scenario is part of {', '.join(owners)}. Removing it alone would be undone "
                                         "by the next collection update. Put it in simulation mode instead, or remove the collection.")
            if "/" not in name:
                raise HTTPException(409, "This is a local scenario file. Put it in simulation mode, or delete the file by hand.")
            cscli("scenarios", "remove", name)
        elif body.action == "install":
            cscli("scenarios", "install", name)
        else:
            cscli("scenarios", "upgrade", name)
        ok, err = validate_config()
        if not ok and body.action == "remove":
            cscli("scenarios", "install", name)
            invalidate()
            raise HTTPException(409, f"Removing it would break the configuration, so it was restored. CrowdSec said: {err}")
    invalidate()
    pending_add(f"{body.action.capitalize()} scenario {name}")
    return {"ok": True}


@app.post("/api/scenarios/simulation")
def scenario_simulation(body: ScenarioSim, _: str = Depends(require_user)) -> dict:
    """Simulation mode: the scenario still raises alerts, but its decisions are marked simulated and not enforced."""
    name = check_scenario_name(body.name)
    listing = cached("scenarios", 30, lambda: (cscli_json("scenarios", "list", "-a") or {}).get("scenarios") or [])
    if not any(x["name"] == name and (x.get("status") or "").startswith("enabled") for x in listing):
        raise HTTPException(409, "This scenario is not installed.")
    with _exec_lock:
        sim = simulation_state()
        if _is_simulated(name, sim) != body.simulated:
            # with the global switch on, the exclusion list means the opposite, so the command is inverted
            verb = "enable" if body.simulated != sim["global"] else "disable"
            out = cscli("simulation", verb, name)
            # cscli reports some refusals on stderr with exit code 0, so check the result instead
            if _is_simulated(name, simulation_state()) != body.simulated:
                raise HTTPException(502, f"CrowdSec did not change the simulation state. {_last_error(out)}".strip())
    pending_add(f"{'Simulate' if body.simulated else 'Enforce'} scenario {name}")
    return {"ok": True}


@app.get("/api/parsers")
def parsers_view(_: str = Depends(require_user)) -> dict:
    """Read-only: installed parsers with their counters, and what each log source delivers."""
    listing = cached("parsers", 30, lambda: (cscli_json("parsers", "list") or {}).get("parsers") or [])
    member = _members("parsers")
    stats = _metric("parsers")
    parsers = []
    for it in listing:
        name = it["name"]
        st = stats.get(name) or {}
        path = it.get("local_path") or ""
        stage = Path(path).parent.name if path else ""
        parsers.append({"name": name, "description": it.get("description") or "", "stage": stage,
                        "version": it.get("local_version") or "", "local": "local" in (it.get("status") or ""),
                        "collections": member.get(name, []), "hits": int(st.get("hits", 0)),
                        "parsed": int(st.get("parsed", 0)), "unparsed": int(st.get("unparsed", 0))})
    parsers.sort(key=lambda x: (x["stage"], x["name"].lower()))
    sources = [{"source": k, "reads": int(v.get("reads", 0)), "parsed": int(v.get("parsed", 0)),
                "unparsed": int(v.get("unparsed", 0)), "whitelisted": int(v.get("whitelisted", 0)),
                "poured": int(v.get("pour", 0))}
               for k, v in sorted(_metric("acquisition").items())]
    return {"parsers": parsers, "sources": sources}


@app.post("/api/hub/refresh")
def hub_refresh(_: str = Depends(require_user)) -> dict:
    """Download the current hub index, so newly published items and updates show up."""
    with _exec_lock:
        cscli("hub", "update")
    invalidate()
    updates = sum(1 for kind, key in (("collections", "collections"), ("scenarios", "scenarios"))
                  for it in (cscli_json(kind, "list", "-a") or {}).get(key) or []
                  if (it.get("status") or "").startswith("enabled") and "update-available" in (it.get("status") or ""))
    return {"ok": True, "updates": updates}


# ---- bouncers
BOUNCERS_FILE = DATA / "bouncers.json"
_BOUNCER_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,63}$")
_BOUNCER_KEY = re.compile(r"^[A-Za-z0-9+/=_\-]{16,256}$")


def bouncer_metrics() -> dict[str, dict]:
    """Per bouncer: what it reported to CrowdSec (cscli metrics show bouncers)."""
    def load() -> dict:
        raw = (cscli_json("metrics", "show", "bouncers") or {}).get("bouncers") or {}
        out: dict[str, dict] = {}
        for name, origins in raw.items():
            st = {"processed": 0, "dropped": 0, "active_decisions": 0, "origins": []}
            for origin, kinds in (origins or {}).items():
                dropped = sum(int(v) for v in ((kinds or {}).get("dropped") or {}).values())
                active = sum(int(v) for v in ((kinds or {}).get("active_decisions") or {}).values())
                st["processed"] += sum(int(v) for v in ((kinds or {}).get("processed") or {}).values())
                st["dropped"] += dropped
                st["active_decisions"] += active
                if origin and (dropped or active):
                    st["origins"].append({"origin": origin, "dropped": dropped, "active_decisions": active})
            st["origins"].sort(key=lambda o: -o["dropped"])
            out[name] = st
        return out
    return cached("bouncer_metrics", 30, load)


def disabled_bouncers() -> dict[str, dict]:
    try:
        return json.loads(BOUNCERS_FILE.read_text())
    except (OSError, json.JSONDecodeError):
        return {}


def _save_disabled(d: dict[str, dict]) -> None:
    _atomic_write(BOUNCERS_FILE, json.dumps(d, indent=1))


def registered_bouncers() -> list[dict]:
    return cached("bouncers", 10, lambda: cscli_json("bouncers", "list") or [])


def check_bouncer_name(name: str) -> str:
    # auto-created entries are named <bouncer>@<address>
    base, _, addr = name.partition("@")
    if not _BOUNCER_NAME.match(base) or (addr and not re.match(r"^[0-9A-Fa-f:.]{2,45}$", addr)):
        raise HTTPException(400, "invalid bouncer name")
    return name


def _add_bouncer(name: str, key: str | None) -> str:
    """Register a bouncer. Returns the generated key, or an empty string when one was supplied."""
    args = ["bouncers", "add", name, "-o", "raw"]
    if key:
        args += ["--key", key]
    out = cscli(*args).strip()
    invalidate("bouncers", "bouncer_metrics")
    return "" if key else out.splitlines()[-1].strip() if out else ""


def _last_seen(allb: list[dict]) -> dict[str, int]:
    """Name -> newest pull (epoch). A bouncer inherits the pulls of its automatic <name>@<address> entries,
    because those use its key: removing an apparently idle parent would cut off the live ones."""
    seen = {b.get("name", ""): _epoch(b.get("last_pull")) for b in allb}
    for b in allb:
        name = b.get("name", "")
        if b.get("auto_created") and "@" in name:
            parent = name.split("@", 1)[0]
            if parent in seen:
                seen[parent] = max(seen[parent], seen[name])
    return seen


@app.get("/api/bouncers")
def bouncers_list(_: str = Depends(require_user)) -> dict:
    metrics = bouncer_metrics()
    hist = history("24h")["series"]
    now = time.time()
    out = []
    allb = registered_bouncers()
    seen = _last_seen(allb)
    for b in allb:
        name = b.get("name", "")
        age = now - seen[name] if seen.get(name) else None
        state = "never" if age is None else "connected" if age < 600 else "idle" if age < 86400 else "stale"
        st = metrics.get(name, {})
        out.append({
            "name": name, "state": state, "enabled": True,
            "auto_created": bool(b.get("auto_created")),
            "parent": name.split("@", 1)[0] if b.get("auto_created") and "@" in name else None,
            "type": b.get("type") or "", "version": b.get("version") or "", "os": b.get("os") or "",
            "ip_address": b.get("ip_address") or "", "auth_type": b.get("auth_type") or "",
            "created_at": b.get("created_at"), "last_pull": b.get("last_pull"),
            "processed": st.get("processed", 0), "dropped": st.get("dropped", 0),
            "active_decisions": st.get("active_decisions", 0), "origins": st.get("origins", []),
            "spark": hist.get(f"bouncer:{name}:dropped", []),
        })
    known = {b["name"] for b in out}
    for name, info in disabled_bouncers().items():
        if name in known:
            continue
        out.append({"name": name, "state": "disabled", "enabled": False, "auto_created": False, "parent": None,
                    "type": info.get("type", ""), "version": info.get("version", ""), "os": info.get("os", ""),
                    "ip_address": info.get("ip_address", ""), "auth_type": "api-key",
                    "created_at": None, "last_pull": info.get("last_pull"), "disabled_at": info.get("disabled_at"),
                    "processed": 0, "dropped": 0, "active_decisions": 0, "origins": [], "spark": []})
    out.sort(key=lambda b: ((b["parent"] or b["name"]).lower(), b["parent"] is not None, b["name"]))
    return {"bouncers": out}


class BouncerRef(BaseModel):
    name: str


class BouncerAdd(BaseModel):
    name: str
    key: str | None = None


class BouncerPrune(BaseModel):
    hours: int = Field(ge=1, le=24 * 3650)
    apply: bool = False


def _clean_key(key: str | None) -> str | None:
    key = (key or "").strip()
    if not key:
        return None
    if not _BOUNCER_KEY.match(key):
        raise HTTPException(400, "The key may contain letters, digits and + / = _ - and must be 16 to 256 characters long.")
    return key


@app.post("/api/bouncers/add")
def bouncer_add(body: BouncerAdd, _: str = Depends(require_user)) -> dict:
    name = check_bouncer_name(body.name)
    if "@" in name:
        raise HTTPException(400, "invalid bouncer name")
    key = _clean_key(body.key)
    with _exec_lock:
        if any(b.get("name") == name for b in registered_bouncers()):
            raise HTTPException(409, "A bouncer with this name is already registered.")
        generated = _add_bouncer(name, key)
        d = disabled_bouncers()
        if d.pop(name, None) is not None:
            _save_disabled(d)
    return {"ok": True, "name": name, "key": generated}


@app.post("/api/bouncers/disable")
def bouncer_disable(body: BouncerRef, _: str = Depends(require_user)) -> dict:
    """CrowdSec has no off switch for a bouncer, so disabling removes its registration (its key stops
    working at once) and remembers the entry here so it can be registered again."""
    name = check_bouncer_name(body.name)
    with _exec_lock:
        invalidate("bouncers")
        allb = registered_bouncers()
        b = next((x for x in allb if x.get("name") == name), None)
        if not b:
            raise HTTPException(404, "unknown bouncer")
        if b.get("auto_created"):
            raise HTTPException(409, "This entry was created automatically for another address using the key of "
                                     f"'{name.split('@', 1)[0]}'. Disable that bouncer instead.")
        # entries CrowdSec created by itself for the same key go with it
        targets = [name] + [x["name"] for x in allb if x.get("auto_created") and x.get("name", "").startswith(name + "@")]
        cscli("bouncers", "delete", *targets, "--ignore-missing")
        d = disabled_bouncers()
        d[name] = {"type": b.get("type") or "", "version": b.get("version") or "", "os": b.get("os") or "",
                   "ip_address": b.get("ip_address") or "", "last_pull": b.get("last_pull"),
                   "disabled_at": int(time.time())}
        _save_disabled(d)
        invalidate("bouncers", "bouncer_metrics")
    return {"ok": True, "removed": targets}


@app.post("/api/bouncers/enable")
def bouncer_enable(body: BouncerAdd, _: str = Depends(require_user)) -> dict:
    name = check_bouncer_name(body.name)
    key = _clean_key(body.key)
    with _exec_lock:
        d = disabled_bouncers()
        if name not in d:
            raise HTTPException(404, "This bouncer is not disabled.")
        invalidate("bouncers")
        if any(b.get("name") == name for b in registered_bouncers()):
            raise HTTPException(409, "A bouncer with this name is already registered.")
        generated = _add_bouncer(name, key)
        d.pop(name, None)
        _save_disabled(d)
    return {"ok": True, "name": name, "key": generated}


@app.post("/api/bouncers/delete")
def bouncer_delete(body: BouncerRef, _: str = Depends(require_user)) -> dict:
    name = check_bouncer_name(body.name)
    with _exec_lock:
        d = disabled_bouncers()
        if d.pop(name, None) is not None:
            _save_disabled(d)
        cscli("bouncers", "delete", name, "--ignore-missing")
        invalidate("bouncers", "bouncer_metrics")
    return {"ok": True}


@app.post("/api/bouncers/prune")
def bouncer_prune(body: BouncerPrune, _: str = Depends(require_user)) -> dict:
    """Remove registrations that have not pulled for the given time. With apply=false only lists them."""
    with _exec_lock:
        invalidate("bouncers")
        cutoff = time.time() - body.hours * 3600
        allb = registered_bouncers()
        seen = _last_seen(allb)
        stale = [b["name"] for b in allb if seen.get(b["name"], 0) < cutoff]
        if body.apply and stale:
            cscli("bouncers", "delete", *stale, "--ignore-missing")
            invalidate("bouncers", "bouncer_metrics")
    return {"ok": True, "names": stale, "applied": body.apply}


# ---- read-only summary for dashboards
def require_token(request: Request) -> None:
    """Static token, sent as `X-API-Token` or `Authorization: Bearer`. Only /api/summary accepts it."""
    if not API_TOKEN:
        raise HTTPException(404, "not found")
    sent = request.headers.get("x-api-token", "")
    auth = request.headers.get("authorization", "")
    if not sent and auth.lower().startswith("bearer "):
        sent = auth[7:].strip()
    if not hmac.compare_digest(sent.encode(), API_TOKEN.encode()):
        raise HTTPException(401, "invalid token")


@app.get("/api/summary")
def summary(_: None = Depends(require_token)) -> dict:
    """Flat status figures for dashboard widgets. Changes nothing and exposes no rule or event detail."""
    try:
        running = _docker.containers.get(CONTAINER).status == "running"
    except docker.errors.DockerException:
        running = False
    out: dict[str, Any] = {
        "status": "running" if running else "down", "waf_requests": 0, "waf_blocked": 0, "blocked_24h": 0,
        "rules_active": 0, "rules_disabled": 0, "custom_rules": 0,
        "bouncers_connected": 0, "bouncers_total": 0, "bouncers": "0/0", "pending_changes": len(pending_list()),
    }
    if not running:
        return out
    try:
        m = live_metrics()
        rules = all_rules()
        allb = registered_bouncers()
        seen = _last_seen(allb)
        own = [b for b in allb if not b.get("auto_created")]
        connected = sum(1 for b in own if time.time() - seen.get(b.get("name", ""), 0) < 600)
        cutoff = time.time() - 86400
        out.update({
            "waf_requests": int(m["engine"].get("processed", 0)), "waf_blocked": int(m["engine"].get("blocked", 0)),
            "blocked_24h": sum(1 for e in waf_events("24h") if _epoch(e["time"]) >= cutoff),
            "rules_active": sum(1 for r in rules if r["installed"] and r["band"] and not r["disabled"]),
            "rules_disabled": sum(1 for r in rules if r["disabled"]),
            "custom_rules": sum(1 for r in rules if r["custom"]),
            "bouncers_connected": connected, "bouncers_total": len(own), "bouncers": f"{connected}/{len(own)}",
        })
    except CSError:
        out["status"] = "degraded"  # container is up but cscli did not answer (e.g. still starting)
    return out


@app.get("/healthz")
def healthz() -> dict:
    return {"ok": True}


app.mount("/static", StaticFiles(directory=STATIC), name="static")


@app.get("/")
def index() -> FileResponse:
    return FileResponse(STATIC / "index.html", headers={"Cache-Control": "no-store"})


# acquis.yaml refers to the managed config by name, so the file must always exist
if not MANAGED_FILE.exists():
    try:
        write_overrides(read_overrides())
    except OSError as exc:
        print(f"[startup] cannot write {MANAGED_FILE}: {exc}", flush=True)

threading.Thread(target=_snapshot_loop, daemon=True).start()
