"use strict";
/* CrowdSec WAF UI. No framework: small DOM helper, hash router, one function per view.
   All text from CrowdSec (rule names, URIs, user agents) is inserted as text nodes, never as HTML. */

// ---------------------------------------------------------------- helpers
const $ = (s) => document.querySelector(s);
function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") el.className = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "value") el.value = v;
    else if (k === "checked" || k === "disabled" || k === "selected") el[k] = !!v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat(Infinity)) {
    if (kid === null || kid === undefined || kid === false) continue;
    el.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
  }
  return el;
}
const svgNS = "http://www.w3.org/2000/svg";
function s(tag, attrs, ...kids) {
  const el = document.createElementNS(svgNS, tag);
  for (const [k, v] of Object.entries(attrs || {})) el.setAttribute(k, v);
  for (const kid of kids) el.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
  return el;
}
const fmt = (n) => (n === null || n === undefined) ? "-" :
  n >= 1e6 ? (n / 1e6).toFixed(1) + "M" : n >= 1e4 ? (n / 1e3).toFixed(1) + "k" : String(n);
function ago(iso) {
  const t = typeof iso === "number" ? iso * 1000 : Date.parse(iso);
  if (!t) return "-";
  const d = (Date.now() - t) / 1000;
  if (d < 60) return "just now";
  if (d < 3600) return Math.floor(d / 60) + " min ago";
  if (d < 86400) return Math.floor(d / 3600) + " h ago";
  return Math.floor(d / 86400) + " d ago";
}
const when = (iso) => { const d = new Date(iso); return isNaN(d) ? "-" : d.toLocaleString(); };
function toast(msg, isErr) {
  const t = h("div", { class: "toast" + (isErr ? " err" : "") }, msg);
  $("#toasts").append(t);
  setTimeout(() => t.remove(), isErr ? 9000 : 3500);
}
let SERVER = localStorage.getItem("wafui-server") || "local";
let SERVERS = [];
const serverName = () => { const x = SERVERS.find((v) => v.id === SERVER); return SERVERS.length > 1 && x ? x.name : ""; };
async function api(path, body) {
  const opt = body === undefined ? { headers: {} } :
    { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) };
  if (SERVER !== "local") opt.headers["X-WAFUI-Server"] = SERVER;
  const res = await fetch(path, { credentials: "same-origin", ...opt });
  let data = null;
  try { data = await res.json(); } catch (e) { /* empty body */ }
  if (res.status === 401 && path !== "/api/login") { showLogin(); throw new Error("Signed out"); }
  if (!res.ok) {
    const d = data && data.detail;
    throw new Error(typeof d === "string" ? d : Array.isArray(d) ? d.map((x) => x.msg).join("; ") : res.statusText);
  }
  return data;
}
const short = (name) => name.replace(/^crowdsecurity\//, "");
function toggle(checked, onchange, disabled, title) {
  const input = h("input", { type: "checkbox", checked, disabled, onchange: (e) => onchange(e.target.checked, e.target) });
  return h("label", { class: "switch", title: title || "", onclick: (e) => e.stopPropagation() }, input, h("span"));
}
function rangeSeg(current, options, onpick) {
  return h("div", { class: "seg" }, options.map(([k, label]) =>
    h("button", { class: k === current ? "on" : "", onclick: () => onpick(k) }, label)));
}
function barList(items, labelOf, emptyText) {
  if (!items.length) return h("div", { class: "muted" }, emptyText || "Nothing in this period.");
  const max = Math.max(...items.map((i) => i.n), 1);
  return h("div", null, items.map((i) => h("div", { class: "bar-row" },
    h("div", null, h("div", { class: "name", title: labelOf(i) }, labelOf(i)),
      h("div", { class: "bar-track" }, h("div", { class: "bar-fill", style: `width:${Math.max(2, (i.n / max) * 100)}%` }))),
    h("div", { class: "right" }, fmt(i.n)))));
}
function barChart(buckets, values, step) {
  // drawn at roughly the on-screen width so labels are not squeezed on phones
  const narrow = window.innerWidth <= 820;
  const W = narrow ? Math.max(300, window.innerWidth - 52) : 900, H = 190, padL = 34, padB = 22, padT = 8;
  const max = Math.max(...values, 1);
  const svg = s("svg", { viewBox: `0 0 ${W} ${H}`, class: "chart", preserveAspectRatio: "none" });
  for (let g = 0; g <= 3; g++) {
    const y = padT + ((H - padT - padB) * g) / 3;
    svg.append(s("line", { x1: padL, x2: W, y1: y, y2: y, stroke: "#232c41", "stroke-width": 1 }));
    svg.append(s("text", { x: padL - 6, y: y + 4, fill: "#8d97ad", "font-size": 10, "text-anchor": "end" },
      fmt(Math.round(max - (max * g) / 3))));
  }
  const bw = (W - padL) / Math.max(buckets.length, 1);
  values.forEach((v, i) => {
    const bh = ((H - padT - padB) * v) / max;
    const r = s("rect", { x: padL + i * bw + 1.5, y: H - padB - bh, width: Math.max(bw - 3, 1), height: Math.max(bh, v ? 2 : 0), fill: "#f6821f", rx: 2 });
    r.append(s("title", {}, `${new Date(buckets[i] * 1000).toLocaleString()}: ${v}`));
    svg.append(r);
  });
  const every = Math.max(1, Math.ceil(buckets.length / (narrow ? 4 : 8)));
  buckets.forEach((b, i) => {
    if (i % every) return;
    const d = new Date(b * 1000);
    const label = step >= 86400 ? d.toLocaleDateString(undefined, { month: "short", day: "numeric" })
      : step >= 21600 ? d.toLocaleDateString(undefined, { weekday: "short" }) + " " + d.getHours() + "h"
      : d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
    svg.append(s("text", { x: padL + i * bw + bw / 2, y: H - 6, fill: "#8d97ad", "font-size": 10, "text-anchor": "middle" }, label));
  });
  return svg;
}
function spark(values) {
  if (!values || !values.some((v) => v > 0)) return h("span", { class: "muted" }, "");
  const W = 90, H = 22, max = Math.max(...values, 1), bw = W / values.length;
  const svg = s("svg", { viewBox: `0 0 ${W} ${H}`, width: W, height: H });
  values.forEach((v, i) => {
    const bh = (H * v) / max;
    svg.append(s("rect", { x: i * bw, y: H - bh, width: Math.max(bw - 1, 1), height: bh, fill: "#f6821f" }));
  });
  return svg;
}
function openOverlay(node) { const o = $("#overlay"); o.replaceChildren(node); o.classList.remove("hidden"); }
function closeOverlay() { $("#overlay").classList.add("hidden"); $("#overlay").replaceChildren(); }
$("#overlay").addEventListener("click", (e) => { if (e.target.id === "overlay") closeOverlay(); });
document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeOverlay(); });
function modal(title, body, footer) {
  return h("div", { class: "modal" }, h("div", { class: "m-head" }, h("h2", null, title),
    h("button", { class: "btn ghost small", onclick: closeOverlay }, "Close")),
    h("div", { class: "m-body" }, body), footer ? h("div", { class: "m-foot" }, footer) : null);
}
function drawer(title, body) {
  return h("div", { class: "drawer" }, h("div", { class: "m-head" }, h("h2", null, title),
    h("button", { class: "btn ghost small", onclick: closeOverlay }, "Close")), h("div", { class: "m-body" }, body));
}
function pageHead(title, sub, ...right) {
  return h("div", { class: "page-head" }, h("div", { class: "grow" }, h("h1", null, title), h("p", { class: "muted" }, sub)), right);
}
const ACTIONS = [["default", "Default (block)"], ["ban", "Block"], ["captcha", "Captcha"], ["allow", "Log only"]];
const actionLabel = (r) => r === "captcha" ? "Captcha" : r === "allow" ? "Log only" : "Block";

// ---------------------------------------------------------------- session + chrome
let META = null;
let STATUS = { pending: [] };
function showLogin() {
  $("#shell").classList.add("hidden");
  $("#login").classList.remove("hidden");
  $("#login-user").focus();
}
$("#login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  $("#login-error").textContent = "";
  try {
    await api("/api/login", { username: $("#login-user").value, password: $("#login-pass").value });
    $("#login-pass").value = "";
    await boot();
  } catch (err) { $("#login-error").textContent = err.message; }
});
$("#logout").addEventListener("click", async () => { await api("/api/logout", {}); showLogin(); });

async function loadServers() {
  SERVERS = (await api("/api/servers")).servers;
  if (!SERVERS.some((x) => x.id === SERVER)) { SERVER = "local"; localStorage.removeItem("wafui-server"); }
  const pick = $("#server-pick");
  pick.classList.toggle("hidden", SERVERS.length < 2);
  $("#server-select").replaceChildren(...SERVERS.map((x) => h("option", { value: x.id }, x.name)));
  $("#server-select").value = SERVER;
}
$("#server-select").addEventListener("change", (e) => {
  localStorage.setItem("wafui-server", e.target.value);
  // a rule open in the editor belongs to the server we are leaving
  if (location.hash.startsWith("#/custom/")) history.replaceState(null, "", "#/custom");
  location.reload(); // nothing loaded from the previous server can linger
});

async function refreshStatus() {
  const pill = $("#engine-pill");
  try { STATUS = await api("/api/status"); }
  catch (e) {
    if (e.message !== "Signed out") { pill.className = "pill bad"; pill.textContent = "Not reachable"; $("#engine-dot").className = "dot bad"; $("#engine-dot").title = e.message; }
    return;
  }
  pill.className = "pill " + (STATUS.crowdsec_running ? "ok" : "bad");
  pill.textContent = STATUS.crowdsec_running ? "CrowdSec running" : "CrowdSec not running";
  $("#engine-dot").className = "dot " + (STATUS.crowdsec_running ? "ok" : "bad");
  $("#engine-dot").title = pill.textContent;
  const n = STATUS.pending.length;
  $("#deploy-bar").classList.toggle("hidden", n === 0);
  $("#deploy-text").textContent = n === 1 ? "1 change is saved but not live yet." : `${n} changes are saved but not live yet.`;
  const notice = $("#notice");
  if (!STATUS.managed_loaded) {
    notice.classList.remove("hidden");
    notice.replaceChildren("Rule switches, actions and custom rules have no effect yet: CrowdSec is not loading ",
      h("span", { class: "mono" }, STATUS.managed_name), ". Add it under appsec_configs in acquis.yaml. Details are on the Configuration page.");
  } else notice.classList.add("hidden");
}
$("#deploy-open").addEventListener("click", () => {
  const list = h("ul", { class: "plain" }, STATUS.pending.map((p) => h("li", null, p.text, h("span", { class: "muted" }, "  " + ago(p.ts)))));
  const out = h("div", { class: "error-text" });
  const go = h("button", { class: "btn primary" }, "Validate and deploy");
  go.addEventListener("click", async () => {
    go.disabled = true; out.textContent = "";
    go.replaceChildren(h("span", { class: "spin" }), "Validating and restarting CrowdSec");
    try {
      await api("/api/deploy", {});
      closeOverlay(); toast("Deployed. CrowdSec is running the new configuration.");
      await refreshStatus(); route();
    } catch (err) { out.textContent = err.message; go.disabled = false; go.textContent = "Validate and deploy"; }
  });
  const forget = h("button", { class: "btn ghost", title: "Clears this list only. Files already saved are not reverted." }, "Clear list");
  forget.addEventListener("click", async () => { await api("/api/pending/discard", {}); closeOverlay(); refreshStatus(); });
  openOverlay(modal("Deploy changes" + (serverName() ? " on " + serverName() : ""), h("div", null,
    h("p", { class: "muted" }, "CrowdSec checks the whole configuration first. If the check fails, nothing changes. If it passes, CrowdSec is restarted: for about 20 seconds the WAF lets requests through unchecked, and live hit counters start again from zero."),
    list, out), [forget, go]));
});
async function changed(promise, okText) {
  try { await promise; if (okText) toast(okText); }
  catch (err) { toast(err.message, true); throw err; }
  finally { refreshStatus(); }
}

// ---------------------------------------------------------------- overview
let ovRange = "24h";
async function viewOverview(root) {
  const d = await api("/api/overview?range=" + ovRange);
  const e = d.engine || {}, c = d.counts, ch = d.challenge || {};
  const rate = e.processed ? ((100 * (e.blocked || 0)) / e.processed).toFixed(2) + "%" : "-";
  const tile = (label, value, sub) => h("div", { class: "card tile" }, h("div", { class: "label" }, label),
    h("div", { class: "value" }, value), h("div", { class: "sub" }, sub || ""));
  const started = STATUS.crowdsec_started ? "since CrowdSec started " + ago(STATUS.crowdsec_started) : "";
  const live = Object.entries(d.live_rules || {}).map(([key, n]) => ({ key, n })).sort((a, b) => b.n - a.n).slice(0, 8);
  root.replaceChildren(
    pageHead("Overview", "What the WAF inspected and stopped.",
      rangeSeg(ovRange, [["1h", "1 h"], ["24h", "24 h"], ["7d", "7 d"]], (k) => { ovRange = k; route(); })),
    h("div", { class: "grid tiles" },
      tile("Requests inspected", fmt(e.processed || 0), started),
      tile("Blocked", fmt(e.blocked || 0), "block rate " + rate),
      tile("Active rules", fmt(c.active), `${c.inband} blocking, ${c.outofband} detect only`),
      tile("Disabled by you", fmt(c.disabled), `${c.custom} custom rule${c.custom === 1 ? "" : "s"}`),
      tile("Bot challenges", fmt(ch.requested || 0), `${fmt(ch.solved || 0)} solved, ${fmt(ch.exempt || 0)} exempt`)),
    h("div", { class: "card", style: "margin-bottom:14px" },
      h("h2", null, `Blocked requests, last ${ovRange} (${fmt(d.events_total)})`),
      d.events_total ? barChart(d.buckets, d.blocked_series, d.step) : h("div", { class: "empty" }, "No blocked requests recorded in this period.")),
    h("div", { class: "grid cols3", style: "margin-bottom:14px" },
      h("div", { class: "card" }, h("h2", null, "Top rules, blocked"), barList(d.top_rules, (i) => short(i.key))),
      h("div", { class: "card" }, h("h2", null, "Top targets"), barList(d.top_hosts, (i) => i.key)),
      h("div", { class: "card" }, h("h2", null, "Top sources"),
        barList(d.top_ips, (i) => `${i.ip}  ${i.country || ""} ${i.as_name || ""}`))),
    h("div", { class: "grid cols2" },
      h("div", { class: "card" }, h("h2", null, "Rule hits " + started),
        h("p", { class: "muted", style: "margin-top:-6px" }, "Live counters, including detect-only rules that never block."),
        barList(live, (i) => short(i.key), "No rule has matched since CrowdSec started.")),
      h("div", { class: "card" }, h("h2", null, "Latest blocked requests"),
        d.recent.length ? h("table", null, h("tbody", null, d.recent.map((ev) => h("tr", { class: "click", onclick: () => eventDetail(ev) },
          h("td", { class: "nowrap muted" }, ago(ev.time)), h("td", null, short(ev.rule)),
          h("td", { class: "mono" }, ev.ip), h("td", { class: "muted" }, ev.host)))))
          : h("div", { class: "muted" }, "None yet."))));
}

// ---------------------------------------------------------------- rule sets
async function viewSets(root) {
  const d = await api("/api/sets");
  const groups = [["rules", "Rule sets", "Collections of WAF rules from the CrowdSec hub."],
    ["crs", "OWASP Core Rule Set", "The generic ModSecurity rule set and its application plugins."],
    ["bot", "Bot challenge", "Bot detection and challenge components. Several are listed by name in acquis.yaml."],
    ["logs", "Log collections", "Parsers and detection scenarios for a service's logs. These do not contain WAF rules."]];
  const card = (st) => {
    const act = async (action, btn) => {
      btn.disabled = true; btn.replaceChildren(h("span", { class: "spin" }), action === "remove" ? "Removing" : "Working");
      try { await changed(api("/api/sets/action", { name: st.name, action }), `${st.name}: ${action} done. Deploy to make it live.`); }
      catch (e) { /* toast shown */ }
      route();
    };
    const buttons = [];
    if (st.installed) {
      if (st.update_available) buttons.push(h("button", { class: "btn small", onclick: (e) => act("upgrade", e.currentTarget) }, "Update"));
      buttons.push(h("button", {
        class: "btn small danger", disabled: st.pinned,
        title: st.pinned ? "Listed in COLLECTIONS in the CrowdSec compose file; CrowdSec reinstalls it at every start." : "",
        onclick: (e) => {
          const what = st.kind === "logs" ? "CrowdSec stops parsing and detecting with it after the next deploy." : "Its rules stop being available after the next deploy.";
          if (confirm(`Remove ${st.name}? ${what}`)) act("remove", e.currentTarget);
        },
      }, "Remove"));
    } else buttons.push(h("button", { class: "btn small primary", onclick: (e) => act("install", e.currentTarget) }, "Install"));
    return h("div", { class: "card set-card" },
      h("div", { class: "set-head" }, h("div", { class: "grow" },
        h("div", { class: "set-name" }, st.name), h("div", { class: "muted" }, st.description)),
        h("span", { class: "badge " + (st.installed ? "ok" : "") }, st.installed ? "Installed" : "Not installed")),
      h("div", null,
        st.version ? h("span", { class: "badge" }, "v" + st.version) : null,
        st.update_available ? h("span", { class: "badge warn" }, "Update available") : null,
        st.pinned ? h("span", { class: "badge info", title: "Listed in COLLECTIONS in the CrowdSec compose file" }, "Pinned by compose") : null,
        st.tainted ? h("span", { class: "badge warn" }, "Modified locally") : null),
      st.kind === "logs" ? h("div", { class: "set-stats" },
        h("span", null, h("b", null, fmt(st.parsers)), " parsers"),
        h("span", null, h("b", null, fmt(st.scenarios)), " scenarios"),
        st.includes ? h("span", null, h("b", null, fmt(st.includes)), " included collections") : null)
      : h("div", { class: "set-stats" },
        h("span", null, h("b", null, fmt(st.rules_total)), " rules"),
        st.installed ? h("span", null, h("b", null, fmt(st.rules_active)), " active") : null,
        st.rules_disabled ? h("span", null, h("b", null, fmt(st.rules_disabled)), " disabled by you") : null,
        st.rules_not_loaded ? h("span", { title: "Installed, but no loaded WAF config selects these rules" }, h("b", null, fmt(st.rules_not_loaded)), " not loaded") : null,
        st.installed ? h("span", null, h("b", null, fmt(st.hits_live)), " hits") : null),
      h("div", { style: "display:flex;gap:8px;margin-top:auto" },
        st.rules_total ? h("a", { class: "btn small", href: "#/rules?set=" + encodeURIComponent(st.name) }, "View rules") : null,
        h("span", { class: "grow" }), buttons));
  };
  const section = ([kind, title, sub]) => {
    const all = d.sets.filter((x) => x.kind === kind);
    if (!all.length) return null;
    const grid = h("div", { class: "grid cols3" });
    if (kind !== "logs") { grid.append(...all.map(card)); }
    // the hub lists far more log collections than anyone installs: show installed ones, search for the rest
    const installed = all.filter((x) => x.installed);
    const more = h("span", { class: "muted" });
    const draw = (q) => {
      q = q.trim().toLowerCase();
      const found = q ? all.filter((x) => !x.installed && (x.name.toLowerCase().includes(q) || x.description.toLowerCase().includes(q))) : [];
      grid.replaceChildren(...installed.map(card), ...found.slice(0, 30).map(card));
      more.textContent = q ? `${found.length} available match${found.length === 1 ? "" : "es"}${found.length > 30 ? ", showing 30" : ""}`
        : `${installed.length} installed, ${all.length - installed.length} more available in the hub`;
    };
    const tools = kind === "logs" ? h("div", { class: "toolbar" },
      h("input", { type: "search", placeholder: "Search the hub for more, e.g. nginx, sshd, traefik", oninput: (e) => draw(e.target.value) }), more) : null;
    if (kind === "logs") draw("");
    return h("div", { style: "margin-bottom:22px" }, h("h2", { style: "margin-bottom:2px" }, title),
      h("p", { class: "muted", style: "margin:0 0 10px" }, sub), tools, grid);
  };
  root.replaceChildren(pageHead("Rule sets", "Install or remove collections from the CrowdSec hub. Changes go live when you deploy.", refreshHubButton()),
    ...groups.map(section).filter(Boolean));
}

// ---------------------------------------------------------------- rules
const rf = { q: "", set: "", state: "", range: "24h", all: false };
async function viewRules(root, params) {
  if (params.has("set")) { rf.set = params.get("set"); history.replaceState(null, "", "#/rules"); }
  const d = await api("/api/rules?range=" + rf.range);
  const setNames = [...new Set(d.rules.flatMap((r) => r.sets))].sort();
  const body = h("tbody");
  const count = h("span", { class: "muted" });
  const stateOf = (r) => !r.installed ? "notinstalled" : r.disabled ? "disabled" : !r.band ? "notloaded" : "active";
  const draw = () => {
    const q = rf.q.toLowerCase();
    let rows = d.rules.filter((r) => (!q || r.name.toLowerCase().includes(q) || r.description.toLowerCase().includes(q) || r.cves.join(" ").toLowerCase().includes(q))
      && (!rf.set || r.sets.includes(rf.set) || (rf.set === "__custom" && r.custom))
      && (!rf.state || (rf.state === "hits" ? r.hits > 0 || r.hits_live > 0 : stateOf(r) === rf.state)));
    rows.sort((a, b) => (b.hits - a.hits) || (b.hits_live - a.hits_live) || a.name.localeCompare(b.name));
    count.textContent = `${rows.length} of ${d.rules.length} rules`;
    const shown = rf.all ? rows : rows.slice(0, 120);
    body.replaceChildren(...shown.map((r) => {
      const st = stateOf(r);
      const sw = toggle(r.installed && !r.disabled, async (on, input) => {
        try { await changed(api("/api/rules/state", { name: r.name, enabled: on })); r.disabled = !on; draw(); }
        catch (e) { input.checked = !on; }
      }, !r.installed, r.installed ? "" : "Install its rule set first");
      const sel = h("select", {
        disabled: !(r.installed && r.band === "inband"), onclick: (e) => e.stopPropagation(),
        onchange: async (e) => { try { await changed(api("/api/rules/state", { name: r.name, remediation: e.target.value })); r.remediation = e.target.value === "default" ? null : e.target.value; } catch (x) { e.target.value = r.remediation || "default"; } },
      }, ACTIONS.map(([v, l]) => h("option", { value: v, selected: (r.remediation || "default") === v }, l)));
      return h("tr", { class: "click" + (st === "active" ? "" : " off"), onclick: () => ruleDetail(r.name) },
        h("td", null, sw),
        h("td", null, h("div", { class: "rname" }, short(r.name)), h("div", { class: "rdesc", title: r.description }, r.description),
          h("div", { style: "margin-top:3px" },
            r.custom ? h("span", { class: "badge accent" }, "Custom") : null,
            st === "notinstalled" ? h("span", { class: "badge" }, "Not installed") : null,
            st === "notloaded" ? h("span", { class: "badge warn", title: "Installed, but no loaded WAF config selects it" }, "Not loaded") : null,
            r.cves.slice(0, 2).map((c) => h("span", { class: "badge" }, c)))),
        h("td", { class: "muted" }, r.sets.map(short).join(", ") || (r.custom ? "custom" : "-")),
        h("td", null, r.band === "inband" ? h("span", { class: "badge ok" }, "Blocking") : r.band === "outofband" ? h("span", { class: "badge info" }, "Detect only") : h("span", { class: "muted" }, "-")),
        h("td", null, r.band === "inband" ? sel : h("span", { class: "muted" }, "-")),
        h("td", { class: "right nowrap" }, h("b", null, fmt(r.hits)), h("div", { class: "muted", title: "Since CrowdSec last started" }, fmt(r.hits_live) + " live")),
        h("td", null, spark(r.spark)));
    }));
    if (!rows.length) body.append(h("tr", null, h("td", { colspan: 7, class: "empty" }, "No rule matches these filters.")));
    else if (!rf.all && rows.length > shown.length) body.append(h("tr", null, h("td", { colspan: 7, class: "empty" },
      h("button", { class: "btn small", onclick: () => { rf.all = true; draw(); } }, `Show all ${rows.length}`))));
  };
  root.replaceChildren(
    pageHead("Rules", "Switch individual rules off, or change what happens when one matches.",
      rangeSeg(rf.range, [["24h", "24 h"], ["7d", "7 d"], ["30d", "30 d"]], (k) => { rf.range = k; route(); })),
    h("div", { class: "toolbar" },
      h("input", { type: "search", placeholder: "Search by name, description or CVE", value: rf.q, oninput: (e) => { rf.q = e.target.value; rf.all = false; draw(); } }),
      h("select", { onchange: (e) => { rf.set = e.target.value; rf.all = false; draw(); } },
        h("option", { value: "" }, "All rule sets"), h("option", { value: "__custom", selected: rf.set === "__custom" }, "Custom rules"),
        setNames.map((n) => h("option", { value: n, selected: rf.set === n }, short(n)))),
      h("select", { onchange: (e) => { rf.state = e.target.value; rf.all = false; draw(); } },
        [["", "Any state"], ["active", "Active"], ["disabled", "Disabled by you"], ["notloaded", "Installed, not loaded"], ["notinstalled", "Not installed"], ["hits", "With hits"]]
          .map(([v, l]) => h("option", { value: v, selected: rf.state === v }, l))),
      count),
    h("div", { class: "card table-card" }, h("table", null, h("thead", null, h("tr", null,
      ["On", "Rule", "Rule set", "Mode", "Action", `Hits ${rf.range}`, "Trend"].map((t, i) => h("th", { class: i === 5 ? "right" : "" }, t)))), body)),
    h("p", { class: "muted" }, d.collecting_since
      ? `Hit history is collected by this UI since ${when(d.collecting_since * 1000)}. Before that, only blocked requests still held by CrowdSec are counted.`
      : "Hit history starts with the first counter snapshot, a few minutes after this UI was installed. Until then only blocked requests held by CrowdSec are counted."));
  draw();
}
async function ruleDetail(name) {
  openOverlay(drawer(short(name), h("div", { class: "muted" }, "Loading")));
  let d;
  try { d = await api("/api/rules/detail?name=" + encodeURIComponent(name)); } catch (e) { toast(e.message, true); closeOverlay(); return; }
  const r = d.rule;
  const state = !r.installed ? "Not installed" : r.disabled ? "Disabled by you" : !r.band ? "Installed, not loaded by any WAF config" : "Active";
  openOverlay(drawer(short(name), h("div", null,
    h("div", { class: "kv" },
      h("div", null, "Full name"), h("div", { class: "mono" }, r.name),
      h("div", null, "Description"), h("div", null, r.description || "-"),
      h("div", null, "State"), h("div", null, state),
      h("div", null, "Mode"), h("div", null, r.band === "inband" ? "Blocking (in-band)" : r.band === "outofband" ? "Detect only (out-of-band)" : "-"),
      h("div", null, "Action"), h("div", null, r.band === "inband" ? actionLabel(r.remediation) + (r.remediation ? " (your override)" : " (default)") : "-"),
      h("div", null, "Rule sets"), h("div", null, r.sets.join(", ") || (r.custom ? "custom rule" : "-")),
      h("div", null, "CVEs"), h("div", null, r.cves.join(", ") || "-"),
      h("div", null, "Hits"), h("div", null, `${fmt(r.hits_live)} since CrowdSec last started`)),
    r.custom ? h("p", null, h("a", { class: "btn small", href: "#/custom/edit/" + r.name.slice(META.rule_prefix.length), onclick: closeOverlay }, "Edit this custom rule")) : null,
    h("h2", null, "Last 7 days"),
    d.history.some((v) => v > 0) ? barChart(d.history_buckets, d.history, 21600) : h("p", { class: "muted" }, "No hits recorded by this UI in the last 7 days."),
    h("h2", { style: "margin-top:16px" }, "Rule source"), h("pre", null, d.yaml || "Source not available."),
    h("h2", { style: "margin-top:16px" }, "Recent blocked requests"),
    d.events.length ? h("table", null, h("tbody", null, d.events.map((ev) => h("tr", null,
      h("td", { class: "nowrap muted" }, ago(ev.time)), h("td", { class: "mono" }, ev.ip), h("td", null, ev.host), h("td", { class: "mono" }, ev.uri)))))
      : h("p", { class: "muted" }, "None in the last 7 days."))));
}

// ---------------------------------------------------------------- custom rules
const ZONE_LABEL = { URI: "URI path", URI_FULL: "Full URL with query", ARGS: "Query parameter", ARGS_NAMES: "Query parameter name",
  BODY_ARGS: "Body parameter", BODY_ARGS_NAMES: "Body parameter name", HEADERS: "Header", HEADERS_NAMES: "Header name",
  METHOD: "HTTP method", PROTOCOL: "Protocol", RAW_BODY: "Raw body", FILENAMES: "Uploaded file name" };
const MATCH_LABEL = { contains: "contains", equals: "equals", startsWith: "starts with", endsWith: "ends with", regex: "matches regex",
  libinjectionSQL: "looks like SQL injection", libinjectionXSS: "looks like XSS", gt: "greater than", lt: "less than", gte: "at least", lte: "at most" };
async function viewCustom(root) {
  const d = await api("/api/custom");
  const rows = d.rules.map((r) => h("tr", { class: r.disabled ? "off" : "" },
    h("td", null, toggle(!r.disabled, async (on, input) => {
      try { await changed(api("/api/rules/state", { name: r.name, enabled: on })); route(); } catch (e) { input.checked = !on; }
    })),
    h("td", null, h("div", { class: "rname" }, r.slug), h("div", { class: "rdesc" }, r.description)),
    h("td", null, h("span", { class: "badge" }, actionLabel(r.remediation))),
    h("td", null, r.builder ? `${r.builder.conditions.length} condition${r.builder.conditions.length === 1 ? "" : "s"}, ${r.builder.logic === "and" ? "all must match" : "any may match"}` : "written in YAML"),
    h("td", { class: "right" }, fmt(r.hits_live)),
    h("td", { class: "muted nowrap" }, ago(r.modified)),
    h("td", { class: "right nowrap" },
      h("a", { class: "btn small", href: "#/custom/edit/" + r.slug }, "Edit"), " ",
      h("button", { class: "btn small danger", onclick: async () => {
        if (!confirm(`Delete custom rule ${r.slug}?`)) return;
        try { await changed(api("/api/custom/delete", { slug: r.slug }), "Deleted. Deploy to make it live."); } catch (e) { /* toast shown */ }
        route();
      } }, "Delete"))));
  root.replaceChildren(
    pageHead("Custom rules", "Your own WAF rules. They run in-band, alongside the hub rules.",
      h("a", { class: "btn primary", href: "#/custom/new" }, "Create rule")),
    h("div", { class: "card table-card" }, d.rules.length
      ? h("table", null, h("thead", null, h("tr", null, ["On", "Rule", "Action", "Conditions", "Hits", "Changed", ""].map((t, i) => h("th", { class: i === 4 ? "right" : "" }, t)))), h("tbody", null, rows))
      : h("div", { class: "empty" }, "No custom rules yet. Create one to block a path, a header value, a parameter pattern and so on.")));
}
async function viewCustomEdit(root, slug) {
  let existing = null;
  if (slug) {
    const d = await api("/api/custom");
    existing = d.rules.find((r) => r.slug === slug);
    if (!existing) { root.replaceChildren(h("div", { class: "empty" }, "This custom rule does not exist.")); return; }
  }
  const blank = () => ({ zones: ["URI"], variables: [], transform: ["lowercase"], match_type: "contains", value: "", negate: false });
  const m = {
    slug: slug || "", description: existing ? existing.description : "",
    remediation: existing && existing.remediation ? existing.remediation : "default",
    mode: existing && !existing.builder ? "yaml" : "builder",
    logic: existing && existing.builder ? existing.builder.logic : "and",
    conditions: existing && existing.builder ? existing.builder.conditions : [blank()],
    yaml_text: existing ? existing.yaml_text : "",
  };
  const payload = () => ({ slug: m.slug, description: m.description, remediation: m.remediation === "default" ? null : m.remediation,
    mode: m.mode, logic: m.logic, conditions: m.conditions, yaml_text: m.yaml_text });
  const preview = h("pre", null, "");
  const err = h("div", { class: "error-text" });
  let timer = null;
  const refresh = () => {
    clearTimeout(timer);
    timer = setTimeout(async () => {
      if (m.mode !== "builder") return;
      if (!m.slug) { preview.textContent = "Give the rule an ID to see its YAML."; return; }
      try { const p = await api("/api/custom/preview", payload()); preview.textContent = p.yaml; m.yaml_text = p.yaml; err.textContent = ""; }
      catch (e) { preview.textContent = ""; err.textContent = e.message; }
    }, 300);
  };
  const condBox = h("div");
  const drawConds = () => {
    condBox.replaceChildren(...m.conditions.map((c, i) => {
      const keyed = META.keyed_zones.includes(c.zones[0]);
      const noValue = c.match_type.startsWith("libinjection");
      return h("div", { class: "cond" },
        h("select", { onchange: (e) => { c.zones = [e.target.value]; if (!META.keyed_zones.includes(e.target.value)) c.variables = []; drawConds(); refresh(); } },
          META.zones.map((z) => h("option", { value: z, selected: c.zones[0] === z }, ZONE_LABEL[z] || z))),
        keyed ? h("input", { placeholder: c.zones[0] === "HEADERS" ? "header name, e.g. user-agent" : "parameter name (empty = any)", value: c.variables[0] || "",
          oninput: (e) => { c.variables = e.target.value.trim() ? [e.target.value.trim()] : []; refresh(); } }) : h("span", { class: "muted", style: "padding-top:8px" }, "whole value"),
        h("select", { onchange: (e) => { c.match_type = e.target.value; drawConds(); refresh(); } },
          META.match_types.map((t) => h("option", { value: t, selected: c.match_type === t }, MATCH_LABEL[t] || t))),
        noValue ? h("span", { class: "muted", style: "padding-top:8px" }, "no value needed")
          : h("input", { placeholder: c.match_type === "regex" ? "RE2 regular expression" : "value", value: c.value, oninput: (e) => { c.value = e.target.value; refresh(); } }),
        h("button", { class: "btn small danger", disabled: m.conditions.length === 1, onclick: () => { m.conditions.splice(i, 1); drawConds(); refresh(); } }, "Remove"),
        h("div", { class: "full" }, h("span", { class: "muted" }, "Before comparing:"),
          META.transforms.map((t) => h("button", { type: "button", class: "chip" + (c.transform.includes(t) ? " on" : ""),
            onclick: () => { c.transform = c.transform.includes(t) ? c.transform.filter((x) => x !== t) : [...c.transform, t]; drawConds(); refresh(); } }, t)),
          h("span", { class: "grow" }),
          h("label", { class: "inline" }, h("input", { type: "checkbox", checked: c.negate, onchange: (e) => { c.negate = e.target.checked; refresh(); } }), "Invert (does not match)")));
    }));
  };
  const builderPane = h("div");
  const yamlArea = h("textarea", { class: "mono", spellcheck: "false", oninput: (e) => { m.yaml_text = e.target.value; } });
  const drawMode = () => {
    if (m.mode === "builder") {
      builderPane.replaceChildren(
        h("label", null, "When a request matches",
          h("select", { onchange: (e) => { m.logic = e.target.value; refresh(); } },
            h("option", { value: "and", selected: m.logic === "and" }, "all of these conditions"),
            h("option", { value: "or", selected: m.logic === "or" }, "any of these conditions"))),
        condBox, h("button", { class: "btn small", onclick: () => { m.conditions.push(blank()); drawConds(); refresh(); } }, "Add condition"));
      drawConds(); refresh();
    } else {
      yamlArea.value = m.yaml_text || "";
      builderPane.replaceChildren(h("p", { class: "muted" }, "Full CrowdSec rule syntax. The rule name is set from the ID above."), yamlArea);
    }
  };
  const save = h("button", { class: "btn primary" }, slug ? "Save rule" : "Create rule");
  save.addEventListener("click", async () => {
    err.textContent = "";
    if (!/^[a-z0-9]([a-z0-9-]{0,58}[a-z0-9])?$/.test(m.slug)) { err.textContent = "The ID may use lowercase letters, digits and dashes, and must start and end with a letter or digit."; return; }
    save.disabled = true; save.replaceChildren(h("span", { class: "spin" }), "Checking with CrowdSec");
    try {
      await api("/api/custom/save" + (slug ? "" : "?create=true"), payload());
      toast("Saved. Deploy to make it live."); await refreshStatus(); location.hash = "#/custom";
    } catch (e) { err.textContent = e.message; save.disabled = false; save.textContent = slug ? "Save rule" : "Create rule"; refreshStatus(); }
  });
  const canBuild = !existing || !!existing.builder;
  root.replaceChildren(
    pageHead(slug ? "Edit custom rule" : "Create custom rule", "Saved rules are checked by CrowdSec before they are kept.",
      h("a", { class: "btn ghost", href: "#/custom" }, "Cancel"), save),
    h("div", { class: "grid editor" },
      h("div", { class: "card" },
        h("div", { class: "grid", style: "grid-template-columns:1fr 1fr;gap:12px" },
          h("label", null, "Rule ID", h("input", { value: m.slug, disabled: !!slug, placeholder: "block-admin-path",
            oninput: (e) => { m.slug = e.target.value.trim(); refresh(); } })),
          h("label", null, "Action", h("select", { onchange: (e) => { m.remediation = e.target.value; } },
            ACTIONS.map(([v, l]) => h("option", { value: v, selected: m.remediation === v }, l))))),
        h("label", null, "Description", h("input", { value: m.description, maxlength: 300, placeholder: "What this rule stops",
          oninput: (e) => { m.description = e.target.value; refresh(); } })),
        h("div", { class: "toolbar" }, rangeSeg(m.mode, [["builder", "Form"], ["yaml", "YAML"]], (k) => {
          if (k === "builder" && !canBuild) { toast("This rule uses syntax the form cannot show. Keep editing it as YAML.", true); return; }
          m.mode = k; route_editor();
        })),
        builderPane, err),
      h("div", { class: "card" }, h("h2", null, "Generated rule"), preview,
        h("p", { class: "muted" }, "Log only records the match and lets the request through. Captcha needs a captcha configured on the bouncer."))));
  const route_editor = () => {
    root.querySelectorAll(".seg button").forEach((b) => b.classList.toggle("on", (b.textContent === "Form") === (m.mode === "builder")));
    preview.parentElement.classList.toggle("hidden", m.mode !== "builder");
    drawMode();
  };
  route_editor();
}

// ---------------------------------------------------------------- events
const ef = { q: "", range: "24h" };
function eventDetail(ev) {
  openOverlay(modal("Blocked request", h("div", null, h("div", { class: "kv" },
    h("div", null, "Time"), h("div", null, when(ev.time)),
    h("div", null, "Rule"), h("div", { class: "mono" }, ev.rule),
    h("div", null, "Source"), h("div", { class: "mono" }, ev.ip),
    h("div", null, "Network"), h("div", null, `${ev.country || "-"}  ${ev.as_name || ""} ${ev.as_number ? "(AS" + ev.as_number + ")" : ""}`),
    h("div", null, "Target"), h("div", null, ev.host || "-"),
    h("div", null, "Request"), h("div", { class: "mono" }, `${ev.method || ""} ${ev.uri || "-"}`),
    h("div", null, "User agent"), h("div", { class: "mono" }, ev.user_agent || "-"),
    h("div", null, "Banned"), h("div", null, ev.banned ? "Yes, a ban decision was created" : "No, this request only"),
    h("div", null, "Alert"), h("div", null, "#" + ev.id)),
    h("p", { class: "muted" }, ev.message)),
    [h("button", { class: "btn", onclick: () => { closeOverlay(); ruleDetail(ev.rule); } }, "Open rule")]));
}
async function viewEvents(root) {
  const d = await api("/api/events?range=" + ef.range);
  const body = h("tbody");
  const count = h("span", { class: "muted" });
  const draw = () => {
    const q = ef.q.toLowerCase();
    const rows = d.events.filter((e) => !q || [e.rule, e.ip, e.host, e.uri, e.country, e.as_name, e.user_agent].join(" ").toLowerCase().includes(q));
    count.textContent = `${rows.length} blocked request${rows.length === 1 ? "" : "s"}`;
    body.replaceChildren(...rows.slice(0, 400).map((e) => h("tr", { class: "click", onclick: () => eventDetail(e) },
      h("td", { class: "nowrap muted", title: when(e.time) }, ago(e.time)), h("td", null, short(e.rule)),
      h("td", { class: "mono" }, e.ip), h("td", { class: "muted" }, `${e.country || ""} ${e.as_name || ""}`),
      h("td", null, e.host), h("td", { class: "mono rdesc" }, e.uri),
      h("td", null, e.banned ? h("span", { class: "badge bad" }, "Banned") : h("span", { class: "badge" }, "Blocked")))));
    if (!rows.length) body.append(h("tr", null, h("td", { colspan: 7, class: "empty" }, "No blocked requests match.")));
  };
  root.replaceChildren(
    pageHead("Events", "Requests stopped by a blocking rule. CrowdSec keeps these for a limited time.",
      rangeSeg(ef.range, [["1h", "1 h"], ["24h", "24 h"], ["7d", "7 d"]], (k) => { ef.range = k; route(); })),
    h("div", { class: "toolbar" }, h("input", { type: "search", placeholder: "Filter by rule, address, host, path, country", value: ef.q,
      oninput: (e) => { ef.q = e.target.value; draw(); } }), count),
    h("div", { class: "card table-card" }, h("table", null, h("thead", null, h("tr", null,
      ["When", "Rule", "Source", "Network", "Target", "Path", "Result"].map((t) => h("th", null, t)))), body)));
  draw();
}

// ---------------------------------------------------------------- scenarios
function refreshHubButton() {
  const b = h("button", { class: "btn", title: "Download the current hub index so new items and updates show up" }, "Refresh hub");
  b.addEventListener("click", async () => {
    b.disabled = true; b.replaceChildren(h("span", { class: "spin" }), "Refreshing");
    try { const r = await api("/api/hub/refresh", {}); toast(r.updates ? `Hub refreshed. ${r.updates} installed item${r.updates === 1 ? " has" : "s have"} an update.` : "Hub refreshed. Everything installed is up to date."); }
    catch (e) { toast(e.message, true); }
    route();
  });
  return b;
}
const sf = { q: "", state: "installed", all: false };
async function scenarioDetail(sc) {
  openOverlay(drawer(sc.name, h("div", { class: "muted" }, "Loading")));
  let d;
  try { d = await api("/api/scenarios/detail?name=" + encodeURIComponent(sc.name)); } catch (e) { toast(e.message, true); closeOverlay(); return; }
  openOverlay(drawer(sc.name, h("div", null,
    h("div", { class: "kv" },
      h("div", null, "Description"), h("div", null, sc.description || "-"),
      h("div", null, "State"), h("div", null, !sc.installed ? "Not installed" : sc.simulated ? "Simulation: alerts only, no bans" : "Enforcing"),
      h("div", null, "Source"), h("div", null, sc.local ? "Local file" : "CrowdSec hub" + (sc.version ? ", v" + sc.version : "")),
      h("div", null, "Collections"), h("div", null, sc.collections.join(", ") || "-"),
      h("div", null, "Alerts"), h("div", null, `${fmt(sc.alerts)} recorded by CrowdSec`),
      h("div", null, "Since last start"), h("div", null, `${fmt(sc.events)} matching events, ${fmt(sc.overflows)} triggers`)),
    h("h2", null, "Recent alerts"),
    d.alerts.length ? h("table", null, h("thead", null, h("tr", null, ["When", "Source", "Network", "Events", "Outcome"].map((x) => h("th", null, x)))),
      h("tbody", null, d.alerts.map((a) => h("tr", null,
        h("td", { class: "nowrap muted" }, ago(a.time)), h("td", { class: "mono" }, a.value),
        h("td", { class: "muted" }, `${a.country} ${a.as_name}`), h("td", null, fmt(a.events)),
        h("td", null, a.simulated ? h("span", { class: "badge warn" }, "Simulated") : a.decision ? h("span", { class: "badge bad" }, a.decision) : h("span", { class: "muted" }, "no decision"))))))
      : h("p", { class: "muted" }, sc.installed ? "No alerts recorded for this scenario." : "Install it to start detecting."),
    h("h2", { style: "margin-top:16px" }, "Scenario source"), h("pre", null, d.yaml || "Source not available."))));
}
async function viewScenarios(root) {
  const d = await api("/api/scenarios");
  const body = h("tbody");
  const count = h("span", { class: "muted" });
  const act = async (name, action, btn) => {
    btn.disabled = true;
    try { await changed(api("/api/scenarios/action", { name, action }), `${name}: ${action} done. Deploy to make it live.`); } catch (e) { /* toast shown */ }
    route();
  };
  const draw = () => {
    const q = sf.q.toLowerCase();
    const rows = d.scenarios.filter((x) => (!q || x.name.toLowerCase().includes(q) || x.description.toLowerCase().includes(q))
      && (sf.state === "all" || (sf.state === "installed" && x.installed) || (sf.state === "available" && !x.installed)
        || (sf.state === "simulated" && x.simulated) || (sf.state === "alerts" && x.alerts > 0)));
    count.textContent = `${rows.length} scenario${rows.length === 1 ? "" : "s"}`;
    const shown = sf.all ? rows : rows.slice(0, 100);
    body.replaceChildren(...shown.map((x) => {
      const sw = toggle(x.installed && !x.simulated, async (on, input) => {
        try { await changed(api("/api/scenarios/simulation", { name: x.name, simulated: !on })); x.simulated = !on; draw(); }
        catch (e) { input.checked = !on; }
      }, !x.installed, x.installed ? "On: bans are enforced. Off: simulation, alerts only." : "Install it first");
      const btn = !x.installed ? h("button", { class: "btn small primary", onclick: (e) => { e.stopPropagation(); act(x.name, "install", e.currentTarget); } }, "Install")
        : h("span", null,
          x.update_available ? h("button", { class: "btn small", onclick: (e) => { e.stopPropagation(); act(x.name, "upgrade", e.currentTarget); } }, "Update") : null, " ",
          h("button", { class: "btn small danger", onclick: (e) => { e.stopPropagation(); if (confirm(`Remove scenario ${x.name}?`)) act(x.name, "remove", e.currentTarget); } }, "Remove"));
      return h("tr", { class: "click" + (x.installed && !x.simulated ? "" : " off"), onclick: () => scenarioDetail(x) },
        h("td", null, sw),
        h("td", null, h("div", { class: "rname" }, x.name), h("div", { class: "rdesc", title: x.description }, x.description),
          h("div", { style: "margin-top:3px" },
            x.simulated ? h("span", { class: "badge warn" }, "Simulation") : null,
            x.local ? h("span", { class: "badge accent" }, "Local") : null,
            x.tainted ? h("span", { class: "badge warn" }, "Modified locally") : null,
            x.update_available ? h("span", { class: "badge info" }, "Update available") : null,
            !x.installed ? h("span", { class: "badge" }, "Not installed") : null)),
        h("td", { class: "muted" }, x.collections.map(short).join(", ") || "-"),
        h("td", { class: "right" }, h("b", null, fmt(x.alerts))),
        h("td", { class: "right" }, fmt(x.events)),
        h("td", { class: "right nowrap" }, btn));
    }));
    if (!rows.length) body.append(h("tr", null, h("td", { colspan: 6, class: "empty" }, "No scenario matches these filters.")));
    else if (!sf.all && rows.length > shown.length) body.append(h("tr", null, h("td", { colspan: 6, class: "empty" },
      h("button", { class: "btn small", onclick: () => { sf.all = true; draw(); } }, `Show all ${rows.length}`))));
  };
  root.replaceChildren(
    pageHead("Scenarios", "Detection rules that watch parsed logs and raise alerts. An alert normally ends in a ban.", refreshHubButton()),
    d.simulation_global ? h("div", { class: "notice" }, "Global simulation is on in simulation.yaml: no scenario bans anything except those switched on here.") : null,
    h("div", { class: "toolbar" },
      h("input", { type: "search", placeholder: "Search by name or description", value: sf.q, oninput: (e) => { sf.q = e.target.value; sf.all = false; draw(); } }),
      h("select", { onchange: (e) => { sf.state = e.target.value; sf.all = false; draw(); } },
        [["installed", "Installed"], ["simulated", "In simulation"], ["alerts", "With alerts"], ["available", "Available in the hub"], ["all", "All"]]
          .map(([v, l]) => h("option", { value: v, selected: sf.state === v }, l))),
      count),
    h("div", { class: "card table-card" }, h("table", null, h("thead", null, h("tr", null,
      ["Bans", "Scenario", "Collection", "Alerts", "Events since start", ""].map((x, i) => h("th", { class: i === 3 || i === 4 ? "right" : "" }, x)))), body)),
    h("p", { class: "muted" }, "Switch Bans off to put a scenario in simulation mode: it keeps raising alerts, but nobody is banned. Use it to see what a scenario would do before trusting it, or to quiet one that hits legitimate users. Changes go live when you deploy."));
  draw();
}

// ---------------------------------------------------------------- parsers (read-only)
async function viewParsers(root) {
  const d = await api("/api/parsers");
  const pct = (a, b) => b ? Math.round((100 * a) / b) + "%" : "-";
  const STAGE = { "s00-raw": "1. Raw format", "s01-parse": "2. Service log", "s02-enrich": "3. Enrichment" };
  root.replaceChildren(
    pageHead("Parsers", "How CrowdSec reads your logs. Shown for diagnosis; parsers are installed and removed through their collection."),
    h("div", { class: "card table-card", style: "margin-bottom:14px" }, h("table", null,
      h("thead", null, h("tr", null, ["Log source", "Lines read", "Parsed", "Unparsed", "Whitelisted", "Sent to scenarios"].map((x, i) => h("th", { class: i ? "right" : "" }, x)))),
      h("tbody", null, d.sources.length ? d.sources.map((x) => h("tr", null,
        h("td", { class: "mono" }, x.source), h("td", { class: "right" }, fmt(x.reads)),
        h("td", { class: "right" }, `${fmt(x.parsed)} (${pct(x.parsed, x.reads)})`), h("td", { class: "right" }, fmt(x.unparsed)),
        h("td", { class: "right" }, fmt(x.whitelisted)), h("td", { class: "right" }, fmt(x.poured))))
        : h("tr", null, h("td", { colspan: 6, class: "empty" }, "No log source has delivered lines since CrowdSec started."))))),
    h("p", { class: "muted", style: "margin:-4px 0 18px" }, "Counters start again when CrowdSec restarts. A source with zero lines read is misconfigured or idle. Unparsed lines are normal for services whose parser only matches specific events, such as failed logins."),
    h("div", { class: "card table-card" }, h("table", null,
      h("thead", null, h("tr", null, ["Parser", "Stage", "Collection", "Lines seen", "Parsed", "Unparsed"].map((x, i) => h("th", { class: i > 2 ? "right" : "" }, x)))),
      h("tbody", null, d.parsers.map((x) => h("tr", null,
        h("td", null, h("div", { class: "rname" }, x.name), h("div", { class: "rdesc" }, x.description),
          x.local ? h("span", { class: "badge accent" }, "Local") : null),
        h("td", { class: "muted nowrap" }, STAGE[x.stage] || x.stage || "-"),
        h("td", { class: "muted" }, x.collections.map(short).join(", ") || "-"),
        h("td", { class: "right" }, fmt(x.hits)), h("td", { class: "right" }, fmt(x.parsed)), h("td", { class: "right" }, fmt(x.unparsed))))))));
}

// ---------------------------------------------------------------- bouncers
const BSTATE = { connected: ["ok", "Connected"], idle: ["warn", "Idle"], stale: ["bad", "Stale"], never: ["", "Never connected"], disabled: ["", "Disabled"] };
function showKey(name, key) {
  const box = h("input", { class: "mono", readonly: true, value: key, onclick: (e) => e.target.select() });
  openOverlay(modal("API key for " + name, h("div", null,
    h("p", null, "Put this key in the bouncer's configuration. It is shown only this once: CrowdSec stores a hash, not the key."),
    box),
    [h("button", { class: "btn", onclick: async () => { try { await navigator.clipboard.writeText(key); toast("Copied."); } catch (e) { box.select(); } } }, "Copy"),
      h("button", { class: "btn primary", onclick: closeOverlay }, "Done")]));
}
function bouncerForm(title, intro, name, submitLabel, endpoint) {
  const nameIn = h("input", { value: name || "", disabled: !!name, placeholder: "my-firewall-bouncer" });
  const keyIn = h("input", { class: "mono", type: "password", autocomplete: "off", placeholder: "leave empty to generate a new key" });
  const err = h("div", { class: "error-text" });
  const go = h("button", { class: "btn primary" }, submitLabel);
  go.addEventListener("click", async () => {
    err.textContent = ""; go.disabled = true;
    try {
      const r = await api(endpoint, { name: nameIn.value.trim(), key: keyIn.value.trim() || null });
      closeOverlay(); route();
      if (r.key) showKey(r.name, r.key); else toast(`${r.name} is registered with the key you supplied.`);
    } catch (e) { err.textContent = e.message; go.disabled = false; }
  });
  openOverlay(modal(title, h("div", null, h("p", { class: "muted" }, intro),
    h("label", null, "Name", nameIn), h("label", null, "API key (optional)", keyIn), err),
    [h("button", { class: "btn ghost", onclick: closeOverlay }, "Cancel"), go]));
}
function bouncerDetail(b, children) {
  const rows = [b, ...children];
  openOverlay(drawer(b.name, h("div", null,
    h("div", { class: "kv" },
      h("div", null, "State"), h("div", null, BSTATE[b.state][1]),
      h("div", null, "Type"), h("div", null, b.type || "-"),
      h("div", null, "Version"), h("div", null, b.version || "-"),
      h("div", null, "System"), h("div", null, b.os || "-"),
      h("div", null, "Address"), h("div", { class: "mono" }, b.ip_address || "-"),
      h("div", null, "Authentication"), h("div", null, b.auth_type || "-"),
      h("div", null, "Registered"), h("div", null, b.created_at ? when(b.created_at) : "-"),
      h("div", null, "Last pull"), h("div", null, b.last_pull ? `${when(b.last_pull)} (${ago(b.last_pull)})` : "-")),
    h("h2", null, "Reported by this bouncer"),
    h("p", { class: "muted", style: "margin-top:-6px" }, "Totals from cscli metrics show bouncers. Not every bouncer reports usage."),
    h("table", null, h("thead", null, h("tr", null, ["Entry", "Decision source", "Dropped", "Active decisions"].map((x, i) => h("th", { class: i > 1 ? "right" : "" }, x)))),
      h("tbody", null, rows.flatMap((r) => r.origins.length
        ? r.origins.map((o) => h("tr", null, h("td", { class: "mono" }, r.name), h("td", null, o.origin),
          h("td", { class: "right" }, fmt(o.dropped)), h("td", { class: "right" }, fmt(o.active_decisions))))
        : [h("tr", null, h("td", { class: "mono" }, r.name), h("td", { class: "muted", colspan: 3 }, "nothing reported"))]))))));
}
async function viewBouncers(root) {
  const d = await api("/api/bouncers");
  const tops = d.bouncers.filter((b) => !b.parent);
  const kids = (name) => d.bouncers.filter((b) => b.parent === name);
  const orphans = d.bouncers.filter((b) => b.parent && !tops.some((t) => t.name === b.parent));
  const sum = (b, k) => b[k] + kids(b.name).reduce((a, c) => a + c[k], 0);
  const act = async (promise, okText) => { try { await promise; if (okText) toast(okText); } catch (e) { toast(e.message, true); } route(); };
  const badge = (b) => h("span", { class: "badge " + BSTATE[b.state][0] }, BSTATE[b.state][1]);
  const row = (b, child) => {
    const sw = child ? h("span", { class: "muted" }, "")
      : toggle(b.enabled, (on, input) => {
        input.checked = !on;
        if (on) {
          bouncerForm("Enable " + b.name, "Registers this bouncer again. Paste the key that is already in its configuration to bring it back without touching the bouncer, or leave the field empty to get a new key.", b.name, "Enable", "/api/bouncers/enable");
        } else if (confirm(`Disable ${b.name}?\n\nIts registration is removed, so its API key stops working at once and it no longer receives decisions. To enable it again you need the key from its configuration, or you generate a new one.`)) {
          act(api("/api/bouncers/disable", { name: b.name }), `${b.name} disabled.`);
        }
      });
    const remove = h("button", { class: "btn small danger", onclick: (e) => {
      e.stopPropagation();
      const msg = child ? `Remove the entry ${b.name}? It comes back by itself if a bouncer connects from that address again.`
        : b.enabled ? `Delete ${b.name}? Its key stops working and it disappears from this list.` : `Forget the disabled bouncer ${b.name}?`;
      if (confirm(msg)) act(api("/api/bouncers/delete", { name: b.name }), `${b.name} removed.`);
    } }, child ? "Remove" : "Delete");
    return h("tr", { class: "click" + (b.enabled ? "" : " off"), onclick: () => bouncerDetail(b, child ? [] : kids(b.name)) },
      h("td", null, sw),
      h("td", null, h("div", { class: "rname", style: child ? "padding-left:18px" : "" }, b.name),
        h("div", { class: "rdesc", style: child ? "padding-left:18px" : "" },
          child ? "Created automatically: same key, another address" : [b.type, b.version].filter(Boolean).join(" ") || "-")),
      h("td", null, badge(b)),
      h("td", { class: "mono" }, b.ip_address || "-"),
      h("td", { class: "muted nowrap" }, b.last_pull ? ago(b.last_pull) : "-"),
      h("td", { class: "right" }, fmt(child ? b.processed : sum(b, "processed"))),
      h("td", { class: "right" }, h("b", null, fmt(child ? b.dropped : sum(b, "dropped")))),
      h("td", { class: "right" }, fmt(b.active_decisions)),
      h("td", null, spark(b.spark)),
      h("td", { class: "right" }, remove));
  };
  const prune = h("button", { class: "btn" }, "Remove stale entries");
  prune.addEventListener("click", async () => {
    const days = 7;
    let r;
    try { r = await api("/api/bouncers/prune", { hours: days * 24, apply: false }); } catch (e) { toast(e.message, true); return; }
    if (!r.names.length) { toast(`Nothing to remove: every entry pulled within the last ${days} days.`); return; }
    openOverlay(modal("Remove stale entries", h("div", null,
      h("p", null, `These entries have not pulled decisions for more than ${days} days:`),
      h("ul", { class: "plain" }, r.names.map((n) => h("li", { class: "mono" }, n))),
      h("p", { class: "muted" }, "A removed bouncer that is still in use is rejected until it is registered again.")),
      [h("button", { class: "btn ghost", onclick: closeOverlay }, "Cancel"),
        h("button", { class: "btn danger", onclick: () => { closeOverlay(); act(api("/api/bouncers/prune", { hours: days * 24, apply: true }), `${r.names.length} removed.`); } }, "Remove them")]));
  });
  const active = d.bouncers.filter((b) => b.state === "connected").length;
  const tile = (label, value, sub) => h("div", { class: "card tile" }, h("div", { class: "label" }, label), h("div", { class: "value" }, value), h("div", { class: "sub" }, sub || ""));
  root.replaceChildren(
    pageHead("Bouncers", "The components that enforce CrowdSec's decisions. Changes here apply at once, without a deploy.",
      prune, h("button", { class: "btn primary", onclick: () => bouncerForm("Add bouncer", "Registers a new bouncer and gives you its API key.", "", "Add bouncer", "/api/bouncers/add") }, "Add bouncer")),
    h("div", { class: "grid tiles" },
      tile("Registered", fmt(tops.filter((b) => b.enabled).length), `${d.bouncers.filter((b) => b.parent).length} automatic entries`),
      tile("Connected", fmt(active), "pulled in the last 10 minutes"),
      tile("Disabled", fmt(tops.filter((b) => !b.enabled).length), "kept here, not registered"),
      tile("Requests dropped", fmt(d.bouncers.reduce((a, b) => a + b.dropped, 0)), "as reported by the bouncers")),
    h("div", { class: "card table-card" }, d.bouncers.length
      ? h("table", null, h("thead", null, h("tr", null, ["On", "Bouncer", "State", "Address", "Last pull", "Processed", "Dropped", "Active decisions", "Dropped 24 h", ""]
        .map((x, i) => h("th", { class: i >= 5 && i <= 7 ? "right" : "" }, x)))),
        h("tbody", null, tops.flatMap((b) => [row(b, false), ...kids(b.name).map((k) => row(k, true))]), orphans.map((b) => row(b, true))))
      : h("div", { class: "empty" }, "No bouncer is registered.")),
    h("p", { class: "muted" }, "CrowdSec has no off switch for a bouncer. Disabling removes its registration and keeps the entry here so you can register it again under the same name. Connected means it pulled decisions in the last 10 minutes, Idle within a day, Stale longer ago."));
}

// ---------------------------------------------------------------- configuration
async function viewConfig(root) {
  const d = await api("/api/config");
  root.replaceChildren(
    pageHead("Configuration", "How CrowdSec's WAF is wired, and what this UI writes."),
    h("div", { class: "card", style: "margin-bottom:14px" }, h("h2", null, "This UI's config"),
      h("p", null, d.managed_loaded
        ? h("span", { class: "badge ok" }, "Loaded by CrowdSec")
        : h("span", { class: "badge bad" }, "Not loaded"),
        " ", h("span", { class: "mono" }, d.managed_name)),
      d.managed_loaded ? null : h("p", null, "Add this line under ", h("span", { class: "mono" }, "appsec_configs:"), " in acquis.yaml, after the existing entries, then deploy: ",
        h("span", { class: "mono" }, "- " + d.managed_name)),
      h("p", { class: "muted" }, "Generated file. It holds your disabled rules and action overrides and loads your custom rules. Editing it by hand is pointless: it is rewritten on every change."),
      h("pre", null, d.managed_yaml || "Not written yet. It appears with your first change.")),
    h("div", { class: "card table-card", style: "margin-bottom:14px" },
      h("table", null, h("thead", null, h("tr", null, ["Loaded WAF config", "Source", "Blocking rules", "Detect-only rules", "Default action", "Hooks"].map((t) => h("th", null, t)))),
        h("tbody", null, d.configs.map((c) => h("tr", null,
          h("td", { class: "mono" }, c.name, c.found ? null : h("span", { class: "badge bad", style: "margin-left:6px" }, "File missing")),
          h("td", null, c.local ? "local" : "hub"),
          h("td", { class: "mono" }, c.inband_rules.join(", ") || "-"), h("td", { class: "mono" }, c.outofband_rules.join(", ") || "-"),
          h("td", null, c.default_remediation || "-"), h("td", { class: "muted" }, c.hooks.join(", ") || "-")))))),
    h("div", { class: "card" }, h("h2", null, "Good to know"),
      h("ul", { class: "plain" },
        h("li", null, "The WAF listens on ", h("span", { class: "mono" }, d.listen_addr || "?"), "."),
        h("li", null, "Deploy validates with crowdsec -t, then restarts the CrowdSec container and waits until the WAF answers again. During the restart, about 20 seconds, requests pass unchecked."),
        h("li", null, "A rule is active only if it is installed and a loaded config selects it by name pattern. Installed rules that no config selects show as Not loaded."),
        h("li", null, "Rule sets pinned by compose: ", h("span", { class: "mono" }, d.pinned.join(", ") || "none"), ". CrowdSec reinstalls these at every start, so they cannot be removed here."),
        h("li", null, `Rule hit counters are sampled every ${Math.round(d.snapshot_seconds / 60)} minutes and kept by this UI, so history survives CrowdSec restarts.`))));
}

// ---------------------------------------------------------------- small-screen helpers
function setMenu(open) {
  document.body.classList.toggle("nav-open", open);
  $("#menu-btn").setAttribute("aria-expanded", open ? "true" : "false");
}
$("#menu-btn").addEventListener("click", () => setMenu(!document.body.classList.contains("nav-open")));
$("#scrim").addEventListener("click", () => setMenu(false));
$("#nav").addEventListener("click", () => setMenu(false));
document.addEventListener("keydown", (e) => { if (e.key === "Escape") setMenu(false); });
// On phones each table row is shown as a card, so every cell needs its column title.
function labelTables(root) {
  root.querySelectorAll("table").forEach((table) => {
    const heads = [...table.querySelectorAll("thead th")].map((th) => th.textContent.trim());
    table.querySelectorAll("tbody tr").forEach((tr) => {
      [...tr.children].forEach((td, i) => {
        if (td.hasAttribute("colspan")) return;
        if (td.querySelector(".rname")) td.classList.add("main-cell");
        else if (heads[i] && td.getAttribute("data-label") !== heads[i]) td.setAttribute("data-label", heads[i]);
      });
    });
  });
}
for (const id of ["#view", "#overlay"]) {
  new MutationObserver(() => labelTables($(id))).observe($(id), { childList: true, subtree: true });
}

// ---------------------------------------------------------------- router
async function route() {
  const [path, query] = (location.hash.slice(2) || "overview").split("?");
  const parts = path.split("/");
  const params = new URLSearchParams(query || "");
  const view = parts[0];
  document.querySelectorAll("#nav a").forEach((a) => a.classList.toggle("active", a.dataset.view === view));
  const current = document.querySelector("#nav a.active");
  $("#page-title").textContent = [serverName(), current ? current.textContent : ""].filter(Boolean).join(" / ");
  setMenu(false);
  const root = $("#view");
  if (!root.children.length) root.replaceChildren(h("div", { class: "empty" }, "Loading"));
  try {
    if (view === "sets") await viewSets(root);
    else if (view === "rules") await viewRules(root, params);
    else if (view === "custom" && parts[1] === "new") await viewCustomEdit(root, null);
    else if (view === "custom" && parts[1] === "edit") await viewCustomEdit(root, parts[2]);
    else if (view === "custom") await viewCustom(root);
    else if (view === "events") await viewEvents(root);
    else if (view === "scenarios") await viewScenarios(root);
    else if (view === "parsers") await viewParsers(root);
    else if (view === "bouncers") await viewBouncers(root);
    else if (view === "config") await viewConfig(root);
    else await viewOverview(root);
  } catch (e) {
    if (e.message !== "Signed out") root.replaceChildren(h("div", { class: "card" }, h("h2", null, "Could not load this page"), h("p", { class: "error-text" }, e.message)));
  }
}
window.addEventListener("hashchange", route);
async function boot() {
  try { await api("/api/me"); } catch (e) { return; }
  $("#login").classList.add("hidden");
  $("#shell").classList.remove("hidden");
  await loadServers();
  META = await api("/api/meta");
  await refreshStatus();
  await route();
}
setInterval(() => { if (!$("#shell").classList.contains("hidden")) refreshStatus(); }, 30000);
boot();
