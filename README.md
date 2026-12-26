# CrowdSec WAF UI

A web interface for managing the [CrowdSec](https://www.crowdsec.net/) WAF (the AppSec
component) and its bouncers: the things you would otherwise do with `cscli` and by editing YAML
in the CrowdSec config folder.

## How this relates to CrowdSec Web UI

[CrowdSec Web UI](https://github.com/TheDuffman85/crowdsec-web-ui) is the better dashboard for
looking at CrowdSec: alerts, decisions, runtime metrics and notifications. If you want to see
what is going on, use that project.

It works through the CrowdSec API, and the API cannot change configuration. This project fills
that gap. It ties into the `cscli` command line and the config files of the CrowdSec container,
so it can do what an API client cannot: install and remove rule collections, switch individual
WAF rules on and off, change what a rule does, write custom rules, and register or remove
bouncers. The two run well side by side.

## Features

- **Rule sets:** install, update and remove AppSec collections from the CrowdSec hub.
- **Rules:** search every rule, switch it off, or change its action (block, captcha, log only).
- **Custom rules:** a form with live YAML preview, or raw YAML. CrowdSec validates each rule
  before it is saved.
- **Log collections:** install, update and remove the parser and scenario collections for your
  services, with search across the hub.
- **Scenarios:** see which ones raise alerts, install or remove individual ones, and switch a
  scenario to simulation mode (alerts only, no bans).
- **Parsers:** a read-only view of what each log source delivers and how much of it is parsed.
- **Bouncers:** list them with state and reported statistics, add, disable, enable and delete
  them, and clean up stale entries.
- **Statistics:** requests inspected and blocked, hits per rule over time, top rules, targets
  and sources, and the blocked requests themselves.
- **Safe changes:** WAF changes are saved first and applied on Deploy, after `crowdsec -t` has
  accepted the whole configuration.

## Requirements

- CrowdSec running in a Docker container, with the AppSec component configured.
- Its config folder (`/etc/crowdsec` in the container) bind-mounted from the host.
- Access to the Docker socket on the same host.

## Install

    git clone https://github.com/yurividal/Crowdsec-WAF-UI.git && cd Crowdsec-WAF-UI
    cp .env.example .env && chmod 600 .env    # fill in the values
    docker compose up -d --build

Then add the config this UI manages as the **last** entry of `appsec_configs` in your AppSec
acquisition (usually `acquis.yaml` or a file in `acquis.d/`), and restart CrowdSec:

    appsec_configs:
      - crowdsecurity/appsec-default
      - custom/waf-ui

If your acquisition uses the single `appsec_config:` key, change it to the `appsec_configs:`
list. Until the entry is there the UI shows a notice, and rule switches have no effect.

Open the address from `WAFUI_BIND` and sign in.

## Settings

| Variable | Default | Meaning |
| :--- | :--- | :--- |
| `WAFUI_USERNAME` | `admin` | Login name |
| `WAFUI_PASSWORD` | none, required | Login password |
| `CROWDSEC_CONFIG_PATH` | none, required | Host folder mounted at `/etc/crowdsec` in CrowdSec |
| `CROWDSEC_CONTAINER` | `crowdsec` | Name of the CrowdSec container |
| `WAFUI_UID` | `1000` | Owner of the config folder |
| `DOCKER_GID` | none, required | Group of `/var/run/docker.sock` |
| `WAFUI_BIND` | `127.0.0.1:8080` | Address and port to publish on |
| `WAFUI_API_TOKEN` | empty (disabled) | Token for the read-only `/api/summary` endpoint |
| `WAFUI_SERVER_NAME` | `This server` | Name of this server in the switcher |
| `WAFUI_PEER_TOKEN` | empty (disabled) | Lets another instance of this UI manage this server |
| `WAFUI_REMOTES` | empty | JSON list of remote instances to manage |

## Several servers

One UI can manage CrowdSec on other servers too. Run this UI next to each CrowdSec, then:

1. On every remote server, set `WAFUI_PEER_TOKEN` to a long random string (`openssl rand -hex 24`).
2. On the main server, list the remotes in `WAFUI_REMOTES`, on one line:

       WAFUI_REMOTES='[{"id":"edge","name":"Edge","url":"http://10.0.0.5:8080","token":"its peer token"}]'

3. Recreate both containers. A server switcher appears above the menu.

The browser only talks to the main server, which forwards requests and keeps the tokens to itself. Each server
keeps its own rules, pending changes and deploys. A peer token gives full access and travels with every request:
use HTTPS or a private network such as a VPN between the servers.

## Dashboard widget

Set `WAFUI_API_TOKEN` to enable `GET /api/summary`, a read-only endpoint with flat status
figures. The token is accepted only there, as an `X-API-Token` header or a bearer token.

    {"status": "running", "waf_requests": 51234, "waf_blocked": 420, "blocked_24h": 37,
     "rules_active": 244, "rules_disabled": 1, "custom_rules": 2,
     "bouncers_connected": 3, "bouncers_total": 3, "bouncers": "3/3", "pending_changes": 0}

`status` is `running`, `degraded` (container up, `cscli` not answering) or `down`. The `waf_*`
counters restart from zero when CrowdSec restarts.

Example for [Homepage](https://gethomepage.dev/) with its `customapi` widget:

    - CrowdSec WAF:
        href: https://waf.example.com
        icon: crowdsec
        widget:
          type: customapi
          url: http://waf-ui-host:8080/api/summary
          refreshInterval: 60000
          headers:
            X-API-Token: your-token
          mappings:
            - field: status
              label: CrowdSec
              remap:
                - value: running
                  to: Running
                - value: degraded
                  to: Starting
                - any: true
                  to: Down
            - field: blocked_24h
              label: Blocked 24h
              format: number
            - field: rules_active
              label: Active rules
              format: number
            - field: bouncers
              label: Bouncers

## How it works

- Commands run inside the CrowdSec container through the Docker API (`cscli`, `crowdsec -t`).
- Rule switches and action overrides are written to one generated file,
  `appsec-configs/waf-ui-managed.yaml` (named `custom/waf-ui`), using the documented `on_load`
  hooks `RemoveInBandRuleByName`, `RemoveOutBandRuleByName` and `SetRemediationByName`.
- Custom rules are written to `appsec-rules/wafui-<id>.yaml`.
- No other file in the CrowdSec config is changed.
- Deploy runs `crowdsec -t`, restarts the CrowdSec container and waits until the WAF answers.
  The restart takes a few seconds, and what happens to requests in that time depends on how
  your bouncer is set to behave when the WAF is unreachable.
- Hit counters are sampled every 5 minutes into `data/history.db`, so history survives
  CrowdSec restarts.

## Bouncers

CrowdSec has no off switch for a bouncer. Disabling one here removes its registration, so its
API key stops working at once, and keeps the entry in the UI. Enabling registers it again
under the same name: paste the key that is already in the bouncer's configuration to bring it
back untouched, or leave the key empty to get a new one. CrowdSec stores only a hash of each
key, so the UI cannot restore a key by itself.

Bouncer changes apply at once and need no deploy.

## Security

- The container holds the Docker socket, which is equivalent to root on the host. Run it only
  on hosts where that is acceptable.
- Do not publish it to the internet. Bind it to localhost or a private address, and put it
  behind a reverse proxy with TLS if you reach it over a network.
- There is one account, set through the environment. Sessions are signed cookies, and failed
  logins are rate limited.

## Limits

- Docker only. A CrowdSec installed as a system package is not supported.
- AppSec configs you wrote by hand are shown but not edited.
- Collections listed in the `COLLECTIONS` variable of the CrowdSec container cannot be removed
  here, because CrowdSec reinstalls them at every start.

## License

MIT. Not affiliated with CrowdSec or with CrowdSec Web UI.
