# infra-TAK custom module — packaging guide for coding agents

> Hand this file to your coding agent (Claude Code, Cursor, Copilot, …) when you build a module
> that will be installed through **infra-TAK → Marketplace → Custom modules**. It is the contract
> between your repository and infra-TAK (manifest version 1). Follow every **must**; the
> checklist at the end is what to verify before you tell the human the module is ready.

## 1. What infra-TAK does with your repository

1. The operator enters the repo URL, a branch or tag, and a GitHub token. infra-TAK asks GitHub
   which **commit** that is, reads `infratak-module.json` at that commit, and shows the operator
   the commit and everything below. Nothing runs yet.
2. The operator confirms. infra-TAK downloads **exactly that commit** and packs it with
   `git archive` (no `.git`, no credentials: your code never sees the token).
3. As root, infra-TAK makes the user `infratak-mod-<id>` (system, no login shell, only its own
   group) and the folder `/opt/infratak-mod-<id>/` with `src/` and `data/` (both yours, mode 700).
4. Your code is unpacked into `src/` **as your user**, and your install script runs **as your
   user** from `src/`, in a sandbox (below). It is killed after 30 minutes.
5. infra-TAK writes `/etc/systemd/system/infratak-mod-<id>.service` from your manifest, starts
   it, and checks it listens on `127.0.0.1:<port>` only. A service that listens on any other
   address, or on another TCP port, is stopped.
6. infra-TAK publishes `https://<subdomain>.<domain>` through Caddy, behind a login, to
   `127.0.0.1:<port>`.

**Update** = the same with a newer commit the operator confirmed: stop, unpack into a fresh
`src/` (the old one is kept as `src.prev` and put back if your install script fails), install,
rewrite the unit, start. `data/` is kept. **Remove** deletes the unit, the route, the whole
folder and the user. There is no uninstall script: everything you made is inside your folder.

## 2. The sandbox (install script and service)

- You run as `infratak-mod-<id>`, **never root**. `sudo`, setuid programs and capabilities do not
  work (`NoNewPrivileges`, empty capability set).
- The file system is read-only except **your own folder**. `/opt` is empty apart from
  `/opt/infratak-mod-<id>`. `/home`, `/root`, Caddy's, the console's and certificate folders
  are not there. `/tmp` is private.
- **No system packages** (`apt`, `dnf`, `pip install --user` into the system): you cannot, and
  version 1 does not allow it. Bring your own files: a Python venv built from the system
  `python3`, a Node.js tree, static binaries. Use only what a plain Ubuntu 22.04 / Rocky 9 has
  (`bash`, `python3`, `tar`, `curl`), and check for it.
- The internet is open (pip, npm, release files during install). Pin versions and check
  checksums. The cloud metadata addresses (`169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`,
  Azure's `168.63.129.16`, Alibaba's `100.100.100.200`) are always blocked. The
  private network (`10/8`, `172.16/12`, `192.168/16`, `100.64/10`, `fc00::/7`) is blocked unless
  you set `"network": {"private_lan": true}`; the operator sees that before install, so ask only
  if the module really talks to devices on the LAN. DNS works either way.
- This server's `127.0.0.1` is reachable (other services listen there). Do not connect to
  anything you were not set up for: the operator installs you as trusted code.
- Environment: `HOME=/opt/infratak-mod-<id>/data`, `INFRATAK_MODULE_DATA` (same),
  `INFRATAK_MODULE_ID`; the service also gets `INFRATAK_MODULE_HOST=127.0.0.1` and
  `INFRATAK_MODULE_PORT`.
- The service listens on its one TCP port only, on **127.0.0.1** (not `0.0.0.0`, not `::`).
  infra-TAK checks this after every install and update and stops a service that listens anywhere
  else. Where systemd supports it, `bind()` to any other port also fails.

## 3. `infratak-module.json` (required, at the top of the repo)

```json
{
  "manifest_version": 1,
  "id": "demo-board",
  "name": "Demo board",
  "description": "One line on what it does",
  "install": "install.sh",
  "install_args": ["--quiet"],
  "service": {
    "exec": ["venv/bin/python", "server.py", "--host", "127.0.0.1", "--port", "{port}"],
    "env": {"LOG_LEVEL": "info"}
  },
  "port": 8790,
  "route": {"subdomain": "demo-board"}
}
```

| Field | Rule |
|---|---|
| `manifest_version` | must be `1` |
| `id` | must: 1–19 characters, `a-z 0-9 -`, starting with a letter or digit. Names the user, the folder, the unit and the log. Never change it: a new id is a new module |
| `name`, `description` | text, at most 80 and 300 characters |
| `install` | path inside the repo (no `/` at the start, no `..`), default `install.sh`; run with `bash` |
| `install_args` | list of plain words: letters, digits and `@+=:,./_-` |
| `service.exec` | list of words: first a program **inside `src/`** (relative path, e.g. `venv/bin/python` or `bin/server`), then plain words. `{port}` is replaced with `port` |
| `service.env` | optional, at most 30 names: `A-Z 0-9 _`, not `HOME`, `PATH`, `USER`, `LOGNAME`, `SHELL`, and not starting with `INFRATAK_`, `LD_` or `SYSTEMD_`. Values are plain words (`{port}` allowed) |
| `port` | number from 1025 to 65535, not one this server already uses (infra-TAK checks) |
| `route.subdomain` | one DNS label, default the `id`. Not a name an infra-TAK service uses (`infratak`, `tak`, `takserver`, `nodered`, `map`, …) |
| `network.private_lan` | optional, `true` or `false` (default). `true` lets the module reach the private LAN ranges; the operator sees it before install |

Any other field is refused. There is **no** field for packages, unit text, Caddy text, a
folder or an uninstall script.

## 4. Repository layout

```
<repo>/
  infratak-module.json     must
  install.sh               must: builds what the service needs inside src/
  README.md                should: what it does, how to run it by hand, the version
  VERSION                  should: one line; echo it from install.sh
  …your code…
```

## 5. `install.sh`

- `#!/bin/bash` and `set -euo pipefail`. It runs from `src/` (the repo), as your user.
- **Idempotent**: it runs on every install and update, into a fresh `src/`. Keep state in
  `$INFRATAK_MODULE_DATA`, never in `src/`.
- Build into `src/` (e.g. `python3 -m venv venv && venv/bin/pip install -r requirements.txt`).
- Print what it does; exit non-zero on failure (the operator sees the log, and the previous
  version is put back).
- Never ask a question (there is no terminal), never call `sudo`, never write outside your folder.

## 6. The service

- Listen on `127.0.0.1:$INFRATAK_MODULE_PORT` (or the `{port}` argument). Plain HTTP: Caddy does
  TLS and the login.
- Stay in the foreground (systemd runs it; `Restart=on-failure`). Log to stdout/stderr: it goes
  to `/var/log/infratak-mod-<id>.log`.
- Users reach it at `https://<subdomain>.<domain>/` after a login (Caddy basic_auth, user
  `admin`). Serve from `/` (no path prefix).
- What Caddy removes before a request reaches you: `X-Authentik-*` and `X-Infratak-Proxy-Auth`
  headers, the `Authorization` header (the login's own; you never see it, so do not build your
  own auth on it), and the Authentik and console cookies (`authentik_*`,
  `__Host-infratak_session`, `infratak_session`). Your own cookies arrive as set, a plain
  `session` (Flask's) included.
- A `Domain=` attribute on a cookie you set is removed: your cookies stay on your own host.
  Use host-only cookies.

## 7. Checklist

- [ ] `infratak-module.json` has `manifest_version: 1`, an `id` of at most 19 characters, `service.exec`, `port`, `route`.
- [ ] `install.sh` runs as a normal user with no `sudo`, no `apt`/`dnf`, and writes only inside the repo folder and `$INFRATAK_MODULE_DATA`.
- [ ] Running `install.sh` twice in a row works.
- [ ] The service listens on `127.0.0.1` only, on the manifest's port.
- [ ] `network.private_lan` is set only if the module needs the LAN, and nothing reads `169.254.169.254`.
- [ ] No secret is in the repository; tokens the module needs are set by the operator after install, inside `data/`.
- [ ] README says what the module does and which commit/version is current.
