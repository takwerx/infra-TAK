---
id: module-stopped
title: A module shows Stopped or is not working
audience: admin
reviewed: false
modules: []
keywords: [module, stopped, down, container, not running, offline, crashed]
phrasings:
  - a service is down
  - module shows stopped
  - the container is not running
  - authentik is stopped
  - caddy is installed but not running
  - one of my modules stopped working
  - the portal is unavailable
  - the api is not answering
  - a module keeps restarting
  - 502 bad gateway from a module
checks: [module-down, guarddog-red]
source: templates/authentik.html and templates/caddy.html status lines
---
## What you see
The module page shows **Stopped**, or the status line says the containers are not running.

## Why
The module is installed, but its containers or service are not running. A restart by Guard Dog, an update in progress, or a full disk can cause this.

## Fix
1. Open the module from the left menu and read its status line and any last-action message in red.
2. Wait five minutes if an update just ran. Guard Dog restarts modules by itself.
3. Run the check on this page to see which modules are not running.

## Still broken?
Open **Help** and run **Diagnostics**. Email the report to support. Do not attach it to a public issue.
