---
id: ip-banned-by-fail2ban
title: I cannot connect to the console or a service (blocked IP address)
audience: admin
reviewed: false
modules: [fail2ban]
keywords: [fail2ban, banned, blocked, locked, connection, refused, timeout, unban]
phrasings:
  - i am blocked from the console
  - connection times out after wrong passwords
  - my ip address is banned
  - fail2ban blocked me
  - i cannot reach the console after failed logins
  - how do i unban an ip address
checks: [f2b-banned]
source: templates/fail2ban.html (Banned IPs list and Unban button)
---
## What you see
The page or app stops answering from one place, but the server is fine from another place. This often follows several wrong passwords.

## Why
Fail2ban blocks an IP address after repeated failed sign-ins. A block on the recidive jail covers every port, including the console on port 5001. The block lasts until it expires or you unban the address.

## Fix
1. Sign in to the console from another network, or from an address that is not blocked.
2. Open **Fail2ban** in the left menu.
3. Find the address in the list "Banned IPs — click Unban to release".
4. Press **Unban**.

## Still broken?
Run the check on this page with your IP address. If the check says the address is not blocked, the cause is something else. Report an issue.
