---
id: reset-console-password
title: I forgot or want to change the console password
audience: admin
reviewed: false
modules: []
keywords: [password, console, reset, change, forgot, 5001, login]
phrasings:
  - how do i change the console password
  - i forgot the console password
  - reset the infra-tak password
  - change my login password for port 5001
  - what is the console password
  - how long must the console password be
checks: []
source: templates/help.html (Console password and Reset console password cards)
---
## What you see
You need to change the console password, or you do not remember it.

## Why
The console stores only a hash of the password, so it cannot show the password to you. The same password is used on the backdoor address and for Uninstall all services.

## Fix
1. While you are signed in, open **Help** in the left menu.
2. Open the card **Reset console password**.
3. Enter your current password.
4. Enter a new password of at least 12 characters, two times.
5. Press **Reset password**. The console restarts, and the page tells you when it is back.

## Still broken?
If you cannot sign in at all, the Reset card does not work. The Console password card on the Help page points to the command-line steps for a full lockout.
