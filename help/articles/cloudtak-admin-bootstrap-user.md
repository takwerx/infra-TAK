---
id: cloudtak-admin-bootstrap-user
title: I cannot see the Admin section in CloudTAK
audience: admin
reviewed: false
modules: [cloudtak]
keywords: [cloudtak, admin, section, webadmin, menu, settings]
phrasings:
  - i cant get to the admin section in cloudtak
  - cloudtak admin panel is missing
  - no admin menu in cloudtak
  - cloudtak does not show server settings
  - which user is the cloudtak admin
  - cloudtak webadmin login
checks: [cloudtak-admin-user]
source: app.py _get_webadmin_defaults (CloudTAK bootstrap user)
---
## What you see
You sign in to CloudTAK and the Admin section is not in the menu.

## Why
Only the CloudTAK admin account sees the Admin section. On a box set up by infra-TAK, that account is the `webadmin` user. Other accounts see the normal map and menus only.

## Fix
1. Sign out of CloudTAK.
2. Sign in again with the user name `webadmin`.
3. If you do not know the password: open **TAK Server** in the left menu. Find the line "8446 login: webadmin" and press the show-password button.

## Still broken?
Use the check on this page and give the user name you signed in with. If the check says that name is the admin account and the section is still missing, report an issue. Do not post passwords in the issue.
