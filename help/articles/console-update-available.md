---
id: console-update-available
title: How do I update the console to the newest version?
audience: admin
reviewed: false
modules: []
keywords: [update, upgrade, version, newest, release, behind, outdated, update now]
phrasings:
  - how do i update infra-tak to the newest version
  - there is a new version of the console
  - am i on the latest version
  - where is the update button
  - my console is out of date
  - how do i upgrade the platform
checks: [version-behind]
source: templates/console.html (Update Now)
---
## What you see
You want to know if the console is current, or you want to update it.

## Why
The console compares its version with the newest release on its update channel. A banner on the Console page appears when a newer release exists.

## Fix
1. Open **Console** in the left menu.
2. Find the update banner at the top of the page.
3. Press **Update Now**. The update runs in the background and the page follows its progress.

## Still broken?
If there is no banner, run the check on this page. If the update fails, open **Help** and run **Diagnostics**, then email the report to support.
