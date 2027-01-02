---
id: disk-almost-full
title: The server disk is almost full
audience: admin
reviewed: false
modules: []
keywords: [disk, full, space, storage, no space left, out of space, docker]
phrasings:
  - no space left on device
  - the disk is full
  - how much disk space is left
  - services fail because the disk is full
  - the server is out of storage
  - docker is using too much space
  - how do i free up space on the server
  - updates fail because there is no free space
  - df shows the disk is 100 percent used
checks: [disk-full]
source: app.py _diag_section_box (disk lines)
---
## What you see
Services stop or fail to update, and messages mention "no space left".

## Why
A full disk stops containers and updates. The console does not delete files by itself.

## Fix
1. Run the check on this page to see how full the main disk and the Docker disk are.
2. Open **Help** and run **Diagnostics**. The report lists what uses the space.
3. Email the report to support. Support tells you what is safe to remove.

## Still broken?
If the check says the disk is not full, the cause is something else. Report an issue.
