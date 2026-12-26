---
id: certificate-expiring
title: A certificate expired or will expire soon
audience: admin
reviewed: false
modules: []
keywords: [certificate, cert, expire, expired, ssl, tls, https, warning, caddy]
phrasings:
  - my certificate expired
  - the browser says the certificate is not valid
  - how many days are left on my certificate
  - https warning on my server
  - ssl certificate problem
  - clients cannot connect because of the certificate
checks: [cert-expiry]
source: templates/caddy.html (Cert line); app.py _diag_section_connectivity
---
## What you see
A browser or a TAK client warns that a certificate is expired or not valid.

## Why
The certificates on the box have an end date. The web certificate is renewed by Caddy. A renewal can fail if the domain no longer points at the box or port 80 or 443 is closed.

## Fix
1. Open **Caddy SSL** in the left menu.
2. Read the **Cert** line under the status. It shows the days left.
3. Run the check on this page to see the days left for each certificate.

## Still broken?
If a certificate shows as expired, open **Help** and run **Diagnostics**. Email the report to support.
