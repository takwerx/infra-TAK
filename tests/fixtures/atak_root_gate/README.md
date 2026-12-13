Public certificates only (no keys), read from the TLS handshake on 2026-12-13.

- `g5-public-leaf-intermediate.pem`: `www.digicert.com` leaf + "DigiCert G5 TLS RSA4096 SHA384 2021 CA1".
  Same shape as the CORAZ chain (leaf + G5 intermediate, root left out).
- `g2-public-leaf-intermediate.pem`: `www.tesla.com` leaf + "GeoTrust TLS RSA CA G1". Ends at DigiCert Global Root G2.

The leaves expire, so the tests verify at a fixed time (`FIXTURE_TIME` in the test).
