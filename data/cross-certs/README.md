# Cross-signed certificates for the ATAK gate

A cross certificate lets a chain that ends at a root ATAK does not know reach a root that ATAK does know.
`atak_trust.py` appends one only when the chain fails without it and verifies with it.
The loader refuses a file whose certificate sha256 differs from the pin in `index.json`.

| File | Subject | Signed by | Valid to | sha256 of the certificate (DER, the pin) |
|---|---|---|---|---|
| `digicert-tls-rsa4096-root-g5__by__digicert-global-root-ca.pem` | DigiCert TLS RSA4096 Root G5 | DigiCert Global Root CA | 2031-11-09 | `a4bcda32d49cdf05f0cdd085e73c3a2e67880bd48579fed4df5940df76a076d7` |

Source: the CCADB list "PublicAllIntermediateCertsWithPEMCSV" (parent "DigiCert Global Root CA"),
read on 2026-12-13. The sha256 matches the value in PLAN-v10.4.15-atak-root-trust-gate.md.
CORAZ used the same certificate for its hand fix on 2026-12-13.

CI (`tests/test_atak_root_gate.py`) fails when a cross certificate expires within 365 days.
