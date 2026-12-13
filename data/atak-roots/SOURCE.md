# ATAK public root list (data for the 8446 root-trust gate)

Source: `atak.apk` of ATAK-CIV **5.9.0.4**, path `assets/certs/` (list in `cert_catalog.json`).
Read on 2026-12-13 (ops #2170). The list is the same in ATAK-CIV 5.6.0.23, 5.7.0.14, 5.8.0.10 and 5.9.0.4.

ATAK 5.6 to 5.9 checks the 8446 enrollment certificate only against this list. It does not use the
Android system store. takkernel `CertificateManagerBase.java` loads the list into `publicTrustManager`.

## Files in this folder (the 5 entries with `isPublic=true`)

| APK file | APK form | sha256 of the APK file | File here | sha256 of the certificate (DER, the pin) |
|---|---|---|---|---|
| `DigiCertGlobalRootCA.crt` | DER (converted to PEM) | `4348a0e9444c78cb265e058d5e8944b4d84f9662bd26db257f8934a443c70161` | `digicert-global-root-ca.pem` | `4348a0e9444c78cb265e058d5e8944b4d84f9662bd26db257f8934a443c70161` |
| `DigiCertGlobalRootG2.crt` | DER (converted to PEM) | `cb3ccbb76031e5e0138f8dd39a23f9de47ffc35e43c1144cea27d46a5ab1cb5f` | `digicert-global-root-g2.pem` | `cb3ccbb76031e5e0138f8dd39a23f9de47ffc35e43c1144cea27d46a5ab1cb5f` |
| `DigiCertHighAssuranceEVRootCA.crt` | PEM (copied as is) | `d98f681c3a7dce812b90bf7c68046827f3bf5607357f1e4918c5dc813b359bf1` | `digicert-high-assurance-ev-root-ca.pem` | `7431e5f4c3c1ce4690774f0b61e05440883ba9a01ed00ba6abd7806ed3b118cf` |
| `DigiCertEVRSACAG2.crt` | DER (converted to PEM) | `9588ef74199e45acefcccfc0c47010e9f2a37a1dd44c61a4e1c6b334da5af614` | `digicert-ev-rsa-ca-g2.pem` | `9588ef74199e45acefcccfc0c47010e9f2a37a1dd44c61a4e1c6b334da5af614` |
| `isrgrootx1.crt` | PEM (copied as is) | `22b557a27055b33606b6559f37703928d3e4ad79f110b407d04986e1843543d1` | `isrg-root-x1.pem` | `96bcec06264976f37460779acf28c5a7cfe8a3c0aae11a8ffcee05c0bddf08c6` |

`index.json` holds the pin for each file. The loader (`atak_trust.py`) refuses a file whose
certificate sha256 differs from its pin, and a file that holds more or less than one certificate.

`digicert-ev-rsa-ca-g2.pem` is an intermediate, not a root. ATAK trusts it as an anchor, so the
check uses `openssl verify -partial_chain` (the same rule as Java's PKIX trust anchors).

## Left out on purpose

The 6 DoD entries (`DODIDSWCA-38`, `DoDRootCA3`, `DoDRootCA5`, `DoDRootCA6`, `DODSWCA-54`,
`DODSWCA-61`) have `isPublic=false`. No infra-TAK customer uses a DoD-issued 8446 certificate.
Add them if one ever does.

## How to refresh

1. Extract `assets/certs/` from the newest ATAK-CIV APK. Read only that path.
2. Compare `cert_catalog.json` with this list. Add or remove files, convert DER to PEM, and update `index.json`.
3. Update this file and run `tests/test_atak_root_gate.py`.
