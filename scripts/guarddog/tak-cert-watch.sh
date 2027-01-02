#!/bin/bash
# ops #2276: maintenance mode. The operator set an end time in the console (epoch seconds in
# /var/lib/takguard/maintenance). Change nothing until it passes. Same rules as gd_maintenance in the lib.
_gd_mt="$(head -c 12 /var/lib/takguard/maintenance 2>/dev/null | tr -cd '0-9')"
[ -n "$_gd_mt" ] && [ "${#_gd_mt}" -le 10 ] && [ "$(date +%s)" -lt "$_gd_mt" ] 2>/dev/null && [ "$_gd_mt" -le $(( $(date +%s) + 262800 )) ] && exit 0
# v10.0.1: container-aware via _gd-tak-lib.sh. The LE JKS lives at the same
# /opt/tak/certs/files path in both modes (bind-mounted), but a container box
# has no host keytool — gd_keytool runs it inside the takserver container.
# Native behaviour is byte-identical. (The cert-renewal timer is named
# takserver-cert-renewal.timer in BOTH modes, so the alert body is correct.)
source /opt/tak-guarddog/_gd-tak-lib.sh 2>/dev/null || true
type gd_stack_restore_standdown >/dev/null 2>&1 && gd_stack_restore_standdown tak-cert-watch && exit 0

SERVER_IDENTIFIER=$(cat /opt/tak-guarddog/server_identifier 2>/dev/null || echo "$(hostname)")
ALERT_SENT_FILE="/var/lib/takguard/cert_alert_sent"
CERT_PASS="CERT_PASS_PLACEHOLDER"

# ops #1530: the keystore password reaches keytool through the environment
# (-storepass:env; docker exec -e NAME for a TAK Server in Docker), never the command
# line, which every local account can read in `ps`. Kept in this file, not in
# _gd-tak-lib.sh, so a new watch script never depends on a newer library.
_kt_pass() {
  if type gd_is_container >/dev/null 2>&1 && gd_is_container; then
    GD_STOREPASS="$CERT_PASS" docker exec -e GD_STOREPASS "$GD_TAK_CONTAINER" keytool "$@" -storepass:env GD_STOREPASS 2>/dev/null
  else
    GD_STOREPASS="$CERT_PASS" keytool "$@" -storepass:env GD_STOREPASS 2>/dev/null
  fi
}

JKS="/opt/tak/certs/files/takserver-le.jks"
if [ -f "$JKS" ]; then
  TEMP_CERT="$(mktemp /tmp/gd-certwatch.XXXXXX)"
  # install_le_cert_on_8446() creates the LE JKS with alias = TAK hostname (e.g. takserver.example.com),
  # not the literal string "takserver". Wrong alias => empty export => bogus DAYS_LEFT and false alert emails.
  ALIAS=$(_kt_pass -list -keystore "$JKS" | awk -F', ' '/PrivateKeyEntry/ {print $1; exit}')
  if [ -z "$ALIAS" ]; then
    ALIAS="takserver"
  fi
  _kt_pass -exportcert -keystore "$JKS" -alias "$ALIAS" -rfc > "$TEMP_CERT" 2>/dev/null

  if [ -s "$TEMP_CERT" ] && openssl x509 -in "$TEMP_CERT" -noout -enddate >/dev/null 2>&1; then
    EXPIRY_DATE=$(openssl x509 -enddate -noout -in "$TEMP_CERT" | cut -d= -f2)
    EXPIRY_EPOCH=$(date -d "$EXPIRY_DATE" +%s 2>/dev/null || date -j -f "%b %d %T %Y %Z" "$EXPIRY_DATE" +%s 2>/dev/null)
    NOW_EPOCH=$(date +%s)
    DAYS_LEFT=$(( (EXPIRY_EPOCH - NOW_EPOCH) / 86400 ))

    rm -f "$TEMP_CERT"

    if [ "$DAYS_LEFT" -le 25 ]; then
      if [ ! -f "$ALERT_SENT_FILE" ] || [ "$(find $ALERT_SENT_FILE -mtime +7 2>/dev/null)" ]; then
        touch "$ALERT_SENT_FILE"
        
        TS="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
        
        SUBJ="TAK Server Certificate Expiring on $SERVER_IDENTIFIER"
        BODY="TAK Server Let's Encrypt certificate will expire soon.

Server: $SERVER_IDENTIFIER
Time (UTC): $TS
Days Remaining: $DAYS_LEFT
Expires: $EXPIRY_DATE

Action Required:
1. Verify auto-renewal is working:
   systemctl status takserver-cert-renewal.timer

2. Manual renewal if needed:
   sudo systemctl start takserver-cert-renewal.service

If renewal fails, clients will be unable to connect after expiration.
"

        echo -e "$BODY" | /opt/tak-guarddog/send-alert-email.sh "$SUBJ" "ALERT_EMAIL_PLACEHOLDER"
        if [ -f /opt/tak-guarddog/sms_send.sh ]; then
          TMPF="$(mktemp /tmp/gd-sms.XXXXXX)"
          printf '%s' "$BODY" > "$TMPF"
          /opt/tak-guarddog/sms_send.sh "$SUBJ" "$TMPF" 2>/dev/null || true
          rm -f "$TMPF"
        fi
      fi
    else
      rm -f "$ALERT_SENT_FILE"
    fi
  else
    rm -f "$TEMP_CERT"
  fi
fi

# --- v10.1.68: a renewal that is FAILING is a pre-outage, not a warning -------
# Everything above watches the certificate's EXPIRY DATE, and only when the keystore
# exists. Two states therefore went completely unreported, and together they cost a
# box two days of silence followed by a total outage:
#
#   1. The keystore is MISSING. `if [ -f "$JKS" ]` skips the whole block, so the one
#      state in which TAK's API cannot start at all was the one state nobody was told
#      about. (A pre-v10.1.67 renewal script deleted the live keystore before a
#      keytool import that then failed, leaving exactly this.)
#   2. The renewal SERVICE is failing. The certificate stays valid for weeks, so the
#      expiry check stays quiet while renewal has actually been broken for days. The
#      damage only appears at the next restart, when TAK cannot load a keystore it can
#      no longer rebuild.
#
# Both are reported here with their own rate limits, and deliberately worded as
# "this becomes an outage later" rather than "a certificate expires later".

_CERT_MISSING_FLAG="/var/lib/takguard/cert_keystore_missing_alert"
_RENEWAL_FAIL_FLAG="/var/lib/takguard/cert_renewal_failed_alert"

if [ ! -f "$JKS" ] && [ -f /opt/tak/CoreConfig.xml ] && grep -q "takserver-le.jks" /opt/tak/CoreConfig.xml 2>/dev/null; then
  if [ ! -f "$_CERT_MISSING_FLAG" ] || [ "$(find "$_CERT_MISSING_FLAG" -mmin +360 2>/dev/null)" ]; then
    touch "$_CERT_MISSING_FLAG"
    SUBJ="TAK Server keystore MISSING on $SERVER_IDENTIFIER"
    BODY="TAK Server's Let's Encrypt keystore is missing.

Server: $SERVER_IDENTIFIER
Time (UTC): $(date -u +%Y-%m-%dT%H:%M:%SZ)
Missing file: $JKS

CoreConfig references this keystore for the 8446 connector, so TAK Server's API
cannot start without it. If TAK is still serving, it is running on a copy loaded
into memory before the file disappeared -- it will fail to start at the next
restart or reboot.

infra-TAK v10.1.67 and later rebuild this automatically at console startup. If you
are on an older release, update from the console; that is the fix."
    echo -e "$BODY" | /opt/tak-guarddog/send-alert-email.sh "$SUBJ" "ALERT_EMAIL_PLACEHOLDER"
  fi
else
  rm -f "$_CERT_MISSING_FLAG"
fi

if systemctl list-unit-files takserver-cert-renewal.service >/dev/null 2>&1; then
  _RENEW_RESULT=$(systemctl show takserver-cert-renewal.service -p Result --value 2>/dev/null)
  if [ -n "$_RENEW_RESULT" ] && [ "$_RENEW_RESULT" != "success" ]; then
    if [ ! -f "$_RENEWAL_FAIL_FLAG" ] || [ "$(find "$_RENEWAL_FAIL_FLAG" -mmin +1440 2>/dev/null)" ]; then
      touch "$_RENEWAL_FAIL_FLAG"
      SUBJ="TAK Server certificate renewal is FAILING on $SERVER_IDENTIFIER"
      BODY="The TAK Server certificate renewal job is failing.

Server: $SERVER_IDENTIFIER
Time (UTC): $(date -u +%Y-%m-%dT%H:%M:%SZ)
Last result: $_RENEW_RESULT

The certificate itself may still be valid, so nothing is broken yet. That is why
this is worth acting on now: a failing renewal is an outage that has not happened
yet, and it typically surfaces at the next restart rather than at expiry.

Check what it is failing on:
  systemctl status takserver-cert-renewal.service
  journalctl -u takserver-cert-renewal.service -n 50"
      echo -e "$BODY" | /opt/tak-guarddog/send-alert-email.sh "$SUBJ" "ALERT_EMAIL_PLACEHOLDER"
    fi
  else
    rm -f "$_RENEWAL_FAIL_FLAG"
  fi
fi

# --- ops #2170: does ATAK trust the chain that 8446 serves? ---------------------
# ATAK 5.6 to 5.9 checks the 8446 enrollment certificate only against its own bundled
# root list, never the Android store. A chain that ends at a root outside that list
# makes every new QR enrollment fail before the phone sends a request (CORAZ, 2026-12-10:
# a DigiCert chain moved to "DigiCert TLS RSA4096 Root G5"). This covers custom AND
# Let's Encrypt mode, and a certificate put in by hand: it reads the keystore TAK serves.
#
# One alert per chain: the flag file holds the sha256 of the chain that was reported, so
# the daily run stays quiet until the chain changes. No repair and no TAK restart here:
# this is a timer script. The repair is infra-TAK's job (custom mode, at console update).
#
# The roots below are the 5 public roots of ATAK 5.9.0.4. They are a copy of
# data/atak-roots/ in the infra-TAK repo: tests/test_atak_root_gate.py fails when the
# two differ. They live in this file because Guard Dog installs only whole scripts.
_ATAK_FLAG="/var/lib/takguard/atak_chain_alert"

_atak_verify() {
  # $1 roots file, $2 leaf, $3 other certificates (may be empty)
  # Debian/Ubuntu openssl reads the system store (/etc/ssl/certs) even with -CAfile, so a
  # DigiCert G5 chain would pass there: switch the system store off. OpenSSL 3 and 4 know
  # -no-CApath -no-CAstore; older openssl and LibreSSL may know fewer options, so try the
  # shorter sets when openssl answers with its usage text. -partial_chain: ATAK also trusts
  # one intermediate as an anchor; LibreSSL has no -partial_chain.
  local _out _off _part
  for _off in "-no-CApath -no-CAstore" "-no-CApath" ""; do
    for _part in "-partial_chain" ""; do
      if [ -s "$3" ]; then
        # shellcheck disable=SC2086
        _out=$(openssl verify -CAfile "$1" $_off $_part -untrusted "$3" "$2" 2>&1)
      else
        # shellcheck disable=SC2086
        _out=$(openssl verify -CAfile "$1" $_off $_part "$2" 2>&1)
      fi
      case "$_out" in
        *sage:*|*nknown\ option*|*nrecognized\ option*|*nvalid\ option*) ;;
        *) printf '%s' "$_out"; return 0 ;;
      esac
    done
  done
  printf '%s' "$_out"
}

if [ -f "$JKS" ] && command -v openssl >/dev/null 2>&1; then
  _AC_DIR="$(mktemp -d /tmp/gd-atakchain.XXXXXX)"
  cat > "$_AC_DIR/roots.pem" <<'ATAK_ROOTS_EOF'
-----BEGIN CERTIFICATE-----
MIIDrzCCApegAwIBAgIQCDvgVpBCRrGhdWrJWZHHSjANBgkqhkiG9w0BAQUFADBh
MQswCQYDVQQGEwJVUzEVMBMGA1UEChMMRGlnaUNlcnQgSW5jMRkwFwYDVQQLExB3
d3cuZGlnaWNlcnQuY29tMSAwHgYDVQQDExdEaWdpQ2VydCBHbG9iYWwgUm9vdCBD
QTAeFw0wNjExMTAwMDAwMDBaFw0zMTExMTAwMDAwMDBaMGExCzAJBgNVBAYTAlVT
MRUwEwYDVQQKEwxEaWdpQ2VydCBJbmMxGTAXBgNVBAsTEHd3dy5kaWdpY2VydC5j
b20xIDAeBgNVBAMTF0RpZ2lDZXJ0IEdsb2JhbCBSb290IENBMIIBIjANBgkqhkiG
9w0BAQEFAAOCAQ8AMIIBCgKCAQEA4jvhEXLeqKTTo1eqUKKPC3eQyaKl7hLOllsB
CSDMAZOnTjC3U/dDxGkAV53ijSLdhwZAAIEJzs4bg7/fzTtxRuLWZscFs3YnFo97
nh6Vfe63SKMI2tavegw5BmV/Sl0fvBf4q77uKNd0f3p4mVmFaG5cIzJLv07A6Fpt
43C/dxC//AH2hdmoRBBYMql1GNXRor5H4idq9Joz+EkIYIvUX7Q6hL+hqkpMfT7P
T19sdl6gSzeRntwi5m3OFBqOasv+zbMUZBfHWymeMr/y7vrTC0LUq7dBMtoM1O/4
gdW7jVg/tRvoSSiicNoxBN33shbyTApOB6jtSj1etX+jkMOvJwIDAQABo2MwYTAO
BgNVHQ8BAf8EBAMCAYYwDwYDVR0TAQH/BAUwAwEB/zAdBgNVHQ4EFgQUA95QNVbR
TLtm8KPiGxvDl7I90VUwHwYDVR0jBBgwFoAUA95QNVbRTLtm8KPiGxvDl7I90VUw
DQYJKoZIhvcNAQEFBQADggEBAMucN6pIExIK+t1EnE9SsPTfrgT1eXkIoyQY/Esr
hMAtudXH/vTBH1jLuG2cenTnmCmrEbXjcKChzUyImZOMkXDiqw8cvpOp/2PV5Adg
06O/nVsJ8dWO41P0jmP6P6fbtGbfYmbW0W5BjfIttep3Sp+dWOIrWcBAI+0tKIJF
PnlUkiaY4IBIqDfv8NZ5YBberOgOzW6sRBc4L0na4UU+Krk2U886UAb3LujEV0ls
YSEY1QSteDwsOoBrp+uvFRTp2InBuThs4pFsiv9kuXclVzDAGySj4dzp30d8tbQk
CAUw7C29C79Fv1C5qfPrmAESrciIxpg0X40KPMbp1ZWVbd4=
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIDjjCCAnagAwIBAgIQAzrx5qcRqaC7KGSxHQn65TANBgkqhkiG9w0BAQsFADBh
MQswCQYDVQQGEwJVUzEVMBMGA1UEChMMRGlnaUNlcnQgSW5jMRkwFwYDVQQLExB3
d3cuZGlnaWNlcnQuY29tMSAwHgYDVQQDExdEaWdpQ2VydCBHbG9iYWwgUm9vdCBH
MjAeFw0xMzA4MDExMjAwMDBaFw0zODAxMTUxMjAwMDBaMGExCzAJBgNVBAYTAlVT
MRUwEwYDVQQKEwxEaWdpQ2VydCBJbmMxGTAXBgNVBAsTEHd3dy5kaWdpY2VydC5j
b20xIDAeBgNVBAMTF0RpZ2lDZXJ0IEdsb2JhbCBSb290IEcyMIIBIjANBgkqhkiG
9w0BAQEFAAOCAQ8AMIIBCgKCAQEAuzfNNNx7a8myaJCtSnX/RrohCgiN9RlUyfuI
2/Ou8jqJkTx65qsGGmvPrC3oXgkkRLpimn7Wo6h+4FR1IAWsULecYxpsMNzaHxmx
1x7e/dfgy5SDN67sH0NO3Xss0r0upS/kqbitOtSZpLYl6ZtrAGCSYP9PIUkY92eQ
q2EGnI/yuum06ZIya7XzV+hdG82MHauVBJVJ8zUtluNJbd134/tJS7SsVQepj5Wz
tCO7TG1F8PapspUwtP1MVYwnSlcUfIKdzXOS0xZKBgyMUNGPHgm+F6HmIcr9g+UQ
vIOlCsRnKPZzFBQ9RnbDhxSJITRNrw9FDKZJobq7nMWxM4MphQIDAQABo0IwQDAP
BgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBhjAdBgNVHQ4EFgQUTiJUIBiV
5uNu5g/6+rkS7QYXjzkwDQYJKoZIhvcNAQELBQADggEBAGBnKJRvDkhj6zHd6mcY
1Yl9PMWLSn/pvtsrF9+wX3N3KjITOYFnQoQj8kVnNeyIv/iPsGEMNKSuIEyExtv4
NeF22d+mQrvHRAiGfzZ0JFrabA0UWTW98kndth/Jsw1HKj2ZL7tcu7XUIOGZX1NG
Fdtom/DzMNU+MeKNhJ7jitralj41E6Vf8PlwUHBHQRFXGU7Aj64GxJUTFy8bJZ91
8rGOmaFvE7FBcf6IKshPECBV1/MUReXgRPTqh5Uykw7+U0b6LJ3/iyK5S9kJRaTe
pLiaWN0bfVKfjllDiIGknibVb63dDcY3fe0Dkhvld1927jyNxF1WW6LZZm6zNTfl
MrY=
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIDxTCCAq2gAwIBAgIQAqxcJmoLQJuPC3nyrkYldzANBgkqhkiG9w0BAQUFADBs
MQswCQYDVQQGEwJVUzEVMBMGA1UEChMMRGlnaUNlcnQgSW5jMRkwFwYDVQQLExB3
d3cuZGlnaWNlcnQuY29tMSswKQYDVQQDEyJEaWdpQ2VydCBIaWdoIEFzc3VyYW5j
ZSBFViBSb290IENBMB4XDTA2MTExMDAwMDAwMFoXDTMxMTExMDAwMDAwMFowbDEL
MAkGA1UEBhMCVVMxFTATBgNVBAoTDERpZ2lDZXJ0IEluYzEZMBcGA1UECxMQd3d3
LmRpZ2ljZXJ0LmNvbTErMCkGA1UEAxMiRGlnaUNlcnQgSGlnaCBBc3N1cmFuY2Ug
RVYgUm9vdCBDQTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAMbM5XPm
+9S75S0tMqbf5YE/yc0lSbZxKsPVlDRnogocsF9ppkCxxLeyj9CYpKlBWTrT3JTW
PNt0OKRKzE0lgvdKpVMSOO7zSW1xkX5jtqumX8OkhPhPYlG++MXs2ziS4wblCJEM
xChBVfvLWokVfnHoNb9Ncgk9vjo4UFt3MRuNs8ckRZqnrG0AFFoEt7oT61EKmEFB
Ik5lYYeBQVCmeVyJ3hlKV9Uu5l0cUyx+mM0aBhakaHPQNAQTXKFx01p8VdteZOE3
hzBWBOURtCmAEvF5OYiiAhF8J2a3iLd48soKqDirCmTCv2ZdlYTBoSUeh10aUAsg
EsxBu24LUTi4S8sCAwEAAaNjMGEwDgYDVR0PAQH/BAQDAgGGMA8GA1UdEwEB/wQF
MAMBAf8wHQYDVR0OBBYEFLE+w2kD+L9HAdSYJhoIAu9jZCvDMB8GA1UdIwQYMBaA
FLE+w2kD+L9HAdSYJhoIAu9jZCvDMA0GCSqGSIb3DQEBBQUAA4IBAQAcGgaX3Nec
nzyIZgYIVyHbIUf4KmeqvxgydkAQV8GK83rZEWWONfqe/EW1ntlMMUu4kehDLI6z
eM7b41N5cdblIZQB2lWHmiRk9opmzN6cN82oNLFpmyPInngiK3BD41VHMWEZ71jF
hS9OMPagMRYjyOfiZRYzy78aG6A9+MpeizGLYAiJLQwGXFK3xPkKmNEVX58Svnw2
Yzi9RKR/5CYrCsSXaQ3pjOLAEFe4yHYSkVXySGnYvCoCWw9E1CAx2/S6cCZdkGCe
vEsXCS+0yx5DaMkHJ8HSXPfqIbloEpw8nL+e/IBcm2PN7EeqJSdnoDfzAIJ9VNep
+OkuE6N36B9K
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIFPDCCBCSgAwIBAgIQAWePH++IIlXYsKcOa3uyIDANBgkqhkiG9w0BAQsFADBh
MQswCQYDVQQGEwJVUzEVMBMGA1UEChMMRGlnaUNlcnQgSW5jMRkwFwYDVQQLExB3
d3cuZGlnaWNlcnQuY29tMSAwHgYDVQQDExdEaWdpQ2VydCBHbG9iYWwgUm9vdCBH
MjAeFw0yMDA3MDIxMjQyNTBaFw0zMDA3MDIxMjQyNTBaMEQxCzAJBgNVBAYTAlVT
MRUwEwYDVQQKEwxEaWdpQ2VydCBJbmMxHjAcBgNVBAMTFURpZ2lDZXJ0IEVWIFJT
QSBDQSBHMjCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAK0eZsx/neTr
f4MXJz0R2fJTIDfN8AwUAu7hy4gI0vp7O8LAAHx2h3bbf8wl+pGMSxaJK9ffDDCD
63FqqFBqE9eTmo3RkgQhlu55a04LsXRLcK6crkBOO0djdonybmhrfGrtBqYvbRat
xenkv0Sg4frhRl4wYh4dnW0LOVRGhbt1G5Q19zm9CqMlq7LlUdAE+6d3a5++ppfG
cnWLmbEVEcLHPAnbl+/iKauQpQlU1Mi+wEBnjE5tK8Q778naXnF+DsedQJ7NEi+b
QoonTHEz9ryeEcUHuQTv7nApa/zCqes5lXn1pMs4LZJ3SVgbkTLj+RbBov/uiwTX
tkBEWawvZH8CAwEAAaOCAgswggIHMB0GA1UdDgQWBBRqTlC/mGidW3sgddRZAXlI
ZpIyBjAfBgNVHSMEGDAWgBROIlQgGJXm427mD/r6uRLtBhePOTAOBgNVHQ8BAf8E
BAMCAYYwHQYDVR0lBBYwFAYIKwYBBQUHAwEGCCsGAQUFBwMCMBIGA1UdEwEB/wQI
MAYBAf8CAQAwNAYIKwYBBQUHAQEEKDAmMCQGCCsGAQUFBzABhhhodHRwOi8vb2Nz
cC5kaWdpY2VydC5jb20wewYDVR0fBHQwcjA3oDWgM4YxaHR0cDovL2NybDMuZGln
aWNlcnQuY29tL0RpZ2lDZXJ0R2xvYmFsUm9vdEcyLmNybDA3oDWgM4YxaHR0cDov
L2NybDQuZGlnaWNlcnQuY29tL0RpZ2lDZXJ0R2xvYmFsUm9vdEcyLmNybDCBzgYD
VR0gBIHGMIHDMIHABgRVHSAAMIG3MCgGCCsGAQUFBwIBFhxodHRwczovL3d3dy5k
aWdpY2VydC5jb20vQ1BTMIGKBggrBgEFBQcCAjB+DHxBbnkgdXNlIG9mIHRoaXMg
Q2VydGlmaWNhdGUgY29uc3RpdHV0ZXMgYWNjZXB0YW5jZSBvZiB0aGUgUmVseWlu
ZyBQYXJ0eSBBZ3JlZW1lbnQgbG9jYXRlZCBhdCBodHRwczovL3d3dy5kaWdpY2Vy
dC5jb20vcnBhLXVhMA0GCSqGSIb3DQEBCwUAA4IBAQBSMgrCdY2+O9spnYNvwHiG
+9lCJbyELR0UsoLwpzGpSdkHD7pVDDFJm3//B8Es+17T1o5Hat+HRDsvRr7d3MEy
o9iXkkxLhKEgApA2Ft2eZfPrTolc95PwSWnn3FZ8BhdGO4brTA4+zkPSKoMXi/X+
WLBNN29Z/nbCS7H/qLGt7gViEvTIdU8x+H4l/XigZMUDaVmJ+B5d7cwSK7yOoQdf
oIBGmA5Mp4LhMzo52rf//kXPfE3wYIZVHqVuxxlnTkFYmffCX9/Lon7SWaGdg6Rc
k4RHhHLWtmz2lTZ5CEo2ljDsGzCFGJP7oT4q6Q8oFC38irvdKIJ95cUxYzj4tnOI
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIFazCCA1OgAwIBAgIRAIIQz7DSQONZRGPgu2OCiwAwDQYJKoZIhvcNAQELBQAw
TzELMAkGA1UEBhMCVVMxKTAnBgNVBAoTIEludGVybmV0IFNlY3VyaXR5IFJlc2Vh
cmNoIEdyb3VwMRUwEwYDVQQDEwxJU1JHIFJvb3QgWDEwHhcNMTUwNjA0MTEwNDM4
WhcNMzUwNjA0MTEwNDM4WjBPMQswCQYDVQQGEwJVUzEpMCcGA1UEChMgSW50ZXJu
ZXQgU2VjdXJpdHkgUmVzZWFyY2ggR3JvdXAxFTATBgNVBAMTDElTUkcgUm9vdCBY
MTCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIBAK3oJHP0FDfzm54rVygc
h77ct984kIxuPOZXoHj3dcKi/vVqbvYATyjb3miGbESTtrFj/RQSa78f0uoxmyF+
0TM8ukj13Xnfs7j/EvEhmkvBioZxaUpmZmyPfjxwv60pIgbz5MDmgK7iS4+3mX6U
A5/TR5d8mUgjU+g4rk8Kb4Mu0UlXjIB0ttov0DiNewNwIRt18jA8+o+u3dpjq+sW
T8KOEUt+zwvo/7V3LvSye0rgTBIlDHCNAymg4VMk7BPZ7hm/ELNKjD+Jo2FR3qyH
B5T0Y3HsLuJvW5iB4YlcNHlsdu87kGJ55tukmi8mxdAQ4Q7e2RCOFvu396j3x+UC
B5iPNgiV5+I3lg02dZ77DnKxHZu8A/lJBdiB3QW0KtZB6awBdpUKD9jf1b0SHzUv
KBds0pjBqAlkd25HN7rOrFleaJ1/ctaJxQZBKT5ZPt0m9STJEadao0xAH0ahmbWn
OlFuhjuefXKnEgV4We0+UXgVCwOPjdAvBbI+e0ocS3MFEvzG6uBQE3xDk3SzynTn
jh8BCNAw1FtxNrQHusEwMFxIt4I7mKZ9YIqioymCzLq9gwQbooMDQaHWBfEbwrbw
qHyGO0aoSCqI3Haadr8faqU9GY/rOPNk3sgrDQoo//fb4hVC1CLQJ13hef4Y53CI
rU7m2Ys6xt0nUW7/vGT1M0NPAgMBAAGjQjBAMA4GA1UdDwEB/wQEAwIBBjAPBgNV
HRMBAf8EBTADAQH/MB0GA1UdDgQWBBR5tFnme7bl5AFzgAiIyBpY9umbbjANBgkq
hkiG9w0BAQsFAAOCAgEAVR9YqbyyqFDQDLHYGmkgJykIrGF1XIpu+ILlaS/V9lZL
ubhzEFnTIZd+50xx+7LSYK05qAvqFyFWhfFQDlnrzuBZ6brJFe+GnY+EgPbk6ZGQ
3BebYhtF8GaV0nxvwuo77x/Py9auJ/GpsMiu/X1+mvoiBOv/2X/qkSsisRcOj/KK
NFtY2PwByVS5uCbMiogziUwthDyC3+6WVwW6LLv3xLfHTjuCvjHIInNzktHCgKQ5
ORAzI4JMPJ+GslWYHb4phowim57iaztXOoJwTdwJx4nLCgdNbOhdjsnvzqvHu7Ur
TkXWStAmzOVyyghqpZXjFaH3pO3JLF+l+/+sKAIuvtd7u+Nxe5AW0wdeRlN8NwdC
jNPElpzVmbUq4JUagEiuTDkHzsxHpFKVK7q4+63SM1N95R1NbdWhscdCb+ZAJzVc
oyi3B43njTOQ5yOf+1CceWxG1bQVs5ZufpsMljq4Ui0/1lvh+wjChP4kqKOJ2qxq
4RgqsahDYVvTH9w7jXbyLeiNdd8XM2w9U/t7y0Ff/9yi0GE44Za4rF2LN9d11TPA
mRGunUHBcnWEvgJBQl9nJEiU0Zsnvgc/ubhPgXRR4Xq37Z0j4r7g1SgEEzwxA57d
emyPxgcYxn/eR44/KJ4EBs+lVDR3veyJm+kXQ99b21/+jh5Xos1AnX5iItreGCc=
-----END CERTIFICATE-----
ATAK_ROOTS_EOF
  # $ALIAS is set above: this block runs under the same [ -f "$JKS" ] test.
  _kt_pass -list -keystore "$JKS" -alias "$ALIAS" -rfc > "$_AC_DIR/all.txt" 2>/dev/null
  # Split the listing into cert-1.pem (leaf), cert-2.pem ... in chain order.
  awk -v d="$_AC_DIR" '
    /-----BEGIN CERTIFICATE-----/ { n++; f = d "/cert-" n ".pem"; inb = 1 }
    inb { print > f }
    /-----END CERTIFICATE-----/ { inb = 0; close(f) }' "$_AC_DIR/all.txt"
  if [ -s "$_AC_DIR/cert-1.pem" ] && openssl x509 -in "$_AC_DIR/cert-1.pem" -noout >/dev/null 2>&1; then
    _AC_N=$(ls "$_AC_DIR"/cert-*.pem 2>/dev/null | wc -l | tr -d ' ')
    : > "$_AC_DIR/rest.pem"
    _AC_I=2
    while [ "$_AC_I" -le "$_AC_N" ]; do
      cat "$_AC_DIR/cert-$_AC_I.pem" >> "$_AC_DIR/rest.pem"
      _AC_I=$((_AC_I + 1))
    done
    _AC_FP=$(cat "$_AC_DIR"/cert-*.pem | openssl dgst -sha256 | awk '{print $NF}')
    _AC_OUT=$(_atak_verify "$_AC_DIR/roots.pem" "$_AC_DIR/cert-1.pem" "$_AC_DIR/rest.pem")
    if printf '%s' "$_AC_OUT" | grep -Eq 'error (2|18|19|20|21) at'; then
      # The chain ends at a root ATAK does not include.
      if [ "$(cat "$_ATAK_FLAG" 2>/dev/null)" != "$_AC_FP" ]; then
        printf '%s\n' "$_AC_FP" > "$_ATAK_FLAG"
        _AC_TOP=$(openssl x509 -in "$_AC_DIR/cert-$_AC_N.pem" -noout -issuer 2>/dev/null | sed 's/^issuer= *//')
        SUBJ="New ATAK enrollments will fail on 8446 ($SERVER_IDENTIFIER)"
        BODY="New ATAK enrollments will fail on port 8446: the certificate chain ends at a
root that ATAK does not trust.

Server: $SERVER_IDENTIFIER
Time (UTC): $(date -u +%Y-%m-%dT%H:%M:%SZ)
Chain ends at: $_AC_TOP
Chain length: $_AC_N

ATAK 5.6 to 5.9 checks this certificate only against its own list of roots (the Android
trust store is not used). Phones that already enrolled keep working on 8089. A new QR
enrollment stops before the phone sends a request: the phone says the server identity
could not be verified.

Fix:
1. Custom certificate: ask your CA for a chain that ends at DigiCert Global Root CA,
   DigiCert Global Root G2, DigiCert High Assurance EV Root CA or ISRG Root X1, then
   upload it again on the Caddy page. A DigiCert chain that ends at DigiCert TLS RSA4096
   Root G5 is repaired by infra-TAK 10.4.15 or later when the console updates.
2. Let's Encrypt: check which chain Caddy serves. It must end at ISRG Root X1.
3. Check the result: sudo /opt/tak-guarddog/tak-cert-watch.sh

This alert is sent once for each chain."
        echo -e "$BODY" | /opt/tak-guarddog/send-alert-email.sh "$SUBJ" "ALERT_EMAIL_PLACEHOLDER"
        if [ -f /opt/tak-guarddog/sms_send.sh ]; then
          _AC_TMPF="$(mktemp /tmp/gd-sms.XXXXXX)"
          printf '%s' "$BODY" > "$_AC_TMPF"
          /opt/tak-guarddog/sms_send.sh "$SUBJ" "$_AC_TMPF" 2>/dev/null || true
          rm -f "$_AC_TMPF"
        fi
      fi
    elif printf '%s' "$_AC_OUT" | grep -q ': OK$' && ! printf '%s' "$_AC_OUT" | grep -q 'error'; then
      rm -f "$_ATAK_FLAG"
    fi
    # Any other result (expired, openssl gave no verdict): say nothing here. Expiry has its
    # own alert above, and a silent no-verdict must not raise a false alarm.
  fi
  rm -rf "$_AC_DIR"
fi
