#!/bin/bash
# ops #2276: maintenance mode. The operator set an end time in the console (epoch seconds in
# /var/lib/takguard/maintenance). Change nothing until it passes. Same rules as gd_maintenance in the lib.
_gd_mt="$(head -c 12 /var/lib/takguard/maintenance 2>/dev/null | tr -cd '0-9')"
[ -n "$_gd_mt" ] && [ "${#_gd_mt}" -le 10 ] && [ "$(date +%s)" -lt "$_gd_mt" ] 2>/dev/null && [ "$_gd_mt" -le $(( $(date +%s) + 262800 )) ] && exit 0
# Guard Dog TAK Server JVM Monitor (v10.1.63 W4)
#
# Reads the JVM the TAK Server API process is ACTUALLY running on and alerts when it
# is not Java 17.
#
# Why this exists — field report, Tom Endress, 2026-09-09, three-day outage. He installed
# openjdk-21-jre-headless for an unrelated tool. update-alternatives was in auto mode, so
# JDK 21 won /usr/bin/java on priority. TAK kept running on its already-loaded JVM 17, and
# the box stayed perfectly healthy for FIVE DAYS. Then a routine reboot restarted TAK, it
# came up on 21, and every QR enrollment began failing:
#
#   POST /Marti/api/tls/signClient/v2 -> HTTP 500
#   java.lang.NoSuchMethodError: 'void sun.security.x509.X509CertInfo.set(String, Object)'
#
# TAK 5.7 reaches into JDK-internal sun.security.x509; JDK 21 dropped that generic setter.
# NOTHING ELSE in TAK touches that code path — 8089, federation, existing clients, CloudTAK
# and the whole map keep working. So no monitor fires, no service is down, and the only
# symptom is that NEW enrollments die: the one thing an admin does not exercise daily. Tom
# ran three days before a user called.
#
# This is the check that would have caught it on day one instead of day three.
#
# We read /proc/<pid>/exe, NOT `java -version`: the process may have been started with a
# different JVM than the one on today's PATH, and the running one is the only one that
# matters (memory tak57-jdk21-breaks-enrollment).
source /opt/tak-guarddog/_gd-tak-lib.sh 2>/dev/null || true
type gd_stack_restore_standdown >/dev/null 2>&1 && gd_stack_restore_standdown tak-jvm-watch && exit 0
type gd_tak_managed_externally >/dev/null 2>&1 && gd_tak_managed_externally tak-jvm-watch && exit 0

SERVER_IDENTIFIER=$(cat /opt/tak-guarddog/server_identifier 2>/dev/null || echo "$(hostname)")
STATE_DIR="/var/lib/takguard"
ALERT_SENT_FILE="$STATE_DIR/jvm_alert_sent"
STATUS_FILE="$STATE_DIR/jvm_status"
mkdir -p "$STATE_DIR" 2>/dev/null

# Container TAK carries its own JVM inside the image — the host's alternatives cannot
# move it, so there is nothing to watch and a false alert would be worse than silence.
if gd_is_container 2>/dev/null; then
  echo "container=1" > "$STATUS_FILE" 2>/dev/null
  exit 0
fi

# The API process is the one that signs enrollment certs, and it is identified by its OWN
# JVM flag. Do NOT match on 'takserver-api': TAK's launcher is a shell script, so that
# pattern resolves to /usr/bin/dash rather than the JVM (measured on test6 and test12,
# 2026-09-10). Reading `dash -version` finds no "17" and would have emailed a WRONG-JVM
# alert from every healthy box in the fleet. No loose fallback for the same reason —
# matching the wrong process is worse than reporting unknown.
PIDS=$(pgrep -f -- '-Dspring.profiles.active=api' 2>/dev/null)
if [ -z "$PIDS" ]; then
  # TAK is not running — that is the process monitor's job to alert on, not ours.
  echo "running=0" > "$STATUS_FILE" 2>/dev/null
  exit 0
fi

# Take the first PID that is actually a java launcher, never just `head -1`. pgrep skips
# only ITSELF: when the console runs this same pgrep at the same moment, that pgrep is
# listed too (its argv carries the pattern), and once the PID counter has wrapped it sorts
# AHEAD of the TAK JVM. `head -1` then picked it, /proc/PID/exe was /usr/bin/pgrep — root-
# owned, under /usr/bin, so it passed every gate below — and `pgrep -version` emailed a
# WRONG-JVM alert from a healthy box (TryTAK, 2026-10-23: "Reported as: /usr/bin/pgrep:
# invalid option -- 'e'"). The console's _trusted_java_exe() always refused non-java names.
PID=""
JVM_EXE=""
for _p in $PIDS; do
  _e=$(readlink -f "/proc/$_p/exe" 2>/dev/null)
  # Gone already (the other pgrep), or an unreadable /proc entry — not our JVM.
  [ -n "$_e" ] && [ -f "$_e" ] || continue
  [ "${_e##*/}" = "java" ] || continue
  PID=$_p
  JVM_EXE=$_e
  break
done
if [ -z "$PID" ]; then
  # Nothing in the list is a java launcher we can read — report unknown rather than
  # guessing. An unknown must never become a false "wrong JVM" alert.
  echo "unknown=1" > "$STATUS_FILE" 2>/dev/null
  exit 0
fi

# We found the PID with `pgrep -f`, which matches on ARGV, and argv is attacker-chosen:
# any local user can run `exec -a takserver-api /tmp/evil`. This script runs as ROOT from
# systemd, so executing that binary to read its version would be a local privilege
# escalation introduced by the check itself. Run it only if it is a root-owned, non-
# group/world-writable file under a system prefix. Anything else is UNKNOWN, never an
# alert — a false red here pages someone about an outage that is not happening.
case "$JVM_EXE" in
  /usr/lib/jvm/*|/usr/lib64/jvm/*|/usr/local/lib/jvm/*|/usr/bin/*|/usr/local/bin/*|/opt/*) ;;
  *) echo "untrusted_exe=$JVM_EXE" > "$STATUS_FILE" 2>/dev/null; exit 0 ;;
esac
_OWNER=$(stat -c %u "$JVM_EXE" 2>/dev/null)
_PERM=$(stat -c %a "$JVM_EXE" 2>/dev/null)
if [ "$_OWNER" != "0" ] || [ -z "$_PERM" ] || [ $((0$_PERM & 022)) -ne 0 ]; then
  echo "untrusted_exe=$JVM_EXE owner=$_OWNER perm=$_PERM" > "$STATUS_FILE" 2>/dev/null
  exit 0
fi

# The version line, not just line 1: a JVM prints "Picked up JAVA_TOOL_OPTIONS: ..." first
# when that is set, and that line has no version in it.
_JOUT=$("$JVM_EXE" -version 2>&1)
JVM_VER=$(printf '%s\n' "$_JOUT" | grep -m1 'version "')
if [ -z "$JVM_VER" ]; then
  # No Java version string at all, so whatever answered is not telling us its JVM. That is
  # unknown, not wrong. Only a real Java version that is not 17 may page someone.
  printf 'unknown=1\npid=%s\nexe=%s\nreported=%s\n' "$PID" "$JVM_EXE" \
    "$(printf '%s\n' "$_JOUT" | head -1)" > "$STATUS_FILE" 2>/dev/null
  exit 0
fi
printf 'pid=%s\nexe=%s\nversion=%s\n' "$PID" "$JVM_EXE" "$JVM_VER" > "$STATUS_FILE" 2>/dev/null

# 10.5.0 T3: the Java the INSTALLED TAK release needs, not always 17. TAK Server 5.9 runs on
# Java 25 and would otherwise alert from every healthy box. A box whose lib is older than this
# script, or whose version cannot be read, expects 17 as before.
WANT_JAVA=17
if type gd_tak_expected_java >/dev/null 2>&1; then
  WANT_JAVA=$(gd_tak_expected_java 2>/dev/null)
  case "$WANT_JAVA" in ''|*[!0-9]*) WANT_JAVA=17 ;; esac
fi
printf 'expected=%s\n' "$WANT_JAVA" >> "$STATUS_FILE" 2>/dev/null

# ops #2981: the right MAJOR is not enough. CVE-2026-114938 ("Java4Shell", a heap overflow in the
# OpenJDK AVX-512 VBMI Base64 decoder) is fixed in Java 25.0.5.1 and the older Java 17 TLS flaws in
# 17.0.21.1. TAK Server 5.7 / 5.8 start with -XX:-UseBASE64Intrinsics; 5.9 does not, so on 5.9 the
# JDK is the only guard. These two numbers are the same as _JAVA_FLOORS in app.py
# (tests/test_java_floor_ops2981.py keeps them equal).
FLOOR_SENT_FILE="$STATE_DIR/jvm_floor_alert_sent"
_gd_ver_lt() {  # 0 when dotted version $1 is older than $2 (first four parts; "+build" ignored)
  local _i _a _b
  local -a _x _y
  IFS=. read -r -a _x <<< "$1"
  IFS=. read -r -a _y <<< "$2"
  for _i in 0 1 2 3; do
    _a=${_x[$_i]:-0}; _b=${_y[$_i]:-0}
    _a=${_a%%[!0-9]*}; _b=${_b%%[!0-9]*}
    _a=${_a:-0}; _b=${_b:-0}
    [ "$((10#$_a))" -lt "$((10#$_b))" ] && return 0
    [ "$((10#$_a))" -gt "$((10#$_b))" ] && return 1
  done
  return 1
}
_gd_java_floor() {
  case "$1" in
    17) echo "17.0.21.1" ;;
    25) echo "25.0.5.1" ;;
  esac
}

case "$JVM_VER" in
  *"version \"$WANT_JAVA."*|*"version \"$WANT_JAVA\""*)
    rm -f "$ALERT_SENT_FILE"
    _JV=$(printf '%s\n' "$JVM_VER" | sed -n 's/.*version "\([^"]*\)".*/\1/p')
    FLOOR_JAVA=$(_gd_java_floor "${_JV%%.*}")
    if [ -z "$FLOOR_JAVA" ] || ! _gd_ver_lt "$_JV" "$FLOOR_JAVA"; then
      rm -f "$FLOOR_SENT_FILE"
      exit 0
    fi
    printf 'below_floor=1\nfloor=%s\n' "$FLOOR_JAVA" >> "$STATUS_FILE" 2>/dev/null
    # Below the first fixed build. Re-alert at most once a day; it stays until Java is updated.
    if [ -f "$FLOOR_SENT_FILE" ] && [ -z "$(find "$FLOOR_SENT_FILE" -mmin +1440 2>/dev/null)" ]; then
      exit 0
    fi
    touch "$FLOOR_SENT_FILE"
    FSUBJ="Security update needed: TAK Server runs an old Java on $SERVER_IDENTIFIER"
    FBODY="TAK Server runs Java $_JV. Java $FLOOR_JAVA is the first build with the security fixes.

Server: $SERVER_IDENTIFIER
Time (UTC): $(date -u '+%Y-%m-%dT%H:%M:%SZ')
TAK API PID: $PID
JVM in use: $JVM_EXE
Reported as: $JVM_VER

Why it matters: Java 25 before 25.0.5.1 has a heap overflow in its Base64 decoder
(CVE-2026-114938). Java 17 before 17.0.21.1 has TLS flaws that sit behind the client ports.
TAK Server 5.9 has no other guard against the Base64 flaw.

Action Required:
1. Update Java on this machine.
   Ubuntu: sudo apt-get install --only-upgrade openjdk-${_JV%%.*}-jre-headless
   Rocky / RHEL: sudo dnf upgrade java-${_JV%%.*}-openjdk-headless
2. Restart TAK Server: infra-TAK console, TAK Server page, Restart TAK Server.
   (Or: sudo systemctl restart takserver)
3. Check it: this alert stops when TAK Server runs Java $FLOOR_JAVA or newer.
"
    echo -e "$FBODY" | /opt/tak-guarddog/send-alert-email.sh "$FSUBJ" "ALERT_EMAIL_PLACEHOLDER"
    if [ -f /opt/tak-guarddog/sms_send.sh ]; then
      _FT="$(mktemp /tmp/gd-sms.XXXXXX)"
      printf '%s' "$FBODY" > "$_FT"
      /opt/tak-guarddog/sms_send.sh "$FSUBJ" "$_FT" 2>/dev/null || true
      rm -f "$_FT"
    fi
    exit 0 ;;
esac

# Wrong JVM. Re-alert at most once a day — this is a standing condition, not an event,
# and it stays broken until someone acts.
if [ -f "$ALERT_SENT_FILE" ] && [ -z "$(find "$ALERT_SENT_FILE" -mmin +1440 2>/dev/null)" ]; then
  exit 0
fi
touch "$ALERT_SENT_FILE"

TS="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
SUBJ="TAK Server is running on the WRONG JVM on $SERVER_IDENTIFIER"
if [ "$WANT_JAVA" = "17" ]; then
  WHY_NOW="New client enrollments are failing RIGHT NOW, and nothing else will look wrong."
  WHAT_BREAKS="What breaks:
  POST /Marti/api/tls/signClient/v2 returns HTTP 500
  java.lang.NoSuchMethodError: sun.security.x509.X509CertInfo.set(String, Object)

TAK 5.7 reaches into a JDK-internal class that Java 21 changed. Existing clients, port
8089, federation, CloudTAK and the map are all UNAFFECTED — which is exactly why this can
run for days unnoticed. Only NEW enrollments fail."
  PIN_NOW="JDK 17"
  LAST_STEP="Verify enrollment works again by enrolling one client."
else
  # ops #2331: the 5.7 / JDK 21 enrollment text is wrong for a release that needs Java 25.
  WHY_NOW="This TAK Server release needs Java $WANT_JAVA. On an older JVM it can fail to start or to update its database."
  WHAT_BREAKS="What breaks:
  TAK's database tool is built for Java $WANT_JAVA. On an older JVM it stops with
  UnsupportedClassVersionError, so TAK can fail to start after its next restart and a
  TAK update can leave the database not updated.

TAK may look healthy until that restart, because it keeps running on the JVM it already
loaded. Do not wait for the restart to find out."
  PIN_NOW="JDK $WANT_JAVA"
  LAST_STEP="Verify TAK Server is up: the Marti API answers on port 8443 and the console shows TAK running."
fi
BODY="TAK Server is running on a JVM other than Java $WANT_JAVA. $WHY_NOW

Server: $SERVER_IDENTIFIER
Time (UTC): $TS
TAK API PID: $PID
JVM in use: $JVM_EXE
Reported as: $JVM_VER

$WHAT_BREAKS

How this usually happens: something installed a newer JDK (often as a dependency of an
unrelated tool) and update-alternatives moved /usr/bin/java to it on priority. TAK then
picks it up at its next restart, which can be days later.

Action Required:
1. Restart the infra-TAK console — it re-applies the $PIN_NOW pin automatically:
     sudo systemctl restart takwerx-console
2. Confirm the pin took (Java $WANT_JAVA):
     readlink -f /usr/bin/java
     systemctl cat takserver | grep JAVA_HOME
3. Restart TAK Server so it picks up Java $WANT_JAVA:
     sudo systemctl restart takserver
4. $LAST_STEP
"

echo -e "$BODY" | /opt/tak-guarddog/send-alert-email.sh "$SUBJ" "ALERT_EMAIL_PLACEHOLDER"
if [ -f /opt/tak-guarddog/sms_send.sh ]; then
  TMPF="$(mktemp /tmp/gd-sms.XXXXXX)"
  printf '%s' "$BODY" > "$TMPF"
  /opt/tak-guarddog/sms_send.sh "$SUBJ" "$TMPF" 2>/dev/null || true
  rm -f "$TMPF"
fi
exit 0
