#!/bin/bash
# ops #2276: maintenance mode. The operator set an end time in the console (epoch seconds in
# /var/lib/takguard/maintenance). Change nothing until it passes. Same rules as gd_maintenance in the lib.
_gd_mt="$(head -c 12 /var/lib/takguard/maintenance 2>/dev/null | tr -cd '0-9')"
[ -n "$_gd_mt" ] && [ "${#_gd_mt}" -le 10 ] && [ "$(date +%s)" -lt "$_gd_mt" ] 2>/dev/null && [ "$_gd_mt" -le $(( $(date +%s) + 262800 )) ] && exit 0
# Network watcher: "can this box reach the internet at all?"
#
# ops #667 (GH #474): this used to be ping only. Boxes that block outbound ICMP
# (Azure does by default) have working DNS, TCP and HTTPS and still failed both pings
# every minute, so the box sent a false "cannot reach the internet" email every hour
# (one box counted 215072 failures, about 149 days). The console's own network monitor
# already falls back to TCP (v0.9.57); this script never did.
#
# Order: ICMP is the fast path. Only when BOTH pings fail do we try a TCP connect to
# 1.1.1.1:443 and 8.8.8.8:53. Any one of the four working means "online". Only when
# ICMP and TCP both fail is it counted as an outage.

# "about 5 minutes", "about 1 minute", "less than a minute" (argument: minutes, rounded)
_mins_phrase(){
  if [ "$1" -lt 1 ]; then echo "less than a minute"
  elif [ "$1" -eq 1 ]; then echo "about 1 minute"
  else echo "about $1 minutes"; fi
}

# A box that was off or rebooted after the outage began was not "down" for that time: count
# from boot at the earliest (the state files survive a reboot). Prints the epoch to use.
_since_or_boot(){
  _up=$(cut -d. -f1 /proc/uptime 2>/dev/null)
  case "$_up" in ''|*[!0-9]*) echo "$1"; return ;; esac
  _boot=$(( $(date +%s) - _up ))
  if [ "$1" -lt "$_boot" ]; then echo "$_boot"; else echo "$1"; fi
}

SERVER_IDENTIFIER=$(cat /opt/tak-guarddog/server_identifier 2>/dev/null || echo "$(hostname)")
ALERT_SENT_FILE="/var/lib/takguard/network_alert_sent"
FAIL_COUNT_FILE="/var/lib/takguard/network_fail_count"
# ops #1898: when this outage began (epoch seconds), so the "internet is back" mail can say how long.
DOWN_SINCE_FILE="/var/lib/takguard/network_down_since"

# Same probe as gd_tcp_up() in _gd-tak-lib.sh, inlined so this watcher has no
# dependency on the lib (which reads TAK topology at source time). RHEL has no `nc` by
# default; the bash /dev/tcp builtin is identical on Ubuntu, RHEL and ARM64.
tcp_up() { timeout 4 bash -c "exec 3<>/dev/tcp/$1/$2" 2>/dev/null; }

CLOUDFLARE_UP=false
GOOGLE_UP=false
CLOUDFLARE_TCP=skipped
GOOGLE_TCP=skipped

if ping -c 2 -W 3 1.1.1.1 > /dev/null 2>&1; then
  CLOUDFLARE_UP=true
fi

if ping -c 2 -W 3 8.8.8.8 > /dev/null 2>&1; then
  GOOGLE_UP=true
fi

# Both pings failed: ICMP may just be blocked. Ask over TCP before calling it an outage.
if [ "$CLOUDFLARE_UP" = false ] && [ "$GOOGLE_UP" = false ]; then
  if tcp_up 1.1.1.1 443; then
    CLOUDFLARE_TCP=ok
    CLOUDFLARE_UP=true
  else
    CLOUDFLARE_TCP=FAILED
  fi
  if tcp_up 8.8.8.8 53; then
    GOOGLE_TCP=ok
    GOOGLE_UP=true
  else
    GOOGLE_TCP=FAILED
  fi
fi

if [ "$CLOUDFLARE_UP" = false ] && [ "$GOOGLE_UP" = false ]; then
  if [ -f "$FAIL_COUNT_FILE" ]; then
    FAIL_COUNT=$(cat "$FAIL_COUNT_FILE")
    FAIL_COUNT=$((FAIL_COUNT + 1))
  else
    FAIL_COUNT=1
  fi
  echo "$FAIL_COUNT" > "$FAIL_COUNT_FILE"
  [ -s "$DOWN_SINCE_FILE" ] || date +%s > "$DOWN_SINCE_FILE"
  
  if [ "$FAIL_COUNT" -ge 3 ]; then
    if [ ! -f "$ALERT_SENT_FILE" ] || [ "$(find $ALERT_SENT_FILE -mmin +60 2>/dev/null)" ]; then
      TS="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
      
      SUBJ="TAK Server Network Alert on $SERVER_IDENTIFIER"
      BODY="Server cannot reach the internet.

Server: $SERVER_IDENTIFIER
Time (UTC): $TS

Tested:
- Cloudflare DNS (1.1.1.1): ping FAILED, TCP port 443 $CLOUDFLARE_TCP
- Google DNS (8.8.8.8): ping FAILED, TCP port 53 $GOOGLE_TCP

Consecutive failures: $FAIL_COUNT

This may indicate:
- Network interface down
- ISP/VPS provider network issue
- Firewall blocking all outbound traffic (both ping and TCP failed, so a ping block alone is not the cause)
- Routing problem

Check network status:
  ip addr show
  ip route show
  ping -c 3 1.1.1.1
  timeout 4 bash -c 'exec 3<>/dev/tcp/1.1.1.1/443' && echo tcp-ok

TAK Server may still be functioning for local connections.
"

      # ops #1898: close the once-per-outage gate ONLY when the console took the mail
      # (exit 0), as tak-cloudtak-watch.sh does (v10.1.58 W13). It used to be touched before
      # the send, so a mail the console did not answer in time was marked sent and lost for
      # an hour. The SMS follows the same gate: one SMS per outage.
      mkdir -p /var/log/takguard
      if echo -e "$BODY" | /opt/tak-guarddog/send-alert-email.sh "$SUBJ" "ALERT_EMAIL_PLACEHOLDER"; then
        touch "$ALERT_SENT_FILE"
        if [ -f /opt/tak-guarddog/sms_send.sh ]; then
          TMPF="$(mktemp /tmp/gd-sms.XXXXXX)"
          printf '%s' "$BODY" > "$TMPF"
          /opt/tak-guarddog/sms_send.sh "$SUBJ" "$TMPF" 2>/dev/null || true
          rm -f "$TMPF"
        fi
        echo "$(date): Network connectivity lost (Cloudflare and Google unreachable by ping and TCP, $FAIL_COUNT failures)" >> /var/log/takguard/restarts.log
      else
        # One line when the first try fails, then one every 30 minutes: it retries every minute
        # and restarts.log is read by the console's recent-events views.
        if [ "$FAIL_COUNT" -eq 3 ] || [ $(( FAIL_COUNT % 30 )) -eq 0 ]; then
          echo "$(date): Network connectivity lost ($FAIL_COUNT failures); alert NOT delivered, retrying every minute" >> /var/log/takguard/restarts.log
        fi
      fi
    fi
  fi
else
  # Back online. ops #1898: if the outage lasted long enough to alert on (3 failed checks), say
  # when it began and how long it lasted, once. Before this the watcher cleared its files and
  # said nothing, so a box that was offline for two hours (nuc, Dec 7 2026) sent no "back" word.
  PREV_FAILS=$(cat "$FAIL_COUNT_FILE" 2>/dev/null)
  case "$PREV_FAILS" in ''|*[!0-9]*) PREV_FAILS=0 ;; esac
  DOWN_SINCE=$(cat "$DOWN_SINCE_FILE" 2>/dev/null)
  case "$DOWN_SINCE" in ''|*[!0-9]*) DOWN_SINCE="" ;; esac
  [ -n "$DOWN_SINCE" ] && DOWN_SINCE=$(_since_or_boot "$DOWN_SINCE")
  SAW_ALERT=0; [ -f "$ALERT_SENT_FILE" ] && SAW_ALERT=1
  rm -f "$FAIL_COUNT_FILE" "$DOWN_SINCE_FILE" "$ALERT_SENT_FILE"
  # Only an outage THIS script saw begin (down_since recorded): the stale count of an older
  # version (ops #667: 215072, an old alert-sent marker) must not turn into a "back" mail.
  if [ -n "$DOWN_SINCE" ] && { [ "$SAW_ALERT" = 1 ] || [ "$PREV_FAILS" -ge 3 ]; }; then
    NOW_EPOCH=$(date +%s)
    TS="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    if [ -n "$DOWN_SINCE" ] && [ "$DOWN_SINCE" -le "$NOW_EPOCH" ]; then
      DOWN_MIN=$(( (NOW_EPOCH - DOWN_SINCE + 30) / 60 ))
      DOWN_LINE="The box had no internet for $(_mins_phrase "$DOWN_MIN") (from $(date -u -d "@$DOWN_SINCE" '+%H:%M' 2>/dev/null || echo '?') to $(date -u '+%H:%M') UTC)."
    else
      DOWN_LINE="The box had no internet for at least $(_mins_phrase "$PREV_FAILS" | sed 's/^about //') (the start time was not recorded)."
    fi
    SUBJ="TAK Server Network RECOVERED on $SERVER_IDENTIFIER"
    BODY="The server can reach the internet again.

$DOWN_LINE

Server: $SERVER_IDENTIFIER
Time (UTC): $TS

No action needed.

If a \"Network Alert\" mail arrived late, that is why: while the box has no internet it
cannot send mail. It sends what it held as soon as the internet is back.
"
    echo -e "$BODY" | /opt/tak-guarddog/send-alert-email.sh "$SUBJ" "ALERT_EMAIL_PLACEHOLDER"
    if [ -f /opt/tak-guarddog/sms_send.sh ]; then
      TMPF="$(mktemp /tmp/gd-sms.XXXXXX)"
      printf '%s' "$BODY" > "$TMPF"
      /opt/tak-guarddog/sms_send.sh "$SUBJ" "$TMPF" 2>/dev/null || true
      rm -f "$TMPF"
    fi
    mkdir -p /var/log/takguard
    echo "$(date): Network connectivity restored ($(_mins_phrase "${DOWN_MIN:-0}"))" >> /var/log/takguard/restarts.log
  fi
fi

# =======================================================================================
# ops #2562: ufw is the firewall, but /etc/ufw/ufw.conf says ENABLED=no.
#
# Seen on test12: a `ufw reload` failed because /etc/ufw/user.rules had no COMMIT line, and
# ufw was left with ENABLED=no. With ufw "off" the chains it had loaded are gone or the box
# is wide open, and nothing told the operator until the next reboot. Guard Dog checked for
# the ufw process and rules in other places, never this one line.
#
# Rules (Guard Dog mail rules: once, clear, the exact fix):
#  * Only when ufw is the backend (same choice as the console's _fw_backend(): RHEL family
#    prefers firewalld; the RHEL ufw shim has no ufw.conf, so it is skipped too).
#  * Act on the SECOND failed check in a row (about 1 minute): a deploy or reload that
#    switches ufw off for a moment must not alert.
#  * ONE mail per episode. The mail latch closes only when the console took the mail
#    (ops #1898). A mail that was not taken is tried again on the next run.
#  * Self-heal ONCE per episode, only if the safe path is clear: the rule files are
#    complete (end with COMMIT, iptables-restore --test passes) AND every sshd port is
#    allowed in them. `ufw --force enable` on a box without the SSH allow shut the console
#    out before (ops #1621). If anything is unclear, send the exact fix and change nothing.
#  * Self-heal ONLY when this check has seen ufw ON on this server before (UFW_SEEN_ON_FILE).
#    Ubuntu ships with ENABLED=no and some operators keep it off on purpose (a cloud firewall
#    in front). Without this, the first Update would switch the firewall on for them and
#    close every port their old rules do not list. They get one mail and no change.
# =======================================================================================
UFW_CONF="/etc/ufw/ufw.conf"
UFW_RULES="/etc/ufw/user.rules"
UFW_RULES6="/etc/ufw/user6.rules"
UFW_STATE="/var/lib/takguard"
UFW_COUNT_FILE="$UFW_STATE/ufw_off_count"
UFW_SINCE_FILE="$UFW_STATE/ufw_off_since"
UFW_TRIED_FILE="$UFW_STATE/ufw_off_tried"
UFW_HEALED_FILE="$UFW_STATE/ufw_off_healed"
UFW_REPORT_FILE="$UFW_STATE/ufw_off_report"
UFW_SENT_FILE="$UFW_STATE/ufw_off_alert_sent"
UFW_SEEN_ON_FILE="$UFW_STATE/ufw_seen_on"      # stays for good once ufw was on: not part of an episode

_ufw_is_backend() {
  command -v ufw >/dev/null 2>&1 || return 1
  # RHEL family with firewalld: firewalld is the backend, ufw (if any) is only the shim.
  if command -v dnf >/dev/null 2>&1 && command -v firewall-cmd >/dev/null 2>&1; then return 1; fi
  [ -r "$UFW_CONF" ]
}

# yes | no | unknown (no ENABLED line)
_ufw_conf_state() {
  _v=$(grep -iE '^[[:space:]]*ENABLED[[:space:]]*=' "$UFW_CONF" 2>/dev/null | tail -n1 | cut -d= -f2 | tr -d ' \t"' | tr 'A-Z' 'a-z')
  case "$_v" in yes|no) echo "$_v" ;; *) echo unknown ;; esac
}

# Every sshd port, one per line. 22 when nothing says otherwise.
_ufw_ssh_ports() {
  _p=$( { sshd -T 2>/dev/null | awk 'tolower($1)=="port"{print $2}'; } | sort -u)
  [ -z "$_p" ] && _p=$(cat /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null | awk 'tolower($1)=="port" && $2 ~ /^[0-9]+$/ {print $2}' | sort -u)
  [ -z "$_p" ] && _p=22
  printf '%s\n' "$_p"
}

_ufw_rules_complete() {
  [ -s "$1" ] || return 1
  [ "$(grep -v '^[[:space:]]*$' "$1" | tail -n1 | tr -d '[:space:]')" = "COMMIT" ]
}

# Return 0 when `ufw --force enable` cannot lock the box out. Else print the reason, return 1.
_ufw_safe_to_enable() {
  if [ -e /opt/tak-guarddog/ufw-selfheal-off ]; then
    echo "self-heal is switched off on this server (the file /opt/tak-guarddog/ufw-selfheal-off exists)"; return 1
  fi
  if [ ! -e "$UFW_SEEN_ON_FILE" ]; then
    echo "it has never seen ufw on on this server, so it may be off on purpose (if it is, no action is needed)"; return 1
  fi
  if ! _ufw_rules_complete "$UFW_RULES"; then
    echo "$UFW_RULES is missing, empty or does not end with COMMIT"; return 1
  fi
  if [ -s "$UFW_RULES6" ] && ! _ufw_rules_complete "$UFW_RULES6"; then
    echo "$UFW_RULES6 does not end with COMMIT"; return 1
  fi
  if ! command -v iptables-restore >/dev/null 2>&1 || ! iptables-restore --test < "$UFW_RULES" >/dev/null 2>&1; then
    echo "iptables-restore --test does not accept $UFW_RULES"; return 1
  fi
  for _port in $(_ufw_ssh_ports); do
    # An allow rule for the port that names no source (-s): a rule for one address only could still lock the box out.
    if ! grep -E -- "--dport ${_port}( |\$).*-j ACCEPT" "$UFW_RULES" 2>/dev/null | grep -qv -- ' -s '; then
      echo "the rules in $UFW_RULES do not allow the SSH port ${_port}/tcp"; return 1
    fi
  done
  return 0
}

_ufw_send() {
  # $1 subject, $2 body file
  /opt/tak-guarddog/send-alert-email.sh "$1" "ALERT_EMAIL_PLACEHOLDER" < "$2"
}

_ufw_sms() {
  if [ -f /opt/tak-guarddog/sms_send.sh ]; then
    _t="$(mktemp /tmp/gd-sms.XXXXXX)"
    cat "$2" > "$_t"
    /opt/tak-guarddog/sms_send.sh "$1" "$_t" 2>/dev/null || true
    rm -f "$_t"
  fi
}

_ufw_watch() {
  _ufw_is_backend || return 0
  # The console is restoring a full-stack backup: it may switch ufw off for a while. Same
  # marker and rule as gd_stack_restore_standdown() in _gd-tak-lib.sh (not sourced here).
  _until="$(head -c 32 /var/lib/takguard/stack-restore 2>/dev/null | tr -cd '0-9')"
  if [ -n "$_until" ] && [ "$(date +%s)" -lt "$_until" ] 2>/dev/null; then return 0; fi
  _st=$(_ufw_conf_state)
  [ "$_st" = unknown ] && return 0
  mkdir -p "$UFW_STATE" /var/log/takguard 2>/dev/null
  [ "$_st" = yes ] && [ ! -e "$UFW_SEEN_ON_FILE" ] && touch "$UFW_SEEN_ON_FILE" 2>/dev/null

  if [ "$_st" = no ]; then
    _n=$(cat "$UFW_COUNT_FILE" 2>/dev/null); case "$_n" in ''|*[!0-9]*) _n=0 ;; esac
    _n=$((_n + 1)); echo "$_n" > "$UFW_COUNT_FILE"
    [ -s "$UFW_SINCE_FILE" ] || date +%s > "$UFW_SINCE_FILE"
    if [ "$_n" -ge 2 ] && [ ! -f "$UFW_TRIED_FILE" ]; then
      touch "$UFW_TRIED_FILE"
      _ts="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
      _first=$(cat "$UFW_SINCE_FILE" 2>/dev/null)
      _sshp=$(_ufw_ssh_ports | head -n1)
      _reason=$(_ufw_safe_to_enable); _safe=$?
      _healed=0
      if [ "$_safe" -eq 0 ]; then
        ufw --force enable >/dev/null 2>&1
        if [ "$(_ufw_conf_state)" = yes ]; then _healed=1; touch "$UFW_HEALED_FILE"; fi
      fi
      if [ "$_healed" = 1 ]; then
        _subj="TAK Server firewall (ufw) was OFF and is back ON on $SERVER_IDENTIFIER"
        _msg="ufw was switched off on this server (ENABLED=no in $UFW_CONF).
Guard Dog turned it back on with 'ufw --force enable'.

Server: $SERVER_IDENTIFIER
Time (UTC): $_ts

While ufw is off, the server firewall rules do not protect the box.
No action is needed to restore it. Check that the rules are what you expect:
  sudo ufw status verbose

To find out why it went off, look at:
  sudo journalctl -u ufw --since '-1 day'
  sudo tail -n 50 /var/log/ufw.log
If you keep ufw off on purpose, stop this check from turning it on again:
  sudo touch /opt/tak-guarddog/ufw-selfheal-off
"
        echo "$(date): ufw was OFF (ENABLED=no); Guard Dog turned it back on" >> /var/log/takguard/restarts.log
      else
        if [ "$_safe" -ne 0 ]; then
          _why="Guard Dog did NOT turn it on by itself, because $_reason."
        else
          _why="Guard Dog tried 'ufw --force enable' and ufw is still off."
        fi
        _subj="TAK Server firewall (ufw) is OFF on $SERVER_IDENTIFIER"
        _msg="ufw is switched off on this server (ENABLED=no in $UFW_CONF).

$_why

Server: $SERVER_IDENTIFIER
Time (UTC): $_ts
While ufw is off, the server firewall rules do not protect the box. After a reboot the box
may be fully open or fully closed, depending on how ufw stopped.

To fix it, run on the server:
  sudo tail -n 3 $UFW_RULES
    (the last line must be COMMIT; if not, the rules file is broken: fix or restore it first)
  sudo ufw allow ${_sshp:-22}/tcp
    (only if 'sudo ufw status' does not already allow your SSH port)
  sudo ufw --force enable
  sudo ufw status verbose
Make sure you keep a second SSH session open while you do this.
"
        echo "$(date): ufw is OFF (ENABLED=no); not turned on by Guard Dog ($_reason)" >> /var/log/takguard/restarts.log
      fi
      printf '%s\n' "$_subj" > "$UFW_REPORT_FILE"
      printf '%s' "$_msg" >> "$UFW_REPORT_FILE"
    fi
  fi

  # Deliver the report. The once-per-episode latch closes only when the console took the mail.
  if [ -s "$UFW_REPORT_FILE" ] && [ ! -f "$UFW_SENT_FILE" ]; then
    _subj=$(head -n1 "$UFW_REPORT_FILE")
    _body="$(mktemp /tmp/gd-ufw.XXXXXX)"
    tail -n +2 "$UFW_REPORT_FILE" > "$_body"
    if _ufw_send "$_subj" "$_body"; then
      touch "$UFW_SENT_FILE"
      _ufw_sms "$_subj" "$_body"
      rm -f "$UFW_REPORT_FILE"
    fi
    rm -f "$_body"
  fi

  if [ "$_st" = yes ]; then
    # A heal mail that was not taken yet: keep the state and try again on the next run
    # (give up after one day).
    if [ -s "$UFW_REPORT_FILE" ] && [ -f "$UFW_HEALED_FILE" ] && [ -z "$(find "$UFW_REPORT_FILE" -mmin +1440 2>/dev/null)" ]; then
      return 0
    fi
    # ufw is on again. Say so once if somebody else fixed it after the alert mail.
    if [ -f "$UFW_SENT_FILE" ] && [ ! -f "$UFW_HEALED_FILE" ]; then
      _ts="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
      _body="$(mktemp /tmp/gd-ufw.XXXXXX)"
      printf 'ufw is switched on again on this server.\n\nServer: %s\nTime (UTC): %s\n\nNo action needed.\n' "$SERVER_IDENTIFIER" "$_ts" > "$_body"
      _subj="TAK Server firewall (ufw) is back ON on $SERVER_IDENTIFIER"
      _ufw_send "$_subj" "$_body" >/dev/null 2>&1
      rm -f "$_body"
      echo "$(date): ufw is ON again (ENABLED=yes)" >> /var/log/takguard/restarts.log
    fi
    rm -f "$UFW_COUNT_FILE" "$UFW_SINCE_FILE" "$UFW_TRIED_FILE" "$UFW_HEALED_FILE" "$UFW_REPORT_FILE" "$UFW_SENT_FILE"
  fi
  return 0
}

_ufw_watch
