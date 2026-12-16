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
