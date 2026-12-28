#!/bin/bash
# ops #2276: maintenance mode. The operator set an end time in the console (epoch seconds in
# /var/lib/takguard/maintenance). Change nothing until it passes. Same rules as gd_maintenance in the lib.
_gd_mt="$(head -c 12 /var/lib/takguard/maintenance 2>/dev/null | tr -cd '0-9')"
[ -n "$_gd_mt" ] && [ "${#_gd_mt}" -le 10 ] && [ "$(date +%s)" -lt "$_gd_mt" ] 2>/dev/null && [ "$_gd_mt" -le $(( $(date +%s) + 262800 )) ] && exit 0
# Guard Dog — relay (connectivity anchor) health watch. v10.1.0 Leg 7.
#
# Once a box depends on a relay, the relay IS the ingress: if the tunnel is down,
# every no-VPN client loses the box, and a portable/CGNAT box has no other path.
#
# Primary signal = WireGuard handshake age on the anchor interface (wg0). A healthy
# relay always yields fresh handshakes (persistent-keepalive is 25s); latest-handshake
# older than ~3 min covers relay-VM-crash, public-IP change, Oracle termination,
# billing lapse, and cloud-firewall changes with one check. Runs every minute; alerts
# only on SUSTAINED downtime (3 consecutive stale checks) because most blips self-heal
# (WireGuard re-dials, Oracle auto-reboots on maintenance, a portable box briefly drops
# on a network hop). Auto-clears on recovery and sends a one-time recovery notice.
#
# No-ops silently when no relay is configured (no wg0.conf) — safe to install fleet-wide.

SERVER_IDENTIFIER=$(cat /opt/tak-guarddog/server_identifier 2>/dev/null || echo "$(hostname)")
ALERT_SENT_FILE="/var/lib/takguard/relay_alert_sent"
FAIL_COUNT_FILE="/var/lib/takguard/relay_fail_count"
# ops #1898: when this outage began (epoch seconds), so the RECOVERED mail can say how long.
DOWN_SINCE_FILE="/var/lib/takguard/relay_down_since"
WG_IF="wg0"
WG_CONF="/etc/wireguard/${WG_IF}.conf"
STALE_SECS=180
SUSTAINED_FAILS=3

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

# Not configured for a relay → nothing to watch.
[ -f "$WG_CONF" ] || exit 0
command -v wg >/dev/null 2>&1 || exit 0

mkdir -p /var/lib/takguard /var/log/takguard

ANCHOR_ENDPOINT=$(grep -im1 '^Endpoint' "$WG_CONF" 2>/dev/null | cut -d= -f2- | tr -d ' ')

HS_AGE=""
STATE="down"
DETAIL="interface ${WG_IF} is not up"
DUMP=$(wg show "$WG_IF" dump 2>/dev/null)
if [ -n "$DUMP" ]; then
  # dump: line 1 = interface; peer lines follow. Field 5 = latest-handshake epoch (0 = never).
  HS_EPOCH=$(echo "$DUMP" | sed -n '2p' | awk '{print $5}')
  case "$HS_EPOCH" in
    ''|*[!0-9]*) HS_EPOCH=0 ;;
  esac
  if [ "$HS_EPOCH" -gt 0 ]; then
    HS_AGE=$(( $(date +%s) - HS_EPOCH ))
    if [ "$HS_AGE" -le "$STALE_SECS" ]; then
      STATE="up"
      DETAIL="handshake ${HS_AGE}s ago"
    else
      DETAIL="last handshake ${HS_AGE}s ago (stale; threshold ${STALE_SECS}s)"
    fi
  else
    DETAIL="tunnel up but no handshake has ever completed"
  fi
fi

if [ "$STATE" = "up" ]; then
  # Recovered (or healthy). Auto-clear; send a one-time recovery notice if we had alerted,
  # or if the outage lasted long enough to count (the DOWN mail may never have left the box:
  # ops #1898, nuc had no internet for 2 hours and only the RECOVERED mail ever arrived).
  PREV_FAILS=$(cat "$FAIL_COUNT_FILE" 2>/dev/null)
  case "$PREV_FAILS" in ''|*[!0-9]*) PREV_FAILS=0 ;; esac
  DOWN_SINCE=$(cat "$DOWN_SINCE_FILE" 2>/dev/null)
  case "$DOWN_SINCE" in ''|*[!0-9]*) DOWN_SINCE="" ;; esac
  [ -n "$DOWN_SINCE" ] && DOWN_SINCE=$(_since_or_boot "$DOWN_SINCE")
  rm -f "$FAIL_COUNT_FILE" "$DOWN_SINCE_FILE"
  # Mail when the DOWN mail went out (as before), or when THIS script saw a sustained outage
  # begin (down_since is recorded) whose DOWN mail never left. A stale fail count with no
  # recorded start (state left by an older version) stays silent, as before.
  if [ -f "$ALERT_SENT_FILE" ] || { [ -n "$DOWN_SINCE" ] && [ "$PREV_FAILS" -ge "$SUSTAINED_FAILS" ]; }; then
    rm -f "$ALERT_SENT_FILE"
    NOW_EPOCH=$(date +%s)
    TS="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    if [ -n "$DOWN_SINCE" ] && [ "$DOWN_SINCE" -le "$NOW_EPOCH" ]; then
      DOWN_MIN=$(( (NOW_EPOCH - DOWN_SINCE + 30) / 60 ))
      DOWN_LINE="The tunnel was down for $(_mins_phrase "$DOWN_MIN") (from $(date -u -d "@$DOWN_SINCE" '+%H:%M' 2>/dev/null || echo '?') to $(date -u '+%H:%M') UTC)."
    else
      DOWN_LINE="The tunnel was down for at least $(_mins_phrase "$PREV_FAILS" | sed 's/^about //') (the start time was not recorded)."
    fi
    SUBJ="TAK Relay RECOVERED on $SERVER_IDENTIFIER"
    BODY="The relay tunnel is back.

$DOWN_LINE

Server: $SERVER_IDENTIFIER
Time (UTC): $TS
Relay endpoint: ${ANCHOR_ENDPOINT:-unknown}
Status: $DETAIL

No action needed. Clients can reach the box through the relay again.

If a \"Relay DOWN\" or \"Network Alert\" mail did not arrive, or arrived late, that is why:
while the box has no internet it cannot send mail. It sends what it held as soon as the
internet is back.
"
    echo -e "$BODY" | /opt/tak-guarddog/send-alert-email.sh "$SUBJ" "ALERT_EMAIL_PLACEHOLDER"
    if [ -f /opt/tak-guarddog/sms_send.sh ]; then
      TMPF="$(mktemp /tmp/gd-sms.XXXXXX)"
      printf '%s' "$BODY" > "$TMPF"
      /opt/tak-guarddog/sms_send.sh "$SUBJ" "$TMPF" 2>/dev/null || true
      rm -f "$TMPF"
    fi
    echo "$(date): Relay tunnel recovered ($DETAIL)" >> /var/log/takguard/restarts.log
  fi
  exit 0
fi

# Tunnel stale/down — count toward sustained.
if [ -f "$FAIL_COUNT_FILE" ]; then
  FAIL_COUNT=$(cat "$FAIL_COUNT_FILE")
  FAIL_COUNT=$((FAIL_COUNT + 1))
else
  FAIL_COUNT=1
fi
echo "$FAIL_COUNT" > "$FAIL_COUNT_FILE"
[ -s "$DOWN_SINCE_FILE" ] || date +%s > "$DOWN_SINCE_FILE"

# Self-heal BEFORE alerting: exactly once per outage, at the sustained threshold,
# bounce the tunnel. Kernel WireGuard caches the peer's source address — after an
# uplink move (ethernet -> wifi) it can keep stamping the old source and never
# handshake again (field 2026-07-11: correct wifi route, dead tunnel until the
# cable returned). A wg-quick restart resets the socket and reconnects in ~2s;
# it also cures a wedged tunnel after relay-side restarts. Harmless if the real
# cause is elsewhere (relay down, no egress) — the alert below still fires on
# the next stale check.
# Re-fire every 5 checks (~5 min) during a sustained outage, not just once: a
# single bounce gets a single new NAT mapping, and carrier CGNATs can kill a
# mapping's return direction while the forward side stays alive (field-hit
# 2026-07-11 night: box initiations kept arriving at the relay on a mapping
# whose replies AT&T no longer delivered; only a fresh socket recovers).
if [ "$FAIL_COUNT" -ge "$SUSTAINED_FAILS" ] && [ $(( FAIL_COUNT % 5 )) -eq $(( SUSTAINED_FAILS % 5 )) ] && [ -f "/etc/wireguard/${WG_IF:-wg0}.conf" ]; then
  systemctl restart "wg-quick@${WG_IF:-wg0}" >/dev/null 2>&1 || true
  echo "$(date): Relay tunnel stale ${FAIL_COUNT} checks — self-heal: restarted wg-quick@${WG_IF:-wg0}" >> /var/log/takguard/restarts.log
fi

if [ "$FAIL_COUNT" -ge "$SUSTAINED_FAILS" ]; then
  if [ ! -f "$ALERT_SENT_FILE" ] || [ "$(find $ALERT_SENT_FILE -mmin +60 2>/dev/null)" ]; then
    TS="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"

    SUBJ="TAK Relay DOWN on $SERVER_IDENTIFIER"
    BODY="The relay tunnel has been down for ${FAIL_COUNT} consecutive checks (~${FAIL_COUNT} min).

Server: $SERVER_IDENTIFIER
Time (UTC): $TS
Relay endpoint: ${ANCHOR_ENDPOINT:-unknown}
Status: $DETAIL

While the relay is down, clients CANNOT reach this box through the relay address
(TAK, web UIs, enrollment). A portable/CGNAT box has no other inbound path.

Most likely causes, in order:
- Relay VM stopped/terminated (check the cloud console — Oracle Free Tier reclaims
  idle VMs on some account types; check billing/limits)
- Relay public IP changed (stop/start on the cloud side assigns a new one —
  reconfigure the relay card with the new IP)
- Cloud firewall / NSG changed (udp WireGuard port must be open)
- This box's own internet is down (other alerts would fire too)

WireGuard re-dials automatically — brief blips self-heal without this alert.
Check from this box:
  wg show ${WG_IF}
  systemctl status wg-quick@${WG_IF}
  ping -c 3 ${ANCHOR_ENDPOINT%%:*}

This alert repeats at most once per hour while the tunnel stays down, and a
recovery notice is sent when it comes back.
"

    # ops #1898: close the once-per-outage gate ONLY when the console took the mail
    # (exit 0). It used to be touched before the send, so a mail the console did not answer
    # in 15 s (nuc, Dec 7 2026, internet down) was marked sent and lost for an hour. Same
    # rule as tak-cloudtak-watch.sh (v10.1.58 W13). The SMS goes through the same console, so
    # it follows the same gate: one SMS per outage, not one a minute while the mail retries.
    if echo -e "$BODY" | /opt/tak-guarddog/send-alert-email.sh "$SUBJ" "ALERT_EMAIL_PLACEHOLDER"; then
      touch "$ALERT_SENT_FILE"
      if [ -f /opt/tak-guarddog/sms_send.sh ]; then
        TMPF="$(mktemp /tmp/gd-sms.XXXXXX)"
        printf '%s' "$BODY" > "$TMPF"
        /opt/tak-guarddog/sms_send.sh "$SUBJ" "$TMPF" 2>/dev/null || true
        rm -f "$TMPF"
      fi
      echo "$(date): Relay tunnel down ($DETAIL, $FAIL_COUNT consecutive)" >> /var/log/takguard/restarts.log
    else
      # One line when the first try fails, then one every 30 minutes: it retries every minute
      # and restarts.log is read by the console's recent-events views.
      if [ "$FAIL_COUNT" -eq "$SUSTAINED_FAILS" ] || [ $(( FAIL_COUNT % 30 )) -eq 0 ]; then
        echo "$(date): Relay tunnel down ($DETAIL, $FAIL_COUNT consecutive); alert NOT delivered, retrying every minute" >> /var/log/takguard/restarts.log
      fi
    fi
  fi
fi
