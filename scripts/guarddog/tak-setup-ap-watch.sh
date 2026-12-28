#!/bin/bash
# ops #2276: maintenance mode. The operator set an end time in the console (epoch seconds in
# /var/lib/takguard/maintenance). Change nothing until it passes. Same rules as gd_maintenance in the lib.
_gd_mt="$(head -c 12 /var/lib/takguard/maintenance 2>/dev/null | tr -cd '0-9')"
[ -n "$_gd_mt" ] && [ "${#_gd_mt}" -le 10 ] && [ "$(date +%s)" -lt "$_gd_mt" ] 2>/dev/null && [ "$_gd_mt" -le $(( $(date +%s) + 262800 )) ] && exit 0
# infra-TAK Setup AP auto-trigger watcher — v10.1.0 Leg 6b.
#
# Runs every ~30s (systemd timer). Decides whether the box should be broadcasting
# its own setup wifi, based ONLY on "can this box reach the internet right now":
#
#   - Uplink OK  → ensure the setup AP is DOWN (box is online; nothing to do).
#   - No uplink  → after a grace window, bring the setup AP UP so an operator can
#                  join locally and provision a network.
#
# Trigger rule (operator-specified 2026-07-08):
#   * On ETHERNET with a working internet path → NEVER broadcast.
#   * Fresh boot with no uplink → broadcast IMMEDIATELY (short ~45s connect window
#     only, to let a known wifi associate first).
#   * Loses uplink while running → ~90s grace (ride out a blip / wifi roam) then
#     broadcast.
# When a real uplink returns while the AP is up, the AP is torn down and the
# client radio restored (tak-setup-ap.sh stop).
#
# Disabled entirely if the operator turned auto-AP off (setup-ap.conf: AUTO=0).
set -u

STATE_DIR="/var/lib/takguard"
CONF="$STATE_DIR/setup-ap.conf"
ACTIVE_FLAG="$STATE_DIR/setup-ap.active"
MANUAL_FLAG="$STATE_DIR/setup-ap.manual"
NOUP_SINCE="$STATE_DIR/setup-ap.nouplink-since"
BOOT_GRACE=45          # seconds after boot to let a known wifi connect
RUN_GRACE=90           # seconds of sustained no-uplink while running before AP
ENGINE="/opt/tak-guarddog/tak-setup-ap.sh"

# Parse by assignment, never `source` (operator-typed values — same injection
# guard as the engine).
conf_get(){ grep -m1 "^$1=" "$CONF" 2>/dev/null | cut -d= -f2-; }
[ -x "$ENGINE" ] || exit 0
[ "$(conf_get SETUP_AP_AUTO)" = "0" ] && exit 0
# Do NOT auto-broadcast until an operator-set (or previously auto-generated +
# persisted) PSK exists — never stand up an AP with no real key (finding B).
_ap_pass="$(conf_get SETUP_AP_PASS)"
[ "${#_ap_pass}" -ge 8 ] || exit 0

now(){ date +%s; }

# Working internet path? Try a couple of fast TCP checks (no ICMP dependency —
# many networks filter ping). Any success = uplink OK.
uplink_ok(){
    for hp in 1.1.1.1:443 8.8.8.8:443 9.9.9.9:443; do
        h="${hp%:*}"; p="${hp#*:}"
        if timeout 3 bash -c "exec 3<>/dev/tcp/$h/$p" 2>/dev/null; then
            exec 3>&- 3<&- 2>/dev/null; return 0
        fi
    done
    return 1
}

# Is a wired interface carrying an internet path? (ethernet-with-internet = never AP)
# uplink_ok already covers "can we reach the internet by ANY means", so we just
# use it — an ethernet uplink makes uplink_ok true and suppresses the AP.

# Is an AP ACTUALLY broadcasting right now? Ask the radio, not a file.
#
# This used to be `[ -f "$ACTIVE_FLAG" ]` alone. The flag is written on start and
# removed on stop, so any path that takes the AP down without going through the
# engine's stop — a crash, a kill, a reboot mid-AP, a netplan/NM reclaim of the
# radio — leaves it behind. The no-uplink branch below then reads "already
# broadcasting, nothing to do" and silently never starts the AP again. The box
# sits with no network and no AP, forever, saying nothing (ops1 2026-08-09: after
# several manual start/stop/join cycles the auto-broadcast stopped firing).
#
# Truth = the interface is in AP mode, or hostapd is running against our conf.
# If the flag disagrees with reality, the flag is wrong: clear it and carry on so
# the normal start path can run.
ap_really_up(){
    _if="$(command -v iw >/dev/null 2>&1 && iw dev 2>/dev/null | awk '/Interface/{print $2; exit}')"
    if [ -n "$_if" ] && iw dev "$_if" info 2>/dev/null | grep -q "type AP"; then
        return 0
    fi
    pgrep -f "takwerx-hostapd.conf" >/dev/null 2>&1 && return 0
    return 1
}
AP_UP(){
    if ap_really_up; then
        [ -f "$ACTIVE_FLAG" ] || touch "$ACTIVE_FLAG" 2>/dev/null   # reality wins
        return 0
    fi
    if [ -f "$ACTIVE_FLAG" ]; then
        # Stale marker from an AP that is no longer up. Drop it (and any manual
        # claim it was carrying) so auto-broadcast is not wedged off.
        rm -f "$ACTIVE_FLAG" "$MANUAL_FLAG" 2>/dev/null
    fi
    return 1
}

if uplink_ok; then
    rm -f "$NOUP_SINCE"
    # Never tear down an AP the operator raised on purpose. The Start button exists
    # precisely so it can be used while the box still has a working uplink (that is
    # how you reach the console to press it), and this watcher used to kill it within
    # 30s — the AP came up, the operator's laptop had not even finished a scan, and
    # it was gone (ops1 2026-08-09: up 18:04:05, stopped 18:04:12). Only the console's
    # Stop button, or `tak-setup-ap.sh stop`, clears MANUAL_FLAG.
    if AP_UP && [ ! -f "$MANUAL_FLAG" ]; then
        # Go through systemd, NOT the engine directly. takwerx-setup-ap.service is
        # Type=oneshot RemainAfterExit=yes, so calling "$ENGINE" behind systemd's back
        # left the unit reading "active (exited)" while the AP was actually down —
        # and systemd then treats every later `systemctl start` as a no-op, silently
        # killing the console's Start button until someone issues a manual stop
        # (ops1 2026-08-09: unit active(exited), AP down, start did nothing).
        systemctl stop takwerx-setup-ap.service >/dev/null 2>&1
    fi
    exit 0
fi

# No uplink.
if AP_UP; then
    exit 0                         # already broadcasting; wait for uplink to return
fi

# Pick the grace window: boot vs runtime.
UPTIME_S=$(cut -d. -f1 /proc/uptime 2>/dev/null || echo 9999)
if [ "$UPTIME_S" -le "$BOOT_GRACE" ]; then
    exit 0                         # still inside the boot connect window
fi

# Track how long we've had no uplink.
if [ ! -f "$NOUP_SINCE" ]; then
    now > "$NOUP_SINCE"
    exit 0
fi
SINCE=$(cat "$NOUP_SINCE" 2>/dev/null || echo 0)
ELAPSED=$(( $(now) - SINCE ))

# Fresh-boot-with-no-wifi ⇒ immediate (we're just past BOOT_GRACE, no client
# connected). Runtime drop ⇒ require RUN_GRACE of sustained no-uplink.
if [ "$UPTIME_S" -le $(( BOOT_GRACE + 60 )) ] || [ "$ELAPSED" -ge "$RUN_GRACE" ]; then
    # restart, not start: if a previous teardown left the unit stale-active, `start`
    # is a no-op and the AP would never come up again. restart always runs ExecStart
    # (and ExecStop first, which is harmless when already down).
    systemctl restart takwerx-setup-ap.service >/dev/null 2>&1
fi
