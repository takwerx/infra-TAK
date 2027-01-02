#!/usr/bin/env bash
# connectivity-anchor-bootstrap.sh — Connectivity Wizard (v10.1.0) anchor VPS bootstrap
#
# Stands up the public "mailbox" that a CGNAT or portable infra-TAK box dials OUT to:
#   internet client ──▶ anchor public IP :80/:443/:8089/:8443/:8446 (+ video) ──kernel DNAT──▶ WireGuard ──▶ box
#
# The forward is PURE L4 (kernel PREROUTING DNAT over a WireGuard p2p tunnel).
# The anchor has no TLS stack in the path at all — TAK's mutual-TLS handshake
# passes through UNTOUCHED. See TE-v10.1.0-anchor-l4-passthrough.md for the
# proof procedure (cert-fingerprint + client-CA comparison + live enrollment).
#
# Target: a tiny always-free VPS (Oracle Free Tier Ubuntu 22.04 / Oracle Linux;
# apt and dnf both handled; x86 or ARM64 — everything here is arch-neutral).
# Run as root ON THE ANCHOR VPS, not on the infra-TAK box.
#
# Usage:
#   ./connectivity-anchor-bootstrap.sh setup
#   ./connectivity-anchor-bootstrap.sh add-box <box-wireguard-public-key>
#   ./connectivity-anchor-bootstrap.sh add-box <key> --public-ip-private-addr <relay private IP>
#   ./connectivity-anchor-bootstrap.sh remove-box <box-wireguard-public-key>
#   ./connectivity-anchor-bootstrap.sh remove-slot <n>      (free a place by number)
#   ./connectivity-anchor-bootstrap.sh list-boxes
#   ./connectivity-anchor-bootstrap.sh keep-source <box tunnel IP>   (ops #2095: TCP keeps the client's real address)
#   ./connectivity-anchor-bootstrap.sh mask-source <box tunnel IP>   (back to the old behaviour)
#   ./connectivity-anchor-bootstrap.sh status
#
# One relay can carry MORE THAN ONE box (v10.4.9, ops #1495). The first box is "slot 1"
# exactly as before: tunnel 172.31.99.2, forwards that match ANY destination address on
# the relay. A second box needs its OWN public IP on the relay (TAK's streaming port
# 8089 carries no SNI, so the relay cannot tell two boxes apart by name; the only thing
# that differs is the address the client dialled). In the cloud console you give the
# relay's network card a second private IP with its own public IP; then
# `add-box <key> --public-ip-private-addr <that private IP>` makes slot 2, 3, ...:
# tunnel 172.31.99.3, 172.31.99.4, ... and forwards that match only `-d <that IP>`.
# Slot rules are inserted ABOVE slot 1's catch-all, so they win for their own address.
#
# Cloud-side reminder (the script cannot do this for you): open ingress in the
# provider firewall (OCI Security List / NSG) for BOTH udp/51820 and udp/443 (the
# tunnel and its alternate — the box dials the one it was configured with, so the
# other being closed strands it), plus tcp/{80,443,8089,8443,8446} and, if you
# stream, tcp/{8554,8322} + udp/8890, tcp+udp/{8189,8190} for WebRTC (MediaMTX
# WebRTC-over-TCP, CloudTAK Go Live), and tcp/8449 if you run ATLAS MDM. The setup
# run prints the exact list at the end. (The :5099 prober is tunnel-only since
# v10.1.3 — no cloud ingress.)

set -euo pipefail

WG_IF="wg0"
# Field-proven default (2026-07-07, fire-station Starlink): restrictive guest networks
# filter uncommon high UDP ports (51820) but pass UDP 443 — it looks like HTTPS/QUIC.
# 443 is the portable-survivor default; override with WG_PORT=51820 on permissive networks.
WG_PORT="${WG_PORT:-443}"
# The relay serves BOTH udp ports and redirects the alternate to the live one, so a
# box can switch without touching the cloud firewall. Defined here (not inside
# apply_forward_rules) because the UDP forward loop has to exclude both.
WG_ALT_PORT=$([ "${WG_PORT}" = "443" ] && echo 51820 || echo 443)
WG_NET="172.31.99.0/24"          # deliberately NOT in 100.64/10 — must never collide with carrier CGNAT space
ANCHOR_WG_IP="172.31.99.1"
BOX_WG_IP="172.31.99.2"
TAK_PORTS="${TAK_PORTS:-8089 8443 8446}"   # streaming / Marti+WebTAK / cert enrollment
WEB_PORTS="${WEB_PORTS:-80 443}"           # Caddy: Let's Encrypt ACME challenge + all web UIs
                                           # (Portal, Authentik, CloudTAK, console). Without these a
                                           # relayed box can never get a cert or serve the web side.
# v10.1.10: MediaMTX video. The configurator offers RTSP, RTSPS and SRT, so a relayed
# box carries all three.
MEDIA_PORTS="${MEDIA_PORTS:-8554 8322}"    # 8554 RTSP · 8322 RTSPS
# v10.1.28: EUD Remote Assist. CoTURN listens on 3479 (the Remote-Assist fleet
# constant — 3478 is NetBird's) for TCP and UDP, and relays the actual media over
# the UDP range pinned in our turnserver.conf (min-port=50000/max-port=50050).
# Without these a relayed box can run Remote Assist locally but no remote peer can
# ever complete NAT traversal through the relay.
# v10.1.52 (GH #62): 8448 is the EUD Remote Assist DEVICE API — the port the
# enrolment QR itself encodes (PUBLIC_BASE_URL=https://<host>:8448). It was opened in
# the box firewall and baked into the QR, but named in NO forward list here, so on a
# relayed box the phone dialled a port the relay never forwarded and reported only
# "Unable to connect". The admin portal is on 443 and worked throughout, which is what
# made it look like a device or app problem. Reported by Eggman1414, who diagnosed it
# to this script and fixed it by hand with the equivalent DNAT + FORWARD pair.
#
# Note this is a DIFFERENT QR from ATAK/iTAK certificate enrolment (8446, in TAK_PORTS
# above and forwarded since day one). Both are "scan a QR to enrol", which is why a
# relay walkthrough that exercised 8446 gave no signal about 8448.
RA_PORTS="${RA_PORTS:-3479 8448}"          # 3479 CoTURN STUN/TURN control · 8448 device API (QR target)
RA_UDP_RANGE="${RA_UDP_RANGE:-50000:50050}"  # CoTURN relayed media (pinned range)
# v10.2.9 (GH #92): 8449 is the ATLAS MDM device channel. Its provisioning QR points the
# tablet at https://atlas.<fqdn>:8449, and the module opens 8449 in the box firewall, but
# no forward list here named it: the same gap as 8448 above. On a relayed box the tablet
# fetched the agent over 80, installed it, then timed out on 8449 ("enrollment failed -
# SocketTimeoutException ... port 8449"). Reported by Eggman1414 again. Every ATLAS
# deployment on a box shares this one port (Caddy picks the deployment by SNI).
MDM_PORTS="${MDM_PORTS:-8449}"             # ATLAS MDM device channel (mutual TLS, QR target)
# v10.2.9 (GH #92 follow-up): the same gap again, for video. TAK Video Restreamer streams
# RTSPS on 8555 and RTMP on 1935 (its RTSP 8554 and SRT 8890 are MediaMTX's, already
# here), and CloudTAK's video server takes RTSP on 18554, RTMP on 11935 and SRT on 18890
# (UDP, below). Each module opens its ports in the box firewall and the README lists them
# as public, but no forward list here named them, so a relayed box silently dropped
# every publisher and player on those ports. RTSP crosses the relay over TCP, as for
# MediaMTX. tests/test_relay_forwards_module_ports.py now checks every port a module
# declares against these lists, so the next module can't miss them.
# ops #473: and once more for 9997. CloudTAK puts :9997 on EVERY media URL it builds
# (video-service.ts), so opening a video from a CoT marker makes CloudTAK's API call
# https://<video name>:9997 to create the stream. The box's Caddy answers there, but no
# forward list here named it, so on a relayed box the call timed out and CloudTAK said
# "Failed to generate proxy stream" (nuc, Nov 3). 9997 is TLS-only behind Caddy, same as 443.
VIDEO_PORTS="${VIDEO_PORTS:-8555 1935 18554 11935 9997}"   # TVR RTSPS · TVR RTMP · CloudTAK RTSP · CloudTAK RTMP · CloudTAK video control (Caddy)
TRACCAR_PORTS="${TRACCAR_PORTS:-5027 5023 5013 5004 5020 5011 5093}"   # Traccar hardware trackers: Teltonika · GT06 · H02 · Queclink GL200 · Meitrack · Suntech · Watch (only when ticked in the module)
# v10.1.28: the console's own port, so a relayed box has the SAME direct-IP
# backdoor every other box has (README "Recovery / backdoor"). Not forwarding it
# gave relayed boxes a quietly different security posture from the rest of the
# fleet — and made the documented recovery path impossible on exactly the boxes
# least able to fall back on anything else. Parity is the rule: open on a Standard
# box, closed by Hardening W1, which drops it at the box's own firewall whether it
# arrives over the tunnel or off the LAN.
CONSOLE_PORT="${CONSOLE_PORT:-5001}"       # infra-TAK console (W1 closes it box-side)
# ops #2242: WebRTC media. MediaMTX's "WebRTC over TCP" option listens on 8189/tcp (the
# mediamtx-installer v2.1.28 release, ops #2224), and CloudTAK Go Live opens 8189 on tcp and
# udp for its ICE media (ops #1813), or 8190 when a stand-alone MediaMTX already holds 8189
# (ops #2123). No forward list here named either port, so behind a relay the browser could
# reach the page on 443 but its ICE connection to :8189 was refused (lab check: tcp/443 and
# tcp/8554 passed, tcp/8189 refused). Both ports go in the TCP and the UDP lists below.
WEBRTC_PORTS="${WEBRTC_PORTS:-8189 8190}"  # WebRTC ICE: MediaMTX over TCP + CloudTAK Go Live (8190 = alternate)
FWD_PORTS="$WEB_PORTS $TAK_PORTS $MEDIA_PORTS $RA_PORTS $MDM_PORTS $VIDEO_PORTS $TRACCAR_PORTS $WEBRTC_PORTS $CONSOLE_PORT"   # TCP forwards
# UDP forwards. SRT is UDP by protocol design, and until v10.1.10 this script only ever
# wrote `-p tcp` rules — which made SRT look like something a relay fundamentally could
# not carry. It isn't: DNAT handles UDP, the MASQUERADE and ESTABLISHED/RELATED rules
# below are protocol-agnostic, and WireGuard carries UDP natively. It was simply never
# written. RTSP's UDP transport (8000/8001) stays out on purpose — our MediaMTX ships
# `rtspTransports: [tcp]`, so no client negotiates it.
UDP_FWD_PORTS="${UDP_FWD_PORTS:-8890 3479 18890 5000 8189 8190}"   # 8890 SRT · 3479 CoTURN control · 18890 CloudTAK SRT · 5000 MeshRelay phones · 8189/8190 WebRTC ICE (ops #2242)
PROBER_PORT="5099"
PROBER_DIR="/opt/takwerx-prober"
PROBER_TOKEN_FILE="/etc/takwerx-prober.token"
WG_DIR="${WG_DIR:-/etc/wireguard}"
# v10.4.9 (ops #1495): boxes 2..N on the same relay, one line per box:
#   <slot> TAB <box tunnel IP> TAB <relay private IP the box owns> TAB <box WireGuard key>
# Slot 1 is never in this file (it keeps today's no-`-d` rules), so a relay built before
# this release has no file and behaves exactly as it did.
SLOTS_FILE="${SLOTS_FILE:-/etc/takwerx-relay-slots}"
# ops #2095: boxes whose TCP keeps the client's real address (see keep_source_for).
KEEPSRC_FILE="${KEEPSRC_FILE:-/etc/takwerx-relay-keep-source}"
# ops #2280: one line per box 2..N that holds a box key: tunnel IP <TAB> authorized_keys file.
BOXKEYS_FILE="${BOXKEYS_FILE:-/etc/takwerx-relay-box-keys}"
MAX_SLOT=16
IPS_HELPER="${IPS_HELPER:-/usr/local/sbin/takwerx-relay-ips}"
SYSTEMD_DIR="${SYSTEMD_DIR:-/etc/systemd/system}"

[ "$(id -u)" = "0" ] || { echo "Run as root (sudo)."; exit 1; }

pkg_install() {
    if command -v apt-get >/dev/null 2>&1; then
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$@"
    elif command -v dnf >/dev/null 2>&1; then
        dnf install -y -q "$@"
    else
        echo "No apt-get or dnf found — unsupported base image."; exit 1
    fi
}

public_ip() {
    curl -s4 --max-time 8 ifconfig.me 2>/dev/null || hostname -I | awk '{print $1}'
}

# Insert an iptables rule only if it is not already present (idempotent re-runs).
ipt_ensure() {
    local table="$1"; shift
    if ! iptables -t "$table" -C "$@" 2>/dev/null; then
        iptables -t "$table" -I "$@"
    fi
}

# Make the rules survive a reboot. A fresh cloud image can hold no package list for "universe",
# where iptables-persistent lives: the install then failed with the error hidden, and every rule
# was gone after the first reboot (ops #1495 box test on a fresh Ubuntu 22.04 relay). So refresh
# the list first, and say so when the package still cannot be had.
ensure_persistence() {
    command -v netfilter-persistent >/dev/null 2>&1 && return 0
    if command -v apt-get >/dev/null 2>&1; then
        apt-get update -qq >/dev/null 2>&1 || true
    fi
    DEBIAN_FRONTEND=noninteractive pkg_install iptables-persistent >/dev/null 2>&1 || true
    if ! command -v netfilter-persistent >/dev/null 2>&1 && [ ! -f /etc/sysconfig/iptables ]; then
        echo "! The relay rules cannot be saved here (no iptables-persistent), so they are gone after a reboot. Run the relay re-assert, or install iptables-persistent by hand."
    fi
    return 0
}

persist_iptables() {
    if command -v netfilter-persistent >/dev/null 2>&1; then
        netfilter-persistent save >/dev/null 2>&1 || true
    elif command -v service >/dev/null 2>&1 && [ -f /etc/sysconfig/iptables ]; then
        service iptables save >/dev/null 2>&1 || true
    fi
}

# The relay's default-route network card and its primary address (used to refuse a
# second box that names the relay's own main address, which would hijack slot 1).
nic_name() {
    ip -o -4 route show to default 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1); exit}}'
}
primary_ip() {
    ip -o -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="src"){print $(i+1); exit}}'
}

# Put a slot's private IP on the network card so the relay owns it, now and after a
# reboot (a small unit re-adds every address in SLOTS_FILE). Never fatal: DNAT does not
# need the address on the card, and a failure here must not stop the relay setup.
ensure_nic_ip() {
    local addr="$1" nic
    nic=$(nic_name)
    if [ -z "$nic" ]; then
        echo "  ⚠ could not find the relay's network card — add ${addr} to it by hand if the box is unreachable"
        return 0
    fi
    ip -o -4 addr show dev "$nic" 2>/dev/null | grep -qw "$addr" || ip addr add "${addr}/32" dev "$nic" 2>/dev/null \
        || echo "  ⚠ could not add ${addr} to ${nic}"
    write_ips_unit
}

write_ips_unit() {
    [ -w "$(dirname "$IPS_HELPER")" ] || return 0
    cat > "$IPS_HELPER" <<IPSEOF
#!/bin/sh
# takwerx: re-add the relay private IPs of boxes 2..N after a reboot (written by the
# connectivity-anchor bootstrap; reads ${SLOTS_FILE}).
nic=\$(ip -o -4 route show to default | awk '{for(i=1;i<NF;i++) if(\$i=="dev"){print \$(i+1); exit}}')
[ -n "\$nic" ] || exit 0
[ -s ${SLOTS_FILE} ] || exit 0
while IFS="$(printf '\t')" read -r slot tip pip key; do
    [ -n "\$pip" ] || continue
    ip -o -4 addr show dev "\$nic" | grep -qw "\$pip" || ip addr add "\$pip/32" dev "\$nic"
done < ${SLOTS_FILE}
exit 0
IPSEOF
    chmod 755 "$IPS_HELPER"
    if [ -d "$SYSTEMD_DIR" ] && [ -w "$SYSTEMD_DIR" ]; then
        cat > "$SYSTEMD_DIR/takwerx-relay-ips.service" <<UNITEOF
[Unit]
Description=takwerx relay: extra private IPs for boxes 2..N
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=${IPS_HELPER}

[Install]
WantedBy=multi-user.target
UNITEOF
        systemctl daemon-reload >/dev/null 2>&1 || true
        systemctl enable takwerx-relay-ips >/dev/null 2>&1 || true
    fi
}

# The forward rules for ONE box. $1 = the box's tunnel IP. $2 (optional) = the relay
# private IP that box owns: with it every DNAT rule also matches `-d <that IP>`, so two
# boxes on one relay are told apart by the address the client dialled (slot 2+). With no
# $2 the rules match any destination address, byte for byte as before (slot 1).
forward_rules_for_box() {
    local box_ip="$1" dst_ip="${2:-}"
    local d=()
    [ -z "$dst_ip" ] || d=(-d "$dst_ip")
    for p in $FWD_PORTS; do
        ipt_ensure nat PREROUTING ${d[@]+"${d[@]}"} -p tcp --dport "$p" -j DNAT --to-destination "${box_ip}:${p}"
        # Oracle images ship a FORWARD chain ending in REJECT — insert, don't append.
        ipt_ensure filter FORWARD -d "$box_ip" -p tcp --dport "$p" -j ACCEPT
    done
    # UDP forwards (SRT). Guarded against the WireGuard ports: DNAT'ing the port the
    # tunnel itself listens on would send the dial-in down the tunnel it is trying to
    # establish and strand the relay.
    for p in $UDP_FWD_PORTS; do
        if [ "$p" = "$WG_PORT" ] || [ "$p" = "$WG_ALT_PORT" ]; then
            echo "  ⚠ skipping UDP $p — that is the WireGuard tunnel port"
            continue
        fi
        ipt_ensure nat PREROUTING ${d[@]+"${d[@]}"} -p udp --dport "$p" -j DNAT --to-destination "${box_ip}:${p}"
        ipt_ensure filter FORWARD -d "$box_ip" -p udp --dport "$p" -j ACCEPT
    done
    # UDP RANGE forwards (CoTURN relayed media). A range needs a PORT-LESS DNAT
    # target: `--to-destination IP:min-max` remaps to an arbitrary port inside the
    # range, which breaks TURN — the peer must reach the exact port CoTURN handed
    # out in its allocation. `--to-destination IP` with no port preserves the
    # original destination port, which is what a media relay requires.
    for r in $RA_UDP_RANGE; do
        ipt_ensure nat PREROUTING ${d[@]+"${d[@]}"} -p udp --dport "$r" -j DNAT --to-destination "$box_ip"
        ipt_ensure filter FORWARD -d "$box_ip" -p udp --dport "$r" -j ACCEPT
    done
    ipt_ensure nat POSTROUTING -o "$WG_IF" -d "$box_ip" -j MASQUERADE
    # ops #2095: a box that has its return routes in place (it told the console, the console
    # told us with `keep-source`) gets TCP with the client's real address. This RETURN rule is
    # put above the MASQUERADE rule, so only TCP skips it; UDP stays masqueraded. A box that is
    # not in KEEPSRC_FILE behaves exactly as before.
    if keep_source_for "$box_ip"; then
        ipt_ensure nat POSTROUTING -o "$WG_IF" -d "$box_ip" -p tcp -j RETURN
        keep_source_spoof_guard
    else
        iptables -t nat -D POSTROUTING -o "$WG_IF" -d "$box_ip" -p tcp -j RETURN 2>/dev/null || true
    fi
    ipt_ensure filter FORWARD -s "$box_ip" -m state --state ESTABLISHED,RELATED -j ACCEPT
}

# ops #2095: tunnel addresses (one per line) whose TCP is forwarded with the client's real
# source address. No file means every box is masqueraded, as in every earlier release.
keep_source_for() {
    [ -s "$KEEPSRC_FILE" ] && grep -qxF -- "$1" "$KEEPSRC_FILE"
}

# With real client addresses in the tunnel, a packet from the internet that CLAIMS a tunnel
# source address (172.31.99.x) would reach the box looking like the relay or another box,
# and the box never bans those. Only wg0 may carry tunnel sources through this relay.
keep_source_spoof_guard() {
    ipt_ensure filter FORWARD ! -i "$WG_IF" -s 172.31.99.0/24 -j DROP
}

# Once a relay carries a second box, no box may reach another box THROUGH the relay.
# Each peer's AllowedIPs is only its own tunnel /32, but a compromised box that rewrites
# its own config could still send to another box's tunnel address, and the per-box FORWARD
# accepts below match any source. This DROP (traffic in on wg0 and out on wg0) is kept as
# the FIRST FORWARD rule: later `ipt_ensure` inserts go above older rules, so it is
# removed and put back on top after every change. Replies to inbound traffic go
# eth0 -> wg0 and wg0 -> eth0, never wg0 -> wg0, so they are not affected. A relay
# with one box never gets this rule (its dump stays exactly what it was).
ensure_wg_isolation() {
    while iptables -t filter -C FORWARD -i "$WG_IF" -o "$WG_IF" -j DROP 2>/dev/null; do
        iptables -t filter -D FORWARD -i "$WG_IF" -o "$WG_IF" -j DROP
    done
    iptables -t filter -I FORWARD 1 -i "$WG_IF" -o "$WG_IF" -j DROP
}

# Every box after the first, from SLOTS_FILE. Called AFTER slot 1's rules on purpose:
# `ipt_ensure` inserts at the top, so a slot's `-d <its IP>` rule lands above slot 1's
# catch-all for the same port and wins for that address.
apply_slot_rules() {
    [ -s "$SLOTS_FILE" ] || return 0
    local slot tip pip key any=0
    while IFS=$'\t' read -r slot tip pip key; do
        [ -n "$slot" ] && [ -n "$tip" ] && [ -n "$pip" ] || continue
        forward_rules_for_box "$tip" "$pip"
        ensure_nic_ip "$pip"
        any=1
    done < "$SLOTS_FILE"
    [ "$any" = 0 ] || ensure_wg_isolation
}

apply_forward_rules() {
    # DNAT the TAK ports to the box's overlay IP. MASQUERADE on the tunnel so the
    # return path works without policy routing on the box. Known v1 tradeoff: TAK
    # sees the anchor's overlay IP as the client source, not the client's real IP.
    forward_rules_for_box "$BOX_WG_IP"
    apply_slot_rules
    # Anchor-local inbound: WireGuard dial-in (Oracle INPUT chain also ends in REJECT).
    ipt_ensure filter INPUT -p udp --dport "$WG_PORT" -j ACCEPT
    # v10.1.3: the prober is reachable ONLY over the tunnel (it binds the wg0 overlay
    # IP) — accept on wg0 and strip the public accept that earlier bootstraps added.
    ipt_ensure filter INPUT -i "$WG_IF" -p tcp --dport "$PROBER_PORT" -j ACCEPT
    iptables -t filter -D INPUT -p tcp --dport "$PROBER_PORT" -j ACCEPT 2>/dev/null || true
    # Serve WireGuard on BOTH udp/443 and udp/51820, whichever is primary: cellular
    # carriers run QUIC-aware middleboxes that eat non-QUIC udp/443 return traffic
    # (field-hit 2026-07-11: AT&T hotspot — box's initiations arrived, anchor's
    # responses never delivered; the identical exchange works on udp/51820), while
    # some restrictive venue firewalls allow ONLY 443. Redirect the alternate port
    # to the primary so a box can use either endpoint port without reprovisioning.
    ipt_ensure filter INPUT -p udp --dport "$WG_ALT_PORT" -j ACCEPT
    ipt_ensure nat PREROUTING -p udp --dport "$WG_ALT_PORT" -j REDIRECT --to-ports "$WG_PORT"
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q 'Status: active'; then
        ufw allow "${WG_PORT}/udp" >/dev/null
        ufw allow "${WG_ALT_PORT}/udp" >/dev/null
        ufw delete allow "${PROBER_PORT}/tcp" >/dev/null 2>&1 || true
        for p in $FWD_PORTS; do ufw allow "${p}/tcp" >/dev/null; done
        for p in $UDP_FWD_PORTS; do
            [ "$p" = "$WG_PORT" ] || [ "$p" = "$WG_ALT_PORT" ] || ufw allow "${p}/udp" >/dev/null
        done
        for r in $RA_UDP_RANGE; do ufw allow "${r}/udp" >/dev/null; done
    fi
    persist_iptables
}

write_prober() {
    mkdir -p "$PROBER_DIR"
    # v10.1.3: dedicated no-login system user — the prober never runs as root.
    id -u takwerx-prober >/dev/null 2>&1 || useradd -r -M -s /usr/sbin/nologin takwerx-prober
    if [ ! -s "$PROBER_TOKEN_FILE" ]; then
        head -c 24 /dev/urandom | base64 | tr -d '=+/' > "$PROBER_TOKEN_FILE"
    fi
    chown takwerx-prober "$PROBER_TOKEN_FILE"
    chmod 400 "$PROBER_TOKEN_FILE"
    cat > "$PROBER_DIR/prober.py" <<'PYEOF'
#!/usr/bin/env python3
"""takwerx VERIFY prober (v10.1.0 seed; v10.1.3 hardening) — answers 'can the public
internet TCP-connect to these ports on this host?' from the anchor's outside vantage.
GET /probe?host=<ip-or-fqdn>&ports=8089,8443,8446&token=<token>
Token-gated; ports restricted to the TAK/console set; targets restricted to publicly
routable addresses (a probe of metadata/RFC1918/overlay space answers a question the
prober exists to answer only about the public internet — and is an SSRF oracle);
binds the wg0 overlay IP, so only tunnel peers can reach it at all."""
import hmac, ipaddress, json, os, re, socket, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

TOKEN = open('/etc/takwerx-prober.token').read().strip()
ALLOWED_PORTS = {80, 443, 5001, 8089, 8443, 8446}
HOST_RE = re.compile(r'^[A-Za-z0-9.\-]{1,253}$')

def resolve_public(host):
    """Resolve once and return the first address, or None unless EVERY resolved
    address is publicly routable (kills 169.254.169.254, RFC1918, CGNAT, loopback,
    the WG overlay — and multi-record rebinding tricks). Connect to the returned
    IP, never re-resolve the name."""
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except OSError:
        return None
    addrs = [i[4][0] for i in infos]
    if not addrs:
        return None
    for a in addrs:
        if not ipaddress.ip_address(a).is_global:
            return None
    return addrs[0]

class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlparse(self.path)
        if u.path != '/probe':
            return self._send(404, {'error': 'not found'})
        q = parse_qs(u.query)
        token = (q.get('token') or [''])[0]
        if not hmac.compare_digest(token, TOKEN):
            time.sleep(1)
            return self._send(403, {'error': 'bad token'})
        host = (q.get('host') or [''])[0]
        if not HOST_RE.match(host):
            return self._send(400, {'error': 'bad host'})
        target = resolve_public(host)
        if not target:
            return self._send(400, {'error': 'host not publicly routable'})
        try:
            ports = [int(p) for p in (q.get('ports') or [''])[0].split(',') if p][:8]
        except ValueError:
            return self._send(400, {'error': 'bad ports'})
        if not ports or any(p not in ALLOWED_PORTS for p in ports):
            return self._send(400, {'error': 'ports restricted to %s' % sorted(ALLOWED_PORTS)})
        results = {}
        for p in ports:
            try:
                with socket.create_connection((target, p), timeout=4):
                    results[str(p)] = 'green'
            except OSError as ex:
                results[str(p)] = 'red: %s' % getattr(ex, 'strerror', str(ex))
        self._send(200, {'host': host, 'results': results, 'vantage': 'anchor-public'})

if __name__ == '__main__':
    ThreadingHTTPServer((os.environ.get('PROBER_BIND', '127.0.0.1'), 5099), H).serve_forever()
PYEOF
    chmod 755 "$PROBER_DIR/prober.py"
    # v10.1.3: non-root, tunnel-only. Binds the wg0 overlay IP (After= the tunnel;
    # Restart=always rides out a bind race at boot). TLS stays a future build.
    cat > /etc/systemd/system/takwerx-prober.service <<EOF
[Unit]
Description=takwerx VERIFY reachability prober
After=network-online.target wg-quick@${WG_IF}.service

[Service]
User=takwerx-prober
Environment=PROBER_BIND=${ANCHOR_WG_IP}
ExecStart=/usr/bin/python3 $PROBER_DIR/prober.py
Restart=always
RestartSec=3
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable --now takwerx-prober >/dev/null
    systemctl restart takwerx-prober >/dev/null 2>&1 || true
}

cmd_setup() {
    echo "── anchor setup ──"
    pkg_install wireguard-tools curl || pkg_install wireguard curl
    echo 'net.ipv4.ip_forward=1' > /etc/sysctl.d/99-takwerx-anchor.conf
    sysctl -p /etc/sysctl.d/99-takwerx-anchor.conf >/dev/null
    mkdir -p "$WG_DIR"; chmod 700 "$WG_DIR"
    if [ ! -s "$WG_DIR/anchor.key" ]; then
        (umask 077; wg genkey > "$WG_DIR/anchor.key")
        wg pubkey < "$WG_DIR/anchor.key" > "$WG_DIR/anchor.pub"
    fi
    if [ ! -s "$WG_DIR/$WG_IF.conf" ]; then
        cat > "$WG_DIR/$WG_IF.conf" <<EOF
[Interface]
Address = ${ANCHOR_WG_IP}/24
ListenPort = ${WG_PORT}
MTU = 1280
PrivateKey = $(cat "$WG_DIR/anchor.key")
EOF
        chmod 600 "$WG_DIR/$WG_IF.conf"
    fi
    systemctl enable --now "wg-quick@${WG_IF}" >/dev/null
    apply_forward_rules
    write_prober
    # Persist the DNAT/forward/INPUT rules across reboots (Oracle images don't by default).
    ensure_persistence
    persist_iptables
    local pub_ip; pub_ip=$(public_ip)
    echo ""
    echo "✓ Anchor is up.  Public IP: ${pub_ip}"
    echo "  WireGuard public key : $(cat "$WG_DIR/anchor.pub")"
    echo "  Forwarded ports      : tcp ${FWD_PORTS} · udp ${UDP_FWD_PORTS} → ${BOX_WG_IP} (kernel DNAT, no TLS in path)"
    echo "  VERIFY prober        : http://${ANCHOR_WG_IP}:${PROBER_PORT}/probe (tunnel-only)  token: $(cat "$PROBER_TOKEN_FILE")"
    echo ""
    echo "NEXT: 1) open udp/{${WG_PORT},${WG_ALT_PORT},${UDP_FWD_PORTS// /,}} AND tcp/{${FWD_PORTS// /,}} in the cloud"
    echo "         provider firewall (OCI NSG / Security List) — the script cannot reach that."
    echo "         ⚠ udp/443 AND tcp/443 are BOTH needed — different protocols (tunnel vs HTTPS)."
    echo "         ⚠ OCI TRAP: put the port in DESTINATION Port Range, leave SOURCE blank."
    echo "         A port in the Source field matches nothing and silently drops all traffic."
    echo "      2) on the infra-TAK box: wg genkey, then run:  $0 add-box <box-public-key>"
}

# Validate the relay private IP a second box owns. Returns 0 if usable.
slot_ip_ok() {
    local addr="$1" o o1 o2 o3 o4
    if ! [[ "$addr" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]]; then
        echo "✗ '$addr' is not an IPv4 address."; return 1
    fi
    o1=$((10#${BASH_REMATCH[1]})); o2=$((10#${BASH_REMATCH[2]})); o3=$((10#${BASH_REMATCH[3]})); o4=$((10#${BASH_REMATCH[4]}))
    for o in $o1 $o2 $o3 $o4; do
        [ "$o" -le 255 ] || { echo "✗ '$addr' is not an IPv4 address."; return 1; }
    done
    if ! { [ "$o1" = 10 ] || { [ "$o1" = 172 ] && [ "$o2" -ge 16 ] && [ "$o2" -le 31 ]; } || { [ "$o1" = 192 ] && [ "$o2" = 168 ]; }; }; then
        echo "✗ ${addr} is not a private address. Use the SECOND PRIVATE IP you gave the relay's network card in the cloud console."
        return 1
    fi
    if [ "$o1.$o2.$o3" = "172.31.99" ]; then
        echo "✗ ${addr} is inside the tunnel network (${WG_NET})."
        return 1
    fi
    if [ "$addr" = "$(primary_ip)" ]; then
        echo "✗ ${addr} is the relay's MAIN address, which belongs to box 1. Use the second private IP."
        return 1
    fi
    slot_ip_in_card_subnet "$addr" || return 1
    return 0
}

# Dotted IPv4 -> integer (the caller has already checked the format).
ip_to_int() {
    local a b c d
    IFS=. read -r a b c d <<<"$1"
    echo $(( (10#$a << 24) | (10#$b << 16) | (10#$c << 8) | 10#$d ))
}

# The address must sit inside the relay card's own subnet and must not be that subnet's
# network address, broadcast address or gateway. A typo like the gateway would be put on
# the card and the relay would lose its route out (every box behind it goes offline).
# If the card's subnet cannot be read, refuse: a wrong address here is worse than a retry.
slot_ip_in_card_subnet() {
    local addr="$1" pip nic cidr plen gw mask net bcast v
    pip=$(primary_ip); nic=$(nic_name)
    if [ -z "$pip" ] || [ -z "$nic" ]; then
        echo "✗ Cannot read the relay's network card, so ${addr} cannot be checked. Nothing was changed."
        return 1
    fi
    cidr=$(ip -o -4 addr show dev "$nic" 2>/dev/null | awk -v p="$pip" '{for(i=1;i<NF;i++) if($i=="inet"){split($(i+1),a,"/"); if(a[1]==p){print $(i+1); exit}}}')
    plen="${cidr#*/}"
    if ! [[ "$cidr" == */* && "$plen" =~ ^[0-9]{1,2}$ ]] || [ "$plen" -lt 8 ] || [ "$plen" -gt 30 ]; then
        echo "✗ Cannot read the relay card's subnet, so ${addr} cannot be checked. Nothing was changed."
        return 1
    fi
    mask=$(( (0xFFFFFFFF << (32 - plen)) & 0xFFFFFFFF ))
    net=$(( $(ip_to_int "$pip") & mask ))
    bcast=$(( net | (~mask & 0xFFFFFFFF) ))
    v=$(ip_to_int "$addr")
    if [ "$v" -lt "$net" ] || [ "$v" -gt "$bcast" ]; then
        echo "✗ ${addr} is outside the relay card's own subnet (${cidr}). Use the second private IP you gave the card in the cloud console."
        return 1
    fi
    if [ "$v" -eq "$net" ] || [ "$v" -eq "$bcast" ]; then
        echo "✗ ${addr} is the subnet's network or broadcast address. Use the second private IP you gave the card."
        return 1
    fi
    gw=$(ip -o -4 route show to default 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="via"){print $(i+1); exit}}')
    if [ -n "$gw" ] && [ "$addr" = "$gw" ]; then
        echo "✗ ${addr} is the subnet's gateway. Adding it to the card would cut the relay off. Use the second private IP you gave the card."
        return 1
    fi
    # The first usable address is the gateway on every major cloud even when no default
    # route names it (OCI, AWS, Azure all reserve .1 in the subnet).
    if [ "$v" -eq $((net + 1)) ]; then
        echo "✗ ${addr} is the first address of the subnet, which the cloud keeps for its gateway. Use the second private IP you gave the card."
        return 1
    fi
    return 0
}

peer_in_conf() {
    grep -qF -- "$1" "$WG_DIR/$WG_IF.conf"
}

cmd_add_box() {
    local box_pub="" priv_ip="" want_slot=0
    while [ $# -gt 0 ]; do
        case "$1" in
            --public-ip-private-addr)
                [ $# -ge 2 ] || { echo "✗ --public-ip-private-addr needs the relay private IP."; exit 1; }
                priv_ip="$2"; want_slot=1; shift 2 ;;
            --public-ip-private-addr=*) priv_ip="${1#*=}"; want_slot=1; shift ;;
            -*) echo "✗ Unknown option: $1"; exit 1 ;;
            *) [ -z "$box_pub" ] || { echo "✗ Only one box key per call."; exit 1; }; box_pub="$1"; shift ;;
        esac
    done
    [ -n "$box_pub" ] || { echo "Usage: $0 add-box <box-wireguard-public-key> [--public-ip-private-addr <relay private IP>]"; exit 1; }
    # Nothing a box sends reaches a shell or a file as text before this check.
    [[ "$box_pub" =~ ^[A-Za-z0-9+/]{43}=$ ]] || { echo "✗ That is not a WireGuard public key."; exit 1; }
    local pub_ip; pub_ip=$(public_ip)
    # An empty value after the flag is an error, never a quiet fall-back to slot 1: that
    # would re-point box 1's tunnel address at the new key.
    if [ "$want_slot" = 1 ] && [ -z "$priv_ip" ]; then
        echo "✗ --public-ip-private-addr needs the relay private IP."; exit 1
    fi
    if [ "$want_slot" = 0 ]; then
        # Slot 1: unchanged from every earlier release.
        wg set "$WG_IF" peer "$box_pub" allowed-ips "${BOX_WG_IP}/32"
        if ! peer_in_conf "$box_pub"; then
            cat >> "$WG_DIR/$WG_IF.conf" <<EOF

[Peer]
PublicKey = ${box_pub}
AllowedIPs = ${BOX_WG_IP}/32
EOF
        fi
        print_box_conf "$BOX_WG_IP" "$pub_ip" 1
        return 0
    fi
    # Slot 2+: this box owns the relay private IP $priv_ip (its own public IP).
    slot_ip_ok "$priv_ip" || exit 1
    local slot="" tip="" s t i k used=" " n tab
    tab=$(printf '\t')
    if [ -s "$SLOTS_FILE" ]; then
        while IFS="$tab" read -r s t i k; do
            [ -n "$s" ] || continue
            used="$used$s "
            if [ "$k" = "$box_pub" ]; then
                if [ "$i" != "$priv_ip" ]; then
                    echo "✗ This box already has slot $s with relay IP $i. Run remove-box for it first to change the IP."
                    exit 1
                fi
                slot="$s"; tip="$t"
            elif [ "$i" = "$priv_ip" ]; then
                echo "✗ ${priv_ip} already belongs to another box on this relay (slot $s). Run remove-box for that box first, or give this box its own IP."
                exit 1
            fi
        done < "$SLOTS_FILE"
    fi
    if [ -z "$slot" ]; then
        for ((n = 2; n <= MAX_SLOT; n++)); do
            case "$used" in *" $n "*) continue ;; esac
            slot="$n"; break
        done
        [ -n "$slot" ] || { echo "✗ This relay already carries ${MAX_SLOT} boxes."; exit 1; }
        tip="172.31.99.$((slot + 1))"
        local tmp; tmp=$(mktemp "${SLOTS_FILE}.XXXXXX")
        [ ! -s "$SLOTS_FILE" ] || cat "$SLOTS_FILE" > "$tmp"
        printf '%s\t%s\t%s\t%s\n' "$slot" "$tip" "$priv_ip" "$box_pub" >> "$tmp"
        chmod 600 "$tmp"; mv "$tmp" "$SLOTS_FILE"
    fi
    wg set "$WG_IF" peer "$box_pub" allowed-ips "${tip}/32"
    if ! peer_in_conf "$box_pub"; then
        cat >> "$WG_DIR/$WG_IF.conf" <<EOF

[Peer]
PublicKey = ${box_pub}
AllowedIPs = ${tip}/32
EOF
    fi
    ensure_nic_ip "$priv_ip"
    forward_rules_for_box "$tip" "$priv_ip"
    ensure_wg_isolation
    persist_iptables
    print_box_conf "$tip" "$pub_ip" "$slot" "$priv_ip"
}

# Print the box's WireGuard config and the lines the console reads.
print_box_conf() {
    local tip="$1" pub_ip="$2" slot="$3" priv_ip="${4:-}"
    echo "✓ Box peer added. Paste this on the infra-TAK box as /etc/wireguard/wg0.conf:"
    echo ""
    echo "[Interface]"
    echo "Address = ${tip}/24"
    echo "PrivateKey = <the box private key — never leaves the box>"
    echo ""
    echo "[Peer]"
    echo "PublicKey = $(cat "$WG_DIR/anchor.pub")"
    echo "Endpoint = ${pub_ip}:${WG_PORT}"
    echo "AllowedIPs = ${ANCHOR_WG_IP}/32"
    echo "PersistentKeepalive = 25"
    echo ""
    echo "then:  systemctl enable --now wg-quick@wg0   (on the box)"
    echo ""
    echo "Slot: ${slot}"
    echo "Tunnel IP: ${tip}"
    [ -z "$priv_ip" ] || echo "Relay private IP: ${priv_ip}"
}

# Take a box 2..N off the relay: its forwards, its tunnel peer and its slot line.
# Slot 1 is never removed here (it has no slot line, and its rules are the relay's base).
cmd_remove_box() {
    local box_pub="${1:-}"
    [ -n "$box_pub" ] || { echo "Usage: $0 remove-box <box-wireguard-public-key>"; exit 1; }
    [[ "$box_pub" =~ ^[A-Za-z0-9+/]{43}=$ ]] || { echo "✗ That is not a WireGuard public key."; exit 1; }
    local s t i k found=0 keep tab
    tab=$(printf '\t')
    keep=$(mktemp "${SLOTS_FILE}.XXXXXX")
    if [ -s "$SLOTS_FILE" ]; then
        while IFS="$tab" read -r s t i k; do
            [ -n "$s" ] || continue
            if [ "$k" = "$box_pub" ]; then
                found=1
                remove_rules_for_box "$t" "$i"
                revoke_box_key "$t"
                wg set "$WG_IF" peer "$box_pub" remove 2>/dev/null || true
                remove_peer_from_conf "$box_pub"
                echo "✓ Removed box slot $s (tunnel $t, relay IP $i)."
            else
                printf '%s\t%s\t%s\t%s\n' "$s" "$t" "$i" "$k" >> "$keep"
            fi
        done < "$SLOTS_FILE"
    fi
    if [ "$found" = 1 ]; then
        chmod 600 "$keep"; mv "$keep" "$SLOTS_FILE"
        # Back to one box: take the extra FORWARD drop away too, so the relay is what it was.
        if [ ! -s "$SLOTS_FILE" ]; then
            while iptables -t filter -C FORWARD -i "$WG_IF" -o "$WG_IF" -j DROP 2>/dev/null; do
                iptables -t filter -D FORWARD -i "$WG_IF" -o "$WG_IF" -j DROP
            done
        fi
        persist_iptables
    else
        rm -f "$keep"
        echo "No box with that key is in slots 2..N on this relay (nothing changed)."
    fi
}

# Mirror of forward_rules_for_box: delete the same rules.
remove_rules_for_box() {
    local box_ip="$1" dst_ip="$2" p r nic
    for p in $FWD_PORTS; do
        iptables -t nat -D PREROUTING -d "$dst_ip" -p tcp --dport "$p" -j DNAT --to-destination "${box_ip}:${p}" 2>/dev/null || true
        iptables -t filter -D FORWARD -d "$box_ip" -p tcp --dport "$p" -j ACCEPT 2>/dev/null || true
    done
    for p in $UDP_FWD_PORTS; do
        if [ "$p" = "$WG_PORT" ] || [ "$p" = "$WG_ALT_PORT" ]; then continue; fi
        iptables -t nat -D PREROUTING -d "$dst_ip" -p udp --dport "$p" -j DNAT --to-destination "${box_ip}:${p}" 2>/dev/null || true
        iptables -t filter -D FORWARD -d "$box_ip" -p udp --dport "$p" -j ACCEPT 2>/dev/null || true
    done
    for r in $RA_UDP_RANGE; do
        iptables -t nat -D PREROUTING -d "$dst_ip" -p udp --dport "$r" -j DNAT --to-destination "$box_ip" 2>/dev/null || true
        iptables -t filter -D FORWARD -d "$box_ip" -p udp --dport "$r" -j ACCEPT 2>/dev/null || true
    done
    iptables -t nat -D POSTROUTING -o "$WG_IF" -d "$box_ip" -p tcp -j RETURN 2>/dev/null || true
    iptables -t nat -D POSTROUTING -o "$WG_IF" -d "$box_ip" -j MASQUERADE 2>/dev/null || true
    iptables -t filter -D FORWARD -s "$box_ip" -m state --state ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || true
    if [ -f "$KEEPSRC_FILE" ]; then
        local ktmp; ktmp=$(mktemp "${KEEPSRC_FILE}.XXXXXX")
        grep -vxF -- "$box_ip" "$KEEPSRC_FILE" > "$ktmp" || true
        chmod 600 "$ktmp"; mv "$ktmp" "$KEEPSRC_FILE"
    fi
    nic=$(nic_name)
    if [ -n "$nic" ]; then ip addr del "${dst_ip}/32" dev "$nic" 2>/dev/null || true; fi
}

# Drop one [Peer] block from wg0.conf (header line plus its lines).
remove_peer_from_conf() {
    local key="$1" conf="$WG_DIR/$WG_IF.conf" tmp
    peer_in_conf "$key" || return 0
    tmp=$(mktemp "${conf}.XXXXXX")
    awk -v key="$key" '
        function flush() { if (n > 0 && !drop) printf "%s", buf; buf = ""; n = 0; drop = 0 }
        /^\[Peer\]/ { flush(); buf = $0 "\n"; n = 1; next }
        n > 0 && /^\[/ { flush() }
        n > 0 { buf = buf $0 "\n"; if ($1 == "PublicKey" && index($0, key) > 0) drop = 1; next }
        { print }
        END { flush() }
    ' "$conf" | cat -s > "$tmp"
    chmod 600 "$tmp"; mv "$tmp" "$conf"
}

# One line per extra box: BOX <TAB> slot <TAB> tunnel IP <TAB> relay private IP <TAB> key start.
cmd_list_boxes() {
    local s t i k tab
    tab=$(printf '\t')
    [ -s "$SLOTS_FILE" ] || return 0
    while IFS="$tab" read -r s t i k; do
        [ -n "$s" ] || continue
        printf 'BOX\t%s\t%s\t%s\t%s\n' "$s" "$t" "$i" "${k:0:8}"
    done < "$SLOTS_FILE"
}

# Free a place by number (the first box's page shows numbers, not keys).
cmd_remove_slot() {
    local n="${1:-}" s t i k tab key=""
    [[ "$n" =~ ^[0-9]{1,2}$ ]] && [ "$((10#$n))" -ge 2 ] && [ "$((10#$n))" -le "$MAX_SLOT" ] \
        || { echo "✗ The place must be a whole number from 2 to ${MAX_SLOT}."; exit 1; }
    tab=$(printf '\t')
    if [ -s "$SLOTS_FILE" ]; then
        while IFS="$tab" read -r s t i k; do
            [ "$s" = "$((10#$n))" ] && key="$k"
        done < "$SLOTS_FILE"
    fi
    [ -n "$key" ] || { echo "✗ No box has place $n on this relay."; exit 1; }
    cmd_remove_box "$key"
}

# ops #2095: forward one box's TCP with the client's real source address (the box has its
# return routes: console step "keep client address"), or put it back behind MASQUERADE.
# The tunnel address must be one this relay gave out: .2 (box 1) or a slot in SLOTS_FILE.
known_tunnel_ip() {
    local ip="$1" s t i k tab
    [ "$ip" = "$BOX_WG_IP" ] && return 0
    tab=$(printf '\t')
    [ -s "$SLOTS_FILE" ] || return 1
    while IFS="$tab" read -r s t i k; do
        [ "$t" = "$ip" ] && return 0
    done < "$SLOTS_FILE"
    return 1
}

# Re-apply one box's forward rules (the DNAT lines are skipped by ipt_ensure when present).
reapply_box_rules() {
    local ip="$1" s t i k tab
    if [ "$ip" = "$BOX_WG_IP" ]; then
        forward_rules_for_box "$BOX_WG_IP"
        return 0
    fi
    tab=$(printf '\t')
    while IFS="$tab" read -r s t i k; do
        # An `if`, not `[ ] && cmd`: with another box's place after this one, the last pass
        # would leave status 1 and `set -e` would stop keep-source before it saves (ops #2280).
        if [ "$t" = "$ip" ]; then forward_rules_for_box "$t" "$i"; fi
    done < "$SLOTS_FILE"
    return 0
}

cmd_keep_source() {
    local ip="${1:-}"
    [[ "$ip" =~ ^172\.31\.99\.([2-9]|1[0-7])$ ]] || { echo "✗ That is not a box tunnel address (172.31.99.2 to 172.31.99.17)."; exit 1; }
    known_tunnel_ip "$ip" || { echo "✗ No box on this relay has tunnel address ${ip}."; exit 1; }
    grep -qxF -- "$ip" "$KEEPSRC_FILE" 2>/dev/null || { (umask 077; echo "$ip" >> "$KEEPSRC_FILE"); }
    reapply_box_rules "$ip"
    persist_iptables
    echo "✓ Box ${ip}: TCP now reaches it with the client's real address."
}

cmd_mask_source() {
    local ip="${1:-}" tmp
    [[ "$ip" =~ ^172\.31\.99\.([2-9]|1[0-7])$ ]] || { echo "✗ That is not a box tunnel address (172.31.99.2 to 172.31.99.17)."; exit 1; }
    if [ -f "$KEEPSRC_FILE" ]; then
        tmp=$(mktemp "${KEEPSRC_FILE}.XXXXXX")
        grep -vxF -- "$ip" "$KEEPSRC_FILE" > "$tmp" || true
        chmod 600 "$tmp"; mv "$tmp" "$KEEPSRC_FILE"
    fi
    iptables -t nat -D POSTROUTING -o "$WG_IF" -d "$ip" -p tcp -j RETURN 2>/dev/null || true
    persist_iptables
    echo "✓ Box ${ip}: TCP is masqueraded again (the box sees ${ANCHOR_WG_IP})."
}

# ops #2280: a box 2..N never keeps the relay login. During Join it hands over a second, small
# ssh key. That key can only run `box-switch <its own tunnel IP>`, and box-switch only runs
# keep-source, mask-source or status for that one address. A stolen box key cannot touch
# another box, the forwards, the tunnel or the shell.
revoke_box_key() {
    local ip="$1" f ak tmp ln tab
    [ -s "$BOXKEYS_FILE" ] || return 0
    tab=$(printf '\t')
    while IFS="$tab" read -r ln ak; do
        [ "$ln" = "$ip" ] || continue
        if [ -f "$ak" ]; then
            tmp=$(mktemp "${ak}.XXXXXX")
            awk -v tag="takwerx-box-key-${ip}" '$NF != tag' "$ak" > "$tmp" || true
            chmod --reference="$ak" "$tmp" 2>/dev/null || chmod 600 "$tmp"
            chown --reference="$ak" "$tmp" 2>/dev/null || true
            mv "$tmp" "$ak"
        fi
    done < "$BOXKEYS_FILE"
    f=$(mktemp "${BOXKEYS_FILE}.XXXXXX")
    awk -F'\t' -v ip="$ip" '$1 != ip' "$BOXKEYS_FILE" > "$f" || true
    chmod 600 "$f"; mv "$f" "$BOXKEYS_FILE"
}

# authorize-box-key <tunnel IP> <key type> <key base64>   (run with the full relay login)
cmd_authorize_box_key() {
    local ip="${1:-}" ktype="${2:-}" kb64="${3:-}" user="${SUDO_USER:-}" home ak self
    [[ "$ip" =~ ^172\.31\.99\.([3-9]|1[0-7])$ ]] || { echo "✗ That is not the tunnel address of a box 2 to 16."; exit 1; }
    known_tunnel_ip "$ip" || { echo "✗ No box on this relay has tunnel address ${ip}."; exit 1; }
    [ "$ktype" = "ssh-ed25519" ] || { echo "✗ Only an ssh-ed25519 key is accepted."; exit 1; }
    [[ "$kb64" =~ ^AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43}$ ]] || { echo "✗ That is not an ssh-ed25519 public key."; exit 1; }
    if ! [[ "$user" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || [ "$user" = "root" ]; then
        echo "✗ Run this through sudo from the relay's login user (not root)."; exit 1
    fi
    home=$(getent passwd "$user" | cut -d: -f6)
    [ -n "$home" ] && [ -d "$home" ] || { echo "✗ No home folder for ${user}."; exit 1; }
    self=$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null) || self=""
    [[ "$self" =~ ^/[A-Za-z0-9._/-]+$ ]] || { echo "✗ The script path has characters this command does not accept."; exit 1; }
    ak="$home/.ssh/authorized_keys"
    mkdir -p "$home/.ssh"; chmod 700 "$home/.ssh"; chown "$user" "$home/.ssh" 2>/dev/null || true
    [ -f "$ak" ] || { (umask 077; : > "$ak"); chown "$user" "$ak" 2>/dev/null || true; }
    revoke_box_key "$ip"
    # A hand-made authorized_keys can end without a newline: the new line would then join the last
    # key and lock out both. $(...) drops a trailing newline, so any text here means there is none.
    if [ -n "$(tail -c 1 "$ak")" ]; then echo >> "$ak"; fi
    # The forced command passes the client's words as ONE quoted argument; box-switch only
    # accepts three exact words, so nothing the box sends is ever run as shell.
    printf 'restrict,command="sudo -n bash %s box-switch %s \\"$SSH_ORIGINAL_COMMAND\\"" ssh-ed25519 %s takwerx-box-key-%s\n' \
        "$self" "$ip" "$kb64" "$ip" >> "$ak"
    (umask 077; printf '%s\t%s\n' "$ip" "$ak" >> "$BOXKEYS_FILE")
    echo "✓ Box ${ip} can now switch its own client address (and nothing else) with its box key."
}

# box-switch <tunnel IP> <keep-source|mask-source|status>   (the forced command of a box key)
cmd_box_switch() {
    local ip="${1:-}" verb="${2:-}"
    [[ "$ip" =~ ^172\.31\.99\.([3-9]|1[0-7])$ ]] || { echo "✗ That is not the tunnel address of a box 2 to 16."; exit 1; }
    known_tunnel_ip "$ip" || { echo "✗ No box on this relay has tunnel address ${ip}."; exit 1; }
    case "$verb" in
        keep-source) cmd_keep_source "$ip" ;;
        mask-source) cmd_mask_source "$ip" ;;
        status)
            if keep_source_for "$ip"; then echo "keep-source: on"; else echo "keep-source: off"; fi ;;
        *) echo "✗ A box key can only run keep-source, mask-source or status."; exit 1 ;;
    esac
}

cmd_status() {
    wg show "$WG_IF" || true
    echo ""
    echo "DNAT forwards:"
    iptables -t nat -S PREROUTING | grep DNAT || echo "  (none)"
    echo ""
    if [ -s "$KEEPSRC_FILE" ]; then
        echo "Boxes that get the client's real address on TCP:"
        sed 's/^/  /' "$KEEPSRC_FILE"
        echo ""
    fi
    if [ -s "$SLOTS_FILE" ]; then
        echo "Boxes 2..N (slot, tunnel IP, relay private IP):"
        awk -F'\t' '{print "  slot " $1 "  " $2 "  " $3}' "$SLOTS_FILE"
        echo ""
    fi
    echo "prober: $(systemctl is-active takwerx-prober 2>/dev/null)"
}

main() {
    case "${1:-}" in
        setup)      cmd_setup ;;
        add-box)    shift; cmd_add_box "$@" ;;
        remove-box) cmd_remove_box "${2:-}" ;;
        remove-slot) cmd_remove_slot "${2:-}" ;;
        list-boxes) cmd_list_boxes ;;
        keep-source) cmd_keep_source "${2:-}" ;;
        mask-source) cmd_mask_source "${2:-}" ;;
        authorize-box-key) cmd_authorize_box_key "${2:-}" "${3:-}" "${4:-}" ;;
        box-switch) cmd_box_switch "${2:-}" "${3:-}" ;;
        status)     cmd_status ;;
        *)          echo "Usage: $0 {setup|add-box <pubkey> [--public-ip-private-addr IP]|remove-box <pubkey>|remove-slot <n>|list-boxes|keep-source <tunnel IP>|mask-source <tunnel IP>|authorize-box-key <tunnel IP> ssh-ed25519 <key>|box-switch <tunnel IP> <keep-source|mask-source|status>|status}"; exit 1 ;;
    esac
}

# Run only when executed, not when a test sources the functions.
if [ "${BASH_SOURCE[0]}" = "$0" ]; then
    main "$@"
fi
