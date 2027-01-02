#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published
# by the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.
##############################################################################
# infra-TAK - Launcher
# Team Awareness Kit Infrastructure Platform
#
# This is the ONLY script users need to run.
# Everything else happens in the browser.
##############################################################################

set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

INSTALL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONFIG_DIR="$INSTALL_DIR/.config"
AUTH_FILE="$CONFIG_DIR/auth.json"
SETTINGS_FILE="$CONFIG_DIR/settings.json"
CONSOLE_PASSWORD_MIN_LEN=12   # ops #638: = app.py CONSOLE_PASSWORD_MIN_LEN

# Only clear an interactive screen. Headless callers (e.g. the in-console
# "Switch to non-root" button, which runs start.sh detached via systemd-run with
# no TTY) have no terminal — a bare `clear` prints "TERM environment variable not
# set" and exits non-zero, which under `set -e` aborts the whole install at line 1.
[ -t 1 ] && clear
echo ""
echo -e "${CYAN}${BOLD}  ╔══════════════════════════════════════════════════════╗${NC}"
echo -e "${CYAN}${BOLD}  ║  infra-TAK                                           ║${NC}"
echo -e "${CYAN}${BOLD}  ║  Team Awareness Kit Infrastructure Platform          ║${NC}"
echo -e "${CYAN}${BOLD}  ╚══════════════════════════════════════════════════════╝${NC}"
echo ""

# Check if running as root
if [ "$EUID" -ne 0 ]; then
    echo -e "${RED}ERROR: This script must be run as root${NC}"
    echo "Please run: sudo $0"
    exit 1
fi

# ==========================================
# Born-non-root mode (v10.0.5)
# ==========================================
# Provision the console to run as the UNPRIVILEGED `takwerx` user from
# /opt/infratak, HOME=/home/takwerx, with ALL privileged work mediated by the
# root broker (broker/takwerx_broker.py). start.sh itself still runs as root (it
# does the privileged provisioning); only the CONSOLE drops privilege.
#
# Gating: born-non-root is the DEFAULT for FRESH installs; an EXISTING root
# install stays root (until migrated by scripts/migrate-console-nonroot.sh).
# Force on with TAKWERX_NONROOT=1, force off with TAKWERX_NONROOT=0. (All
# privileged shell calls are now broker-mediated — SHELL 0 — and a full deploy is
# validated non-root under broker-enforce + SELinux-confined, so fresh boxes are
# safe to default non-root. The broker still defaults PERMISSIVE; enforcing is the
# operator flip after a fleet soak.)
NONROOT_USER="takwerx"
NONROOT_GROUP="takwerx"
NONROOT_HOME="/home/takwerx"
NONROOT_INSTALL="/opt/infratak"
BORN_NONROOT=0
if [ "${TAKWERX_NONROOT:-}" = "1" ]; then
    BORN_NONROOT=1
elif [ "${TAKWERX_NONROOT:-}" = "0" ]; then
    BORN_NONROOT=0                       # explicit opt-out -> stay root
else
    # DEFAULT: a FRESH box is born non-root; an EXISTING ROOT install stays root
    # (until migrated). Three cases off the existing unit:
    #   - already non-root (User=takwerx)        -> keep non-root (don't flip back!)
    #   - existing root install with a password  -> stay root
    #   - no console / no auth (fresh)           -> born non-root
    _born_existing="/etc/systemd/system/takwerx-console.service"
    if [ -f "$_born_existing" ] && grep -qE '^User=takwerx' "$_born_existing" 2>/dev/null; then
        BORN_NONROOT=1
    else
        _born_dir=""
        [ -f "$_born_existing" ] && _born_dir=$(grep -E '^WorkingDirectory=' "$_born_existing" 2>/dev/null | cut -d= -f2- | tr -d ' ')
        if [ -z "$_born_dir" ] || [ ! -f "$_born_dir/.config/auth.json" ]; then
            BORN_NONROOT=1
        fi
    fi
fi

# ==========================================
# Server IP detection (v0.9.29)
# ==========================================
# Prefer public/external IP for cloud deployments (Azure/AWS/GCP).
# `hostname -I` on those VMs returns the private/internal IP, which is wrong for:
#   - SSL self-signed cert SAN (CN/IP)
#   - settings.server_ip used by TAK Server reachability + console "Access URL"
#   - Caddy / SSL bootstrap that builds the public-facing console URL
# Detection order (each step has its own timeout, falls through on failure):
#   1. Azure Instance Metadata Service (no internet egress required)
#   2. AWS Instance Metadata Service v1 (token-less, still works on older AMIs)
#   3. External IP echo (api.ipify.org → ifconfig.me)
#   4. Fallback: hostname -I (private/LAN — correct for on-prem / no public IP)
detect_server_ip() {
    local public_ip=""
    public_ip=$(curl -s --max-time 2 -H "Metadata: true" \
        "http://169.254.169.254/metadata/instance/network/interface/0/ipv4/ipAddress/0/publicIpAddress?api-version=2021-02-01&format=text" \
        2>/dev/null || true)
    if [ -z "$public_ip" ]; then
        # AWS IMDSv2 (token) — modern AMIs (esp. ARM/Graviton) default to
        # HttpTokens=required, which 401s the token-less IMDSv1 call below.
        local aws_tok
        aws_tok=$(curl -s --max-time 2 -X PUT \
            -H "X-aws-ec2-metadata-token-ttl-seconds: 60" \
            http://169.254.169.254/latest/api/token 2>/dev/null || true)
        if [ -n "$aws_tok" ]; then
            public_ip=$(curl -s --max-time 2 \
                -H "X-aws-ec2-metadata-token: $aws_tok" \
                http://169.254.169.254/latest/meta-data/public-ipv4 \
                2>/dev/null || true)
        fi
    fi
    if [ -z "$public_ip" ]; then
        public_ip=$(curl -s --max-time 2 \
            http://169.254.169.254/latest/meta-data/public-ipv4 \
            2>/dev/null || true)
    fi
    if [ -z "$public_ip" ]; then
        public_ip=$(curl -s --max-time 3 https://api.ipify.org 2>/dev/null || true)
    fi
    if [ -z "$public_ip" ]; then
        public_ip=$(curl -s --max-time 3 https://ifconfig.me 2>/dev/null || true)
    fi
    if echo "$public_ip" | grep -qE '^[0-9]{1,3}(\.[0-9]{1,3}){3}$'; then
        echo "$public_ip"
    else
        hostname -I 2>/dev/null | awk '{print $1}'
    fi
}

# ==========================================
# VPS Disk I/O Check
# ==========================================
check_disk_io() {
    echo -e "  ${BOLD}Checking disk I/O performance...${NC}"
    local write_output
    write_output=$(dd if=/dev/zero of=/tmp/.infratak-disktest bs=1M count=256 oflag=dsync 2>&1)
    rm -f /tmp/.infratak-disktest
    local speed_str
    speed_str=$(echo "$write_output" | tail -1 | grep -oP '[\d.]+ [MGk]?B/s' | tail -1)
    local speed_mb=0
    if echo "$speed_str" | grep -q "GB/s"; then
        speed_mb=$(echo "$speed_str" | grep -oP '[\d.]+' | head -1 | awk '{printf "%d", $1 * 1024}')
    elif echo "$speed_str" | grep -q "MB/s"; then
        speed_mb=$(echo "$speed_str" | grep -oP '[\d.]+' | head -1 | awk '{printf "%d", $1}')
    elif echo "$speed_str" | grep -q "kB/s"; then
        speed_mb=0
    fi

    if [ "$speed_mb" -ge 400 ] 2>/dev/null; then
        echo -e "  ${GREEN}✓ Disk write: ${speed_str} — excellent${NC}"
    elif [ "$speed_mb" -ge 200 ] 2>/dev/null; then
        echo -e "  ${GREEN}✓ Disk write: ${speed_str} — acceptable${NC}"
    elif [ "$speed_mb" -gt 0 ] 2>/dev/null; then
        echo -e "  ${YELLOW}⚠ Disk write: ${speed_str} — slow (< 200 MB/s)${NC}"
        echo -e "  ${YELLOW}  Deploys may be slow. Consider migrating to a faster VPS node.${NC}"
        echo -e "  ${YELLOW}  Contact your provider about SSD-backed storage.${NC}"
    else
        echo -e "  ${YELLOW}⚠ Could not measure disk speed (${speed_str:-unknown})${NC}"
    fi
    echo ""
}

# ==========================================
# v10.1.9 W2/WI-1 — reclaim stranded disk for TAK (SAFE, automatic)
#
# Fresh installs routinely box TAK into a small root LV while the rest of the
# disk sits idle: Ubuntu/subiquity leaves unallocated VG extents, RHEL/Anaconda
# caps root ~70G. TAK (Docker, /opt/tak, Postgres, Authentik, CloudTAK) all live
# under / — so the box runs on a fraction of its drive.
#
# This grows root into FREE VG EXTENTS ONLY. It is non-destructive, needs no
# reboot, and is idempotent (no free extents → no-op). It deliberately NEVER
# touches a separate /home LV — deleting an LV is destructive and stays behind
# the console's operator-confirmed reclaim action (WI-3).
#
# Multiplatform: lvs/vgs/lvextend/xfs_growfs/resize2fs/findmnt are identical on
# Ubuntu, RHEL and ARM. Non-LVM roots (plain partition, cloud images, many ARM
# boards) no-op cleanly.
# ==========================================
# ops #2461 W3 (PLAN-upgrade-rollback-and-offbox-backup): keep a rollback reserve
# of free VG space so an LVM rollback point (a snapshot of root) has room before an
# upgrade. Fleet constant, the SAME arithmetic as app.py _rollback_reserve_bytes()
# and the broker's _rollback_reserve_bytes() (tests/test_rollback_reserve_ops2461.py
# pins all three): VG under 100 GiB → 0 (a small box needs every GB for TAK);
# otherwise 20% of the VG, at most 40 GiB. A box that already grew (VFree 0) is
# never shrunk — Guard Dog's Rollback readiness card reports it instead.
_rollback_reserve_bytes() {
    local vg_b=$1 r
    case "$vg_b" in ''|*[!0-9]*) echo 0; return ;; esac
    if [ "$vg_b" -lt 107374182400 ]; then echo 0; return; fi
    r=$((vg_b / 5))
    [ "$r" -gt 42949672960 ] && r=42949672960
    echo "$r"
}

# Extents root may grow by: free extents minus the reserve, rounded UP to whole
# extents (so the reserve is never short by a partial extent). Prints 0 for none.
_rollback_grow_extents() {
    local vg_b=$1 free_pe=$2 pe_b=$3 reserve keep
    case "$vg_b$free_pe$pe_b" in ''|*[!0-9]*) echo 0; return ;; esac
    [ "$pe_b" -gt 0 ] || { echo 0; return; }
    reserve=$(_rollback_reserve_bytes "$vg_b")
    keep=$(( (reserve + pe_b - 1) / pe_b ))
    if [ "$free_pe" -gt "$keep" ]; then echo $((free_pe - keep)); else echo 0; fi
}

expand_root_lvm() {
    command -v lvs >/dev/null 2>&1 && command -v vgs >/dev/null 2>&1 || return 0
    command -v lvextend >/dev/null 2>&1 || return 0

    local root_src root_fstype vg lv vg_size_b vg_free_pe vg_pe_b grow_pe grow_b grow_g reserve_g
    root_src=$(findmnt -no SOURCE / 2>/dev/null)
    [ -n "$root_src" ] || return 0
    # Only proceed if root really is an LV (lvs resolves the device).
    vg=$(lvs --noheadings -o vg_name "$root_src" 2>/dev/null | awk '{$1=$1};1')
    lv=$(lvs --noheadings -o lv_name "$root_src" 2>/dev/null | awk '{$1=$1};1')
    if [ -z "$vg" ] || [ -z "$lv" ]; then
        return 0   # root not on LVM — nothing to do
    fi

    vg_size_b=$(vgs --noheadings -o vg_size --units b "$vg" 2>/dev/null | tr -dc '0-9')
    vg_free_pe=$(vgs --noheadings -o vg_free_count "$vg" 2>/dev/null | tr -dc '0-9')
    vg_pe_b=$(vgs --noheadings -o vg_extent_size --units b "$vg" 2>/dev/null | tr -dc '0-9')
    [ -n "$vg_size_b" ] && [ -n "$vg_free_pe" ] && [ -n "$vg_pe_b" ] || return 0
    grow_pe=$(_rollback_grow_extents "$vg_size_b" "$vg_free_pe" "$vg_pe_b")
    grow_b=$((grow_pe * vg_pe_b))
    # Threshold: 1 GiB. Below that the grow isn't worth a filesystem operation.
    if [ "$grow_b" -lt 1073741824 ] 2>/dev/null; then
        return 0   # no meaningful free extents past the reserve — silent no-op (the common case)
    fi
    grow_g=$((grow_b / 1073741824))
    # What really stays free: the reserve rounded UP to whole extents (a real 200 GiB VG
    # loses a few MiB to metadata, so 20% of it is just under 40 GiB, but 40 GiB stays free).
    reserve_g=$(( (vg_free_pe - grow_pe) * vg_pe_b / 1073741824 ))

    echo -e "  ${BOLD}Reclaiming stranded disk for TAK...${NC}"
    echo "  Growing root by ${grow_g} GB of unallocated space in volume group '${vg}' (keeping ${reserve_g} GB free for a rollback point)."
    if ! lvextend -l "+${grow_pe}" "${vg}/${lv}" >/dev/null 2>&1; then
        echo -e "  ${YELLOW}⚠ lvextend failed — leaving disk layout unchanged${NC}"
        return 0
    fi

    root_fstype=$(findmnt -no FSTYPE / 2>/dev/null)
    case "$root_fstype" in
        xfs)
            xfs_growfs / >/dev/null 2>&1 || echo -e "  ${YELLOW}⚠ xfs_growfs failed${NC}" ;;
        ext4|ext3|ext2)
            resize2fs "$root_src" >/dev/null 2>&1 || echo -e "  ${YELLOW}⚠ resize2fs failed${NC}" ;;
        *)
            echo -e "  ${YELLOW}⚠ Unknown root filesystem '${root_fstype}' — LV grown, filesystem NOT resized${NC}"
            return 0 ;;
    esac
    echo -e "  ${GREEN}✓ Root grew to $(df -h / | awk 'NR==2{print $2}') ($(df -h / | awk 'NR==2{print $4}') free)${NC}"
    echo ""
}

# ==========================================
# Detect Operating System
# ==========================================
detect_os() {
    if [ -f /etc/os-release ]; then
        . /etc/os-release
        OS_ID="$ID"
        OS_VERSION="$VERSION_ID"
        OS_NAME="$PRETTY_NAME"
    else
        echo -e "${RED}ERROR: Cannot detect operating system${NC}"
        exit 1
    fi

    case "$OS_ID" in
        ubuntu)
            if [[ "$OS_VERSION" == "22.04"* ]]; then
                OS_TYPE="ubuntu-22.04"
                PKG_MGR="apt"
            elif [[ "$OS_VERSION" == "24.04"* ]]; then
                # v10.3.0: 24.04 is supported — fresh installs and the console's in-place
                # 22.04 -> 24.04 upgrade, validated across single, Docker, split, RDS and
                # Azure PostgreSQL. TAK Server 5.8's cert tooling
                # removed the OpenSSL 3.0 dependency that held the 22.04 pin.
                OS_TYPE="ubuntu-24.04"
                PKG_MGR="apt"
            else
                echo -e "${YELLOW}WARNING: Ubuntu $OS_VERSION not tested. Ubuntu 22.04 or 24.04 LTS recommended.${NC}"
                OS_TYPE="ubuntu-$OS_VERSION"
                PKG_MGR="apt"
            fi
            ;;
        debian)
            if [[ "$OS_VERSION" == "12"* ]]; then
                OS_TYPE="debian-12"
                PKG_MGR="apt"
            else
                echo -e "${YELLOW}WARNING: Debian $OS_VERSION not tested. Debian 12 recommended.${NC}"
                OS_TYPE="debian-$OS_VERSION"
                PKG_MGR="apt"
            fi
            ;;
        rocky|rhel|almalinux|centos)
            # v10.0.1: whole EL9 family (RHEL/Rocky/AlmaLinux/CentOS Stream),
            # not just "rocky" — same dnf/firewalld/SELinux/CRB behavior. The
            # os_type prefix stays "rocky-" so existing `'rocky' in os_type`
            # checks keep matching; the real family signal is PKG_MGR=dnf.
            if [[ "$OS_VERSION" == 9* ]]; then
                OS_TYPE="rocky-9"
                PKG_MGR="dnf"
            else
                echo -e "${YELLOW}WARNING: $OS_NAME not tested. EL9 (Rocky/RHEL/Alma 9) recommended.${NC}"
                OS_TYPE="rocky-$OS_VERSION"
                PKG_MGR="dnf"
            fi
            ;;
        *)
            echo -e "${YELLOW}WARNING: $OS_NAME is not officially supported.${NC}"
            echo -e "${YELLOW}Supported: Ubuntu 22.04/24.04, Debian 12, EL9 (Rocky/RHEL/AlmaLinux/CentOS 9)${NC}"
            OS_TYPE="$OS_ID-$OS_VERSION"
            PKG_MGR="unknown"
            ;;
    esac

    # v10.0.1: CPU architecture (amd64 | arm64). arm64 targets NVIDIA Jetson
    # Orin (JetPack 6 / Ubuntu 22.04), Ampere, Graviton. Anything unrecognized
    # falls back to amd64 — the field-validated default path. app.py reads this
    # via _host_arch() to force the container TAK path on arm64 (no native arm
    # TAK package exists).
    case "$(uname -m)" in
        x86_64|amd64)   ARCH="amd64" ;;
        aarch64|arm64)  ARCH="arm64" ;;
        *)              ARCH="amd64" ;;
    esac

    echo -e "  Detected: ${GREEN}$OS_NAME${NC}"
    echo -e "  Type:     ${GREEN}$OS_TYPE${NC}"
    echo -e "  Arch:     ${GREEN}$ARCH${NC}"
    echo ""
}

# ==========================================
# Wait for unattended-upgrades / apt-daily / dpkg lock
# ==========================================
# Fresh VPS images often run automatic updates at first boot. apt-get in
# install_dependencies() fails with "Could not get lock" if we don't wait.
wait_for_upgrades() {
    local waited=0
    local max_wait=3600
    local busy=1

    while [ "$waited" -lt "$max_wait" ]; do
        busy=0
        # apt-daily / explicit apt & dpkg (real work)
        if pgrep -f apt.systemd.daily > /dev/null 2>&1 \
            || pgrep -x apt-get > /dev/null 2>&1 \
            || pgrep -x apt > /dev/null 2>&1 \
            || pgrep -x dpkg > /dev/null 2>&1; then
            busy=1
        fi
        # Do NOT treat unattended-upgrade-shutdown as busy — it stays running forever on Ubuntu.
        while read -r _u_line; do
            case "$_u_line" in
                *unattended-upgrade-shutdown*) ;;
                *) busy=1; break ;;
            esac
        done < <(pgrep -af unattended-upgrade 2>/dev/null)
        if command -v fuser > /dev/null 2>&1; then
            for lock in /var/lib/dpkg/lock-frontend /var/lib/dpkg/lock /var/cache/apt/archives/lock; do
                [ -e "$lock" ] || continue
                if fuser "$lock" > /dev/null 2>&1; then
                    busy=1
                    break
                fi
            done
        fi
        if [ "$busy" -eq 0 ]; then
            if [ "$waited" -gt 0 ]; then
                echo ""
                echo -e "  ${GREEN}✓ Package manager is idle${NC}"
                echo ""
            fi
            return 0
        fi
        if [ "$waited" -eq 0 ]; then
            echo -e "${YELLOW}  Automatic updates / apt are using the package manager (common on first boot). Waiting...${NC}"
        fi
        printf "\r  Waiting... %02d:%02d elapsed" $((waited / 60)) $((waited % 60))
        sleep 2
        waited=$((waited + 2))
    done
    echo ""
    echo -e "${RED}  Still waiting after 1 hour. Reboot or run: sudo systemctl status unattended-upgrades${NC}"
    exit 1
}

# ==========================================
# Dead local apt sources (the install medium) — v10.1.32
# ==========================================
# Ubuntu's ISO installer records the install medium as a REAL apt source:
#   deb [check-date=no] file:///cdrom jammy main restricted     (subiquity, 22.04)
#   deb cdrom:[Ubuntu-Server 22.04 ...] jammy main restricted   (older / desktop)
# The moment the USB stick is pulled, EVERY apt operation on that box fails:
#   E: The repository 'file:/cdrom jammy Release' does not have a Release file.
# apt-get update then exits non-zero and install_dependencies() used to `exit 1`,
# so infra-TAK died before it ever built the venv — on a box whose only fault was
# being installed from a USB stick instead of a cloud image. Field-reported
# 2026-08-13 (bare-metal Ubuntu 22.04). Cloud images never carry the entry, which
# is why the VPS test fleet never saw it.
#
# We disable ONLY entries whose target is genuinely gone. A file:/ source that
# still resolves to a real repository is left ALONE — offline/airgap installs
# depend on exactly that, and silently breaking them would be a worse bug than
# the one being fixed here. "Still real" = there is a dists/ tree under the URI.

# 0 = dead local medium (disable it), 1 = leave it alone.
_apt_uri_is_dead_local() {
    local uri="$1" path="" m
    case "$uri" in
        cdrom:*)
            # apt mounts cdrom: sources under /media. If any candidate carries a
            # dists/ tree the medium really is present — keep the entry.
            for m in /media/cdrom /media/cdrom0 /media/apt /cdrom; do
                [ -d "$m/dists" ] && return 1
            done
            return 0
            ;;
        file:*)
            path="$(printf '%s' "${uri#file:}" | sed 's|^/*|/|')"
            [ -d "$path/dists" ] && return 1
            return 0
            ;;
    esac
    return 1
}

# URI of a one-line `deb`/`deb-src` entry, or nothing. The optional [options]
# block is skipped; a cdrom: URI carrying a bracketed label truncates at the
# first space, which is harmless — we only classify the scheme, never re-parse it.
_apt_line_uri() {
    printf '%s' "$1" | sed -nE 's/^[[:space:]]*deb(-src)?[[:space:]]+(\[[^]]*\][[:space:]]+)?([^[:space:]]+).*/\3/p'
}

# deb822 (*.sources) equivalents, DETECTION ONLY — reported in the failure
# message, never rewritten. 24.04 uses this format; we have no field artifact of
# a dead deb822 stanza to validate an automatic edit against, and mangling a
# format we cannot test is not a trade worth making inside a hot fix.
_apt_deb822_dead_report() {
    local f
    for f in /etc/apt/sources.list.d/*.sources; do
        [ -f "$f" ] || continue
        awk -v FILE="$f" '
            function flush(   i, n, arr, u, dead, path) {
                if (uris == "") { enabled = ""; return }
                if (enabled == "no" || enabled == "false") { uris=""; enabled=""; return }
                n = split(uris, arr, /[[:space:]]+/); dead = 0
                for (i = 1; i <= n; i++) {
                    u = arr[i]
                    if (u == "") continue
                    if (u ~ /^cdrom:/) { dead = 1; continue }
                    if (u ~ /^file:/) {
                        path = substr(u, 6); sub(/^\/+/, "/", path)
                        if (system("test -d \"" path "/dists\"") != 0) dead = 1
                        continue
                    }
                    dead = 0; break   # a live http(s) URI in the same stanza
                }
                if (dead) printf "%s: %s\n", FILE, uris
                uris=""; enabled=""
            }
            /^[[:space:]]*$/                  { flush(); next }
            /^[Uu][Rr][Ii][Ss]:/              { sub(/^[^:]*:[[:space:]]*/, ""); uris=$0; next }
            /^[Ee][Nn][Aa][Bb][Ll][Ee][Dd]:/  { sub(/^[^:]*:[[:space:]]*/, ""); enabled=tolower($0); next }
            END { flush() }
        ' "$f" 2>/dev/null
    done
}

# Populated by disable_dead_local_apt_sources(), consumed by the failure message.
APT_DEB822_DEAD=""

disable_dead_local_apt_sources() {
    [ "$PKG_MGR" = "apt" ] || return 0

    local stamp notes f tmp line out trimmed uri changed
    stamp="$(date -u +%Y%m%d-%H%M%S)"
    notes="$(mktemp)"

    for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.list; do
        [ -f "$f" ] || continue
        changed=0
        tmp="$(mktemp)"
        while IFS= read -r line || [ -n "$line" ]; do
            out="$line"
            trimmed="${line#"${line%%[![:space:]]*}"}"
            case "$trimmed" in
                deb\ *|deb-src\ *|deb"	"*|deb-src"	"*)
                    uri="$(_apt_line_uri "$line")"
                    if [ -n "$uri" ] && _apt_uri_is_dead_local "$uri"; then
                        out="# disabled by infra-TAK ${stamp} (install medium not present): ${line}"
                        changed=1
                        echo "    · ${f}  →  ${trimmed}" >> "$notes"
                    fi
                    ;;
            esac
            printf '%s\n' "$out"
        done < "$f" > "$tmp"
        if [ "$changed" = "1" ]; then
            # Backups live in /etc/apt itself, never in sources.list.d — apt scans
            # that directory and emits an "invalid filename extension" notice for
            # anything not *.list/*.sources, which would then ride along on every
            # apt run the box ever does. /etc/apt is not scanned for sources.
            cp -a "$f" "/etc/apt/$(basename "$f").infratak-${stamp}.bak" 2>/dev/null
            cat "$tmp" > "$f"
        fi
        rm -f "$tmp"
    done

    if [ -s "$notes" ]; then
        echo -e "${YELLOW}  Disabled apt sources that point at a missing install medium:${NC}"
        cat "$notes"
        echo -e "${YELLOW}    (originals saved as /etc/apt/*.infratak-${stamp}.bak)${NC}"
        echo -e "${YELLOW}    This box was installed from a USB/ISO. apt cannot reach that medium${NC}"
        echo -e "${YELLOW}    any more, which would have blocked every package operation.${NC}"
    fi
    rm -f "$notes"

    APT_DEB822_DEAD="$(_apt_deb822_dead_report)"
}

# apt-get update still failed after the preflight. Say what to DO about it — the
# raw 20-line apt tail above is accurate and useless to most operators. Every
# branch here appends to the real output, it never replaces it.
explain_apt_update_failure() {
    local log="$1" body
    body="$(cat "$log" 2>/dev/null)"
    echo ""
    echo -e "${YELLOW}  What this means:${NC}"

    if [ -n "$APT_DEB822_DEAD" ]; then
        echo "    A deb822 apt source still points at an install medium that is not present:"
        printf '      %s\n' "$APT_DEB822_DEAD"
        echo "    Set 'Enabled: no' on that stanza (or delete it), then re-run this script."
    elif printf '%s' "$body" | grep -q "does not have a Release file"; then
        echo "    An apt repository has no Release file — it is unreachable or not a repository."
        echo "    If the name mentions cdrom or /cdrom, this box was installed from a USB/ISO"
        echo "    and apt is still pointed at that stick. Comment the line out:"
        echo "      sudo sed -i -E '/^[^#]*(cdrom:|file:\\/)/s/^/#/' /etc/apt/sources.list"
        echo "      sudo apt-get update"
    fi

    if printf '%s' "$body" | grep -q "Conflicting values set for option Signed-By"; then
        echo "    Two apt sources configure the same repository with different signing keys."
        echo "    Remove the duplicate under /etc/apt/sources.list.d/ (keep exactly ONE)."
        echo "    Until that is fixed EVERY apt operation on this box fails — not just ours."
    fi
    if printf '%s' "$body" | grep -q "The list of sources could not be read"; then
        echo "    apt cannot read its source list — an entry is malformed or conflicting."
        echo "    All package operations on this box are blocked until it is fixed."
    fi
    if printf '%s' "$body" | grep -qE "Temporary failure resolving|Could not resolve|Connection timed out"; then
        echo "    This box cannot reach the package mirrors — check DNS and outbound network."
        echo "      ping -c1 archive.ubuntu.com   /   cat /etc/resolv.conf"
    fi

    echo ""
    echo -e "${YELLOW}  Confirm apt is healthy, then re-run this script:${NC}"
    echo "      sudo apt-get update     # must exit 0"
    echo ""
    echo -e "${YELLOW}  If you are stuck, open an issue with the output above:${NC}"
    echo "      https://github.com/takwerx/infra-TAK/issues"
}

# ==========================================
# Install Python Dependencies
# ==========================================
install_dependencies() {
    echo -e "  Installing dependencies..."

    # ops #1872: mktemp makes a NEW private file (O_EXCL, 0600). The old fixed name
    # /tmp/infratak-apt-$$.log could be made first by any local account, and root's `>` redirect then
    # failed ("apt-get update failed"). If mktemp itself fails, say so and stop rather than write to /tmp by name.
    local apt_log
    apt_log="$(mktemp /tmp/infratak-apt.XXXXXXXX)" || { echo -e "${RED}  Cannot create a temp file in /tmp (disk full or /tmp read-only?)${NC}"; exit 1; }

    case "$PKG_MGR" in
        apt)
            export DEBIAN_FRONTEND=noninteractive
            export NEEDRESTART_MODE=a
            disable_dead_local_apt_sources
            if ! apt-get update -qq > "$apt_log" 2>&1; then
                echo -e "${RED}  apt-get update failed:${NC}"
                tail -20 "$apt_log"
                explain_apt_update_failure "$apt_log"
                rm -f "$apt_log"
                exit 1
            fi
            if ! NEEDRESTART_MODE=a DEBIAN_FRONTEND=noninteractive apt-get install -y \
                -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" \
                python3 python3-pip python3-venv openssl sshpass git wget > "$apt_log" 2>&1; then
                echo -e "${RED}  apt-get install failed:${NC}"
                tail -30 "$apt_log"
                rm -f "$apt_log"
                exit 1
            fi
            rm -f "$apt_log"
            ;;
        dnf)
            if ! dnf install -y python3 python3-pip openssl sshpass git wget > "$apt_log" 2>&1; then
                echo -e "${RED}  dnf install failed:${NC}"
                tail -30 "$apt_log"
                rm -f "$apt_log"
                exit 1
            fi
            rm -f "$apt_log"
            ;;
        *)
            echo -e "${RED}  Cannot auto-install dependencies for $PKG_MGR${NC}"
            echo "  Please install: python3, python3-pip, python3-venv, openssl, sshpass"
            exit 1
            ;;
    esac

    # Create virtual environment if it doesn't exist
    if [ ! -d "$INSTALL_DIR/.venv" ]; then
        if ! python3 -m venv "$INSTALL_DIR/.venv" && ! python3 -m venv "$INSTALL_DIR/.venv" --without-pip; then
            echo -e "${RED}  python3 -m venv failed. Install package python3-venv (apt) and re-run.${NC}"
            exit 1
        fi
    fi

    if [ ! -x "$INSTALL_DIR/.venv/bin/pip" ]; then
        echo -e "${RED}  No pip in .venv. Install python3-venv, remove $INSTALL_DIR/.venv, re-run.${NC}"
        exit 1
    fi

    # All Python deps are pinned in requirements.txt (fleet-uniform rule: every box
    # gets the exact same versions regardless of install date). Notable entries:
    # pyyaml — the module compose patchers use it for ROBUST, IDEMPOTENT YAML edits;
    # without it they fall back to a legacy text patcher that double-appends keys on
    # re-deploy (duplicate `healthcheck` -> "mapping key already defined" parse error).
    # pystun3 — Connectivity Wizard (v10.1.0) NAT/public-IP detection, pure-python.
    # Bump pins deliberately in requirements.txt, not by re-running start.sh.
    if ! "$INSTALL_DIR/.venv/bin/pip" install --quiet -r "$INSTALL_DIR/requirements.txt" 2>"$apt_log"; then
        echo -e "${RED}  pip install failed:${NC}"
        tail -20 "$apt_log"
        rm -f "$apt_log"
        exit 1
    fi
    rm -f "$apt_log"

    echo -e "  ${GREEN}✓ Dependencies installed${NC}"
    echo ""
}

# ==========================================
# First-Time Setup (password only)
# ==========================================
first_time_setup() {
    mkdir -p "$CONFIG_DIR"
    chmod 700 "$CONFIG_DIR"

    echo -e "${BOLD}  First-time setup${NC}"
    echo ""

    # Set admin password. ops #638: at least CONSOLE_PASSWORD_MIN_LEN characters (the same
    # floor as app.py and reset-console-password.sh): the console is root, and its login
    # page can be reached from the internet.
    echo -e "  The admin password needs at least ${CONSOLE_PASSWORD_MIN_LEN} characters."
    while true; do
        read -rs -p "  Set admin password: " ADMIN_PASS
        echo ""
        read -rs -p "  Confirm password:   " ADMIN_PASS_CONFIRM
        echo ""

        if [ -z "$ADMIN_PASS" ]; then
            echo -e "  ${RED}Password cannot be empty${NC}"
            continue
        fi

        if [ "${#ADMIN_PASS}" -lt "$CONSOLE_PASSWORD_MIN_LEN" ]; then
            echo -e "  ${RED}Password must be at least ${CONSOLE_PASSWORD_MIN_LEN} characters${NC}"
            continue
        fi

        if [ "$ADMIN_PASS" != "$ADMIN_PASS_CONFIRM" ]; then
            echo -e "  ${RED}Passwords do not match${NC}"
            continue
        fi

        break
    done

    # Hash the password using Python. pbkdf2:sha256 = app.py PASSWORD_HASH_METHOD (GH #137):
    # werkzeug's default, scrypt, is missing from FIPS-mode OpenSSL.
    # ops #638: the password goes in on stdin (printf is a bash builtin, so no process
    # ever carries it in argv); as an argument any local user could read it in `ps`.
    PASS_HASH=$(printf '%s' "$ADMIN_PASS" | "$INSTALL_DIR/.venv/bin/python3" -c "
from werkzeug.security import generate_password_hash
import sys
pw = sys.stdin.read()
print(generate_password_hash(pw, method='pbkdf2:sha256'))
")
    unset ADMIN_PASS ADMIN_PASS_CONFIRM

    # Save auth config
    cat > "$AUTH_FILE" << EOF
{
    "password_hash": "$PASS_HASH",
    "password_min_len_ok": true,
    "created": "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
}
EOF
    chmod 600 "$AUTH_FILE"

    # Detect server IP — public-preferring (cloud-aware). See detect_server_ip()
    # near the top of the script for the detection order. On Azure/AWS/GCP this
    # picks the public IP from the cloud's metadata service; on on-prem hosts
    # it falls back to the first interface from `hostname -I`.
    SERVER_IP=$(detect_server_ip)

    # Save settings — always start in IP/self-signed mode
    # FQDN setup happens in the browser through the Caddy module
    cat > "$SETTINGS_FILE" << EOF
{
    "ssl_mode": "self-signed",
    "fqdn": "",
    "server_ip": "$SERVER_IP",
    "os_type": "$OS_TYPE",
    "os_name": "$OS_NAME",
    "pkg_mgr": "$PKG_MGR",
    "arch": "$ARCH",
    "console_port": 5001,
    "install_dir": "$INSTALL_DIR",
    "created": "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
}
EOF
    chmod 600 "$SETTINGS_FILE"

    echo ""
    echo -e "  ${GREEN}✓ Configuration saved${NC}"
}

# ==========================================
# Generate Self-Signed Certificate
# ==========================================
generate_self_signed_cert() {
    CERT_DIR="$CONFIG_DIR/ssl"
    mkdir -p "$CERT_DIR"

    # v10.1.3: the console cert MUST carry DNS:host.docker.internal in its SAN — the
    # CloudTAK api container reaches TAKWERX Console at https://host.docker.internal:5001
    # for config, and with that name in the SAN CloudTAK can VALIDATE the cert
    # (NODE_EXTRA_CA_CERTS) instead of disabling TLS verification wholesale. Regenerate
    # here (before gunicorn binds, so the served cert always matches disk) whenever the
    # cert is absent OR predates this SAN. Existing IP/localhost SANs are preserved.
    CONSOLE_SAN_NEED="host.docker.internal"
    if [ ! -f "$CERT_DIR/console.key" ] || \
       ! openssl x509 -in "$CERT_DIR/console.crt" -noout -ext subjectAltName 2>/dev/null | grep -q "$CONSOLE_SAN_NEED"; then
        if [ -f "$CERT_DIR/console.key" ]; then
            echo -e "  Regenerating self-signed certificate (adding host.docker.internal SAN)..."
        else
            echo -e "  Generating self-signed certificate..."
        fi

        # v0.9.29: use the same public-preferring detection so the cert SAN
        # matches the IP operators actually browse to on cloud VMs.
        SERVER_IP=$(detect_server_ip)

        openssl req -x509 -newkey rsa:4096 \
            -keyout "$CERT_DIR/console.key" \
            -out "$CERT_DIR/console.crt" \
            -sha256 -days 3650 -nodes \
            -subj "/C=US/ST=TAK/L=TAK/O=TAKWERX/CN=$SERVER_IP" \
            -addext "subjectAltName=IP:$SERVER_IP,IP:127.0.0.1,DNS:localhost,DNS:host.docker.internal" \
            2>/dev/null

        chmod 600 "$CERT_DIR/console.key"
        chmod 644 "$CERT_DIR/console.crt"

        echo -e "  ${GREEN}✓ Self-signed certificate generated${NC}"
    fi
}

# ==========================================
# Privileged broker (v10.0.5 — non-root console migration, Option B)
# ==========================================
# A small ROOT daemon (broker/takwerx_broker.py) mediates every privileged op
# the console performs, behind an allowlist/rulebook + single audit log. The
# console (still root in this release) talks to it over /run/takwerx-broker.sock.
# Installing + starting it here is ADDITIVE and idempotent — it does NOT change
# how the console runs (the console keeps working exactly as before). It is the
# foundation the later non-root flip stands on, and lets the broker path be
# proven now (TAKWERX_FORCE_BROKER=1 + `takwerx_broker.py selftest`).
install_broker() {
    # Ensure the console service account exists so the socket can be group-owned
    # by it (root:takwerx 0660 — only root + the console user may connect).
    getent group  takwerx >/dev/null 2>&1 || groupadd --system takwerx >/dev/null 2>&1 || true
    getent passwd takwerx >/dev/null 2>&1 || \
        useradd --system -g takwerx -d /nonexistent -s /usr/sbin/nologin takwerx >/dev/null 2>&1 || true

    mkdir -p /var/log/takwerx-broker
    chmod 750 /var/log/takwerx-broker

    local broker_py="$INSTALL_DIR/broker/takwerx_broker.py"
    if [ ! -f "$broker_py" ]; then
        echo -e "${YELLOW}  ⚠ broker source missing ($broker_py) — skipping broker install${NC}"
        return 0
    fi

    # SELinux: under enforcing, init_t cannot exec the in-home venv python
    # without the takwerx_console policy module (installed above) + the
    # unconfined_service_t context — identical situation to the console unit.
    local BROKER_SELINUX=""
    if command -v getenforce >/dev/null 2>&1 && [ "$(getenforce 2>/dev/null)" != "Disabled" ]; then
        BROKER_SELINUX="SELinuxContext=system_u:system_r:unconfined_service_t:s0"
    fi

    # v10.0.8 ENFORCE is OPT-IN (never auto-flips). A FRESH install (no prior
    # broker audit history) is OPTED IN automatically by dropping the opt-in
    # marker — but the broker still WATCHES for 72h of clean audit before it
    # actually enforces, so a new box never breaks its own initial deploy. An
    # EXISTING box that merely updates gets NO marker here, so it stays in watch
    # mode until an operator presses "Turn on enforcing" in the console. This
    # makes "don't break production" the default. The env var is left UNSET (the
    # opt-in marker + the 72h readiness gate drive the decision); the SSH-only
    # kill switch is still Environment=TAKWERX_BROKER_ENFORCE=0 + daemon-reload +
    # restart.
    if [ ! -f /var/log/takwerx-broker/audit.log ]; then
        mkdir -p /var/lib/takwerx-broker
        [ -f /var/lib/takwerx-broker/enforce-optin ] || \
            printf 'fresh-install\n' > /var/lib/takwerx-broker/enforce-optin
        chmod 644 /var/lib/takwerx-broker/enforce-optin 2>/dev/null || true
    fi

    # ops #645 W1: once the broker moved itself to root-owned code under
    # /usr/local/lib/infratak-broker (verified from GitHub), keep that ExecStart.
    # A fresh box starts from the repo path; the broker moves itself at its first start.
    local broker_exec="$INSTALL_DIR/.venv/bin/python3 $broker_py serve"
    local root_broker=/usr/local/lib/infratak-broker/current/broker/takwerx_broker.py
    if [ -f "$root_broker" ] && grep -q "^ExecStart=/usr/bin/python3 -I $root_broker serve" \
            /etc/systemd/system/takwerx-broker.service 2>/dev/null; then
        broker_exec="/usr/bin/python3 -I $root_broker serve"
    fi

    cat > /etc/systemd/system/takwerx-broker.service << EOF
[Unit]
Description=infra-TAK privileged broker (least-privilege console mediation)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
${BROKER_SELINUX:+$BROKER_SELINUX
}ExecStart=$broker_exec
Restart=always
RestartSec=2
Environment=PYTHONUNBUFFERED=1

[Install]
WantedBy=multi-user.target
EOF

    systemctl daemon-reload
    systemctl enable takwerx-broker >/dev/null 2>&1 || true
    systemctl restart takwerx-broker 2>/dev/null || systemctl start takwerx-broker 2>/dev/null || true
    sleep 1
    if systemctl is-active --quiet takwerx-broker; then
        echo -e "  ${GREEN}✓ Privileged broker running (takwerx-broker.service)${NC}"
    else
        echo -e "${YELLOW}  ⚠ Privileged broker did not start — check: journalctl -u takwerx-broker${NC}"
    fi
}

# ==========================================
# Born-non-root provisioning (v10.0.5)
# ==========================================
# Make `takwerx` a real, home-owning user; relocate the repo to /opt/infratak
# owned by takwerx; re-point INSTALL_DIR so every later step (venv build, .config,
# cert, unit) lands in the non-root install. Idempotent. No-op unless BORN_NONROOT.
provision_nonroot() {
    [ "$BORN_NONROOT" = "1" ] || return 0
    echo -e "${CYAN}  Provisioning non-root console (takwerx @ $NONROOT_INSTALL)...${NC}"

    # Stop a running console first — if it is ALREADY running as takwerx (a
    # re-provision), `usermod` on takwerx fails with "user currently used by
    # process" and the home/shell change is silently lost. start.sh restarts the
    # console at the end regardless.
    systemctl stop takwerx-console 2>/dev/null || true

    # 1. takwerx group + user with a REAL home and shell. The broker may have
    #    already created takwerx as a --system nologin acct (home /nonexistent);
    #    upgrade it in place to a usable home/shell (modules do `cd ~/authentik`
    #    and run shell scripts). takwerx gets NO sudo and NO docker group — the
    #    broker performs every privileged op on its behalf.
    getent group "$NONROOT_GROUP" >/dev/null 2>&1 || groupadd --system "$NONROOT_GROUP"
    if getent passwd "$NONROOT_USER" >/dev/null 2>&1; then
        usermod -d "$NONROOT_HOME" -s /bin/bash "$NONROOT_USER" 2>/dev/null || true
    else
        useradd -m -d "$NONROOT_HOME" -s /bin/bash -g "$NONROOT_GROUP" "$NONROOT_USER"
    fi
    mkdir -p "$NONROOT_HOME"
    chown "$NONROOT_USER:$NONROOT_GROUP" "$NONROOT_HOME"
    chmod 755 "$NONROOT_HOME"

    # 2. Relocate the repo to /opt/infratak (owned by takwerx). The .venv is
    #    path-specific (shebangs) and is rebuilt at the new path by
    #    install_dependencies; .config/.git are carried over if present.
    if [ "$INSTALL_DIR" != "$NONROOT_INSTALL" ]; then
        mkdir -p "$NONROOT_INSTALL"
        if command -v rsync >/dev/null 2>&1; then
            rsync -a --exclude '.venv' "$INSTALL_DIR/" "$NONROOT_INSTALL/"
        else
            cp -a "$INSTALL_DIR/." "$NONROOT_INSTALL/" 2>/dev/null || true
            rm -rf "$NONROOT_INSTALL/.venv"
        fi
    fi
    chown -R "$NONROOT_USER:$NONROOT_GROUP" "$NONROOT_INSTALL"

    # 3. Re-point every path the rest of the script uses.
    INSTALL_DIR="$NONROOT_INSTALL"
    CONFIG_DIR="$INSTALL_DIR/.config"
    AUTH_FILE="$CONFIG_DIR/auth.json"
    SETTINGS_FILE="$CONFIG_DIR/settings.json"

    # 4. Re-home the Server One SSH key for takwerx (SPLIT deploys). An existing ROOT-era
    #    split stored server_one.ssh_key_path under /root/.ssh — which the non-root console
    #    (takwerx cannot traverse /root) can't read, silently breaking console->Server One
    #    SSH: remote-DB unattended-upgrades monitor, Guard Dog DB-auth watch, DB migration,
    #    Sync DB Password. Copy the key (SAME material — Server One's authorized_keys already
    #    trusts it) into /home/takwerx/.ssh and rewrite the stored path. Runs as root here,
    #    so it can read /root and chown to takwerx. Idempotent (skips keys already under the
    #    takwerx home).
    if [ -f "$SETTINGS_FILE" ]; then
        mkdir -p "$NONROOT_HOME/.ssh"
        chown "$NONROOT_USER:$NONROOT_GROUP" "$NONROOT_HOME/.ssh"
        chmod 700 "$NONROOT_HOME/.ssh"
        python3 - "$SETTINGS_FILE" "$NONROOT_HOME" "$NONROOT_USER" <<'PYEOF'
import json, os, sys, shutil, pwd, grp
sf, home, user = sys.argv[1], sys.argv[2], sys.argv[3]
try:
    with open(sf) as f: d = json.load(f)
except Exception:
    sys.exit(0)
try:
    uid = pwd.getpwnam(user).pw_uid; gid = grp.getgrnam(user).gr_gid
except Exception:
    sys.exit(0)
home_prefix = home.rstrip('/') + '/'
changed = False
td = d.get('tak_deployment') or {}
s1 = td.get('server_one') or {}
kp = (s1.get('ssh_key_path') or '').strip()
# Re-home only if a key is set and it is NOT already under the takwerx home (catches
# /root/.ssh and any other stale non-takwerx path). Same material -> no ssh-copy-id needed.
if kp and not kp.startswith(home_prefix):
    if os.path.isfile(kp):
        dst = os.path.join(home, '.ssh', os.path.basename(kp))
        try:
            shutil.copy2(kp, dst); os.chmod(dst, 0o600); os.chown(dst, uid, gid)
            if os.path.isfile(kp + '.pub'):
                shutil.copy2(kp + '.pub', dst + '.pub'); os.chmod(dst + '.pub', 0o644); os.chown(dst + '.pub', uid, gid)
            s1['ssh_key_path'] = dst; td['server_one'] = s1; d['tak_deployment'] = td; changed = True
            print(f"  re-homed Server One SSH key {kp} -> {dst}")
        except Exception as e:
            print(f"  WARN: could not re-home Server One SSH key ({kp}): {e}")
    else:
        print(f"  WARN: Server One SSH key path {kp} not found on disk — console->Server One SSH will need a re-key")
if changed:
    tmp = sf + '.tmp'
    with open(tmp, 'w') as f: json.dump(d, f, indent=2)
    os.replace(tmp, sf); os.chown(sf, uid, gid)
PYEOF
        chown "$NONROOT_USER:$NONROOT_GROUP" "$SETTINGS_FILE" 2>/dev/null || true
    fi
    echo -e "  ${GREEN}✓ takwerx user ready; console will run from $NONROOT_INSTALL${NC}"
}

# Final ownership pass — after venv build, .config, and cert generation, hand the
# whole non-root install (and the broker log group) to takwerx. Mode 600 on the
# password hash is preserved (takwerx, the console user, must read it).
finalize_nonroot_ownership() {
    [ "$BORN_NONROOT" = "1" ] || return 0
    # Broker PATH-shims: let module-deploy shell strings (_module_run) + external
    # scripts (nodered/deploy.sh, cloudtak.sh) reach docker/systemctl/etc through
    # the root broker without giving takwerx real privilege. Idempotent.
    if [ -f "$INSTALL_DIR/broker/install-shims.sh" ]; then
        bash "$INSTALL_DIR/broker/install-shims.sh" "$INSTALL_DIR/.shims" \
            "$INSTALL_DIR/broker/takwerx_brokerctl.py" >/dev/null 2>&1 \
            && echo -e "  ${GREEN}✓ Broker PATH-shims installed${NC}"
    fi
    chown -R "$NONROOT_USER:$NONROOT_GROUP" "$INSTALL_DIR"
}

# Born-non-root: install Docker Engine UP FRONT, as root. Module deploys all begin
# with a `docker --version` check (broker-mediated → runs as root); if Docker is
# present that check passes and the deploy proceeds. The non-root console CANNOT
# install Docker itself (the install is dnf/systemctl/curl|sh as root), so a fresh
# born-non-root box must have it provisioned here. Mirrors app.py _docker_install_script
# (multiplatform). takwerx is deliberately NOT added to the docker group — every
# docker op the console runs is mediated by the root broker.
ensure_docker_nonroot() {
    [ "$BORN_NONROOT" = "1" ] || return 0
    if command -v docker >/dev/null 2>&1; then
        systemctl enable --now docker >/dev/null 2>&1 || true
        echo -e "  ${GREEN}✓ Docker already present${NC}"
        return 0
    fi
    echo -e "${CYAN}  Installing Docker Engine (born-non-root: console can't install it later)...${NC}"
    if [ "$PKG_MGR" = "dnf" ]; then
        dnf -y install dnf-plugins-core >/dev/null 2>&1
        rm -f /etc/yum.repos.d/docker-ce.repo
        dnf config-manager --add-repo https://download.docker.com/linux/centos/docker-ce.repo >/dev/null 2>&1
        dnf -y install docker-ce docker-ce-cli containerd.io docker-compose-plugin >/dev/null 2>&1
    else
        # ops #637: Docker's own signed apt repo, key checked against the published fingerprint
        # (same value as DOCKER_APT_KEY_FPR in app.py) — never the get.docker.com script piped to a shell as root.
        . /etc/os-release
        case "$ID" in debian) _dk_d=debian ;; *) _dk_d=ubuntu ;; esac
        _dk_c="${UBUNTU_CODENAME:-$VERSION_CODENAME}"
        DOCKER_APT_KEY_FPR="9DC858229FC7DD38854AE2D88D81803C0EBFCD88"
        if [ -n "$_dk_c" ]; then
            export DEBIAN_FRONTEND=noninteractive
            apt-get -o DPkg::Lock::Timeout=300 -qq update >/dev/null 2>&1
            apt-get -o DPkg::Lock::Timeout=300 -qq install -y ca-certificates curl gnupg >/dev/null 2>&1
            install -m 0755 -d /etc/apt/keyrings
            # ops #1633: one failed key download (curl exit 35, SSL connect error) used to end start.sh
            # under `set -e` before the console was up, with no message. Try 3 times, then warn and carry
            # on: the console still comes up and the next start.sh run tries Docker again. A key that
            # downloads but fails the fingerprint check below is NOT retried (that is not a network blip).
            _dk_got=0; _dk_rc=0; _dk_fpr=""
            for _dk_try in 1 2 3; do
                _dk_rc=0
                curl -fsSL --connect-timeout 20 --max-time 60 "https://download.docker.com/linux/$_dk_d/gpg" -o /etc/apt/keyrings/docker.asc 2>/dev/null || _dk_rc=$?
                if [ "$_dk_rc" = "0" ]; then _dk_got=1; break; fi
                rm -f /etc/apt/keyrings/docker.asc
                if [ "$_dk_try" -lt 3 ]; then sleep 3; fi
            done
            if [ "$_dk_got" = "1" ]; then
                _dk_fpr=$(gpg --batch --with-colons --show-keys /etc/apt/keyrings/docker.asc 2>/dev/null | awk -F: '$1=="fpr"{print $10; exit}')
            fi
            if [ "$_dk_got" != "1" ]; then
                echo -e "${YELLOW}  ⚠ Docker signing key download failed after 3 tries (curl exit $_dk_rc); Docker was not installed${NC}"
                echo -e "${YELLOW}    Check that this box can reach download.docker.com, then run start.sh again.${NC}"
            elif [ "$_dk_fpr" = "$DOCKER_APT_KEY_FPR" ]; then
                chmod a+r /etc/apt/keyrings/docker.asc
                echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/$_dk_d $_dk_c stable" > /etc/apt/sources.list.d/docker.list
                apt-get -o DPkg::Lock::Timeout=300 -qq update >/dev/null 2>&1
                apt-get -o DPkg::Lock::Timeout=300 -qq install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin >/dev/null 2>&1
            else
                rm -f /etc/apt/keyrings/docker.asc
                echo -e "${YELLOW}  ⚠ Docker signing key fingerprint did not match; Docker was not installed${NC}"
            fi
        fi
    fi
    systemctl enable --now docker >/dev/null 2>&1 || true
    if command -v docker >/dev/null 2>&1 && systemctl is-active --quiet docker; then
        echo -e "  ${GREEN}✓ Docker installed + running${NC}"
    else
        echo -e "${YELLOW}  ⚠ Docker install may have failed — module deploys will fail until it's present${NC}"
    fi
}

# ==========================================
# Caddy reboot-race hardening (v10.1.7)
# ==========================================
# On boot, the packaged caddy.service can start before NetworkManager/DHCP has
# assigned the address that the Caddyfile's specific-IP :9997 bind needs (the
# CloudTAK video listener MUST bind a specific IP — 0.0.0.0:9997 collides with
# the cloudtak-media container's 127.0.0.1:9997 publish). The bind failure is
# fatal and the stock unit never retries, leaving every vhost dark until a human
# runs `systemctl start caddy` (field-observed on a Rocky 9.8 NUC, 2026-07-22).
# Mirror the ordering + restart the takserver/console units already get, and
# allow nonlocal binds so a momentarily-absent (or DHCP-changed) IP can never be
# fatal. Idempotent; runs on every start.sh so existing boxes converge on update.
harden_caddy_boot() {
    if command -v caddy >/dev/null 2>&1; then
        mkdir -p /etc/systemd/system/caddy.service.d
        cat > /etc/systemd/system/caddy.service.d/10-takwerx-boot.conf << 'EOF'
[Unit]
After=network-online.target
Wants=network-online.target

[Service]
Restart=on-failure
RestartSec=5s
EOF
        systemctl daemon-reload
        echo -e "  ${GREEN}✓ Caddy boot hardening: waits for network-online, auto-restarts on failure${NC}"
    fi
    # Defense-in-depth: a specific-IP bind succeeds even when the address isn't
    # (yet, or any longer) assigned to an interface. Written unconditionally so a
    # box that installs Caddy later is already covered.
    cat > /etc/sysctl.d/99-takwerx-nonlocal-bind.conf << 'EOF'
net.ipv4.ip_nonlocal_bind = 1
EOF
    sysctl -p /etc/sysctl.d/99-takwerx-nonlocal-bind.conf >/dev/null 2>&1 || sysctl --system >/dev/null 2>&1 || true
}

# ==========================================
# Create systemd Service
# ==========================================
# If the service already exists and points to a directory that has .config/auth.json,
# keep using that directory so "git pull" or running start.sh from another clone
# doesn't switch to a path that has no auth (password would stop working).
create_service() {
    SERVICE_FILE="/etc/systemd/system/takwerx-console.service"
    USE_DIR="$INSTALL_DIR"
    # Born-non-root deliberately RELOCATES to /opt/infratak, so do NOT preserve a
    # prior WorkingDirectory (that would strand the console at the old in-home
    # path). For the root model, keep the existing-dir preservation so a re-run
    # from another clone doesn't switch away from the dir that holds the password.
    if [ "$BORN_NONROOT" != "1" ] && [ -f "$SERVICE_FILE" ]; then
        EXISTING_DIR=$(grep -E '^WorkingDirectory=' "$SERVICE_FILE" 2>/dev/null | cut -d= -f2- | tr -d ' ')
        if [ -n "$EXISTING_DIR" ] && [ -d "$EXISTING_DIR" ] && [ -f "$EXISTING_DIR/.config/auth.json" ]; then
            USE_DIR="$EXISTING_DIR"
        fi
    fi

    # Build gunicorn command with SSL if certs exist
    CERT_DIR="$USE_DIR/.config/ssl"
    GUNICORN_BIN="$USE_DIR/.venv/bin/gunicorn"
    PORT=$("$USE_DIR/.venv/bin/python3" -c "
import json, os
try:
    with open(os.path.join('$USE_DIR', '.config', 'settings.json')) as f:
        print(json.load(f).get('console_port', 5001))
except Exception:
    print(5001)
" 2>/dev/null || echo 5001)

    GUNICORN_ARGS="--bind 0.0.0.0:$PORT --workers 1 --threads 8 --timeout 300 --graceful-timeout 30"
    if [ -f "$CERT_DIR/console.crt" ] && [ -f "$CERT_DIR/console.key" ]; then
        GUNICORN_ARGS="$GUNICORN_ARGS --certfile=$CERT_DIR/console.crt --keyfile=$CERT_DIR/console.key"
    fi

    # v0.9.12: pin HOME so shell commands like `cd ~/authentik` work under systemd.
    # systemd does NOT inherit HOME from login env; without this, /bin/sh can't
    # expand ~/. Same documented pattern as v0.2.7-alpha takupdatesguard.service.
    SERVICE_HOME="${HOME:-/root}"
    if [ -z "$SERVICE_HOME" ] || [ "$SERVICE_HOME" = "/" ]; then
        SERVICE_HOME="/root"
    fi

    # Born-non-root: the console drops to the unprivileged takwerx user with its
    # own home, so module deploys (`cd ~/authentik`, etc.) land under
    # /home/takwerx — NOT /root (which takwerx, mode-700, cannot traverse). All
    # privileged ops go through the broker, so no User-side sudo/docker group is
    # needed. The SELinuxContext (unconfined_service_t) is kept: validated to let
    # the takwerx console exec its venv + bind the port under Enforcing.
    SERVICE_USER_DIRECTIVE=""
    if [ "$BORN_NONROOT" = "1" ]; then
        SERVICE_USER_DIRECTIVE="User=$NONROOT_USER
Group=$NONROOT_GROUP"
        SERVICE_HOME="$NONROOT_HOME"
    fi

    # v10.0.1 (RHEL/SELinux): under SELinux enforcing, systemd (init_t) cannot
    # traverse the operator's home (user_home_dir_t) nor exec the gunicorn venv
    # there (user_home_t) — the service crash-loops with 203/EXEC and nothing
    # binds the console port. Relabeling the venv does NOT help (the /home
    # traversal is still denied). The console is a trusted root admin service, so
    # run it in the unconfined service domain; the rest of the box (TAK Server,
    # etc.) stays confined/enforcing. Validated on Rocky 9.6 under Enforcing with
    # DEFAULT labels (no relabel, no relocation): exec + import compiled deps +
    # read app.py + bind socket all succeed, zero AVC denials. On Debian/Ubuntu
    # `getenforce` is absent, so the directive is omitted and the unit is
    # byte-identical to today's.
    SELINUX_DIRECTIVE=""
    if command -v getenforce >/dev/null 2>&1 && [ "$(getenforce 2>/dev/null)" != "Disabled" ]; then
        # Born-non-root + confined policy installed -> run in the dedicated,
        # confined takwerx_console_t domain (permissive; see install_selinux_
        # console_policy). Otherwise (root install, or confined build failed) use
        # unconfined_service_t as before.
        if [ "$BORN_NONROOT" = "1" ] && [ "${CONFINED_POLICY_OK:-0}" = "1" ]; then
            SELINUX_DIRECTIVE="SELinuxContext=system_u:system_r:takwerx_console_t:s0"
        else
            SELINUX_DIRECTIVE="SELinuxContext=system_u:system_r:unconfined_service_t:s0"
        fi
    fi

    cat > "$SERVICE_FILE" << EOF
[Unit]
Description=infra-TAK - Team Awareness Kit Infrastructure Platform
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
${SERVICE_USER_DIRECTIVE:+$SERVICE_USER_DIRECTIVE
}${SELINUX_DIRECTIVE:+$SELINUX_DIRECTIVE
}ExecStartPre=-$USE_DIR/.venv/bin/python3 $USE_DIR/selfheal_ip.py
ExecStart=$GUNICORN_BIN $GUNICORN_ARGS app:app
WorkingDirectory=$USE_DIR
Restart=always
RestartSec=5
RuntimeMaxSec=24h
Environment=PYTHONUNBUFFERED=1
Environment=CONFIG_DIR=$USE_DIR/.config
Environment=HOME=$SERVICE_HOME

[Install]
WantedBy=multi-user.target
EOF

    systemctl daemon-reload
    systemctl enable takwerx-console > /dev/null 2>&1
}

# v10.0.1 (RHEL/SELinux): install the console's SELinux policy module so systemd
# (init_t) can traverse the in-home clone, read+exec the gunicorn venv entrypoint
# there, and transition into the unconfined service domain (paired with the
# unit's SELinuxContext directive). Without it the service crash-loops 203/EXEC
# under enforcing. Compiled on-box from the shipped .te so it matches the host's
# policy version. No-op on non-SELinux hosts (Debian/Ubuntu: getenforce absent).
# Validated on Rocky 9.6 under Enforcing (systemd-run init_t exec+import+read+bind
# all succeed, zero denials).
# Build+install one raw checkmodule .te. Echoes its own status. Returns 0 on
# success (module installed or already present), 1 otherwise.
_install_selinux_module() {
    local name="$1" te="$2"
    [ -f "$te" ] || return 1
    # v10.1.9: version-aware reinstall. RHEL9 semodule -l no longer prints module
    # versions, so track the shipped .te version in a stamp file — an updated .te
    # (e.g. confined 0.2→0.3) reinstalls instead of being skipped forever.
    local te_ver stamp
    te_ver=$(grep -oE "^module[[:space:]]+$name[[:space:]]+[0-9.]+" "$te" | awk '{print $3}')
    stamp="/etc/selinux/.takwerx-${name}.ver"
    if semodule -l 2>/dev/null | grep -qx "$name"; then
        if [ -n "$te_ver" ] && [ "$(cat "$stamp" 2>/dev/null)" = "$te_ver" ]; then
            return 0   # installed and current (idempotent re-run)
        fi
    fi
    command -v checkmodule >/dev/null 2>&1 || dnf install -y checkpolicy >/dev/null 2>&1 || true
    command -v checkmodule >/dev/null 2>&1 && command -v semodule_package >/dev/null 2>&1 || return 1
    local tmp; tmp=$(mktemp -d); local rc=1
    # ops #1230: keep each tool's own output so a failure says why (it used to go
    # to /dev/null, which is how a fresh Rocky install lost the confined module
    # with no message at all).
    local out="$tmp/$name.out"
    if checkmodule -M -m -o "$tmp/$name.mod" "$te" >"$out" 2>&1 \
       && semodule_package -o "$tmp/$name.pp" -m "$tmp/$name.mod" >>"$out" 2>&1 \
       && semodule -i "$tmp/$name.pp" >>"$out" 2>&1; then
        rc=0
        [ -n "$te_ver" ] && echo "$te_ver" > "$stamp" 2>/dev/null
    else
        echo -e "${YELLOW}    $name: $(tail -n 3 "$out" 2>/dev/null | tr '\n' ' ' | cut -c1-300)${NC}"
    fi
    rm -rf "$tmp"
    return $rc
}

# ops #1230: takwerx_console_confined.te names types from container-selinux
# (container_runtime_exec_t, for the docker client the console runs). On Rocky/RHEL
# that package comes with Docker, and Docker is installed LATER in this script
# (ensure_docker_nonroot). With the package missing, `semodule -i` fails with
# "Failed to resolve typeattributeset statement" and the console used to fall back
# to unconfined_service_t with no message, on every fresh Rocky install. Install
# the package first: docker-ce requires it anyway, so the box ends up with the same
# packages. Returns 0 when it is present afterwards.
_ensure_container_selinux() {
    [ "$PKG_MGR" = "dnf" ] || return 0
    rpm -q container-selinux >/dev/null 2>&1 && return 0
    dnf -y install container-selinux >/dev/null 2>&1
    rpm -q container-selinux >/dev/null 2>&1
}

# ops #2115 (module 2.6): label tcp 9898 (the MediaMTX API) http_port_t. The stock policy
# calls it postgresql_port_t, and a rule for that type would also open 5432. The confined
# console may already connect to http_port_t. Idempotent; a failure only warns. No package
# is installed here: the root broker repeats this on each start and installs
# policycoreutils-python-utils then if semanage is missing (`_selinux_label_mediamtx_api_port`).
_label_mediamtx_api_port() {
    command -v semanage >/dev/null 2>&1 || return 1
    semanage port -l 2>/dev/null | grep -E '^http_port_t[[:space:]]+tcp[[:space:]].*[[:space:],]9898(,|$)' >/dev/null && return 0
    semanage port -a -t http_port_t -p tcp 9898 >/dev/null 2>&1 \
        || semanage port -m -t http_port_t -p tcp 9898 >/dev/null 2>&1
}

install_selinux_console_policy() {
    CONFINED_POLICY_OK=0
    command -v getenforce >/dev/null 2>&1 || return 0
    [ "$(getenforce 2>/dev/null)" = "Disabled" ] && return 0

    # 1) The unconfined-helper policy (lets init_t exec the in-home venv +
    #    transition to unconfined_service_t — used by the ROOT install path).
    if _install_selinux_module takwerx_console "$INSTALL_DIR/selinux/takwerx_console.te"; then
        echo "  ✓ SELinux console policy installed (takwerx_console)"
    else
        echo -e "${YELLOW}  ⚠ SELinux console policy failed — console may not start under enforcing${NC}"
    fi

    # 2) Born-non-root: the CONFINED domain (takwerx_console_t) — the console runs
    #    in its own SELinux domain instead of unconfined_service_t. ENFORCING as
    #    of .te v1.0 (10.1.18): the allow set was codified from the 24h NUC AVC
    #    corpus and the `permissive` line dropped. On existing boxes the module
    #    is refreshed by the root broker at daemon startup (see
    #    _selinux_policy_converge in broker/takwerx_broker.py); this path covers
    #    fresh provisions. Sets CONFINED_POLICY_OK so create_service emits the
    #    takwerx_console_t context. SSH kill switch if enforcing ever wedges:
    #    `semanage permissive -a takwerx_console_t`.
    if [ "$BORN_NONROOT" = "1" ]; then
        _ensure_container_selinux \
            || echo -e "${YELLOW}  ⚠ container-selinux is not installed; the confined console module may not link${NC}"
        if _install_selinux_module takwerx_console_confined "$INSTALL_DIR/selinux/takwerx_console_confined.te"; then
            CONFINED_POLICY_OK=1
            echo "  ✓ SELinux confined console domain installed (takwerx_console_t, permissive until v1.2)"
            _label_mediamtx_api_port \
                || echo -e "${YELLOW}  ⚠ tcp 9898 (MediaMTX API) was not labelled http_port_t; the broker retries at its start${NC}"
        else
            echo -e "${YELLOW}  ⚠ SELinux confined console domain was not installed; the console runs in unconfined_service_t${NC}"
        fi
    fi
}

# ==========================================
# Main
# ==========================================
detect_os
expand_root_lvm
check_disk_io
wait_for_upgrades

# Born-non-root: provision takwerx + relocate to /opt/infratak BEFORE the venv is
# built, so .venv/.config/cert/unit all land in the non-root install. No-op unless
# TAKWERX_NONROOT=1.
provision_nonroot

install_dependencies

# First-time setup if no auth file exists
if [ ! -f "$AUTH_FILE" ]; then
    first_time_setup
fi

# Always use self-signed cert for console (Caddy handles FQDN SSL)
generate_self_signed_cert

# RHEL/SELinux: install the console policy module before the unit starts
install_selinux_console_policy

# RHEL ships journald with volatile storage (/run/log/journal) — every reboot
# destroys the logs, which blinds post-incident diagnosis (field-hit 2026-07-11:
# a power-cycle erased the entire failure window) and is a CJIS C3 audit gap.
# Ubuntu defaults to auto/persistent already; assert it everywhere. Idempotent.
if [ ! -f /etc/systemd/journald.conf.d/takwerx-persistent.conf ]; then
    mkdir -p /var/log/journal /etc/systemd/journald.conf.d
    printf '[Journal]\nStorage=persistent\n' > /etc/systemd/journald.conf.d/takwerx-persistent.conf
    systemd-tmpfiles --create --prefix /var/log/journal >/dev/null 2>&1 || true
    command -v restorecon >/dev/null 2>&1 && restorecon -R /var/log/journal >/dev/null 2>&1
    systemctl restart systemd-journald >/dev/null 2>&1 || true
    echo -e "  ${GREEN}✓ journald persistent storage enabled${NC}"
fi

# Privileged broker (v10.0.5): install + start the root mediation daemon BEFORE
# the console, so the broker socket is live by the time the console comes up.
# Additive — the console still runs as root; this just makes the broker path
# available (and provable via TAKWERX_FORCE_BROKER=1).
install_broker

# Born-non-root: provision Docker as root up front (the non-root console can't
# install it later); no-op unless TAKWERX_NONROOT=1.
ensure_docker_nonroot

# Caddy reboot-race hardening (v10.1.7): boot-ordering/restart drop-in (when Caddy
# is installed) + nonlocal-bind sysctl. Safe no-op ordering-wise on a fresh box —
# the sysctl lands now, the drop-in on the next start.sh after Caddy arrives.
harden_caddy_boot

# Born-non-root: now that venv, .config and cert exist, hand the whole install to
# takwerx (no-op unless TAKWERX_NONROOT=1).
finalize_nonroot_ownership

# Create and start systemd service
create_service

# Host firewall: keep the console + SSH reachable, and on RHEL bring up ALWAYS-ON
# firewalld (operator decision 2026-06-21 — many deploys aren't in a cloud with a
# security group, and the Cyber-Controls W4 checks need a host firewall to assert
# against). On Debian, ufw is enabled later by the TAK Server deploy; just open 5001.
# Runs BEFORE the console starts so the console's startup convergence (hardening
# posture closing 5001, Guard Dog 8080 source-scope, internal-port cleanup) has the
# last word — it used to run after, and undid them until the next console restart.
if [ "$PKG_MGR" = "dnf" ]; then
    # Install firewalld if the image didn't ship it (cloud RHEL AMIs often strip it).
    command -v firewall-cmd >/dev/null 2>&1 || dnf install -y firewalld >/dev/null 2>&1
    if command -v firewall-cmd >/dev/null 2>&1; then
        _fwd_was_active=0
        systemctl is-active --quiet firewalld 2>/dev/null && _fwd_was_active=1
        # Start firewalld FIRST — `firewall-cmd` (even --permanent) needs the daemon
        # running, and the default `public` zone already allows ssh, so SSH survives.
        systemctl enable --now firewalld >/dev/null 2>&1 || true
        firewall-cmd --permanent --add-service=ssh >/dev/null 2>&1 || true
        # SSH moved off 22 (Security → SSH port): keep every port sshd listens on, so
        # turning firewalld on never locks the operator out.
        for _p in $(ss -ltnpH 2>/dev/null | awk '/"sshd"/ {print $4}' | sed -E 's/.*:([0-9]+)$/\1/' | sort -un); do
            [ "$_p" = "22" ] && continue
            firewall-cmd --permanent --add-port=${_p}/tcp >/dev/null 2>&1 || true
        done
        # Console: a blanket allow beats a rich rule, so leave 5001 alone when the
        # operator has source-scoped it.
        if ! firewall-cmd --permanent --list-rich-rules 2>/dev/null | grep -q 'port="5001"'; then
            firewall-cmd --permanent --add-port=5001/tcp >/dev/null 2>&1 || true
        fi
        # Seed module ports ONLY when firewalld is being turned on for the first time
        # (an older box with modules must not have them stranded), and ONLY ports that
        # are public by design. Never seed from `ss` alone: internal listeners (Guard Dog
        # 8080, Postfix 25, PostgreSQL 5432, Fed Hub UI 9100, TAK 8444/9000/9001) are
        # source-scoped by their modules. Once firewalld runs, module deploys open their
        # own ports, and the permanent rules already hold them.
        # Public-by-design TCP: Caddy 80/443, TAK 8089/8443/8446, MediaMTX RTSP/RTSPS
        # 8554/8322, Video Restreamer 1935/8555, CoTURN 3478/3479, Remote Assist 8448,
        # ATLAS 8449, CloudTAK video/stream 9997/18554/11935.
        # Fed Hub 9101-9103 is NOT seeded here (ops #2844): the console opens it per peer address.
        if [ "$_fwd_was_active" = "0" ]; then
            _public_listen=$(ss -ltnH 2>/dev/null | awk '{print $4}' | grep -vE '^127\.|^\[::1\]:' | sed -E 's/.*:([0-9]+)$/\1/' | sort -un)
            for _p in 80 443 8089 8443 8446 8554 8322 1935 8555 3478 3479 8448 8449 9997 18554 11935; do
                printf '%s\n' "$_public_listen" | grep -qx "$_p" || continue
                firewall-cmd --permanent --add-port=${_p}/tcp >/dev/null 2>&1 || true
            done
        fi
        firewall-cmd --reload >/dev/null 2>&1 || true
    fi
else
    # Some Debian-family images ship without ufw (Armbian — GH #242). Install it, never
    # enable it here. --no-remove: apt aborts rather than drop iptables-persistent.
    if ! command -v ufw >/dev/null 2>&1 && ! command -v firewall-cmd >/dev/null 2>&1; then
        NEEDRESTART_MODE=a DEBIAN_FRONTEND=noninteractive apt-get install -y --no-remove ufw >/dev/null 2>&1 || true
    fi
    if command -v ufw >/dev/null 2>&1; then
        # Same lock as the broker and fail2ban's infratak-ufw action: two ufw writers at
        # once can drop rules from /etc/ufw/user.rules (test6, 2026-11-21).
        if command -v flock >/dev/null 2>&1; then
            flock -w 90 /run/infratak-ufw.lock ufw allow 5001/tcp >/dev/null 2>&1 || true
        else
            ufw allow 5001/tcp >/dev/null 2>&1 || true
        fi
    fi
fi

# Stop existing instance if running
systemctl stop takwerx-console 2>/dev/null || true
sleep 1

# Start the console
systemctl start takwerx-console

# Get access URL — on cloud VMs the public IP genuinely reaches the box (1:1 NAT), so
# it's a real access URL. On home/hotspot/CGNAT networks the "public" IP is NOT reachable
# from outside (that's what the Connectivity module exists to solve) — printing it first
# sends first-time users to a dead URL. Tell the two worlds apart with one probe: every
# cloud (AWS/Azure/OCI/GCP) answers SOMETHING on link-local IMDS 169.254.169.254 (any
# HTTP code, even 4xx); home networks have nothing there → timeout → code 000.
SERVER_IP=$(hostname -I | awk '{print $1}')
PUBLIC_IP=$(curl -s --max-time 3 https://api.ipify.org 2>/dev/null || echo "")
IMDS_CODE=$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 http://169.254.169.254/ 2>/dev/null || echo 000)

echo ""
echo -e "${GREEN}${BOLD}  ╔══════════════════════════════════════════════════════╗${NC}"
echo -e "${GREEN}${BOLD}  ║  infra-TAK is running!                               ║${NC}"
echo -e "${GREEN}${BOLD}  ╚══════════════════════════════════════════════════════╝${NC}"
echo ""
if [ "$IMDS_CODE" != "000" ] && [ -n "$PUBLIC_IP" ] && [ "$PUBLIC_IP" != "$SERVER_IP" ]; then
    # Cloud VM: the public IP is a real front door.
    echo -e "  ${BOLD}Access (public):${NC}  https://$PUBLIC_IP:5001"
    echo -e "  ${BOLD}Access (private):${NC} https://$SERVER_IP:5001"
elif [ -n "$PUBLIC_IP" ] && [ "$PUBLIC_IP" != "$SERVER_IP" ]; then
    # Home/hotspot box: the LAN URL is the ONLY one that works right now.
    echo -e "  ${BOLD}Access:${NC} https://$SERVER_IP:5001"
    echo -e "  ${YELLOW}(from a phone/laptop on the SAME network as this box)${NC}"
else
    echo -e "  ${BOLD}Access:${NC} https://$SERVER_IP:5001"
fi
echo -e "  ${YELLOW}(Accept the self-signed certificate warning in your browser)${NC}"
if [ "$IMDS_CODE" = "000" ] && [ -n "$PUBLIC_IP" ] && [ "$PUBLIC_IP" != "$SERVER_IP" ]; then
    echo ""
    echo -e "  ${CYAN}Heads up: your internet-facing IP ($PUBLIC_IP) will NOT reach this box${NC}"
    echo -e "  ${CYAN}from outside yet — home/carrier NAT blocks inbound. Once you're logged in,${NC}"
    echo -e "  ${CYAN}open the Connectivity module to make this box reachable from anywhere.${NC}"
fi
echo ""
echo -e "  ${BOLD}Service:${NC} systemctl status takwerx-console"
echo -e "  ${BOLD}Logs:${NC}    journalctl -u takwerx-console -f"
echo ""
echo -e "  ${CYAN}Tip: Set up a domain name through the Caddy module${NC}"
echo -e "  ${CYAN}in the console for proper SSL and full functionality.${NC}"
echo ""
