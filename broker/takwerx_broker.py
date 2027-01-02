#!/usr/bin/env python3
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
"""infra-TAK privileged broker  (v10.0.5 — non-root console migration, Option B)

THE SINGLE PRIVILEGED COMPONENT.

Architecture (operator decision, PLAN-v10.0.5):
  The console runs unprivileged (`takwerx`); ALL privileged operations are
  performed by this small root daemon, which the console *asks* over a unix
  socket. The daemon enforces an allowlist/rulebook (it REFUSES the Docker /
  sudoers / shell trap-doors that make a blanket sudoers root-equivalent) and
  is the SINGLE audit-log chokepoint (ties to Compliance C3/C7).

This file is BOTH:
  * the daemon            ->  `takwerx_broker.py serve`
  * the client used by the console:
        - in-process Python  (app.py `_broker_request`) for read/write/ping
        - a CLI proxy        `takwerx_broker.py exec -- <argv...>`  that the
          console's `_sudo_wrap` returns, so the ~155 already-wrapped
          subprocess sites get mediated for free (the caller still runs a
          command list via subprocess.run; brokerctl proxies it to the daemon).

STDLIB ONLY — the privileged component must have zero third-party deps.

PHASE NOTE (this chat): the console still runs as ROOT. The broker is proven
end-to-end via `TAKWERX_FORCE_BROKER=1` + `takwerx_broker.py selftest` BEFORE
the service user is flipped. SELinux confinement of the console snaps on top in
a later step (the thin console is far easier to confine than a root monolith).
"""

import base64
import errno
import fnmatch
import glob
import grp
import hashlib
import http.client
import ipaddress
import json
import logging
import logging.handlers
import os
import pwd
import re
import shutil
import stat
import signal
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
SOCKET_PATH = os.environ.get('TAKWERX_BROKER_SOCKET', '/run/takwerx-broker.sock')
AUDIT_DIR = '/var/log/takwerx-broker'
AUDIT_LOG = os.path.join(AUDIT_DIR, 'audit.log')
BROKER_USER = 'takwerx'                       # console runs as this once flipped
MAX_MSG = 32 * 1024 * 1024                    # 32 MiB hard cap per request/response
DEFAULT_TIMEOUT = 600                         # seconds; default when caller sends no timeout
MAX_TIMEOUT = 7200                            # seconds; ceiling for caller-requested timeouts.
                                              # CloudTAK `docker compose build --no-cache` runs
                                              # 20-60+ min; clamping requests to 600s killed every
                                              # non-root CloudTAK rebuild at exactly 10 min
                                              # (test12, 2026-07-17 — exit 125 mid-build).
# One lock for EVERY ufw call on the box. ufw rewrites /etc/ufw/user.rules (and
# user6.rules) with no lock of its own, so two ufw processes at once can each read the
# file, change it, and write it back over the other. On test6 (2026-11-21 04:34 UTC)
# fail2ban restored its recidive bans at boot (`ufw insert`) in the same seconds the
# console ran `ufw --force delete allow 8080/tcp` and `5001/tcp`: 31 IPv4 rules were
# lost, 22/80/443/8089 among them, and the box dropped every TCP port until it was
# repaired from the provider's VNC console. The other writers take the SAME lock:
# fail2ban through the `infratak-ufw` action (`flock`), selfheal_ip.py and the root
# console through `flock` too. /run is root-only and cleared at boot.
UFW_LOCK_PATH = '/run/infratak-ufw.lock'
UFW_LOCK_WAIT = 90                            # seconds; a ufw write takes ~1 s
FLOCK_F2B_STOP_ARGV = ['flock', '-w', '90', UFW_LOCK_PATH, 'systemctl', 'stop', 'fail2ban']
SELF_PATH = os.path.realpath(__file__)
# v10.1.13: sha of the source THIS daemon process was started from, captured at
# import time (the on-disk file may be newer — a console update replaces the repo
# file while the daemon keeps running old code until restarted). Reported in the
# ping response so the console can detect a stale daemon and restart it — that is
# what lets broker fixes ride Update Now instead of requiring `sudo ./start.sh`.
try:
    import hashlib as _hashlib_src
    with open(SELF_PATH, 'rb') as _sf:
        RUNNING_SRC_SHA = _hashlib_src.sha256(_sf.read()).hexdigest()
except Exception:
    RUNNING_SRC_SHA = ''
BROKER_UNIT = '/etc/systemd/system/takwerx-broker.service'
# ops #645 W2.5: the boot unit that makes the console's folders nosuid,nodev. Written
# by the broker only; deny-listed for the console like the broker unit.
NOSUID_UNIT_NAME = 'infratak-nosuid.service'
NOSUID_UNIT = '/etc/systemd/system/' + NOSUID_UNIT_NAME

# ops #645 W1: the broker runs from a ROOT-OWNED copy of code that root fetched
# from GitHub and checked (_root_install), not from the console user's repo. Until
# W1 the unit ran <repo>/broker/takwerx_broker.py, a file `takwerx` owns, so an edit
# plus a restart made the console user root. BROKER_SECURITY_LEVEL goes up with
# every broker security fix; root never installs code with a lower level, so the
# console cannot ask for an older broker with a known hole.
# RULE: a commit that changes this file for a security reason MUST raise
# BROKER_SECURITY_LEVEL by one in the same commit. Otherwise the console can roll
# the broker back to the copy with the hole. Security reviews check this.
BROKER_ROOT_LAYOUT = 1
# 1: W1 root layout. 2: W2 part 1 (unit checks, coreutils flags). 3: W2 part 2a
# (root renders the Guard Dog scripts). 4: root keeps its own copy of the scripts
# an operator runs as root (ops #1875). 5: TAK's SELinux step runs as a checked copy
# (ops #2612). 6: TAK's database scripts run as a checked copy (ops #2612 part 3).
# 7: the console checks CoreConfig.xml before a TAK package install (ops #2776,
# op tak_check_coreconfig).
# Keep this line as
# exactly `BROKER_SECURITY_LEVEL = <n>`: root parses it from candidate commits.
BROKER_SECURITY_LEVEL = 7
ROOT_CODE_DIR = '/usr/local/lib/infratak-broker'
ROOT_CODE_CURRENT = ROOT_CODE_DIR + '/current'
ROOT_SRC_GIT = '/var/lib/takwerx-broker/src.git'
ROOT_CONF_DIR = '/etc/infratak'
ROOT_CONF = ROOT_CONF_DIR + '/broker.conf'
BROKER_SRC_URL = 'https://github.com/takwerx/infra-TAK.git'
SYSTEM_PYTHON = '/usr/bin/python3'
ROOT_EXEC_START = (f'ExecStart={SYSTEM_PYTHON} -I {ROOT_CODE_CURRENT}'
                   f'/broker/takwerx_broker.py serve')
RUNNING_FROM_ROOT = SELF_PATH.startswith(ROOT_CODE_DIR + '/')


def _read_root_conf(path=None):
    """key=value lines of the root-owned broker.conf. Ignored unless it is a plain
    file owned by root and not group/other-writable."""
    path = path or ROOT_CONF
    out = {}
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
            return {}
        with open(path) as f:
            for ln in f:
                k, sep, v = ln.strip().partition('=')
                if sep and k and not k.startswith('#'):
                    out[k.strip()] = v.strip()
    except OSError:
        pass
    return out


def _console_repo_dir():
    """The console repo (for the v10.1.4 repo-ownership chown carve-out). From the
    repo path (pre-W1 layout) it is SELF_PATH's repo; from the root layout it is
    `console_dir` in the root-owned broker.conf. Never from client input."""
    if not RUNNING_FROM_ROOT:
        return os.path.dirname(os.path.dirname(SELF_PATH))
    d = _read_root_conf().get('console_dir', '')
    if d.startswith('/') and os.path.normpath(d) == d and d != '/':
        return d
    return '/nonexistent'


# The console repo this broker serves. Used by the v10.1.4 repo-ownership self-heal
# carve-out in _check_chown.
CONSOLE_REPO_DIR = _console_repo_dir()

# The console-owned TAK Server docker bundle is unzipped here (app.py
# TAK_DOCKER_ROOT = ~/tak-docker) and bind-mounted into the TAK containers at
# /opt/tak. The non-root console writes it DIRECTLY (it owns the dir), so it
# lives under takwerx's HOME rather than a root /opt path. The container deploy
# legitimately `ln -sfn <bundle>/tak /opt/tak` and `docker run -v <bundle>/tak:
# /opt/tak` FROM here — both were denied because /home is forbidden, which is
# the v10.0.5 container-deploy exit-126 regression. Allow this ONE subtree (NOT
# /home at large): it is takwerx-owned and is the intended /opt/tak source.
# Resolve the console user's ACTUAL home. NB: `takwerx` is created as a SYSTEM
# account (`useradd --system -d /nonexistent`), so its /etc/passwd home is the
# `/nonexistent` sentinel — but the console runs with HOME=/home/takwerx and puts
# every module there (it uses os.path.expanduser('~'), i.e. $HOME, not passwd).
# The broker must match the console, or home-resident modules (the majority of the
# born-non-root fleet) fail the allowlist. So: use the passwd home only if it is a
# REAL directory; otherwise fall back to the /home/<user> convention start.sh
# provisions. (Discovered in the v10.0.8 field test — the passwd home was
# /nonexistent and every ~/<module> path WOULD-DENY'd.)
_CONV_HOME = '/home/' + BROKER_USER
try:
    _PW_HOME = pwd.getpwnam(BROKER_USER).pw_dir or ''
except KeyError:
    _PW_HOME = ''
if _PW_HOME and _PW_HOME not in ('/nonexistent', '/', '') and os.path.isdir(_PW_HOME):
    _NONROOT_HOME = _PW_HOME
else:
    _NONROOT_HOME = _CONV_HOME
TAK_BUNDLE_DIR = os.path.join(_NONROOT_HOME, 'tak-docker')

# Module install dirs (v10.0.8 harvest — PLAN-v10.0.8 §A). Each module lives at
# ~/<name> on a born-non-root box, or (root-era install on a FLIPPED box) at
# /root/<name>. The console legitimately reads/writes compose+config files there,
# and the v10.0.5 re-home migration mv/chown's /root/<name> -> ~/<name>. Both
# roots are allowlisted for the path-checked ops:
#   /root/<name>  — root-owned, lexical match is safe (console can't plant links)
#   ~/<name>      — console-OWNED, so realpath containment is REQUIRED (same
#                   symlink-escape reasoning as TAK_BUNDLE_DIR).
MODULE_DIR_NAMES = (
    'tak-video-restreamer', 'webodm', 'netbird', 'cesium-tiles',
    'TAK-Portal', 'CloudTAK', 'node-red', 'authentik', 'eud-remote-assist',
    'traccar',   # ops #115: ~/traccar/docker-compose.yml + traccar.xml + backups/
    # ⚠️ **ATLAS MDM, and one entry covers every deployment on the box.**
    # It runs one deployment per agency, and they used to sit side by side as
    # `atlas`, `atlas-corona`, `atlas-redlands` -- siblings, which this list
    # cannot express: it expands to `<home>/<name>/`, so `<home>/atlas-corona`
    # never matched `<home>/atlas/` and every write, chown and delete inside
    # an agency was refused. 61 refusals on one deploy, all of them fatal the
    # day enforcement is switched on.
    #
    # Widening the rule was tried first -- a bare `<home>/atlas-` prefix -- and
    # it does not work either: `_within_realpath` resolves the real path
    # against a containment *directory*, and a name fragment is not one. The
    # module nests its deployments under `<home>/atlas/<slug>/` instead, which
    # is what this list already means by "one add-on, one directory".
    'atlas',
)
ROOT_MODULE_DIRS = tuple('/root/%s/' % n for n in MODULE_DIR_NAMES)
# Allowlist module dirs under EVERY plausible console home (the resolved home AND
# the /home/<user> convention), deduped — so a passwd/HOME mismatch can't strand
# them. The /nonexistent sentinel is dropped (nothing lives there anyway).
_HOME_ROOTS = tuple(dict.fromkeys(
    h for h in (_NONROOT_HOME, _CONV_HOME) if h and h not in ('/nonexistent', '/')))
HOME_MODULE_DIRS = tuple(
    os.path.join(h, n) + '/' for h in _HOME_ROOTS for n in MODULE_DIR_NAMES)

# ENFORCE vs PERMISSIVE (v10.0.5 → cutover v10.0.8, PLAN-v10.0.8 §C).
#   PERMISSIVE: a request that fails the rulebook is still EXECUTED, but logged
#   as WOULD-DENY. This was the v10.0.5–10.0.7 learning posture used to harvest
#   the real binary/path needs and complete the rulebook.
#   ENFORCE: deny means deny — the non-root console is a real privilege boundary.
#
# How the mode is decided at daemon start (_resolve_enforce). ENFORCE is now
# OPT-IN (v10.0.8) — a box NEVER flips itself; an operator turns it on, and the
# 72h clean window is the READINESS gate the operator waits for, not an automatic
# trigger. "Don't break production" is therefore the default posture.
#   TAKWERX_BROKER_ENFORCE=0  -> PERMISSIVE, hard. The KILL SWITCH / break-glass:
#       add `Environment=TAKWERX_BROKER_ENFORCE=0` to the broker unit +
#       `systemctl daemon-reload` + restart, over SSH. Overrides opt-in.
#   TAKWERX_BROKER_ENFORCE=1  -> ENFORCE, hard (explicit override; testing).
#   unset  ->  OPT-IN gate:
#       * If the operator has NOT opted in (no ENFORCE_OPTIN_FILE) -> PERMISSIVE
#         forever (watch mode), regardless of how clean the box is. The box still
#         reports its readiness (clean-for-Nh) so the console can light up the
#         "Turn on enforcing" button once eligible.
#       * If the operator HAS opted in (ENFORCE_OPTIN_FILE present — created by the
#         console's "Turn on enforcing" action via the enforce_enable op, or by
#         start.sh on a FRESH install) -> ENFORCE only once the audit window is
#         CLEAN (>=ENFORCE_CLEAN_SECS of history, zero WOULD-DENY within it). Until
#         then it stays PERMISSIVE and reports why (so a fresh box watches 72h
#         before it ever blocks — it never breaks its own initial deploy).
#   Opt-in is a RATCHET: the enforce_enable op only ever CREATES the marker, never
#   removes it. Turning enforcement back OFF is the SSH-only ENFORCE=0 kill switch —
#   so a compromised console can only ever make the box MORE locked down, never less.
#   The opt-in marker and the flip stamp are root-owned; the console cannot forge them.
ENFORCE = os.environ.get('TAKWERX_BROKER_ENFORCE') == '1'
ENFORCE_INFO = {'source': 'env' if os.environ.get('TAKWERX_BROKER_ENFORCE') else 'default'}
ENFORCE_STATE_FILE = '/var/lib/takwerx-broker/enforce.json'
ENFORCE_OPTIN_FILE = '/var/lib/takwerx-broker/enforce-optin'
ENFORCE_CLEAN_SECS = 72 * 3600      # 72h clean readiness window (PLAN §A re-sweep target)

# ---------------------------------------------------------------------------
# POLICY / RULEBOOK  — the security core. Tightening these is core .5 work;
# this is the conservative first cut. Anything not explicitly allowed is denied.
# ---------------------------------------------------------------------------

# Binaries the console may run through the broker. argv[0] matched on basename.
#
# SECURITY (v10.0.5 first-hardening pass — see PLAN-v10.0.5 + the security
# review): this is a CONSERVATIVE, FAIL-CLOSED set. Binaries that are trivial
# arbitrary-root-code / arbitrary-write primitives with no safe way to gate them
# generically — `psql` (\! meta-command), `sed` (the `e` command), `dd` (if=
# reads any file), `install` (--strip-program), raw `apt`/`dnf` (-o pre-invoke
# hooks), `openssl` (enc -out = arbitrary write), `semodule`/`setsebool`
# (disable confinement), `sysctl -w kernel.core_pattern=|cmd), user/passwd
# tooling — are DELIBERATELY NOT here. They are denied (fail-closed) until each
# is re-introduced as a dedicated, fixed-argv-shape broker op. The console still
# runs as root in this release, so denying them here only affects the
# force-broker proving path, not production.
#
# NOTE on inherent power: `systemctl start` of a unit the console can write, and
# `docker run`, are inherently near-root by nature. The broker does NOT claim to
# make those unprivileged — its value is the single audited chokepoint plus
# blocking the GRATUITOUS escalations (sudoers, shadow, arbitrary shell). Genuine
# least-privilege requires the per-op redesign tracked as the pre-flip gate.
EXEC_ALLOW = {
    # service + journal control (systemctl is verb-gated — see SYSTEMCTL_VERBS)
    'systemctl', 'journalctl', 'loginctl',
    # firewall (both families)
    'ufw', 'firewall-cmd',
    # intrusion prevention
    'fail2ban-client',
    # containers (NOTE: docker is effectively root-equivalent; see _check_docker)
    'docker',
    # Debian postgres cluster init + dpkg reconfigure (TAK native .deb deploy). dpkg
    # is no broader than the already-allowed apt/dnf the console drives.
    'pg_createcluster', 'dpkg',
    # Email Relay (postfix) admin tools: postconf edits main.cf, postmap builds the
    # sasl_passwd/generic .db maps (root-owned /etc/postfix), debconf-set-selections
    # pre-seeds the postfix install. No broader than the apt install they accompany.
    'postconf', 'postmap', 'debconf-set-selections', 'newaliases',
    # storage / kernel knobs (path-checked where they take a file). sysctl is
    # gated to safe params only (see _check_sysctl) — VM tuning, not kernel.*
    'swapon', 'swapoff', 'mkswap', 'fallocate', 'sync', 'sysctl',
    # SELinux: read-only inspection + `semanage port`/`fcontext` (gated — see
    # _check_semanage), `semodule -l/-r <tak modules>` (gated — _check_semodule),
    # `chcon -t <safe type>` (gated — _check_chcon). Module deploys/uninstalls
    # need these for TAK's own policy + cesium/caddy file labels.
    'getenforce', 'getsebool', 'restorecon', 'semanage', 'semodule', 'chcon',
    # read-only inspection (routed for a single audit point)
    'ss', 'ip', 'getent', 'getcap',
    # v10.1.9 W2: LVM/mount REPORTING tools — pure read-only (they have no write
    # subcommand at all), same class as `ss`/`ip`. Needed by the disk-layout
    # detector to see stranded space. The MUTATING LVM ops (lvextend/lvremove/
    # xfs_growfs/resize2fs) are deliberately NOT here — they are reachable only
    # through the fixed-shape `disk_reclaim` op below, never as free-form argv.
    'lvs', 'vgs', 'pvs', 'findmnt', 'lsblk',
    # v10.2.8 W5b: `pg_lsclusters --no-header` (the TAK 5.8 pre-flight's own cluster
    # check). Read-only listing; it MUST run as root — as the console user it cannot
    # read /etc/postgresql/*/main/postgresql.conf and answers `15 main <unknown> down`
    # for a cluster that is online (test6/test12, 2026-10-08): a silently wrong
    # answer, not an error. Gated to that exact argv (see _check_pg_lsclusters).
    # Without it every pre-flight run left a WOULD-DENY that holds ENFORCE off 72 h.
    'pg_lsclusters',
    # v10.1.0: `wg show …` is read-only WireGuard inspection (relay tunnel status /
    # handshake age for the connectivity anchor + Guard Dog relay health). Gated to
    # the `show` subcommand only — `wg set`/`setconf`/`genkey` are denied (see
    # _check_wg). Same read-only class as `ss`/`ip`.
    'wg',
    # v10.0.8 harvest (born-non-root fleet): `lsof` is read-only (the console
    # checks whether the apt/dpkg lock is held before an install). `find` is
    # read-only TOO once its exec/write/delete actions are gated (see _check_find)
    # — the console uses it to scan a container's postgres volume for planted
    # `.so` files (the PGMiner shared_preload check).
    'lsof', 'find',
    # gpg --dearmor of an apt repo signing key (gated — see _check_gpg)
    'gpg',
    # package managers (gated — see _check_pkgmgr: install/remove only, no -o hooks).
    # NB: installing any package runs its root post-install script — inherently
    # near-root, same bucket as systemd units / docker. The gate blocks the
    # GRATUITOUS -o/--setopt hook-command escalation, not package install itself.
    'apt', 'apt-get', 'dnf', 'yum',
    # privileged file IO via coreutils — TARGET PATHS are validated (see below)
    'tee', 'cat', 'cp', 'mv', 'rm', 'mkdir', 'rmdir', 'chmod', 'chown',
    'touch', 'ln', 'install',
    # v10.0.8 harvest: `test` is a pure predicate — it cannot write, exec, or
    # read file CONTENTS; worst case it leaks existence/type of a path. The
    # console uses it to probe root-era module dirs (/root/<module>) that
    # takwerx cannot stat. Unrestricted args are acceptable for a no-side-effect
    # binary.
    'test',
    # v10.1.9 W7: `stat` is read-only metadata (mode/owner/size) — it cannot write,
    # exec, or read file CONTENTS, so it is the same no-side-effect class as `test`
    # above. The permissions-hardening pass needs it to check a mode BEFORE
    # chmod'ing, so it only ever narrows and never widens a deliberately-tight file.
    'stat',
    # v10.0.8 harvest: git for root-era module repos (TVR/WebODM stay at /root on
    # a flipped box). Tightly gated — see _check_git: -C <root-era module dir>
    # only; home-resident repos run git DIRECTLY as the console user, never here.
    'git',
    # transient-unit launcher — a DIRECT root-exec primitive, so gated to THREE
    # fixed shapes (kernel-patch, non-root migrate, OS upgrade — see
    # _check_systemd_run). No broader than the already-allowed
    # `systemctl start <console-written-unit>`.
    'systemd-run',
    # v10.1.0 Leg 6 (WiFi Join) — these were MISSING, so the whole WiFi card
    # no-op'd on non-root boxes (scan denied → empty list; add denied at
    # netplan generate). Field-hit 2026-07-08 on the NUC. All three tightly
    # gated to the exact shapes the WiFi card issues:
    #   iw      — `iw dev` + `iw dev <iface> scan` ONLY (read-only wireless
    #             inspection; set/del/txpower shapes denied — see _check_iw)
    #   netplan — `netplan generate|apply` ONLY, no further args (see
    #             _check_netplan). State-changing by design: that IS the
    #             feature, and the console validates-before-apply with a
    #             backup/restore. The netplan YAML itself is written via the
    #             already-path-checked install/cp under /etc/netplan/.
    #   nmcli   — the four fixed WiFi shapes (rescan / list / connection show /
    #             connect <ssid> [password <psk>]) — see _check_nmcli; free
    #             args may not start with '-' (no option injection).
    'iw', 'netplan', 'nmcli',
    # v10.1.0 Leg 6c "use this network now": switch to a SAVED network via the
    # supplicant without re-entering the password. Gated to the read + the two
    # scoped switch verbs only — see _check_wpa_cli.
    'wpa_cli',
}

# Package-manager subcommands the console legitimately uses. Anything else (and
# the `-o`/`--setopt` hook-command vector) is denied.
PKGMGR_SUBCMDS = {
    'install', 'remove', 'purge', 'reinstall', 'autoremove', 'erase',
    # ops #1924: `dnf downgrade -y <older takserver .rpm>` is the RHEL 5.9 Roll back
    # (_tak59_install_older_package). Same class as `install`: it is also in
    # _PKG_INSTALL_SUBS, so a local .rpm is staged and signature-checked as root and a
    # URL must be on the allow-list. Without it an enforcing broker refuses Roll back.
    'downgrade',
    'update', 'upgrade', 'makecache', 'clean', 'list', 'info', 'check-update',
    'module', 'group', 'mark',
    # `dnf copr enable @caddy/caddy` — enables a COPR repo (RHEL caddy install
    # path). Repo-metadata management; the eventual package install (which runs
    # post-install scripts) is already gated by the `install` subcommand. The
    # `-o/--setopt` hook-command vector is still blocked below regardless.
    'copr',
    # `dnf config-manager --add-repo <url>` — the RHEL analogue of the allowed
    # /etc/apt/ repo-file writes (v10.1.5 WS2: non-root Docker Engine install).
    # Same class as `copr`: repo-metadata only; install stays separately gated
    # and `-o/--setopt` hook vectors stay blocked.
    'config-manager',
    # `dnf config-manager --set-enabled crb/powertools` — enables the CRB/
    # PowerTools repo (RHEL deps live there). Repo enable/disable only; same
    # bucket as copr. The dangerous `--add-repo <url>` still installs a repo def
    # but cannot run code until an install (gated). -o/--setopt stays blocked.
    'config-manager',
    # ops #168: `dnf -C updateinfo list --security` — which pending/installed
    # packages carry a security advisory, for the Guard Dog update email. A
    # metadata QUERY (no transaction, no scriptlets); same bucket as check-update.
    'updateinfo',
}

# Never executable through the broker — escalation primitives (defence in depth;
# anything not in EXEC_ALLOW is already denied).
EXEC_DENY = {
    'sh', 'bash', 'dash', 'zsh', 'ksh', 'csh', 'tcsh',     # arbitrary shell
    'su', 'sudo', 'pkexec', 'runuser', 'setpriv',          # privilege pivots
    'env', 'nohup', 'nice', 'timeout', 'xargs',            # exec wrappers
    # NB: `find` moved to EXEC_ALLOW (v10.0.8) but is gated read-only by
    # _check_find — its -exec/-delete/-fprint* actions (the reason it lived here)
    # stay denied, so it is NOT a blanket allow.
    'perl', 'python', 'python3', 'ruby', 'awk', 'gawk',    # interpreters
    'sed', 'dd', 'psql', 'openssl',                        # arbitrary write/exec
    'setsebool', 'setcap',                                 # confinement / caps
    # NB: `semodule` is now ALLOWED but tightly gated (_check_semodule: -l, and
    # -r only for TAK's own policy modules) — it is NOT a blanket allow.
    'visudo', 'passwd', 'chpasswd', 'useradd', 'usermod', 'groupadd',
}

# systemctl verbs allowed. DENY: link/edit/set-property/set-environment/
# import-environment/switch-root — each can run arbitrary root code or point a
# unit at console-controlled content outside /etc/systemd/system.
SYSTEMCTL_VERBS = {
    'start', 'stop', 'restart', 'reload', 'try-restart', 'reload-or-restart',
    'enable', 'disable', 'mask', 'unmask', 'is-active', 'is-enabled',
    'is-failed', 'status', 'show', 'cat', 'daemon-reload', 'reset-failed',
    'list-units', 'list-timers', 'list-unit-files', 'kill',
    'show-environment',        # read-only dump of the manager env (ops #347: was the one WOULD-DENY)
    'reboot',                  # operator-gated reboot after a kernel patch
    'poweroff',                # operator-gated power-off — console Power Off button, password-confirmed
}

# Coreutils whose path arguments MUST live inside PATH_ALLOW (and not PATH_DENY).
PATH_CHECKED_BINS = {
    'tee', 'cat', 'cp', 'mv', 'rm', 'mkdir', 'rmdir', 'chmod', 'chown',
    'touch', 'ln',
}

# ops #3045 (found in infra-TAK PR 1369): /opt/tak/ used to be ONE allowed prefix. Root would
# then copy any file over a script or jar the broker runs as `tak` (certs/makeCert.sh,
# federation-hub/jars/federation-hub-manager.jar) or as root (db-utils/*.sh). `tak` can read
# CoreConfig.xml (database and keystore passwords). Now only the names the console really writes
# are listed (static scan of app.py, ops #3045). Everything else in the folder stays readable
# through the `read` op and `cat` (PATH_ALLOW_READONLY) and cannot be written.
#
# Data prefixes: nothing in them is run by the broker or by TAK Server.
_OPT_TAK_PREFIXES = (
    '/opt/tak/certs/files/',            # keystores, PEM, p12: the console's own cert output
    '/opt/tak/certs/.le-keep/',         # the 8446 Let's Encrypt keystore parked during a cert rotation
    '/opt/tak/snapshots/',              # config snapshots (snapshot/rollback)
    '/opt/tak/conf/plugins/',           # TAK Server plugin YAML
    '/opt/tak/lib/',                    # plugin jars TAK Server loads (RESIDUAL: pending W2 part 3)
    '/opt/tak/federation-hub/configs/',
    '/opt/tak/federation-hub/policies/',
    '/opt/tak/federation-hub/certs/files/',
    '/opt/tak/federation-hub/logs/',
)
# Exact names. `/opt/tak` and `/opt/tak/certs` are folders: they are here so the uninstall can
# `rm -rf` / `ln -sfn` /opt/tak and the console can `mkdir -p` / `chown -R` certs. A copy INTO
# them is refused (_opt_tak_dir_landing): the tool would put the file at <dir>/<its own name>.
_OPT_TAK_EXACT = (
    '/opt/tak',
    '/opt/tak/certs',
    '/opt/tak/CoreConfig.xml',
    '/opt/tak/CoreConfig.xml.infratak-prev',
    '/opt/tak/CoreConfig.xml.bak-le',
    '/opt/tak/CoreConfig.xml.pre-ldap.bak',
    '/opt/tak/CoreConfig.xml.bak-simulator',
    '/opt/tak/CoreConfig.xml.backup',
    '/opt/tak/CoreConfig.example.xml',
    '/opt/tak/UserAuthenticationFile.xml',
    '/opt/tak/nodered-ctx-backup.json',
    '/opt/tak/setenv.sh',                       # RESIDUAL: sourced by tak (pending W2 part 3)
    '/opt/tak/certs/config.cfg',
    '/opt/tak/certs/keycloak.der',
    '/opt/tak/certs/cert-metadata.sh',          # RESIDUAL: sourced by makeCert.sh (pending W2 part 3)
    '/opt/tak/certs/cert-metadata.sh.original',
    '/opt/tak/federation-hub/certs/cert-metadata.sh',   # RESIDUAL, same
    '/opt/tak/config/takserver-config',         # rmdir of an empty placeholder dir (postinst recovery)
)
# The one legacy script an old systemd unit may still run as root: remove only, never write.
_OPT_TAK_RM_ONLY = ('/opt/tak/renew-letsencrypt.sh',)

# Privileged path prefixes the console is allowed to read/write (directly via
# the write/read ops, and as targets of the path-checked coreutils above).
PATH_ALLOW = (
    '/var/lib/infratak-backups/',   # v10.3.0 W12 full-stack backups — root-owned 0700,
                                    # config copies land here; DB dumps via stack_pg_dump
    '/etc/systemd/system/',
    '/etc/fail2ban/',
    '/etc/caddy/',
    '/etc/postfix/',
    '/etc/docker/',
    '/etc/firewalld/',
    '/etc/ufw/',
    '/etc/sysctl.d/',
    '/etc/security/',
    '/etc/ssh/',
    '/etc/letsencrypt/',
    '/etc/apt/',                 # apt repo files (sources.list.d) — adding a repo,
                                 # the apt analogue of the allowed dnf copr/config-manager
    '/usr/share/keyrings/',      # apt repo signing keys (gpg --dearmor dest)
    '/etc/debsig/',              # debsig policy dir — TAK .deb signature verification
    '/usr/share/debsig/',        # debsig keyring dir (same)
    '/etc/netplan/',             # v10.1.0 Leg 6 WiFi Join: cat/cp/install of the
                                 # netplan YAML (additive AP add, validate-before-apply).
                                 # Root-owned dir; console cannot symlink-plant here.
    *_OPT_TAK_PREFIXES,         # ops #3045: names under /opt/tak, NOT the whole folder
    # PostgreSQL cluster data directories, both families. The console ALREADY
    # creates, upgrades, dumps and destroys these as root through this broker —
    # initdb, pg_upgrade, pg_dump and the uninstall's DROP DATABASE all go through
    # here — so this grants no destructive power it does not already have. What it
    # fixes is the console being able to build a cluster but not clean up its own
    # FAILED attempt: a 5.8 migration that aborts part-way leaves
    # /var/lib/pgsql/<new>/data behind, every retry then dies on "New cluster
    # database cot is not empty", and the recovery the console prints ("run Update
    # again") can never succeed. On a born-non-root box the operator has no shell
    # route either, so the box is stuck with no way out through the product.
    # Measured on nuc, 2026-09-21. Same dead end exists on Debian; it was simply
    # never hit there because that migration did not fail.
    '/var/lib/pgsql/',
    '/var/lib/postgresql/',
    '/opt/tak-guarddog/',
    TAK_BUNDLE_DIR + '/',        # console-owned TAK docker bundle (ln source for /opt/tak)
    '/usr/local/etc/',
    '/var/lib/cesium-tiles/',   # RHEL cesium tiles dir (chmod 755 by the console)
    '/var/lib/takguard/',       # Guard Dog state dir (mkdir/chmod by the console)
    # v10.3.0 W4: OS-upgrade job state (status file, baseline.json, pre/ snapshot).
    # Root-owned; the console mkdirs it, writes the baseline + seeds the status,
    # and reads the status back after each console restart/reboot.
    '/var/lib/infratak-os-upgrade/',
    # ops #2727: Node-RED saved-password restore job state (one root-only copy of
    # flows_cred.json, written by the console just before a rollback restart).
    '/var/lib/infratak-nodered-cred-restore/',
    '/opt/mediamtx-webeditor/',  # MediaMTX web-editor module dir (owned by the mediamtx account, ops #643)
    '/opt/mediamtx-webeditor-pylib/',  # its Python packages: console-owned, read-only to the editor (ops #643)
    '/opt/meshrelay/',          # ops #973: MeshRelay binary + web files, root-owned, read-only to `ptt`
    '/var/lib/meshrelay/',      # ops #973: MeshRelay data (config, users, recordings), owned by `ptt`
    '/var/log/',                # log files (touch /var/log/fail2ban.log, etc.)
    # v10.0.8 harvest additions (PLAN-v10.0.8 §A):
    '/var/lib/takwerx-console/',  # console state dir (mkdir/chown at startup)
    '/var/lib/caddy/',            # Caddy data dir: LE cert reads (cert sync into TAK)
                                  # + the custom-cert caddy-readable copy writes.
                                  # root/caddy-owned — lexical match is safe.
    # NOTE: /usr/local/bin/ and /usr/sbin/ are deliberately NOT prefix-allowed —
    # they are on root's PATH, so a write there is an escalation primitive. The
    # one legit exception (the ufw->firewalld shim) is the EXACT path below.
) + ROOT_MODULE_DIRS + HOME_MODULE_DIRS   # module dirs, both roots (v10.0.8 §A)

# READ-ONLY prefixes: the broker `read` op only — NEVER writes or the
# path-checked coreutils. v10.0.8: the split Server One re-home
# (_startup_ensure_server_one_ssh_key) reads a ROOT-era SSH key under /root/.ssh
# via _read_priv and copies it into the console home (Server One already trusts
# that key — it is the console's own operational credential). A WRITE grant here
# would let the console plant /root/.ssh/authorized_keys (root login) — that
# stays denied.
PATH_ALLOW_READONLY = (
    '/root/.ssh/',
    '/opt/tak/',      # ops #3045: read op and `cat` only; was in PATH_ALLOW (write) before
    # ops #645 W2: read only. Root shell scripts `. /etc/os-release`, and the file
    # links to /usr/lib/os-release, so a write was a root-exec primitive. The
    # console only ever reads it (fleet audit logs + code scan).
    '/etc/os-release',
)

# Exact privileged paths that are read/written but aren't directories.
PATH_ALLOW_EXACT = (
    '/etc/fstab',
    '/etc/sysctl.conf',        # vm.overcommit_memory persistence (Redis BGSAVE fix)
    '/etc/modprobe.d/99-infra-tak-hardened.conf',   # ops #1103 W8, #2412: ten `install NAME COMMAND`
                                                    # lines and nothing else (_check_modprobe_write)
    '/etc/docker/daemon.json',
    '/swapfile',
    '/etc/mongod.conf',         # ops #2636: Federation Hub's MongoDB (auth on/off); exact path only,
                                # root:root 644, 4 KB cap, no link followed (_check_mongod_conf_write)
    '/usr/sbin/ufw',            # ufw->firewalld shim (RHEL); see _check_install
    # Module binaries installed via `install`/`mv` to a system bin dir. EXACT
    # paths only (NOT the /usr/bin or /usr/local/bin PREFIX, which stay denied as
    # root-PATH escalation surfaces). Same inherent power as a package that drops
    # the same binary — gated to these two known files.
    '/usr/bin/caddy',                  # official static Caddy (RHEL binary install)
    '/usr/local/bin/mediamtx',         # MediaMTX (no distro package)
    # Console-owned helper scripts run by systemd units the console ALSO writes
    # (so this grants no privilege beyond the unit it's paired with — same
    # inherent near-root as writing the unit itself). Exact paths only, NOT the
    # /usr/local/sbin prefix (which stays denied as a root-PATH escalation surface).
    '/usr/local/sbin/tak-console-restart.sh',   # daily console-restart timer
    '/etc/needrestart/restart.d/takwerx-console.service',  # ops #2079: needrestart gate script (run by
    '/etc/needrestart/restart.d/takwerx-broker.service',   # needrestart as root in place of `systemctl restart`)
    '/usr/local/sbin/infratak-f2b-notify',       # fail2ban off-box notify hook
    '/usr/local/sbin/infratak-f2b-watch',        # ops #1406: the same script, run by the watch timer
    '/usr/local/sbin/takserver-renew-letsencrypt.sh',  # ops #633: daily LE renewal
                                                 # (takserver-cert-renewal.service); moved
                                                 # here from /opt/tak
    '/var/lib/infratak-kernel-patch.sh',         # kernel-patch job script (written by
                                                 # the console, run by the gated systemd-run)
    '/var/lib/infratak-os-upgrade.sh',           # v10.3.0 W4: OS-upgrade job script (same
                                                 # pairing — written by the console, run only
                                                 # by the third gated systemd-run shape)
    '/var/lib/infratak-nodered-cred-restore.sh', # ops #2727: Node-RED cred-restore job script
                                                 # (same pairing — only the fourth gated
                                                 # systemd-run shape runs it)
    '/etc/default/takserver',                    # TAK Server JVM heap (snapshot/restore + deploy)
    # Relay tunnel config (Connectivity → Connect a Relay). _CONN_WG_IF is the
    # fleet constant 'wg0', so this is one fixed file — NOT the /etc/wireguard/
    # prefix, which would let the console plant configs for arbitrary interfaces.
    # Inherent power: wg-quick(8) runs a config's PostUp/PostDown as root, so this
    # is a root-exec primitive — but no broader than `systemctl start` of a unit
    # the console already writes into /etc/systemd/system/ (see the note at the
    # top of EXEC_ALLOW). Granted deliberately: without it the relay setup dies at
    # `install ... /etc/wireguard/wg0.conf` on every born-non-root box (issue #58).
    '/etc/wireguard/wg0.conf',
) + _OPT_TAK_EXACT

# NEVER, even inside an allowed prefix — the escalation / credential surface and
# the broker's own trust anchors. A least-privilege console must not be able to
# rewrite these.
PATH_DENY_EXACT = {
    '/etc/sudoers',
    '/etc/shadow', '/etc/gshadow', '/etc/passwd', '/etc/group',
    BROKER_UNIT,                         # console may NOT rewrite the broker unit
    NOSUID_UNIT,                         # ...nor the nosuid boot unit (ops #645 W2.5)
    SELF_PATH,                           # ...nor the broker code
    SOCKET_PATH,
}
PATH_DENY_PREFIX = (
    # STILL DENIED, and deliberately so. v10.1.53 added a TAK Portal sudoers
    # grant — as the fixed-shape `takportal_sudoers` op whose content the BROKER
    # composes (see _takportal_sudoers_text), NOT by relaxing this line. The
    # generic write path must never be able to mint a sudoers rule of the
    # console's own choosing; that would make the console user root outright.
    '/etc/sudoers.d/',                   # no minting new sudoers rules
    # v10.0.8: the broker unit itself is deny-listed (trust anchor), but a
    # systemd DROP-IN under its .d/ dir would override ExecStart/Environment
    # just the same (incl. the ENFORCE flag) — deny the whole drop-in dir.
    BROKER_UNIT + '.d/',
    NOSUID_UNIT + '.d/',                 # ops #645 W2.5: same for the nosuid unit
    # ops #645 W0: write-then-root-runs paths under allowlisted prefixes that the
    # console never writes through the broker (static scan + test6/test12 audit
    # logs): apt hook config (DPkg::Pre-Invoke runs on the next apt), certbot
    # renewal hooks, and the broker's own audit log (tamper / forged clean window).
    '/etc/apt/apt.conf.d/',
    '/etc/letsencrypt/renewal-hooks/',
    AUDIT_LOG,                           # audit.log and its rotations audit.log.N
    # W0 part 2: broker state (ENFORCE state, dump key) and the verified-package
    # staging dir (a file root installs after its signature check).
    '/var/lib/takwerx-broker/',
    # W1: the root-owned broker code and its config (console_dir).
    ROOT_CODE_DIR + '/',
    ROOT_CONF_DIR + '/',
) + tuple(d + '.git/' for d in ROOT_MODULE_DIRS)   # root-run git reads this config
PATH_DENY_EXACT |= {ROOT_CODE_DIR, ROOT_CONF_DIR, '/var/lib/takwerx-broker'}
# ops #1103 wave 2: the sshd drop-in the access_harden op writes (the console must not rewrite
# it after the check, or add a key to it) and the sudo log (sudo opens it as root: a link or a
# file the console planted there must not be followed).
PATH_DENY_EXACT |= {'/etc/ssh/sshd_config.d/99-infra-tak-hardened.conf', '/var/log/sudo.log',
                    '/etc/ssh/sshd_config.d/00-infra-tak-x11.conf',   # ops #2977: X11Forwarding on Rocky 9
                    '/etc/ssh/sshd_config.d/00-infra-tak-keys-only.conf',   # ops #2977: SSH keys only (opt-in)
                    '/etc/security/faillock.conf', '/etc/security/pwquality.conf.d/99-infra-tak.conf',   # ops #2977: lockout (opt-in)
                    '/usr/share/pam-configs/infra-tak-faillock-pre', '/usr/share/pam-configs/infra-tak-faillock',
                    '/etc/cron.allow', '/etc/at.allow'}   # wave 3: who may use crontab and at

# ops #645 W0: single files root executes or sources (same reason as above).
PATH_DENY_EXACT |= {
    '/opt/tak/apply-selinux.sh',         # run as root by the gated `bash` shape
    '/opt/tak/takserver-policy.te',      # its input (ops #2612: both are digest-checked)
    '/etc/apt/apt.conf',
    '/etc/security/namespace.init',      # pam_namespace runs it as root at login
    '/etc/ufw/before.init',              # ufw runs these as root on start/stop
    '/etc/ufw/after.init',
} | {d + '.git' for d in ROOT_MODULE_DIRS}


class Denied(Exception):
    pass


def _abs(path):
    """Lexically normalise an absolute path and reject traversal.

    We match the allowlist on the LEXICAL path, NOT realpath: the allowlisted
    dirs (/etc/*, /opt/tak*, ...) are root-owned, so a non-root console cannot
    plant an escaping symlink inside them — and some allowed roots are legit
    symlinks themselves (e.g. /opt/tak -> the versioned TAK dir), which realpath
    would wrongly push outside the allowlist. Reject '..' so no lexical escape."""
    if not path or not isinstance(path, str):
        raise Denied('empty/invalid path')
    if '\x00' in path:
        raise Denied('NUL in path')
    p = os.path.normpath(path)
    if not p.startswith('/'):
        raise Denied('path not absolute')
    if '..' in p.split('/'):
        raise Denied('path traversal')
    return p


def _within_realpath(path, root):
    """True if `path` RESOLVES (symlinks followed) to within `root`. Used to
    harden the one console-WRITABLE allowlist prefix (TAK_BUNDLE_DIR): every other
    allowlisted dir is root-owned, so `_abs`'s lexical match is safe (the console
    can't plant an escaping symlink in a root-owned dir). The bundle dir is
    takwerx-owned, so a lexical match alone would let the console `ln -s /etc
    bundle/x` then write/mount `bundle/x` to escape. realpath-containment closes
    that. (Resolving realpath here is safe BECAUSE the bundle is console-owned —
    the reason `_abs` avoids realpath, root-owned legit symlinks like /opt/tak,
    does not apply to this prefix.)"""
    try:
        # If the console-owned ROOT itself has been replaced with a symlink
        # (~/netbird -> /etc), realpath(root) == realpath(path) for an escaping
        # path and the containment compare below would pass — reject that first.
        if os.path.islink(root):
            return False
        rr = os.path.realpath(root)
        rp = os.path.realpath(path)
    except OSError:
        return False
    return rp == rr or rp.startswith(rr + '/')


# Prefixes the CONSOLE USER can write to directly (its own home) — a lexical
# allowlist match is not enough there, because the console could plant a symlink
# (dir/x -> /etc) and have the broker follow it out. These require realpath
# containment; every other allowlisted prefix is root-owned, so the cheaper
# lexical match in _abs stays safe.
# The full-stack backup root (v10.3.0 W12) is root-owned, but it is on the write
# allowlist and the console can `ln -s` inside it — so it gets realpath containment
# too, or a planted link would turn a root cp/write into the backup tree into a
# write anywhere.
# ops #643: the same goes for the MediaMTX account's dirs. MediaMTX and its
# internet-facing editor own the editor dir and can write MediaMTX's config dir
# (the editor saves with `sed -i`, which needs dir write), so a root write or read
# there must not follow a link they planted.
_MEDIAMTX_OWNED_PREFIXES = ('/opt/mediamtx-webeditor/', '/usr/local/etc/')
# ops #973: the `ptt` account owns /var/lib/meshrelay/ and can plant a link in it, so a
# root write or read there gets the same real-path check. /opt/meshrelay/ stays root-owned.
_MESHRELAY_OWNED_PREFIXES = ('/var/lib/meshrelay/',)
_CONSOLE_OWNED_PREFIXES = ((TAK_BUNDLE_DIR + '/',) + HOME_MODULE_DIRS
                           + ('/var/lib/infratak-backups/', '/opt/mediamtx-webeditor-pylib/')
                           + _MEDIAMTX_OWNED_PREFIXES + _MESHRELAY_OWNED_PREFIXES)


def _path_allowed(path, readonly=False):
    """True if `path` is within the privileged read/write allowlist and not in
    the deny set. Raises Denied with a reason otherwise. `readonly=True` (the
    broker `read` op) additionally admits the PATH_ALLOW_READONLY prefixes."""
    p = _abs(path)
    if p in PATH_DENY_EXACT:
        raise Denied(f'path is in deny-list: {p}')
    for d in PATH_DENY_PREFIX:
        if p.startswith(d):
            raise Denied(f'path is under deny-prefix {d}: {p}')
    if p in PATH_ALLOW_EXACT:
        return p
    if readonly:
        for a in PATH_ALLOW_READONLY:
            if p.startswith(a) or p == a.rstrip('/'):
                return p
    for a in PATH_ALLOW:
        # match a child of the dir, OR the allowlisted dir itself (no trailing /)
        if p.startswith(a) or p == a.rstrip('/'):
            # Console-writable prefixes (the bundle dir + home module dirs)
            # require realpath containment so a planted symlink can't escape.
            if a in _CONSOLE_OWNED_PREFIXES and not _within_realpath(p, a.rstrip('/')):
                raise Denied(f'symlink escape from console-owned dir: {p}')
            return p
    raise Denied(f'path not in allow-list: {p}')


# ---------------------------------------------------------------------------
# ops #645 W2: every writable destination has a class.
#   data       root never runs it and never reads it as config that runs commands
#   validated  root reads it as config that CAN run commands: the console may put
#              bytes there only through the `write` op, and a parser checks them
#   asset      root runs it (script or binary): content must come from the
#              verified tree (W1) or a pinned checksum, never from the console
# Every PATH_ALLOW / PATH_ALLOW_EXACT entry must be in PATH_CLASS (a test fails
# otherwise). W2 ships in parts: PATH_CLASS_PENDING lists entries whose rule is not
# enforced yet, with the part that brings it. Nothing may be added to it without a
# part number.
# ---------------------------------------------------------------------------
DEST_DATA, DEST_VALIDATED, DEST_ASSET = 'data', 'validated', 'asset'
PATH_CLASS = {
    '/var/lib/infratak-backups/': DEST_DATA,
    '/etc/systemd/system/': DEST_VALIDATED,      # enforced: _check_unit_write
    '/etc/fail2ban/': DEST_VALIDATED,
    '/etc/caddy/': DEST_DATA,                    # Caddy runs as `caddy`
    '/etc/postfix/': DEST_VALIDATED,
    '/etc/docker/': DEST_VALIDATED,
    '/etc/firewalld/': DEST_DATA,
    '/etc/ufw/': DEST_DATA,                      # before/after.init deny-listed (W0)
    '/etc/sysctl.d/': DEST_VALIDATED,
    '/etc/security/': DEST_VALIDATED,
    '/etc/ssh/': DEST_VALIDATED,
    '/etc/letsencrypt/': DEST_VALIDATED,
    '/etc/apt/': DEST_VALIDATED,
    '/usr/share/keyrings/': DEST_VALIDATED,      # which repos root trusts
    '/etc/debsig/': DEST_ASSET,
    '/usr/share/debsig/': DEST_ASSET,
    '/etc/netplan/': DEST_DATA,
    '/var/lib/pgsql/': DEST_DATA,                # postgres user, not root
    '/var/lib/postgresql/': DEST_DATA,
    '/opt/tak-guarddog/': DEST_ASSET,
    TAK_BUNDLE_DIR + '/': DEST_DATA,
    '/usr/local/etc/': DEST_DATA,                # MediaMTX config, runs as the console user
    '/var/lib/cesium-tiles/': DEST_DATA,
    '/var/lib/takguard/': DEST_VALIDATED,        # Guard Dog state root scripts read
    '/var/lib/infratak-os-upgrade/': DEST_VALIDATED,
    '/var/lib/infratak-nodered-cred-restore/': DEST_VALIDATED,
    '/opt/mediamtx-webeditor/': DEST_DATA,      # runs as the console user
    '/opt/mediamtx-webeditor-pylib/': DEST_DATA, # editor's Python packages: run by the mediamtx account, never by root
    '/opt/meshrelay/': DEST_DATA,                # ops #973: run by the `ptt` account, never by root
    '/var/lib/meshrelay/': DEST_DATA,            # ops #973: `ptt`'s data
    '/var/log/': DEST_DATA,                      # broker audit log deny-listed (W0)
    '/var/lib/takwerx-console/': DEST_DATA,
    '/var/lib/caddy/': DEST_DATA,
    # exact files
    '/etc/fstab': DEST_VALIDATED,
    '/etc/sysctl.conf': DEST_VALIDATED,
    '/etc/docker/daemon.json': DEST_VALIDATED,
    '/swapfile': DEST_DATA,
    '/etc/mongod.conf': DEST_DATA,               # ops #2636: mongod runs as `mongodb`, root never reads it
    '/usr/sbin/ufw': DEST_ASSET,
    '/usr/bin/caddy': DEST_ASSET,
    '/usr/local/bin/mediamtx': DEST_ASSET,
    '/usr/local/sbin/tak-console-restart.sh': DEST_ASSET,
    '/etc/needrestart/restart.d/takwerx-console.service': DEST_ASSET,
    '/etc/needrestart/restart.d/takwerx-broker.service': DEST_ASSET,
    '/usr/local/sbin/infratak-f2b-notify': DEST_ASSET,
    '/usr/local/sbin/infratak-f2b-watch': DEST_ASSET,
    '/usr/local/sbin/takserver-renew-letsencrypt.sh': DEST_ASSET,
    '/var/lib/infratak-kernel-patch.sh': DEST_ASSET,
    '/var/lib/infratak-os-upgrade.sh': DEST_ASSET,
    '/var/lib/infratak-nodered-cred-restore.sh': DEST_ASSET,
    '/etc/default/takserver': DEST_VALIDATED,
    '/etc/wireguard/wg0.conf': DEST_VALIDATED,
    '/etc/modprobe.d/99-infra-tak-hardened.conf': DEST_VALIDATED,   # enforced: _check_modprobe_write
}
PATH_CLASS.update({d: DEST_DATA for d in ROOT_MODULE_DIRS + HOME_MODULE_DIRS})   # until W3
# ops #3045: the names under /opt/tak (the folder itself is no longer one entry). TAK runs as `tak`.
PATH_CLASS.update({d: DEST_DATA for d in _OPT_TAK_PREFIXES + _OPT_TAK_EXACT})
# Classed, but the class rule is not enforced yet: W2 part 2 = verified assets
# (Guard Dog and the other root scripts rendered by root from the W1 tree), part 3 =
# content parsers for the other validated config files.
PATH_CLASS_PENDING = {
    '/etc/fail2ban/': 'W2 part 3', '/etc/postfix/': 'W2 part 3', '/etc/docker/': 'W2 part 3',
    '/etc/sysctl.d/': 'W2 part 3', '/etc/security/': 'W2 part 3', '/etc/ssh/': 'W2 part 3',
    '/etc/letsencrypt/': 'W2 part 3', '/etc/apt/': 'W2 part 3',
    '/usr/share/keyrings/': 'W2 part 3', '/var/lib/takguard/': 'W2 part 3',
    '/var/lib/infratak-os-upgrade/': 'W2 part 3', '/etc/fstab': 'W2 part 3',
    '/var/lib/infratak-nodered-cred-restore/': 'W2 part 3',
    '/etc/sysctl.conf': 'W2 part 3', '/etc/docker/daemon.json': 'W2 part 3',
    '/etc/default/takserver': 'W2 part 3', '/etc/wireguard/wg0.conf': 'W2 part 3',
    # ops #3045: the plugin jars are still written by the console AND run by `tak`. No exact
    # file list can close them: ops #3048 (a trust check before `runuser -u tak`).
    # setenv.sh and the cert-metadata.sh files left this list in ops #3049: the broker now
    # checks their text in `write` (_check_opt_tak_script_write).
    '/opt/tak/lib/': 'W2 part 3',
    '/etc/debsig/': 'W2 part 2', '/usr/share/debsig/': 'W2 part 2',
    # every script comes from the repo (gd_render, _gd_path_locked; the last inline
    # ones moved in W2 part 2b); the state files are W2 part 3
    '/opt/tak-guarddog/': 'W2 part 2b', '/usr/sbin/ufw': 'W2 part 2',
    '/usr/bin/caddy': 'W2 part 2', '/usr/local/bin/mediamtx': 'W2 part 2',
    '/usr/local/sbin/tak-console-restart.sh': 'W2 part 2',
    '/etc/needrestart/restart.d/takwerx-console.service': 'W2 part 2',
    '/etc/needrestart/restart.d/takwerx-broker.service': 'W2 part 2',
    '/usr/local/sbin/infratak-f2b-notify': 'W2 part 2',
    '/usr/local/sbin/infratak-f2b-watch': 'W2 part 2',
    '/usr/local/sbin/takserver-renew-letsencrypt.sh': 'W2 part 2',
    '/var/lib/infratak-kernel-patch.sh': 'W2 part 2',
    '/var/lib/infratak-os-upgrade.sh': 'W2 part 2',
    '/var/lib/infratak-nodered-cred-restore.sh': 'W2 part 2',
}


def _dest_class(path):
    """PATH_CLASS of a normalised path: the exact entry, else the longest prefix
    (also for the prefix dir itself). None when the path is in no class."""
    if path in PATH_CLASS:
        return PATH_CLASS[path]
    best = None
    for a, cls in PATH_CLASS.items():
        if a.endswith('/') and (path.startswith(a) or path == a.rstrip('/')):
            if best is None or len(a) > len(best[0]):
                best = (a, cls)
    return best[1] if best else None


def _root_runs(path):
    """True for a validated or asset destination: root runs it or reads it as
    config that can run commands."""
    return _dest_class(path) in (DEST_VALIDATED, DEST_ASSET)


UNIT_DIR = '/etc/systemd/system'


def _in_unit_dir(path):
    return path == UNIT_DIR or path.startswith(UNIT_DIR + '/')


# Unit files the console writes (the generated check in
# tests/test_broker_unit_writes_ops645.py keeps this equal to app.py). Anything else
# under /etc/systemd/system is refused: a new unit name was a root service of the
# console's own choosing.
UNIT_FILES = frozenset({
    'authentik-log-forwarder.service', 'docker-stagger.service',
    'mediamtx.service', 'mediamtx-webeditor.service',
    'mediamtx-cert-sync.service', 'mediamtx-cert-sync.timer',
    'tak-health.service', 'tak-metrics-collector.service', 'tak-post-start.service',
    'takauthentiktasklogpurge.service', 'takauthentiktasklogpurge.timer',
    'takautovacuum.service', 'takautovacuum.timer',
    'takbuildcachereclaim.service', 'takbuildcachereclaim.timer',
    'takclientgate.service', 'takclientgate.timer', 'takclientgatesweep.service',
    'takconsolerestart.service', 'takconsolerestart.timer',
    'takdbrepack.service', 'takdbrepack.timer',
    'takrestartwatch.service',
    'takretentionguard.service', 'takretentionguard.timer',
    'takserver-cert-renewal.service', 'takserver-cert-renewal.timer',
    'takswapreclaim.service', 'takswapreclaim.timer',
    'takwerx-console.service',
    'takwerx-setup-ap.service', 'takwerxsetupapwatch.service', 'takwerxsetupapwatch.timer',
    # drop-ins
    'takserver.service.d/soft-start.conf', 'takserver.service.d/jvm-pin.conf',
    'caddy.service.d/10-takwerx-boot.conf', 'caddy.service.d/10-takwerx-acme-eab.conf',
    'caddy.service.d/20-takwerx-run.conf',      # ops #814: /run/caddy for Caddy's admin socket
    'mediamtx-webeditor.service.d/10-infratak-journal.conf',
    'mediamtx-webeditor.service.d/20-infratak-home.conf',
    'ptt-server.service',       # ops #973: MeshRelay PTT server, runs as its own `ptt` account
    'infratak-f2b-watch.service', 'infratak-f2b-watch.timer',   # ops #1406: Guard Dog login/fail2ban watch
})
_UNIT_FILE_RE = re.compile(r'^tak[a-z0-9]+guard\.(service|timer)$')   # Guard Dog watchers
# Users a non-root unit may run as, and the groups it may add. A unit running as
# another user (tak, postgres) would hand the console that account, and `tak` owns
# files root runs. ops #643: MediaMTX and its web editor run as their own account.
# ops #973: the MeshRelay PTT server runs as `ptt` (own account, no shell, not in the console group).
MESHRELAY_USER = 'ptt'
MESHRELAY_UNIT = 'ptt-server.service'
UNIT_USERS = frozenset({BROKER_USER, 'mediamtx', MESHRELAY_USER})
UNIT_GROUPS = frozenset({BROKER_USER, 'caddy', 'systemd-journal'})
# These must keep a non-root User= (the plan's rule). So their drop-ins are checked
# as non-root too; every other drop-in counts as root (it can't see its base User=).
UNIT_MUST_BE_NONROOT = frozenset({'takwerx-console.service', 'mediamtx.service',
                                  'mediamtx-webeditor.service', 'ptt-server.service'})
_UNIT_EXEC_KEYS = frozenset({'ExecStart', 'ExecStartPre', 'ExecStartPost', 'ExecCondition',
                             'ExecReload', 'ExecStop', 'ExecStopPost'})
# Keys allowed per section: what the fleet's units and app.py use. An allow-list,
# because many keys make PID 1 act as root for a non-root unit (StandardOutput=file:
# opens as root, BindPaths=, LoadCredential=, AmbientCapabilities=, PAMName=, Alias=).
_UNIT_KEYS = {
    'Unit': frozenset({
        'Description', 'Documentation', 'After', 'Before', 'Requires', 'Wants', 'BindsTo',
        'PartOf', 'Conflicts', 'StartLimitIntervalSec', 'StartLimitBurst',
        'ConditionPathExists', 'ConditionPathIsDirectory', 'ConditionFileIsExecutable',
        'ConditionFileNotEmpty', 'DefaultDependencies'}),
    'Service': _UNIT_EXEC_KEYS | frozenset({
        'Type', 'RemainAfterExit', 'Restart', 'RestartSec', 'TimeoutSec', 'TimeoutStartSec',
        'TimeoutStopSec', 'RuntimeMaxSec', 'StartLimitInterval', 'StartLimitIntervalSec',
        'StartLimitBurst', 'SuccessExitStatus', 'RestartPreventExitStatus',
        'User', 'Group', 'SupplementaryGroups', 'WorkingDirectory', 'Environment',
        'EnvironmentFile', 'StandardOutput', 'StandardError', 'SyslogIdentifier',
        'KillMode', 'KillSignal', 'SendSIGKILL', 'LimitNOFILE', 'LimitNPROC', 'Nice',
        'MemoryMax', 'MemoryHigh', 'CPUQuota', 'TasksMax', 'IOSchedulingClass',
        'IOSchedulingPriority', 'OOMScoreAdjust', 'NoNewPrivileges', 'PrivateTmp',
        'ProtectSystem', 'ProtectHome', 'ReadOnlyPaths', 'ReadWritePaths',
        'InaccessiblePaths', 'UMask', 'SELinuxContext',
        'RuntimeDirectory', 'RuntimeDirectoryMode'}),
    'Timer': frozenset({
        'OnCalendar', 'OnBootSec', 'OnStartupSec', 'OnActiveSec', 'OnUnitActiveSec',
        'OnUnitInactiveSec', 'Persistent', 'RandomizedDelaySec', 'AccuracySec', 'Unit'}),
    'Install': frozenset({'WantedBy', 'RequiredBy', 'Also'}),
}
_UNIT_SECTIONS = {'.service': ('Unit', 'Service', 'Install'),
                  '.timer': ('Unit', 'Timer', 'Install'),
                  '.conf': ('Unit', 'Service', 'Install')}       # service drop-ins
_UNIT_OUTPUTS = frozenset({'journal', 'null', 'inherit', 'journal+console', 'kmsg'})
_UNIT_SELINUX = 'system_u:system_r:unconfined_service_t:s0'
# ops #814: the only RuntimeDirectory= the console may ask for (Caddy's admin socket dir).
_UNIT_RUNTIME_DIR_FILE = 'caddy.service.d/20-takwerx-run.conf'
_UNIT_RUNTIME_DIR = 'caddy'
_UNIT_RUNTIME_DIR_MODES = frozenset({'0750', '0700'})
_UNIT_PATH_DIRS = ('/usr/local/sbin', '/usr/local/bin', '/usr/sbin', '/usr/bin', '/sbin', '/bin')
# env names that change what a root process loads or runs
_UNIT_ENV_DENY_RE = re.compile(
    r'^(LD_.*|BASH_ENV|ENV|BASHOPTS|SHELLOPTS|PS4|IFS|CDPATH|GLOBIGNORE|PYTHON(?!UNBUFFERED$).*'
    r'|PERL.*|RUBY.*|NODE_OPTIONS|NODE_PATH|GCONV_PATH|LOCPATH|NLSPATH|GIT_.*|HOSTALIASES'
    r'|RES_OPTIONS|LOCALDOMAIN|TMPDIR|JAVA_TOOL_OPTIONS|_JAVA_OPTIONS|JDK_JAVA_OPTIONS'
    r'|OPENSSL_CONF|OPENSSL_MODULES|SSL_CERT_.*|CURL_CA_BUNDLE|REQUESTS_CA_BUNDLE|HOME)$')
_UNIT_PY_FLAGS = frozenset({'-I', '-u', '-B', '-s', '-E'})
_UNIT_SHELLS = frozenset({'sh', 'bash', 'dash'})
# The two root units that run inline shell. Each has its own parser below; no other
# unit may use `bash -c`.
_AK_FORWARDER_SCRIPT = ('docker logs -f authentik-server-1 2>&1 | grep --line-buffered '
                        '-F invalid_login >> /var/log/authentik/auth.log')
_CONTAINER_RE = r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}'
_STAGGER_STEP_RES = (
    # GH #756: `timeout N` bounds a stop dockerd never answers (coreutils timeout, PATH as
    # every other step here). The bare form stays for units written before.
    re.compile(rf'(timeout [0-9]{{1,4}} )?docker stop( {_CONTAINER_RE})+ 2>/dev/null; true'),
    re.compile(r'echo "(Starting [A-Za-z ]{1,40}\.\.\.|All containers started|Boot order done)"'),
    # the `|| echo` keeps the chain going when a container is gone; the bare form stays
    re.compile(rf'docker start( {_CONTAINER_RE})+( \|\| echo "Not every [A-Za-z ]{{1,40}} container started")?'),
    re.compile(r'sleep [0-9]{1,3}'),
)
# TAK Portal: compose up from its module dir (compose itself is W3's job)
_STAGGER_TP_RE = re.compile(
    rf'\(\(cd (/[A-Za-z0-9_./-]+) && docker compose up -d\) \|\| docker start( {_CONTAINER_RE})+\)')


def _unit_name_ok(rel):
    return rel in UNIT_FILES or bool(_UNIT_FILE_RE.fullmatch(rel))


def _console_writable(path):
    """True when the console user can change `path` itself or through the broker
    (any data/validated destination, its home, the console repo, temp dirs)."""
    p = os.path.normpath(path)
    for d in ('/tmp/', '/var/tmp/', '/dev/shm/', '/home/', '/run/user/',
              CONSOLE_REPO_DIR + '/', _NONROOT_HOME + '/'):
        if p.startswith(d) or p == d.rstrip('/'):
            return True
    cls = _dest_class(p)
    return cls in (DEST_DATA, DEST_VALIDATED)


# ops #645 W2 (Security re-review): the checker must read the same lines systemd
# runs. Where the two readers could differ, the shape is refused, not modelled:
# - systemd drops a comment line inside a `\` continuation and keeps joining, so
#   `ExecStart=<asset> \` / `# c` / `RestartSec=5 ; +/tmp/x` is ONE Exec line to it.
# - a line ending in `\\` (escaped backslash), or `\` then spaces, is NOT a
#   continuation to systemd (it counts escapes, it does not strip first).
# - other readers split lines on CR, VT, FF, NEL, U+2028/2029; the console never
#   writes those, or any other control character but tab.
# - the console continues lines only in Exec*= (docker-stagger's inline script).
# https://www.freedesktop.org/software/systemd/man/latest/systemd.syntax.html
_UNIT_BAD_CHARS_RE = re.compile('[\x00-\x08\x0b-\x1f\x7f-\x9f\u2028\u2029\ufeff]')
_UNIT_WS = ' \t'                     # systemd WHITESPACE, less the line breaks


def _unit_lines(text):
    """[(section, key, value)] of a unit file. A `\\` continuation joins the next
    line with one space (as systemd does); every shape where systemd could read
    the lines differently is refused (see above)."""
    m = _UNIT_BAD_CHARS_RE.search(text)
    if m:
        raise Denied(f'unit: control or line-separator character {m.group(0)!r} not allowed')
    def _take(raw):
        s = raw.strip(_UNIT_WS)
        if s.endswith('\\') and not raw.endswith('\\'):
            raise Denied('unit: a backslash followed by spaces at the end of a line')
        if len(s) - len(s.rstrip('\\')) > 1:
            raise Denied('unit: a line ends in more than one backslash')
        return s

    raws = text.split('\n')
    out, section, i = [], None, 0
    while i < len(raws):
        s = raws[i].strip(_UNIT_WS)
        i += 1
        if not s or s[0] in '#;':
            if s.endswith('\\'):     # systemd >= 235 skips it; older ones continued it
                raise Denied('unit: a comment line ends in a backslash')
            continue
        parts = [_take(raws[i - 1])]
        while parts[-1].endswith('\\'):
            if i >= len(raws):
                raise Denied('unit: file ends in a line continuation')
            nxt = raws[i].strip(_UNIT_WS)
            if not nxt or nxt[0] in '#;':
                raise Denied('unit: a blank or comment line inside a line continuation')
            nxt = _take(raws[i])
            i += 1
            parts[-1] = parts[-1][:-1].rstrip(_UNIT_WS)
            parts.append(nxt)
        line = ' '.join(parts)
        if line.startswith('[') and line.endswith(']'):
            if len(parts) > 1:
                raise Denied('unit: line continuation in a section header')
            section = line[1:-1]
            continue
        if '=' not in line:
            raise Denied(f'unit: not a key=value line: {line[:60]}')
        k, v = line.split('=', 1)
        k, v = k.strip(_UNIT_WS), v.strip(_UNIT_WS)
        if len(parts) > 1 and k not in _UNIT_EXEC_KEYS:
            raise Denied(f'unit: line continuation in {k[:40]}= (only Exec lines may continue)')
        out.append((section, k, v))
    return out


def _unit_split(value, what):
    import shlex
    try:
        return shlex.split(value, posix=True)
    except ValueError:
        raise Denied(f'unit: cannot parse {what}')


def _unit_stagger_ok(script):
    for m in _STAGGER_TP_RE.finditer(script):
        if not any(m.group(1) == d.rstrip('/') for d in ROOT_MODULE_DIRS + HOME_MODULE_DIRS):
            raise Denied(f'unit: docker-stagger compose dir is not a module dir: {m.group(1)}')
    rest = _STAGGER_TP_RE.sub('docker start x', script)
    for step in rest.split('&&'):
        step = ' '.join(step.split())
        if not any(r.fullmatch(step) for r in _STAGGER_STEP_RES):
            raise Denied(f'unit: docker-stagger step not allowed: {step[:80]}')


# ops #645 W2 (Security re-review #2): a path root runs or reads from a unit is plain
# text, already normalised. systemd decodes C escapes (`\x2f`, `\057`), specifiers
# (`%T`, `%h`) and `$VAR`/`${VAR}` in Exec words; shlex and normpath do not, so
# `/opt/tak-guarddog/..\x2f..\x2ftmp/evil.sh` looked like an asset and ran /tmp/evil.sh.
# `\` and `%` are refused in every unit value (_check_unit_write); this charset also
# keeps `$`, quotes and `..` out of the words root runs.
_UNIT_PLAIN_PATH_RE = re.compile(r'/[A-Za-z0-9_./-]+')


def _unit_plain_path(path, what):
    if not _UNIT_PLAIN_PATH_RE.fullmatch(path) or os.path.normpath(path) != path:
        raise Denied(f'unit: {what} must be a plain, normalised absolute path: {path[:80]!r}')
    return path


def _unit_root_command_ok(toks, rel):
    """A command root runs from a unit: one of infra-TAK's own scripts (asset), the
    system python with safe flags on one, or the two parsed inline shells. The binary
    and the script word must be plain, normalised paths (no escapes, no `..`)."""
    binary = toks[0]
    if not binary.startswith('/'):
        raise Denied(f'unit: root command must be an absolute path: {binary[:80]}')
    p = _unit_plain_path(binary, 'root command')
    base = os.path.basename(p)
    if _unit_asset_ok(p):
        return
    if base in _UNIT_SHELLS and os.path.dirname(p) in ('/bin', '/usr/bin'):
        if len(toks) == 3 and toks[1] == '-c':
            if rel == 'authentik-log-forwarder.service' and toks[2] == _AK_FORWARDER_SCRIPT:
                return
            if rel == 'docker-stagger.service':
                return _unit_stagger_ok(toks[2])
            raise Denied(f'unit: inline shell is not allowed in {rel}')
        if len(toks) >= 2 and not toks[1].startswith('-') and _unit_asset_ok(
                _unit_plain_path(toks[1], 'root script')):
            return
        raise Denied(f'unit: root shell must run an infra-TAK script: {" ".join(toks)[:80]}')
    if re.fullmatch(r'python3(\.[0-9]+)?', base) and os.path.dirname(p) in ('/usr/bin', '/bin'):
        i = 1
        while i < len(toks) and toks[i] in _UNIT_PY_FLAGS:
            i += 1
        if i < len(toks) and toks[i].startswith('/') and _unit_asset_ok(
                _unit_plain_path(toks[i], 'root script')):
            return
        raise Denied(f'unit: root python must run an infra-TAK script: {" ".join(toks)[:80]}')
    raise Denied(f'unit: root may run only infra-TAK scripts, not {binary[:80]}')


# ops #645 W2 (Security review): systemd runs `ExecStartPre=/a.sh ; /tmp/evil.sh` as
# TWO commands; a lone `;` word separates them, and each one has its own prefixes
# (`; +/tmp/x` runs the second as root even in a non-root unit). An escaped `\;` or
# a quoted `";"` is a literal argument instead; the console never writes either, so
# both are refused rather than guessed at.
# https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html#Command%20lines
_UNIT_LITERAL_SEMI_RE = re.compile(r'\\;|(["\'])\s*;\s*\1')


def _unit_exec_commands(value, key):
    """[(prefixes, argv)] for every command in an Exec*= value."""
    if _UNIT_LITERAL_SEMI_RE.search(value):
        raise Denied(f'unit: {key}= has an escaped or quoted ";"')
    words = _unit_split(value, key)
    parts, cur = [], []
    for w in words:
        if w == ';':
            parts.append(cur)
            cur = []
        else:
            cur.append(w)
    parts.append(cur)
    out = []
    for toks in parts:
        if not toks:
            raise Denied(f'unit: empty command in {key}=')
        pre, first = '', toks[0]
        while first and first[0] in '-@:+!|':
            pre, first = pre + first[0], first[1:]
        if '|' in pre:
            raise Denied(f'unit: {key}=| (shell) not allowed')
        if not first:
            raise Denied(f'unit: empty command in {key}=')
        toks = [first] + toks[1:]
        if '@' in pre:
            toks = [toks[0]] + toks[2:]
        out.append((pre, toks))
    return out


def _unit_env_ok(value, root_ctx):
    if not root_ctx:
        return
    for a in _unit_split(value, 'Environment'):
        if '=' not in a:
            raise Denied(f'unit: bad Environment item: {a[:40]}')
        k, v = a.split('=', 1)
        if not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', k):
            raise Denied(f'unit: bad Environment name: {k[:40]!r}')
        if _UNIT_ENV_DENY_RE.fullmatch(k):
            raise Denied(f'unit: Environment {k} not allowed for a root process')
        if k == 'PATH':
            for d in v.split(':'):
                if not (d in _UNIT_PATH_DIRS or (d.startswith('/usr/lib/jvm/')
                                                 and '..' not in d.split('/'))):
                    raise Denied(f'unit: PATH entry not allowed for a root process: {d}')
            continue
        for t in re.findall(r'/[^\s:;,]*', v):
            if _console_writable(t):
                raise Denied(f'unit: Environment {k} points at a console-writable path')


def _check_unit_write(path, content, mode):
    """ops #645 W2: content check for a write under /etc/systemd/system. systemd runs
    every unit there as root, so the console may write only the units it owns, in a
    shape where root runs only infra-TAK's own scripts and a non-root unit cannot be
    turned into root."""
    rel = path[len(UNIT_DIR) + 1:] if path.startswith(UNIT_DIR + '/') else ''
    if not rel or not _unit_name_ok(rel):
        raise Denied(f'unit: not a unit file infra-TAK writes: {path}')
    if mode not in ('w', 'wb'):
        raise Denied('unit: append is not allowed; write the whole file')
    if len(content) > 65536 or b'\x00' in content:
        raise Denied('unit: file too big or has NUL bytes')
    try:
        text = content.decode('utf-8')
    except UnicodeDecodeError:
        raise Denied('unit: not UTF-8')
    dropin = '/' in rel
    ext = os.path.splitext(rel)[1]
    sections = _UNIT_SECTIONS.get(ext)
    if not sections:
        raise Denied(f'unit: type not allowed: {rel}')
    lines = _unit_lines(text)
    user = ''
    for sec, k, v in lines:
        # systemd decodes C escapes and %-specifiers in values; the checker does not.
        # The console writes neither (line-continuation backslashes are gone by now,
        # and its two inline shells use none), so refuse them all, in every key.
        if '\\' in v or '%' in v:
            raise Denied(f'unit: {k[:40]}= has a backslash escape or a % specifier')
        if sec not in sections:
            raise Denied(f'unit: section [{sec}] not allowed in {rel}')
        if k not in _UNIT_KEYS[sec]:
            raise Denied(f'unit: key {k}= not allowed in [{sec}]')
        if k == 'User':
            user = v
    base_unit = rel.split('/', 1)[0][:-2] if dropin else rel
    if dropin:
        # A drop-in can't see the base unit's User=: root, unless the base is one of
        # the units the broker keeps non-root.
        root_ctx = base_unit not in UNIT_MUST_BE_NONROOT
    else:
        root_ctx = user in ('', 'root', '0')
        if root_ctx and rel in UNIT_MUST_BE_NONROOT:
            raise Denied(f'unit: {rel} must keep a non-root User=')
        if not root_ctx and user not in UNIT_USERS:
            raise Denied(f'unit: User={user} not allowed')
        # ops #973 (Security, ops #980): `ptt` runs one unit and that unit runs as nobody else,
        # with no extra group. UNIT_USERS / UNIT_GROUPS are shared by every unit, so pin it here.
        if rel == MESHRELAY_UNIT and user != MESHRELAY_USER:
            raise Denied(f'unit: {rel} must run as User={MESHRELAY_USER}')
        if user == MESHRELAY_USER and rel != MESHRELAY_UNIT:
            raise Denied(f'unit: User={MESHRELAY_USER} is only for {MESHRELAY_UNIT}')
    for sec, k, v in lines:
        if k == 'User' and dropin:
            raise Denied('unit: a drop-in may not set User=')
        elif k in ('Group', 'SupplementaryGroups'):
            if rel == MESHRELAY_UNIT:
                raise Denied(f'unit: {rel} may not set {k}=')
            if dropin and k == 'Group':
                raise Denied('unit: a drop-in may not set Group=')
            for g in v.split():
                if g not in UNIT_GROUPS:
                    raise Denied(f'unit: {k}={g} not allowed')
        elif k in _UNIT_EXEC_KEYS:
            if not v:
                if not dropin:
                    raise Denied(f'unit: empty {k}=')
                continue                    # `ExecStart=` reset in a drop-in
            for pre, toks in _unit_exec_commands(v, k):
                if root_ctx or '+' in pre or '!' in pre:
                    _unit_root_command_ok(toks, rel)
        elif k == 'Environment':
            _unit_env_ok(v, root_ctx)
        elif k == 'EnvironmentFile':
            f = v[1:] if v.startswith('-') else v
            if root_ctx and (not f.startswith('/') or _console_writable(
                    _unit_plain_path(f, 'root EnvironmentFile'))):
                raise Denied('unit: root EnvironmentFile must not be console-writable')
        elif k in ('StandardOutput', 'StandardError'):
            if v not in _UNIT_OUTPUTS:
                raise Denied(f'unit: {k}={v} not allowed (PID 1 opens files as root)')
        elif k == 'SELinuxContext':
            if v != _UNIT_SELINUX:
                raise Denied(f'unit: SELinuxContext={v} not allowed')
        elif k == 'RuntimeDirectory':
            # ops #814: PID 1 creates /run/<value> and gives it to the unit's user. One
            # fixed directory, for Caddy's admin socket, in the one drop-in that needs it.
            if rel != _UNIT_RUNTIME_DIR_FILE or v != _UNIT_RUNTIME_DIR:
                raise Denied(f'unit: RuntimeDirectory= is only allowed as {_UNIT_RUNTIME_DIR} '
                             f'in {_UNIT_RUNTIME_DIR_FILE}')
        elif k == 'RuntimeDirectoryMode':
            if rel != _UNIT_RUNTIME_DIR_FILE or v not in _UNIT_RUNTIME_DIR_MODES:
                raise Denied(f'unit: RuntimeDirectoryMode={v} not allowed')
        elif k == 'Unit' and sec == 'Timer':
            if not _unit_name_ok(v):
                raise Denied(f'unit: timer Unit={v} is not an infra-TAK unit')
        elif k == 'Also':
            for n in v.split():
                if not _unit_name_ok(n):
                    raise Denied(f'unit: Also={n} is not an infra-TAK unit')
        elif k in ('WantedBy', 'RequiredBy'):
            for n in v.split():
                if not (n.endswith('.target') or _unit_name_ok(n)):
                    raise Denied(f'unit: {k}={n} not allowed')
        elif sec == 'Unit' and k in ('Requires', 'Wants', 'BindsTo', 'After', 'Before',
                                     'PartOf', 'Conflicts'):
            if 'debug-shell' in v:
                raise Denied('unit: debug-shell not allowed')


# ops #1103 W8: modprobe reads /etc/modprobe.d as root, and an `install NAME COMMAND` line
# RUNS the command as root the next time something loads NAME. So the console may write exactly
# one file there, and every line in it is either a comment or `install NAME COMMAND` for a
# module on this list (file systems and protocols nothing of ours uses), with the one command
# that module is listed with. Nothing else.
# ops #2412: `tls` (kernel TLS, CVE-2026-145930 "Dirty Wrap") joins with `/bin/false`, so that
# `modprobe tls` exits non-zero. The nine old modules keep `/bin/true`. A dict, not a pattern
# that takes either command for any module: a module can never get a command it is not listed with.
MODPROBE_HARDEN_PATH = '/etc/modprobe.d/99-infra-tak-hardened.conf'
MODPROBE_HARDEN_CMD = {
    'cramfs': '/bin/true', 'freevxfs': '/bin/true', 'hfs': '/bin/true', 'hfsplus': '/bin/true',
    'jffs2': '/bin/true', 'dccp': '/bin/true', 'sctp': '/bin/true', 'rds': '/bin/true',
    'tipc': '/bin/true', 'tls': '/bin/false'}
MODPROBE_HARDEN_MODULES = frozenset(MODPROBE_HARDEN_CMD)
_MODPROBE_HARDEN_LINE_RE = re.compile(r'^install ([a-z0-9_]+) (/bin/true|/bin/false)$')


def _check_modprobe_write(content):
    text = content.decode('utf-8', 'replace') if isinstance(content, (bytes, bytearray)) else str(content)
    if len(text) > 4096:
        raise Denied('modprobe: file too long')
    for ln in text.split('\n'):
        t = ln.strip()
        if not t or t.startswith('#'):
            continue
        m = _MODPROBE_HARDEN_LINE_RE.fullmatch(ln)
        if not m or MODPROBE_HARDEN_CMD.get(m.group(1)) != m.group(2):
            raise Denied('modprobe: only `install NAME COMMAND` as the hardening list has it: %r' % t[:60])


# ops #2636: Federation Hub's MongoDB. The console turns authorization on in /etc/mongod.conf
# (the vendor's mongod-noauth.conf / mongod-auth.conf, about 600 bytes). mongod runs as
# `mongodb` and no root unit reads this file, so it is data. Exact path: /etc/mongod*.*
# and /etc/mongodb/ stay denied. Whole-file write only, small, root:root 644, written by
# temp file + rename so a link at the name is replaced, never followed.
MONGOD_CONF_PATH = '/etc/mongod.conf'
MONGOD_CONF_MAX_BYTES = 4096


def _check_mongod_conf_write(req):
    if req.get('mode', 'w') not in ('w', 'wb'):
        raise Denied('mongod.conf: write (not append) only')
    content = base64.b64decode(req.get('content_b64') or '')
    if not content or len(content) > MONGOD_CONF_MAX_BYTES:
        raise Denied('mongod.conf: empty or longer than %d bytes' % MONGOD_CONF_MAX_BYTES)
    if b'\x00' in content:
        raise Denied('mongod.conf: NUL byte')


def _mongod_conf_write(content):
    """The broker runs as root: the new file is root:root 644 whatever the console asked."""
    if len(content) > MONGOD_CONF_MAX_BYTES:
        raise Denied('mongod.conf: longer than %d bytes' % MONGOD_CONF_MAX_BYTES)
    try:
        st = os.lstat(MONGOD_CONF_PATH)
    except FileNotFoundError:
        st = None
    if st is not None and (not stat.S_ISREG(st.st_mode) or st.st_nlink > 1):
        raise Denied('mongod.conf: not a plain file with one name; remove it by hand first')
    tmp = os.path.join(os.path.dirname(MONGOD_CONF_PATH), '.mongod.conf.tmp-%d-%s' % (os.getpid(), os.urandom(4).hex()))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        try:
            os.fchown(fd, 0, 0)
            os.fchmod(fd, 0o644)
            if st is not None:
                try:   # keep the SELinux label (Rocky), as _atomic_replace does
                    os.setxattr(tmp, 'security.selinux', os.getxattr(MONGOD_CONF_PATH, 'security.selinux'))
                except (OSError, AttributeError):
                    pass
            _write_all(fd, content)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.rename(tmp, MONGOD_CONF_PATH)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _write_perm(perm):
    """ops #3055: the file mode the console asks for on a `write`. None means no mode was
    given. Anything else must be a plain int from 0 to 0o7777 with no setuid and no setgid
    bit. The broker runs as root, so a new file is root-owned: 0o4755 on a program the
    console wrote is a root shell. A str, float, bool or negative value is refused too:
    int("2541") is 0o4755, and fchmod keeps only the low 12 bits, so 0o14755 is 0o4755.
    Returns the int (or None) for the caller to pass to fchmod."""
    if perm is None:
        return None
    if type(perm) is not int or not 0 <= perm <= 0o7777:
        raise Denied(f'write: perm must be an int from 0 to 0o7777: {perm!r}')
    if perm & 0o6000:
        raise Denied(f'write: setuid/setgid perm not allowed: {oct(perm)}')
    return perm


def _check_validated_write(req):
    """ops #645 W2: the `write` op into a validated destination whose parser is
    built. Others pass for now (PATH_CLASS_PENDING says which part brings them)."""
    p = _abs(req.get('path'))
    if p in _OPT_TAK_SCRIPTS:
        _check_opt_tak_script_write(p, req)     # ops #3049
    if p == MONGOD_CONF_PATH:
        _check_mongod_conf_write(req)
    if p == MODPROBE_HARDEN_PATH:
        if req.get('mode', 'w') not in ('w', 'wb'):
            raise Denied('modprobe: write (not append) only')
        _check_modprobe_write(base64.b64decode(req.get('content_b64') or ''))
    if _in_unit_dir(p):
        _check_unit_write(p, base64.b64decode(req.get('content_b64') or ''),
                          req.get('mode', 'w'))
    if _gd_path_locked(p):
        raise Denied(f'Guard Dog scripts are installed by root from its own copy of '
                     f'infra-TAK (gd_render), not written by the console: {p}')
    _check_tak_lib_file(p, 'write')                              # ops #3048
    perm = req.get('perm')
    if perm is not None and _tak_loaded(p) and _tak_native() and int(perm) & 0o7022:
        raise Denied(f'write: no special bits, not group/other-writable: {p}')


# ---------------------------------------------------------------------------
# ops #3045: what the console may still do below /opt/tak that the name lists
# (_OPT_TAK_PREFIXES, _OPT_TAK_EXACT) do not cover. Every case is one verb on one
# shape, and none can put console-chosen bytes into a script or jar that runs.
# ---------------------------------------------------------------------------
# A copy or move INTO these folders puts the file at <folder>/<its own name>, so
# `cp x /opt/tak/certs` would land certs/makeCert.sh without that name being checked.
_OPT_TAK_LANDING_DIRS = frozenset({'/opt/tak', '/opt/tak/certs'})

# The package postinst runs scripts the console may have to stand in for when the .deb left
# them out (_tak_upgrade_mitigate_takserver_postinst_config_sh in app.py). The console
# writes ONE fixed text, and only where no file is yet. Anything else there is refused.
_POSTINST_STUB = (b'#!/bin/sh\n# infra-TAK: placeholder until package files are restored '
                  b'\xe2\x80\x94 run: apt reinstall takserver .deb\nexit 0\n')


def _opt_tak_dir_landing(dst, verb):
    """Refuse a copy/move/link whose destination is a bare /opt/tak or /opt/tak/certs.
    `ln -sfn <bundle> /opt/tak` (container deploy) stays allowed while /opt/tak is a link
    or missing: `ln -n` then replaces it. A real folder would take the link inside."""
    p = os.path.normpath(dst)
    if p not in _OPT_TAK_LANDING_DIRS:
        return
    if verb == 'ln' and p == '/opt/tak' and not (os.path.isdir(p) and not os.path.islink(p)):
        return
    raise Denied(f'{verb}: a file may not land inside {p} (name it in full): {dst}')


def _opt_tak_real(p):
    """Where the normalised path `p` really is, written below /opt/tak again, or None
    when a link inside /opt/tak sends it somewhere else (ops #3055, Security's follow-up
    to PR 1378). /opt/tak is itself a link on a container install, so its real path is
    the base here, not the text '/opt/tak'."""
    try:
        root = os.path.realpath('/opt/tak')
        rp = os.path.realpath(p)
    except (OSError, ValueError):
        return None
    if rp == root:
        return '/opt/tak'
    if root != '/' and rp.startswith(root + '/'):
        return '/opt/tak' + rp[len(root):]
    return None


def _opt_tak_verb_exception(base, p):
    """True when the one verb `base` may touch the normalised path `p` below /opt/tak
    although the write list does not name it. Deny lists are checked again here."""
    if p in PATH_DENY_EXACT or any(p.startswith(d) for d in PATH_DENY_PREFIX):
        return False
    if base in ('cat', 'mkdir'):
        # cat only reads (as before ops #3045); mkdir makes a new folder, no file content.
        # A link below /opt/tak (certs/files/x -> /etc) must not take either one outside
        # it, so the real path has to stay below /opt/tak and pass the deny lists too.
        if not p.startswith('/opt/tak/'):
            return False
        real = _opt_tak_real(p)
        return (real is not None and real.startswith('/opt/tak/')
                and real not in PATH_DENY_EXACT
                and not any(real.startswith(d) for d in PATH_DENY_PREFIX))
    if base == 'rm':
        return p in _OPT_TAK_RM_ONLY                  # removing the legacy root-run script
    return False



# ---------------------------------------------------------------------------
# ops #3048: what runs as `tak` from /opt/tak. `tak` reads CoreConfig.xml (database
# and keystore passwords), so the console must not choose what runs as it.
# ---------------------------------------------------------------------------
_TAK_LIB = '/opt/tak/lib'
_TAK_SETENV = '/opt/tak/setenv.sh'
_TAK_PLUGIN_JAR_RE = re.compile(r'[A-Za-z0-9._-]+\.jar')


def _tak_cert_folder(argv):
    """The folder of the TAK cert script this argv runs as `tak`, else None."""
    if (os.path.basename(argv[0]) == 'runuser' and len(argv) > 4
            and argv[1:4] == ['-u', 'tak', '--'] and argv[4] in _TAK_CERT_SCRIPTS):
        return os.path.dirname(argv[4])
    return None


def _check_tak_cert_run(cmd, cwd):
    """A cert script reads cert-metadata.sh from its WORKING folder and config.cfg from
    its own, so the folder is fixed and each file must be as root or `tak` left it."""
    folder = os.path.dirname(cmd)
    if cwd is not None and cwd not in (folder, os.path.realpath(folder)):
        raise Denied(f'runuser: {os.path.basename(cmd)} runs from {folder} only')
    if not os.path.lexists(cmd):
        return                                  # nothing to run: runuser fails by itself
    for path in (cmd, folder + '/cert-metadata.sh', folder + '/config.cfg'):
        _check_tak_script_trusted(path, who='runuser', tak_group_ok=True)


def _tak_native():
    """False on a container install: /opt/tak is then a link into the console's own
    bundle, which the console writes without the broker."""
    return not os.path.islink('/opt/tak')


def _tak_views(p):
    return (os.path.normpath(p), os.path.realpath(p))


def _in_tak_lib(p):
    return any(v == _TAK_LIB or v.startswith(_TAK_LIB + '/') for v in _tak_views(p))


def _tak_loaded(p):
    """The folder, jars and script TAK Server loads."""
    return _in_tak_lib(p) or any(v in ('/opt/tak', _TAK_SETENV) for v in _tak_views(p))


def _tak_no_bulk_write(p):
    """docker and gpg write what the console chose, sometimes a whole folder: never
    into the TAK Server folder, certs/ or lib/."""
    return _in_tak_lib(p) or any(v in _OPT_TAK_LANDING_DIRS for v in _tak_views(p))


def _check_tak_lib_file(p, verb):
    """TAK Server loads every jar in lib/: the console puts one plugin jar directly in
    it, and nothing else."""
    if not (_in_tak_lib(p) and _tak_native()):
        return
    for v in _tak_views(p):
        if (os.path.dirname(v) != _TAK_LIB or os.path.isdir(v)
                or not _TAK_PLUGIN_JAR_RE.fullmatch(os.path.basename(v))):
            raise Denied(f'{verb}: only a plugin jar (<name>.jar) directly in {_TAK_LIB}: {p}')


def _owner_is_root_or_tak(spec):
    user, _, group = spec.partition(':') if ':' in spec else spec.partition('.')
    return all(name in ('', 'root', '0', 'tak') for name in (user, group))


def _check_tak_loaded_args(base, argv, paths, spec):
    """The coreutils on what TAK Server loads (native install): it stays root's or
    tak's, not writable by others, and no link or move changes what it is."""
    if not _tak_native():
        return
    for p in paths:
        if base == 'tee':
            _check_tak_lib_file(p, base)
        elif base in ('mv', 'ln') and (_in_tak_lib(p) or _TAK_SETENV in _tak_views(p)):
            raise Denied(f'{base}: not on a file TAK Server loads: {p}')
        elif base == 'touch' and _in_tak_lib(p):
            raise Denied(f'touch: not in {_TAK_LIB}: {p}')
        elif base == 'mkdir' and _tak_loaded(p):
            if _in_tak_lib(p) and p != _TAK_LIB:
                raise Denied(f'mkdir: no folders inside {_TAK_LIB}: {p}')
            if any(a.startswith(('-m', '--mode')) for a in argv[1:]):
                raise Denied(f'mkdir: no mode option on {p}')
        elif base == 'chown' and _tak_loaded(p) and not _owner_is_root_or_tak(spec or ''):
            raise Denied(f'chown: stays owned by root or tak: {p}')
        elif base == 'chmod' and _tak_loaded(p) and _mode_lets_go_write(spec):
            raise Denied(f'chmod: may not be group/other-writable: {p}')


def _check_tak_loaded_copy(argv, dst):
    """cp and install onto what TAK Server loads (native install)."""
    if not (_tak_loaded(dst) and _tak_native()):
        return
    base = os.path.basename(argv[0])
    if base == 'cp':
        for a in argv[1:]:
            if (a.startswith(('--preserve', '--recursive', '--archive', '--no-dereference'))
                    or (a.startswith('-') and not a.startswith('--') and set(a[1:]) & set('aprRPd'))):
                raise Denied(f'cp: option {a} not allowed onto {dst}')
    else:
        for i, a in enumerate(argv):
            mode = argv[i + 1] if a == '-m' else a[2:] if a.startswith('-m') else ''
            if mode and _mode_lets_go_write(mode):
                raise Denied(f'install: may not be group/other-writable: {dst}')
    _check_tak_lib_file(dst, base)


def _check_postinst_stub_write(req):
    """The `write` op of the postinst placeholder: exact text, a .sh name below /opt/tak,
    no existing file, no append. Returns the path or raises Denied."""
    p = _abs(req.get('path'))
    if not (p.startswith('/opt/tak/') and p.endswith('.sh')):
        raise Denied(f'path not in allow-list: {p}')
    if req.get('mode', 'w') not in ('w', 'wb'):
        raise Denied(f'path not in allow-list (stub is write-only): {p}')
    try:
        content = base64.b64decode(req.get('content_b64') or '', validate=True)
    except (ValueError, TypeError):
        raise Denied(f'path not in allow-list: {p}')
    if content != _POSTINST_STUB:
        raise Denied(f'path not in allow-list: {p}')
    if os.path.lexists(p):
        raise Denied(f'path not in allow-list (the placeholder never replaces a file): {p}')
    return p


# ---------------------------------------------------------------------------
# ops #3049: the four shell scripts that `tak` sources or runs. They stay data (the console
# needs them tak-owned, and `tak` reads CoreConfig.xml with the database and keystore
# passwords), so a class rule would be wrong. Instead the `write` op checks the TEXT:
#   - a line that is new or changed must have the shape the console writes: blank, a
#     comment, or NAME=value (`export NAME=value` in setenv.sh) with NAME from a short list
#     and a value that holds no command substitution;
#   - a line that is already in the file stays as it is, in the same order (the stock file
#     has `if [ -z ... ]` guards and operators add their own lines);
#   - a small quote scanner reads the whole text, so a new line cannot start inside a quote
#     or after a trailing backslash that an old line left open.
# cp, mv, install, tee and ln cannot reach these files (_check_exec_into_root_run), so the
# `write` op is the one door. chown, chmod, rm and touch stay as before.
# The DENY reason names a line number and a kind, never the text: the audit log keeps it, and
# the text can hold a password.
# ---------------------------------------------------------------------------
_OPT_TAK_SCRIPTS = {
    '/opt/tak/setenv.sh': 'setenv',
    '/opt/tak/certs/cert-metadata.sh': 'cert',
    '/opt/tak/certs/cert-metadata.sh.original': 'cert',
    '/opt/tak/federation-hub/certs/cert-metadata.sh': 'cert',
}
# .original is a copy of cert-metadata.sh made by the deploy, so that file is a second baseline
_OPT_TAK_SCRIPT_SIBLING = {'/opt/tak/certs/cert-metadata.sh.original': '/opt/tak/certs/cert-metadata.sh'}
_OPT_TAK_SCRIPT_MAX_BYTES = 256 * 1024
_OPT_TAK_SCRIPT_MAX_LINE = 1024

_SH_NAME = r'[A-Za-z_][A-Za-z0-9_]*'
_SH_CTRL = r'\x00-\x08\x0a-\x1f\x7f'          # control characters except tab
_SH_SQ = r"'[^'" + _SH_CTRL + r"]*'"
_SH_DQ = (r'"(?:[^"\\$`' + _SH_CTRL + r']|\\["\\$]|\$' + _SH_NAME
          + r'|\$\{' + _SH_NAME + r'(?::-[A-Za-z0-9_@%+=:,./~ -]*)?\})*"')
_SH_BARE = r'[A-Za-z0-9_@%+=:,./~-]+'
_SH_REF = r'\$' + _SH_NAME + r'|\$\{' + _SH_NAME + r'(?::-[A-Za-z0-9_@%+=:,./~ -]*)?\}'
# one value: any run of quoted pieces, plain words and `$NAME` / `${NAME:-default}` (the
# stock placeholders), and nothing else: no `$(`, backtick, `;|&<>()` or backslash outside quotes
_SH_VALUE = r'(?:' + '|'.join((_SH_SQ, _SH_DQ, _SH_BARE, _SH_REF)) + r')*'
_JVM_HOME = r'/usr/lib/jvm/[A-Za-z0-9][A-Za-z0-9._+-]*'
_OPT_TAK_SCRIPT_ASSIGN = {
    'setenv': re.compile(
        r'[ \t]*(?:export[ \t]+)?(?:'
        r'(?:CONFIG|API|MESSAGING|PLUGIN_MANAGER|RETENTION)_MAX_HEAP=[0-9]{1,6}'
        r'|JAVA_HOME=' + _JVM_HOME +
        r'|PATH=' + _JVM_HOME + r'/bin:\$PATH'
        r')[ \t]*'),
    'cert': re.compile(
        r'[ \t]*(?:'
        r'(?:COUNTRY|STATE|CITY|ORGANIZATION|ORGANIZATIONAL_UNIT|CAPASS|PASS)=' + _SH_VALUE +
        r'''|(?:CA|INTERMEDIATE)_VALIDITY=(?:[0-9]{1,5}|"[0-9]{1,5}"|'[0-9]{1,5}')'''
        r')[ \t]*'),
}
_OPT_TAK_SCRIPT_COMMENT = re.compile(r'[ \t]*#[^' + _SH_CTRL + r']*')
_OPT_TAK_SCRIPT_BLANK = re.compile(r'[ \t]*')


def _opt_tak_script_current(path):
    """The text on disk now (str), or None when there is no file. Root reads it with no link
    followed: a link at the name is refused."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError as e:
        if e.errno == errno.ELOOP:
            raise Denied(f'{os.path.basename(path)}: a link at this name; remove it by hand first')
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise Denied(f'{os.path.basename(path)}: not a plain file')
        with os.fdopen(fd, 'rb', closefd=False) as f:
            raw = f.read(_OPT_TAK_SCRIPT_MAX_BYTES * 4)
    finally:
        os.close(fd)
    return raw.decode('utf-8', 'replace')


def _sh_scan(line, state):
    """Quote state after one line. state: '' (none), "'" (in '...'), '"' (in "..."),
    "$'" (in $'...'), or 'bs' (the last line ended with a backslash outside quotes). Not a
    shell parser: it follows quotes, backslashes and comments, which is what decides whether
    the NEXT line starts clean. Heredocs and `$( )` are not followed (see the caller)."""
    i, n = 0, len(line)
    word_start = state != 'bs'
    if state == 'bs':
        state = ''
    while i < n:
        c = line[i]
        if state == "'":
            j = line.find("'", i)
            if j < 0:
                return state
            i, state = j + 1, ''
            continue
        if state == "$'":
            if c == '\\':
                i += 2
            elif c == "'":
                i, state = i + 1, ''
            else:
                i += 1
            continue
        if state == '"':
            if c == '\\':
                i += 2
            elif c == '"':
                i, state = i + 1, ''
            else:
                i += 1
            continue
        # clean state
        if c == '\\':
            if i + 1 >= n:
                return 'bs'
            i += 2
            word_start = False
        elif c == "'":
            i, state, word_start = i + 1, "'", False
        elif c == '"':
            i, state, word_start = i + 1, '"', False
        elif c == '$' and line[i + 1:i + 2] == "'":
            i, state, word_start = i + 2, "$'", False
        elif c == '#' and word_start:
            return ''
        else:
            word_start = c in ' \t;|&()<>'
            i += 1
    # a backslash that ends the line inside "..." or $'...' joins the next line, still quoted
    return state


def _opt_tak_script_line_ok(kind, line):
    """True when `line` has a shape the console writes. Needs no old file."""
    if len(line) > _OPT_TAK_SCRIPT_MAX_LINE or '`' in line or '$(' in line:
        return False
    if _OPT_TAK_SCRIPT_BLANK.fullmatch(line) or _OPT_TAK_SCRIPT_COMMENT.fullmatch(line):
        return True
    return bool(_OPT_TAK_SCRIPT_ASSIGN[kind].fullmatch(line))


def _check_opt_tak_script_write(p, req):
    """ops #3049: the `write` op into setenv.sh / cert-metadata.sh. Raises Denied (reason:
    line number and kind only) unless every new or changed line is safe."""
    name = os.path.basename(p)
    kind = _OPT_TAK_SCRIPTS[p]
    if req.get('mode', 'w') not in ('w', 'wb'):
        raise Denied(f'{name}: write (not append) only')
    try:
        raw = base64.b64decode(req.get('content_b64') or '', validate=True)
    except (ValueError, TypeError):
        raise Denied(f'{name}: content is not valid base64')
    if len(raw) > _OPT_TAK_SCRIPT_MAX_BYTES:
        raise Denied(f'{name}: longer than {_OPT_TAK_SCRIPT_MAX_BYTES} bytes')
    if b'\x00' in raw:
        raise Denied(f'{name}: NUL byte')
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError:
        raise Denied(f'{name}: not UTF-8 text')
    # lines already on disk (and the file a .original is copied from), in order
    baselines = []
    for src in (p, _OPT_TAK_SCRIPT_SIBLING.get(p)):
        if src:
            cur = _opt_tak_script_current(src)
            if cur:
                baselines.append(cur.split('\n'))
    pos = [0] * len(baselines)
    state = ''
    for no, line in enumerate(text.split('\n'), 1):
        start = state
        state = _sh_scan(line, state)
        if not start and not state and _opt_tak_script_line_ok(kind, line):
            continue
        # not a new safe line: it may only be a line that is already in the file, in the same order
        found = False
        for k, old in enumerate(baselines):
            try:
                at = old.index(line, pos[k])
            except ValueError:
                continue
            pos[k] = at + 1
            found = True
        if found:
            continue
        if start:
            raise Denied(f'{name}: line {no} starts inside an open quote or after a backslash')
        if state:
            raise Denied(f'{name}: line {no} leaves a quote open')
        if '`' in line or '$(' in line:
            raise Denied(f'{name}: line {no} has command substitution')
        raise Denied(f'{name}: line {no} is not a setting the console writes')


# ---------------------------------------------------------------------------
# ops #645 W2 part 2a: Guard Dog scripts. Root runs every script in GD_DIR (units,
# timers, the boot sequencer), and the console used to write them: fill in the
# repo template, then `write` the result. Now root reads the template from the
# verified tree it runs from (W1, /usr/local/lib/infratak-broker/<commit>/
# scripts/guarddog/), checks each value the console sends, and writes the script.
# The console can choose the values, never the code.
# ---------------------------------------------------------------------------
GD_DIR = '/opt/tak-guarddog'
_GD_NAME_RE = re.compile(r'^[A-Za-z0-9_][A-Za-z0-9_.-]{0,80}\.(sh|py)$')
_GD_PLACEHOLDER_RE = re.compile(r'\b[A-Z][A-Z0-9_]*_PLACEHOLDER\b')
# Scripts only some boxes get (SMS, Authentik purge, remote MediaMTX cert sync). They
# are templates in the repo like the rest (W2 part 2b; until then app.py built them
# inline and the console wrote them), but the console's Guard Dog sync skips them and
# may ask root to remove them again (gd_remove). app.py keeps the same set (a test).
_GD_OPTIONAL = frozenset({
    'sms_send.py', 'sms_send.sh', 'tak-authentik-tasklog-purge.sh', 'mediamtx-cert-sync.sh',
})
# Every placeholder sits inside double quotes in the templates (a test checks it),
# so no value may hold what is special there: $ ` " \ or a control character.
_GD_UNSAFE_RE = re.compile(r'[$`"\\\x00-\x1f\x7f]')
_GD_HOST = r'[A-Za-z0-9\[][A-Za-z0-9.:_\[\]-]{0,252}'   # never a leading '-' (an ssh option)
# A comma list of addresses or numbers. Each item starts with a letter, a digit or '+'
# (a phone number), never '-', so none reads as an option (`mail -s "$SUBJ" "<value>"`;
# Security, W2 third look, note 1). Empty items stay allowed (a trailing comma), so a
# box's saved value keeps passing unless an item started with - . _ % or @.
_GD_ADDR_LIST = r'^(?![-._%@])(?!.*,[-._%@])[A-Za-z0-9._%+@,-]{0,1024}$'
_GD_VALUE_RES = {
    'ALERT_EMAIL_PLACEHOLDER': re.compile(_GD_ADDR_LIST),
    'ALERT_SMS_PLACEHOLDER': re.compile(_GD_ADDR_LIST),
    'CERT_PASS_PLACEHOLDER': re.compile(r'^\S{0,256}$'),
    'CONSOLE_VERSION_PLACEHOLDER': re.compile(r'^[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}$'),
    'UPDATE_CHANNEL_PLACEHOLDER': re.compile(r'^[a-z0-9][a-z0-9._-]{0,31}$'),
    'AK_VETTED_PLACEHOLDER': re.compile(r'^([0-9A-Za-z][0-9A-Za-z.+_-]{0,63})?$'),
    'EXTERNAL_DB_PLACEHOLDER': re.compile(r'^(true)?$'),
    'DB_HOST_PLACEHOLDER': re.compile(rf'^({_GD_HOST})?$'),
    'FEDHUB_HOST_PLACEHOLDER': re.compile(rf'^({_GD_HOST})?$'),
    'DB_PORT_PLACEHOLDER': re.compile(r'^[0-9]{0,5}$'),
    'SSH_USER_PLACEHOLDER': re.compile(r'^([A-Za-z0-9_][A-Za-z0-9._-]{0,63})?$'),
    'SSH_KEY_PLACEHOLDER': re.compile(r'^(?!.*/\.\.(/|$))(/[A-Za-z0-9._@+-]+)*$'),
    # mediamtx-cert-sync.sh (W2 part 2b). Root finds the cert and key in Caddy's store
    # from the domain itself; the console names only where they go, never a local file
    # to send. The -i key may not be one of root's own files.
    'MTX_DOMAIN_PLACEHOLDER': re.compile(
        r'^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?){0,126}$'),
    'MTX_HOST_PLACEHOLDER': re.compile(rf'^{_GD_HOST}$'),
    'MTX_USER_PLACEHOLDER': re.compile(r'^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$'),
    'MTX_PORT_PLACEHOLDER': re.compile(r'^[1-9][0-9]{0,4}$'),
    'MTX_KEYFILE_PLACEHOLDER': re.compile(
        r'^(?!/(etc|root|proc|sys|dev|run|boot|var/lib/caddy)(/|$))(?!.*/\.\.?(/|$))(/[A-Za-z0-9._@+-]+)*$'),
}


def _gd_norm(path):
    """`/opt/tak-guarddog/./x`, `//opt/...` and `.../sub/../x` all name the same file."""
    return '/' + os.path.normpath(str(path)).lstrip('/')


# State files the console itself writes in GD_DIR (app.py; a generated test keeps
# this equal to the code). Root scripts read them as data, never run them. Their
# content check is W2 part 3.
_GD_STATE_FILES = frozenset({
    'server_identifier', 'guarddog.conf', 'known_hosts', 'mtx_known_hosts', 'diskio_email_off',
    'authentik_tasklog_purge_last.txt', '.metrics_collector_applied',
})


def _gd_path_locked(path):
    """True for a path under GD_DIR the console may no longer create or change, once
    this broker runs from the root-owned tree (gd_render needs that tree): the whole
    tree, less the named state files at depth 1. (Until W2 part 2b the scripts app.py
    built inline were open too; they are templates now, see _GD_OPTIONAL.)
    (Security re-review #2: a subfolder was open, `mkdir /opt/tak-guarddog/sub` then
    `write .../sub/x.sh`, and the unit check took any path under the prefix.)"""
    path = _gd_norm(path)
    if not path.startswith(GD_DIR + '/') or not _installed_commit():
        return False
    rel = path[len(GD_DIR) + 1:]
    if '/' in rel:
        return True
    return rel not in _GD_STATE_FILES


def _unit_asset_ok(path):
    """A root command a unit may run: a Guard Dog script directly in GD_DIR, or one
    of the exact asset files. Not a prefix asset dir (debsig), not a GD subfolder."""
    if path.startswith(GD_DIR + '/'):
        return bool(_GD_NAME_RE.fullmatch(path[len(GD_DIR) + 1:]))
    return PATH_CLASS.get(path) == DEST_ASSET and not path.endswith('/')


def _gd_template_dir():
    c = _installed_commit()
    return os.path.join(ROOT_CODE_DIR, c, 'scripts', 'guarddog') if c else ''


def _gd_fill(template, values):
    """One pass: a value is never searched for further placeholders."""
    return _GD_PLACEHOLDER_RE.sub(lambda m: values.get(m.group(0), m.group(0)), template)


def _check_gd_render(req):
    if set(req) - {'op', 'name', 'values'}:
        raise Denied('gd_render takes only name and values')
    name, values = req.get('name'), req.get('values', {})
    if not isinstance(name, str) or not _GD_NAME_RE.fullmatch(name):
        raise Denied(f'gd_render: not a Guard Dog script name: {str(name)[:80]}')
    if not isinstance(values, dict):
        raise Denied('gd_render: values must be an object')
    for k, v in values.items():
        rx = _GD_VALUE_RES.get(k)
        if rx is None:
            raise Denied(f'gd_render: unknown placeholder: {str(k)[:60]}')
        if not isinstance(v, str) or _GD_UNSAFE_RE.search(v) or not rx.fullmatch(v):
            raise Denied(f'gd_render: value for {k} not allowed')
    if not _gd_template_dir():
        raise Denied('gd_render: this broker does not run from its root-owned copy of '
                     'infra-TAK yet (see ping root_install)')


def _do_gd_render(req):
    """Render the template from the tree this broker runs from and install it
    root:root 0755. Returns changed (False when the bytes were already there)."""
    name, values = req['name'], req.get('values') or {}
    src = os.path.join(_gd_template_dir(), name)
    try:
        fd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return {'ok': False, 'code': 'ENOENT', 'error': f'no Guard Dog template {name} in '
                                                         f'commit {_installed_commit()[:12]}'}
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return {'ok': False, 'code': 'DENIED', 'error': f'template {name} is not a file'}
        template = os.read(fd, MAX_MSG).decode('utf-8')
    finally:
        os.close(fd)
    data = _gd_fill(template, values).encode('utf-8')
    if os.path.islink(GD_DIR) or (os.path.lexists(GD_DIR) and not os.path.isdir(GD_DIR)):
        return {'ok': False, 'code': 'DENIED', 'error': f'{GD_DIR} is not a plain directory'}
    os.makedirs(GD_DIR, mode=0o755, exist_ok=True)
    # Everything below goes through one fd of the directory, so a swap of GD_DIR for
    # a link after the check above changes nothing (Security re-review #2).
    try:
        dfd = os.open(GD_DIR, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError:
        return {'ok': False, 'code': 'DENIED', 'error': f'{GD_DIR} is not a plain directory'}
    try:
        st = os.fstat(dfd)
        if st.st_uid != 0 or st.st_gid != 0 or st.st_mode & 0o022:
            os.fchown(dfd, 0, 0)
            os.fchmod(dfd, 0o755)
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
            try:
                dst = os.fstat(fd)
                same = (stat.S_ISREG(dst.st_mode) and dst.st_size == len(data)
                        and os.read(fd, len(data) + 1) == data)
                if same:
                    os.fchown(fd, 0, 0)
                    os.fchmod(fd, 0o755)
            finally:
                os.close(fd)
        except OSError:
            same = False
        if same:
            return {'ok': True, 'changed': False}
        tmp = f'.{name}.gd-{os.getpid()}-{threading.get_ident()}'
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600,
                     dir_fd=dfd)
        try:
            os.write(fd, data)
            os.fchown(fd, 0, 0)
            os.fchmod(fd, 0o755)
            os.fsync(fd)
        except BaseException:
            os.close(fd)
            os.unlink(tmp, dir_fd=dfd)
            raise
        os.close(fd)
        os.replace(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
        return {'ok': True, 'changed': True}
    finally:
        os.close(dfd)


def _check_gd_remove(req):
    """W2 part 2b: the console turns an optional Guard Dog script off again (SMS off,
    remote MediaMTX gone). Only the _GD_OPTIONAL names; the folder is root's."""
    if set(req) - {'op', 'name'}:
        raise Denied('gd_remove takes only name')
    name = req.get('name')
    if not isinstance(name, str) or name not in _GD_OPTIONAL:
        raise Denied(f'gd_remove: not an optional Guard Dog script: {str(name)[:80]}')


def _do_gd_remove(req):
    """Unlink GD_DIR/<name> through one fd of the directory (a link swapped in for
    GD_DIR changes nothing). Returns changed (False when it was not there)."""
    name = req['name']
    try:
        dfd = os.open(GD_DIR, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return {'ok': True, 'changed': False}
    except OSError:
        return {'ok': False, 'code': 'DENIED', 'error': f'{GD_DIR} is not a plain directory'}
    try:
        try:
            st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
        except FileNotFoundError:
            return {'ok': True, 'changed': False}
        if stat.S_ISDIR(st.st_mode):
            return {'ok': False, 'code': 'DENIED', 'error': f'{GD_DIR}/{name} is a directory'}
        os.unlink(name, dir_fd=dfd)       # a link is removed itself, never its target
        return {'ok': True, 'changed': True}
    finally:
        os.close(dfd)


# ---------------------------------------------------------------------------
# ops #2749: the relay return-route script. wg-quick runs it as root (wg0.conf
# PostUp/PostDown), so the console may not write it with a generic install (and
# /usr/local/sbin stays closed as a prefix). This op writes, reads or removes that
# ONE file, and writes only a text whose sha256 is one infra-TAK shipped (app.py
# _CONN_RETURN_ROUTES_SCRIPT; a test keeps the current one in this set). The old
# texts stay so the console can put back the script a box had before.
# ---------------------------------------------------------------------------
RELAY_RR_DIR = '/usr/local/sbin'
RELAY_RR_NAME = 'takwerx-relay-return-routes'
RELAY_RR_PATH = f'{RELAY_RR_DIR}/{RELAY_RR_NAME}'
_RELAY_RR_MAX = 16384
RELAY_RR_SHA256 = frozenset({
    'c60810636f6e69210f44926bb1193de206605ca2e1e2290c4bd2088caa412527',  # ops #2095 first
    '513a22f924701774d511e7c2f5ee42a66ed18ebe52a9ea058506c36a112b1749',
    'e6330c2dc200a9c160e2f72875d1706e88b42ff50725df9c7d4d984d9b736d3f',  # ops #2258
    'f3bcdc2221ff5b169bf72027c468c789a1de2c22cb969680e285fcdf1e841574',  # v10.5.0/v10.5.1
    'e47c95b7d628cae423c05e74b9663cba27e46b1d3ad8722a08042401d8ad5609',  # ops #2242
})


def _relay_rr_bytes(req):
    """The decoded script bytes of an install request, or Denied."""
    b64 = req.get('content_b64')
    if not isinstance(b64, str) or len(b64) > _RELAY_RR_MAX * 2:
        raise Denied('relay_return_routes: content_b64 missing or too long')
    try:
        data = base64.b64decode(b64.encode('ascii'), validate=True)
    except (ValueError, UnicodeEncodeError):
        raise Denied('relay_return_routes: content_b64 is not base64')
    if len(data) > _RELAY_RR_MAX:
        raise Denied('relay_return_routes: script too long')
    if hashlib.sha256(data).hexdigest() not in RELAY_RR_SHA256:
        raise Denied('relay_return_routes: not a return-route script infra-TAK shipped')
    return data


def _check_relay_return_routes(req):
    action = req.get('action')
    if action == 'install':
        if set(req) - {'op', 'action', 'content_b64'}:
            raise Denied('relay_return_routes install takes only content_b64')
        _relay_rr_bytes(req)
    elif action in ('read', 'remove'):
        if set(req) - {'op', 'action'}:
            raise Denied(f'relay_return_routes {action} takes no other keys')
    else:
        raise Denied(f'relay_return_routes: unknown action: {str(action)[:20]}')


def _relay_rr_dir_ok(st):
    return st.st_uid == 0 and not st.st_mode & 0o022


def _relay_rr_dirfd():
    """One fd of /usr/local/sbin (no link, root-owned, not group/other writable), or
    an error dict. Everything after goes through this fd."""
    try:
        dfd = os.open(RELAY_RR_DIR, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None, None
    except OSError:
        return None, {'ok': False, 'code': 'DENIED', 'error': f'{RELAY_RR_DIR} is not a plain directory'}
    if not _relay_rr_dir_ok(os.fstat(dfd)):
        os.close(dfd)
        return None, {'ok': False, 'code': 'DENIED',
                      'error': f'{RELAY_RR_DIR} is not root-owned or is writable by others'}
    return dfd, None


def _do_relay_return_routes(req):
    action = req['action']
    if action == 'install':
        data = _relay_rr_bytes(req)
        if not os.path.lexists(RELAY_RR_DIR):
            os.makedirs(RELAY_RR_DIR, mode=0o755, exist_ok=True)
    dfd, err = _relay_rr_dirfd()
    if err:
        return err
    if dfd is None:
        if action == 'read':
            return {'ok': True, 'exists': False}
        if action == 'remove':
            return {'ok': True, 'changed': False}
        return {'ok': False, 'code': 'ENOENT', 'error': f'{RELAY_RR_DIR} is missing'}
    try:
        try:
            st = os.stat(RELAY_RR_NAME, dir_fd=dfd, follow_symlinks=False)
        except FileNotFoundError:
            st = None
        if st is not None and not stat.S_ISREG(st.st_mode):
            if action == 'remove' and stat.S_ISLNK(st.st_mode):
                os.unlink(RELAY_RR_NAME, dir_fd=dfd)    # the link itself, never its target
                return {'ok': True, 'changed': True}
            return {'ok': False, 'code': 'DENIED', 'error': f'{RELAY_RR_PATH} is not a regular file'}
        if action == 'remove':
            if st is None:
                return {'ok': True, 'changed': False}
            os.unlink(RELAY_RR_NAME, dir_fd=dfd)
            return {'ok': True, 'changed': True}
        have = None
        if st is not None:
            fd = os.open(RELAY_RR_NAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    return {'ok': False, 'code': 'DENIED', 'error': f'{RELAY_RR_PATH} is not a regular file'}
                have = os.read(fd, _RELAY_RR_MAX + 1)
                if action == 'install' and have == data:
                    os.fchown(fd, 0, 0)
                    os.fchmod(fd, 0o755)
            finally:
                os.close(fd)
        if action == 'read':
            if have is None:
                return {'ok': True, 'exists': False}
            if len(have) > _RELAY_RR_MAX:
                return {'ok': False, 'code': 'DENIED', 'error': f'{RELAY_RR_PATH} is too large to read'}
            return {'ok': True, 'exists': True,
                    'content_b64': base64.b64encode(have).decode('ascii')}
        if have == data:
            return {'ok': True, 'changed': False}
        tmp = f'.{RELAY_RR_NAME}.rr-{os.getpid()}-{threading.get_ident()}'
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dfd)
        try:
            os.write(fd, data)
            os.fchown(fd, 0, 0)
            os.fchmod(fd, 0o755)
            os.fsync(fd)
        except BaseException:
            os.close(fd)
            os.unlink(tmp, dir_fd=dfd)
            raise
        os.close(fd)
        os.replace(tmp, RELAY_RR_NAME, src_dir_fd=dfd, dst_dir_fd=dfd)
    finally:
        os.close(dfd)
    # Rocky/RHEL: the file must carry the label of /usr/local/sbin (bin_t) so wg-quick
    # (wireguard_t) may run it (ops #2258). Best effort; no SELinux means no restorecon.
    _access_restorecon(RELAY_RR_PATH)
    return {'ok': True, 'changed': True}


def _check_exec_into_root_run(base, paths, link_args=None):
    """ops #645 W2: the coreutils path into root-run destinations.
    - cp/mv/install/tee into /etc/systemd/system: refused (only `write`, which
      checks the unit text);
    - ln with any operand in a validated or asset destination: refused (a link
      makes a later write land in a unit or a root script);
    - chown of a validated/asset path to anyone but root, chmod that lets group or
      others write it: refused (the console user could then edit it directly)."""
    for p in paths:
        if base in ('cp', 'mv', 'install', 'tee') and _in_unit_dir(p):
            raise Denied(f'{base}: unit files go through the write op only: {p}')
        if base in ('cp', 'mv', 'install', 'tee', 'mkdir', 'touch') and _gd_path_locked(p):
            raise Denied(f'{base}: Guard Dog scripts are installed by root (gd_render): {p}')
        if (base == 'mkdir' and _gd_norm(p).startswith(GD_DIR + '/')
                and _installed_commit()):
            raise Denied(f'mkdir: no folders inside the Guard Dog folder: {p}')
        # `cp X /opt/tak-guarddog/` lands as /opt/tak-guarddog/<basename X>: a script
        # name the check above never sees. The console names the file it copies.
        if (base in ('cp', 'mv', 'install', 'tee') and _gd_norm(p) == GD_DIR
                and _installed_commit()):
            raise Denied(f'{base}: name the file, not the Guard Dog folder: {p}')
        if base == 'ln' and _root_runs(p):
            raise Denied(f'ln: no links into or out of root-run paths: {p}')
        # ops #3049: `tak` sources these four scripts, and the `write` op checks their text.
        # A copy, move, tee or link would put console-chosen bytes there without that check.
        # chown, chmod, rm and touch stay as before.
        if base in ('cp', 'mv', 'install', 'tee', 'ln') and os.path.normpath(p) in _OPT_TAK_SCRIPTS:
            raise Denied(f'{base}: {os.path.basename(p)} is written by the write op only '
                         f'(its text is checked): {p}')
    if base == 'ln':
        for t in link_args or ():
            if not t.startswith('/') and '..' in t.split('/'):
                raise Denied(f'ln: relative link target with .. not allowed: {t}')


_COREUTIL_FLAGS = {
    'chmod': frozenset({'-R', '--recursive', '-v', '-c', '-f', '--verbose', '--changes',
                        '--silent', '--quiet'}),
    'chown': frozenset({'-R', '-h', '--recursive', '--no-dereference', '-v', '-c', '-f',
                        '--verbose', '--changes', '--silent', '--quiet'}),
    'mv': frozenset({'-f', '-n', '-v', '-T', '--force', '--no-clobber', '--verbose',
                     '--no-target-directory'}),
    'ln': frozenset({'-s', '-f', '-n', '-T', '-v', '-sf', '-fs', '-sn', '-ns', '-sfn', '-snf',
                     '-fsn', '-fns', '-nsf', '-nfs', '-sfT', '--symbolic', '--force',
                     '--no-dereference', '--no-target-directory'}),
    'tee': frozenset({'-a', '--append'}),
    'rm': frozenset({'-f', '-r', '-R', '-rf', '-fr', '-Rf', '-fR', '-v', '--force', '--recursive'}),
    'mkdir': frozenset({'-p', '-v', '--parents'}),
    'rmdir': frozenset({'-p', '--parents', '--ignore-fail-on-non-empty'}),
    'touch': frozenset({'-c', '-a', '-m', '--no-create'}),
    'cat': frozenset({'-A', '-n', '-v', '-e', '-E', '-t', '-T', '-s', '-b'}),
}
# cp short-flag letters allowed (no -t target dir, no -l/-s links, no -S suffix)
_CP_SHORT = set('aprRfPdnTv')
_CP_LONG = frozenset({'--archive', '--recursive', '--force', '--no-clobber', '--no-dereference',
                      '--verbose', '--no-target-directory'})


def _owner_is_root(spec):
    user, _, group = spec.partition(':') if ':' in spec else spec.partition('.')
    return user in ('root', '0') and group in ('', 'root', '0')


def _mode_lets_go_write(mode):
    m = (mode or '').strip()
    if re.fullmatch(r'[0-7]{1,5}', m):
        d = m[-3:].rjust(3, '0')
        return bool(int(d[1]) & 2 or int(d[2]) & 2)
    for clause in m.split(','):
        for op in ('+', '='):
            if op in clause:
                who, perms = clause.split(op, 1)
                if 'w' in perms and (not who or any(c in who for c in 'goa')):
                    return True
    return False


def _check_docker(argv, cwd=None, input_b64=None):
    """docker is inherently root-equivalent (run -v /:/host, --privileged, the
    docker.sock). We can't make it least-privilege in one pass — that's flagged
    in PLAN-v10.0.5 as core follow-on work. This first cut blocks the most
    obvious host-escape forms on run/create and otherwise allows the read/manage
    subcommands the console actually uses."""
    if len(argv) < 2:
        raise Denied('docker: no subcommand')
    sub = argv[1]
    # Info-only global flags (`docker --version`/`-v`/`--help`) carry no
    # subcommand and cannot mutate state. Allow them. (We do NOT blanket-allow
    # all `-*` flags: `-H tcp://host` would retarget the daemon — only this
    # explicit read-only set.)
    if sub in ('--version', '-v', '--help', '-h'):
        return
    # ops #645 W0: `docker container run …` / `docker image save …` are the same
    # commands as `docker run …` / `docker save …`. Check them under their short
    # name, or the run/create/exec/cp checks below never see them.
    # ops #1453: `docker rmi X` is Docker's own alias of `docker image rm X` (same
    # flags, same effect). It takes the very same path as the long form, so the two
    # always get the same verdict: refused wherever `image rm` is refused (a global
    # flag before the word, no subcommand), allowed where it is allowed. No new
    # flag and no new target. TAK Portal's Marketplace Uninstall and the TAK Server
    # database refresh both call the short form; the broker used to refuse it.
    if sub == 'rmi':
        argv = [argv[0], 'image', 'rm'] + list(argv[2:])
        sub = 'image'
    if sub in ('container', 'image'):
        argv = _docker_normalize_object(argv)
        sub = argv[1]
    allowed_sub = {
        'ps', 'inspect', 'logs', 'cp', 'exec', 'restart', 'start', 'stop',
        'rm', 'kill', 'network', 'compose', 'images', 'image', 'pull', 'version',
        'info', 'stats', 'system', 'volume', 'port', 'top', 'wait', 'update',
        'create', 'run', 'tag', 'load', 'save', 'container', 'builder', 'buildx',
        # `build` builds an image from a Dockerfile. Same inherent root residual
        # as `run`/`compose build` (already allowed) — Dockerfile RUN executes in
        # the build sandbox; it is not a NEW escalation vector over what compose
        # build already permits. The console uses it for module image builds.
        'build',
    }
    if sub not in allowed_sub:
        raise Denied(f'docker subcommand not allowed: {sub}')
    if sub in ('run', 'create'):
        _check_docker_container_flags(argv[2:], f'docker {sub}')
    elif sub == 'exec':
        _check_docker_exec_flags(argv[2:], 'docker exec')
        _check_docker_exec_pg(argv[2:], 'docker exec', input_b64)       # ops #2982
    elif sub == 'cp':
        _check_docker_cp(argv)
    elif sub == 'volume':
        _check_docker_volume(argv)
    elif sub == 'compose':
        _check_docker_compose(argv, input_b64)
    elif sub in ('save', 'build', 'buildx'):
        _check_docker_build_save(argv)
    if sub in ('run', 'create', 'start', 'restart', 'compose'):
        _check_docker_start_volumes(argv)       # ops #645 W2.5
    if sub in ('build', 'buildx', 'load'):
        _check_docker_build_reads(argv, cwd)    # ops #645 W2.5


# ---------------------------------------------------------------------------
# ops #645 W0 — docker escapes. Each of these was a one-command root shell on a
# non-root box in ENFORCE mode (rulebook dry run on dev d67aa04):
#   docker container run --privileged -v /:/host …   (the `container` form)
#   docker run --cap-add SYS_ADMIN --device /dev/sda …
#   docker exec --privileged <c> sh
#   docker volume create --opt type=none --opt device=/etc --opt o=bind v
#   docker compose run -v /:/host <svc>
#   docker cp <c>:/x /etc/sudoers.d/x   (and docker cp /etc/shadow <c>:/x)
# ---------------------------------------------------------------------------

# `docker container <x>` / `docker image <x>` → the short command it is the same as.
_DOCKER_CONTAINER_SUBS = {
    'run': 'run', 'create': 'create', 'exec': 'exec', 'cp': 'cp', 'start': 'start',
    'stop': 'stop', 'restart': 'restart', 'rm': 'rm', 'kill': 'kill', 'logs': 'logs',
    'inspect': 'inspect', 'port': 'port', 'top': 'top', 'wait': 'wait', 'update': 'update',
    'stats': 'stats', 'ls': 'ps', 'list': 'ps', 'ps': 'ps', 'prune': 'system',
}
_DOCKER_IMAGE_SUBS = {
    'build': 'build', 'save': 'save', 'load': 'load', 'pull': 'pull', 'tag': 'tag',
    'inspect': 'images', 'ls': 'images', 'list': 'images', 'rm': 'images',
    'prune': 'images', 'history': 'images',
}


def _docker_normalize_object(argv):
    """['docker', 'container'|'image', X, …] → ['docker', <short X>, …]. Anything
    not in the two maps is refused (fail-closed)."""
    obj = argv[1]
    if len(argv) < 3:
        raise Denied(f'docker {obj}: no subcommand')
    table = _DOCKER_CONTAINER_SUBS if obj == 'container' else _DOCKER_IMAGE_SUBS
    x = argv[2]
    if x not in table:
        raise Denied(f'docker {obj} subcommand not allowed: {x}')
    return [argv[0], table[x]] + list(argv[3:])


def _flag_split(tok):
    """'--flag=value' → ('--flag', 'value'); '--flag' → ('--flag', None)."""
    if tok.startswith('--') and '=' in tok:
        k, v = tok.split('=', 1)
        return k, v
    return tok, None


# Value-taking flags of run/create/exec/compose run whose VALUE is checked below.
_DOCKER_NS_FLAGS = ('--pid', '--ipc', '--uts', '--userns', '--cgroupns', '--network', '--net')
_DOCKER_SECOPT_OK = {'no-new-privileges', 'no-new-privileges:true', 'no-new-privileges=true'}
# Flags that give a container host power or make root read/write a host file.
# Refused outright on run/create/compose run (no console call site uses them):
_DOCKER_DENY_FLAGS = {
    '--privileged': 'gives the container full host access',
    '--cap-add': 'adds kernel capabilities',
    '--device': 'passes a host device',
    '--device-cgroup-rule': 'opens host devices',
    '--volumes-from': 'reuses another container\'s mounts',
    '--runtime': 'picks a different container runtime',
    '--env-file': 'makes root read a host file',
    '--label-file': 'makes root read a host file',
    '--cidfile': 'makes root write a host file',
}
# Every flag `docker run|create` / `docker compose run` may carry. A flag NOT in
# one of these two sets is refused: a walker that guessed would read the value of an
# unknown value-flag as the image name and stop checking the flags after it
# (`docker run --gpus all --privileged …`).
_DOCKER_RUN_VALUE_FLAGS = frozenset((
    '-v', '--volume', '--mount', '-e', '--env', '-u', '--user', '-w', '--workdir',
    '--entrypoint', '--name', '-p', '--publish', '-l', '--label', '--network', '--net',
    '--pid', '--ipc', '--uts', '--userns', '--cgroupns', '--security-opt', '--cap-add',
    '--cap-drop', '--device', '--restart', '--log-driver', '--log-opt', '-m', '--memory',
    '--cpus', '--hostname', '-h', '--add-host', '--dns', '--tmpfs', '--platform',
    '--pull', '--stop-signal', '--stop-timeout', '--shm-size', '--ulimit', '--group-add',
    '--health-cmd', '--health-interval', '--health-retries', '--health-timeout',
    '--health-start-period', '--health-start-interval',
    '--network-alias', '--ip', '--ip6', '--mac-address', '--memory-swap',
    '--memory-reservation', '--memory-swappiness', '--kernel-memory',
    '--volumes-from', '--runtime', '--env-file', '--label-file', '--cidfile',
    '--detach-keys', '--device-cgroup-rule', '-a', '--attach', '--expose', '--link',
    '--sysctl', '--storage-opt', '--cpu-shares', '-c', '--cpuset-cpus', '--cpuset-mems',
    '--cpu-period', '--cpu-quota', '--cpu-rt-period', '--cpu-rt-runtime',
    '--blkio-weight', '--blkio-weight-device', '--device-read-bps', '--device-write-bps',
    '--device-read-iops', '--device-write-iops', '--pids-limit', '--oom-score-adj',
    '--gpus', '--isolation', '--domainname', '--dns-search', '--dns-option',
    '--link-local-ip', '--annotation', '--cgroup-parent', '--init-path', '--index',
))
_DOCKER_RUN_BOOL_FLAGS = frozenset((
    '--rm', '-d', '--detach', '-i', '--interactive', '-t', '--tty', '--init',
    '--read-only', '--no-healthcheck', '--oom-kill-disable', '-P', '--publish-all',
    '-q', '--quiet', '--sig-proxy', '--disable-content-trust', '--privileged',
    '--use-api-socket',
    # docker compose run
    '--no-deps', '--service-ports', '--use-aliases', '--build', '--quiet-pull',
    '--remove-orphans', '-T', '--no-TTY',
))
_DOCKER_EXEC_VALUE_FLAGS = frozenset((
    '-e', '--env', '--env-file', '-u', '--user', '-w', '--workdir', '--detach-keys',
    '--index'))
_DOCKER_EXEC_BOOL_FLAGS = frozenset((
    '-d', '--detach', '-i', '--interactive', '-t', '--tty', '--privileged', '-T',
    '--no-TTY'))


_DOCKER_SHORT_VALUE = set('veuwplhmca')
_DOCKER_SHORT_BOOL = set('ditPqT')


def _docker_walk_flags(args, value_flags, bool_flags, what):
    """Yield (flag, value) for every flag before the first positional (image,
    service or container name). value is None for a boolean flag without `=`.
    Unknown flags are refused (fail-closed). Handles `--f=v`, `--f v`, `-v x`,
    `-v/x` (attached) and bundled booleans `-it`; a bundle that holds a value flag
    (`-dv /:/host`) is refused. The generator returns the index of that first
    positional (or of a `--` before it), for `_docker_exec_split`."""
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == '--' or not tok.startswith('-') or tok == '-':
            return i
        k, v = _flag_split(tok)
        if not tok.startswith('--') and len(tok) > 2:
            if '-' + tok[1] in value_flags and tok[1] in _DOCKER_SHORT_VALUE:
                k, v = '-' + tok[1], tok[2:].lstrip('=')
            elif all('-' + c in bool_flags for c in tok[1:]):
                for c in tok[1:]:
                    yield '-' + c, None
                i += 1
                continue
            else:
                raise Denied(f'{what}: short flags not allowed in this form: {tok}')
        if k in value_flags:
            if v is None:
                if i + 1 >= len(args):
                    raise Denied(f'{what} {k}: missing value')
                v = args[i + 1]
                i += 1
        elif k not in bool_flags:
            raise Denied(f'{what}: flag not allowed: {k}')
        yield k, v
        i += 1
    return i


def _check_docker_container_flags(args, what, compose=False):
    """Flag checks for `docker run|create` and `docker compose run`. Only the
    words BEFORE the image/service name are flags; the rest is the container's
    own command and is not looked at (a container command is not host power)."""
    if any('/var/run/docker.sock' in a or '/run/docker.sock' in a for a in args):
        raise Denied(f'{what} mounting the docker socket denied')
    for k, v in _docker_walk_flags(args, _DOCKER_RUN_VALUE_FLAGS, _DOCKER_RUN_BOOL_FLAGS, what):
        if k == '--use-api-socket':
            raise Denied(f'{what} --use-api-socket denied: mounts the docker socket')
        if k in _DOCKER_DENY_FLAGS:
            if not (k == '--privileged' and v is not None and v.lower() == 'false'):
                raise Denied(f'{what} {k} denied: {_DOCKER_DENY_FLAGS[k]}')
        if k in _DOCKER_NS_FLAGS and (v or '').strip().lower() == 'host':
            raise Denied(f'{what} {k}=host denied: shares a host namespace')
        if k == '--security-opt' and (v or '').strip() not in _DOCKER_SECOPT_OK:
            raise Denied(f'{what} --security-opt {v!r} denied (only no-new-privileges)')
        if k in ('-v', '--volume'):
            _check_docker_mount(v or '', compose=compose)
        if k == '--mount':
            _check_docker_mount(v or '', mount_flag=True, compose=compose)


def _check_docker_exec_flags(args, what):
    """`docker exec` / `docker compose exec`: refuse --privileged (full host caps
    for the exec'd process) and the host-file flags. -u 0 stays allowed: root
    INSIDE an unprivileged container is not host root."""
    for k, v in _docker_walk_flags(args, _DOCKER_EXEC_VALUE_FLAGS, _DOCKER_EXEC_BOOL_FLAGS, what):
        if k == '--privileged' and not (v is not None and v.lower() == 'false'):
            raise Denied(f'{what} --privileged denied: gives the process full host access')
        if k == '--env-file':
            raise Denied(f'{what} {k} denied: makes root read a host file')


# ---------------------------------------------------------------------------
# ops #2982: commands inside the console's own database containers.
#
# For the three database containers below, `docker exec` passes only the shapes the
# console sends, the way `_check_runuser` checks the tools it starts as `postgres` on
# the host. The list comes from every call in app.py and modules/, this version and
# 10.0.8 to 10.5.1 (an old console runs with the new broker during an update).
# Defence in depth. Other containers are not in this rule.
#
# When you add a `docker exec` call to one of these containers, add its shape here and
# to tests/test_broker_container_pg_ops2982.py.
# ---------------------------------------------------------------------------
_PGX_NAMES = (
    (re.compile(r'takserver-db'), 'tak'),
    (re.compile(r'authentik[-_]postgresql[-_][0-9]+'), 'authentik'),
    (re.compile(r'cloudtak[-_]postgis[-_][0-9]+'), 'cloudtak'),
)
_PGX_SERVICES = {'postgresql': 'authentik', 'postgis': 'cloudtak'}   # `docker compose exec`

# The two folders a PostgreSQL image keeps its tools in (_TAK58_PG_BIN_LAYOUTS in app.py).
_PGX_BIN = r'/usr/(?:pgsql-[0-9]{1,2}|lib/postgresql/[0-9]{1,2})/bin'
_PGX_DUMP = '/tmp/cot_dbrefresh.pgdump'      # database refresh: its backup
_PGX_DATA = '/tmp/cot_data.sql'              # 5.7 to 5.8 migration: the exported rows

# The long scripts, by the sha256 of their text. The test reads them from app.py. When you
# change a script there, ADD the new hash and keep the old one.
_PGX_SCRIPT_SHA256 = {
    'tak': {'9dfcca51de7b261edfee4f91d7d1e680fe3db6af018dcd58aca167fc6bd995bb'},       # _TAK_DB_STALE_LOCK_PROBE
    'cloudtak': {'320be0339a70445dc848beea656edf3fc13e584f15db07da8817b10cb0dda333',   # _CT_POSTGIS_EXT_UPGRADE_SH
                 'fba9251951b35c2363c85cd5d1a6447418098202d7f27711474e9ddb87dae505'},  # _CT_DB_LOGIN_SH
}

_PGX_READ_PW = 'IFS= read -r PGPASSWORD; export PGPASSWORD; '
_PGX_TAK_WRAPPER = _PGX_READ_PW + 'exec "$0" "$@"'
_PGX_TAK_PSQL = ('-h', 'localhost', '-U', 'martiuser', '-d', 'cot', '-tAX', '-c')
_PGX_TAK_CHOWN = f'chown postgres:0 {_PGX_DATA} && chmod 640 {_PGX_DATA}'
_PGX_TAK_SCRIPTS = tuple(re.compile(p) for p in (
    _PGX_BIN + re.escape(f'/pg_restore --list {_PGX_DUMP} | grep -vc "^;"; wc -c < {_PGX_DUMP}'),
    r'umask 077; cat > /tmp/cot_(?:dbrefresh|export|import)\.pw',
    re.escape("grep -c 'ERROR' /tmp/cot_import.err; grep 'ERROR' /tmp/cot_import.err "
              "| cut -c1-150 | sort | uniq -c | sort -rn | head -8"),
))

# The repair of the hardened 5.8 image's own health check (`_tak_repair_container_healthchecks`):
# two text files. The image's check script puts each line of the list unquoted into `[ -r ... ]`,
# so a line must be a plain path or a comment. A comment holds no shell characters: a later
# version of the image's script may read it in another way.
_PGX_HEALTH_LIST = '/opt/tak/health/takserver-db/critical_file_list.txt'
_PGX_HEALTH_SUMS = '/opt/tak/health/takserver-db/critical_file_checksums.txt'
_PGX_HEALTH_READABLE = 'for f; do [ -r "$f" ] || echo "$f"; done'
_PGX_HEALTH_WRITE = 'printf "%s" "$1" > "$2"'
_PGX_HEALTH_COMMENT = r'#(?:(?![$`\'";&|<>()])[ -~])*'
_PGX_HEALTH_LINE = {
    _PGX_HEALTH_LIST: re.compile(rf'[ \t]*(?:{_PGX_HEALTH_COMMENT}|/[A-Za-z0-9_./+@-]*)?[ \t]*'),
    _PGX_HEALTH_SUMS: re.compile(rf'(?:{_PGX_HEALTH_COMMENT}|\\?[0-9a-f]{{64}} [ *].+)?'),
}


def _pgx_health_ok(cmd):
    """True for the two `bash -c` calls of the health check repair."""
    if cmd[:2] != ['bash', '-c'] or cmd[3:4] != ['_'] or len(cmd) < 5:
        return False
    if cmd[2] == _PGX_HEALTH_READABLE:
        return True                 # prints the names it cannot read, runs nothing
    line = _PGX_HEALTH_LINE.get(cmd[5]) if cmd[2] == _PGX_HEALTH_WRITE and len(cmd) == 6 else None
    return line is not None and all(line.fullmatch(t) for t in cmd[4].split('\n'))


def _pgx_detached(tag, cmd):
    """The script `_tak58_container_run_detached` starts with -d: read the password file
    (from 10.4.0; before that the password came with -e), run ONE tool, write its exit code."""
    return re.compile(
        '(?:' + re.escape(f'PGPASSWORD="$(cat /tmp/{tag}.pw)"; rm -f /tmp/{tag}.pw; export PGPASSWORD; ')
        + ')?' + _PGX_BIN + re.escape(f'{cmd}; echo $? > /tmp/{tag}.rc'))


_PGX_TAK_DETACHED = (
    _pgx_detached('cot_dbrefresh', f'/pg_dump -h localhost -U martiuser -d cot -Fc -f {_PGX_DUMP} '
                                   '2>/tmp/cot_dbrefresh.err'),
    _pgx_detached('cot_export', '/pg_dump -h localhost -U martiuser -d cot --data-only --column-inserts '
                                '--rows-per-insert=500 --on-conflict-do-nothing --disable-triggers '
                                f'-f {_PGX_DATA} 2>/tmp/cot_export.err'),
    _pgx_detached('cot_import', '/psql -h localhost -U martiuser -d cot -q -v ON_ERROR_STOP=0 '
                                f'-c "set synchronous_commit = off" -f {_PGX_DATA} '
                                '>/tmp/cot_import.out 2>/tmp/cot_import.err'),
)
_PGX_CLOUDTAK_SCRIPTS = frozenset((
    'pg_isready -h "$(hostname -i)" -U docker -q',
    'psql -h "$(hostname -i)" -U docker -d gis -tAc "SELECT 1"',                    # 10.1.85 to 10.3.0
    _PGX_READ_PW + 'psql -h "$(hostname -i)" -U docker -d gis -tAc "SELECT 1"',
))

# Plain commands: one pattern for each word, each must match the whole word.
_PGX_COMMANDS = {
    'any': (            # sent to a container found by its image, whatever its name
        ('postgres', '--version'),
        ('pg_isready', '-q'),
    ),
    'tak': (
        (_PGX_BIN + '/postgres', '--version'),
        (_PGX_BIN + '/pg_isready', '-q'),
        ('test', '-x', _PGX_BIN + '/psql'),
        ('df', '-P', '-B1', r'/[A-Za-z0-9_./-]*'),
        ('head', '-c', '300', r'/tmp/cot_(?:dbrefresh|export)\.err'),
        ('wc', '-c', re.escape(_PGX_DATA)),
        ('grep', '-c', re.escape('^INSERT INTO'), re.escape(_PGX_DATA)),
        ('cat', r'/tmp/cot_(?:dbrefresh|export|import)\.rc'),
        ('rm', '-f', r'/tmp/cot_(?:dbrefresh|export|import)\.(?:rc|pw)'),
        ('rm', '-f', re.escape(_PGX_DATA)),
        ('rm', '-f', re.escape(_PGX_DUMP), r'/tmp/cot_dbrefresh\.err'),
        ('cat', re.escape(_PGX_HEALTH_LIST)),
        ('cat', re.escape(_PGX_HEALTH_SUMS)),
        ('sha256sum', '-c', re.escape(_PGX_HEALTH_SUMS)),
        # a file of the image, not of /opt/tak: no `//`, `/./` or `/../`, not through /proc/*/root
        ('sha256sum', '-b', r'(?!.*//|.*/\.\.?(?:/|$))/(?!opt/tak(?:/|$)|proc/).+'),
    ),
    'authentik': (
        ('pg_isready',),
        ('pg_isready', '-U', 'authentik'),
        ('pg_isready', '-d', 'authentik', '-U', 'authentik'),
    ),
    'cloudtak': (),
}

# CloudTAK's own `cloudtak.sh update` (the console's Update button): its backup and its
# count of tables. Its `restore` and `connect` read SQL from standard input: not allowed.
_PGX_CT_URL = re.compile(r'postgres(?:ql)?://[^\s/?#]+@localhost:5432/[A-Za-z_][A-Za-z0-9_]{0,62}')
_PGX_CT_COUNT = "SELECT count(*) FROM information_schema.tables WHERE table_schema = 'public';"

# The one psql that reads standard input: the console sets the database password again
# after a CloudTAK redeploy. The input must be this one statement.
_PGX_CT_PW_PSQL = ['psql', '-U', 'docker', '-d', 'gis', '-v', 'ON_ERROR_STOP=1']
_PGX_CT_PW_SQL = re.compile(rb"ALTER USER docker WITH PASSWORD '[^'\r\n\x00]{1,512}';\n?")

_PGX_PGOPT = r'-c (?:statement_timeout|lock_timeout)=[0-9]{1,9}'
_PGX_ENV = {
    'tak': re.compile(r'PGPASSWORD=.*', re.S),
    'authentik': re.compile(rf'PGOPTIONS={_PGX_PGOPT}(?: {_PGX_PGOPT})*'),
    'cloudtak': re.compile(r'PGPASSWORD=.*', re.S),
}

# SQL that reads or writes a file, starts a program or loads code in the container. The
# console sends none of it. Searches only, no nested repeats: the text is the caller's.
# Not a boundary: SQL can build its text when it runs (DO ... EXECUTE), and no list of words
# stops that.
_PGX_SQL_FORBIDDEN = re.compile(
    r'\blo_(?:import|export)\b|\bpg_read_(?:binary_)?file\b|\bpg_stat_file\b|\bpg_ls_|\bpg_logdir_ls\b'
    r'|\bpg_file_(?:read|write|rename|unlink|sync)\b'
    r'|\bpg_(?:read|write)_server_files\b|\bpg_execute_server_program\b'
    r'|\bplpython|\bplperlu\b|\bpltclu\b|\badminpack\b|\bfile_fdw\b'
    r'|\bdynamic_library_path\b|\b(?:session|local|shared)_preload_libraries\b'
    r'|\b(?:create|alter)\s+extension\b|\balter\s+system\b'
    r'|\blanguage(?:\s+|\s*")(?:c|internal)\b|\b(?:language|load)\s*(?:e|u&)?[\'$]'
    r'|\bpg_create_logical_replication_slot\b'          # its plugin is a library
    r'|\bu&"', re.I)                # U&"..." can spell any of these names in escapes
_PGX_SQL_COPY = re.compile(r'\bcopy\b', re.I)
_PGX_SQL_COPY_FILE = re.compile(r"\bprogram\b|\b(?:to|from)\s*(?:e|u&)?['$]|/\*|--", re.I)
# A comment between two words hides the pair from the list above. Do not remove comments
# here: `select '--'; create extension x` would lose its second statement. When the text has
# a comment mark, the first word with the second word anywhere after it is enough to refuse.
_PGX_SQL_COMMENT = re.compile(r'/\*|--')
_PGX_SQL_PAIRS = tuple((re.compile(a, re.I), re.compile(b, re.I)) for a, b in (
    (r'\b(?:create|alter)\b', r'\bextension\b'),
    (r'\balter\b', r'\bsystem\b'),
    (r'\blanguage\b', r"\b(?:c|internal)\b|['$]"),
    (r'\bload\b', r"['$]"),
))
# The one ALTER SYSTEM the console sends: it clears old settings, only in Authentik's database.
_PGX_AK_RESET = re.compile(r'ALTER SYSTEM RESET ALL;?')


def _pgx_sql_denied(sql):
    """True for SQL text no console call sends (defence in depth, not an SQL parser)."""
    if _PGX_SQL_FORBIDDEN.search(sql):
        return True
    if _PGX_SQL_COMMENT.search(sql):
        for first, second in _PGX_SQL_PAIRS:
            m = first.search(sql)
            if m and second.search(sql, m.end()):
                return True
    m = _PGX_SQL_COPY.search(sql)       # COPY ... PROGRAM / TO 'file' / FROM 'file'; a
    return bool(m and _PGX_SQL_COPY_FILE.search(sql, m.end()))      # comment can hide the quote


def _docker_exec_split(args, what):
    """The words after `docker exec` -> ([(flag, value), ...], [container, command, ...])."""
    walk, flags = _docker_walk_flags(args, _DOCKER_EXEC_VALUE_FLAGS, _DOCKER_EXEC_BOOL_FLAGS, what), []
    while True:
        try:
            flags.append(next(walk))
        except StopIteration as e:
            i = e.value
            break
    if args[i:i + 1] == ['--']:
        i += 1
    return flags, list(args[i:])


def _pgx_kind(ref, what):
    """'tak' / 'authentik' / 'cloudtak' for a database container of the console, else None.
    Docker takes a name (with or without its leading slash) or any prefix of an ID."""
    name = ref.lstrip('/')
    if not name:
        return None                 # docker refuses an empty name itself
    if not _docker_ref_ok(name):
        raise Denied(f'{what}: container name not allowed: {ref[:60]!r}')
    for pat, kind in _PGX_NAMES:
        if pat.fullmatch(name):
            return kind
    if not re.fullmatch(r'[0-9a-f]{1,64}', name):
        return None
    try:
        info = _docker_get('/containers/' + name + '/json')
    except Denied:
        raise Denied(f'{what}: could not read the name of container {name[:12]}') from None
    real = str((info or {}).get('Name') or '').lstrip('/')
    for pat, kind in _PGX_NAMES:
        if pat.fullmatch(real):
            return kind
    return None


def _check_pgx_psql(args, kind, what):
    """Walk the words after `psql` like getopt does. Only the console's flags, and -c is
    required: with it psql reads no commands from standard input. No long options, because
    getopt_long takes any unique prefix of one. The user must be the console's own."""
    want = {'authentik': 'authentik', 'cloudtak': 'docker'}.get(kind)      # tak: the OS user, no -U
    seen, names, i = [], [], 0
    while i < len(args):
        a = args[i]
        i += 1
        if a.startswith('--') or a == '-':
            raise Denied(f'{what}: psql option not allowed: {a[:40]!r}')
        if not a.startswith('-'):
            names.append(a)
            continue
        j = 1
        while j < len(a):
            ch = a[j]
            j += 1
            if ch in 'tAXq':
                continue
            if ch not in 'cdFp' and not (want and ch == 'U') and not (kind == 'cloudtak' and ch == 'v'):
                raise Denied(f'{what}: psql option not allowed: -{ch}')
            if j < len(a):
                v = a[j:]
            elif i < len(args):
                v = args[i]
                i += 1
            else:
                raise Denied(f'{what}: psql -{ch} needs a value')
            seen.append(ch)
            if ch == 'c':
                if v.lstrip().startswith('\\'):
                    raise Denied(f'{what}: psql meta-command denied')
                if _pgx_sql_denied(v) and not (kind == 'authentik' and _PGX_AK_RESET.fullmatch(v)):
                    raise Denied(f'{what}: psql SQL that uses a server file or program denied')
            elif (ch == 'd' and not _PSQL_NAME_RE.fullmatch(v)
                  or ch == 'p' and not re.fullmatch(r'[0-9]{1,5}', v)
                  or ch == 'F' and len(v) > 4
                  or ch == 'U' and v != want
                  or ch == 'v' and v != 'ON_ERROR_STOP=1'):
                raise Denied(f'{what}: psql -{ch} value not allowed')
            break
    # `psql cot -c ...` as postgres: one plain database name. Nowhere else.
    if len(names) > (1 if kind == 'tak' else 0) or not all(_PSQL_NAME_RE.fullmatch(n) for n in names):
        raise Denied(f'{what}: psql argument not allowed')
    if want and 'U' not in seen:
        raise Denied(f'{what}: psql needs -U {want}')
    if 'c' not in seen:
        raise Denied(f'{what}: psql needs -c (inline SQL only)')


def _pgx_password_input_ok(input_b64):
    """True when the request's standard input is the one ALTER USER statement."""
    try:
        data = base64.b64decode(input_b64) if input_b64 else b''        # as _do_exec reads it
    except (ValueError, TypeError):
        return False
    return bool(_PGX_CT_PW_SQL.fullmatch(data))


def _pgx_script_ok(kind, script, patterns=()):
    """True when `script` is one of the console's own `sh -c` texts for this database."""
    return (any(p.fullmatch(script) for p in patterns)
            or hashlib.sha256(script.encode('utf-8', 'surrogatepass')).hexdigest()
            in _PGX_SCRIPT_SHA256.get(kind, ()))


def _check_docker_exec_pg(args, what, input_b64=None, compose=False):
    """`docker exec` / `docker compose exec` into one of the console's database
    containers: only the commands the console sends (see the note above)."""
    flags, words = _docker_exec_split(args, what)
    if not words:
        return                      # no container: docker prints its usage text
    kind = _PGX_SERVICES.get(words[0]) if compose else _pgx_kind(words[0], what)
    if kind is None:
        return
    what = f'{what} ({kind} database)'
    user, detached = None, False
    for k, v in flags:
        if k in ('-i', '--interactive', '-T', '--no-TTY') and v is None:
            continue
        if k in ('-d', '--detach') and v is None and kind == 'tak':
            detached = True
        elif k in ('-u', '--user') and kind == 'tak' and user is None and v in ('postgres', '0'):
            user = v
        elif k in ('-e', '--env') and _PGX_ENV[kind].fullmatch(v):
            continue
        else:
            raise Denied(f'{what}: option not allowed: {k}')
    cmd = words[1:]
    denied = Denied(f'{what}: command not allowed: {(cmd[0] if cmd else "")[:40]!r}')
    script = cmd[2] if len(cmd) == 3 and cmd[:2] == ['sh', '-c'] else None

    if detached:
        if user is None and script is not None and any(p.fullmatch(script) for p in _PGX_TAK_DETACHED):
            return
        raise denied
    if user == '0':
        if script == _PGX_TAK_CHOWN:
            return
        raise denied
    if user == 'postgres':
        if cmd[:1] == ['psql']:
            _check_pgx_psql(cmd[1:], kind, what)
            return
        if cmd == ['createdb', '--owner=martiuser', 'cot']:
            return
        raise denied

    for shape in _PGX_COMMANDS['any'] + _PGX_COMMANDS[kind]:
        if len(shape) == len(cmd) and all(re.fullmatch(p, w) for p, w in zip(shape, cmd)):
            return
    if kind == 'tak':
        if script is not None and _pgx_script_ok(kind, script, _PGX_TAK_SCRIPTS):
            return
        if _pgx_health_ok(cmd):
            return
        if cmd[:3] == ['sh', '-c', _PGX_TAK_WRAPPER]:
            cmd = cmd[3:]           # sh runs "$0" "$@": the words after the script
        if (len(cmd) == 10 and re.fullmatch(_PGX_BIN + '/psql', cmd[0])
                and tuple(cmd[1:9]) == _PGX_TAK_PSQL):
            _check_pgx_psql(['-c', cmd[9]], kind, what)
            return
        raise denied
    if kind == 'cloudtak':
        if script is not None and (script in _PGX_CLOUDTAK_SCRIPTS or _pgx_script_ok(kind, script)):
            return
        if cmd == _PGX_CT_PW_PSQL:
            if _pgx_password_input_ok(input_b64):
                return
            raise Denied(f'{what}: psql standard input is not the one password statement')
        if len(cmd) == 3 and cmd[:2] == ['pg_dump', '-d'] and _PGX_CT_URL.fullmatch(cmd[2]):
            return
        if (len(cmd) == 6 and cmd[:2] == ['psql', '-d'] and _PGX_CT_URL.fullmatch(cmd[2])
                and cmd[3:] == ['-t', '-c', _PGX_CT_COUNT]):
            return
    if cmd[:1] == ['psql']:
        _check_pgx_psql(cmd[1:], kind, what)
        return
    raise denied


# ops #933: the ONE driver-option volume the console may create. A new ATLAS
# deployment backs its Postgres named volume with a bind into its own store
# (`modules/atlas.py::_bind_pg_volume`); without this every new deploy stopped at
# "Reserved store". The shape is exact, the device is checked, nothing else widens.
_ATLAS_VOLUME_ROOTS = tuple(d for d in HOME_MODULE_DIRS + ROOT_MODULE_DIRS
                            if d.rstrip('/').endswith('/atlas'))
_ATLAS_VOLUME_NAME = re.compile(r'^takmdm(-[a-z0-9]+)*_pgdata$')
_ATLAS_VOLUME_OPTS = ('type=none', 'o=bind')


def _check_atlas_pg_volume(rest):
    """`rest` = the words after `docker volume create`. Allow exactly
    `--driver local -o type=none -o device=<ATLAS store>/pgdata -o o=bind <name>`
    (the -o options in any order, `--opt` for `-o`), and refuse everything else.

    The device is the dangerous part: it makes root's docker daemon bind that host
    directory into a volume. It must be `<atlas root>/<deployment>/store/pgdata`
    under an ATLAS module dir, pass the normal path allow-list (which resolves
    symlinks in the console-owned home, so a planted link cannot point it at
    /etc), and the volume must carry the ATLAS Postgres volume name."""
    driver, opts, names = None, [], []
    i = 0
    while i < len(rest):
        tok = rest[i]
        if tok in ('--driver', '-d'):
            if driver is not None or i + 1 >= len(rest):
                raise Denied('docker volume create: --driver given twice or without a value')
            driver = rest[i + 1]
            i += 2
        elif tok in ('-o', '--opt'):
            if i + 1 >= len(rest):
                raise Denied(f'docker volume create {tok}: missing value')
            opts.append(rest[i + 1])
            i += 2
        elif tok.startswith('-'):
            raise Denied(f'docker volume create option denied: {tok} '
                         '(driver options can bind host paths)')
        else:
            names.append(tok)
            i += 1
    if len(names) != 1:
        raise Denied('docker volume create: one name only')
    if driver != 'local':
        raise Denied(f'docker volume create --driver {driver!r} denied (only local)')
    devices = [o[len('device='):] for o in opts if o.startswith('device=')]
    fixed = sorted(o for o in opts if not o.startswith('device='))
    if len(devices) != 1 or fixed != sorted(_ATLAS_VOLUME_OPTS):
        raise Denied('docker volume create: driver options denied '
                     '(only type=none, o=bind and one device= under an ATLAS store)')
    if not _ATLAS_VOLUME_NAME.fullmatch(names[0]):
        raise Denied(f'docker volume create: {names[0]!r} is not an ATLAS Postgres volume')
    device = devices[0]
    p = _abs(device)
    if p != device:
        raise Denied(f'docker volume create: device must be a normalised path: {device}')
    ok = False
    for root in _ATLAS_VOLUME_ROOTS:
        if p.startswith(root):
            parts = p[len(root):].split('/')
            ok = len(parts) == 3 and all(parts) and parts[1:] == ['store', 'pgdata']
            break
    if not ok:
        raise Denied(f'docker volume create: device is not an ATLAS store pgdata path: {device}')
    _path_allowed(p)


def _check_docker_volume(argv):
    """`docker volume create` with driver options can bind any host dir (/etc)
    into a named volume, which then passes the bind-mount check as a NAME.
    Allow a plain `docker volume create <name>`, and (ops #933) the one ATLAS
    Postgres bind volume shape, checked by `_check_atlas_pg_volume`."""
    if len(argv) < 3 or argv[2] != 'create':
        return
    rest = argv[3:]
    if any(tok.startswith('-') for tok in rest):
        _check_atlas_pg_volume(rest)
        return
    if len(rest) > 1:
        raise Denied('docker volume create: one name only')


# ---------------------------------------------------------------------------
# ops #645 W2.5: a volume with a host path is checked again every time root starts
# a container that uses it. `docker volume create` checks the device once
# (_check_atlas_pg_volume), but Docker binds it at each container start, and the
# console owns the folders above it: it could swap `pgdata` for a link to /etc
# after the check, and the next start would mount /etc into a root container.
# ---------------------------------------------------------------------------

def _docker_get(path):
    """GET a Docker Engine API path -> parsed JSON, None for 404 (no such object), or
    None when there is no Docker socket (the rulebook dry runs and tests, where the
    command could not run anyway). Any other answer raises Denied (fail closed)."""
    if not os.path.exists(DOCKER_SOCK):
        return None
    try:
        st, buf = _docker_api('GET', path, timeout=15)
    except OSError as e:
        raise Denied(f'cannot check docker volumes before a start: {e}')
    if st == 404:
        return None
    if st != 200:
        raise Denied(f'cannot check docker volumes before a start: HTTP {st}')
    try:
        return json.loads(buf.decode() or 'null')
    except ValueError:
        raise Denied('cannot check docker volumes before a start: bad answer')


def _docker_ref_ok(ref):
    """A container or volume name/id we put in an API path (no '/', '?', '%')."""
    return bool(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,254}', ref or ''))


def _volume_live_ok(vol):
    """`vol` = a Docker volume object (GET /volumes/NAME). Raise Denied unless it is
    a plain volume (no driver options) or the ATLAS Postgres bind volume whose
    device STILL resolves to itself: no link anywhere below the ATLAS module dir."""
    name = vol.get('Name') or '?'
    opts = vol.get('Options') or {}
    if not opts:
        return
    if (vol.get('Driver') != 'local' or set(opts) != {'type', 'o', 'device'}
            or opts.get('type') != 'none' or opts.get('o') != 'bind'):
        raise Denied(f'volume {name} has driver options root will not mount: {opts}')
    device = opts.get('device') or ''
    try:
        _check_atlas_pg_volume(['--driver', 'local', '-o', 'type=none',
                                '-o', 'device=' + device, '-o', 'o=bind', name])
    except Denied as e:
        raise Denied(f'volume {name} no longer passes the ATLAS check: {e}')
    root = next((r for r in _ATLAS_VOLUME_ROOTS if device.startswith(r)), None)
    if root is None or os.path.islink(root.rstrip('/')):
        raise Denied(f'volume {name}: ATLAS folder is missing or a link')
    want = os.path.realpath(root.rstrip('/')) + '/' + device[len(root):]
    if os.path.realpath(device) != want:
        raise Denied(f'volume {name}: {device} now resolves to {os.path.realpath(device)} '
                     '(a link was planted after the volume was made)')


def _check_volume_names(names):
    for n in names:
        if not _docker_ref_ok(n):
            raise Denied(f'docker volume name not allowed: {n!r}')
        vol = _docker_get('/volumes/' + n)
        if vol is not None:
            _volume_live_ok(vol)


def _check_all_host_volumes():
    """Every volume with driver options (compose can name any volume of the box)."""
    data = _docker_get('/volumes')
    for vol in (data or {}).get('Volumes') or []:
        _volume_live_ok(vol)


def _run_volume_names(args):
    """Named-volume sources in `docker run|create` / `compose run` flags."""
    names = []
    for k, v in _docker_walk_flags(args, _DOCKER_RUN_VALUE_FLAGS, _DOCKER_RUN_BOOL_FLAGS,
                                   'docker run'):
        if k in ('-v', '--volume') and v and ':' in v:
            src = v.split(':', 1)[0]
            if src and not src.startswith('/'):
                names.append(src)
        elif k == '--mount' and v:
            kv = dict(p.partition('=')[::2] for p in v.split(','))
            src = kv.get('source') or kv.get('src') or ''
            if kv.get('type', 'volume') == 'volume' and src:
                names.append(src)
    return names


# `docker start|restart` flags that take a value (the value is not a container name)
_DOCKER_START_VALUE_FLAGS = frozenset(('-t', '--time', '-s', '--signal', '--detach-keys',
                                       '--checkpoint', '--checkpoint-dir'))
_COMPOSE_START_SUBS = frozenset(('up', 'start', 'restart', 'run', 'create'))


def _check_docker_start_volumes(argv):
    """Before root starts a container: the volumes it will mount pass _volume_live_ok.
    argv is already normalised (`docker container start` -> `docker start`)."""
    sub = argv[1]
    if sub in ('run', 'create'):
        _check_volume_names(_run_volume_names(argv[2:]))
    elif sub in ('start', 'restart'):
        args, skip = argv[2:], False
        for c in args:
            if skip:
                skip = False
                continue
            if c.startswith('-'):
                skip = c in _DOCKER_START_VALUE_FLAGS     # `--time=5` carries its own value
                continue
            if not _docker_ref_ok(c):
                raise Denied(f'docker {sub}: container name not allowed: {c!r}')
            info = _docker_get('/containers/' + c + '/json')
            names = [m.get('Name') for m in (info or {}).get('Mounts') or []
                     if m.get('Type') == 'volume' and m.get('Name')]
            _check_volume_names(names)
    elif sub == 'compose':
        csub, _ = _docker_compose_split(argv)
        if csub in _COMPOSE_START_SUBS:
            _check_all_host_volumes()


# ---------------------------------------------------------------------------
# ops #645 W2.5: `docker build` and `docker load` read host files as root (the
# build context, -f, load -i). `docker build -t x /root` put root's files into an
# image the console can read. Every such path must resolve (links followed) inside
# a tree the console works in: its home (module dirs, the TAK bundle, the ETL
# source cache), its own repo (the ETL shim), or a root-era module dir.
# ---------------------------------------------------------------------------
_BUILD_VALUE_FLAGS = frozenset((
    '-t', '--tag', '-f', '--file', '--label', '--build-arg', '--network', '--target',
    '--platform', '--cache-from', '--cache-to', '-o', '--output', '--progress',
    '--add-host', '-m', '--memory', '--memory-swap', '--shm-size', '--ulimit',
    '--cpu-shares', '-c', '--cpuset-cpus', '--cpuset-mems', '--cpu-period', '--cpu-quota',
    '--isolation', '--builder', '--attest', '--sbom', '--provenance', '--annotation',
    '--allow', '--call', '--no-cache-filter',
))
_BUILD_BOOL_FLAGS = frozenset(('--no-cache', '--pull', '--rm', '--force-rm', '-q', '--quiet',
                               '--squash', '--compress', '--load', '--push', '--check'))
# Read or write a host file as root, and no console call site uses them.
_BUILD_DENY_FLAGS = {
    '--secret': 'makes root read a host file into the build',
    '--ssh': 'hands the build a host key or agent socket',
    '--build-context': 'adds another host folder to the build',
    '--iidfile': 'makes root write a host file',
    '--metadata-file': 'makes root write a host file',
    '--cgroup-parent': 'moves the build out of Docker\'s own cgroup',
    '--security-opt': 'changes the build sandbox',
}


def _build_read_roots():
    roots = [h for h in _HOME_ROOTS] + [d.rstrip('/') for d in ROOT_MODULE_DIRS]
    if CONSOLE_REPO_DIR and CONSOLE_REPO_DIR != '/nonexistent':
        roots.append(CONSOLE_REPO_DIR)
    return roots


def _effective_cwd(cwd):
    """The folder _do_exec really runs in: the request's cwd only when it is an
    existing folder, else the broker's own (/). The check must use the same one, or
    `cwd=<missing folder in home>` + `docker build .` passed and then read `/`."""
    if cwd and isinstance(cwd, str) and os.path.isdir(cwd):
        return cwd
    return '/'


def _build_is_remote(path):
    return path == '-' or bool(re.match(r'^(https?|git|ssh)://|^git@|^github\.com/', path))


def _check_build_read_path(path, cwd, what):
    """`path` (relative to the effective cwd) must resolve inside a build root."""
    if _build_is_remote(path):
        return                         # stdin, or a remote context: no host file
    if '\x00' in path:
        raise Denied(f'{what}: NUL in path')
    full = path if path.startswith('/') else os.path.join(_effective_cwd(cwd), path)
    for root in _build_read_roots():
        if _within_realpath(full, root):
            return
    raise Denied(f'{what} reads a host path outside the console\'s folders: {path}')


def _docker_build_read_slots(argv):
    """argv normalised (`docker image build` -> `docker build`). Yields
    (index in argv, prefix, path, what) for every host path root will read: the build
    context(s), -f, and load -i. `prefix` is what goes before the path in that argv
    word ('' for a separate word, '--file=' / '-f' for an attached value).
    Raises Denied for the build flags that read or write other host files."""
    sub = argv[1]
    if sub == 'load':
        i = 2
        while i < len(argv):
            tok = argv[i]
            k, v = _flag_split(tok)
            if k in ('-i', '--input'):
                if v is None:
                    yield i + 1, '', (argv[i + 1] if i + 1 < len(argv) else ''), 'docker load -i'
                    i += 2
                    continue
                yield i, k + '=', v, 'docker load -i'
            elif tok.startswith('-i') and len(tok) > 2 and not tok.startswith('--'):
                yield i, '-i', tok[2:], 'docker load -i'
            elif k == '--platform' and v is None:
                i += 1
            i += 1
        return
    start = 2
    if sub == 'buildx':
        if len(argv) < 3 or argv[2] not in ('build', 'b'):
            return                     # buildx ls / inspect / use: no host files
        start = 3
    i = start
    while i < len(argv):
        tok = argv[i]
        if tok == '--':
            for j in range(i + 1, len(argv)):
                yield j, '', argv[j], f'docker {sub} context'
            return
        if tok.startswith('-') and tok != '-':
            k, v = _flag_split(tok)
            pre = k + '='
            if not tok.startswith('--') and len(tok) > 2 and tok[:2] in ('-f', '-t', '-o', '-m', '-c'):
                k, v, pre = tok[:2], tok[2:], tok[:2]
            if k in _BUILD_DENY_FLAGS:
                raise Denied(f'docker {sub} {k} denied: {_BUILD_DENY_FLAGS[k]}')
            if k in _BUILD_VALUE_FLAGS and v is None:
                if k in ('-f', '--file') and i + 1 < len(argv) and argv[i + 1] != '-':
                    yield i + 1, '', argv[i + 1], f'docker {sub} -f'
                i += 2
                continue
            if k in ('-f', '--file') and v not in (None, '-'):
                yield i, pre, v, f'docker {sub} -f'
            i += 1
            continue
        yield i, '', tok, f'docker {sub} context'
        i += 1


def _check_docker_build_reads(argv, cwd):
    for _i, _pre, path, what in _docker_build_read_slots(argv):
        _check_build_read_path(path or '', cwd, what)


def _docker_build_realpaths(argv, cwd):
    """ops #645 W2.5: like _docker_bind_realpaths, for `docker build|buildx build|load`:
    the context, -f and -i become the absolute resolved path the check passed, from
    the same working folder _do_exec runs in. Anything unusual: argv unchanged (the
    check already ran)."""
    if not argv or os.path.basename(argv[0]) != 'docker' or len(argv) < 3:
        return argv
    a = list(argv)
    if a[1] == 'image' and len(a) > 2 and a[2] in ('build', 'load'):
        a = [a[0], a[2]] + a[3:]
        off = 1
    else:
        off = 0
    if a[1] not in ('build', 'buildx', 'load'):
        return argv
    out = list(argv)
    try:
        for i, pre, path, _what in _docker_build_read_slots(a):
            if not path or _build_is_remote(path):
                continue
            full = path if path.startswith('/') else os.path.join(_effective_cwd(cwd), path)
            out[i + off] = pre + os.path.realpath(full)
    except Denied:
        return argv
    return out


def _check_docker_build_save(argv):
    """`docker save -o PATH` and `docker build -o PATH` write a host file as root;
    `buildx --allow security.insecure` runs privileged build steps. Path-check the
    output and refuse the insecure entitlement."""
    for i, tok in enumerate(argv[2:], start=2):
        k, v = _flag_split(tok)
        if k in ('-o', '--output'):
            if v is None:
                v = argv[i + 1] if i + 1 < len(argv) else ''
            dest = v
            if argv[1] in ('build', 'buildx') and ('dest=' in v or 'type=' in v):
                dest = ''
                for part in v.split(','):
                    if part.startswith('dest='):
                        dest = part.split('=', 1)[1]
                if not dest:
                    continue            # type=image / type=registry: no host file
            if dest == '-':
                continue
            _path_allowed(dest)
            if _tak_no_bulk_write(dest):                         # ops #3048
                raise Denied(f'docker {argv[1]}: no output into the TAK Server folder: {dest}')
        if k == '--allow' or (k.startswith('--allow') and 'insecure' in tok):
            raise Denied(f'docker {argv[1]} --allow denied (privileged build steps)')
        if argv[1] == 'buildx' and k in ('--driver-opt', '--buildkitd-flags'):
            raise Denied(f'docker buildx {k} denied')


def _docker_compose_split(argv):
    """['docker','compose', <compose flags…>, SUB, <sub args…>] → (SUB, sub args)."""
    i = 2
    while i < len(argv):
        a = argv[i]
        if a.startswith('-'):
            k, v = _flag_split(a)
            if k in _DOCKER_VALUE_FLAGS and v is None:
                i += 1
            i += 1
            continue
        return a, argv[i + 1:]
    return None, []


def _check_docker_compose(argv, input_b64=None):
    """`docker compose run` takes the same host-power flags as `docker run`
    (-v /:/host, --cap-add …), and `compose exec` takes --privileged. W0 checks
    those flags. The compose FILE itself is not validated yet (W3)."""
    sub, rest = _docker_compose_split(argv)
    if sub == 'run':
        _check_docker_container_flags(rest, 'docker compose run', compose=True)
    elif sub == 'exec':
        _check_docker_exec_flags(rest, 'docker compose exec')
        _check_docker_exec_pg(rest, 'docker compose exec', input_b64, compose=True)     # ops #2982
    elif sub == 'cp':
        raise Denied('docker compose cp denied (use docker cp, which is path-checked)')


# docker cp: only these flags. -L/--follow-link makes the CLI follow a symlink in
# the source path, which turns a console-planted link into a read of any file.
_DOCKER_CP_FLAGS = {'-a', '--archive', '-q', '--quiet'}


def _docker_cp_is_container(arg):
    """docker's own rule: a path that starts with / or . is local; otherwise
    NAME:PATH (NAME without a slash) is a container path."""
    if arg == '-' or arg.startswith(('/', '.')):
        return False
    head, sep, _ = arg.partition(':')
    return bool(sep) and bool(head) and '/' not in head


def _docker_cp_parts(argv):
    """-> (src, dst, src_is_container) or raise Denied."""
    pos = []
    for tok in argv[2:]:
        if tok.startswith('-') and tok != '-':
            if tok not in _DOCKER_CP_FLAGS:
                raise Denied(f'docker cp option denied: {tok}')
            continue
        pos.append(tok)
    if len(pos) != 2:
        raise Denied('docker cp needs exactly SRC and DEST')
    src, dst = pos
    sc, dc = _docker_cp_is_container(src), _docker_cp_is_container(dst)
    if sc == dc:
        raise Denied('docker cp: exactly one side must be a container path')
    return src, dst, sc


def _docker_cp_host_direct(path, readonly):
    """True when ROOT may touch this host path itself: '-' (stdin/stdout) or a path
    the read/write allowlist admits. Any other host path is still allowed, but the
    host side then runs as the console user (see _docker_cp_staged), so it can
    reach only what that user can reach anyway."""
    if path == '-':
        return True
    try:
        p = _path_allowed(path, readonly=readonly)
    except Denied:
        return False
    # ops #645 W2.5: root never writes a unit, a validated config file or a root-run
    # script from a container (`docker cp c:/x /etc/systemd/system/evil.service`,
    # `docker cp c:/x /opt/tak-guarddog/<script>`). The unit checker and the Guard
    # Dog lock only see `write` and the coreutils, so the copy goes through the
    # console user instead, who cannot write those root-owned places.
    if not readonly and (_root_runs(p) or _tak_no_bulk_write(p)):     # ops #3048
        return False
    # ops #3049: the same for the four scripts `tak` sources: their text is checked in `write`
    if not readonly and p in _OPT_TAK_SCRIPTS:
        return False
    return True


def _check_docker_cp(argv):
    """`docker cp` runs as root, so its HOST side was a read or write of any file
    (`docker cp c:/x /etc/sudoers.d/x` = root). The host path must be absolute or
    '-'. Allowlisted paths run as before; anything else is staged through the
    console user by _do_exec (no root access to that path at all)."""
    src, dst, src_is_container = _docker_cp_parts(argv)
    host = dst if src_is_container else src
    if host != '-':
        p = _abs(host)                  # absolute, no NUL, no '..'
        # The deny-list is never a docker cp target or source, staged or not.
        if p in PATH_DENY_EXACT or any(p.startswith(d) for d in PATH_DENY_PREFIX):
            raise Denied(f'docker cp host path is in the deny-list: {p}')


def _docker_cp_staged(argv, timeout):
    """Run a `docker cp` whose host path is NOT on the allowlist, without root ever
    opening that path. Root copies between the container and a fresh root-owned
    staging dir; the console user (setuid child, its own permissions) copies between
    the staging dir and the host path. Returns a subprocess.CompletedProcess.

    host -> container: user `cp -rP SRC STAGE/` ; root re-owns STAGE ;
                       root `docker cp STAGE/<name> C:PATH`
    container -> host: root `docker cp C:PATH STAGE/` ; STAGE handed to the user ;
                       user `cp -rP STAGE/<name> DEST`"""
    src, dst, src_is_container = _docker_cp_parts(argv)
    flags = [t for t in argv[2:] if t in _DOCKER_CP_FLAGS]
    pw = pwd.getpwnam(BROKER_USER)
    os.makedirs(_CP_STAGE_ROOT, mode=0o711, exist_ok=True)
    if os.path.islink(_CP_STAGE_ROOT) or not os.path.isdir(_CP_STAGE_ROOT):
        raise Denied('docker cp staging dir is not a plain directory')
    os.chown(_CP_STAGE_ROOT, 0, 0)
    os.chmod(_CP_STAGE_ROOT, 0o711)
    stage = tempfile.mkdtemp(prefix='cp-', dir=_CP_STAGE_ROOT)   # root 0700
    user_env = {'PATH': BROKER_TRUSTED_PATH, 'LC_ALL': 'C', 'HOME': '/'}

    def _as_user(cmd):
        return subprocess.run(cmd, capture_output=True, timeout=timeout, cwd='/',
                              env=user_env, user=pw.pw_uid, group=pw.pw_gid,
                              extra_groups=[])

    def _own_tree(top, uid, gid):
        for d, dirs, files in os.walk(top, followlinks=False):
            for n in dirs + files:
                os.lchown(os.path.join(d, n), uid, gid)
        os.lchown(top, uid, gid)

    docker = shutil.which('docker', path=BROKER_TRUSTED_PATH) or 'docker'
    try:
        if src_is_container:
            cpath = src.split(':', 1)[1]
            dot = cpath.endswith('/.')
            name = 'content' if dot else (os.path.basename(cpath.rstrip('/')) or 'content')
            if dot:
                os.mkdir(os.path.join(stage, 'content'), 0o700)
            r = subprocess.run([docker, 'cp'] + flags + [src, stage + '/'],
                               capture_output=True, timeout=timeout)
            if r.returncode != 0:
                return r
            _own_tree(stage, pw.pw_uid, pw.pw_gid)
            staged = os.path.join(stage, name) + ('/.' if dot else '')
            return _as_user(['cp', '-rP', '--', staged, dst])
        # host -> container
        os.chown(stage, pw.pw_uid, pw.pw_gid)
        norm = src.rstrip('/')
        dot = norm.endswith('/.')
        base = os.path.basename(norm[:-2] if dot else norm) or 'content'
        r = _as_user(['cp', '-rP', '--no-preserve=ownership', '--',
                      norm[:-2] if dot else norm, os.path.join(stage, base)])
        if r.returncode != 0:
            return r
        _own_tree(stage, 0, 0)
        os.chmod(stage, 0o700)
        staged = os.path.join(stage, base) + ('/.' if dot else '')
        if src.endswith('/') and not dot:
            staged += '/'
        return subprocess.run([docker, 'cp'] + flags + [staged, dst],
                              capture_output=True, timeout=timeout)
    finally:
        shutil.rmtree(stage, ignore_errors=True)


# tmpfs, root 0711: the console user can enter its own staging dir but not list others.
_CP_STAGE_ROOT = '/run/takwerx-broker-cp'


def _docker_cp_needs_stage(argv):
    """True for a docker cp whose host side is not on the allowlist."""
    if not argv or os.path.basename(argv[0]) != 'docker' or len(argv) < 2:
        return False
    a = list(argv)
    if a[1] == 'container' and len(a) > 2 and a[2] == 'cp':
        a = [a[0], 'cp'] + a[3:]
    if a[1] != 'cp':
        return False
    try:
        src, dst, src_is_container = _docker_cp_parts(a)
    except Denied:
        return False
    if src_is_container:
        return not _docker_cp_host_direct(dst, readonly=False)
    return not _docker_cp_host_direct(src, readonly=True)


# Bind sources `docker compose run` may use beyond the generic check: the console
# user's own home and /tmp (CloudTAK's build step mounts both — audit logs on test6
# and test12). A root container with a rw bind of a console-writable dir is still
# near-root (setuid drop); W3 replaces this with a validated compose model.
_COMPOSE_RUN_BIND_OK = (_CONV_HOME, '/tmp')


def _check_docker_mount(spec, mount_flag=False, compose=False):
    """Reject bind mounts of sensitive host paths in a -v/--mount spec."""
    src = ''
    if mount_flag or spec.startswith('type='):  # --mount form: key=value,…
        kind = 'volume'
        for part in spec.split(','):
            k, _, v = part.partition('=')
            k = k.strip()
            if k in ('source', 'src'):
                src = v
            elif k == 'type':
                kind = v
            elif k.startswith('volume-opt') or k == 'volume-driver':
                # ops #645 W0: an inline volume with driver options can bind any
                # host path (o=bind,device=/etc) under a volume NAME.
                raise Denied(f'docker --mount {k} denied (can bind host paths)')
        if kind == 'bind' and not src.startswith('/'):
            raise Denied(f'docker --mount bind source must be absolute: {src!r}')
    else:                          # -v form: SRC:DST[:opts]
        if ':' not in spec:
            return                 # `-v /data`: an anonymous volume at a container path
        src = spec.split(':', 1)[0]
    if src.startswith(('.', '~')) or ('/' in src and not src.startswith('/')):
        # relative host path: resolved against a cwd the caller chooses
        raise Denied(f'docker bind mount with a relative host path denied: {src}')
    if not src.startswith('/'):
        return                     # named volume, not a host bind
    real = os.path.normpath(src)
    if compose:
        for ok in _COMPOSE_RUN_BIND_OK:
            if real == ok or real.startswith(ok + '/'):
                if _within_realpath(src, ok):
                    return
                raise Denied(f'docker compose run bind escapes {ok} via symlink: {src}')
    # The console's own TAK bundle dir is the LEGIT /opt/tak source mount — it is
    # under takwerx's HOME (not a root /opt path) only because the non-root
    # console unzips it there. Allow this one subtree before the /home denial, but
    # require realpath containment: the dir is console-WRITABLE, so a lexical match
    # alone would let a planted symlink (bundle/x -> /etc) root-mount any host path
    # into a root-running container. realpath follows the symlink and re-checks.
    if real == TAK_BUNDLE_DIR or real.startswith(TAK_BUNDLE_DIR + '/'):
        if _within_realpath(src, TAK_BUNDLE_DIR):
            return
        raise Denied(f'docker bind mount escapes bundle dir via symlink: {src}')
    # ops #645 W2.5: an ALLOW list. The old deny list (/, /etc, /root, /home, /usr,
    # …) missed /var, /opt, /srv and /mnt: `-v /var:/v` reached root's crontab, the
    # dpkg maintainer scripts and the broker's own state, `-v /opt:/o` the Guard Dog
    # scripts. Besides the TAK bundle above (and the compose run carve-out), a bind
    # source must now be one of:
    #   - a single regular file directly in /tmp (the CloudTAK Marketplace step
    #     binds its /tmp/ctak-*.yml and .cjs files; /tmp is sticky and world-
    #     writable, so the kernel's protected_symlinks stops root from following a
    #     link the console puts there later).
    # Nothing else: module dirs were refused before (/home and /root were on the old
    # deny list), and no `docker run` call site binds them or a system path (the
    # read-only binds CloudTAK uses come from its compose file, W3). Harvest: test6
    # and test12 audit logs Nov 9-19 2026 (docker run/create/compose run), and the
    # docker run call sites in app.py.
    parts = real.split('/')
    if len(parts) == 3 and parts[1] == 'tmp' and parts[2]:
        try:
            st = os.lstat(real)
        except OSError:
            st = None
        if st is not None and stat.S_ISREG(st.st_mode) and st.st_nlink == 1:
            return
        raise Denied(f'docker bind mount from /tmp must be an existing plain file: {src}')
    raise Denied(f'docker bind mount of a host path outside the TAK bundle and /tmp '
                 f'files denied: {src}')


def _docker_bind_realpaths(argv):
    """ops #645 W2.5 (Security review 2): the broker checked the RESOLVED bind source,
    so Docker gets that path, not the console's spelling of it. A folder the console
    swaps for a link after the check is then not followed at the top level. Only
    `docker run|create` (also `docker container run|create`) absolute -v/--mount
    bind sources change; everything else is returned as it came."""
    if not argv or os.path.basename(argv[0]) != 'docker' or len(argv) < 3:
        return argv
    head = 2
    if argv[1] == 'container' and len(argv) > 3:
        head = 3
    if argv[head - 1] not in ('run', 'create'):
        return argv
    out = list(argv)
    i = head
    while i < len(out):
        tok = out[i]
        if tok == '--' or not tok.startswith('-'):
            break
        k, v = _flag_split(tok)
        if k in ('-v', '--volume', '--mount'):
            j, val = (i, v) if v is not None else (i + 1, out[i + 1] if i + 1 < len(out) else '')
            new = _bind_spec_realpath(val, k == '--mount')
            if new != val:
                out[j] = (k + '=' + new) if v is not None else new
            i = j + 1
            continue
        if k in _DOCKER_RUN_VALUE_FLAGS and v is None:
            i += 2
            continue
        i += 1
    return out


def _bind_spec_realpath(spec, mount_flag):
    if mount_flag or spec.startswith('type='):
        parts = spec.split(',')
        for n, p in enumerate(parts):
            k, sep, v = p.partition('=')
            if k.strip() in ('source', 'src') and v.startswith('/'):
                parts[n] = k + sep + os.path.realpath(v)
        return ','.join(parts)
    if ':' not in spec or not spec.startswith('/'):
        return spec
    src, rest = spec.split(':', 1)
    return os.path.realpath(src) + ':' + rest


def check_exec(argv, cwd=None, has_stdin=False, input_b64=None):
    """Validate an exec request against the rulebook. Returns the argv to run or
    raises Denied. argv must be a non-empty list of strings. `cwd` is the
    request's working directory — path-checked coreutils resolve their path
    args against it so a relative arg + cwd=/etc cannot escape the allowlist.
    `has_stdin` says the request carries standard input for the process
    (`input_b64`): a rule that reads the argv text for content can refuse it.
    `input_b64` is that input itself, for the one rule that reads it (ops #2982)."""
    if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
        raise Denied('argv must be a non-empty list of strings')
    base = os.path.basename(argv[0])
    # `runuser` is a privilege pivot (in EXEC_DENY) — but TAK Server generates its
    # certs as the unprivileged `tak` service user (the scripts are tak-owned, mode
    # 0500; the non-root console has no su/sudo). Carve a TIGHT exception BEFORE the
    # deny check: only `runuser -u tak -- <TAK cert script | keytool>`.
    if base == 'runuser':
        _check_runuser(argv, has_stdin=has_stdin, cwd=cwd)
        return argv
    # `bash` is denied (arbitrary shell) — but TAK ships ONE fixed root setup
    # script, apply-selinux.sh (compiles + `semodule -i` of TAK's own policy). It
    # uses sudo internally so it must run as root. Allow ONLY that exact script.
    if base == 'bash':
        _check_bash(argv)
        return argv
    # `flock` runs any command it is given, so it is not on the allow-list. ONE exact
    # argv: stop fail2ban while holding the ufw lock. The console sends it once per box,
    # when it moves fail2ban's jails from the stock unlocked `ufw` action to the locked
    # `infratak-ufw` action: that stop unbans every IP through the OLD action, and holding
    # the lock keeps every other ufw writer out while it does.
    if base == 'flock':
        if argv != FLOCK_F2B_STOP_ARGV:
            raise Denied('flock: only the fail2ban stop under the ufw lock is allowed')
        return argv
    if base in EXEC_DENY:
        raise Denied(f'binary is denied: {base}')
    if base not in EXEC_ALLOW:
        raise Denied(f'binary not in allow-list: {base}')
    if base == 'systemctl':
        _check_systemctl(argv)
    elif base == 'systemd-run':
        _check_systemd_run(argv)
    elif base == 'docker':
        _check_docker(argv, cwd, input_b64)
    elif base in ('apt', 'apt-get', 'dnf', 'yum'):
        _check_pkgmgr(argv)
    elif base == 'semanage':
        _check_semanage(argv)
    elif base == 'semodule':
        _check_semodule(argv)
    elif base == 'chcon':
        _check_chcon(argv, cwd)
    elif base == 'gpg':
        _check_gpg(argv)
    elif base == 'git':
        _check_git(argv)
    elif base == 'find':
        _check_find(argv)
    elif base == 'install':
        _check_install(argv)
    elif base == 'cp':
        _check_cp(argv, cwd)
    elif base == 'sysctl':
        _check_sysctl(argv)
    elif base == 'iw':
        _check_iw(argv)
    elif base == 'netplan':
        _check_netplan(argv)
    elif base == 'nmcli':
        _check_nmcli(argv)
    elif base == 'wg':
        _check_wg(argv)
    elif base == 'pg_lsclusters':
        _check_pg_lsclusters(argv)
    elif base == 'wpa_cli':
        _check_wpa_cli(argv)
    elif base == 'chown':
        _check_chown(argv, cwd)
    elif base == 'ip':
        _check_ip(argv)
    elif base == 'dpkg':
        _check_dpkg(argv)
    elif base == 'fail2ban-client':
        _check_fail2ban_client(argv)
    elif base == 'postconf':
        _check_postconf(argv)
    elif base in PATH_CHECKED_BINS:
        _check_path_args(base, argv, cwd)
    return argv


def _check_chown(argv, cwd=None):
    """chown: path-checked like the other coreutils — plus ONE exact carve-out
    for the v10.1.4 repo-ownership self-heal. Root-shell git operations leave
    root-owned entries inside the takwerx-owned console repo; git-as-takwerx
    then cannot unlink files under them and Update Now half-applies: HEAD moves
    while the blocked files keep OLD content, and the box silently runs mixed
    versions (test8 2026-07-18: broker + flows.json stayed 10.1.3 under a
    10.1.4 HEAD). The console repairs that with exactly:

        chown -R -h takwerx:takwerx <CONSOLE_REPO_DIR>

    Safety: the target must equal the broker's OWN repo root (from SELF_PATH,
    never client input, rejected if the root itself is a symlink), the owner is
    pinned to BROKER_USER, and -h is REQUIRED so symlinks are re-owned, never
    followed (the repo is console-writable — a followed link could re-own an
    arbitrary root path). This grants nothing beyond re-asserting the design
    invariant "the console owns its repo". Every other chown shape falls
    through to the standard path allowlist."""
    if (len(argv) == 5
            and argv[1] == '-R' and argv[2] == '-h'
            and argv[3] == f'{BROKER_USER}:{BROKER_USER}'
            and os.path.normpath(argv[4]) == CONSOLE_REPO_DIR
            and not os.path.islink(CONSOLE_REPO_DIR)):
        return
    _check_path_args('chown', argv, cwd)


_IFACE_RE = re.compile(r'^[A-Za-z0-9_.:][A-Za-z0-9_.:-]{0,14}$')  # no leading '-' (option smuggling)


def _check_iw(argv):
    """iw: read-only wireless inspection ONLY — `iw dev` (list interfaces),
    `iw dev <iface> scan` (active scan) and `iw dev <iface> scan dump` (cached
    results, no radio activity). Every state-changing shape (set txpower,
    interface add/del, connect, reg set, …) is denied. v10.1.0 Leg 6."""
    rest = argv[1:]
    if rest == ['dev']:
        return
    if len(rest) == 3 and rest[0] == 'dev' and rest[2] == 'scan' and _IFACE_RE.fullmatch(rest[1]):
        return
    if len(rest) == 4 and rest[0] == 'dev' and rest[2] == 'scan' and rest[3] == 'dump' and _IFACE_RE.fullmatch(rest[1]):
        return
    raise Denied('iw: only `iw dev` and `iw dev <iface> scan [dump]` allowed')


def _check_wpa_cli(argv):
    """wpa_cli: only the shapes the "use this saved network now" flow issues:
      wpa_cli -i <iface> list_networks           (read)
      wpa_cli -i <iface> select_network <id>     (id = digits only)
      wpa_cli -i <iface> enable_network all|<id>
    Everything else — set_network (could set a psk/identity), add/remove_network,
    save_config, p2p, wps, raw `set` — is denied. iface matches the strict regex;
    the network id is numeric; `enable_network` takes `all` or a numeric id."""
    r = argv[1:]
    if len(r) >= 3 and r[0] == '-i' and _IFACE_RE.fullmatch(r[1]):
        verb = r[2]
        rest = r[3:]
        if verb == 'list_networks' and not rest:
            return
        if verb == 'select_network' and len(rest) == 1 and rest[0].isdigit():
            return
        if verb == 'enable_network' and len(rest) == 1 and (rest[0] == 'all' or rest[0].isdigit()):
            return
    raise Denied('wpa_cli: only list_networks / select_network <id> / enable_network are allowed')


def _check_wg(argv):
    """wg: read-only `wg show …` ONLY. Every mutating subcommand (set, setconf,
    addconf, syncconf, genkey, genpsk, pubkey) is denied — the console reads tunnel
    status/handshake age; it never reconfigures WireGuard (that's the anchor
    bootstrap's job, run as root)."""
    if len(argv) >= 2 and argv[1] == 'show':
        return
    raise Denied('wg: only `wg show` is allowed')


def _check_pg_lsclusters(argv):
    """pg_lsclusters: exactly `pg_lsclusters --no-header` (v10.2.8 W5b). Read-only, but
    gated to the one shape the console issues — `-s` / `--json` / anything else is
    denied rather than reasoned about."""
    if list(argv[1:]) == ['--no-header']:
        return
    raise Denied('pg_lsclusters: only `pg_lsclusters --no-header` is allowed')


def _check_netplan(argv):
    """netplan: `generate` (validate) and `apply` only, with NO further args —
    the console's WiFi add validates-before-apply with a backup/restore. The
    YAML content itself arrives via the path-checked install/cp under
    /etc/netplan/, so this cannot apply a file the path rules didn't admit.
    `netplan set`/`try --state`/anything else is denied."""
    if len(argv) == 2 and argv[1] in ('generate', 'apply'):
        return
    raise Denied('netplan: only `netplan generate` / `netplan apply` allowed')


def _check_nmcli(argv):
    """nmcli: exactly the WiFi-card shapes (NetworkManager boxes):
      nmcli dev wifi rescan
      nmcli -t -f SSID,SIGNAL dev wifi list
      nmcli -t -f NAME,TYPE connection show
      nmcli connection add type wifi con-name <ssid> ifname <iface|*> ssid <ssid>
            connection.autoconnect yes [wifi-sec.key-mgmt wpa-psk wifi-sec.psk <psk>]
      nmcli connection modify <ssid> wifi-sec.psk <psk>
    `connection add` creates a PROFILE and activates nothing — deliberately NOT
    `dev wifi connect`, which switches the live network (can drop the console's
    own uplink) and fails for out-of-range SSIDs (breaks pre-provision). Free
    args (ssid/iface/psk) must not start with '-' — no option injection. Every
    other nmcli verb (con up/down/delete, radio, device set, …) is denied."""
    rest = argv[1:]
    if rest == ['dev', 'wifi', 'rescan']:
        return
    if rest in (['-t', '-f', 'SSID,SIGNAL', 'dev', 'wifi', 'list'],
                ['-t', '-f', 'NAME,TYPE', 'connection', 'show']):
        return

    def _free(a):
        return bool(a) and not a.startswith('-')
    # v10.1.28: the console ALSO pins `ipv4.may-fail no` on the profile (added
    # 10.1.2 / 6a89690 — without it an IPv6-only associate that never gets a v4
    # lease reports success). The broker was never taught that shape, so the argv
    # became 14/18 long against a 12/16 allowlist and EVERY "Add Network" has been
    # denied on a non-root NetworkManager box since. Shipped that way since v10.1.2;
    # caught by T&E on nuc 2026-08-09 — the only born-non-root box, which is the
    # entire reason that box is a required part of the quorum.
    #
    # Parsed positionally rather than by length so the two optional tails can
    # appear independently, and so the next knob does not silently re-break it.
    # Everything matched here is a fixed literal except ssid/iface/psk, each of
    # which still goes through _free() — no option injection.
    if (len(rest) >= 12
            and rest[0:5] == ['connection', 'add', 'type', 'wifi', 'con-name']
            and _free(rest[5]) and rest[6] == 'ifname'
            and (rest[7] == '*' or _IFACE_RE.fullmatch(rest[7]))
            and rest[8] == 'ssid' and _free(rest[9])
            and rest[10:12] == ['connection.autoconnect', 'yes']):
        tail = rest[12:]
        if tail[0:2] == ['ipv4.may-fail', 'no']:      # optional, fixed literals
            tail = tail[2:]
        if not tail:                                   # open network
            return
        if (len(tail) == 4
                and tail[0:3] == ['wifi-sec.key-mgmt', 'wpa-psk', 'wifi-sec.psk']
                and _free(tail[3])):                   # WPA-PSK network
            return
    if (len(rest) == 5 and rest[0:2] == ['connection', 'modify']
            and _free(rest[2]) and rest[3] == 'wifi-sec.psk' and _free(rest[4])):
        return
    # v10.1.0 Leg 6c: forget a saved network.  nmcli connection delete <name>
    if len(rest) == 3 and rest[0:2] == ['connection', 'delete'] and _free(rest[2]):
        return
    # v10.1.0 Leg 6c: switch to a saved network.  nmcli connection up <name>
    if len(rest) == 3 and rest[0:2] == ['connection', 'up'] and _free(rest[2]):
        return
    raise Denied('nmcli: only the WiFi scan/list/profile-add/delete/up shapes are allowed')


def _check_pkgmgr(argv):
    """apt/dnf/yum: allow only the package subcommands the console uses, and
    block the `-o`/`--setopt` hook-command vector (e.g.
    `apt-get -o APT::Update::Pre-Invoke::=cmd`). Installing a package still runs
    its root post-install script — that residual is inherent to package mgmt."""
    # The ONLY --setopt permitted: clean_requirements_on_remove (a benign bool
    # controlling dependency cleanup on `dnf remove takserver`; cannot run code).
    # Every other -o/--setopt — especially the Pre-Invoke/hook vectors — is denied.
    SAFE_SETOPT = 'clean_requirements_on_remove'
    # Ops #152: the read-only OS-updates check (`dnf -C check-update`) skips a
    # repo it cannot read instead of failing whole. Allowed ONLY as this exact
    # literal — a boolean that cannot name a file, URL or command.
    # ops #1872: `localpkg_gpgcheck=1` makes dnf check the signature of a package given by URL or path
    # (it does not unless asked). A boolean that only ever TIGHTENS the check and names no file, URL or
    # command, the same class as the one above.
    SAFE_SETOPT_EXACT = {'skip_if_unavailable=True', 'localpkg_gpgcheck=1'}
    sub = None
    for a in argv[1:]:
        # -o KEY=VAL / --option / --setopt run arbitrary config incl. exec hooks
        if a.startswith('--setopt='):
            if a.split('=', 1)[1] in SAFE_SETOPT_EXACT:
                continue
            key = a.split('=', 1)[1].split('=', 1)[0].strip()
            if key != SAFE_SETOPT:
                raise Denied(f'{argv[0]}: --setopt {key} not allowed')
            continue
        if a in ('-o', '--option', '--setopt') or a.startswith(('-o', '--option=')):
            raise Denied(f'{argv[0]}: -o/--setopt option not allowed')
        if '::' in a and a.startswith('-'):
            raise Denied(f'{argv[0]}: config-override option not allowed: {a}')
        if sub is None and not a.startswith('-'):
            sub = a
    if sub is None:
        raise Denied(f'{argv[0]}: no subcommand')
    if sub not in PKGMGR_SUBCMDS:
        raise Denied(f'{argv[0]} subcommand not allowed: {sub}')
    # ops #645 W0 part 2: options. `dnf --config=X` / `--installroot` /
    # `--repofrompath` / `--nogpgcheck`, `apt-get --allow-unauthenticated` and
    # friends point the package manager at config, plugins or packages of the
    # caller's choosing (root code). Only the options the console uses pass.
    base = os.path.basename(argv[0])
    for a in argv[1:]:
        if not a.startswith('-') or a.startswith('--setopt='):
            continue
        if a in _PKGMGR_FLAGS:
            continue
        if a.startswith(_PKGMGR_VALUE_FLAGS):
            v = a.split('=', 1)[1]
            if not v or not _PKGMGR_VALUE_RE.fullmatch(v):
                raise Denied(f'{argv[0]}: option value not allowed: {a}')
            continue
        if (base in ('apt', 'apt-get') and len(a) > 2 and a[0] == '-' and a[1] != '-'
                and set(a[1:]) <= _APT_SHORT_BUNDLE):
            continue                     # -qq, -qy, -yq
        raise Denied(f'{argv[0]}: option not allowed: {a}')
    pos = [a for a in argv[1:] if not a.startswith('-')]
    if any(a.startswith(('--enablerepo=', '--disablerepo=')) and 'wazuh' in a.lower() for a in argv[1:]):
        raise Denied(f'{argv[0]}: a Wazuh repository cannot be enabled (ops #1421): '
                     f'the agent is installed from a pinned file only')
    if sub == 'config-manager' and '--add-repo' in argv:
        for a in pos[1:]:
            if not a.startswith(_PKG_REPO_URL_PREFIXES) or '..' in a:
                raise Denied(f'{argv[0]} config-manager --add-repo: repo URL not on the allow-list: {a}')
    if sub == 'copr' and pos[1:] != ['enable', '@caddy/caddy']:
        raise Denied(f'{argv[0]} copr: only `enable @caddy/caddy` is allowed')
    # ops #645 W0: `apt-get install ./x.deb` / `dnf install /home/…/x.rpm` /
    # `dnf install https://anywhere/x.rpm` install a package of the CALLER's
    # choosing, and its scripts run as root. Package NAMES resolve through the
    # configured, signed repos; a URL must be one of the fixed repo-RPM sources
    # the console uses. A LOCAL file must be a .deb (apt) or .rpm (dnf/yum) and
    # is checked as root at run time, in both modes (_pkg_stage_verified): a TAK
    # Server package signed with the pinned TAK release key, or the Caddy .deb
    # matching Caddy's published SHA-512. Anything else is refused there.
    if sub in _PKG_INSTALL_SUBS:
        for a in pos[1:]:
            # ops #1421 (Security #1422 C1): the Wazuh agent installs only as the pinned,
            # SHA-256-checked file, through the wazuh_agent op. Never by package name,
            # whatever repo the box might have.
            if a.lower().startswith('wazuh') and not _pkg_arg_is_file(a) and '://' not in a:
                raise Denied(f'{argv[0]} {sub}: the Wazuh agent is installed only from a pinned '
                             f'package file through infra-TAK, never by package name: {a}')
            if '://' in a:
                if not a.startswith(_PKG_URL_PREFIXES) or '..' in a or '@' in a.split('://', 1)[1].split('/', 1)[0]:
                    raise Denied(f'{argv[0]} {sub}: package URL not on the allow-list: {a}')
                continue
            if _pkg_arg_is_file(a):
                want = '.deb' if base in ('apt', 'apt-get') else '.rpm'
                if not a.endswith(want):
                    raise Denied(f'{argv[0]} {sub}: only a {want} package file can be installed from a path: {a}')
                if not _PKG_FILE_NAME_RE.fullmatch(os.path.basename(a)):
                    raise Denied(f'{argv[0]} {sub}: {_pkg_name_hint(os.path.basename(a))}')


# The only package URLs the console installs (repo-release RPMs, RHEL family).
_PKG_URL_PREFIXES = (
    'https://dl.fedoraproject.org/pub/epel/',
    'https://download.postgresql.org/pub/repos/yum/reporpms/',
    'https://download1.rpmfusion.org/free/el/',
)

# ops #645 W0 part 2 — package-manager options, repos and local package files.
_PKG_INSTALL_SUBS = ('install', 'reinstall', 'upgrade', 'localinstall', 'downgrade')
# Options the console uses (static scan of app.py/modules + test6/test12 audit logs),
# plus harmless output/answer switches. Everything else is refused, above all
# -c/--config, --installroot, --repofrompath, --nogpgcheck, --allow-unauthenticated,
# --downloaddir/--destdir, --enableplugin, --forcearch.
_PKGMGR_FLAGS = frozenset({
    '-y', '--yes', '--assume-yes', '--assumeyes', '-q', '-qq', '--quiet',
    '--assumeno', '--assume-no', '-C', '--cacheonly', '-v', '--verbose',
    '-s', '--simulate', '--dry-run', '--just-print', '--refresh',
    '--allow-downgrades', '--reinstall', '--purge', '--auto-remove', '--autoremove',
    # GH #761: run_takserver_58_migration always sends this on Ubuntu (the OS patch job
    # holds takserver, #117). Left off this list, the broker refused every 5.8 update
    # from a non-root console after TAK Server was already stopped. It only lets apt
    # change a held package its own plan needs; it names no file, URL, config or hook.
    '--allow-change-held-packages',
    '--no-install-recommends', '--no-install-suggests', '-f', '--fix-broken',
    '-m', '--fix-missing', '--only-upgrade', '--no-remove', '--with-new-pkgs',
    '--upgradable', '--installed', '--all', '--available', '--enabled', '--disabled',
    '--security', '--nobest', '--best', '--allowerasing', '--skip-broken',
    '--set-enabled', '--set-disabled', '--add-repo', '--enable', '--disable',
})
_PKGMGR_VALUE_FLAGS = ('--exclude=', '--enablerepo=', '--disablerepo=')
_PKGMGR_VALUE_RE = re.compile(r'^[A-Za-z0-9_.+*?,:@-]+$')     # names and globs, no '/'
_APT_SHORT_BUNDLE = frozenset('yqfsm')
# `dnf config-manager --add-repo` (Docker CE on the RHEL family).
_PKG_REPO_URL_PREFIXES = ('https://download.docker.com/linux/',)
# A package FILE name: what TAK.gov and Caddy publish (letters, digits, . _ + ~ -).
# The console's upload route saves names through werkzeug secure_filename (spaces
# become _, brackets go), so a browser's "takserver_…_all (1).deb" arrives as
# "takserver_…_all_1.deb" and passes. A file copied in by hand may not.
_PKG_FILE_NAME_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._+~-]*\.(deb|rpm)$')


def _pkg_name_hint(name):
    """Plain refusal text for a package file whose NAME fails _PKG_FILE_NAME_RE."""
    return (f'package file "{name[:120]}" was not installed: its name has characters '
            f'infra-TAK does not accept. A package file name may use only letters, '
            f'digits and . _ + ~ - and must start with a letter or digit. Rename the '
            f'file (for example, remove spaces and brackets such as " (1)"), or upload '
            f'it again from the console page, then try again. Nothing was installed.')


def _pkg_arg_is_file(a):
    """True when apt/dnf would read this package argument as a local file: it has
    a '/', or ends in a package-file suffix (apt and dnf both take `x.deb` /
    `x.rpm` in the working directory as a file)."""
    return '://' not in a and ('/' in a or a.endswith(
        ('.deb', '.udeb', '.ddeb', '.rpm', '.dsc', '.changes')))


# The TAK Server release key. TAK.gov signs every takserver .deb (debsig
# `_gpgorigin`) and .rpm with it. Taken from the debsig keyring TAK's own install
# steps create (/usr/share/debsig/keyrings/F06237936851F5B5/debsig.gpg), same on
# test6 and test12, and it verifies takserver_5.8-RELEASE84 (.deb and .rpm).
# If TAK.gov ever rotates it, a TAK install from a file stops with
# _TAK_KEY_CHANGED_HINT until infra-TAK ships the new key here.
_TAK_PKG_KEY_FPR = '71C03345F393DBD0E03AEB2BF06237936851F5B5'
_TAK_PKG_KEY_ASC = '''\
-----BEGIN PGP PUBLIC KEY BLOCK-----

mQGNBGAwFLcBDADAeSns0R5l4dJpsHy7N0ZXjA8vm6MBrmRR6Fym+UNY0+wUwNwJ
Y41fRwstBQ2ZhzNYQDI1bwjUoVbDi4w2Db+BjutglpVmTt7sEHnhP+U/SfSXT1LW
3zx8qGJa0UCx+ktxokCM78qtiB0K5NBDw8QJfMep1r0GNE/t/wpnWmOBOw2BHdVE
8NJyyW37HB+Zi8ASswYMK31JebvBTU078a7sf97QQtxMa2afwuEX2iwhQhz3nEeZ
O11hSa6Yrbq1wQzI6JTAPhQKcbcocjJyzv/nsJzhXMRMoFnruZHsXn5PtGlWy+EC
6MZbygyY64fH0xB3ruzyCyKj5EidcA5OrxBd1albeRfq3Uu1XLLlZoeTTkePpUlb
K/GsBYwLRb7uYleCNn5FQfyB84vsQibLcxDpWIwUu5jmbvTFTvmETXZaZw7wUdiI
gRNRL+dbByPHbtdtEXPKUrDOEaKER7gZmD+GmgXUTwL3pen2H81hvmFtU3FMqWNo
P8Nmy1Clmk+tKKkAEQEAAbQ3VEFLIFByb2R1Y3QgQ2VudGVyIFRBSyBTZXJ2ZXIg
UmVsZWFzZSA8c3VwcG9ydEB0YWsuZ292PokBzgQTAQgAOBYhBHHAM0Xzk9vQ4Drr
K/BiN5NoUfW1BQJgMBS3AhsvBQsJCAcCBhUKCQgLAgQWAgMBAh4BAheAAAoJEPBi
N5NoUfW1cO0L/R9cYeDa8vdhFGKU9vgBmi8h8zRkZMXyRK4Avt5tMyfftbZfkE+R
lWMxf4U6bO1TSZw9BhWxtWKxVMB+B7YeZ7ua2n5y0cdofcIh13MvA0JIkW4yUqFH
hnoGyQNpyiio8pmlzElmw4bngrX0tq/l4F5x9y/bvJ2lrIjv9SjTWClj03RDcbUY
qBStbKBuxQIF5FCaSyp4WKd00Qx1rmE3Pea/SArcqXzKGCoovL8/zd1y5xvWHah7
I/X+AqRWcvnaEnKqBJ1J9sWot79fV1lHQsx5GLjPcg5AkDaVvi2zCvs+Ppa442uF
A2Q3oGxGypMs4RnGb7isre928okIdqQCsosHT6601AdtuvGTcG6zzMbhf0DajnFV
zmrLeAWTJXBOdQoR27wjRSeMihGpZpytP/athCkcLRMXc74xuxWFYWZ76QmekxyV
Z4mle/EyVr3yg1+XU2q7QyG0BpYCrdkBKutO4hJihZreDq8udLtzCrkyKJTCxe0g
xA09pVPS+bAzGA==
=Heiq
-----END PGP PUBLIC KEY BLOCK-----
'''
_TAK_KEY_CHANGED_HINT = (
    'If TAK.gov now signs its packages with a new key, update infra-TAK (Update Now) '
    'to a version that knows the new key, then run this again. Nothing was installed.')
# Caddy's own GitHub release .deb (the fallback install when Cloudsmith is down).
_CADDY_DEB_RE = re.compile(r'^caddy_(\d+\.\d+\.\d+)_linux_(amd64|arm64|armv[5-7]|386|ppc64le|s390x|riscv64)\.deb$')
_CADDY_SUMS_URL = 'https://github.com/caddyserver/caddy/releases/download/v{ver}/caddy_{ver}_checksums.txt'
# Root-only staging dir: the package root installs is a copy only root can change.
_PKG_STAGE_ROOT = '/var/lib/takwerx-broker/pkg-stage'


def _fpr_spaced(fpr):
    return ' '.join(fpr[i:i + 4] for i in range(0, len(fpr), 4))


def _pkg_refuse(name, why):
    raise Denied(f'package file {name} was not installed: {why}')


def _tak_key_packets():
    """The pinned TAK key as binary OpenPGP packets (a keyring gpgv accepts)."""
    body = [ln.strip() for ln in _TAK_PKG_KEY_ASC.strip().splitlines()[1:-1]]
    body = [ln for ln in body if ln and ':' not in ln and not ln.startswith('=')]
    return base64.b64decode(''.join(body))


def _ar_members(f):
    """[(name, offset, size)] of a Debian package (an `ar` archive)."""
    if f.read(8) != b'!<arch>\n':
        raise ValueError('not a Debian package (no ar header)')
    out = []
    while True:
        h = f.read(60)
        if not h:
            return out
        if len(h) != 60 or h[58:60] != b'`\n':
            raise ValueError('damaged Debian package (bad ar member header)')
        name = h[0:16].decode('ascii', 'replace').strip().rstrip('/')
        size = int(h[48:58].decode('ascii', 'replace').strip() or '-1')
        if size < 0:
            raise ValueError('damaged Debian package (bad ar member size)')
        off = f.tell()
        out.append((name, off, size))
        f.seek(off + size + (size & 1))


def _gpgv_tak(sig_path, feed, workdir, name):
    """Run gpgv on `sig_path` against the pinned TAK key only; `feed(stdin)` writes
    the signed bytes. Refuses (Denied) unless the signature is good and made by
    the pinned key."""
    gpgv = shutil.which('gpgv', path=BROKER_TRUSTED_PATH)
    if not gpgv:
        _pkg_refuse(name, 'gpgv is not installed, so its TAK signature cannot be checked')
    ring = os.path.join(workdir, 'tak-release.gpg')
    with open(ring, 'wb') as k:
        k.write(_tak_key_packets())
    env = {'PATH': BROKER_TRUSTED_PATH, 'LC_ALL': 'C', 'GNUPGHOME': workdir}
    p = subprocess.Popen([gpgv, '--status-fd', '1', '--keyring', ring, sig_path, '-'],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL, env=env, cwd=workdir)
    try:
        feed(p.stdin)
    except BrokenPipeError:
        pass
    except BaseException:
        p.kill()
        p.wait()
        raise
    finally:
        try:
            p.stdin.close()
        except BrokenPipeError:
            pass
    status = p.stdout.read().decode('ascii', 'replace')
    rc = p.wait()
    _tak_sig_verdict(rc, status, name)


def _tak_sig_verdict(rc, status, name):
    """Judge gpgv --status-fd output. Good = exit 0, GOODSIG, and a VALIDSIG whose
    primary-key fingerprint is the pinned TAK key."""
    lines = [ln.split() for ln in status.splitlines() if ln.startswith('[GNUPG:] ')]
    valid = [ln for ln in lines if len(ln) > 2 and ln[1] == 'VALIDSIG']
    good = any(len(ln) > 1 and ln[1] == 'GOODSIG' for ln in lines)
    if rc == 0 and good and valid and all(
            ln[-1].upper() == _TAK_PKG_KEY_FPR for ln in valid):
        return
    other = [ln[2] for ln in lines if len(ln) > 2 and ln[1] in ('ERRSIG', 'NO_PUBKEY')]
    bad = any(len(ln) > 1 and ln[1] == 'BADSIG' for ln in lines)
    want = f'the TAK Server release key ({_fpr_spaced(_TAK_PKG_KEY_FPR)})'
    if bad:
        _pkg_refuse(name, f'its signature does not match its content (damaged or changed '
                          f'after TAK.gov signed it). Download it again from TAK.gov.')
    if other:
        _pkg_refuse(name, f'it is signed with key {other[0]}, not {want}. {_TAK_KEY_CHANGED_HINT}')
    _pkg_refuse(name, f'it has no valid signature from {want}. Only TAK Server packages '
                      f'from TAK.gov (and the Caddy .deb from Caddy\'s GitHub release) can be '
                      f'installed from a file.')


def _verify_tak_deb(path, name, workdir):
    """debsig origin signature: `_gpgorigin` signs debian-binary + control.tar.* +
    data.tar.* (in that order). The member list must be exactly that shape, so
    dpkg installs exactly the bytes that were checked."""
    with open(path, 'rb') as f:
        try:
            mem = _ar_members(f)
        except ValueError as e:
            _pkg_refuse(name, str(e))
        names = [m[0] for m in mem]
        signed = [m for m in mem if not m[0].startswith('_gpg')]
        ok_shape = (len(signed) == 3 and signed[0][0] == 'debian-binary'
                    and re.fullmatch(r'^control\.tar(\.(gz|xz|zst))?$', signed[1][0])
                    and re.fullmatch(r'^data\.tar(\.(gz|xz|zst|bz2|lzma))?$', signed[2][0])
                    and names[:3] == [m[0] for m in signed])
        sig = [m for m in mem if m[0] == '_gpgorigin']
        if not sig:
            _pkg_refuse(name, f'it has no TAK.gov signature (no _gpgorigin). Only TAK Server '
                              f'packages from TAK.gov (and the Caddy .deb from Caddy\'s GitHub '
                              f'release) can be installed from a file.')
        if not ok_shape or len(sig) != 1:
            _pkg_refuse(name, f'unexpected package layout {names}')
        f.seek(sig[0][1])
        sig_path = os.path.join(workdir, '_gpgorigin')
        with open(sig_path, 'wb') as s:
            s.write(f.read(min(sig[0][2], 1 << 16)))

        def feed(stdin):
            for _n, off, size in signed:
                f.seek(off)
                left = size
                while left:
                    b = f.read(min(1 << 20, left))
                    if not b:
                        raise ValueError('truncated package')
                    left -= len(b)
                    stdin.write(b)
        try:
            _gpgv_tak(sig_path, feed, workdir, name)
        except ValueError as e:
            _pkg_refuse(name, str(e))


def _verify_tak_rpm(path, name, workdir):
    """rpm: check the signature with a throwaway rpm database that holds ONLY the
    pinned TAK key, so a good signature can only be TAK's."""
    rpmkeys = shutil.which('rpmkeys', path=BROKER_TRUSTED_PATH)
    if not rpmkeys:
        _pkg_refuse(name, 'rpmkeys is not installed, so its TAK signature cannot be checked')
    db = os.path.join(workdir, 'rpmdb')
    os.mkdir(db, 0o700)
    asc = os.path.join(workdir, 'tak-release.asc')
    with open(asc, 'w') as k:
        k.write(_TAK_PKG_KEY_ASC)
    env = {'PATH': BROKER_TRUSTED_PATH, 'LC_ALL': 'C'}
    r = subprocess.run([rpmkeys, '--dbpath', db, '--import', asc], capture_output=True,
                       text=True, timeout=120, env=env, cwd=workdir)
    if r.returncode != 0:
        _pkg_refuse(name, f'could not load the TAK key for the check: {(r.stderr or r.stdout).strip()[:200]}')
    r = subprocess.run([rpmkeys, '--dbpath', db, '--checksig', '-v', path], capture_output=True,
                       text=True, timeout=900, env=env, cwd=workdir)
    _tak_rpm_verdict(r.returncode, (r.stdout or '') + (r.stderr or ''), name)


def _tak_rpm_verdict(rc, out, name):
    kid = _TAK_PKG_KEY_FPR[-8:].lower()
    lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
    sig_ok = [ln for ln in lines if re.search(r'Signature, key ID ([0-9a-f]+): OK$', ln)]
    bad = any(re.search(r': (NOT OK|BAD|NOKEY|NOTTRUSTED|NOTFOUND)\b', ln) for ln in lines)
    if rc == 0 and sig_ok and all(f'key ID {kid}: OK' in ln for ln in sig_ok) and not bad:
        return
    want = f'the TAK Server release key ({_fpr_spaced(_TAK_PKG_KEY_FPR)})'
    nokey = re.search(r'key ID ([0-9a-f]+): NOKEY', out)
    if nokey and nokey.group(1) != kid:
        _pkg_refuse(name, f'it is signed with key {nokey.group(1)}, not {want}. {_TAK_KEY_CHANGED_HINT}')
    if bad and not nokey:
        _pkg_refuse(name, 'its signature or digest does not match its content (damaged or '
                          'changed after TAK.gov signed it). Download it again from TAK.gov.')
    _pkg_refuse(name, f'it has no valid signature from {want}. Only TAK Server packages '
                      f'from TAK.gov can be installed from a file.')


def _verify_caddy_deb(path, name, m):
    """Caddy's GitHub release .deb: SHA-512 must match the release checksums file,
    fetched here by root over HTTPS (the console's copy of it is not trusted)."""
    import urllib.request
    ver = m.group(1)
    url = _CADDY_SUMS_URL.format(ver=ver)
    try:
        with urllib.request.urlopen(url, timeout=30) as r:
            sums = r.read(1 << 20).decode('utf-8', 'replace')
    except Exception as e:  # noqa: BLE001 — any fetch failure refuses the install
        _pkg_refuse(name, f'could not fetch Caddy\'s checksum file ({url}): {type(e).__name__}')
    want = next((ln.split()[0].lower() for ln in sums.splitlines()
                 if len(ln.split()) == 2 and ln.split()[1] == name), None)
    if not want:
        _pkg_refuse(name, f'it is not listed in Caddy\'s v{ver} checksum file')
    h = hashlib.sha512()
    with open(path, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    if h.hexdigest() != want:
        _pkg_refuse(name, f'its SHA-512 does not match Caddy\'s v{ver} checksum file')


def _pkg_local_files(argv, cwd):
    """[(argv index, absolute path)] of the local package-file args of an
    apt/dnf/yum install. Relative paths resolve against the request cwd."""
    if not argv or os.path.basename(argv[0]) not in ('apt', 'apt-get', 'dnf', 'yum'):
        return []
    base_cwd = cwd if (isinstance(cwd, str) and cwd.startswith('/')) else '/'
    sub, out = None, []
    for i, a in enumerate(argv[1:], 1):
        if a.startswith('-'):
            continue
        if sub is None:
            sub = a
            if sub not in _PKG_INSTALL_SUBS:
                return []
            continue
        if _pkg_arg_is_file(a):
            out.append((i, os.path.normpath(a if a.startswith('/') else os.path.join(base_cwd, a))))
    return out


def _pkg_stage_verified(argv, cwd, timeout):
    """ops #645 W0 part 2 (both modes): for an install that names local package
    files, copy each one AS THE CONSOLE USER into a fresh root-only dir, check the
    copy as root, and return (argv pointing at the checked copies, stage dir).
    Root never opens the caller's path, and the console cannot change the copy
    between the check and the install. Returns (argv, None) when there is no
    local file. Raises Denied with a plain reason when a file fails its check."""
    files = _pkg_local_files(argv, cwd)
    if not files:
        return argv, None
    pw = pwd.getpwnam(BROKER_USER)
    os.makedirs(_PKG_STAGE_ROOT, mode=0o711, exist_ok=True)
    if os.path.islink(_PKG_STAGE_ROOT) or not os.path.isdir(_PKG_STAGE_ROOT):
        raise Denied('package staging dir is not a plain directory')
    os.chown(_PKG_STAGE_ROOT, 0, 0)
    os.chmod(_PKG_STAGE_ROOT, 0o711)
    _pkg_stage_sweep()
    stage = tempfile.mkdtemp(prefix='pkg-', dir=_PKG_STAGE_ROOT)    # root 0700
    try:
        new = list(argv)
        user_env = {'PATH': BROKER_TRUSTED_PATH, 'LC_ALL': 'C', 'HOME': '/'}
        groups = os.getgrouplist(pw.pw_name, pw.pw_gid)
        for idx, src in files:
            name = os.path.basename(src)
            if not _PKG_FILE_NAME_RE.fullmatch(name):
                raise Denied(_pkg_name_hint(name))
            _pkg_stage_space_check(src, name, pw, groups, user_env)
            work = tempfile.mkdtemp(prefix='chk-', dir=stage)
            dst = os.path.join(stage, name)
            fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, 'wb') as out:
                r = subprocess.run(['cat', '--', src], stdout=out, stderr=subprocess.PIPE,
                                   timeout=timeout, cwd='/', env=user_env, user=pw.pw_uid,
                                   group=pw.pw_gid, extra_groups=groups)
            if r.returncode != 0:
                err = (r.stderr or b'').decode('utf-8', 'replace').strip()[:200]
                if 'No space left' in err:
                    _pkg_refuse(name, _pkg_space_msg(None, None))
                _pkg_refuse(name, f'{BROKER_USER} cannot read {src}: {err}')
            m = _CADDY_DEB_RE.fullmatch(name)
            if name.lower().startswith('wazuh'):
                _verify_wazuh_pkg(dst, name)      # ops #1421 C1: pinned SHA-256, nothing else
            elif m and os.path.basename(argv[0]) in ('apt', 'apt-get'):
                _verify_caddy_deb(dst, name, m)
            elif name.endswith('.deb'):
                _verify_tak_deb(dst, name, work)
            else:
                _verify_tak_rpm(dst, name, work)
            shutil.rmtree(work, ignore_errors=True)
            os.chmod(dst, 0o644)         # apt reads local debs as _apt
            new[idx] = dst
        os.chmod(stage, 0o711)
        return new, stage
    except BaseException:
        shutil.rmtree(stage, ignore_errors=True)
        raise


# Head room left free on the staging filesystem after the copy (apt/dnf, logs).
_PKG_STAGE_HEADROOM = 256 * 1024 * 1024


def _pkg_space_msg(need, free):
    mb = lambda n: f'{(n + (1 << 20) - 1) >> 20} MB'  # noqa: E731
    have = f' It needs about {mb(need)} there, and {mb(free)} is free.' if need else ''
    return (f'there is not enough free disk space under {_PKG_STAGE_ROOT} to check it '
            f'before install.{have} Free up disk space on this server, then try again. '
            f'Nothing was installed.')


def _pkg_stage_space_check(src, name, pw, groups, env):
    """Refuse with a plain message, before the copy, when the staging filesystem
    cannot hold a copy of `src` plus head room (a TAK package is ~650 MB). The
    size is read AS THE CONSOLE USER (`stat`), so root never looks at the
    caller's path. If the size cannot be read, the copy itself reports it."""
    r = subprocess.run(['stat', '-L', '-c', '%s', '--', src], capture_output=True,
                       timeout=30, cwd='/', env=env, user=pw.pw_uid, group=pw.pw_gid,
                       extra_groups=groups)
    try:
        size = int(r.stdout.decode('ascii', 'replace').strip()) if r.returncode == 0 else None
    except ValueError:
        size = None
    if size is None:
        return
    st = os.statvfs(_PKG_STAGE_ROOT)
    free = st.f_bavail * st.f_frsize
    need = size + _PKG_STAGE_HEADROOM
    if free < need:
        _pkg_refuse(name, _pkg_space_msg(need, free))


def _pkg_stage_sweep(max_age=6 * 3600):
    """Remove staging dirs a killed broker left behind (a TAK package is ~650 MB)."""
    try:
        now = time.time()
        for n in os.listdir(_PKG_STAGE_ROOT):
            p = os.path.join(_PKG_STAGE_ROOT, n)
            if n.startswith('pkg-') and now - os.lstat(p).st_mtime > max_age:
                shutil.rmtree(p, ignore_errors=True)
    except OSError:
        pass


# ---------------------------------------------------------------------------
# ops #645 W0 — ip, dpkg, fail2ban-client, postconf. Each had NO gate, and each
# was a one-command root shell: `ip netns exec x /bin/sh`, `dpkg -i evil.deb`,
# `fail2ban-client set <jail> action … actionban '<cmd>'`,
# `postconf -e daemon_directory=<console dir>`. Allow only the shapes the console
# uses (static scan of app.py/modules + 10 days of test6/test12 audit logs).
# ---------------------------------------------------------------------------

_IP_OPTS = {'-4', '-6', '-o', '-oneline', '-j', '-json', '-p', '-pretty', '-br', '-brief',
            '-d', '-details', '-s', '-stats', '-statistics', '-c', '-color', '-h',
            '-human', '-N', '-numeric', '-r', '-resolve'}
_IP_OBJECTS = {'addr', 'address', 'a', 'route', 'r', 'ro', 'link', 'l', 'neigh',
               'neighbor', 'neighbour', 'n', 'rule', 'ru', 'maddr', 'maddress'}
_IP_READ_CMDS = {'show', 'list', 'lst', 'ls', 'sh', 'get'}
_IP_BAD_WORDS = {'add', 'del', 'delete', 'change', 'replace', 'set', 'flush', 'exec',
                 'netns', 'append', 'prepend', 'save', 'restore', 'test'}


def _check_ip(argv):
    """`ip`: read-only listing only (`ip [-4|-6|-o|-j…] addr|route|link|neigh|rule
    [show|list|get …]`). No netns, no batch, no change verbs."""
    i = 1
    while i < len(argv) and argv[i].startswith('-'):
        if argv[i] not in _IP_OPTS:
            raise Denied(f'ip option not allowed: {argv[i]}')
        i += 1
    if i >= len(argv) or argv[i] not in _IP_OBJECTS:
        raise Denied(f'ip: only read-only addr/route/link/neigh/rule listing is allowed')
    rest = argv[i + 1:]
    if rest and rest[0] not in _IP_READ_CMDS:
        raise Denied(f'ip {argv[i]}: only show/list/get is allowed, not {rest[0]!r}')
    for w in rest:
        if w in _IP_BAD_WORDS or w.startswith('-b'):
            raise Denied(f'ip: {w!r} not allowed')


_DPKG_NAME_RE = re.compile(r'^[A-Za-z0-9*?][A-Za-z0-9+.:~_*?-]*$')
_DPKG_NOARG = {'--print-architecture', '--print-foreign-architectures', '--version',
               '--set-selections', '--audit', '-C'}
_DPKG_QUERY = {'-l', '--list', '-s', '--status', '-L', '--listfiles', '-V', '--verify',
               '--get-selections'}
_DPKG_REMOVE = {'--purge', '-P', '--remove', '-r'}


def _check_dpkg(argv):
    """`dpkg`: query, configure, remove and selection shapes only. `-i`/`--install`
    /`--unpack`/`-x`/`--root`/`--admindir`/`--force-*` (other than --force-all on a
    removal) are refused: they install or unpack a file of the caller's choosing."""
    a = argv[1:]
    if not a:
        raise Denied('dpkg: no action')
    act, rest = a[0], a[1:]
    if act in _DPKG_NOARG:
        if rest:
            raise Denied(f'dpkg {act} takes no arguments')
        return
    if act in _DPKG_QUERY:
        for x in rest:
            if not _DPKG_NAME_RE.fullmatch(x):
                raise Denied(f'dpkg {act}: not a package name: {x}')
        return
    if act in ('-S', '--search'):
        if not rest or any(x.startswith('-') for x in rest):
            raise Denied('dpkg -S: patterns only')
        return
    if act == '--compare-versions':
        if len(rest) != 3 or any(x.startswith('-') for x in (rest[0], rest[2])):
            raise Denied('dpkg --compare-versions: V1 OP V2')
        return
    if act == '--configure':
        if rest in (['-a'], ['--pending']):
            return
        if rest and all(_DPKG_NAME_RE.fullmatch(x) and '*' not in x and '?' not in x for x in rest):
            return
        raise Denied('dpkg --configure: -a or package names only')
    if act in _DPKG_REMOVE or (act == '--force-all' and rest and rest[0] in _DPKG_REMOVE):
        names = [x for x in a if x not in _DPKG_REMOVE and x != '--force-all']
        if [x for x in a if x in _DPKG_REMOVE].__len__() != 1:
            raise Denied('dpkg: one removal action')
        if not names or not all(_DPKG_NAME_RE.fullmatch(x) and '*' not in x and '?' not in x for x in names):
            raise Denied('dpkg removal: package names only')
        return
    raise Denied(f'dpkg action not allowed: {act}')


_F2B_JAIL_RE = re.compile(r'^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$')
_F2B_IP_RE = re.compile(r'^[0-9A-Fa-f:.]+(/[0-9]{1,3})?$')
_F2B_RELOAD_OPTS = {'--restart', '--unban', '--if-exists', '--all'}


def _check_fail2ban_client(argv):
    """`fail2ban-client`: status, reload, ban/unban and `get` (read-only). Every
    other `set` (action*, addaction, addlogpath, logtarget, dbfile …), `add`,
    `start`, `-c`/`--conf`/`-s` are refused: fail2ban-server is root and runs
    whatever action command it is given."""
    a = argv[1:]
    if not a:
        raise Denied('fail2ban-client: no command')
    cmd, rest = a[0], a[1:]
    if cmd in ('--version', '-V', '-h', '--help', 'ping', 'version') and not rest:
        return
    if cmd == 'status':
        if len(rest) <= 1 and all(_F2B_JAIL_RE.fullmatch(x) for x in rest):
            return
        raise Denied('fail2ban-client status [JAIL] only')
    if cmd == 'reload':
        jails = [x for x in rest if x not in _F2B_RELOAD_OPTS]
        if len(jails) <= 1 and all(_F2B_JAIL_RE.fullmatch(x) for x in jails):
            return
        raise Denied('fail2ban-client reload [--restart] [JAIL] only')
    if cmd == 'set':
        if (len(rest) >= 3 and _F2B_JAIL_RE.fullmatch(rest[0]) and rest[1] in ('banip', 'unbanip')
                and all(_F2B_IP_RE.fullmatch(x) or x == '--report-absent' for x in rest[2:])):
            return
        raise Denied('fail2ban-client set: only JAIL banip|unbanip IP…')
    if cmd == 'unban':
        if rest == ['--all'] or (rest and all(_F2B_IP_RE.fullmatch(x) for x in rest)):
            return
        raise Denied('fail2ban-client unban: IPs or --all only')
    if cmd == 'banned':
        if all(_F2B_IP_RE.fullmatch(x) for x in rest):
            return
        raise Denied('fail2ban-client banned [IP…] only')
    if cmd == 'get':
        if rest and all(not x.startswith('-') for x in rest):
            return
        raise Denied('fail2ban-client get: no options')
    raise Denied(f'fail2ban-client command not allowed: {cmd}')


# postconf -e keys the console may set (Email Relay). Keys that name a program,
# a directory or a command (daemon_directory, *_command, *_path, mailbox_*,
# content_filter …) are NOT here: Postfix's root master runs them.
_POSTCONF_EDIT_KEYS = {
    'myhostname', 'mydomain', 'myorigin', 'mydestination', 'relayhost',
    'inet_interfaces', 'inet_protocols', 'mynetworks', 'smtp_sasl_auth_enable',
    'smtp_sasl_password_maps', 'smtp_sasl_security_options',
    'smtp_sasl_tls_security_options', 'smtp_sasl_mechanism_filter',
    'smtp_tls_security_level', 'smtp_tls_CAfile', 'smtp_tls_wrappermode',
    'smtp_use_tls', 'smtp_tls_loglevel', 'smtp_generic_maps', 'sender_canonical_maps',
    'header_size_limit', 'message_size_limit', 'smtputf8_enable', 'compatibility_level',
}
_POSTCONF_KEY_RE = re.compile(r'^[a-z0-9_]+$', re.I)


def _check_postconf(argv):
    """`postconf`: read (`postconf [-n|-h|-d|-x] [KEY…]`) and `-e KEY=VALUE` for the
    Email Relay keys only. -c/-M/-F/-P/-X/-# and exec-capable keys are refused."""
    edit = False
    for x in argv[1:]:
        if x.startswith('-'):
            if x == '-e':
                edit = True
            elif x not in ('-n', '-h', '-d', '-x'):
                raise Denied(f'postconf option not allowed: {x}')
            continue
        if edit:
            key, sep, val = x.partition('=')
            key = key.strip()
            if not sep or key not in _POSTCONF_EDIT_KEYS:
                raise Denied(f'postconf -e: key not allowed: {key or x}')
            if any(c in val for c in '\n\r|') or '$' in val:
                raise Denied(f'postconf -e {key}: value not allowed')
        elif not _POSTCONF_KEY_RE.fullmatch(x):
            raise Denied(f'postconf: not a parameter name: {x}')


# SELinux file-context types the console may LABEL (semanage fcontext / chcon).
# Content/exec types for serving files (cesium tiles, the caddy binary) — NOT
# security-sensitive domains. Relabelling to e.g. shadow_t / unconfined_t stays
# denied.
SELINUX_SAFE_TYPES = {'httpd_sys_content_t', 'httpd_exec_t', 'bin_t',
                      'var_t', 'usr_t', 'cert_t'}
# SELinux policy MODULES the console may remove (TAK's own, on uninstall). It
# may NOT remove arbitrary modules (e.g. another service's confinement, or its
# own future takwerx_console policy).
SEMODULE_REMOVABLE = {'takserver', 'takserver-policy'}
# The one file-context rule the console adds (RHEL Cesium tiles, app.py
# `_cesium_ensure_dir`). semanage fcontext takes nothing else.
SEMANAGE_FCONTEXT_CESIUM = '/var/lib/cesium-tiles(/.*)?'


def _check_semanage(argv):
    """semanage manages SELinux policy bits. Allow `semanage port` (custom Caddy
    ports -> http_port_t) and the one `semanage fcontext` rule for the Cesium
    tiles dir (served by httpd). Deny login/user/boolean/etc. and every other
    path or type."""
    if len(argv) < 2 or argv[1] not in ('port', 'fcontext'):
        raise Denied('semanage: only `semanage port` / `semanage fcontext` allowed')
    # ops #645 W0 add-on (Security review): exact shapes only. semanage parses with
    # argparse, which takes unique prefixes (`--typ=shadow_t`) and attached values
    # (`-tshadow_t`), and the last -t wins, so reading just `-t`/`--type=` was not a
    # gate. The console sends exactly these (app.py `_selinux_http_port`, cesium tiles).
    rest = argv[2:]
    if argv[1] == 'port':
        if rest == ['-l']:
            return
        if (len(rest) == 6 and rest[0] in ('-a', '-m') and rest[1:3] == ['-t', 'http_port_t']
                and rest[3] == '-p' and rest[4] in ('tcp', 'udp')
                and re.fullmatch(r'[0-9]{1,5}', rest[5])):
            return
        raise Denied('semanage port: only -l, or -a|-m -t http_port_t -p tcp|udp PORT')
    # Security re-review: any absolute path was allowed (`-t httpd_sys_content_t
    # /etc/shadow`, `/.*`). The console labels one thing: the RHEL Cesium tiles dir
    # (app.py `_cesium_ensure_dir`, always /var/lib/cesium-tiles on RHEL).
    if rest == ['-a', '-t', 'httpd_sys_content_t', SEMANAGE_FCONTEXT_CESIUM]:
        return
    raise Denied('semanage fcontext: only -a -t httpd_sys_content_t '
                 f'{SEMANAGE_FCONTEXT_CESIUM} (the Cesium tiles dir)')


def _check_semodule(argv):
    """SELinux policy module management. Allow `-l`/`--list-modules` (read-only)
    and `-r <module>` ONLY for TAK's own policy modules (removed on uninstall).
    Deny `-i`/`-B`/`-X` and removal of any other module (which could strip
    another service's — or the console's own — confinement)."""
    args = [a for a in argv[1:]]
    if not args:
        raise Denied('semodule: no operation')
    # list forms
    if all(a in ('-l', '--list-modules', '-lfull', '--list', '-a') or a.startswith('--list')
           for a in args):
        return
    # removal: -r NAME [-r NAME ...], no other ops
    i = 0
    saw_remove = False
    while i < len(args):
        a = args[i]
        if a in ('-r', '--remove'):
            if i + 1 >= len(args):
                raise Denied('semodule -r: missing module name')
            name = args[i + 1]
            if name not in SEMODULE_REMOVABLE:
                raise Denied(f'semodule -r: module not removable: {name}')
            saw_remove = True
            i += 2
            continue
        if a.startswith('-'):
            raise Denied(f'semodule: option not allowed: {a}')
        raise Denied(f'semodule: unexpected arg: {a}')
    if not saw_remove:
        raise Denied('semodule: only -l / -r <tak module> allowed')


# TAK Server's cert scripts (tak-owned, mode 0500) and its truststore import must
# run AS the unprivileged `tak` service user — that's how TAK is designed to make
# its CA/keystores, and the non-root console has no su/sudo. Allow ONLY
# `runuser -u tak -- <X>` where X is a TAK cert script under /opt/tak/certs/ or
# `keytool`. Any other target user (esp. root) or command stays denied.
# ops #2632: the local Federation Hub has its own copy of the same two scripts. The deploy and the
# cert rotation run them AS `tak` by absolute path. Exact paths only: a relative path, another
# directory or another user stays denied.
_TAK_CERT_SCRIPTS = ('/opt/tak/certs/makeRootCa.sh', '/opt/tak/certs/makeCert.sh',
                     '/opt/tak/federation-hub/certs/makeRootCa.sh',
                     '/opt/tak/federation-hub/certs/makeCert.sh')
# ops #2645: the Federation Hub's admin-certificate step (deploy and cert rotation) runs the hub
# manager jar AS `tak`, which authorizes webadmin-fed.pem as the hub admin. One fixed argv: the
# console never passes anything else, so nothing else is allowed (not `java` in general).
_FEDHUB_ADMIN_CERT_ARGV = ('java', '-jar', '/opt/tak/federation-hub/jars/federation-hub-manager.jar',
                           '/opt/tak/federation-hub/certs/files/webadmin-fed.pem')
# ops #3038: the managed-database schema step. SchemaManager reads CoreConfig.xml (0640 tak:tak)
# from the folder it starts in, so it runs AS `tak`: this one argv, and from /opt/tak only.
_TAK_SCHEMA_UPGRADE_ARGV = ('java', '-jar', '/opt/tak/db-utils/SchemaManager.jar', 'upgrade')
# ops #2522: the 8446 keystore is in a folder of the `tak` account, so that account writes it
# (never root in a folder another account owns). Exactly one shape: `sh -c` with this fixed
# text, the keystore on stdin, and this one target name. The text makes a new 0600 file next
# to the keystore and renames it in. app.py holds the same text (a test keeps them equal).
# `tak` may already run `keytool` here, which writes keystores of its own: this hands the
# caller nothing new.
LE_JKS = '/opt/tak/certs/files/takserver-le.jks'
LE_JKS_WRITE_SH = '''umask 077
new=$(mktemp "${1%/*}/.takserver-le.jks.XXXXXXXX") || exit 1
if cat > "$new" && mv -fT "$new" "$1"; then exit 0; fi
rm -f "$new"
exit 1'''
# Postgres admin tooling run AS the postgres OS user (peer-auth) — the non-root
# console has no `sudo -u postgres`, so TAK Server DB ops (health probes, vacuum/
# reindex, db size/stats, purge drop) route `runuser -u postgres -- <pg tool>`
# through the broker. This grants the postgres privilege level (DB admin) the ops
# already need. The postgres OS user is unprivileged at the OS layer, BUT psql
# `COPY … TO PROGRAM`/untrusted-language functions execute shell AS postgres, and
# postgres → root is a documented pivot (shared_preload). So we whitelist the pg
# binaries (no `runuser -u postgres -- bash`) AND bound `psql` to non-RCE SQL via
# _PSQL_FORBIDDEN below.
# ops #2962: one shape for each tool, and only the tools the console sends. That is
# `psql` (all of the above is inline SQL) and `createdb --owner=martiuser cot` (deploy
# and rollback, when the cot database is missing). The snapshot dump and the rollback
# restore are the named ops `pg_dump` / `pg_restore`, which build their own argv: they
# never came through here. A console call of another tool as postgres needs its own
# rule here first (tests/test_broker_pg_tools_ops2962.py reads the console's calls).
_PG_AS_POSTGRES = frozenset(('psql', 'createdb'))
# PostgreSQL manual, createdb: https://www.postgresql.org/docs/current/app-createdb.html
_PG_CREATEDB_ARGS = ('--owner=martiuser', 'cot')


def _pg_tool(cmd):
    """The tool name of `cmd` when it is a bare name (found on the broker's own PATH) or
    that name in a folder of BROKER_TRUSTED_PATH; '' for a name in any other folder."""
    if not isinstance(cmd, str):
        return ''
    folder, name = os.path.split(cmd)
    if folder and folder not in BROKER_TRUSTED_PATH.split(':'):
        return ''
    return name


# psql sub-strings that yield code execution / arbitrary file IO as the postgres
# OS user. Matched case-insensitively against the whitespace-normalized psql argv
# (see _check_runuser). The console's admin SQL (size/count/ALTER SYSTEM/reload)
# contains none of these, so this blocks the escalation vector without affecting
# legitimate use.
_PSQL_FORBIDDEN = (
    'program',                # COPY … TO/FROM PROGRAM, \copy … PROGRAM
    '\\!',                    # psql shell-escape meta-command
    'lo_import', 'lo_export', # large-object file IO
    'pg_read_file', 'pg_read_binary_file', 'pg_read_server_files',
    'pg_write_server_files', 'pg_ls_dir',  # server-side file functions
    'plpython', 'plperlu',    # untrusted procedural languages
    'language c',             # C-language function → native code
)


# psql flags the console passes as postgres (code scan of every _pg_exec /
# _cot_pg_exec call + test6/test12 audit logs): -t -A -X -q, and -c SQL, -d DB,
# -F SEP, -p PORT. getopt also takes them bundled (`-tAc SQL`, `-tAF,`) and with the
# value attached (`-dcot`), so the walk below parses them the way getopt does.
# No long options at all: getopt_long accepts any unique prefix (`--fil=` is
# `--file=`), so a long-option deny-list cannot hold.
_PSQL_BOOL = frozenset('tAXq')
_PSQL_VALUE = frozenset('cdFp')
_PSQL_NAME_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_]{0,62}$')   # a plain DB name, no conninfo/URI


def _psql_value_ok(flag, v):
    if flag == 'c':
        # `-c '\o |cmd'` / `-c '\copy … '`: a -c string that starts with a backslash
        # is a psql meta-command, run by psql itself as postgres. SQL only.
        if v.lstrip().startswith('\\'):
            raise Denied('runuser: psql meta-command denied as postgres')
    elif flag == 'd':
        if not _PSQL_NAME_RE.fullmatch(v):
            raise Denied(f'runuser: psql database name not allowed: {v[:60]!r}')
    elif flag == 'p':
        if not re.fullmatch(r'[0-9]{1,5}', v):
            raise Denied(f'runuser: psql port not allowed: {v[:20]!r}')
    elif flag == 'F':
        if len(v) > 4:
            raise Denied('runuser: psql field separator too long')


def _check_psql_flags(args):
    """Walk psql's argv like getopt does, allowing only the console's flags.
    Positionals (DB name, user name) must be plain names. A `-c` is required
    (ops #2959): without one, psql takes its commands from standard input, which
    no rule here reads."""
    i = 0
    has_c = False
    while i < len(args):
        a = args[i]
        if a.startswith('--') or a == '-':
            raise Denied(f'runuser: psql option not allowed as postgres: {a!r}')
        if a.startswith('-'):
            j = 1
            while j < len(a):
                ch = a[j]
                if ch in _PSQL_BOOL:
                    j += 1
                    continue
                if ch in _PSQL_VALUE:
                    if j + 1 < len(a):
                        v = a[j + 1:]
                    elif i + 1 < len(args):
                        i += 1
                        v = args[i]
                    else:
                        raise Denied(f'runuser: psql -{ch} needs a value')
                    _psql_value_ok(ch, v)
                    if ch == 'c':
                        has_c = True
                    break
                raise Denied(f'runuser: psql option not allowed as postgres: -{ch} in {a!r}')
            i += 1
            continue
        if not _PSQL_NAME_RE.fullmatch(a):
            raise Denied(f'runuser: psql argument not allowed as postgres: {a[:60]!r}')
        i += 1
    if not has_c:
        raise Denied('runuser: psql as postgres needs -c (inline SQL only)')


# ops #2541: `runuser -u tak -- keytool ...` takes the `keytool` of the box's PATH (or that
# name in a folder of BROKER_TRUSTED_PATH), and only the sub-commands and options the
# console sends: list a truststore, import into one, delete an alias. Every other word is
# refused. keytool has options that load code (-providerpath, -providerclass, -J-...) or
# read a file of options or a password (-conf, -storepass:file); none is needed here.
# The console gives the password on stdin; consoles before 10.4.13 gave it after
# -storepass / -srcstorepass, so those stay.
_TAK_KEYTOOL_CMDS = frozenset(('-list', '-import', '-importcert', '-importkeystore', '-delete'))
_TAK_KEYTOOL_BOOL = frozenset(('-rfc', '-noprompt', '-trustcacerts'))
_TAK_KEYTOOL_VALUE = frozenset(('-alias', '-srcalias', '-destalias', '-file',
                                '-keystore', '-srckeystore', '-destkeystore',
                                '-storepass', '-srcstorepass', '-deststorepass'))
_TAK_KEYTOOL_TYPE = frozenset(('-storetype', '-srcstoretype', '-deststoretype'))
_TAK_KEYTOOL_TYPES = frozenset(('JKS', 'PKCS12'))


def _is_tak_keytool(cmd):
    if cmd == 'keytool':
        return True
    folder, name = os.path.split(cmd)
    return name == 'keytool' and folder in BROKER_TRUSTED_PATH.split(':')


def _check_tak_keytool(args):
    """Allow only the keytool sub-commands and options the console sends as `tak`."""
    if not args or args[0] not in _TAK_KEYTOOL_CMDS:
        raise Denied(f'runuser: keytool sub-command not allowed as tak: {(args[0] if args else "")[:40]!r}')
    # The Java launcher takes a word that starts with -J as a JVM option wherever it stands,
    # also in the place of an option's value.
    if any(a.startswith('-J') for a in args):
        raise Denied('runuser: keytool JVM option (-J...) not allowed as tak')
    i = 1
    while i < len(args):
        a = args[i]
        if a in _TAK_KEYTOOL_BOOL:
            i += 1
            continue
        if a in _TAK_KEYTOOL_VALUE or a in _TAK_KEYTOOL_TYPE:
            if i + 1 >= len(args):
                raise Denied(f'runuser: keytool {a} needs a value')
            if a in _TAK_KEYTOOL_TYPE and args[i + 1].upper() not in _TAK_KEYTOOL_TYPES:
                raise Denied(f'runuser: keytool store type not allowed as tak: {args[i + 1][:20]!r}')
            i += 2
            continue
        raise Denied(f'runuser: keytool option not allowed as tak: {a[:40]!r}')


def _check_runuser(argv, has_stdin=False, cwd=None):
    # form: runuser -u <tak|postgres> -- CMD [args...]
    if len(argv) < 5 or argv[1] != '-u' or argv[3] != '--':
        raise Denied('runuser: only `runuser -u <tak|postgres> -- <cmd>` allowed')
    target, cmd = argv[2], argv[4]
    if target == 'tak':
        if cmd in _TAK_CERT_SCRIPTS:
            _check_tak_cert_run(cmd, cwd)            # ops #3048
            return
        if os.path.basename(cmd) == 'keytool':
            if not _is_tak_keytool(cmd):
                raise Denied(f'runuser: keytool path not allowed as tak: {cmd[:80]!r}')
            _check_tak_keytool(argv[5:])
            return
        if argv[4:] == ['sh', '-c', LE_JKS_WRITE_SH, 'sh', LE_JKS]:
            return
        # ops #2645: the Federation Hub admin-certificate step. Exactly one argv, nothing else:
        # `java` is NOT allowed as tak in general (Security, ops #2636). The jar and the one
        # certificate it registers have fixed absolute paths; no other argument, no -cp, no
        # output file, no relative path.
        if argv[4:] == list(_FEDHUB_ADMIN_CERT_ARGV):
            return
        if argv[4:] == list(_TAK_SCHEMA_UPGRADE_ARGV):
            # The tool also reads configuration from its working folder, so the folder is fixed.
            if cwd not in ('/opt/tak', os.path.realpath('/opt/tak')):
                raise Denied('runuser: SchemaManager runs from /opt/tak only')
            if has_stdin:
                raise Denied('runuser: SchemaManager takes no standard input')
            return
        raise Denied(f'runuser: command not allowed as tak: {cmd}')
    if target == 'postgres':
        pgcmd = _pg_tool(cmd)
        if pgcmd not in _PG_AS_POSTGRES:
            raise Denied(f'runuser: command not allowed as postgres: {cmd}')
        # ops #2962: no tool as postgres takes standard input; no console call sends any.
        if has_stdin:
            raise Denied(f'runuser: {pgcmd} as postgres takes no standard input')
        if pgcmd == 'createdb':
            if tuple(argv[5:]) != _PG_CREATEDB_ARGS:
                raise Denied('runuser: createdb as postgres: only `createdb --owner=martiuser cot` allowed')
            return
        # `psql` can be turned into arbitrary code execution AS the postgres OS
        # user — COPY … TO/FROM PROGRAM, \copy … PROGRAM, the \! shell escape, the
        # untrusted procedural languages, and lo_*/server-side file functions — and
        # postgres-OS-user → root is a documented pivot (write shared_preload, wait
        # for a cluster restart; see the PGMiner incident). The console only ever
        # runs admin SELECT/ALTER/size queries here, so refuse any of those
        # primitives in the psql argv. NB: a token blocklist is defense-in-depth, not a
        # hermetic seal — the real boundary is that the console never passes
        # attacker-controlled SQL.
        if pgcmd == 'psql':
            # Allowlist-shape the psql gate. The console only ever runs inline admin
            # SQL (`psql -c "<fixed query>"`); it never reads SQL from a file or stdin.
            # Reject the -f/--file/stdin forms: they execute a script file whose
            # contents the token-blocklist below never sees, so `psql -f /tmp/x.sql`
            # containing `COPY … TO PROGRAM 'sh …'` would bypass the RCE guard and
            # run as the postgres OS user (documented postgres→root pivot). The
            # PGOPTIONS-via-env vector is already closed — _do_exec drops all
            # caller-supplied env.
            # ops #645 W0 add-on (Security review): an exact flag allow-list, not a
            # deny-list of `-f` spellings (`-f/tmp/x.sql`, `--fil=…`, `-qAtf x` passed).
            # ops #2959: "never from stdin" is now a rule, not only a habit of the
            # console. _check_psql_flags requires a `-c` (with one, psql does not read
            # commands from standard input), and a request that carries standard input
            # is refused: with `-c` it could only be COPY ... FROM STDIN data, which no
            # console call sends (the has_stdin test above, for each tool since ops #2962).
            _check_psql_flags(argv[5:])
            blob = ' '.join(' '.join(str(a) for a in argv[4:]).lower().split())
            for tok in _PSQL_FORBIDDEN:
                if tok in blob:
                    raise Denied(f'runuser: psql primitive denied as postgres: {tok!r}')
        return
    if target == 'mediamtx':
        # ops #643 + #649: the console replaces the web editor's admin/admin in users.json.
        # That file and its dir belong to the `mediamtx` account, so the script runs AS that
        # account (never as root in a dir it can plant links in). Exactly one shape: the
        # script comes on stdin and may only name users.json. The caller (the console) is
        # already more trusted than `mediamtx`: this hands it nothing it could not do.
        if argv[4:] == ['python3', '-I', '-', '/opt/mediamtx-webeditor/users.json']:
            return
        raise Denied(f'runuser: command not allowed as mediamtx: {argv[4:]}')
    raise Denied(f'runuser: target user not allowed: {target}')


# git subcommands the console uses on a root-era module repo (version poll +
# module update). Read/refresh only — no push, no arbitrary config. NB: `fetch`
# is deliberately NOT here — no caller uses it, and `git fetch <repo>` accepts a
# transport-schemed remote (`ext::sh -c …`, `ssh://…`) that runs an arbitrary
# command AS ROOT. `pull` shares that risk, so its positional args are
# additionally scheme-filtered below.
_GIT_SUBCMDS = {'rev-parse', 'pull', 'checkout', 'describe', 'status', 'log'}
# Flags allowed AFTER the subcommand. Closed set: several git flags execute
# commands (--upload-pack=<cmd> runs locally for local/ssh remotes,
# --receive-pack likewise), so unknown flags are denied, not ignored.
_GIT_SUBFLAGS = {'--ff-only', '--short', '--', '-q', '--quiet', '--tags',
                 '--porcelain', '--abbrev-ref', '--oneline'}


def _check_git(argv):
    """git for ROOT-ERA module repos only (v10.0.8 — PLAN §A). Allowed shape:
        git -C /root/<module> [-c safe.directory=<x>] <read/refresh subcommand> ...
    Constraints:
      * -C is REQUIRED and must be a root-era module dir (root-owned — the
        console cannot plant hooks/config there). Home-resident repos are
        console-owned; the console runs git on those DIRECTLY as takwerx, so a
        broker (root) git over a takwerx-writable repo — where .git/hooks and
        .git/config are attacker-plantable root-exec vectors — never happens.
      * -c is allowed for safe.directory ONLY (other config keys, e.g.
        core.fsmonitor / core.sshCommand, execute commands).
      * subcommand must be in the read/refresh set (no push/gc/filter-branch).
    """
    root_dirs = tuple(d.rstrip('/') for d in ROOT_MODULE_DIRS)
    saw_c_dir = None
    sub = None
    i = 1
    while i < len(argv):
        a = argv[i]
        if a == '-C':
            if i + 1 >= len(argv):
                raise Denied('git: -C without a directory')
            saw_c_dir = os.path.normpath(argv[i + 1])
            i += 2
            continue
        if a == '-c':
            if i + 1 >= len(argv) or not argv[i + 1].startswith('safe.directory='):
                raise Denied('git: only -c safe.directory=<dir> is allowed')
            i += 2
            continue
        if a.startswith('-'):
            # global flags before the subcommand can redirect execution
            # (--exec-path=<dir> runs the caller's git-* binaries as root);
            # post-subcommand flags are a CLOSED set for the same reason
            # (--upload-pack=<cmd> executes locally on pull/fetch).
            if sub is None:
                raise Denied(f'git: global option not allowed: {a}')
            if a not in _GIT_SUBFLAGS:
                raise Denied(f'git: option not allowed: {a}')
            i += 1
            continue
        if sub is None:
            sub = a
            i += 1
            continue
        # Positional AFTER the subcommand. The console only ever passes a bare
        # ref/pathspec (HEAD, ., a branch name). A transport-schemed remote
        # (`ext::sh -c …`, `ssh://…`, `file://…`, an absolute path) as a `pull`
        # positional makes git run an arbitrary command AS ROOT — refuse any
        # positional carrying a scheme (`:`) or an absolute path. Legit refs and
        # pathspecs never contain ':' and never start with '/'.
        if ':' in a or a.startswith('/'):
            raise Denied(f'git: positional looks like a remote/URL, refused: {a}')
        i += 1
    if saw_c_dir not in root_dirs:
        raise Denied(f'git: -C must be a root-era module dir, got: {saw_c_dir}')
    if sub not in _GIT_SUBCMDS:
        raise Denied(f'git: subcommand not allowed: {sub}')
    _check_git_dir_root_owned(saw_c_dir)


def _check_git_dir_root_owned(repo):
    """ops #645 W0: root git reads <repo>/.git/config, and config keys run commands
    (core.fsmonitor, core.hooksPath, remote.*.uploadpack, filter drivers …). The
    root-era module dirs are on the WRITE allowlist, so .git is now deny-listed for
    writes; this exec-time check also refuses a .git (or its config / hooks dir) that
    is a symlink, not root's, or writable by group or others — e.g. one a migration
    `chown -R` handed to the console user."""
    for rel, want_dir in (('.git', True), ('.git/config', False), ('.git/hooks', True)):
        p = os.path.join(repo, rel)
        try:
            st = os.lstat(p)
        except (FileNotFoundError, NotADirectoryError):
            continue                    # git itself fails on a missing repo
        except PermissionError:
            continue                    # only in tests: the broker runs as root
        if stat.S_ISLNK(st.st_mode) or (stat.S_ISDIR(st.st_mode) != want_dir):
            raise Denied(f'git: {p} is not a plain {"directory" if want_dir else "file"}')
        if st.st_uid != 0 or st.st_mode & 0o022:
            raise Denied(f'git: {p} must be root-owned and not group/other-writable')


# TAK's rpm/deb ships apply-selinux.sh which compiles + installs TAK's own SELinux
# policy module (and uses sudo internally), so it must run as root. Allow ONLY this
# one exact, TAK-provided script — never `bash -c`, never any other path.
# ops #2612: _do_exec does not run the file in place. _tak_selinux_checked compares it
# and takserver-policy.te with the package database and runs a root-only copy.
_TAK_BASH_SCRIPTS = ('/opt/tak/apply-selinux.sh',)


def _check_bash(argv):
    if len(argv) != 2 or argv[1] not in _TAK_BASH_SCRIPTS:
        raise Denied('bash: only the TAK apply-selinux.sh script is allowed')
    _check_tak_script_trusted(argv[1])


def _check_tak_script_trusted(path, who='bash', tak_group_ok=False):
    """ops #645 W0: `bash /opt/tak/apply-selinux.sh` runs as root, and /opt/tak was on
    the write allowlist (and may be a link into the console's own TAK bundle). Run it
    only when the file and every directory up to / are real (no symlink), owned by
    root or the TAK service user, and not writable by group/other — i.e. as the TAK
    package installed it. Broker writes to the exact path are deny-listed too.
    This is a first filter only. The `tak` account owns these names and can change
    them after this check, so it is not what keeps `tak` from root: ops #2612 runs a
    copy whose bytes match the package database (_tak_selinux_checked).
    tak_group_ok (a step that runs as `tak`): the TAK .deb/.rpm ships config.cfg and
    cert-metadata.sh as 0674 tak:tak, so write for group `tak` or root is accepted."""
    owners, groups = {0}, set()
    try:
        tak = pwd.getpwnam('tak')
        owners.add(tak.pw_uid)
        if tak_group_ok:
            groups = {0, tak.pw_gid}
    except KeyError:
        pass
    cur = ''
    for c in [''] + [c for c in path.split('/') if c]:
        cur = (cur.rstrip('/') + '/' + c) if c else '/'
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            return                      # bash fails on a missing file by itself
        except PermissionError:
            return                      # only in tests: the broker runs as root
        writable = st.st_mode & (0o002 if st.st_gid in groups else 0o022)
        if stat.S_ISLNK(st.st_mode) or st.st_uid not in owners or writable:
            raise Denied(f'{who}: {cur} is not as the TAK package installed it '
                         '(symlink, foreign owner or group/other-writable)')


def _check_gpg(argv):
    """gpg is only allowed to DEARMOR an apt repo signing key to an allowlisted
    path: `gpg [--batch --yes] --dearmor -o /usr/share/keyrings/<x>.gpg`. The key
    material arrives on stdin (a downloaded public key). Deny every other gpg
    operation (sign/encrypt/export-secret/edit-key/keyserver/etc.)."""
    has_dearmor = '--dearmor' in argv
    out = None
    ok_flags = {'--batch', '--yes', '--dearmor', '-o', '--output', '-q', '--quiet'}
    i = 1
    while i < len(argv):
        a = argv[i]
        if a in ('-o', '--output'):
            if i + 1 >= len(argv):
                raise Denied('gpg: -o without path')
            out = argv[i + 1]
            i += 2
            continue
        if a.startswith('--output='):
            out = a.split('=', 1)[1]
            i += 1
            continue
        if a.startswith('-') and a not in ok_flags:
            raise Denied(f'gpg: option not allowed: {a}')
        i += 1
    if not has_dearmor:
        raise Denied('gpg: only --dearmor is allowed')
    if out is None:
        raise Denied('gpg: --dearmor requires -o <allowlisted path>')
    _path_allowed(out)
    if _tak_no_bulk_write(out):                                  # ops #3048
        raise Denied(f'gpg: no output into the TAK Server folder: {out}')


# find actions that WRITE, DELETE, or EXECUTE — the reason find was denied. Every
# other find primitive only reads/traverses/prints-to-stdout, which is harmless
# metadata inspection (same class as `test`/`ss`). NB: match the base action name
# AND its `=`/space forms; `-fprintf FILE` etc. write to an arbitrary path.
_FIND_DENIED_ACTIONS = ('-exec', '-execdir', '-ok', '-okdir', '-delete',
                        '-fprintf', '-fprint', '-fprint0', '-fls')


def _check_find(argv):
    """find is read-only ONLY once its command/write/delete actions are refused.
    The console uses `find <dir> -maxdepth N -name … -type f` to scan a container
    volume for planted `.so` files. Deny -exec*/-ok*/-delete/-fprint*/-fls (which
    run commands or write files as root); everything else is traversal + stdout."""
    for a in argv[1:]:
        base = a.split('=', 1)[0]
        if base in _FIND_DENIED_ACTIONS:
            raise Denied(f'find: action not allowed: {a}')


def _check_cp(argv, cwd=None):
    """cp: the DESTINATION (last positional) must be allowlisted; the SOURCE is a
    root READ, allowed from anywhere EXCEPT a deny-listed secret — the same model
    as install(1) (the console stages e.g. an LE p12 or a module overlay from
    /tmp or its own install tree into an allowlisted dir). One extra guard cp
    needs that install does not: a RECURSIVE copy (`cp -r /etc …`) would clone a
    whole secret tree past the single-path deny check, so for -r/-R/-a every
    source must ALSO be allowlisted (strict), not merely non-deny."""
    recursive = False
    positionals = []
    for a in argv[1:]:
        # ops #645 W2: no target-dir flag (the dest would skip the check below), no
        # -l/-s (a hard link to a unit file turns a data write into a unit write)
        if a.startswith('--'):
            if a not in _CP_LONG and not a.startswith(('--preserve=', '--no-preserve=')):
                raise Denied(f'cp: option not allowed: {a}')
        elif a.startswith('-') and a != '-' and not set(a[1:]) <= _CP_SHORT:
            raise Denied(f'cp: option not allowed: {a}')
        if a.startswith('-') and a != '-':
            # ops #645 W0: `--preserve=mode` without ownership makes ROOT the owner
            # of a copy that keeps the source's setuid bit (a console-made 4755
            # file becomes a root setuid binary). -p/-a also keep the owner, so the
            # bit stays on the console's own uid: those stay allowed.
            if a.startswith('--preserve='):
                keep = a.split('=', 1)[1].split(',')
                if 'mode' in keep and not ({'ownership', 'all'} & set(keep)):
                    raise Denied('cp --preserve=mode without ownership not allowed')
            if a in ('-r', '-R', '-a', '--recursive', '--archive') or (
                    len(a) > 1 and a[0] == '-' and not a.startswith('--')
                    and any(c in a[1:] for c in 'raR')):
                recursive = True
            continue
        positionals.append(a)
    if len(positionals) < 2:
        raise Denied('cp: need at least a source and a destination')
    base_cwd = cwd if (cwd and isinstance(cwd, str) and cwd.startswith('/')) else '/'
    def _resolve(p):
        return p if p.startswith('/') else os.path.join(base_cwd, p)
    dst = _resolve(positionals[-1])
    _check_exec_into_root_run('cp', [_path_allowed(dst)])   # dest allowlisted, not a unit
    _opt_tak_dir_landing(dst, 'cp')                         # ops #3045
    _check_tak_loaded_copy(argv, dst)                       # ops #3048
    for src in positionals[:-1]:
        sp = _resolve(src)
        if recursive:
            _path_allowed(sp)                # -r: source strictly allowlisted too
        else:
            spn = os.path.normpath(sp)
            if spn in PATH_DENY_EXACT or any(spn.startswith(d) for d in PATH_DENY_PREFIX):
                raise Denied(f'cp: source not permitted: {src}')


def _check_chcon(argv, cwd=None):
    """chcon relabels a file's SELinux type. Allow ONLY `-t <safe type>` on an
    allowlisted path (the console relabels its own binaries/content, e.g.
    /usr/bin/caddy -> httpd_exec_t). Deny -u/-r (user/role), --reference, and
    relabelling to a security-sensitive type or an off-allowlist path."""
    t = None
    paths = []
    i = 1
    while i < len(argv):
        a = argv[i]
        if a == '-t' and i + 1 < len(argv):
            t = argv[i + 1]
            i += 2
            continue
        if a.startswith('--type='):
            t = a.split('=', 1)[1]
            i += 1
            continue
        if a in ('-R', '-v', '-h', '--no-dereference', '-P'):
            i += 1
            continue
        if a.startswith('-'):
            raise Denied(f'chcon: option not allowed: {a}')
        paths.append(a)
        i += 1
    if t is None or t not in SELINUX_SAFE_TYPES:
        raise Denied(f'chcon: type not in safe set: {t}')
    base_cwd = cwd if (cwd and isinstance(cwd, str) and cwd.startswith('/')) else '/'
    for p in paths:
        _path_allowed(p if p.startswith('/') else os.path.join(base_cwd, p))


SYSCTL_SAFE_PREFIXES = ('vm.', 'fs.', 'net.', 'dev.')


def _check_sysctl(argv):
    """sysctl can set `kernel.core_pattern=|cmd` (arbitrary root exec on crash),
    `kernel.modprobe`, `kernel.hotplug`, etc. Allow ONLY safe tuning namespaces
    (the console uses vm.swappiness / vm.overcommit_memory)."""
    for a in argv[1:]:
        if a.startswith('-'):
            if a in ('-w', '-n', '-q', '-e', '-N', '-a', '-A'):
                continue
            raise Denied(f'sysctl flag not allowed: {a}')
        param = a.split('=', 1)[0].strip()
        if not param.startswith(SYSCTL_SAFE_PREFIXES):
            raise Denied(f'sysctl param not in safe namespace (vm./fs./net.): {param}')


# ops #645 W0 add-on (Security review): install(1) takes ONLY the flags the
# console uses (code scan + test6/test12 audit logs): `-D`, `-m MODE`, `-o OWNER`,
# `-g GROUP`, and `-mMODE` attached. A deny-list of flag spellings was bypassed by
# GNU's unique long-option prefixes (`--mo=4755`, `--own=`, `--strip-p=`, `--tar=`)
# and combined short flags (`-Dm4755`), so every other flag is refused.
_INSTALL_OWNERS = frozenset({'root', 'tak'})
_INSTALL_MODE_RE = re.compile(r'^0?[0-7]{3}$')     # plain rwx modes: no setuid/setgid/sticky


def _parse_install(argv):
    """Walk install(1)'s argv with the exact allow-list. Returns (owners, paths)."""
    owners, paths = [], []
    i = 1
    while i < len(argv):
        a = argv[i]
        if a == '-D':
            i += 1
            continue
        if a in ('-m', '-o', '-g'):
            if i + 1 >= len(argv):
                raise Denied(f'install: {a} needs a value')
            v = argv[i + 1]
            if a == '-m':
                if not _INSTALL_MODE_RE.fullmatch(v):
                    raise Denied(f'install: mode not allowed: {v}')
            elif v not in _INSTALL_OWNERS:
                raise Denied(f'install: owner/group not allowed: {v}')
            else:
                owners.append(v)
            i += 2
            continue
        if a.startswith('-m') and len(a) > 2:
            if not _INSTALL_MODE_RE.fullmatch(a[2:]):
                raise Denied(f'install: mode not allowed: {a[2:]}')
            i += 1
            continue
        if a.startswith('-'):
            raise Denied(f'install: option not allowed: {a}')
        paths.append(a)
        i += 1
    return owners, paths


def _check_install(argv):
    """install(1): `install [-D] [-m MODE] [-o OWNER] [-g GROUP] src dst`. The
    SOURCE is a read of a console-owned file (anywhere); only the DEST must be
    allowlisted. Only the console's own flags pass (_parse_install), which also
    closes `--strip-program=cmd` (root runs it) and `-t`/`--target-directory`
    (the dest would skip the check below)."""
    owners, paths = _parse_install(argv)
    if paths:
        dst = _path_allowed(paths[-1])   # dst = last positional path
        _check_exec_into_root_run('install', [dst])          # ops #645 W2
        _opt_tak_dir_landing(dst, 'install')                 # ops #3045
        _check_tak_loaded_copy(argv, dst)                    # ops #3048
        if _root_runs(dst) and any(o not in ('root', '0') for o in owners):
            raise Denied(f'install: root-run paths stay root-owned: {dst}')
        # SOURCE hardening: install(1) reads its source(s) as ROOT and can copy to
        # an allowlisted (console-readable) dest, so an unguarded source is an
        # arbitrary root-READ primitive (e.g. `install -m 0644 /etc/shadow
        # <allowlisted-dest>` then read the dest as the console user). A legit
        # source may be any console-owned file, but never a deny-listed secret —
        # reject sources in PATH_DENY.
        for src in paths[:-1]:
            sp = os.path.normpath(src)
            if sp in PATH_DENY_EXACT or any(sp.startswith(d) for d in PATH_DENY_PREFIX):
                raise Denied(f'install: source not permitted: {src}')


# systemd-run is a DIRECT root-exec primitive (it can launch any command as root,
# and via --property=ExecStartPre=/--scope/--pty etc. inject more). It is allowed
# ONLY in the exact shape the kernel-patch job uses: the fixed transient unit name
# running the fixed, broker-written /var/lib/infratak-kernel-patch.sh, with only
# the StandardOutput/StandardError append-to-the-known-log properties and the
# exact --setenv strings the job uses. This is no broader than `systemctl start`
# of a console-written unit (already allowed); anything else is denied.
_KPATCH_UNIT_NAME = 'infratak-kernel-patch'
_KPATCH_SCRIPT = '/var/lib/infratak-kernel-patch.sh'
_KPATCH_LOG = '/var/log/takguard/kernel-patch.log'
_SYSTEMD_RUN_ALLOWED_PROPERTIES = {
    'StandardOutput=append:' + _KPATCH_LOG,
    'StandardError=append:' + _KPATCH_LOG,
}
# env vars are not exec, BUT they can turn the fixed `/bin/bash <script>` into
# arbitrary root exec: BASH_ENV/ENV source a file in a non-interactive shell,
# LD_PRELOAD/LD_LIBRARY_PATH hijack the loader, and even PATH=<attacker dir>
# redirects the script's bare `apt-get`/`dnf`. The whole invocation is a fixed
# shape, so pin the EXACT --setenv strings (key AND value), not just keys.
_SYSTEMD_RUN_ALLOWED_SETENV = {
    'DEBIAN_FRONTEND=noninteractive',
    'NEEDRESTART_MODE=a',
    'PATH=/usr/sbin:/usr/bin:/sbin:/bin',
}


# v10.0.8: second fixed systemd-run shape — the non-root migration job
# (app.py console_migrate_nonroot_api). Only launched by a ROOT console (the
# route refuses non-root), but permissive root boxes route it through the broker
# for audit, so the shape must be in the rulebook or it pollutes the clean-audit
# flip gate with WOULD-DENY noise. Same inherent power as the kernel-patch job.
_MIGRATE_UNIT_NAME = 'infratak-nonroot-migrate'
_MIGRATE_LOG = '/var/log/takwerx-console-nonroot-migrate.log'
_MIGRATE_SCRIPT_SUFFIX = '/scripts/migrate-console-nonroot.sh'
_MIGRATE_ALLOWED_PROPERTIES = {
    'StandardOutput=append:' + _MIGRATE_LOG,
    'StandardError=append:' + _MIGRATE_LOG,
    # RHEL/SELinux: the migrate unit must run unconfined (same treatment the
    # console + broker units already carry) — exact string, nothing else.
    'SELinuxContext=system_u:system_r:unconfined_service_t:s0',
}

# v10.3.0 W4: THIRD fixed systemd-run shape — the console-driven in-place Ubuntu
# 22.04 -> 24.04 upgrade (app.py _os_upgrade_start_job). Same inherent power as
# the kernel-patch job (root runs a console-written script), pinned the same way:
# this unit name, exactly `/bin/bash /var/lib/infratak-os-upgrade.sh`, the two
# append-log properties, and the kernel-patch --setenv allowlist plus ONE extra
# pinned by full KEY=VALUE: RELEASE_UPGRADER_NO_SCREEN=1. ubuntu-release-upgrader
# re-execs itself inside GNU screen unless that variable is set
# (DistUpgradeMain.py, ubuntu/noble), and a transient unit has no tty for screen.
# Nothing else widens; a fourth unit or an unpinned --setenv fails
# /redteam-selfaudit (REGRESSION:broker-systemd-run).
_OSUP_UNIT_NAME = 'infratak-os-upgrade'
_OSUP_SCRIPT = '/var/lib/infratak-os-upgrade.sh'
_OSUP_LOG = '/var/log/infratak-os-upgrade.log'
_OSUP_ALLOWED_PROPERTIES = {
    'StandardOutput=append:' + _OSUP_LOG,
    'StandardError=append:' + _OSUP_LOG,
}
_OSUP_ALLOWED_SETENV = _SYSTEMD_RUN_ALLOWED_SETENV | {
    'RELEASE_UPGRADER_NO_SCREEN=1',
}

# ops #2727: FOURTH fixed systemd-run shape — the Node-RED saved-password restore
# job (app.py _nodered_cred_rollback_start). A rollback to a release older than
# the `_cp_private_into` fix restarts the OLD console, whose own post-update
# deploy re-copies flows_cred.json as root:root 600, so the saved password is
# lost. This job outlives that console restart, waits for the old deploy to
# end, and puts the saved file back inside the nodered container. It can touch
# ONE file in ONE container (`/data/flows_cred.json` in `nodered`) and nothing
# else. Pinned like the OS-upgrade shape: this unit name, exactly
# `/bin/bash /var/lib/infratak-nodered-cred-restore.sh`, the two append-log
# properties, and ONE --setenv (PATH, full KEY=VALUE). No other --setenv, no
# other property, no extra argument.
_NRCR_UNIT_NAME = 'infratak-nodered-cred-restore'
_NRCR_SCRIPT = '/var/lib/infratak-nodered-cred-restore.sh'
_NRCR_LOG = '/var/log/infratak-nodered-cred-restore.log'
_NRCR_ALLOWED_PROPERTIES = {
    'StandardOutput=append:' + _NRCR_LOG,
    'StandardError=append:' + _NRCR_LOG,
}
_NRCR_ALLOWED_SETENV = {
    'PATH=/usr/sbin:/usr/bin:/sbin:/bin',
}


def _check_systemd_run(argv):
    """Allow ONLY the four fixed transient-unit invocations: the kernel-patch job,
    the non-root migration job, the OS-upgrade job (v10.3.0 W4) and the Node-RED
    cred-restore job (ops #2727). Everything else is denied. --setenv values are pinned by FULL `KEY=VALUE` per unit — an
    env var is enough to turn the fixed `/bin/bash <script>` into arbitrary root
    exec (BASH_ENV, LD_PRELOAD, PATH), so the key alone is never enough."""
    saw_unit = None
    positionals = []
    props = []
    setenvs = []
    for a in argv[1:]:
        if positionals:
            # past the launched command — the rest are ITS args (validated as
            # part of the fixed positional shape below), not systemd-run flags
            positionals.append(a)
            continue
        if a in ('--no-block', '--collect'):
            continue
        if a.startswith('--unit='):
            unit = a.split('=', 1)[1]
            if unit not in (_KPATCH_UNIT_NAME, _MIGRATE_UNIT_NAME, _OSUP_UNIT_NAME, _NRCR_UNIT_NAME):
                raise Denied(f'systemd-run: only units {_KPATCH_UNIT_NAME}/'
                             f'{_MIGRATE_UNIT_NAME}/{_OSUP_UNIT_NAME}/'
                             f'{_NRCR_UNIT_NAME} allowed')
            saw_unit = unit
            continue
        if a.startswith('--description='):
            continue
        if a.startswith('--property='):
            props.append(a.split('=', 1)[1])
            continue
        if a.startswith('--setenv='):
            setenvs.append(a.split('=', 1)[1])   # the FULL KEY=VALUE, checked per unit below
            continue
        if a.startswith('-'):
            raise Denied(f'systemd-run: flag not allowed: {a}')
        positionals.append(a)
    if saw_unit is None:
        raise Denied('systemd-run: missing required --unit=')
    if saw_unit == _OSUP_UNIT_NAME:
        allowed_setenv = _OSUP_ALLOWED_SETENV
    elif saw_unit == _NRCR_UNIT_NAME:
        allowed_setenv = _NRCR_ALLOWED_SETENV
    else:
        allowed_setenv = _SYSTEMD_RUN_ALLOWED_SETENV
    for s in setenvs:
        if s not in allowed_setenv:
            raise Denied(f'systemd-run: setenv not allowed: --setenv={s}')
    if saw_unit == _KPATCH_UNIT_NAME:
        for p in props:
            if p not in _SYSTEMD_RUN_ALLOWED_PROPERTIES:
                raise Denied(f'systemd-run: property not allowed: --property={p}')
        if positionals != ['/bin/bash', _KPATCH_SCRIPT]:
            raise Denied(f'systemd-run: only `/bin/bash {_KPATCH_SCRIPT}` allowed')
        return
    if saw_unit == _OSUP_UNIT_NAME:
        for p in props:
            if p not in _OSUP_ALLOWED_PROPERTIES:
                raise Denied(f'systemd-run: property not allowed: --property={p}')
        if positionals != ['/bin/bash', _OSUP_SCRIPT]:
            raise Denied(f'systemd-run: only `/bin/bash {_OSUP_SCRIPT}` allowed')
        return
    if saw_unit == _NRCR_UNIT_NAME:
        for p in props:
            if p not in _NRCR_ALLOWED_PROPERTIES:
                raise Denied(f'systemd-run: property not allowed: --property={p}')
        if positionals != ['/bin/bash', _NRCR_SCRIPT]:
            raise Denied(f'systemd-run: only `/bin/bash {_NRCR_SCRIPT}` allowed')
        return
    # migrate shape: /bin/bash <install>/scripts/migrate-console-nonroot.sh
    # --apply --auto-rollback. The install dir varies per box; the script is
    # console-written either way — same inherent near-root as a console-written
    # unit, so pin everything EXCEPT the install prefix.
    for p in props:
        if p not in _MIGRATE_ALLOWED_PROPERTIES:
            raise Denied(f'systemd-run: property not allowed: --property={p}')
    if (len(positionals) != 4 or positionals[0] != '/bin/bash'
            or not positionals[1].endswith(_MIGRATE_SCRIPT_SUFFIX)
            or '..' in positionals[1].split('/')
            or positionals[2:] != ['--apply', '--auto-rollback']):
        raise Denied('systemd-run: only `/bin/bash <install>%s --apply '
                     '--auto-rollback` allowed' % _MIGRATE_SCRIPT_SUFFIX)


def _check_systemctl(argv):
    """Allow only safe systemctl verbs. `link`/`edit`/`set-property`/
    `set-environment`/`switch-root` can run arbitrary root code or point a unit
    at console-controlled content, so they are denied."""
    for n, a in enumerate(argv[1:], start=1):
        if a.startswith('-'):
            continue               # global flag (--now, --no-block, -p, ...)
        if a in SYSTEMCTL_VERBS:
            # ops #645 W2.5: the nosuid boot unit stays on (a mask or disable plus a
            # reboot would bring the setuid route back before the broker re-applies it)
            if a in _SYSTEMCTL_NOSUID_DENY and any(
                    _names_nosuid_unit(u) for u in argv[n + 1:] if not u.startswith('-')):
                raise Denied(f'systemctl {a} {NOSUID_UNIT_NAME} denied: it keeps setuid '
                             'files out of the console\'s folders')
            return                 # first non-flag token is the verb
        raise Denied(f'systemctl verb not allowed: {a}')
    return                         # no verb (e.g. `systemctl --version`) — fine


_SYSTEMCTL_NOSUID_DENY = frozenset(('stop', 'disable', 'mask', 'kill'))


def _names_nosuid_unit(arg):
    """True when a systemctl unit argument means the nosuid unit: its name with or
    without `.service`, a path to it, or a glob that matches it."""
    import fnmatch
    u = os.path.basename(arg)
    if u == NOSUID_UNIT_NAME or u + '.service' == NOSUID_UNIT_NAME:
        return True
    return any(c in u for c in '*?[') and (fnmatch.fnmatchcase(NOSUID_UNIT_NAME, u)
                                          or fnmatch.fnmatchcase(NOSUID_UNIT_NAME[:-8], u))


def _mode_setid_bits(mode):
    """-> (setuid, setgid) a chmod/install MODE grants."""
    m = (mode or '').strip()
    if re.fullmatch(r'[0-7]{1,5}', m):
        d = int(m[-4]) if len(m) >= 4 else 0
        return bool(d & 4), bool(d & 2)
    suid = sgid = False
    for clause in m.split(','):
        for op in ('+', '='):
            if op in clause and 's' in clause.split(op, 1)[1]:
                who = clause.split(op, 1)[0] or 'a'
                suid = suid or any(c in who for c in 'ua')
                sgid = sgid or any(c in who for c in 'ga')
    return suid, sgid


def _check_mode_no_setid(mode, what, dirs_ok=False):
    """ops #645 W0: refuse a setuid/setgid bit. Root setting 4755 on a file the
    console wrote (or can write) is a root shell; no console call site sets one.
    Setgid on a DIRECTORY only makes new files inherit the group (the console runs
    `chmod 2775 /usr/local/etc`): allowed when the caller has checked that every
    target is a real directory (dirs_ok)."""
    suid, sgid = _mode_setid_bits(mode)
    if suid or (sgid and not dirs_ok):
        raise Denied(f'{what}: setuid/setgid mode not allowed: {mode}')


def _all_real_dirs(paths):
    """True when every path is an existing directory and not a symlink."""
    for p in paths:
        try:
            st = os.lstat(p)
        except OSError:
            return False
        if not stat.S_ISDIR(st.st_mode):
            return False
    return bool(paths)


def _check_path_args(base, argv, cwd=None):
    """For coreutils that mutate/read files, EVERY non-flag path argument must
    resolve (against the request cwd) into PATH_ALLOW and out of PATH_DENY.
    Relative args are NOT exempt — they are joined to cwd first, because the
    daemon honours a caller-supplied cwd (so `tee passwd` with cwd=/etc would
    otherwise hit /etc/passwd)."""
    base_cwd = cwd if (cwd and isinstance(cwd, str) and cwd.startswith('/')) else '/'
    # chmod/chown take a non-path first positional (the MODE / OWNER:GROUP) which
    # must NOT be treated as a path operand.
    skip_first_positional = base in ('chmod', 'chown')
    seen_positional = False
    checked, raw, owner_spec = [], [], None
    # ops #645 W2: only the flags each tool really uses (code scan + fleet audit
    # logs). Other flags carried paths past the check: `chmod -w,o+w /etc/passwd`
    # (GNU chmod reads a dash mode, and the file was skipped as "the mode"),
    # `chown --reference=F /etc/passwd`, `mv|ln --target-directory=/etc/sudoers.d`.
    allowed = _COREUTIL_FLAGS.get(base)
    for a in argv[1:]:
        if not a.startswith('-'):
            continue
        if allowed is None or not (a in allowed or (base == 'chown' and a.startswith('--from='))
                                   or (base == 'mkdir' and (a.startswith('--mode=')
                                                            or re.fullmatch(r'-m[0-7]{3,4}', a)))):
            raise Denied(f'{base}: option not allowed: {a}')
    if base == 'chmod':
        pos = [a for a in argv[1:] if not a.startswith('-')]
        if pos:
            targets = [p if p.startswith('/') else os.path.join(base_cwd, p) for p in pos[1:]]
            recursive = any(a in ('-R', '--recursive') or
                            (a.startswith('-') and not a.startswith('--') and 'R' in a)
                            for a in argv[1:])
            # setgid is fine on directories, but -R would also hit the files inside
            _check_mode_no_setid(pos[0], 'chmod',
                                 dirs_ok=not recursive and _all_real_dirs(targets))
    for a in argv[1:]:
        if base == 'chmod' and a.startswith('--reference'):
            raise Denied('chmod --reference not allowed (can copy a setuid bit)')
        if base == 'mkdir' and (a.startswith('--mode') or (a.startswith('-m') and len(a) > 2)):
            _check_mode_no_setid(a.split('=', 1)[1] if '=' in a else a[2:], 'mkdir',
                                 dirs_ok=True)
        if a == '--' or a.startswith('-'):
            continue               # flag — coreutils flags here don't take paths
        if skip_first_positional and not seen_positional:
            seen_positional = True
            owner_spec = a
            continue               # the MODE (chmod) / OWNER (chown) arg
        seen_positional = True
        # Everything else is a path operand and must be allowlisted.
        target = a if a.startswith('/') else os.path.join(base_cwd, a)
        try:
            checked.append(_path_allowed(target))   # raises Denied if outside allowlist
        except Denied:
            tn = _abs(target)
            if not _opt_tak_verb_exception(base, tn):     # ops #3045
                raise
            checked.append(tn)
        raw.append(a)
    # ops #3045: `mv|ln src /opt/tak/certs` would land src at certs/<its name>
    if base in ('mv', 'ln') and checked:
        _opt_tak_dir_landing(checked[-1], base)
    # ops #645 W2: no exec route around the content checks of root-run paths
    _check_exec_into_root_run(base, checked, link_args=raw if base == 'ln' else None)
    _check_tak_loaded_args(base, argv, checked, owner_spec)      # ops #3048
    rr = [t for t in checked if _root_runs(t)]
    if rr and base == 'chown' and owner_spec is not None and not _owner_is_root(owner_spec):
        raise Denied(f'chown: root-run paths stay root-owned: {rr[0]}')
    if rr and base == 'chmod' and owner_spec is not None and _mode_lets_go_write(owner_spec):
        raise Denied(f'chmod: root-run paths may not be group/other-writable: {rr[0]}')


# ---------------------------------------------------------------------------
# Audit log  (single chokepoint — Compliance C3/C7)
# ---------------------------------------------------------------------------
def _make_audit_logger():
    log = logging.getLogger('takwerx-broker-audit')
    log.setLevel(logging.INFO)
    if log.handlers:
        return log
    try:
        os.makedirs(AUDIT_DIR, exist_ok=True)
        os.chmod(AUDIT_DIR, 0o750)
        h = logging.handlers.RotatingFileHandler(
            AUDIT_LOG, maxBytes=20 * 1024 * 1024, backupCount=10)
    except OSError:
        h = logging.StreamHandler(sys.stderr)
    h.setFormatter(logging.Formatter('%(asctime)s %(message)s'))
    log.addHandler(h)
    # also mirror to journal/stderr so `journalctl -u takwerx-broker` shows it
    sh = logging.StreamHandler(sys.stderr)
    sh.setFormatter(logging.Formatter('%(message)s'))
    log.addHandler(sh)
    return log


AUDIT = None
# post-flip DENY visibility (PLAN-v10.0.8 §C): count denials since daemon start
# so the Cyber Controls card can surface them (read via ping — the console
# cannot read the audit log dir directly). WARNING level makes them stand out
# in `journalctl -u takwerx-broker -p warning`.
_DENY_LOCK = threading.Lock()
_DENY_COUNT = 0


def audit(peer, op, summary, verdict, detail=''):
    global _DENY_COUNT
    if AUDIT is None:
        return
    rec = {
        'op': op, 'verdict': verdict, 'summary': summary,
        'peer_uid': peer[1] if peer else None,
        'peer_pid': peer[0] if peer else None,
    }
    if detail:
        rec['detail'] = detail[:500]
    if verdict == 'DENY':
        with _DENY_LOCK:
            _DENY_COUNT += 1
        AUDIT.warning(json.dumps(rec))
    else:
        AUDIT.info(json.dumps(rec))


# ---------------------------------------------------------------------------
# Daemon
# ---------------------------------------------------------------------------
def _peercred(sock):
    """(pid, uid, gid) of the connecting process via SO_PEERCRED — kernel-
    provided identity, unforgeable."""
    try:
        creds = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED,
                                struct.calcsize('3i'))
        return struct.unpack('3i', creds)   # (pid, uid, gid)
    except (OSError, AttributeError):
        # AttributeError: SO_PEERCRED is Linux-only. Fail closed — a peer we
        # can't authenticate is rejected by _allowed_peer((-1)).
        return (-1, -1, -1)


def _allowed_peer(uid):
    """Only root or the console user may talk to the broker."""
    if uid == 0:
        return True
    try:
        return uid == pwd.getpwnam(BROKER_USER).pw_uid
    except KeyError:
        return False


def _recv_all(conn):
    buf = bytearray()
    while True:
        chunk = conn.recv(65536)
        if not chunk:
            break
        buf.extend(chunk)
        if len(buf) > MAX_MSG:
            raise Denied('request exceeds MAX_MSG')
    return bytes(buf)


# Fixed, root-owned PATH used to resolve EVERY exec'd binary to a trusted
# absolute location (see _do_exec). Identical to the systemd-run gate's pinned
# PATH. Deliberately excludes /usr/local/* and anything writable by the console
# user, so a basename allowlist match can never resolve to a caller-planted
# binary.
BROKER_TRUSTED_PATH = '/usr/sbin:/usr/bin:/sbin:/bin'


def _run_maybe_ufw_locked(argv, **kw):
    """subprocess.run(argv, **kw), holding UFW_LOCK_PATH when argv is ufw (see the
    constant for why). Waits up to UFW_LOCK_WAIT s for the lock; if it is still held
    the command is NOT run, and the caller gets exit 75 (EX_TEMPFAIL). Running anyway
    is the race this lock exists to stop, and a failed ufw call is visible where a
    clobbered rules file is not."""
    if os.path.basename(str(argv[0])) != 'ufw':
        return subprocess.run(argv, **kw)
    import fcntl
    fd = os.open(UFW_LOCK_PATH, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        # fail2ban's `flock` creates the file 644 if it gets there first, and any user
        # who can open a file can flock it — keep it root-only.
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
        deadline = time.monotonic() + UFW_LOCK_WAIT
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    msg = f'ufw lock {UFW_LOCK_PATH} still held after {UFW_LOCK_WAIT}s; not run\n'
                    return subprocess.CompletedProcess(argv, 75, b'', msg.encode())
                time.sleep(0.1)
        return subprocess.run(argv, **kw)
    finally:
        os.close(fd)                              # closing the fd releases the lock


def _do_exec(req):
    # NB: the allow/deny decision is made in _dispatch (so permissive mode can
    # execute-and-log). Do NOT re-validate the ALLOWLIST here or permissive mode
    # would block. The two steps below are EXECUTION-TIME HARDENING (not an
    # allow/deny decision): they normalize WHAT actually runs so a request that
    # passed the basename-only allowlist can't smuggle a different binary or a
    # loader-hijacking environment past it. They apply in both modes.
    argv = req.get('argv')
    if not isinstance(argv, list) or not argv:
        raise Denied('argv must be a non-empty list')
    # HARDENING (argv[0] spoof): check_exec matches the binary on basename ONLY,
    # but subprocess runs argv[0] verbatim — so argv[0]='/home/takwerx/x/systemctl'
    # would pass the allowlist (basename 'systemctl') yet execute the caller's
    # binary as root. Resolve the basename against a FIXED trusted PATH and run
    # THAT, ignoring any caller-supplied directory. Any argv[0] that carries a
    # directory but doesn't resolve onto the trusted PATH is refused. The bash/
    # runuser carve-outs reach here too, so their /tmp/bash spoof closes as well.
    _resolved = shutil.which(os.path.basename(argv[0]), path=BROKER_TRUSTED_PATH)
    if _resolved:
        argv = [_resolved] + list(argv[1:])
    elif '/' in argv[0]:
        raise Denied(f'exec path not on trusted PATH: {argv[0]}')
    inp = req.get('input_b64')
    input_bytes = base64.b64decode(inp) if inp else None
    timeout = min(int(req.get('timeout') or DEFAULT_TIMEOUT), MAX_TIMEOUT)
    cwd = req.get('cwd') or None
    if cwd and not (isinstance(cwd, str) and os.path.isdir(cwd)):
        cwd = None
    # ops #348: `docker compose --project-directory D` means "act as if run from D". Compose
    # resolves RELATIVE entries of COMPOSE_FILE (TAK Portal's `docker-compose.marketplace.yml` in
    # CloudTAK's .env) against the working directory, NOT --project-directory, so the caller's
    # cwd (the console's, usually `/`) made stop/up fail with "stat /docker-compose.marketplace.yml".
    # D is already in the argv check_exec saw; a caller could always send it as cwd, so this
    # grants nothing new.
    _pd = compose_project_dir(argv)
    if _pd:
        cwd = _pd
    # ops #3048 (both modes): a TAK cert script reads files from its working folder.
    _certs = _tak_cert_folder(argv)
    if _certs and os.path.isdir(_certs):
        cwd = _certs
    argv = _docker_bind_realpaths(argv)         # ops #645 W2.5: Docker gets the checked path
    argv = _docker_build_realpaths(argv, cwd)
    # HARDENING (env injection): NEVER honor a caller-supplied `env`. check_exec
    # validates argv only; a merged-in LD_PRELOAD/LD_LIBRARY_PATH/BASH_ENV/ENV/PATH
    # turns ANY allowed binary into arbitrary root code (the same vector the
    # systemd-run gate pins exact --setenv strings against). No broker exec request
    # carries env (the CLI proxy can't forward it either), so dropping it removes
    # nothing legitimate. The child inherits the broker's own root env, plus only
    # the explicit apt non-interactive keys below.
    env = None
    if _is_etl_build(argv):
        # ETL images are third-party Dockerfiles: their RUN steps must sit behind the same W5
        # egress block as ETL runs (no cloud metadata, no LAN, no host). BuildKit cannot attach
        # a build to a custom network; the classic builder can. Fixed value, this argv only.
        why = _etl_egress_gate()
        if why:
            raise Denied(f'docker build on {ETL_NETWORK}: {why}')
        env = dict(os.environ, DOCKER_BUILDKIT='0')
    if os.path.basename(argv[0]) in ('apt', 'apt-get'):
        env = dict(os.environ)
        env.setdefault('DEBIAN_FRONTEND', 'noninteractive')
        env.setdefault('NEEDRESTART_MODE', 'l')
        # DEBIAN_FRONTEND does not answer dpkg's conffile prompt: a package whose config
        # file is already on disk (the console writes /etc/caddy/Caddyfile before Caddy is
        # installed) died at "end of file on stdin at conffile prompt" and was left iU.
        # Keep the file on disk — the same choice the OS upgrade makes (L4). Fixed value,
        # set here because the -o Dpkg::Options form is denied by _check_pkgmgr.
        _dpkg_force = 'confdef,confold'
        # ops #1218: DPKG_FORCE REPLACES dpkg's built-in defaults, and `downgrade` is one of
        # them. With it gone, `apt-get install --allow-downgrades ./older.deb` plans the
        # downgrade, then dpkg prints "will not downgrade ... skipping" (term.log only) and
        # apt exits 0 with the newer package still installed (measured on a fresh Ubuntu
        # 22.04 box, TAK Server R105 -> R104: adding `downgrade` made it install). Put it back
        # only when the caller passed apt's own --allow-downgrades, which is the opt-in.
        if '--allow-downgrades' in argv[1:]:
            _dpkg_force += ',downgrade'
        env.setdefault('DPKG_FORCE', _dpkg_force)
    # ops #2545 (both modes): chown, chmod and tee on a path below the TAK Server
    # folder never resolve a name there through a link.
    tak = _tak_tree_exec(argv, cwd, input_bytes, timeout, env)
    if tak is not None:
        return tak
    if _docker_cp_needs_stage(argv):
        # ops #645 W0 (hardening, both modes): a docker cp whose host path is not on
        # the allowlist never lets root open that path; the console user does the
        # host side with its own permissions.
        a = list(argv)
        if a[1] == 'container':
            a = [a[0], 'cp'] + a[3:]
        proc = _docker_cp_staged(a, timeout)
    else:
        # ops #645 W0 part 2 (both modes): a local .deb/.rpm installs only as a
        # root-checked copy (TAK release key, or Caddy's published SHA-512).
        argv, pkg_stage = _pkg_stage_verified(argv, cwd, timeout)
        try:
            proc = _run_maybe_ufw_locked(argv, input=input_bytes, capture_output=True,
                                         timeout=timeout, cwd=cwd, env=env)
        finally:
            if pkg_stage:
                shutil.rmtree(pkg_stage, ignore_errors=True)
    return {
        'ok': True,
        'returncode': proc.returncode,
        'stdout_b64': base64.b64encode(proc.stdout or b'').decode(),
        'stderr_b64': base64.b64encode(proc.stderr or b'').decode(),
    }


def _is_console_owned(path):
    """True if `path` is under a console-WRITABLE allowlist prefix (bundle dir or
    a home module dir). Those dirs are owned by the console user, so it can plant
    a symlink at the target between the allowlist check and the write."""
    return any(path == p.rstrip('/') or path.startswith(p) for p in _CONSOLE_OWNED_PREFIXES)


def _write_all(fd, data):
    """os.write() until every byte is out (one call may write less than asked)."""
    view = memoryview(data)
    while view:
        n = os.write(fd, view)
        view = view[n:]


def _atomic_replace(path, content, perm):
    """Write `content` to `path` by temp file + rename, so a process that already has
    the old file open (a running bash script reads its source as it goes) keeps the OLD
    inode and finishes cleanly. ops #666 / infra-TAK #473: the in-place O_TRUNC write
    in _do_write rewrote tak-post-start.sh under a running unit and the unit died with
    exit 2.

    Returns True when done. Returns False, having changed nothing, when the target is a
    kind of file that must keep being written in place: a symlink, a non-regular file,
    a file with other hard links, or a mount point (rename gives EBUSY/EXDEV). Any other
    failure (disk full...) raises with the target untouched. It never falls back after a
    failed write: truncating the target then would be the very bug this fixes."""
    perm = _write_perm(perm)        # ops #3055: also when permissive mode runs a WOULD-DENY write
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        st = None
    if st is not None and (not stat.S_ISREG(st.st_mode) or st.st_nlink > 1):
        return False
    d, base = os.path.split(path)
    tmp = os.path.join(d, '.%s.tmp-%d-%s' % (base, os.getpid(), os.urandom(4).hex()))
    # 0o600 until the final mode is set, so a secret never sits readable in the temp file.
    # A new file with no perm keeps the old 0o644 (subject to umask) via the open mode.
    create_mode = 0o644 if (st is None and perm is None) else 0o600
    # O_EXCL|O_NOFOLLOW: a planted link at the temp name can never be written through.
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, create_mode)
    try:
        try:
            if perm is not None:
                os.fchmod(fd, perm)
            elif st is not None:
                os.fchmod(fd, stat.S_IMODE(st.st_mode))
            if st is not None:
                try:
                    os.fchown(fd, st.st_uid, st.st_gid)
                except OSError:
                    pass
                try:   # keep the SELinux label an in-place write would have kept (Rocky)
                    os.setxattr(tmp, 'security.selinux', os.getxattr(path, 'security.selinux'))
                except (OSError, AttributeError):
                    pass
            _write_all(fd, content)
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            os.rename(tmp, path)
        except OSError as e:
            if e.errno in (errno.EBUSY, errno.EXDEV):
                os.unlink(tmp)
                return False
            raise
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    try:   # make the rename itself durable; best effort
        dfd = os.open(d, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        pass
    return True


# ---------------------------------------------------------------------------
# ops #2545: file steps below the TAK Server folder.
# The TAK Server account owns this folder and all below it, so a name there is
# never resolved through a symbolic link when root writes it or changes its owner
# or mode. The folder itself may be a link (a Docker install points it at the
# bundle); it sits in root-owned /opt. Each name below it is opened one at a time,
# relative to the folder above, without following a link.
# ---------------------------------------------------------------------------
TAK_TREE_ROOT = '/opt/tak'
_PROC_FD_DIR = '/proc/self/fd'
_HARDLINK_SYSCTL = '/proc/sys/fs/protected_hardlinks'


def _tak_tree_norm(path):
    """`path` with '.', doubled and trailing slashes removed ('..' is resolved as text)."""
    return '/' + os.path.normpath(path).lstrip('/')


def _tak_tree_roots():
    """The names of the TAK folder: TAK_TREE_ROOT and, when that name is a link (a
    container install points it at the unpacked bundle), the folder it points at.
    Both names are the same tree, so a path below either one gets the same check."""
    root = TAK_TREE_ROOT.rstrip('/')
    try:
        real = os.path.realpath(root)
    except (OSError, ValueError):
        real = root
    return [root] if real in (root, '/', '') else [root, real]


def _tak_tree_split(path):
    """(the root name `path` is below, its names below that root), or (None, None)."""
    for root in _tak_tree_roots():
        if path.startswith(root + '/'):
            parts = [c for c in path[len(root) + 1:].split('/') if c]
            if parts:
                return root, parts
    return None, None


def _tak_tree_parts(path):
    """The names of `path` below the TAK folder, or None when it is not below it
    (the folder itself is not 'below')."""
    return _tak_tree_split(path)[1]


def _hardlinks_protected():
    """True when the kernel lets an account hard-link only files it could write."""
    try:
        with open(_HARDLINK_SYSCTL) as f:
            return f.read().strip() == '1'
    except OSError:
        return False


def _tak_tree_open_parent(path):
    """Open the folder that holds the last name of `path` (which must be below
    TAK_TREE_ROOT). Returns (dir_fd, last_name); the caller closes dir_fd. Raises
    Denied when a name on the way is a symbolic link, OSError when one is missing
    or is not a folder."""
    at, parts = _tak_tree_split(path)
    if not parts:
        raise Denied(f'not below {TAK_TREE_ROOT}: {path}')
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
    fd = os.open(TAK_TREE_ROOT, flags)       # the same folder under either of its names
    try:
        for comp in parts[:-1]:
            at += '/' + comp
            try:
                nfd = os.open(comp, flags | os.O_NOFOLLOW, dir_fd=fd)
            except OSError as e:
                if e.errno in (errno.ELOOP, errno.ENOTDIR, errno.EMLINK):
                    try:
                        is_link = stat.S_ISLNK(os.stat(comp, dir_fd=fd,
                                                       follow_symlinks=False).st_mode)
                    except OSError:
                        is_link = False
                    if is_link:
                        raise Denied(f'{at} is a symbolic link; not used') from None
                raise
            os.close(fd)
            fd = nfd
    except BaseException:
        os.close(fd)
        raise
    return fd, parts[-1]


def _tak_tree_refuse_hardlink(st, path, word='changed'):
    if stat.S_ISREG(st.st_mode) and st.st_nlink > 1 and not _hardlinks_protected():
        raise Denied(f'{path} has more than one hard link; not {word}')


def _tak_tree_open_read_at(dfd, name, path, word='read'):
    """Open the file `name` of the opened folder `dfd` for reading, never through a
    link. ops #2610: a read as root of a name the TAK account owns gives out only the
    file that is there. Denied for a link, for a file with a second hard link (on a
    kernel that lets an account link a file it cannot read) and for a device or pipe."""
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                     dir_fd=dfd)
    except OSError as e:
        if e.errno in (errno.ELOOP, errno.EMLINK):
            raise Denied(f'{path} is a symbolic link; not {word}') from None
        raise
    try:
        st = os.fstat(fd)
        if stat.S_ISDIR(st.st_mode):
            raise IsADirectoryError(errno.EISDIR, 'Is a directory')
        if not stat.S_ISREG(st.st_mode):
            raise Denied(f'{path} is not a regular file; not {word}')
        _tak_tree_refuse_hardlink(st, path, word)
    except BaseException:
        os.close(fd)
        raise
    return fd


def _tak_tree_open_read(path, word='read'):
    """The same for a full path below the TAK folder: each folder name on the way is
    opened without following a link."""
    dfd, name = _tak_tree_open_parent(path)
    try:
        return _tak_tree_open_read_at(dfd, name, path, word)
    finally:
        os.close(dfd)


def _tak_tree_replace(path, content):
    """Give the file at `path` (below the TAK folder) the new `content`, as `sed -i`
    does: a new file in the same opened folder, then one rename onto the name. The
    new file gets the owner, the mode and the SELinux label of the old one. A link
    or a file with a second hard link is refused and nothing is changed."""
    dfd, name = _tak_tree_open_parent(path)
    try:
        old = _tak_tree_open_read_at(dfd, name, path, 'changed')
        try:
            st = os.fstat(old)
            tmp = '.%s.tmp-%s' % (name[:60], os.urandom(8).hex())
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                         | os.O_CLOEXEC, 0o600, dir_fd=dfd)
            try:
                try:
                    try:
                        os.fchown(fd, st.st_uid, st.st_gid)
                    except OSError:
                        pass
                    try:
                        os.setxattr(fd, 'security.selinux',
                                    os.getxattr(old, 'security.selinux'))
                    except (OSError, AttributeError):
                        pass
                    _write_all(fd, content)
                    os.fchmod(fd, stat.S_IMODE(st.st_mode))
                    os.fsync(fd)
                finally:
                    os.close(fd)
                os.rename(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
            except BaseException:
                try:
                    os.unlink(tmp, dir_fd=dfd)
                except OSError:
                    pass
                raise
        finally:
            os.close(old)
    finally:
        os.close(dfd)


def _tak_tree_open_file(dfd, name, path, append=False):
    """Open the file `name` in the folder `dfd` for writing, never through a link.
    Returns the fd, positioned for the write (emptied unless `append`)."""
    flags = (os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
             | (os.O_APPEND if append else 0))
    try:
        fd = os.open(name, flags, 0o644, dir_fd=dfd)
    except OSError as e:
        if e.errno in (errno.ELOOP, errno.EMLINK):
            raise Denied(f'{path} is a symbolic link; not written') from None
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise Denied(f'{path} is not a regular file; not written')
        _tak_tree_refuse_hardlink(st, path)
        if not append:
            os.ftruncate(fd, 0)
    except BaseException:
        os.close(fd)
        raise
    return fd


def _tak_tree_write(path, content, append=False, perm=None, atomic=False):
    """The `write` op for a path below TAK_TREE_ROOT. In place, like every other
    write (same inode, owner, mode and label), but no name is resolved through a link."""
    perm = _write_perm(perm)        # ops #3055: before any folder or file is opened
    dfd, name = _tak_tree_open_parent(path)
    try:
        if atomic and not append:
            # temp file + rename inside the folder that was opened above
            anchored = ('%s/%d/%s' % (_PROC_FD_DIR, dfd, name)
                        if os.path.isdir(_PROC_FD_DIR) else path)
            if _atomic_replace(anchored, content, perm):
                return
        fd = _tak_tree_open_file(dfd, name, path, append)
        try:
            _write_all(fd, content)
            if perm is not None:
                os.fchmod(fd, perm)
        finally:
            os.close(fd)
    finally:
        os.close(dfd)


def _tak_tree_operands(base, argv, cwd):
    """[(argv index, normalised absolute path)] for each path operand of a chown,
    chmod or tee argv that is below TAK_TREE_ROOT. Raises Denied for an operand
    there that cannot be handled without a risk ('..', an option that is not known)."""
    base_cwd = cwd if (cwd and isinstance(cwd, str) and cwd.startswith('/')) else '/'
    first_word = base in ('chmod', 'chown')      # the mode or the owner
    known = _COREUTIL_FLAGS.get(base) or set()
    odd, out, first_below, plain = None, [], False, False
    for i, a in enumerate(argv[1:], 1):
        if not isinstance(a, str):
            return []
        if a.startswith('-') and not plain:
            if a == '--':
                plain = True
            elif a not in known and not (base == 'chown' and a.startswith('--from=')):
                odd = a
            continue
        target = a if a.startswith('/') else os.path.join(base_cwd, a)
        raw = '/' + target.lstrip('/')
        p = _tak_tree_norm(target)
        dotdot = '..' in target.split('/')
        below = bool(_tak_tree_parts(p) or (dotdot and _tak_tree_parts(raw)))
        if first_word:
            # With an option that is not known (a mode such as -w, --reference=)
            # the tool takes this word as a path, so remember where it points.
            first_word = False
            first_below = below
            continue
        if below:
            if dotdot:
                raise Denied(f'{base}: ".." in a path below {TAK_TREE_ROOT}: {a}')
            if a.startswith('-'):
                raise Denied(f'{base}: name not allowed below {TAK_TREE_ROOT}: {a}')
            out.append((i, p))
    if odd is not None and (out or first_below):
        raise Denied(f'{base}: option not allowed for a path below {TAK_TREE_ROOT}: {odd}')
    return out


# ---------------------------------------------------------------------------
# ops #2605: cp, mv, rm, mkdir, rmdir and install at or below the TAK Server
# folder. These are done here, name by name inside opened folders, so no name
# below the folder is resolved through a symbolic link. A command with no name
# there is not handled (the caller runs the tool as before).
#   - a link at a folder name on the way: refused
#   - a link at the name that is copied to, moved, moved to or made: refused
#   - rm takes a link away as a link (it is never followed)
#   - a link inside a tree that is copied is copied as a link
# ---------------------------------------------------------------------------
_TAK_TREE_FILE_TOOLS = ('cp', 'mv', 'rm', 'mkdir', 'rmdir', 'install')
_TT_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
_TT_KEEP_P = ('mode', 'ownership', 'timestamps')
_TT_KEEP_ALL = _TT_KEEP_P + ('xattr',)
_TT_CP_LONG = {'--archive': 'a', '--recursive': 'r', '--force': 'f', '--no-clobber': 'n',
               '--no-dereference': 'P', '--verbose': 'v', '--no-target-directory': 'T'}
_TT_MV_LONG = {'--force': 'f', '--no-clobber': 'n', '--verbose': 'v',
               '--no-target-directory': 'T'}
_TT_RM_LONG = {'--force': 'f', '--recursive': 'r', '--verbose': 'v'}
_TT_MKDIR_LONG = {'--parents': 'p', '--verbose': 'v'}


def _tt_inside(p):
    """True when `p` is the TAK folder or a name below it."""
    return p in _tak_tree_roots() or bool(_tak_tree_parts(p))


def _tt_resolve(base, a, base_cwd):
    """(normalised path, True when it is at or below the TAK folder) for the name `a`."""
    target = a if a.startswith('/') else os.path.join(base_cwd, a)
    p = _tak_tree_norm(target)
    dotdot = '..' in target.split('/')
    inside = _tt_inside(p) or (dotdot and bool(_tak_tree_parts('/' + target.lstrip('/'))))
    if inside and dotdot:
        raise Denied(f'{base}: ".." in a path below {TAK_TREE_ROOT}: {a}')
    return p, inside


def _tt_option(base, a, o, nxt):
    """Record the option `a` in `o`. Returns how many following words it used (0 or 1),
    or None when the option is not one this code does."""
    long_ = a.startswith('--')
    letters = '' if long_ else a[1:]
    if base == 'cp':
        if a == '--preserve':
            o['keep'].update(_TT_KEEP_P)
            return 0
        if a.startswith('--preserve=') or a.startswith('--no-preserve='):
            for v in a.split('=', 1)[1].split(','):
                what = _TT_KEEP_ALL if v == 'all' else (v,)
                if a.startswith('--no'):
                    o['keep'].difference_update(what)
                else:
                    o['keep'].update(what)
            return 0
        if long_:
            letters = _TT_CP_LONG.get(a)
        if not letters or not set(letters) <= _CP_SHORT:
            return None
        for c in letters:
            if c == 'a':
                o['recursive'] = o['no_deref'] = True
                o['keep'].update(_TT_KEEP_ALL)
            elif c in 'rR':
                o['recursive'] = True
            elif c == 'p':
                o['keep'].update(_TT_KEEP_P)
            elif c in 'Pd':
                o['no_deref'] = True
            elif c == 'n':
                o['no_clobber'] = True
            elif c == 'T':
                o['no_dir'] = True
        return 0
    if base == 'mv':
        if long_:
            letters = _TT_MV_LONG.get(a)
        if not letters or not set(letters) <= set('fnvT'):
            return None
        o['no_clobber'] = o['no_clobber'] or 'n' in letters
        o['no_dir'] = o['no_dir'] or 'T' in letters
        return 0
    if base == 'rm':
        if long_:
            letters = _TT_RM_LONG.get(a)
        if not letters or not set(letters) <= set('frRv'):
            return None
        o['force'] = o['force'] or 'f' in letters
        o['recursive'] = o['recursive'] or 'r' in letters or 'R' in letters
        return 0
    if base == 'mkdir':
        if a.startswith('--mode=') or (not long_ and a.startswith('-m') and len(a) > 2):
            v = a.split('=', 1)[1] if long_ else a[2:]
            if not re.fullmatch(r'[0-7]{3,4}', v):
                return None
            o['mode'] = int(v, 8)
            return 0
        if long_:
            letters = _TT_MKDIR_LONG.get(a)
        if not letters or not set(letters) <= set('pv'):
            return None
        o['parents'] = o['parents'] or 'p' in letters
        return 0
    if base == 'rmdir':
        if a == '--ignore-fail-on-non-empty':
            o['ignore_non_empty'] = True
            return 0
        return 0 if a in ('-v', '--verbose') else None
    if base == 'install':
        if a == '-D':
            o['make_parents'] = True
            return 0
        if a in ('-m', '-o', '-g'):
            if nxt is None:
                return None
            kind, v, used = a[1], nxt, 1
        elif not long_ and len(a) > 2 and a[1] in 'mog':
            kind, v, used = a[1], a[2:], 0
        else:
            return None
        if kind == 'm':
            if not _INSTALL_MODE_RE.fullmatch(v):
                return None
            o['mode'] = int(v, 8)
        elif kind == 'o':
            o['owner'] = v
        else:
            o['group'] = v
        return used
    return None


def _tt_args(base, argv):
    """(options, names, first option not known here) of the argv of one of the tools."""
    o = {'recursive': False, 'keep': set(), 'no_deref': False, 'no_clobber': False,
         'no_dir': False, 'force': False, 'parents': False, 'mode': None,
         'ignore_non_empty': False, 'make_parents': False, 'owner': None, 'group': None}
    names, odd, plain = [], None, False
    args = list(argv[1:])
    i = 0
    while i < len(args):
        a = args[i]
        i += 1
        if plain or a == '-' or not a.startswith('-'):
            names.append(a)
        elif a == '--':
            plain = True
        else:
            used = _tt_option(base, a, o, args[i] if i < len(args) else None)
            if used is None:
                odd = odd or a
            else:
                i += used
    return o, names, odd


def _tt_lstat(dfd, name):
    """The entry `name` of the folder `dfd` itself (a link is not followed), or None."""
    try:
        return os.stat(name, dir_fd=dfd, follow_symlinks=False)
    except FileNotFoundError:
        return None


def _tt_refuse_link(st, path, word):
    if st is not None and stat.S_ISLNK(st.st_mode):
        raise Denied(f'{path} is a symbolic link; not {word}')


def _tt_parent(p):
    """(dir_fd, last name) of `p`. Below the TAK folder each name is opened without
    following a link; elsewhere the folder is opened as the tool would open it."""
    if _tak_tree_parts(p):
        return _tak_tree_open_parent(p)
    head, name = os.path.split(p)
    return os.open(head or '/', _TT_DIR), name


def _tt_open_dir_at(dfd, name, path):
    """Open the folder `name` of the folder `dfd`. Denied when the name is a link."""
    try:
        return os.open(name, _TT_DIR | os.O_NOFOLLOW, dir_fd=dfd)
    except OSError as e:
        if e.errno in (errno.ELOOP, errno.ENOTDIR, errno.EMLINK):
            _tt_refuse_link(_tt_lstat(dfd, name), path, 'used')
        raise


def _tt_probe(p, word):
    """Denied when a folder name of `p` is a link, or (with `word`) when its last
    name is one. Looks only; a name that is missing is left for the step to report."""
    try:
        dfd, name = _tak_tree_open_parent(p)
    except OSError:
        return
    try:
        if word:
            _tt_refuse_link(_tt_lstat(dfd, name), p, word)
    finally:
        os.close(dfd)


def _tt_target(p, src_name, no_dir, many):
    """Where a copy or a move of `src_name` to `p` lands: (dir_fd, name, shown path).
    A folder at `p` takes the name inside it, as the tools do."""
    inside = _tt_inside(p)
    if p in _tak_tree_roots():
        # the TAK folder itself (it may be a link, it sits in root-owned /opt)
        if no_dir:
            raise Denied(f'{TAK_TREE_ROOT} itself is not replaced')
        return os.open(TAK_TREE_ROOT, _TT_DIR), src_name, p + '/' + src_name
    dfd, name = _tt_parent(p)
    try:
        st = _tt_lstat(dfd, name)
        if inside:
            _tt_refuse_link(st, p, 'changed')
        elif st is not None and stat.S_ISLNK(st.st_mode):
            try:
                st = os.stat(name, dir_fd=dfd)      # not in the TAK folder: as the tool does
            except OSError:
                st = None
        if st is not None and stat.S_ISDIR(st.st_mode) and not no_dir:
            nfd = os.open(name, _TT_DIR | (os.O_NOFOLLOW if inside else 0), dir_fd=dfd)
            os.close(dfd)
            dfd = nfd
            return dfd, src_name, p + '/' + src_name
        if many:
            raise OSError(errno.ENOTDIR, 'Not a directory')
        return dfd, name, p
    except BaseException:
        os.close(dfd)
        raise


def _tt_open_dst_file(dfd, name, path, mode, no_clobber, src_id):
    """Open `name` of the folder `dfd` to copy into it. A new file gets `mode` (less
    the umask); a file that is there is written in place, as cp does. Never through a
    link. Returns None when the file is there and `no_clobber` is set."""
    for _ in range(3):
        try:
            return os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                           | os.O_CLOEXEC, mode, dir_fd=dfd)
        except FileExistsError:
            pass
        if no_clobber:
            return None
        try:
            fd = os.open(name, os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                         dir_fd=dfd)
        except FileNotFoundError:
            continue
        except OSError as e:
            if e.errno in (errno.ELOOP, errno.EMLINK):
                raise Denied(f'{path} is a symbolic link; not changed') from None
            raise
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise Denied(f'{path} is not a regular file; not changed')
            if (st.st_dev, st.st_ino) == src_id:
                raise OSError(errno.EINVAL, 'source and destination are the same file')
            _tak_tree_refuse_hardlink(st, path)
            os.ftruncate(fd, 0)
        except BaseException:
            os.close(fd)
            raise
        return fd
    raise OSError(errno.EBUSY, 'the name keeps changing')


def _tt_copy_data(sfd, dfd):
    while True:
        buf = os.read(sfd, 1 << 20)
        if not buf:
            return
        _write_all(dfd, buf)


def _tt_preserve(fd, st, keep, sfd=None):
    """Give the open file or folder `fd` what `keep` names of the source `st`."""
    mode = stat.S_IMODE(st.st_mode)
    if 'ownership' in keep:
        try:
            os.fchown(fd, st.st_uid, st.st_gid)
        except OSError:
            mode &= ~0o6000
    if 'xattr' in keep and sfd is not None and hasattr(os, 'listxattr'):
        try:
            for k in os.listxattr(sfd):
                try:
                    os.setxattr(fd, k, os.getxattr(sfd, k))
                except OSError:
                    pass
        except OSError:
            pass
    if 'mode' in keep:
        os.fchmod(fd, mode)
    if 'timestamps' in keep:
        try:
            os.utime(fd, ns=(st.st_atime_ns, st.st_mtime_ns))
        except (OSError, TypeError, NotImplementedError):
            pass


def _tt_copy_entry(sdfd, sname, spath, ddfd, dname, dpath, o, follow):
    errs = []
    keep = o['keep']
    st = os.stat(sname, dir_fd=sdfd, follow_symlinks=follow)
    if stat.S_ISLNK(st.st_mode):
        target = os.readlink(sname, dir_fd=sdfd)
        dst = _tt_lstat(ddfd, dname)
        if dst is not None:
            if o['no_clobber']:
                return errs
            if stat.S_ISDIR(dst.st_mode):
                raise OSError(errno.EISDIR, 'Is a directory')
            os.unlink(dname, dir_fd=ddfd)
        os.symlink(target, dname, dir_fd=ddfd)
        if 'ownership' in keep:
            try:
                os.chown(dname, st.st_uid, st.st_gid, dir_fd=ddfd, follow_symlinks=False)
            except OSError:
                pass
        return errs
    if stat.S_ISDIR(st.st_mode):
        if not o['recursive']:
            return ["cp: -r not specified; omitting directory '%s'" % spath]
        sfd = os.open(sname, _TT_DIR | (0 if follow else os.O_NOFOLLOW), dir_fd=sdfd)
        try:
            sst = os.fstat(sfd)
            ents = sorted(os.listdir(sfd))      # read before the copy is made
            made = True
            try:
                os.mkdir(dname, stat.S_IMODE(sst.st_mode) | 0o700, dir_fd=ddfd)
            except FileExistsError:
                made = False
            dfd = _tt_open_dir_at(ddfd, dname, dpath)
            try:
                dst = os.fstat(dfd)
                if (dst.st_dev, dst.st_ino) == (sst.st_dev, sst.st_ino):
                    raise OSError(errno.EINVAL, 'source and destination are the same folder')
                for ent in ents:
                    errs += _tt_copy(sfd, ent, spath + '/' + ent, dfd, ent,
                                     dpath + '/' + ent, o)
                if keep:
                    _tt_preserve(dfd, sst, keep, sfd)
                elif made and (sst.st_mode & 0o700) != 0o700:
                    os.fchmod(dfd, stat.S_IMODE(dst.st_mode)
                              & (stat.S_IMODE(sst.st_mode) | 0o077))
            finally:
                os.close(dfd)
        finally:
            os.close(sfd)
        return errs
    if not stat.S_ISREG(st.st_mode):
        return ["cp: '%s' is not a file, a folder or a link; not copied" % spath]
    sfd = os.open(sname, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC
                  | (0 if follow else os.O_NOFOLLOW), dir_fd=sdfd)
    try:
        sst = os.fstat(sfd)
        if not stat.S_ISREG(sst.st_mode):
            return ["cp: '%s' is not a file, a folder or a link; not copied" % spath]
        if o.get('src_below'):
            _tak_tree_refuse_hardlink(sst, spath, 'copied')
        dfd = _tt_open_dst_file(ddfd, dname, dpath, stat.S_IMODE(sst.st_mode) & 0o777,
                                o['no_clobber'], (sst.st_dev, sst.st_ino))
        if dfd is None:
            return errs
        try:
            _tt_copy_data(sfd, dfd)
            if keep:
                _tt_preserve(dfd, sst, keep, sfd)
        finally:
            os.close(dfd)
    finally:
        os.close(sfd)
    return errs


def _tt_copy(sdfd, sname, spath, ddfd, dname, dpath, o, follow=False):
    """Copy the entry `sname` of the folder `sdfd` to `dname` of the folder `ddfd`.
    A link in the source is copied as a link and is never read through (`follow` is
    for a named source outside the TAK folder only). Returns the messages of the
    entries that failed."""
    try:
        return _tt_copy_entry(sdfd, sname, spath, ddfd, dname, dpath, o, follow)
    except OSError as e:
        return ["cp: cannot copy '%s' to '%s': %s" % (spath, dpath, e.strerror or e)]


def _tt_remove(dfd, name, path, recursive, tool='rm'):
    """Remove the entry `name` of the folder `dfd`. A link is removed as a link. A
    folder is emptied through its own open handle, so nothing outside it is reached."""
    errs = []
    try:
        st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
        if not stat.S_ISDIR(st.st_mode):
            os.unlink(name, dir_fd=dfd)
            return errs
        if not recursive:
            return ["%s: cannot remove '%s': Is a directory" % (tool, path)]
        fd = os.open(name, _TT_DIR | os.O_NOFOLLOW, dir_fd=dfd)
        try:
            for ent in os.listdir(fd):
                errs += _tt_remove(fd, ent, path + '/' + ent, True, tool)
        finally:
            os.close(fd)
        os.rmdir(name, dir_fd=dfd)
    except OSError as e:
        errs.append("%s: cannot remove '%s': %s" % (tool, path, e.strerror or e))
    return errs


def _tt_mkdirs(p, mode=None):
    """mkdir -p for `p` below the TAK folder. Denied when a name on the way is a link."""
    at, parts = _tak_tree_split(p)
    os.makedirs(TAK_TREE_ROOT, exist_ok=True)
    fd = os.open(TAK_TREE_ROOT, _TT_DIR)
    try:
        for i, comp in enumerate(parts):
            at += '/' + comp
            made = True
            try:
                os.mkdir(comp, 0o777, dir_fd=fd)
            except FileExistsError:
                made = False
            nfd = _tt_open_dir_at(fd, comp, at)
            os.close(fd)
            fd = nfd
            if made and mode is not None and i == len(parts) - 1:
                os.fchmod(fd, mode)
    finally:
        os.close(fd)


def _tt_do_rm(ops, o):
    errs = []
    for p, _ in ops:
        try:
            dfd, name = _tt_parent(p)
        except OSError as e:
            if not (o['force'] and e.errno in (errno.ENOENT, errno.ENOTDIR)):
                errs.append("rm: cannot remove '%s': %s" % (p, e.strerror or e))
            continue
        try:
            if _tt_lstat(dfd, name) is None:
                if not o['force']:
                    errs.append("rm: cannot remove '%s': No such file or directory" % p)
                continue
            errs += _tt_remove(dfd, name, p, o['recursive'])
        finally:
            os.close(dfd)
    return errs


def _tt_do_mkdir(ops, o):
    errs = []
    for p, _ in ops:
        try:
            if not _tak_tree_parts(p):
                there = os.path.isdir(p)
                if o['parents']:
                    os.makedirs(p, exist_ok=True)
                else:
                    os.mkdir(p)
                if o['mode'] is not None and not there:
                    os.chmod(p, o['mode'])
            elif o['parents']:
                _tt_mkdirs(p, o['mode'])
            else:
                dfd, name = _tak_tree_open_parent(p)
                try:
                    os.mkdir(name, 0o777, dir_fd=dfd)
                    if o['mode'] is not None:
                        fd = _tt_open_dir_at(dfd, name, p)
                        try:
                            os.fchmod(fd, o['mode'])
                        finally:
                            os.close(fd)
                finally:
                    os.close(dfd)
        except OSError as e:
            errs.append("mkdir: cannot create directory '%s': %s" % (p, e.strerror or e))
    return errs


def _tt_do_rmdir(ops, o):
    errs = []
    for p, _ in ops:
        try:
            dfd, name = _tt_parent(p)
            try:
                os.rmdir(name, dir_fd=dfd)
            finally:
                os.close(dfd)
        except OSError as e:
            if o['ignore_non_empty'] and e.errno in (errno.ENOTEMPTY, errno.EEXIST):
                continue
            errs.append("rmdir: failed to remove '%s': %s" % (p, e.strerror or e))
    return errs


def _tt_follow_outside(ddfd, dname, shown):
    """ops #2610: a copy from the TAK folder to a name that is not in it. When that
    name is a link, cp writes to the file the link points at, so do the same: give
    the (opened folder, name, path) of that file. A link whose file is in the TAK
    folder gets the check of that folder. `ddfd` is closed when a new one is given."""
    if _tt_inside(shown):
        return ddfd, dname, shown
    st = _tt_lstat(ddfd, dname)
    if st is None or not stat.S_ISLNK(st.st_mode):
        return ddfd, dname, shown
    real = _tak_tree_norm(os.path.realpath(shown))
    nfd, name = _tt_parent(real)
    try:
        if _tt_lstat(nfd, name) is None:
            raise OSError(errno.ENOENT, 'not writing through a link to a missing file')
    except BaseException:
        os.close(nfd)
        raise
    os.close(ddfd)
    return nfd, name, real


def _tt_do_cp(ops, o):
    errs = []
    dp = ops[-1][0]
    many = len(ops) > 2
    dots = o.get('dots') or ()
    for n, (sp, _) in enumerate(ops[:-1]):
        below = bool(_tak_tree_parts(sp))
        # `cp -a SRC/. DST`: what is in SRC goes into DST itself (ops #2610)
        dot = n < len(dots) and dots[n]
        try:
            sdfd, sname = _tt_parent(sp)
        except OSError as e:
            errs.append("cp: cannot stat '%s': %s" % (sp, e.strerror or e))
            continue
        try:
            if below:
                _tt_refuse_link(_tt_lstat(sdfd, sname), sp, 'copied')
            try:
                ddfd, dname, shown = _tt_target(dp, sname, o['no_dir'] or dot,
                                                many and not dot)
            except OSError as e:
                errs.append("cp: cannot create '%s': %s" % (dp, e.strerror or e))
                continue
            try:
                try:
                    ddfd, dname, shown = _tt_follow_outside(ddfd, dname, shown)
                except OSError as e:
                    errs.append("cp: cannot create '%s': %s" % (shown, e.strerror or e))
                    continue
                _tt_refuse_link(_tt_lstat(ddfd, dname), shown, 'changed')
                follow = not below and not (o['recursive'] or o['no_deref'])
                # a file from the TAK folder with a second hard link is not given out
                errs += _tt_copy(sdfd, sname, sp, ddfd, dname, shown,
                                 dict(o, src_below=below), follow)
            finally:
                os.close(ddfd)
        finally:
            os.close(sdfd)
    return errs


def _tt_install_one(sp, dp, o, uid, gid, many):
    below = bool(_tak_tree_parts(sp))
    sdfd, sname = _tt_parent(sp)
    try:
        if below:
            _tt_refuse_link(_tt_lstat(sdfd, sname), sp, 'copied')
        sfd = os.open(sname, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC
                      | (os.O_NOFOLLOW if below else 0), dir_fd=sdfd)
    finally:
        os.close(sdfd)
    try:
        sst = os.fstat(sfd)
        if not stat.S_ISREG(sst.st_mode):
            raise OSError(errno.EINVAL, 'not a regular file')
        if below:
            _tak_tree_refuse_hardlink(sst, sp, 'copied')
        ddfd, dname, shown = _tt_target(dp, sname, False, many)
        try:
            dst = _tt_lstat(ddfd, dname)
            if _tt_inside(shown):
                _tt_refuse_link(dst, shown, 'changed')    # elsewhere: replaced, as install does
            if dst is not None and stat.S_ISDIR(dst.st_mode):
                raise OSError(errno.EISDIR, 'Is a directory')
            # a new file under a name nobody can know, then one rename onto the name
            tmp = '.%s.tmp-%s' % (dname[:60], os.urandom(8).hex())
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                         | os.O_CLOEXEC, 0o600, dir_fd=ddfd)
            try:
                try:
                    _tt_copy_data(sfd, fd)
                    if uid != -1 or gid != -1:
                        os.fchown(fd, uid, gid)
                    os.fchmod(fd, 0o755 if o['mode'] is None else o['mode'])
                finally:
                    os.close(fd)
                os.rename(tmp, dname, src_dir_fd=ddfd, dst_dir_fd=ddfd)
            except BaseException:
                try:
                    os.unlink(tmp, dir_fd=ddfd)
                except OSError:
                    pass
                raise
        finally:
            os.close(ddfd)
    finally:
        os.close(sfd)


def _tt_do_install(ops, o):
    dp = ops[-1][0]
    uid = gid = -1
    try:
        if o['owner'] is not None:
            uid = int(o['owner']) if o['owner'].isdigit() else pwd.getpwnam(o['owner']).pw_uid
        if o['group'] is not None:
            gid = int(o['group']) if o['group'].isdigit() else grp.getgrnam(o['group']).gr_gid
    except KeyError:
        return ['install: invalid user or group: %s:%s' % (o['owner'] or '', o['group'] or '')]
    errs = []
    for sp, _ in ops[:-1]:
        try:
            parent = os.path.dirname(dp)
            if o['make_parents'] and _tak_tree_parts(parent):
                _tt_mkdirs(parent)
            _tt_install_one(sp, dp, o, uid, gid, len(ops) > 2)
        except OSError as e:
            errs.append("install: cannot install '%s' to '%s': %s" % (sp, dp, e.strerror or e))
    return errs


def _tt_move_across(sdfd, sname, sp, ddfd, dname, shown, o):
    """A move to a different filesystem: a full copy under a name nobody can know,
    one rename onto the name, then the source is removed."""
    tmp = '.%s.mv-%s' % (dname[:60], os.urandom(8).hex())
    errs = _tt_copy(sdfd, sname, sp, ddfd, tmp, shown, o)
    if not errs:
        try:
            os.rename(tmp, dname, src_dir_fd=ddfd, dst_dir_fd=ddfd)
        except OSError as e:
            errs.append("mv: cannot move '%s' to '%s': %s" % (sp, shown, e.strerror or e))
    if errs:
        _tt_remove(ddfd, tmp, shown, True, 'mv')
        return errs
    return _tt_remove(sdfd, sname, sp, True, 'mv')


def _tt_do_mv(ops, o):
    errs = []
    dp = ops[-1][0]
    full = dict(o, recursive=True, keep=set(_TT_KEEP_ALL), no_clobber=False)
    for sp, _ in ops[:-1]:
        try:
            sdfd, sname = _tt_parent(sp)
            try:
                sst = os.stat(sname, dir_fd=sdfd, follow_symlinks=False)
                if _tak_tree_parts(sp):
                    _tt_refuse_link(sst, sp, 'moved')
                ddfd, dname, shown = _tt_target(dp, sname, o['no_dir'], len(ops) > 2)
                try:
                    dst = _tt_lstat(ddfd, dname)
                    if _tt_inside(dp):
                        _tt_refuse_link(dst, shown, 'changed')
                    if dst is not None and o['no_clobber']:
                        continue
                    try:
                        os.rename(sname, dname, src_dir_fd=sdfd, dst_dir_fd=ddfd)
                    except OSError as e:
                        if e.errno != errno.EXDEV:
                            raise
                        errs += _tt_move_across(sdfd, sname, sp, ddfd, dname, shown, full)
                finally:
                    os.close(ddfd)
            finally:
                os.close(sdfd)
        except OSError as e:
            errs.append("mv: cannot move '%s' to '%s': %s" % (sp, dp, e.strerror or e))
    return errs


def _tak_tree_file_step(base, argv, cwd):
    """Do a cp, mv, rm, mkdir, rmdir or install that names the TAK folder or a path
    below it. Returns the exec response, or None when the command is not such a one
    (the caller then runs the tool as it is): cp and install when the name copied to
    is there, the other tools when one of the names is.

    Each link is looked for before the first change, so a refused command changes
    nothing. The steps open each name again without following a link, so a name that
    changes after the look is not followed."""
    if any(not isinstance(a, str) for a in argv[1:]):
        return None
    base_cwd = cwd if (cwd and isinstance(cwd, str) and cwd.startswith('/')) else '/'
    o, names, odd = _tt_args(base, argv)
    ops = [_tt_resolve(base, a, base_cwd) for a in names]
    if base in ('cp', 'install', 'mv'):
        if base == 'mv':
            mine = any(inside for _, inside in ops)
        else:
            # ops #2610: also when only a name that is copied FROM is below the folder
            mine = bool(ops) and (ops[-1][1]
                                  or any(_tak_tree_parts(p) for p, _ in ops[:-1]))
        if mine and len(ops) < 2 and odd is None:
            raise Denied(f'{base}: 2 names are needed for a path below {TAK_TREE_ROOT}')
    else:
        mine = any(_tak_tree_parts(p) for p, _ in ops)
    if not mine:
        return None
    if odd is not None:
        raise Denied(f'{base}: option not allowed for a path below {TAK_TREE_ROOT}: {odd}')
    last = len(ops) - 1
    for i, (p, _) in enumerate(ops):
        if not _tak_tree_parts(p):
            continue
        if base in ('cp', 'install'):
            word = 'changed' if i == last else 'copied'
        elif base == 'mv':
            word = 'changed' if i == last else 'moved'
        elif base == 'mkdir':
            word = 'used'
        else:
            word = None             # rm, rmdir: the name itself goes, it is not followed
        _tt_probe(p, word)
    if base == 'cp':
        o = dict(o, dots=[a == '.' or a.rstrip('/').endswith('/.') for a in names])
    errs = {'cp': _tt_do_cp, 'mv': _tt_do_mv, 'rm': _tt_do_rm, 'mkdir': _tt_do_mkdir,
            'rmdir': _tt_do_rmdir, 'install': _tt_do_install}[base](ops, o)
    text = ''.join(e + '\n' for e in errs).encode('utf-8', 'replace')
    return {'ok': True, 'returncode': 1 if errs else 0, 'stdout_b64': '',
            'stderr_b64': base64.b64encode(text).decode('ascii')}


# ---------------------------------------------------------------------------
# ops #2610: cat, sed, touch and ln -s on a name below the TAK Server folder.
# Each one opens the folder of the name without following a link, then works on
# that opened folder or on the opened file. A command with no name below the
# folder is not handled (the caller runs the tool as before).
#   - cat, sed: a link at the file name is refused (the file it points at is not
#     read and not changed)
#   - sed -i: the result goes to a new file in the opened folder, then one rename
#   - touch: a link at the name is refused; a new file is made only where no name is
#   - ln -s: the link is made in the opened folder; a link to a folder at the link
#     name is not entered
# ---------------------------------------------------------------------------
def _tt_resp(rc, out=b'', err=b''):
    return {'ok': True, 'returncode': rc,
            'stdout_b64': base64.b64encode(out).decode('ascii'),
            'stderr_b64': base64.b64encode(err).decode('ascii')}


def _tt_base_cwd(cwd):
    return cwd if (cwd and isinstance(cwd, str) and cwd.startswith('/')) else '/'


def _tak_tree_cat(argv, cwd, input_bytes, timeout, env):
    ops = dict(_tak_tree_operands('cat', argv, cwd))
    if not ops:
        return None
    base_cwd = _tt_base_cwd(cwd)
    flags, data, errs, plain = [], [], [], False
    for i, a in enumerate(argv[1:], 1):
        if a.startswith('-') and not plain:
            if a == '--':
                plain = True
            else:
                flags.append(a)
            continue
        try:
            if i in ops:
                fd = _tak_tree_open_read(ops[i])
            else:
                fd = os.open(a if a.startswith('/') else os.path.join(base_cwd, a),
                             os.O_RDONLY | os.O_CLOEXEC)
            with os.fdopen(fd, 'rb') as f:
                data.append(f.read())
        except OSError as e:
            errs.append('cat: %s: %s\n' % (a, e.strerror or e))
    rc, out, err = 0, b''.join(data), b''
    if flags:                   # -n, -A ...: the tool does it, on the bytes read above
        proc = subprocess.run([argv[0]] + flags, input=out, capture_output=True,
                              timeout=timeout, env=env)
        rc, out, err = proc.returncode, proc.stdout or b'', proc.stderr or b''
    err += ''.join(errs).encode('utf-8', 'replace')
    return _tt_resp(rc or (1 if errs else 0), out, err)


_TT_SED_LONG = ('--quiet', '--silent', '--regexp-extended', '--separate', '--null-data',
                '--unbuffered')


def _tt_sed_args(argv):
    """Split a sed argv into (in_place, keep, script_files, names, odd).
    keep: the options and the script words to pass on (no -i, no file name).
    odd: the first option this code does not do (a backup suffix for -i,
    --follow-symlinks, an option that is not known), or None."""
    keep, script_files, names, odd = [], [], [], None
    in_place = has_script = plain = False
    args = list(argv[1:])
    i = 0
    while i < len(args):
        a = args[i]
        i += 1
        if plain or not a.startswith('-') or a == '-':
            names.append(a)
            continue
        if a == '--':
            plain = True
            continue
        if a.startswith('--'):
            key, eq, val = a.partition('=')
            if key in _TT_SED_LONG and not eq:
                keep.append(a)
            elif key == '--in-place' and not eq:
                in_place = True
            elif key in ('--expression', '--file'):
                if not eq:
                    if i >= len(args):
                        odd = odd or a
                        continue
                    val = args[i]
                    i += 1
                has_script = True
                if key == '--file':
                    script_files.append(val)
                keep += ['-f' if key == '--file' else '-e', val]
            else:
                odd = odd or a
            continue
        body = a[1:]
        j = 0
        while j < len(body):
            c = body[j]
            j += 1
            if c in 'nErsuz':
                keep.append('-' + c)
            elif c == 'i' and j == len(body):
                in_place = True
            elif c in 'ef':
                val = body[j:]
                j = len(body)
                if not val:
                    if i >= len(args):
                        odd = odd or a
                        break
                    val = args[i]
                    i += 1
                has_script = True
                if c == 'f':
                    script_files.append(val)
                keep += ['-' + c, val]
            else:                               # -i<suffix> (a backup file), not known
                odd = odd or a
                break
    if not has_script and names:
        keep += ['-e', names.pop(0)]
    return in_place, keep, script_files, names, odd


def _tak_tree_sed(argv, cwd, input_bytes, timeout, env):
    """sed on a file below the TAK folder. The file is opened without following a link
    and sed gets that open file. With -i the result is written by _tak_tree_replace
    (new file in the opened folder, owner, mode and SELinux label kept, one rename).
    Each file is opened before the first change, so a refused command changes nothing."""
    if any(not isinstance(a, str) for a in argv[1:]):
        return None
    base_cwd = _tt_base_cwd(cwd)
    in_place, keep, script_files, names, odd = _tt_sed_args(argv)
    for f in script_files:
        # root would run the commands of a file that the TAK account can write
        if f not in ('-', '/dev/stdin') and _tt_resolve('sed', f, base_cwd)[1]:
            raise Denied(f'sed: a script file below {TAK_TREE_ROOT} is not allowed: {f}')
    ops = [(a, _tt_resolve('sed', a, base_cwd)[0]) for a in names]
    below = [bool(_tak_tree_parts(p)) for _, p in ops]
    if not any(below):
        return None
    if odd is not None:
        raise Denied(f'sed: option not allowed for a path below {TAK_TREE_ROOT}: {odd}')
    word = 'changed' if in_place else 'read'
    fds, errs = {}, []
    rc, out, err = 0, b'', b''
    try:
        for i, (a, p) in enumerate(ops):
            if below[i]:
                try:
                    fds[i] = _tak_tree_open_read(p, word)
                except OSError as e:
                    errs.append("sed: can't read %s: %s\n" % (a, e.strerror or e))
        if not in_place:
            files, back = [], []
            for i, (a, _) in enumerate(ops):
                if not below[i]:
                    files.append(a)
                elif i in fds:
                    files.append('/dev/fd/%d' % fds[i])
                    back.append((files[-1], a))
            if files:
                proc = subprocess.run([argv[0]] + keep + ['--'] + files, input=input_bytes,
                                      capture_output=True, timeout=timeout, cwd=cwd, env=env,
                                      pass_fds=tuple(fds.values()))
                rc, out, err = proc.returncode, proc.stdout or b'', proc.stderr or b''
                for anchored, a in sorted(back, key=lambda t: -len(t[0])):
                    pat = re.compile(re.escape(anchored.encode()) + rb'(?![0-9])')
                    out, err = pat.sub(a.encode(), out), pat.sub(a.encode(), err)
        else:
            for i, (a, p) in enumerate(ops):
                if i not in fds:
                    continue
                anchored = '/dev/fd/%d' % fds[i]
                proc = subprocess.run([argv[0]] + keep + ['--', anchored], input=input_bytes,
                                      capture_output=True, timeout=timeout, cwd=cwd, env=env,
                                      pass_fds=(fds[i],))
                err += (proc.stderr or b'').replace(anchored.encode(), a.encode())
                if proc.returncode != 0:
                    rc = rc or proc.returncode          # this file is left as it is
                    continue
                try:
                    _tak_tree_replace(p, proc.stdout or b'')
                except OSError as e:
                    errs.append("sed: couldn't write %s: %s\n" % (a, e.strerror or e))
            rest = [a for i, (a, _) in enumerate(ops) if not below[i]]
            if rest:                                    # files that are not in the TAK folder
                proc = subprocess.run([argv[0], '-i'] + keep + ['--'] + rest,
                                      input=input_bytes, capture_output=True, timeout=timeout,
                                      cwd=cwd, env=env)
                rc = rc or proc.returncode
                err += proc.stderr or b''
    finally:
        for f in fds.values():
            os.close(f)
    if errs:
        err += ''.join(errs).encode('utf-8', 'replace')
        rc = rc or 2
    return _tt_resp(rc, out, err)


def _tt_touch_one(p, no_create, only):
    dfd, name = _tak_tree_open_parent(p)
    try:
        st = _tt_lstat(dfd, name)
        _tt_refuse_link(st, p, 'changed')
        if st is None:
            if no_create:
                return
            try:
                os.close(os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                                 | os.O_CLOEXEC, 0o666, dir_fd=dfd))
                return
            except FileExistsError:                 # a name came in between: look again
                st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
                _tt_refuse_link(st, p, 'changed')
        _tak_tree_refuse_hardlink(st, p)
        if only is None:
            os.utime(name, dir_fd=dfd, follow_symlinks=False)
        else:
            now = time.time_ns()
            os.utime(name, ns=(now if only == 'a' else st.st_atime_ns,
                               now if only == 'm' else st.st_mtime_ns),
                     dir_fd=dfd, follow_symlinks=False)
    finally:
        os.close(dfd)


def _tak_tree_touch(argv, cwd, input_bytes, timeout, env):
    ops = dict(_tak_tree_operands('touch', argv, cwd))
    if not ops:
        return None
    flags, rest, errs, plain = [], [], [], False
    for i, a in enumerate(argv[1:], 1):
        if a.startswith('-') and not plain:
            if a == '--':
                plain = True
            else:
                flags.append(a)
        elif i not in ops:
            rest.append(a)
    no_create = '-c' in flags or '--no-create' in flags
    only = None
    if ('-a' in flags) != ('-m' in flags):
        only = 'a' if '-a' in flags else 'm'
    for i, a in enumerate(argv[1:], 1):
        if i in ops:
            try:
                _tt_touch_one(ops[i], no_create, only)
            except OSError as e:
                errs.append("touch: cannot touch '%s': %s\n" % (a, e.strerror or e))
    rc, err = 0, b''
    if rest:                                        # names that are not in the TAK folder
        proc = subprocess.run([argv[0]] + flags + ['--'] + rest, capture_output=True,
                              timeout=timeout, cwd=cwd, env=env)
        rc, err = proc.returncode, proc.stderr or b''
    err += ''.join(errs).encode('utf-8', 'replace')
    return _tt_resp(rc or (1 if errs else 0), b'', err)


_TT_LN_LONG = {'--symbolic': 's', '--force': 'f', '--no-dereference': 'n',
               '--no-target-directory': 'T'}


def _tak_tree_ln(argv, cwd, input_bytes, timeout, env):
    """`ln -s TARGET NAME` with NAME below the TAK folder. The TAK folder name itself
    (`ln -sfn <bundle> /opt/tak`) is not handled: that name is in a folder of root."""
    if any(not isinstance(a, str) for a in argv[1:]):
        return None
    base_cwd = _tt_base_cwd(cwd)
    known = _COREUTIL_FLAGS.get('ln') or set()
    flags, names, odd, plain = set(), [], None, False
    for a in argv[1:]:
        if a.startswith('-') and a != '-' and not plain:
            if a == '--':
                plain = True
            elif a not in known:
                odd = odd or a
                # -t DIR, --target-directory=DIR, --suffix=...: a folder can be in the word
                val = a.partition('=')[2] if a.startswith('--') else a[2:]
                if val and _tt_resolve('ln', val, base_cwd)[1]:
                    raise Denied(f'ln: option not allowed for a path below {TAK_TREE_ROOT}: {a}')
            elif a.startswith('--'):
                flags.add(_TT_LN_LONG[a])
            else:
                flags.update(a[1:])
            continue
        names.append(a)
    if not names:
        return None
    where = [_tt_resolve('ln', a, base_cwd) for a in names]
    if len(names) == 1:                             # `ln -s TARGET`: the link goes in cwd
        lp = _tak_tree_norm(os.path.join(base_cwd, os.path.basename(names[0].rstrip('/'))))
    else:
        lp = where[-1][0]
    mine = bool(_tak_tree_parts(lp))
    if 's' not in flags and (mine or any(_tak_tree_parts(p) for p, _ in where[:-1])):
        raise Denied(f'ln: only a symbolic link (-s) is made for a path below {TAK_TREE_ROOT}')
    if odd is not None and (mine or any(inside for _, inside in where)):
        raise Denied(f'ln: option not allowed for a path below {TAK_TREE_ROOT}: {odd}')
    if not mine:
        return None
    if len(names) != 2:
        raise Denied(f'ln: 2 names are needed for a path below {TAK_TREE_ROOT}')
    target, shown = names[0], lp
    dfd, name = _tak_tree_open_parent(lp)
    try:
        try:
            st = _tt_lstat(dfd, name)
            if st is not None and 'T' not in flags:
                if stat.S_ISDIR(st.st_mode):        # the link goes into this folder
                    nfd = _tt_open_dir_at(dfd, name, lp)
                    os.close(dfd)
                    dfd = nfd
                    name = os.path.basename(target.rstrip('/'))
                    if not name:
                        raise OSError(errno.EINVAL, 'no name for the link')
                    shown = lp + '/' + name
                    st = _tt_lstat(dfd, name)
                elif stat.S_ISLNK(st.st_mode) and 'n' not in flags:
                    try:
                        to_dir = stat.S_ISDIR(os.stat(name, dir_fd=dfd).st_mode)
                    except OSError:
                        to_dir = False
                    if to_dir:                      # ln would go into the folder it points at
                        raise Denied(f'ln: {lp} is a symbolic link; not used')
            if st is not None and stat.S_ISDIR(st.st_mode):
                return _tt_resp(1, b'', ("ln: '%s': cannot overwrite directory\n"
                                         % shown).encode('utf-8', 'replace'))
            if st is None:
                os.symlink(target, name, dir_fd=dfd)
            elif 'f' not in flags:
                raise FileExistsError(errno.EEXIST, 'File exists')
            else:
                tmp = '.%s.tmp-%s' % (name[:60], os.urandom(8).hex())
                os.symlink(target, tmp, dir_fd=dfd)
                try:
                    os.rename(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
                except BaseException:
                    try:
                        os.unlink(tmp, dir_fd=dfd)
                    except OSError:
                        pass
                    raise
        except OSError as e:
            return _tt_resp(1, b'', ("ln: failed to create symbolic link '%s': %s\n"
                                     % (shown, e.strerror or e)).encode('utf-8', 'replace'))
    finally:
        os.close(dfd)
    out = ("'%s' -> '%s'\n" % (shown, target)).encode('utf-8', 'replace') if 'v' in flags else b''
    return _tt_resp(0, out, b'')


# ops #2612: TAK's SELinux step. Root never runs /opt/tak/apply-selinux.sh in place. It
# reads the script and the policy source it compiles (no link, no second hard link),
# compares each with the digest the package database holds for it, and runs a copy of
# the two in a new root-only folder. A file that differs from the package is not run.
TAK_SELINUX_SCRIPT = '/opt/tak/apply-selinux.sh'
TAK_SELINUX_FILES = ('apply-selinux.sh', 'takserver-policy.te')   # the script, its input
_TAK_SELINUX_STAGE_ROOT = '/var/lib/takwerx-broker/selinux-stage'
_TAK_SELINUX_MAX_BYTES = 1 << 20
_DPKG_INFO_DIR = '/var/lib/dpkg/info'
_PKG_NAME_RE = re.compile(r'[a-z0-9][a-z0-9+.-]*(:[a-z0-9-]+)?')
_PKG_DIGEST_BY_LEN = {32: 'md5', 40: 'sha1', 64: 'sha256', 96: 'sha384', 128: 'sha512'}


def _parse_dpkg_owners(out, path):
    """Package names from `dpkg-query -S <path>` output ("pkg[, pkg2]: path")."""
    names = []
    for line in (out or '').splitlines():
        left, sep, right = line.rpartition(': ')
        if not sep or right.strip() != path:
            continue
        for n in left.split(','):
            n = n.strip()
            if _PKG_NAME_RE.fullmatch(n):
                names.append(n)
    return names


def _parse_md5sums(text, path):
    """The digest one dpkg md5sums list gives for `path` ("<md5>  opt/tak/x"), or None."""
    want = path.lstrip('/')
    for line in (text or '').splitlines():
        digest, _, name = line.partition('  ')
        if name == want and len(digest) == 32:
            return digest.lower()
    return None


def _parse_rpm_digests(text, path):
    """The digest from `rpm -qf --qf '[%{FILENAMES}\\t%{FILEDIGESTS}\\n]' <path>`, or None."""
    for line in (text or '').splitlines():
        name, _, digest = line.partition('\t')
        if name == path and digest.strip():
            return digest.strip().lower()
    return None


def _pkg_db_run(argv):
    tool = shutil.which(argv[0], path=BROKER_TRUSTED_PATH)
    if not tool:
        return None
    try:
        return subprocess.run([tool] + argv[1:], capture_output=True, text=True, timeout=60,
                              env={'PATH': BROKER_TRUSTED_PATH, 'LC_ALL': 'C'}).stdout
    except (OSError, subprocess.SubprocessError):
        return None


def _tak_pkg_digest(path):
    """(algorithm, hex digest) the package database holds for `path`, or (None, why).
    Debian/Ubuntu: the md5sums list of the package dpkg names as the owner. Rocky/RHEL:
    the rpm database (sha256 on current releases; the length of the digest names it)."""
    if os.path.isdir(_DPKG_INFO_DIR) and shutil.which('dpkg-query', path=BROKER_TRUSTED_PATH):
        for pkg in _parse_dpkg_owners(_pkg_db_run(['dpkg-query', '-S', path]), path):
            try:
                with open(os.path.join(_DPKG_INFO_DIR, pkg + '.md5sums')) as f:
                    digest = _parse_md5sums(f.read(), path)
            except OSError:
                continue
            if digest:
                return 'md5', digest
        return None, 'no installed package lists it'
    if shutil.which('rpm', path=BROKER_TRUSTED_PATH):
        digest = _parse_rpm_digests(
            _pkg_db_run(['rpm', '-qf', '--qf', '[%{FILENAMES}\t%{FILEDIGESTS}\n]', path]), path)
        algo = _PKG_DIGEST_BY_LEN.get(len(digest or ''))
        if algo and re.fullmatch(r'[0-9a-f]+', digest):
            return algo, digest
        return None, 'no installed package lists it'
    return None, 'there is no package database (dpkg or rpm) to check it against'


def _tak_selinux_read(name):
    """The bytes of TAK_TREE_ROOT/<name>, read without following a link."""
    path = TAK_TREE_ROOT.rstrip('/') + '/' + name
    fd = _tak_tree_open_read(path, 'run')
    try:
        chunks, total = [], 0
        while True:
            b = os.read(fd, 65536)
            if not b:
                break
            total += len(b)
            if total > _TAK_SELINUX_MAX_BYTES:
                raise Denied(f'{TAK_SELINUX_SCRIPT}: {name} is larger than the package file; not run')
            chunks.append(b)
        return b''.join(chunks)
    finally:
        os.close(fd)


def _tak_selinux_checked(timeout, env):
    """Run TAK's apply-selinux.sh as a checked root-only copy (see TAK_SELINUX_SCRIPT)."""
    data = {}
    for name in TAK_SELINUX_FILES:
        shown = '/opt/tak/' + name
        try:
            content = _tak_selinux_read(name)
        except FileNotFoundError:
            if name == TAK_SELINUX_FILES[0]:
                return _tt_resp(127, b'', f'bash: {shown}: No such file or directory\n'.encode())
            raise Denied(f'{shown} is missing; apply-selinux.sh not run. '
                         'Reinstall the TAK Server package.') from None
        algo, want = _tak_pkg_digest(shown)
        if algo is None:
            raise Denied(f'{shown}: {want}; apply-selinux.sh not run. '
                         'Reinstall the TAK Server package.')
        if hashlib.new(algo, content).hexdigest() != want:
            raise Denied(f'{shown} is not the file the TAK Server package installed '
                         f'({algo} differs); apply-selinux.sh not run. '
                         'Reinstall the TAK Server package.')
        data[name] = content
    os.makedirs(_TAK_SELINUX_STAGE_ROOT, mode=0o700, exist_ok=True)
    if os.path.islink(_TAK_SELINUX_STAGE_ROOT) or not os.path.isdir(_TAK_SELINUX_STAGE_ROOT):
        raise Denied('SELinux staging dir is not a plain directory')
    if os.geteuid() == 0:                        # the tests run as an ordinary account
        os.chown(_TAK_SELINUX_STAGE_ROOT, 0, 0)
    os.chmod(_TAK_SELINUX_STAGE_ROOT, 0o700)
    stage = tempfile.mkdtemp(prefix='run-', dir=_TAK_SELINUX_STAGE_ROOT)   # 0700
    try:
        for name, content in data.items():
            fd = os.open(os.path.join(stage, name),
                         os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                         0o600)
            try:
                _write_all(fd, content)
            finally:
                os.close(fd)
        bash = shutil.which('bash', path=BROKER_TRUSTED_PATH) or '/bin/bash'
        try:
            proc = subprocess.run([bash, TAK_SELINUX_FILES[0]], cwd=stage, capture_output=True,
                                  timeout=timeout, env=env)
        except subprocess.TimeoutExpired as e:
            return _tt_resp(124, e.stdout or b'', (e.stderr or b'') + b'apply-selinux.sh: timed out\n')
        return _tt_resp(proc.returncode, proc.stdout or b'', proc.stderr or b'')
    finally:
        shutil.rmtree(stage, ignore_errors=True)


def _tak_tree_exec(argv, cwd, input_bytes, timeout, env):
    """Run a chown, chmod or tee that names a path below TAK_TREE_ROOT so that no
    name there is resolved through a link. Returns the exec response, or None when
    this argv is not such a command (the caller then runs it as it is).

    chown: the operand becomes <opened parent folder>/<last name> and -h is added,
           so the last name is never followed and the names before it cannot change.
    chmod: the operand is opened without following a link and passed as that open
           file; a link is refused (chmod has no option for links on every version).
    tee:   done here with the same write as the `write` op.
    cp, mv, rm, mkdir, rmdir, install (ops #2605): done here by _tak_tree_file_step,
           on opened folders; a link at a name it would use is refused.
    cat, sed, touch, ln -s (ops #2610): done by _tak_tree_cat, _tak_tree_sed,
           _tak_tree_touch and _tak_tree_ln; a link at the name is refused.
    bash /opt/tak/apply-selinux.sh (ops #2612): _tak_selinux_checked runs a checked
           root-only copy of the script and its policy source.
    An operand that is missing gets the tool's own message and exit status 1."""
    base = os.path.basename(str(argv[0]))
    if base == 'bash' and [str(a) for a in argv[1:]] == [TAK_SELINUX_SCRIPT]:
        return _tak_selinux_checked(timeout, env)
    if base in _TAK_TREE_FILE_TOOLS:
        return _tak_tree_file_step(base, argv, cwd)
    more = {'cat': _tak_tree_cat, 'sed': _tak_tree_sed, 'touch': _tak_tree_touch,
            'ln': _tak_tree_ln}.get(base)
    if more is not None:
        return more(argv, cwd, input_bytes, timeout, env)
    if base not in ('chown', 'chmod', 'tee'):
        return None
    ops = _tak_tree_operands(base, argv, cwd)
    if not ops:
        return None
    if base == 'tee':
        append = any(a in ('-a', '--append') for a in argv[1:])
        data = input_bytes or b''
        mine = dict(ops)
        errs = []
        for i, a in enumerate(argv[1:], 1):
            if a.startswith('-'):
                continue
            try:
                if i in mine:
                    _tak_tree_write(mine[i], data, append=append)
                else:
                    with open(a if a.startswith('/') or not cwd else os.path.join(cwd, a),
                              'ab' if append else 'wb') as f:
                        f.write(data)
            except OSError as e:
                errs.append('tee: %s: %s\n' % (a, e.strerror or e))
        return {'ok': True, 'returncode': 1 if errs else 0,
                'stdout_b64': base64.b64encode(data).decode(),
                'stderr_b64': base64.b64encode(''.join(errs).encode()).decode()}
    use_proc = os.path.isdir(_PROC_FD_DIR)
    new = list(argv)
    fds, back, errs, drop = [], [], [], set()
    try:
        for i, p in ops:
            try:
                dfd, name = _tak_tree_open_parent(p)
            except OSError as e:
                errs.append("%s: cannot access '%s': %s\n" % (base, p, e.strerror or e))
                drop.add(i)
                continue
            keep = None
            try:
                try:
                    st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
                except OSError as e:
                    errs.append("%s: cannot access '%s': %s\n" % (base, p, e.strerror or e))
                    drop.add(i)
                    continue
                if stat.S_ISLNK(st.st_mode):
                    raise Denied(f'{base}: {p} is a symbolic link; not changed')
                _tak_tree_refuse_hardlink(st, p)
                if not use_proc:
                    new[i] = p                       # checked above; -h below for chown
                elif base == 'chown':
                    keep, dfd = dfd, None
                    new[i] = '%s/%d/%s' % (_PROC_FD_DIR, keep, name)
                else:
                    keep = os.open(name, getattr(os, 'O_PATH', os.O_RDONLY) | os.O_NOFOLLOW
                                   | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dfd)
                    st2 = os.fstat(keep)
                    if stat.S_ISLNK(st2.st_mode):
                        raise Denied(f'{base}: {p} is a symbolic link; not changed')
                    _tak_tree_refuse_hardlink(st2, p)
                    new[i] = '%s/%d' % (_PROC_FD_DIR, keep)
                if keep is not None:
                    fds.append(keep)
                    back.append((new[i], p))
                    keep = None
            except OSError as e:
                if e.errno in (errno.ELOOP, errno.EMLINK):
                    raise Denied(f'{base}: {p} is a symbolic link; not changed') from None
                errs.append("%s: cannot access '%s': %s\n" % (base, p, e.strerror or e))
                drop.add(i)
            finally:
                for f in (dfd, keep):
                    if f is not None:
                        os.close(f)
        new = [a for i, a in enumerate(new) if i not in drop]
        if base == 'chown' and not any(a in ('-h', '--no-dereference') for a in new[1:]):
            new.insert(1, '-h')
        # the mode/owner word plus one path at least, or there is nothing left to run
        left = [a for a in new[1:] if not a.startswith('-')]
        if len(left) >= 2:
            proc = subprocess.run(new, input=input_bytes, capture_output=True, timeout=timeout,
                                  cwd=cwd, env=env, pass_fds=tuple(fds))
            rc, out, err = proc.returncode, proc.stdout or b'', proc.stderr or b''
        else:
            rc, out, err = 0, b'', b''
    finally:
        for f in fds:
            os.close(f)
    # the caller reads the names it sent, not the open-file names
    for anchored, p in sorted(back, key=lambda t: -len(t[0])):
        pat = re.compile(re.escape(anchored.encode()) + rb'(?![0-9])')
        out, err = pat.sub(p.encode(), out), pat.sub(p.encode(), err)
    if errs:
        if not any(a in ('-f', '--silent', '--quiet') for a in argv[1:]):
            err += ''.join(errs).encode()
        rc = rc or 1
    return {'ok': True, 'returncode': rc,
            'stdout_b64': base64.b64encode(out).decode(),
            'stderr_b64': base64.b64encode(err).decode()}


def _do_write(req):
    # Decision made in _dispatch; here only normalize (reject NUL/traversal) so
    # permissive mode can still execute an off-allowlist write (console is root).
    # We deliberately follow symlinks for ROOT-owned prefixes (a non-root console
    # cannot plant a symlink there, and legit targets like /etc/os-release ->
    # /usr/lib/os-release must resolve). For CONSOLE-OWNED prefixes the console
    # CAN swap the final component to a symlink after the allowlist check passed
    # (TOCTOU), so open the final component O_NOFOLLOW there — a swapped symlink
    # then fails the open instead of redirecting a root write off-allowlist.
    path = _abs(req.get('path'))
    perm = _write_perm(req.get('perm'))     # ops #3055: before the file is opened or truncated
    content = base64.b64decode(req.get('content_b64') or '')
    mode = req.get('mode', 'w')
    append = mode in ('a', 'ab')
    if path == MONGOD_CONF_PATH:      # ops #2636: always root:root 644, temp file + rename, no link followed
        if append:
            raise Denied('mongod.conf: write (not append) only')
        _mongod_conf_write(content)
        return {'ok': True}
    # ops #2545 (both modes): a path below the TAK Server folder is written without
    # resolving any name there through a link.
    tak_path = _tak_tree_norm(path)
    if _tak_tree_parts(tak_path):
        _tak_tree_write(tak_path, content, append=append, perm=perm,
                        atomic=req.get('atomic') is True)
        return {'ok': True}
    # ops #666: `atomic` is the console asking for temp file + rename (scripts a running
    # process may be reading). Full-file writes only; append stays in place. Opt-in per
    # request because a rename breaks a single-file bind mount into a container and a log
    # a running process holds open, and in-place writes keep both working.
    if req.get('atomic') is True and not append:
        if _atomic_replace(path, content, perm):
            return {'ok': True}
    flags = os.O_WRONLY | os.O_CREAT | (os.O_APPEND if append else os.O_TRUNC)
    if _is_console_owned(path):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags, 0o644)
    try:
        if content:
            os.write(fd, content)
        if perm is not None:
            os.fchmod(fd, perm)   # fchmod on the fd — never re-resolves the path
    finally:
        os.close(fd)
    return {'ok': True}


def _do_read(req):
    path = _abs(req.get('path'))   # decision in _dispatch; normalize only here
    try:
        # ops #2610 (both modes): a path below the TAK Server folder is read without
        # resolving any name there through a link.
        tak_path = _tak_tree_norm(path)
        if _tak_tree_parts(tak_path):
            with os.fdopen(_tak_tree_open_read(tak_path), 'rb') as f:
                data = f.read(MAX_MSG)
        else:
            with open(path, 'rb') as f:
                data = f.read(MAX_MSG)
    except FileNotFoundError:
        # An allowlisted path that simply doesn't exist is a MISS, not a broker
        # ERROR — poll-before-exists reads (e.g. the kernel-patch log before any
        # patch has run) must not pollute the audit ERROR stream. The access
        # decision was already audited ALLOW in _dispatch; surface a benign
        # not-found so the caller's _read_priv raises (absent), as before, but
        # the handler's generic except never logs ERROR for it.
        return {'ok': False, 'code': 'ENOENT', 'error': 'not found'}
    return {'ok': True, 'content_b64': base64.b64encode(data).decode()}


# ---------------------------------------------------------------------------
# pg_dump-to-FILE op (v10.0.8 — PLAN §B). The non-root snapshot path could not
# stream a pg_dump through the exec proxy (MAX_MSG 32MiB cap → the DB dump was
# skipped and snapshots shipped config-only). This op has the BROKER write the
# dump to disk itself: it opens the destination file as root and runs
# `runuser -u postgres -- pg_dump -Fc <db>` with stdout pointed at it, so the
# socket never carries the dump. Fail-closed in BOTH broker modes (a brand-new
# op has no root-era behavior for permissive mode to preserve).
# ---------------------------------------------------------------------------
SNAPSHOT_DIR = '/opt/tak/snapshots'
# Container-TAK installs keep the cot DB INSIDE this container (no host postgres
# user/cluster) — the op then runs `docker exec -u postgres <this> pg_dump`.
# Fixed name; any other container is denied.
_PG_DUMP_CONTAINER = 'takserver-db'
# v10.2.3: pg_dump waits forever for its table locks by default — one session holding
# an exclusive lock on a cot table stalled the 5.8 pre-migration backup for the whole
# window (lutak.net 2026-10-02). Fail after this and let the console name the holder.
# Same value as the console's _COT_DUMP_LOCK_WAIT.
_PG_DUMP_LOCK_WAIT = '120s'
# v10.2.12: the console sizes the dump window from the cot database (10 min + 15 min/GB);
# clamping it to DEFAULT_TIMEOUT killed a healthy 14 GB dump mid-COPY (infra-TAK #126).
# Capped at the 6 h the tak58 migration op allows. Same value as the console's _COT_DUMP_MAX_S.
_PG_DUMP_MAX_TIMEOUT = 6 * 3600
# Dump-authenticity key (SECURITY, v10.0.8): the snapshot dir lives under the
# console-writable /opt/tak/ prefix, so the console CAN write arbitrary bytes to
# a *.pgdump path. Restoring an attacker-crafted pg custom archive would run its
# embedded TOC (COPY … FROM PROGRAM / plpython) as the postgres superuser — a
# documented postgres→root pivot, and exactly the code-exec the psql gate
# (_PSQL_FORBIDDEN) exists to deny. So the broker HMACs every dump it PRODUCES
# (sidecar <path>.hmac) and refuses to pg_restore any file whose HMAC does not
# verify. The key is root-only (0600); the console cannot forge the sidecar.
_DUMP_HMAC_KEY_FILE = '/var/lib/takwerx-broker/dump.key'


def _dump_hmac_key():
    """Read (or create once) the root-only key used to authenticate broker dumps."""
    try:
        with open(_DUMP_HMAC_KEY_FILE, 'rb') as f:
            k = f.read()
            if len(k) >= 32:
                return k
    except OSError:
        pass
    k = os.urandom(32)
    try:
        os.makedirs(os.path.dirname(_DUMP_HMAC_KEY_FILE), exist_ok=True)
        tmp = _DUMP_HMAC_KEY_FILE + '.tmp'
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.write(fd, k)
        os.close(fd)
        os.replace(tmp, _DUMP_HMAC_KEY_FILE)
    except OSError:
        pass   # can't persist — HMAC then only holds within this boot; still fail-closed
    return k


def _dump_hmac(path):
    import hashlib
    import hmac as _hmac
    h = _hmac.new(_dump_hmac_key(), digestmod=hashlib.sha256)
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


# PGMiner incident-response scan (v10.0.8 — closes harvest class 9). The CloudTAK
# postgis (and TAK Server) databases were exploited in the wild by a crypto-miner
# that drops a malicious `.so` into the postgres data dir and auto-loads it via
# shared_preload_libraries (see the May 2026 incident). The console's scanner needs
# to read/quarantine files in that data dir, which lives in a ROOT-owned docker
# volume with a random name — un-allowlistable, and it must work with the container
# STOPPED (host access, not `docker exec`). Rather than open the whole
# /var/lib/docker/volumes tree to the console, the broker does the fixed, safe
# remediation ITSELF, scoped to an allowlisted postgres container's own volume:
# find `.so` at depth 1, quarantine them, and comment out a live
# shared_preload_libraries. It NEVER writes attacker-controlled content (no .so
# writes, no arbitrary conf) — so it cannot be turned into a malware-plant.
_PGMINER_CONTAINERS = {'cloudtak-postgis-1', 'takserver-db'}


def _check_pgminer_scan(req):
    c = req.get('container')
    if c not in _PGMINER_CONTAINERS:
        raise Denied(f'pgminer_scan: container not allowed: {c!r}')


def _resolve_pg_data_dir(container):
    """Host path of `container`'s /var/lib/postgresql/data mount, or None. Works on
    a stopped-but-existing container. Constrained to a real docker-volume _data
    path so a renamed/hostile container can't redirect it off-volume."""
    docker = shutil.which('docker', path=BROKER_TRUSTED_PATH)
    if not docker:
        return None
    try:
        r = subprocess.run(
            [docker, 'inspect', container, '-f',
             '{{range .Mounts}}{{if eq .Destination "/var/lib/postgresql/data"}}'
             '{{.Source}}{{end}}{{end}}'],
            capture_output=True, text=True, timeout=15)
    except subprocess.SubprocessError:
        return None
    p = (r.stdout or '').strip()
    if (r.returncode == 0 and p.startswith('/var/lib/docker/volumes/')
            and p.endswith('/_data') and '..' not in p.split('/') and os.path.isdir(p)):
        return p
    return None


def _do_pgminer_scan(req):
    container = req.get('container')
    data = _resolve_pg_data_dir(container)
    if not data:
        return {'ok': False, 'error': f'could not resolve postgres data volume for {container}'}
    out = {'ok': True, 'container': container, 'data_dir': data,
           'so_files': [], 'quarantined': [], 'preload_disabled': False, 'preload_was': None}
    # 1. malicious .so at depth 1 (the shared_preload payload)
    try:
        so = [f for f in os.listdir(data)
              if f.endswith('.so') and os.path.isfile(os.path.join(data, f))]
    except OSError as e:
        return {'ok': False, 'error': f'listdir failed: {e}'}
    out['so_files'] = so
    if so:
        qdir = os.path.join(data, 'quarantine-' + time.strftime('%Y%m%d-%H%M%S'))
        try:
            os.makedirs(qdir, exist_ok=True)
            for f in so:
                try:
                    os.replace(os.path.join(data, f), os.path.join(qdir, f))
                    out['quarantined'].append(f)
                except OSError:
                    pass
        except OSError as e:
            out['quarantine_error'] = str(e)
    # 2. comment out a live shared_preload_libraries (the auto-load hook)
    conf = os.path.join(data, 'postgresql.conf')
    try:
        with open(conf) as f:
            body = f.read()
    except OSError:
        body = ''
    if body:
        import re as _re
        pat = _re.compile(
            r"(?m)^([ \t]*shared_preload_libraries[ \t]*=[ \t]*['\"](.*?)['\"])")
        m = pat.search(body)
        if m and m.group(2).strip():
            out['preload_was'] = m.group(2)
            new = pat.sub(lambda mm: '#INFRATAK_DISABLED# ' + mm.group(1), body)
            try:
                with open(conf, 'w') as f:
                    f.write(new)
                out['preload_disabled'] = True
            except OSError as e:
                out['preload_error'] = str(e)
    out['compromised'] = bool(out['quarantined'] or out['preload_disabled'])
    return out


def _check_pg_dump(req):
    path = req.get('path')
    p = _abs(path)
    # /opt/tak is a symlink on container installs — compare realpaths (the tree
    # is root-owned, so following links here is safe).
    if not _within_realpath(p, SNAPSHOT_DIR):
        raise Denied(f'pg_dump: destination must be under {SNAPSHOT_DIR}/: {p}')
    db = req.get('db') or 'cot'
    if not (isinstance(db, str) and db.replace('_', '').isalnum()):
        raise Denied(f'pg_dump: invalid database name: {db!r}')
    container = req.get('container')
    if container is not None and container != _PG_DUMP_CONTAINER:
        raise Denied(f'pg_dump: only container {_PG_DUMP_CONTAINER} allowed: {container!r}')



# ── TAK 5.8 database migration (infra-TAK v10.2.0 W4b) ──────────────────────
# TAK 5.8's package refuses to finish on a PostgreSQL 15 server and tells the
# operator to run /opt/tak/db-utils/upgrade-db.sh by hand. Between those two
# steps TAK is DOWN, so infra-TAK drives both as one operation — which means the
# unprivileged console must be able to run that script.
#
# The script runs as root, calls pg_upgrade, su - postgres, and systemctl. It is bounded:
#   * ONE hard-coded job per op. Not caller-supplied, not a prefix, not a glob.
#   * NO caller argv, env, or cwd reaches it.
#   * ops #2612 (part 3): root never runs the file in place. The package installs
#     db-utils owned by `tak`, so `tak` could change a script (or a file it reads,
#     such as setup.sql) between a check and the run. broker/tak_checked_run.py
#     compares every file the package put in db-utils with the package database
#     digest, copies the files it read into a root-only stage, and runs the script
#     there through a private mount namespace (the same path, the checked bytes). A
#     file that differs from the package is refused and named. Without a mount
#     namespace it stops the TAK service and every `tak` process, checks in place,
#     runs in place, and logs that it used this weaker method.
# What stays open: the script reads /opt/tak/CoreConfig.xml, which `tak` owns.
_TAK58_UPGRADE_DB = '/opt/tak/db-utils/upgrade-db.sh'
# TAK's schema setup, which runs SchemaManager. Needed as its own op because the
# 5.8 migration can leave the schema un-applied (EL md5->scram, see app.py) and the
# repair has to re-run it. Same bound: one fixed path, no caller argv.
_TAK58_SETUP_DB = '/opt/tak/db-utils/takserver-setup-db.sh'


_TAK58_JOBS = {'tak58_upgrade_db': 'tak-upgrade-db', 'tak58_setup_db': 'tak-setup-db'}
TAK_CHECKED_RUN = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'tak_checked_run.py')


def _check_tak58_script(req, path, opname):
    if req.get('argv') or req.get('cwd') or req.get('env'):
        raise Denied('%s: takes no argv/cwd/env' % opname)
    try:
        os.lstat(path)
    except OSError:
        raise Denied(f'{opname}: {path} not present (is TAK Server 5.8 installed?)')
    # ops #2612 (part 3): the owner, mode, link and content checks are in
    # tak_checked_run.py, at run time, on the bytes that run (see the note above).
    if not os.path.isfile(TAK_CHECKED_RUN):
        raise Denied(f'{opname}: {TAK_CHECKED_RUN} is missing from the broker install')
    return True


def _check_tak58_upgrade_db(req):
    return _check_tak58_script(req, _TAK58_UPGRADE_DB, 'tak58_upgrade_db')


def _check_tak58_setup_db(req):
    return _check_tak58_script(req, _TAK58_SETUP_DB, 'tak58_setup_db')


def _do_tak58_script(req, path, opname):
    """Run the vendor script as a checked copy (tak_checked_run.py), with the combined
    output for the caller.

    upgrade-db.sh has no shebang and runs under `sh`, as the vendor's instructions say.
    takserver-setup-db.sh runs under bash, its own #! line (ops #2612; it was `sh`).
    The exit code is the verdict; 2 is a refusal from the checked-copy step.
    """
    _check_tak58_script(req, path, opname)
    timeout = min(int(req.get('timeout') or 6 * 3600), 6 * 3600)
    argv = [sys.executable, '-I', TAK_CHECKED_RUN, _TAK58_JOBS[opname], '--timeout', str(timeout)]
    try:
        proc = subprocess.run(argv, cwd='/', stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              timeout=timeout + 120, env={'PATH': BROKER_TRUSTED_PATH})
    except subprocess.TimeoutExpired:
        return {'ok': False, 'error': f'{opname} exceeded {timeout}s'}
    out = (proc.stdout or b'').decode(errors='replace')
    return {'ok': proc.returncode == 0, 'returncode': proc.returncode,
            'output': out[-60000:]}


def _do_tak58_upgrade_db(req):
    return _do_tak58_script(req, _TAK58_UPGRADE_DB, 'tak58_upgrade_db')


# ops #2776: check /opt/tak/CoreConfig.xml BEFORE a TAK Server package is installed. The package's
# postinst runs the database scripts as root, outside tak_checked_run.py, and reads that file,
# which `tak` can write. This op runs the runner's check-only job: it reads the file once,
# checks it, runs nothing else. A missing file is fine. Exit 2 is a refusal (the text says what
# to change); the console then stops before it touches anything.
def _check_tak_check_coreconfig(req):
    if req.get('argv') or req.get('cwd') or req.get('env'):
        raise Denied('tak_check_coreconfig: takes no argv/cwd/env')
    if not os.path.isfile(TAK_CHECKED_RUN):
        raise Denied(f'tak_check_coreconfig: {TAK_CHECKED_RUN} is missing from the broker install')
    return True


def _do_tak_check_coreconfig(req):
    _check_tak_check_coreconfig(req)
    argv = [sys.executable, '-I', TAK_CHECKED_RUN, 'tak-check-coreconfig']
    try:
        proc = subprocess.run(argv, cwd='/', stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              timeout=120, env={'PATH': BROKER_TRUSTED_PATH})
    except subprocess.TimeoutExpired:
        return {'ok': False, 'error': 'tak_check_coreconfig exceeded 120s'}
    out = (proc.stdout or b'').decode(errors='replace')
    return {'ok': proc.returncode == 0, 'returncode': proc.returncode, 'output': out[-8000:]}


# ── TAK Server Java default (infra-TAK 10.5.0 T1) ───────────────────────────
# TAK Server 5.9 needs Java 25. Its package scripts, db scripts and SchemaManager run a BARE
# `java`, so the box-wide `java` alternative must already point at Java 25 when the package
# installs; with Java 17 as the default the schema step dies (class file version 69) and the
# installer still prints "Database updated" (ops #1816). Rolling back to 5.8 sets it to 17.
#
# The grant is narrow on purpose. A generic `update-alternatives --set java <path>` would let
# anything that reaches the console point the system java at any file, so it stays off
# EXEC_ALLOW. This op takes ONE field, a major version from a fixed set, and the broker picks
# the path itself:
#   * only a path ALREADY REGISTERED as a `java` alternative by the distro's packages,
#   * only the distro OpenJDK layout /usr/lib/jvm/java-<major>-openjdk*/bin/java,
#   * the resolved file must be root-owned, not group/world-writable, a regular file, and
#     under /usr/lib/jvm/,
#   * and it must report that major in `java -version` before it is made the default.
_TAK_JAVA_MAJORS = (17, 25)
_JVM_ROOT = '/usr/lib/jvm/'


def _tak_java_family():
    return 'debian' if os.path.exists('/etc/debian_version') else 'rhel'


def _tak_java_registered():
    """Paths registered as `java` alternatives on this box (read-only query)."""
    if _tak_java_family() == 'debian':
        tool = shutil.which('update-alternatives', path=BROKER_TRUSTED_PATH)
        argv = [tool, '--list', 'java'] if tool else None
    else:
        tool = shutil.which('alternatives', path=BROKER_TRUSTED_PATH)
        argv = [tool, '--display', 'java'] if tool else None
    if not argv:
        return []
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=30)
    except Exception:
        return []
    out = []
    for line in (r.stdout or '').splitlines():
        tok = line.strip().split(' ', 1)[0] if line.strip().startswith('/') else ''
        if tok and tok not in out:
            out.append(tok)
    return out


def _tak_java_major_of(jbin):
    try:
        r = subprocess.run([jbin, '-version'], capture_output=True, text=True, timeout=30,
                           env={'PATH': BROKER_TRUSTED_PATH})
    except Exception:
        return None
    m = re.search(r'version "(\d+)', (r.stderr or '') + (r.stdout or ''))
    return int(m.group(1)) if m else None


def _tak_java_pick(major):
    """The registered distro OpenJDK `java` for this major that is safe to make the default,
    or (None, why)."""
    pat = re.compile(r'^/usr/lib/jvm/java-%d-openjdk[^/]*/(?:jre/)?bin/java$' % major)
    why = f'no Java {major} is registered as a java alternative (is its package installed?)'
    for path in _tak_java_registered():
        if not pat.match(path):
            continue
        real = os.path.realpath(path)
        if not real.startswith(_JVM_ROOT):
            why = f'{path} resolves outside {_JVM_ROOT}'
            continue
        try:
            st = os.lstat(real)
        except OSError:
            why = f'{path} does not exist'
            continue
        if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            why = f'{real} is not a root-owned, non-writable regular file'
            continue
        if _tak_java_major_of(real) != major:
            why = f'{real} does not report Java {major}'
            continue
        return path, ''
    return None, why


def _check_tak_java_default(req):
    extra = set(req) - {'op', 'major', 'timeout'}
    if extra:
        raise Denied('tak_java_default: unexpected fields: ' + ', '.join(sorted(extra)))
    major = req.get('major')
    if isinstance(major, bool) or not isinstance(major, int) or major not in _TAK_JAVA_MAJORS:
        raise Denied(f'tak_java_default: major must be one of {_TAK_JAVA_MAJORS}: {major!r}')
    return True


def _do_tak_java_default(req):
    _check_tak_java_default(req)
    major = req['major']
    path, why = _tak_java_pick(major)
    if not path:
        return {'ok': False, 'error': why}
    tool = shutil.which('update-alternatives' if _tak_java_family() == 'debian' else 'alternatives',
                        path=BROKER_TRUSTED_PATH)
    if not tool:
        return {'ok': False, 'error': 'alternatives tool not found on trusted PATH'}
    try:
        r = subprocess.run([tool, '--set', 'java', path], capture_output=True, text=True, timeout=60)
    except Exception as e:
        return {'ok': False, 'error': f'{type(e).__name__}: {e}'[:300]}
    if r.returncode != 0:
        return {'ok': False, 'error': ((r.stderr or r.stdout) or '').strip()[:300],
                'returncode': r.returncode}
    return {'ok': True, 'path': path, 'returncode': 0}


def _do_tak58_setup_db(req):
    return _do_tak58_script(req, _TAK58_SETUP_DB, 'tak58_setup_db')


def _do_pg_dump(req):
    path = _abs(req.get('path'))
    db = req.get('db') or 'cot'
    if req.get('container'):
        docker = shutil.which('docker', path=BROKER_TRUSTED_PATH)
        if not docker:
            return {'ok': False, 'error': 'docker not found on trusted PATH'}
        argv = [docker, 'exec', '-u', 'postgres', _PG_DUMP_CONTAINER,
                'pg_dump', '--lock-wait-timeout=' + _PG_DUMP_LOCK_WAIT, '-Fc', db]
    else:
        runuser = shutil.which('runuser', path=BROKER_TRUSTED_PATH)
        pg_dump = shutil.which('pg_dump', path=BROKER_TRUSTED_PATH)
        if not runuser or not pg_dump:
            return {'ok': False, 'error': 'runuser/pg_dump not found on trusted PATH'}
        argv = [runuser, '-u', 'postgres', '--', pg_dump,
                '--lock-wait-timeout=' + _PG_DUMP_LOCK_WAIT, '-Fc', db]
    return _dump_to_file(argv, path, req.get('timeout'), 'pg_dump')


def _dump_to_file(argv, path, timeout, opname, sidecar=True):
    """Run a dump argv with stdout pointed at a root-opened `path`, then chmod 0600
    and write the HMAC sidecar (`sidecar=False` for non-pg_restore output such as the
    Node-RED tar). Shared by pg_dump, stack_pg_dump and stack_nodered_tar."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    timeout = min(int(timeout or DEFAULT_TIMEOUT), _PG_DUMP_MAX_TIMEOUT)
    # stdout goes straight to the root-opened file — the 32MiB socket cap never
    # applies, and postgres needs no write access to the snapshot dir.
    # Own session: a timeout kills pg_dump itself, not just runuser — an orphaned
    # pg_dump kept its table locks and snapshot open until this daemon restarted.
    # (With `docker exec` the pg_dump inside the container outlives the client;
    # the lock-wait cap is what bounds that case.)
    # O_NOFOLLOW: a symlink planted at the destination must not redirect a root
    # write (the backup tree is on the write allowlist for config copies).
    for p_ in (path, path + '.hmac'):
        if os.path.islink(p_):
            os.unlink(p_)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as out:
        proc = subprocess.Popen(argv, stdout=out, stderr=subprocess.PIPE,
                                start_new_session=True)
        try:
            err = proc.communicate(timeout=timeout)[1]
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass
            proc.communicate()
            err = None
    if err is None:
        try:
            os.unlink(path)
        except OSError:
            pass
        return {'ok': False, 'error': '%s did not finish within %d s' % (opname, timeout)}
    if proc.returncode != 0:
        try:
            os.unlink(path)    # never leave a truncated/empty dump behind
        except OSError:
            pass
        return {'ok': False, 'returncode': proc.returncode,
                'error': (err or b'').decode(errors='replace')[:500]}
    os.chmod(path, 0o600)
    # Authenticity sidecar — proves the broker produced this dump, so pg_restore
    # will accept it (and reject any console-planted archive). Best-effort: if the
    # sidecar can't be written, restore simply won't trust the dump later.
    try:
        if sidecar:
            sc = path + '.hmac'
            fd = os.open(sc, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
            os.write(fd, _dump_hmac(path).encode())
            os.close(fd)
    except OSError:
        pass
    import hashlib
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return {'ok': True, 'size': os.path.getsize(path), 'sha256': h.hexdigest()}


# ── Full-stack backup DB dumps (infra-TAK v10.3.0 W12.b) ─────────────────────
# The module databases (Authentik, TAK Portal, CloudTAK) live inside their own
# postgres containers. The console names the container; the broker supplies the
# role and database from this fixed table — nothing caller-supplied reaches the
# argv but the container key. Destination: <STACK_BACKUP_DIR>/<label>/<file>.pgdump
# only, one level deep, so a dump can never land elsewhere or nest.
STACK_BACKUP_DIR = '/var/lib/infratak-backups'
_STACK_PG_CONTAINERS = {
    'authentik-postgresql-1': ('authentik', 'authentik'),
    'tak-portal-postgres':    ('takportal', 'takportal'),
    'cloudtak-postgis-1':     ('docker', 'gis'),
}


def _stack_backup_name_ok(name):
    return (isinstance(name, str) and 0 < len(name) <= 96
            and name[0].isalnum() and all(c.isalnum() or c in '-_.' for c in name)
            and '..' not in name)


def _check_stack_pg_dump(req):
    container = req.get('container')
    if container not in _STACK_PG_CONTAINERS:
        raise Denied(f'stack_pg_dump: container not allowed: {container!r}')
    p = _abs(req.get('path'))
    rel = p[len(STACK_BACKUP_DIR) + 1:] if p.startswith(STACK_BACKUP_DIR + '/') else ''
    parts = rel.split('/')
    if (len(parts) != 2 or not _stack_backup_name_ok(parts[0])
            or not _stack_backup_name_ok(parts[1]) or not parts[1].endswith('.pgdump')):
        raise Denied(f'stack_pg_dump: destination must be {STACK_BACKUP_DIR}/<label>/<name>.pgdump: {p}')
    return p


def _do_stack_pg_dump(req):
    path = _check_stack_pg_dump(req)
    user, db = _STACK_PG_CONTAINERS[req['container']]
    docker = shutil.which('docker', path=BROKER_TRUSTED_PATH)
    if not docker:
        return {'ok': False, 'error': 'docker not found on trusted PATH'}
    # Root 0711 (pass-through, no listing: the console reaches only its own .dl-*
    # staging dirs); each backup dir 0700. Refuse symlinks at either level.
    for d, mode in ((STACK_BACKUP_DIR, 0o711), (os.path.dirname(path), 0o700)):
        if os.path.islink(d):
            return {'ok': False, 'error': f'refusing symlinked backup dir: {d}'}
        os.makedirs(d, mode=mode, exist_ok=True)
        os.chmod(d, mode)
    argv = [docker, 'exec', req['container'], 'pg_dump', '-U', user,
            '--lock-wait-timeout=' + _PG_DUMP_LOCK_WAIT, '-Fc', db]
    return _dump_to_file(argv, path, req.get('timeout'), 'stack_pg_dump')


# v10.3.x: the Node-RED archive (global context, config-backups, flows). The tar used
# to stream through the exec proxy, so one reply carried it base64-encoded and a busy
# Node-RED (test12: 26.7 MB tar) passed MAX_MSG — "Back up now" ended INCOMPLETE. Like
# the pg dumps, the broker now writes it to disk itself. Nothing caller-supplied reaches
# the argv: the container and the script are fixed here; the caller names only the label.
_STACK_NODERED_CONTAINER = 'nodered'
_STACK_NODERED_TAR_NAME = 'nodered-data.tar'
_STACK_NODERED_TAR_SH = ('cd / && set -- && for p in data/context data/config-backups data/flows.json '
                         'data/flows_cred.json; do [ -e "$p" ] && set -- "$@" "$p"; done; '
                         '[ $# -gt 0 ] && exec tar -cf - "$@"')


def _check_stack_nodered_tar(req):
    p = _abs(req.get('path'))
    rel = p[len(STACK_BACKUP_DIR) + 1:] if p.startswith(STACK_BACKUP_DIR + '/') else ''
    parts = rel.split('/')
    if (len(parts) != 2 or not _stack_backup_name_ok(parts[0])
            or parts[1] != _STACK_NODERED_TAR_NAME):
        raise Denied(f'stack_nodered_tar: destination must be '
                     f'{STACK_BACKUP_DIR}/<label>/{_STACK_NODERED_TAR_NAME}: {p}')
    return p


def _do_stack_nodered_tar(req):
    path = _check_stack_nodered_tar(req)
    docker = shutil.which('docker', path=BROKER_TRUSTED_PATH)
    if not docker:
        return {'ok': False, 'error': 'docker not found on trusted PATH'}
    for d, mode in ((STACK_BACKUP_DIR, 0o711), (os.path.dirname(path), 0o700)):
        if os.path.islink(d):
            return {'ok': False, 'error': f'refusing symlinked backup dir: {d}'}
        os.makedirs(d, mode=mode, exist_ok=True)
        os.chmod(d, mode)
    argv = [docker, 'exec', _STACK_NODERED_CONTAINER, 'sh', '-c', _STACK_NODERED_TAR_SH]
    res = _dump_to_file(argv, path, req.get('timeout'), 'stack_nodered_tar', sidecar=False)
    if res.get('ok') and not res.get('size'):
        try:
            os.unlink(path)
        except OSError:
            pass
        return {'ok': False, 'error': 'nodered tar is empty'}
    return res


def _check_pg_restore(req):
    # same gate as pg_dump: source file must live under the snapshot tree
    _check_pg_dump(req)


def _newest_pg_client(name):
    """Highest-versioned PostgreSQL client binary on this host, else PATH lookup.

    pg_restore REFUSES an archive written by a newer pg_dump:

        pg_restore: error: unsupported version (1.16) in file header

    `shutil.which` returns Debian's pg_wrapper, which selects the DEFAULT cluster
    version — on a TAK box that is 15, because TAK's own package depends on
    postgresql-15. Once a managed database has been upgraded to 18 (which the 5.8
    pre-flight requires), the console dumps it with an 18 client and this
    verification step could no longer read the result, failing the pre-migration
    backup and blocking the update with a message about a corrupt archive when the
    archive was fine. Measured against az-test-rds 18.6, 2026-09-19: pg_restore 15
    rejected the file header, pg_restore 18 read 522 TOC entries from it.

    Only versioned binaries in the distributions' own root-owned directories are
    considered, by exact pattern — this must not become a way to point the broker
    at an attacker-writable binary, which is the whole reason BROKER_TRUSTED_PATH
    exists. Each candidate must be a regular file, owned by root, and not writable
    by group or other.
    """
    best = None
    for pattern in ('/usr/lib/postgresql/%d/bin/', '/usr/pgsql-%d/bin/'):
        for major in range(30, 8, -1):
            cand = (pattern % major) + name
            try:
                st = os.stat(cand)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            if st.st_uid != 0 or (st.st_mode & (stat.S_IWGRP | stat.S_IWOTH)):
                continue
            if not os.access(cand, os.X_OK):
                continue
            if best is None or major > best[0]:
                best = (major, cand)
            break
    if best:
        return best[1]
    return shutil.which(name, path=BROKER_TRUSTED_PATH)


def _do_pg_restore(req):
    """Symmetric to _do_pg_dump (v10.0.8 §B): the broker opens the snapshot dump
    as root and feeds it to pg_restore's stdin — the dump never crosses the
    socket (the old stage-copy + exec-proxy path hit the 32MiB cap on any real
    database). NB: pg_restore exits 1 on non-fatal warnings; the returncode is
    passed through for the caller to interpret, as before."""
    path = _abs(req.get('path'))
    db = req.get('db') or 'cot'
    if not os.path.isfile(path):
        return {'ok': False, 'code': 'ENOENT', 'error': f'dump not found: {path}'}
    # AUTHENTICITY (v10.0.8): only restore a dump the broker itself produced —
    # verify the HMAC sidecar. Without this, the console (which can write bytes to
    # the /opt/tak/snapshots tree) could restore a crafted archive whose TOC runs
    # code as the postgres superuser. Constant-time compare.
    import hmac as _hmac
    try:
        with open(path + '.hmac') as f:
            want = f.read().strip()
    except OSError:
        want = ''
    if not want or not _hmac.compare_digest(want, _dump_hmac(path)):
        return {'ok': False, 'code': 'DENIED',
                'error': 'dump failed authenticity check — not a broker-produced snapshot'}
    # v10.2.0 W3: list_only — prove an archive is READABLE without restoring it.
    # The console cannot do this itself: broker-written dumps are root-owned 0600,
    # and `runuser -u postgres -- pg_restore` therefore gets EACCES. Reading the
    # TOC needs no database at all, so it runs as root here and returns a count.
    # The HMAC compare above already proves the bytes are intact; parsing the TOC
    # additionally proves the archive is well-formed, which is what a pre-migration
    # backup check is actually claiming.
    if req.get('list_only'):
        pg_restore = _newest_pg_client('pg_restore')
        if not pg_restore:
            return {'ok': False, 'error': 'pg_restore not found on trusted PATH'}
        proc = subprocess.run([pg_restore, '--list', path],
                              capture_output=True, timeout=600)
        out = (proc.stdout or b'').decode(errors='replace')
        toc = [l for l in out.splitlines() if l.strip() and not l.lstrip().startswith(';')]
        return {'ok': proc.returncode == 0 and bool(toc),
                'returncode': proc.returncode, 'toc_entries': len(toc),
                'error': (proc.stderr or b'').decode(errors='replace')[:400]}
    if req.get('container'):
        docker = shutil.which('docker', path=BROKER_TRUSTED_PATH)
        if not docker:
            return {'ok': False, 'error': 'docker not found on trusted PATH'}
        argv = [docker, 'exec', '-i', '-u', 'postgres', _PG_DUMP_CONTAINER,
                'pg_restore', '--clean', '-d', db]
    else:
        runuser = shutil.which('runuser', path=BROKER_TRUSTED_PATH)
        pg_restore = shutil.which('pg_restore', path=BROKER_TRUSTED_PATH)
        if not runuser or not pg_restore:
            return {'ok': False, 'error': 'runuser/pg_restore not found on trusted PATH'}
        argv = [runuser, '-u', 'postgres', '--', pg_restore, '--clean', '-d', db]
    timeout = min(int(req.get('timeout') or DEFAULT_TIMEOUT), DEFAULT_TIMEOUT)
    with open(path, 'rb') as inp:
        proc = subprocess.run(argv, stdin=inp, stdout=subprocess.DEVNULL,
                              stderr=subprocess.PIPE, timeout=timeout)
    return {'ok': True, 'returncode': proc.returncode,
            'stderr': (proc.stderr or b'').decode(errors='replace')[-500:]}


def _check_stack_pg_restore(req):
    # same gate as stack_pg_dump: pinned container, <root>/<label>/<name>.pgdump only
    return _check_stack_pg_dump(req)


def _do_stack_pg_restore(req):
    """W12.d: restore a full-stack backup dump into its module's postgres container.
    Only a dump the broker itself produced (HMAC sidecar) is accepted — the backup
    tree is on the write allowlist, so the console could otherwise plant an archive
    whose TOC runs code as the database superuser. `verify_only` checks the HMAC and
    the archive's TOC without touching the database (the restore preflight)."""
    import hmac as _hmac
    path = _check_stack_pg_restore(req)
    if os.path.islink(path) or not os.path.isfile(path):
        return {'ok': False, 'code': 'ENOENT', 'error': f'dump not found: {path}'}
    try:
        with open(path + '.hmac') as f:
            want = f.read().strip()
    except OSError:
        want = ''
    if not want or not _hmac.compare_digest(want, _dump_hmac(path)):
        return {'ok': False, 'code': 'DENIED',
                'error': 'dump failed authenticity check — not a broker-produced backup'}
    if req.get('verify_only'):
        pg_restore = _newest_pg_client('pg_restore')
        if not pg_restore:
            return {'ok': True, 'toc_entries': None, 'note': 'HMAC verified; no host pg_restore to read the TOC'}
        proc = subprocess.run([pg_restore, '--list', path], capture_output=True, timeout=600)
        toc = [l for l in (proc.stdout or b'').decode(errors='replace').splitlines()
               if l.strip() and not l.lstrip().startswith(';')]
        return {'ok': proc.returncode == 0 and bool(toc), 'toc_entries': len(toc),
                'error': (proc.stderr or b'').decode(errors='replace')[:400]}
    user, db = _STACK_PG_CONTAINERS[req['container']]
    docker = shutil.which('docker', path=BROKER_TRUSTED_PATH)
    if not docker:
        return {'ok': False, 'error': 'docker not found on trusted PATH'}
    timeout = min(int(req.get('timeout') or DEFAULT_TIMEOUT), _PG_DUMP_MAX_TIMEOUT)
    if req['container'] in _STACK_PG_SWAP_RESTORE:
        return _swap_restore_pg(docker, req['container'], user, db, path, timeout)
    argv = [docker, 'exec', '-i', req['container'], 'pg_restore', '-U', user,
            '--clean', '--if-exists', '--no-owner', '-d', db]
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as inp:
        proc = subprocess.run(argv, stdin=inp, stdout=subprocess.DEVNULL,
                              stderr=subprocess.PIPE, timeout=timeout)
    # pg_restore exits 1 on non-fatal warnings — passed through for the caller.
    return {'ok': True, 'returncode': proc.returncode,
            'stderr': (proc.stderr or b'').decode(errors='replace')[-800:]}


# ops #1751: the Authentik database cannot be restored over itself. `pg_restore --clean` removes only
# the objects that are in the dump, so after a move to a newer Authentik release family the newer
# tables stay behind: the old version then starts, and the next Update fails with `relation ... already
# exists` and takes a dump of the mixed database. The restore goes into a NEW database first; only a
# restore that worked and holds Authentik's migration table replaces the live one (drop, rename). A
# restore that fails leaves the live database as it was. Fixed names only: the database and role come
# from `_STACK_PG_CONTAINERS`, never from the caller.
_STACK_PG_SWAP_RESTORE = frozenset({'authentik-postgresql-1'})
_SWAP_RESTORE_TMP_DB = 'authentik_restore'


def _swap_restore_pg(docker, container, user, db, path, timeout):
    """Restore `path` into a new database, check it, then swap it in for `db`."""
    tmp = _SWAP_RESTORE_TMP_DB

    def psql(sql, database='postgres'):
        return subprocess.run([docker, 'exec', container, 'psql', '-U', user, '-d', database,
                               '-v', 'ON_ERROR_STOP=1', '-tA', '-c', sql],
                              capture_output=True, timeout=min(timeout, 600))

    def err(proc):
        return (proc.stderr or b'').decode(errors='replace')[-400:]

    def drop_tmp():
        try:
            psql('DROP DATABASE IF EXISTS %s WITH (FORCE)' % tmp)
        except Exception:
            pass

    try:
        first = psql('DROP DATABASE IF EXISTS %s WITH (FORCE)' % tmp)
        if first.returncode == 0:
            first = psql('CREATE DATABASE %s OWNER %s' % (tmp, user))
        if first.returncode != 0:
            return {'ok': False, 'error': 'cannot make the new database for the restore: ' + err(first)}
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, 'rb') as inp:
            proc = subprocess.run([docker, 'exec', '-i', container, 'pg_restore', '-U', user,
                                   '--no-owner', '-d', tmp],
                                  stdin=inp, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=timeout)
        if proc.returncode not in (0, 1):
            drop_tmp()
            return {'ok': False, 'error': 'pg_restore into the new database failed (exit %s): %s; '
                                          'the live database was not changed' % (proc.returncode, err(proc))}
        check = psql('SELECT count(*) FROM django_migrations', tmp)
        try:
            migrations = int((check.stdout or b'0').decode().strip() or 0)
        except ValueError:
            migrations = 0
        if check.returncode != 0 or migrations <= 0:
            drop_tmp()
            return {'ok': False, 'error': 'the restored database holds no Authentik migrations; '
                                          'the live database was not changed'}
        swap = subprocess.run([docker, 'exec', container, 'psql', '-U', user, '-d', 'postgres',
                               '-v', 'ON_ERROR_STOP=1',
                               '-c', 'DROP DATABASE %s WITH (FORCE)' % db,
                               '-c', 'ALTER DATABASE %s RENAME TO %s' % (tmp, db)],
                              capture_output=True, timeout=600)
        if swap.returncode != 0:
            return {'ok': False, 'error': 'the swap failed; the restored copy is the database %s in the same '
                                          'container: %s' % (tmp, err(swap))}
    except subprocess.TimeoutExpired:
        drop_tmp()
        return {'ok': False, 'error': 'the restore timed out; the live database was not changed'}
    return {'ok': True, 'returncode': proc.returncode, 'swapped': True,
            'stderr': (proc.stderr or b'').decode(errors='replace')[-800:]}


# /etc/ssl/openssl.cnf is a ROOT CODE-EXEC surface (it can load engines/providers
# via .so). The console's ONE legitimate edit is flipping the cert subject encoding
# for TAK client compat: `string_mask = utf8only` -> `string_mask = nombstr`. So
# rather than allowlist writes to it (which would hand the console a code-exec
# primitive), the broker permits a write ONLY when the new content is EXACTLY the
# current file with that single substitution applied — nothing else changed.
_OPENSSL_CNF = '/etc/ssl/openssl.cnf'
_OPENSSL_FROM = 'string_mask = utf8only'
_OPENSSL_TO = 'string_mask = nombstr'


def _check_openssl_cnf_write(req):
    try:
        with open(_OPENSSL_CNF) as f:
            cur = f.read()
    except OSError as e:
        raise Denied(f'openssl.cnf: cannot read current file to validate patch: {e}')
    new = base64.b64decode(req.get('content_b64') or '').decode('utf-8', 'replace')
    expected = cur.replace(_OPENSSL_FROM, _OPENSSL_TO)
    if new != expected:
        raise Denied('openssl.cnf: write is not the exact string_mask patch (refused '
                     '— this file can load code, so only the one known edit is allowed)')


#
# v10.1.9 W2/WI-3 — disk reclaim (fixed-shape op, NOT free-form argv)
#
# Fresh installs strand most of the disk away from TAK: RHEL/Anaconda parks it in
# a separate /home LV, Ubuntu leaves unallocated VG extents. Reclaiming it needs
# lvextend/lvremove/xfs_growfs/resize2fs — a set that, as free-form argv, is an
# arbitrary data-destruction primitive (`lvremove vg/root`). So it is exposed ONLY
# as this one op, whose entire argument surface is {mode, confirm_lv}: the broker
# resolves every device itself and enforces its own pre-flight.
#
# Two modes:
#   grow_free  — non-destructive: extend root into FREE extents + grow the FS.
#   fold_home  — DESTRUCTIVE: back up /home, unmount it, lvremove it, absorb into
#                root. Guarded by: /home must be a separate LV in root's VG, its
#                used bytes must be under FOLD_HOME_MAX_USED, and the caller must
#                echo back the exact LV path it means to destroy (confirm_lv).
# The console layers its own operator password re-confirm on top (WI-3 route).
FOLD_HOME_MAX_USED = 2 * 1024 ** 3      # 2 GiB — refuse to fold a /home in real use
_DISK_RECLAIM_MODES = ('grow_free', 'fold_home')


def _check_disk_reclaim(req):
    mode = req.get('mode')
    if mode not in _DISK_RECLAIM_MODES:
        raise Denied(f'disk_reclaim: mode must be one of {_DISK_RECLAIM_MODES}')
    if mode == 'fold_home':
        cl = req.get('confirm_lv')
        if not isinstance(cl, str) or not cl.strip():
            raise Denied('disk_reclaim fold_home: confirm_lv (the exact LV to destroy) is required')
        # Never let the confirmation name root/swap even if the caller insists.
        if re.search(r'/(root|swap)$', cl.strip()):
            raise Denied(f'disk_reclaim: refusing to remove {cl} — only a /home LV may be folded in')


def _lvm_root_info():
    """Resolve (root_dev, root_fstype, vg, root_lv) from the live system. Returns
    None for any piece we cannot determine; callers must treat that as 'refuse'."""
    def _run(argv):
        try:
            r = subprocess.run(argv, capture_output=True, text=True, timeout=20)
            return (r.stdout or '').strip() if r.returncode == 0 else ''
        except Exception:
            return ''
    root_dev = _run(['findmnt', '-no', 'SOURCE', '/'])
    root_fs = _run(['findmnt', '-no', 'FSTYPE', '/'])
    vg = _run(['lvs', '--noheadings', '-o', 'vg_name', root_dev]).strip() if root_dev else ''
    lv = _run(['lvs', '--noheadings', '-o', 'lv_name', root_dev]).strip() if root_dev else ''
    return root_dev, root_fs, vg, lv


def _grow_root_fs(root_dev, root_fs, log):
    if root_fs == 'xfs':
        r = subprocess.run(['xfs_growfs', '/'], capture_output=True, text=True, timeout=300)
    elif root_fs in ('ext2', 'ext3', 'ext4'):
        r = subprocess.run(['resize2fs', root_dev], capture_output=True, text=True, timeout=600)
    else:
        log.append(f'Unknown root filesystem {root_fs!r} — LV grown but filesystem NOT resized.')
        return False
    ok = r.returncode == 0
    log.append(('Filesystem grown.' if ok else 'Filesystem grow FAILED: ' + (r.stderr or '')[:200]))
    return ok


def _restore_fstab(log):
    """Undo the fold-in's /home comment-out. EVERY failure path after the fstab
    edit must call this: a box left with /home commented out does not remount it
    on the next boot, which is a broken box even though nothing was destroyed."""
    try:
        with open('/etc/fstab.takwerx-bak') as f:
            orig = f.read()
        with open('/etc/fstab', 'w') as f:
            f.write(orig)
        log.append('/etc/fstab restored from backup.')
        return True
    except OSError as e:
        log.append(f'/etc/fstab restore FAILED ({e}) — restore it by hand from /etc/fstab.takwerx-bak.')
        return False


# Interactive shells are disposable: signing one out costs the operator a
# re-login and nothing else. Everything ELSE holding /home (a database, a
# container, a service) is never force-killed — it gets a named refusal.
_CLOSABLE_SHELLS = frozenset(('bash', 'sh', 'zsh', 'dash', 'ksh', 'fish', 'csh', 'tcsh', 'login'))


def _home_holders():
    """Processes holding a cwd / root / exe / open fd under /home.

    A busy /home makes umount fail, and escalating to `umount -l` there is worse
    than refusing: lazy-detach hides the mount from findmnt while the device stays
    open, so the lvremove that follows fails with /home ALREADY unmounted and
    fstab ALREADY rewritten. Enumerate the holders up front instead and refuse
    while the box is still completely untouched.

    Returns dicts {pid, comm, tty, path, closable}. `closable` marks a plain
    interactive shell — on a fresh box there is ALWAYS one, because whoever
    installed the machine is logged in at its console sitting in their own home
    directory (field-proven on the Rocky NUC, 2026-07-24: `login -- takwerx` on
    tty1). Refusing on that alone would make the fold-in unreachable for exactly
    the box it exists to fix."""
    holders = []
    mine = {os.getpid(), os.getppid()}
    for pid in os.listdir('/proc'):
        if not pid.isdigit():
            continue
        links = [f'/proc/{pid}/cwd', f'/proc/{pid}/root', f'/proc/{pid}/exe']
        try:
            links += [f'/proc/{pid}/fd/{fd}' for fd in os.listdir(f'/proc/{pid}/fd')]
        except OSError:
            pass
        for link in links:
            try:
                tgt = os.readlink(link)
            except OSError:
                continue
            if tgt != '/home' and not tgt.startswith('/home/'):
                continue
            try:
                with open(f'/proc/{pid}/comm') as f:
                    comm = f.read().strip()
            except OSError:
                comm = '?'
            try:
                tty = os.readlink(f'/proc/{pid}/fd/0')
                tty = tty if tty.startswith('/dev/') else ''
            except OSError:
                tty = ''
            ipid = int(pid)
            holders.append({
                'pid': ipid, 'comm': comm, 'tty': tty, 'path': tgt,
                # A shell holding /home ONLY as its working directory is safe to
                # sign out. One with a file open under /home is doing real work
                # (an editor, a running script) and is treated as unsafe.
                'closable': (comm.lstrip('-') in _CLOSABLE_SHELLS
                             and ipid not in mine and ipid != 1
                             and link.endswith('/cwd')),
            })
            break
    return sorted(holders, key=lambda h: h['pid'])


def _describe_holder(h):
    return f"{h['comm']} (pid {h['pid']}{', ' + h['tty'] if h['tty'] else ''})"


def _close_home_shells(holders, log):
    """SIGTERM then SIGKILL the closable shells. Returns the still-live holders."""
    for h in holders:
        try:
            os.kill(h['pid'], signal.SIGTERM)
        except OSError:
            pass
    for _ in range(10):                      # up to ~5s for a clean exit
        time.sleep(0.5)
        if not _home_holders():
            break
    for h in _home_holders():
        if h['closable']:
            try:
                os.kill(h['pid'], signal.SIGKILL)
            except OSError:
                pass
    time.sleep(1)
    if holders:
        log.append('Signed out of /home: ' + ', '.join(_describe_holder(h) for h in holders) + '.')
    return _home_holders()


def _do_disk_reclaim(req):
    """Execute the reclaim. Returns {'ok':bool,'log':[...],'df_after':str}."""
    mode = req.get('mode')
    log = []
    root_dev, root_fs, vg, root_lv = _lvm_root_info()
    if not (root_dev and vg and root_lv):
        return {'ok': False, 'error': 'root is not an LVM logical volume — nothing to reclaim', 'log': log}

    if mode == 'grow_free':
        r = subprocess.run(['vgs', '--noheadings', '-o', 'vg_free', '--units', 'b', vg],
                           capture_output=True, text=True, timeout=20)
        free_b = int(re.sub(r'\D', '', r.stdout or '0') or 0)
        if free_b < 1024 ** 3:
            return {'ok': False, 'error': 'no free extents to reclaim (need ≥1 GiB)', 'log': log}
        e = subprocess.run(['lvextend', '-l', '+100%FREE', f'{vg}/{root_lv}'],
                           capture_output=True, text=True, timeout=300)
        if e.returncode != 0:
            return {'ok': False, 'error': 'lvextend failed: ' + (e.stderr or '')[:200], 'log': log}
        log.append(f'Root LV extended into {free_b // 1024 ** 3} GB of free extents.')
        _grow_root_fs(root_dev, root_fs, log)
        df = subprocess.run(['df', '-h', '/'], capture_output=True, text=True, timeout=15)
        return {'ok': True, 'log': log, 'df_after': (df.stdout or '').strip()}

    # ---- fold_home: DESTRUCTIVE ----
    home_dev = subprocess.run(['findmnt', '-no', 'SOURCE', '/home'],
                              capture_output=True, text=True, timeout=20)
    home_dev = (home_dev.stdout or '').strip()
    if not home_dev:
        return {'ok': False, 'error': '/home is not a separate mount — nothing to fold', 'log': log}
    hv = subprocess.run(['lvs', '--noheadings', '-o', 'vg_name,lv_name', home_dev],
                        capture_output=True, text=True, timeout=20)
    parts = (hv.stdout or '').split()
    if hv.returncode != 0 or len(parts) < 2:
        return {'ok': False, 'error': '/home is not an LVM volume — refusing', 'log': log}
    home_vg, home_lv = parts[0], parts[1]
    if home_vg != vg:
        return {'ok': False, 'error': f'/home LV is in VG {home_vg}, root is in {vg} — refusing', 'log': log}
    lv_path = f'{home_vg}/{home_lv}'
    if (req.get('confirm_lv') or '').strip() not in (lv_path, f'/dev/{lv_path}', home_dev):
        return {'ok': False, 'error': f'confirm_lv does not match the resolved /home LV ({lv_path})', 'log': log}

    used = subprocess.run(['df', '-B1', '--output=used', '/home'], capture_output=True, text=True, timeout=20)
    used_b = int(re.sub(r'\D', '', (used.stdout or '').splitlines()[-1]) or 0) if used.returncode == 0 else -1
    if used_b < 0:
        return {'ok': False, 'error': 'could not measure /home usage — refusing', 'log': log}
    if used_b > FOLD_HOME_MAX_USED:
        return {'ok': False, 'error': f'/home holds {used_b // 1024 ** 2} MB (limit '
                                      f'{FOLD_HOME_MAX_USED // 1024 ** 2} MB) — refusing to fold a /home in real use',
                'log': log}
    log.append(f'/home is {lv_path}, {used_b // 1024 ** 2} MB used — within the fold-in limit.')

    # /home holds every user's SSH PRIVATE KEYS, so neither the staging copy nor the
    # archive may live in world-writable /var/tmp. Mode 0600/0700 is not enough there:
    # the paths are fixed and predictable, so ANY local account — including the
    # non-root console user this broker exists to contain — can pre-plant a symlink
    # and have root follow it, truncating an arbitrary root-owned file and landing the
    # whole key archive somewhere the attacker owns and can read. Both now live under
    # the broker's own root-only state dir (nobody but root can create a path there),
    # and the archive is opened O_EXCL|O_NOFOLLOW so a link at that path is a hard
    # error rather than a target. Mode is still set BEFORE any data is written.
    fold_dir = '/var/lib/takwerx-broker/home-fold'
    stage = fold_dir + '/stage'
    backup = fold_dir + '/takwerx-home-backup.tar.gz'
    try:
        os.makedirs(fold_dir, exist_ok=True)
        os.chmod(fold_dir, 0o700)
    except OSError as e:
        return {'ok': False, 'error': f'could not create the fold-in work directory: {e}', 'log': log}
    subprocess.run(['rm', '-rf', stage], capture_output=True, timeout=60)
    os.makedirs(stage, mode=0o700, exist_ok=True)
    os.chmod(stage, 0o700)
    rs = subprocess.run(['rsync', '-aXS', '/home/', stage + '/'], capture_output=True, text=True, timeout=1800)
    if rs.returncode != 0:
        return {'ok': False, 'error': 'rsync of /home failed: ' + (rs.stderr or '')[:200], 'log': log}
    try:
        if os.path.lexists(backup):
            os.unlink(backup)       # lexists+unlink: never follow, always replace
        fd = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        os.close(fd)
        os.chmod(backup, 0o600)
    except OSError as e:
        return {'ok': False, 'error': f'could not create the backup archive securely: {e}', 'log': log}
    tb = subprocess.run(['tar', 'czf', backup, '-C', stage, '.'], capture_output=True, text=True, timeout=1800)
    if tb.returncode != 0:
        return {'ok': False, 'error': 'tar backup of /home failed: ' + (tb.stderr or '')[:200], 'log': log}
    os.chmod(backup, 0o600)   # re-assert: tar may recreate the file
    log.append(f'/home staged to {stage} and archived to {backup} (both root-only, 0600).')

    # Running containers pin /home in their mount namespaces — a host umount alone
    # does NOT release it (field-proven 2026-07-22, needed a reboot). Stop docker
    # BEFORE looking for holders, so container pins are already gone by then, and
    # before touching /etc/fstab, so a refusal leaves the box wholly unmodified.
    docker_was_active = subprocess.run(['systemctl', 'is-active', 'docker'],
                                       capture_output=True, text=True, timeout=20).stdout.strip() == 'active'
    if docker_was_active:
        subprocess.run(['systemctl', 'stop', 'docker'], capture_output=True, timeout=300)
        subprocess.run(['systemctl', 'stop', 'docker.socket'], capture_output=True, timeout=120)
        log.append('Docker stopped to release /home mount pins.')

    def _restore_docker():
        if docker_was_active:
            subprocess.run(['systemctl', 'start', 'docker'], capture_output=True, timeout=300)
            log.append('Docker restarted.')

    def _refuse_holders(hs):
        _restore_docker()
        names = ', '.join(_describe_holder(h) for h in hs[:8])
        more = '' if len(hs) <= 8 else f' (+{len(hs) - 8} more)'
        return {'ok': False, 'error': f'/home is in use by {names}{more} — close it and retry. '
                                      'Nothing was changed.', 'log': log}

    holders = _home_holders()
    if holders:
        stubborn = [h for h in holders if not h['closable']]
        if stubborn:
            # Something real is using /home. Never force it — name it and stop.
            return _refuse_holders(stubborn)
        if not req.get('close_shells'):
            return _refuse_holders(holders)
        holders = _close_home_shells(holders, log)
        if holders:
            return _refuse_holders(holders)

    # fstab: back up, then comment out the /home line.
    try:
        with open('/etc/fstab') as f:
            fstab = f.read()
        with open('/etc/fstab.takwerx-bak', 'w') as f:
            f.write(fstab)
        new = []
        for line in fstab.splitlines(True):
            fields = line.split()
            if not line.lstrip().startswith('#') and len(fields) > 1 and fields[1] == '/home':
                new.append('#' + line)      # v10.1.9 fold-in
            else:
                new.append(line)
        with open('/etc/fstab', 'w') as f:
            f.writelines(new)
        log.append('/etc/fstab updated (backup at /etc/fstab.takwerx-bak).')
    except OSError as e:
        _restore_fstab(log)     # the write itself may have half-landed
        _restore_docker()
        return {'ok': False, 'error': f'fstab update failed: {e}', 'log': log}

    # ops #645 W2.5: the nosuid bind of the console home sits on /home and would make
    # the umount below fail. Lift it; the dispatcher puts it back after the fold.
    _nosuid_release_under('/home', log)
    # Plain umount only. If it fails the box is put back exactly as it was — see
    # _home_holders() for why lazy-detach must never lead into the lvremove below.
    um = subprocess.run(['umount', '/home'], capture_output=True, text=True, timeout=120)
    if um.returncode != 0:
        _restore_fstab(log)
        _restore_docker()
        return {'ok': False, 'error': '/home would not unmount: ' + (um.stderr or '').strip()[:200] +
                                      ' — fstab restored, nothing destroyed.', 'log': log}
    log.append('/home unmounted.')

    rm = subprocess.run(['lvremove', '-f', lv_path], capture_output=True, text=True, timeout=300)
    if rm.returncode != 0:
        _restore_fstab(log)     # MUST precede the remount — `mount /home` reads fstab
        subprocess.run(['mount', '/home'], capture_output=True, timeout=60)
        _restore_docker()
        return {'ok': False, 'error': 'lvremove failed: ' + (rm.stderr or '')[:200] +
                                      ' — /home remounted, nothing destroyed.', 'log': log}
    log.append(f'{lv_path} removed.')

    ex = subprocess.run(['lvextend', '-l', '+100%FREE', f'{vg}/{root_lv}'],
                        capture_output=True, text=True, timeout=300)
    if ex.returncode != 0:
        _restore_docker()
        return {'ok': False, 'error': 'lvextend failed after removing /home: ' + (ex.stderr or '')[:200] +
                                      f' — data is safe in {backup}.', 'log': log}
    _grow_root_fs(root_dev, root_fs, log)

    # Restore the dotfiles into the now-plain /home directory.
    os.makedirs('/home', exist_ok=True)
    subprocess.run(['rsync', '-aXS', stage + '/', '/home/'], capture_output=True, timeout=1800)
    subprocess.run(['restorecon', '-R', '/home'], capture_output=True, timeout=300)
    log.append(f'/home contents restored (archive kept at {backup}).')
    _restore_docker()

    df = subprocess.run(['df', '-h', '/'], capture_output=True, text=True, timeout=15)
    return {'ok': True, 'log': log, 'df_after': (df.stdout or '').strip(), 'backup': backup}


# ---------------------------------------------------------------------------
# v10.1.53 — TAK Portal privileged sudoers grant (fixed-shape op)
# ---------------------------------------------------------------------------
# WHY THIS IS AN OP AND NOT A PATH_ALLOW ENTRY:
#   '/etc/sudoers.d/' is in PATH_DENY_PREFIX ("no minting new sudoers rules") and
#   it STAYS there. A console that can write an arbitrary sudoers file simply IS
#   root, which is the thing this broker exists to prevent. So the grant ships the
#   way the mutating LVM ops did (disk_reclaim): a fixed-shape op whose CONTENT
#   the broker owns. The request carries an action and NOTHING else — no username,
#   no file content, no paths. The target is the module constant BROKER_USER, so
#   there is no injection surface to get wrong.
#
# WHY THE GRANT EXISTS:
#   TAK Portal runs in a container and reaches the host over SSH as the console
#   user to do four things: issue integration-user client certs (makeCert.sh, run
#   as `tak`), read/write CoreConfig.xml, run its certs-permission repair script,
#   and restart takserver. Since the v10.0.5 non-root flip that account has been
#   password-LOCKED with no sudo, and the Portal's own bootstrap needs a sudo
#   PASSWORD to install this very file — so it can never run, and every privileged
#   Portal feature has been dead fleet-wide. Field report: Cory Foy, 2026-08-28;
#   reproduced on test6/test12 (TAK_SSH_SUDOERS_CONFIGURED=false on both).
#   See docs/PLAN-v10.1.53.md.
#
# WHAT WE DELIBERATELY DO NOT GRANT — upstream's own installer grants both:
#   * (root) NOPASSWD: tail   — unrestricted, i.e. a root READ primitive for every
#     file on the box (/etc/shadow, the TAK CA key, .config/auth.json), handed to a
#     network-facing container that holds the SSH private key.
#   * (root) NOPASSWD: reboot — the console already owns power controls.
#   Operator decision 2026-08-28. Granting either later is a deliberate widening
#   with its own /module-scan — never a patch.
TAKPORTAL_SUDOERS_PATH = '/etc/sudoers.d/tak-portal'
TAKPORTAL_REPAIR_SCRIPT = '/opt/tak/utils/tak-portal-repair-certs.sh'
TAKPORTAL_CORECONFIG = '/opt/tak/CoreConfig.xml'
TAKPORTAL_TAK_USER = 'tak'

# The HARDENED grant (TAK Portal 2.0.19+): least privilege for the portal's SSH user.
#   * no rule for the portal repair script (nothing under a directory the `tak`
#     user owns is ever run as root);
#   * CoreConfig `cat`/`tee` still match the exact commands the portal sends
#     (`sudo -n cat|tee /opt/tak/CoreConfig.xml`), but they resolve — through a
#     per-user secure_path — to ROOT-OWNED wrappers that drop to `tak` before
#     touching the file;
#   * the marketplace helper is installed from a PINNED sha256 and granted by
#     exact path.
# Every box gets this grant (ops #644). A TAK Portal older than 2.0.19 used to
# keep the v10.1.53 legacy text; its marketplace and cert
# repair now need a TAK Portal update instead.
TAKPORTAL_LIBEXEC = '/usr/local/libexec/infratak'
TAKPORTAL_WRAP_DIR = TAKPORTAL_LIBEXEC + '/portal-bin'
TAKPORTAL_WRAPPED = ('cat', 'tee')
TAKPORTAL_HELPER = '/usr/local/libexec/tak-portal/marketplace-helper'
TAKPORTAL_LEFTOVER_SUDOERS = '/etc/sudoers.d/tak-portal-marketplace'
TAKPORTAL_HARDENED_MIN_VERSION = (2, 0, 19)
# Docker TAK Server (ops #987, TAK Portal PR 115): the portal reaches TAK Server through
# `docker exec` / `docker restart` on the host instead of /opt/tak and systemctl. infra-TAK
# names its container 'takserver' (app.py TAK_CONTAINER), a fleet constant, so the grant
# names exactly that container and never one read from a file the console user can write.
# A portal checkout carries the Docker support when it ships this file; the grant is only
# written for a Docker TAK Server when it does, so an older portal gets no new rules.
TAKPORTAL_DOCKER_CONTAINER = 'takserver'
TAKPORTAL_DOCKER_FEATURE_FILE = os.path.join('services', 'takServerMode.service.js')
# sha256 of host-helpers/marketplace-helper in TAK Portal releases
# (ValleyTacticalSolutions/TAK-Portal). The helper is granted as root, so we only
# ever install bytes we have reviewed; a portal that ships a different helper gets
# it granted after the new hash is added here (with a /module-scan), never before.
#   c240a12a… version 1, 2.0.19-2.0.22
#   4d093f4b… version 3, 2.0.29: adds apply-caddyfile (writes /etc/caddy/Caddyfile, the file
#             Deploy To Caddy needs) and validates it as the `caddy` user (runuser/setpriv/su),
#             so `import /etc/shadow` is refused and only a line number is echoed, never file
#             contents (TAK Portal #81, ops #340). Versions 2 (2.0.23-2.0.24) and the 2.0.26/2.0.28
#             build ran `caddy validate` as root on caller text; they stay unpinned.
#   0eb07556… version 4, 2.0.31: same as 4d093f4b… except the as-root fallback of `caddy validate`
#             only carries on when EVERY error line is permission-denied AND names /var/log/caddy or
#             /var/lib/caddy (before: any all-permission-denied output). A tightening; no new command,
#             path or input. Reviewed by Security Fri Nov 6, 2026 (ops #538).
#   5996839d… 2.0.32 (still prints version 4): 0eb07556… plus docker_compose_with_pull_retry, which wraps
#             the two `docker compose build/up` calls `rebuild` already made and retries up to 3 times on
#             a dropped Docker Hub layer or 5xx (never on a 429). Fixed command, mktemp log it deletes,
#             one digits-only env var. No new caller-controlled input or privilege. Reviewed by Security
#             Fri Nov 6, 2026 (ops #538).
#   d6e9238b… 2.0.33: 5996839d… plus one more phrase ("received unexpected HTTP status") in the
#             pattern that decides whether a failed `docker compose` output is a dropped layer worth
#             a retry. One regex word in a log check; no new command, path or input (ops #848).
#   4dfeacd0… 2.0.34 to 2.0.38 (the same file): d6e9238b… plus a skip of any log line that
#             names npmjs.org, so npm noise during an image build is not counted as a Docker Hub
#             pull failure. Again only the log check changed; no new command, path or input
#             (ops #848). Diff read by the ops worker Mon Nov 16, 2026; Security review: see ops #848.
#   11b953ad… 2.0.39 (prints version 5): 4dfeacd0… plus require_checkout_package_json(), which
#             replaces the four `[ -d "$ct" ]` checks and dies unless `$ct/api/package.json`
#             exists, so a fabricated leftover tree is refused. It only refuses more: no new
#             command, path, privilege or caller input (8 changed lines, diff read by the ops
#             worker Sat Nov 21, 2026; ops #1043). Reviewed by Security Sat Nov 21, 2026 (ops #1043):
#             safe to pin. Two old risks it still carries (also in v3 and v4, tracked by Security
#             separately, not blockers): `reclaim` does `mkdir -p` and `chown -R` below a checkout
#             the portal user owns (accepted in ops #295), and `rebuild` lets the portal user build
#             from compose files it owns.
#   77220d3a… TAK Portal main 2b21127 (prints version 11; no TAK Portal release carries it yet).
#             Helper version 10 (52bf1a50…, TAK Portal 2.1.0 and 2.1.1) stays UNPINNED: its
#             `rm-plugin` runs `git` as root in the CloudTAK checkout the portal user owns, so a
#             core.fsmonitor the user planted in .git/config ran as root (shown on a box; TAK Portal
#             advisory GHSA-7wjj-vv5r-f949). The first draft that printed version 11 (d81cc43c…) is
#             not pinned either. Diff v5 to v11 read in full by the ops worker Wed Dec 2, 2026
#             (ops #1631): (1) git now only runs through run_as_owner_of (setpriv to the owner of
#             .git, env -i), never as root in a user-owned repo; (2) reclaim, rm-plugin and
#             install-plugin never act on a checkout path by name: they resolve the checkout, cd into
#             each folder with enter_dir_below (refuses links, checks where it landed) and then act
#             on "./name"; install-plugin copies with tar from inside the staging folder to inside
#             the target; (3) rm-plugin keeps folders CloudTAK itself tracks; (4) new verb
#             `cloudtak-api` (fixed path, root-owned chain, mode 0600 or tighter, opens once then
#             checks the open file; infra-TAK does not use it, the token goes in through the portal's
#             own settings). No new caller input or privilege. Box test on Ubuntu 24.04: the helper
#             test fails on v10 (git ran as root, links followed) and v5 (links followed, CloudTAK
#             folders deleted) and passes on v11. Residual, not an infra-TAK state: a root-owned .git
#             holding a config file the portal user can write still runs git as root; reported to
#             TAK Portal. Security review: pending (ops #1631).
TAKPORTAL_HELPER_SHA256 = frozenset({
    'c240a12aa8978e106c94c0303a0e116f3e08dff0ba7c6a9273c0422ad92e3bb4',
    '4d093f4b834bda8ad712c5df4155929dd9b40f4d14ecded0cdd01b84d14c4559',
    '0eb07556d0d3618574ce4b135bf8866fca269c053c67f61c8e0ad97defa26cb6',
    '5996839d6d663e3f1c6230a7d64c8f2580e8776b6be1ee708e9f02eec8b86d58',
    'd6e9238bbc09f6dda594f5e365b3daaf32a225a42f1bf0ad46201a4dc794ac04',
    '4dfeacd03abfb6c3b41add51936255e48fdf370988891d0b65f66ac5db4234e3',
    '11b953ada3cfe5dad8c37ec599fa759449841e8afef9ff7de7aeef025e00bd30',
    '77220d3afaaabef5bbbf31a716afc8372438fa84fd06bc2fb993e4ae4aa58c77',
})
# 'status' is read-only and exists because the console CANNOT read the grant
# itself: /etc/sudoers.d/ is deny-listed for reads as well as writes, and on a
# born-non-root box the directory is 0750 root:root anyway. Without it the UI
# would have to guess at the state of a security-relevant file.
_TAKPORTAL_SUDOERS_ACTIONS = ('install', 'remove', 'status')

# Resolve command paths from these dirs ONLY — never PATH, never shutil.which().
# On a born-non-root box the console user's PATH leads with /opt/infratak/.shims,
# which is takwerx-WRITABLE; resolving through it would put a shim path in a
# NOPASSWD rule and hand the console user unconditional root. Fixed dirs, plus an
# ownership check on each hit.
_SUDOERS_BIN_DIRS = ('/usr/bin', '/bin', '/usr/sbin', '/sbin')


def _sudoers_safe_binaries(name):
    """Every standard, root-owned path at which `name` exists, in a stable order.

    Returns a LIST, not one path, on purpose: sudo matches a rule by the
    fully-qualified path it resolves the command to, and it does not resolve
    symlinks. On usrmerge systems both /bin/cat and /usr/bin/cat exist and are the
    same file, but only the string sudo happens to resolve will match a rule. A
    rule that names the other one never matches — and a non-matching sudoers rule
    fails SILENTLY (no grant, no error), which is exactly the kind of bug that
    burns a T&E cycle. Emitting every real path costs a few lines and removes the
    guess."""
    out = []
    for d in _SUDOERS_BIN_DIRS:
        p = os.path.join(d, name)
        try:
            st = os.lstat(p)
        except OSError:
            continue
        if os.path.islink(p):
            # Keep the LINK path (that is what sudo may resolve to) but validate
            # the target it points at.
            try:
                st = os.stat(p)
            except OSError:
                continue
        if not os.path.isfile(p):
            continue
        # Refuse anything not root-owned or writable by group/other — a NOPASSWD
        # rule on a non-root-owned binary is a trap door.
        if st.st_uid != 0 or (st.st_mode & 0o022):
            continue
        if p not in out:
            out.append(p)
    return out


def _takportal_sudoers_text(user=BROKER_USER, variant='hardened', helper=False):
    """The ONE definition of the grant.

    variant 'hardened' — ops #217: no script rules, CoreConfig cat/tee through
                         root-owned wrappers that drop to `tak`, and (helper=True)
                         the pinned marketplace helper.
    The v10.1.53 'legacy' text is gone (ops #644). A TAK Portal older than 2.0.19 gets the hardened
    grant too; its marketplace and cert repair need a TAK Portal update.

    app.py imports THIS function for the root-console path rather than keeping its
    own copy, so the two can never drift — a drifted sudoers template is a
    security bug, not a cosmetic one.

    Returns the file content, or raises Denied when the box cannot support the
    grant (no /opt/tak, containerized TAK, missing `tak` user, unresolvable
    binaries)."""
    if not re.fullmatch(r'^[a-z_][a-z0-9_-]{0,31}$', str(user or '')):
        raise Denied(f'takportal_sudoers: refusing unsafe user name {user!r}')
    if variant == 'docker':
        return _takportal_docker_text(user, helper)
    if variant != 'hardened':
        raise Denied(f'takportal_sudoers: unknown grant variant {variant!r}')
    return _takportal_hardened_text(user, helper)


def _takportal_hardened_text(user, helper):
    """The hardened grant (ops #217). See the comment above TAKPORTAL_LIBEXEC."""
    lines = [
        '# Managed by infra-TAK (ops #217). Do not edit by hand.',
        '#',
        '# TAK Portal 2.0.19+. Nothing here runs a file that the `tak` user can',
        '# write as root: no rule for the portal repair script, and the CoreConfig',
        '# cat/tee below resolve (secure_path) to root-owned wrappers in',
        f'# {TAKPORTAL_WRAP_DIR} that drop to `tak` first, so root never',
        '# reads or writes through a path the `tak` user controls.',
        f'Defaults:{user} !requiretty',
        f'Defaults:{user} secure_path="{TAKPORTAL_WRAP_DIR}:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"',
    ]
    systemctl = _sudoers_safe_binaries('systemctl')
    if not systemctl:
        raise Denied(f'takportal_sudoers: cannot resolve a root-owned systemctl in {_SUDOERS_BIN_DIRS}')
    for name in TAKPORTAL_WRAPPED:
        lines.append(f'{user} ALL=(root) NOPASSWD: {TAKPORTAL_WRAP_DIR}/{name} {TAKPORTAL_CORECONFIG}')
    for p in systemctl:
        lines.append(f'{user} ALL=(root) NOPASSWD: {p} restart takserver')
    # Cert issuance: makeCert.sh must run AS the tak user, which owns /opt/tak.
    lines.append(f'{user} ALL=({TAKPORTAL_TAK_USER}) NOPASSWD: ALL')
    if helper:
        lines.append(f'{user} ALL=(root) NOPASSWD: {TAKPORTAL_HELPER}')
    return '\n'.join(lines) + '\n'


def _takportal_docker_text(user, helper):
    """The grant for a Docker TAK Server (ops #987, TAK Portal 2.0.36+).

    Three rules per root-owned docker binary, all naming ONE fixed container:
      docker exec -i takserver *          commands inside the container (default user)
      docker exec -i -u tak takserver *   the same as the container's `tak` user (makeCert)
      docker restart takserver            what `systemctl restart takserver` is on native
    Everything the caller controls comes AFTER the container name, and `docker exec`
    stops reading options at the container name, so the caller cannot add --privileged,
    -u root, -v or --env. It can only choose the command to run inside that container,
    which is the same reach the native grant gives with `ALL=(tak) NOPASSWD: ALL`.
    No wrappers and no secure_path: nothing here resolves a command name on the host.
    The marketplace helper is the same pinned file as the native grant; it drives
    CloudTAK on the host, not TAK Server."""
    dockers = _sudoers_safe_binaries('docker')
    if not dockers:
        raise Denied(f'takportal_sudoers: cannot resolve a root-owned docker in {_SUDOERS_BIN_DIRS}')
    c = TAKPORTAL_DOCKER_CONTAINER
    lines = [
        '# Managed by infra-TAK (ops #987). Do not edit by hand.',
        '#',
        '# TAK Server runs in Docker. TAK Portal 2.0.36+ reaches it through the container:',
        f'# only `docker exec` into, and `docker restart` of, the container named {c}.',
        f'Defaults:{user} !requiretty',
    ]
    for d in dockers:
        lines.append(f'{user} ALL=(root) NOPASSWD: {d} exec -i {c} *')
        lines.append(f'{user} ALL=(root) NOPASSWD: {d} exec -i -u {TAKPORTAL_TAK_USER} {c} *')
        lines.append(f'{user} ALL=(root) NOPASSWD: {d} restart {c}')
    if helper:
        lines.append(f'{user} ALL=(root) NOPASSWD: {TAKPORTAL_HELPER}')
    return '\n'.join(lines) + '\n'


def _takportal_wrapper_text(name):
    """Body of the root-owned wrapper for `cat` / `tee` (see TAKPORTAL_LIBEXEC)."""
    real = (_sudoers_safe_binaries(name) or [None])[0]
    setpriv = (_sudoers_safe_binaries('setpriv') or [None])[0]
    if not real or not setpriv:
        raise Denied(f'takportal_sudoers: cannot resolve a root-owned {name}/setpriv '
                     f'in {_SUDOERS_BIN_DIRS}')
    return (
        '#!/bin/sh\n'
        '# Managed by infra-TAK (ops #217). Do not edit by hand.\n'
        "# TAK Portal's `sudo -n " + name + " " + TAKPORTAL_CORECONFIG + "` lands here: sudo searches\n"
        '# this directory first for the portal user (secure_path in\n'
        '# /etc/sudoers.d/tak-portal). Run as root with exactly that one argument,\n'
        f'# the real {name} runs AS `{TAKPORTAL_TAK_USER}`, so root never reads or writes through\n'
        '# a path that user controls. Anything else runs unchanged\n'
        '# (commands sudo starts as `tak` inherit the same PATH).\n'
        f'if [ "$(id -u)" = 0 ] && [ "$#" -eq 1 ] && [ "$1" = \'{TAKPORTAL_CORECONFIG}\' ]; then\n'
        f'  exec {setpriv} --reuid={TAKPORTAL_TAK_USER} --regid={TAKPORTAL_TAK_USER} --init-groups {real} -- "$1"\n'
        'fi\n'
        f'exec {real} "$@"\n'
    )


def _root_dir_chain_ok(path):
    """True when every component of `path` is a real directory (no symlink),
    owned by root and not writable by group/other."""
    cur = '/'
    parts = [c for c in path.split('/') if c]
    for c in [''] + parts:
        cur = os.path.join(cur, c) if c else '/'
        try:
            st = os.lstat(cur)
        except OSError:
            return False
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or (st.st_mode & 0o022):
            return False
    return True


def _ensure_root_dir(path):
    """Create `path` (0755 root:root) when missing; Denied if any component that
    exists is not a root-owned, non-writable, non-symlink directory."""
    cur = '/'
    for c in [c for c in path.split('/') if c]:
        cur = os.path.join(cur, c)
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            os.mkdir(cur, 0o755)
            os.chown(cur, 0, 0)
            os.chmod(cur, 0o755)
            continue
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or (st.st_mode & 0o022):
            raise Denied(f'takportal_sudoers: {cur} is not a root-owned, non-writable '
                         'directory — refusing to place a root-run file under it')


def _write_root_file(path, data, mode):
    """Atomically install `data` at `path` as root:root `mode` (same-dir rename)."""
    _ensure_root_dir(os.path.dirname(path))
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix='.infratak-')
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
            f.flush()
            os.fchown(f.fileno(), 0, 0)
            os.fchmod(f.fileno(), mode)
            os.fsync(f.fileno())
        os.replace(tmp, path)
        tmp = None
    finally:
        if tmp:
            try:
                os.unlink(tmp)
            except OSError:
                pass


def _root_file_ok(path, want_sha256=None, want_bytes=None):
    """A regular, root-owned file nobody else can write, in a root-only
    directory chain, whose content matches (bytes, or one of a set of sha256)."""
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or (st.st_mode & 0o022):
            return False
        if not _root_dir_chain_ok(os.path.dirname(path)):
            return False
        with open(path, 'rb') as f:
            data = f.read(1 << 20)
    except OSError:
        return False
    if want_bytes is not None:
        return data == want_bytes
    return hashlib.sha256(data).hexdigest() in (want_sha256 or ())


def _takportal_wrappers_ok():
    try:
        return all(_root_file_ok(f'{TAKPORTAL_WRAP_DIR}/{n}', want_bytes=_takportal_wrapper_text(n).encode())
                   for n in TAKPORTAL_WRAPPED)
    except Denied:
        return False


def _takportal_install_wrappers():
    for n in TAKPORTAL_WRAPPED:
        _write_root_file(f'{TAKPORTAL_WRAP_DIR}/{n}', _takportal_wrapper_text(n).encode(), 0o755)
    if not _takportal_wrappers_ok():
        raise Denied('takportal_sudoers: wrapper install did not verify (not root-owned/unwritable) '
                     '— refusing to grant')


def _read_small_nofollow(path, limit=1 << 20):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError('not a regular file')
        with os.fdopen(fd, 'rb', closefd=False) as f:
            return f.read(limit + 1)[:limit]
    finally:
        os.close(fd)


def _takportal_version_tuple(ver):
    m = re.match(r'^v?(\d+)\.(\d+)\.(\d+)', str(ver or '').strip())
    return tuple(int(x) for x in m.groups()) if m else None


def _takportal_decide(user=BROKER_USER):
    """Which grant this box gets, from the TAK Portal checkout in the console
    user's home. Read as root from a directory that user controls, so: no git
    (config hooks run code), O_NOFOLLOW, size-capped, and the helper bytes are
    only ever USED if they hash to a pinned value.

    The checkout is operator-writable, so it only picks which pinned helper to
    grant and what the status row says; the variant is always 'hardened' (ops #644
    removed the legacy text). portal_old: TAK Portal is older than
    2.0.19, so its marketplace and cert repair need a TAK Portal update."""
    out = {'variant': 'docker' if _takportal_layout() == 'docker' else 'hardened',
           'reason': 'no TAK Portal checkout found', 'portal_version': '',
           'portal_old': False,
           'helper_bytes': None, 'helper_reason': 'no TAK Portal checkout found',
           'helper_unreviewed': False}
    try:
        portal = os.path.join(pwd.getpwnam(user).pw_dir, 'TAK-Portal')
    except KeyError:
        return out
    if os.path.islink(portal) or not os.path.isdir(portal):
        return out
    ver = ''
    try:
        ver = str((json.loads(_read_small_nofollow(os.path.join(portal, 'package.json')).decode('utf-8', 'replace'))
                   or {}).get('version') or '')
    except (OSError, ValueError, AttributeError):
        pass
    out['portal_version'] = ver
    try:
        data = _read_small_nofollow(os.path.join(portal, 'host-helpers', 'marketplace-helper'), 262144)
    except OSError:
        data = None
    if data is not None:
        if hashlib.sha256(data).hexdigest() in TAKPORTAL_HELPER_SHA256:
            out['helper_bytes'] = data
            out['helper_reason'] = ''
        else:
            out['helper_unreviewed'] = True
            out['helper_reason'] = ('this TAK Portal ships a newer marketplace helper that infra-TAK '
                                    'has not reviewed yet (sha256 not pinned)')
    else:
        out['helper_reason'] = 'no host-helpers/marketplace-helper in the TAK Portal checkout'
    tup = _takportal_version_tuple(ver)
    # The helper file only exists from 2.0.19, so it also proves "new enough"
    # when package.json lags (upstream has shipped a release without bumping it).
    if data is None and tup is not None and tup < TAKPORTAL_HARDENED_MIN_VERSION:
        out['portal_old'] = True
        out['reason'] = (f'TAK Portal {ver} is older than '
                         f'{".".join(map(str, TAKPORTAL_HARDENED_MIN_VERSION))} — its marketplace '
                         'and cert repair need a TAK Portal update')
    else:
        out['reason'] = f'TAK Portal {ver or "version unknown"}'
    return out


def _takportal_helper_ok():
    return _root_file_ok(TAKPORTAL_HELPER, want_sha256=TAKPORTAL_HELPER_SHA256)


def _takportal_helper_current(decision):
    """The installed helper is exactly the pinned one this TAK Portal ships. With
    more than one pinned hash, "some pinned helper is installed" is not enough: a box
    holding the old one would never pick up the portal's newer reviewed helper
    (ops #340: apply-caddyfile only exists in the newer one)."""
    want = decision.get('helper_bytes')
    if want is None:
        return _takportal_helper_ok()
    return _root_file_ok(TAKPORTAL_HELPER, want_bytes=want)


def _takportal_remove_leftover():
    """Drop TAK Portal <2.0.19's `NOPASSWD: ALL` marketplace drop-in. True when
    a file was removed."""
    try:
        st = os.lstat(TAKPORTAL_LEFTOVER_SUDOERS)
    except FileNotFoundError:
        return False
    if not stat.S_ISREG(st.st_mode):
        return False
    os.unlink(TAKPORTAL_LEFTOVER_SUDOERS)
    return True


def _takportal_layout():
    """'native' (/opt/tak is a real directory), 'docker' (/opt/tak is the symlink into the
    console user's docker bundle) or '' (no TAK Server on this host)."""
    if not os.path.isdir('/opt/tak'):
        return ''
    return 'docker' if os.path.islink('/opt/tak') else 'native'


def _takportal_portal_supports_docker(user=BROKER_USER):
    """True when the TAK Portal checkout ships Docker TAK Server support (it has
    services/takServerMode.service.js). Same care as _takportal_decide: the checkout is a
    directory the console user controls, so no symlinks and only a regular file count. This
    only decides whether a grant is OFFERED; the rules themselves never depend on its content."""
    try:
        portal = os.path.join(pwd.getpwnam(user).pw_dir, 'TAK-Portal')
    except KeyError:
        return False
    if os.path.islink(portal) or not os.path.isdir(portal):
        return False
    try:
        data = _read_small_nofollow(os.path.join(portal, TAKPORTAL_DOCKER_FEATURE_FILE), 262144)
    except OSError:
        return False
    return bool(data)


def _takportal_sudoers_supported():
    """(ok, reason) — whether this box can carry the grant at all.

    Native TAK, or Docker TAK with a portal that supports it (ops #987). On a
    containerized/ARM install /opt/tak is a SYMLINK into the console user's docker
    bundle, there is no host `tak` user and no takserver.service, so the native
    grant would be meaningless there. A portal that predates Docker support has
    nothing to run through `docker exec`, so skipping is still the correct outcome
    for it, and the console says so rather than warning."""
    layout = _takportal_layout()
    if not layout:
        return False, 'TAK Server is not installed on this host (/opt/tak missing)'
    if layout == 'docker':
        if not _takportal_portal_supports_docker():
            return False, ('containerized TAK Server (/opt/tak is a symlink) — this TAK Portal '
                           'has no Docker TAK Server support yet, so there is nothing to grant')
        if not _sudoers_safe_binaries('docker'):
            return False, f'cannot resolve a root-owned docker in {_SUDOERS_BIN_DIRS}'
    else:
        try:
            pwd.getpwnam(TAKPORTAL_TAK_USER)
        except KeyError:
            return False, f'no `{TAKPORTAL_TAK_USER}` user on this host'
    try:
        if pwd.getpwnam(BROKER_USER).pw_uid == 0:
            return False, f'console user {BROKER_USER} resolves to uid 0 — grant is meaningless'
    except KeyError:
        return False, f'console user {BROKER_USER} does not exist'
    return True, ''


def _check_takportal_sudoers(req):
    action = req.get('action')
    if action not in _TAKPORTAL_SUDOERS_ACTIONS:
        raise Denied(f'takportal_sudoers: action must be one of {_TAKPORTAL_SUDOERS_ACTIONS}')
    # Removing a grant is de-escalation, and 'status' only reports — both are
    # permitted even on a box that could not RECEIVE a grant (a box that cannot
    # hold one is exactly where a stale file most wants finding and clearing).
    if action in ('remove', 'status'):
        return
    ok, why = _takportal_sudoers_supported()
    if not ok:
        raise Denied(f'takportal_sudoers: {why}')
    # raises Denied if the text (or, hardened, a wrapper) cannot be built
    variant = _takportal_decide()['variant']
    _takportal_sudoers_text(variant=variant)
    if variant == 'hardened':
        for n in TAKPORTAL_WRAPPED:
            _takportal_wrapper_text(n)


def _do_takportal_sudoers(req):
    action = req.get('action')
    if action == 'status':
        ok, why = _takportal_sudoers_supported()
        present = os.path.exists(TAKPORTAL_SUDOERS_PATH)
        matches = False
        mode = ''
        decision = _takportal_decide()
        variant = decision['variant']
        helper_ok = _takportal_helper_ok()
        hardened = variant in ('hardened', 'docker')    # both carry the pinned marketplace helper
        wrappers_ok = _takportal_wrappers_ok() if variant == 'hardened' else True
        # An install would still have to put the helper in place.
        helper_pending = hardened and decision['helper_bytes'] is not None and not _takportal_helper_current(decision)
        if present:
            try:
                with open(TAKPORTAL_SUDOERS_PATH) as f:
                    current = f.read()
                st = os.stat(TAKPORTAL_SUDOERS_PATH)
                mode = oct(st.st_mode & 0o777)
                if ok:
                    matches = (current == _takportal_sudoers_text(
                        variant=variant, helper=(hardened and helper_ok))
                        and wrappers_ok and not helper_pending)
            except (OSError, Denied):
                pass
        return {'ok': True, 'present': present, 'matches': matches, 'mode': mode,
                'supported': ok, 'reason': why, 'path': TAKPORTAL_SUDOERS_PATH,
                'variant': variant, 'variant_reason': decision['reason'],
                'portal_old': bool(decision.get('portal_old')),
                'wrappers_ok': wrappers_ok,
                'helper': {'granted': bool(hardened and helper_ok),
                           'installed': helper_ok, 'reason': decision['helper_reason'],
                           'unreviewed': bool(decision.get('helper_unreviewed'))},
                'leftover_marketplace_sudoers': os.path.lexists(TAKPORTAL_LEFTOVER_SUDOERS)}
    if action == 'remove':
        # The wrappers and the helper exist only for this grant; they go with it.
        for n in TAKPORTAL_WRAPPED:
            try:
                os.unlink(f'{TAKPORTAL_WRAP_DIR}/{n}')
            except OSError:
                pass
        if _takportal_helper_ok():
            try:
                os.unlink(TAKPORTAL_HELPER)
            except OSError:
                pass
        try:
            os.unlink(TAKPORTAL_SUDOERS_PATH)
            return {'ok': True, 'removed': True, 'path': TAKPORTAL_SUDOERS_PATH}
        except FileNotFoundError:
            return {'ok': True, 'removed': False, 'path': TAKPORTAL_SUDOERS_PATH,
                    'message': 'no grant file present'}
        except OSError as e:
            return {'ok': False, 'error': f'could not remove {TAKPORTAL_SUDOERS_PATH}: {e}'}

    decision = _takportal_decide()
    variant = decision['variant']
    helper_granted = False
    if variant in ('hardened', 'docker'):
        # Root-owned, tak-unwritable files FIRST; the grant only goes in once
        # they verify, so a half-installed hardened grant can never exist.
        # (The Docker grant has no wrappers: only the pinned helper.)
        try:
            if variant == 'hardened':
                _takportal_install_wrappers()
            if decision['helper_bytes'] is not None:
                if not _takportal_helper_current(decision):
                    _write_root_file(TAKPORTAL_HELPER, decision['helper_bytes'], 0o755)
            helper_granted = _takportal_helper_ok()
        except (OSError, Denied) as e:
            return {'ok': False, 'error': f'hardened TAK Portal grant not installed: {e}'}
    content = _takportal_sudoers_text(variant=variant, helper=helper_granted)
    # Stage in /etc so os.replace() is an atomic same-filesystem rename, and so a
    # half-written file is never visible inside sudoers.d (sudo reads every file
    # in that directory on every invocation).
    fd, tmp = tempfile.mkstemp(dir='/etc', prefix='.tak-portal-sudoers-')
    try:
        with os.fdopen(fd, 'w') as f:
            f.write(content)
        os.chown(tmp, 0, 0)
        os.chmod(tmp, 0o440)
        visudo = (_sudoers_safe_binaries('visudo') or [None])[0]
        if not visudo:
            return {'ok': False, 'error': 'visudo not found — refusing to install an unvalidated sudoers file'}
        chk = subprocess.run([visudo, '-cf', tmp], capture_output=True, text=True, timeout=20)
        if chk.returncode != 0:
            # Never install a file sudo cannot parse: a broken drop-in can take
            # sudo down for EVERY user on the box, root included.
            return {'ok': False,
                    'error': 'visudo rejected the generated grant (not installed): '
                             + ((chk.stderr or chk.stdout or '').strip()[:300])}
        os.replace(tmp, TAKPORTAL_SUDOERS_PATH)
        tmp = None
        removed = False
        if variant in ('hardened', 'docker'):
            # TAK Portal <2.0.19 wrote a NOPASSWD: ALL drop-in here; the
            # hardened grant must not sit beside it.
            try:
                removed = _takportal_remove_leftover()
            except OSError as e:
                return {'ok': False, 'error': f'grant installed but could not remove '
                                              f'{TAKPORTAL_LEFTOVER_SUDOERS}: {e}'}
        return {'ok': True, 'path': TAKPORTAL_SUDOERS_PATH, 'content': content,
                'variant': variant, 'variant_reason': decision['reason'],
                'helper_granted': helper_granted, 'helper_reason': decision['helper_reason'],
                'removed_leftover': removed}
    finally:
        if tmp:
            try:
                os.unlink(tmp)
            except OSError:
                pass


# ---------------------------------------------------------------------------
# ops #200 — the Java CA keystore follows the OS trust store (fixed-shape op)
# ---------------------------------------------------------------------------
# Ubuntu keeps a second copy of the CA list for Java, /etc/ssl/certs/java/cacerts, and
# native TAK Server's distro OpenJDK uses it as its default truststore. ca-certificates-
# java's hook only hears about a root when update-ca-certificates prints a "-<path>" line
# for it, and it never does when a package update simply DROPS a root: the dangling
# symlink is swept as an orphan, silently. So every root distrusted since the keystore was
# built stays trusted by Java. Measured on test8, 2026-10-23 (Ubuntu 22.04, ca-certificates
# 20260816ubuntu0.22.04.1): Java still trusted 43 roots the OS store had dropped, and was
# missing 17 the OS had added since.
#
# The op takes NO arguments: the broker works out the difference itself and feeds it to
# Debian's own hook, the same tool, alias names and storepass update-ca-certificates
# uses, so there is no second keystore writer to drift. Only `debian:` aliases (the ones
# that hook owns) are touched; anything an operator imported under another alias stays.
# RHEL needs none of this: update-ca-trust regenerates its Java keystore from the system
# store, and there /etc/ssl/certs/java/cacerts is a symlink into it.
JAVA_CACERTS = '/etc/ssl/certs/java/cacerts'
JAVA_CACERTS_HOOK = '/etc/ca-certificates/update.d/jks-keystore'
JAVA_CACERTS_DEFAULTS = '/etc/default/cacerts'
JAVA_CACERTS_BACKUP = '/var/backups/infratak-java-cacerts.bak'
SYSTEM_CERTS_DIR = '/etc/ssl/certs'
_SYSTEM_CA_SOURCES = ('/usr/share/ca-certificates/', '/usr/local/share/ca-certificates/')
# Mozilla's bundle is ~145 roots. Far fewer means /etc/ssl/certs is broken, not that the
# world distrusted everyone — never "sync" the Java keystore down to that.
_JAVA_CACERTS_MIN_SYSTEM_ROOTS = 50
_JAVA_CACERTS_ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C.UTF-8'}
_KEYTOOL_DEBIAN_ALIAS = re.compile(r'^debian:(.+?),\s.*\btrustedCertEntry\b')


def _java_cacerts_settings():
    """(updates_enabled, storepass), read from /etc/default/cacerts the way the hook does:
    it sources that file and runs only when it sets cacerts_updates=yes."""
    enabled, storepass = False, 'changeit'
    try:
        with open(JAVA_CACERTS_DEFAULTS, encoding='utf-8', errors='replace') as f:
            for line in f:
                m = re.match(r'''^\s*(storepass|cacerts_updates)=(['"]?)(.*?)\2\s*$''', line)
                if not m:
                    continue
                if m.group(1) == 'storepass':
                    storepass = m.group(3)
                else:
                    enabled = m.group(3) == 'yes'
    except OSError:
        pass
    return enabled, storepass


def _java_cacerts_supported():
    """(ok, reason). A box that cannot be synced is skipped, never denied: a DENY would
    count against the broker's ENFORCE readiness for something that is not a fault."""
    if os.path.islink(JAVA_CACERTS):
        return False, f'{JAVA_CACERTS} is a symlink (update-ca-trust keeps it in step)'
    if not os.path.isfile(JAVA_CACERTS):
        return False, 'no Java CA keystore on this host'
    try:
        st = os.lstat(JAVA_CACERTS_HOOK)
    except OSError:
        return False, 'ca-certificates-java is not installed'
    # We run this file as root, so it must be one only root could have put there.
    if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or (st.st_mode & 0o022):
        return False, f'{JAVA_CACERTS_HOOK} is not a root-owned regular file — not running it'
    if not _sudoers_safe_binaries('keytool'):
        return False, f'no root-owned keytool in {_SUDOERS_BIN_DIRS}'
    if not _java_cacerts_settings()[0]:
        return False, f'Java keystore updates are turned off in {JAVA_CACERTS_DEFAULTS}'
    return True, ''


def _java_cacerts_drift(keytool, storepass):
    """(stale_aliases, missing_pems, system_root_count), or None if keytool cannot read
    the keystore. Names are compared case-insensitively: JKS lowercases its aliases."""
    try:
        r = subprocess.run([keytool, '-list', '-keystore', JAVA_CACERTS, '-storepass', storepass],
                           capture_output=True, text=True, encoding='utf-8', errors='replace',
                           timeout=120, env=_JAVA_CACERTS_ENV, cwd='/')
    except (OSError, subprocess.TimeoutExpired):
        return None
    if r.returncode != 0:
        return None
    java = {}
    for line in (r.stdout or '').splitlines():
        m = _KEYTOOL_DEBIAN_ALIAS.match(line)
        if m:
            java[m.group(1).lower()] = m.group(1)
    system = {}
    try:
        names = os.listdir(SYSTEM_CERTS_DIR)
    except OSError:
        names = []
    for name in names:
        path = os.path.join(SYSTEM_CERTS_DIR, name)
        # update-ca-certificates' own links only; the hash links and the bundle are not roots
        if not name.endswith('.pem') or not os.path.islink(path):
            continue
        if os.path.realpath(path).startswith(_SYSTEM_CA_SOURCES) and os.path.isfile(path):
            system[name.lower()] = name
    stale = sorted(java[k] for k in java if k not in system)
    missing = sorted(system[k] for k in system if k not in java)
    return stale, missing, len(system)


def _check_java_cacerts_sync(req):
    # Nothing in the request is read, so there is nothing to validate. Whether this box
    # can be synced is decided in _do_java_cacerts_sync and reported as a skip.
    return


def _do_java_cacerts_sync(req):
    ok, why = _java_cacerts_supported()
    if not ok:
        return {'ok': True, 'skipped': why}
    keytool = _sudoers_safe_binaries('keytool')[0]
    storepass = _java_cacerts_settings()[1]
    before = _java_cacerts_drift(keytool, storepass)
    if before is None:
        return {'ok': False, 'error': f'keytool could not read {JAVA_CACERTS}'}
    stale, missing, n_system = before
    if n_system < _JAVA_CACERTS_MIN_SYSTEM_ROOTS:
        return {'ok': False, 'error': f'only {n_system} CA roots in {SYSTEM_CERTS_DIR} — '
                                      'refusing to sync the Java keystore down to that'}
    if not stale and not missing:
        return {'ok': True, 'removed': [], 'added': []}
    try:
        os.makedirs(os.path.dirname(JAVA_CACERTS_BACKUP), exist_ok=True)
        shutil.copy2(JAVA_CACERTS, JAVA_CACERTS_BACKUP)
    except OSError as e:
        return {'ok': False, 'error': f'could not back up {JAVA_CACERTS} (nothing changed): {e}'}
    # The hook's input protocol, as update-ca-certificates writes it: "-<path>" drops alias
    # debian:<basename> (the file need not exist), "+<path>" imports the file under it.
    feed = ''.join(f'-{os.path.join(SYSTEM_CERTS_DIR, a)}\n' for a in stale) + \
        ''.join(f'+{os.path.join(SYSTEM_CERTS_DIR, n)}\n' for n in missing)
    try:
        r = subprocess.run([JAVA_CACERTS_HOOK], input=feed, capture_output=True, text=True,
                           encoding='utf-8', errors='replace', timeout=300,
                           env=_JAVA_CACERTS_ENV, cwd='/')
        hook_rc, hook_out = r.returncode, ((r.stderr or '') + (r.stdout or '')).strip()
    except (OSError, subprocess.TimeoutExpired) as e:
        hook_rc, hook_out = -1, str(e)
    after = _java_cacerts_drift(keytool, storepass)
    if after is None:
        # A keystore Java cannot open breaks every outbound TLS call TAK makes, which is far
        # worse than the stale roots. Put the old one back.
        try:
            shutil.copy2(JAVA_CACERTS_BACKUP, JAVA_CACERTS)
        except OSError as e:
            return {'ok': False, 'error': f'keystore unreadable after the update and the restore '
                                          f'from {JAVA_CACERTS_BACKUP} failed: {e}'}
        return {'ok': False, 'error': 'keystore unreadable after the update — restored the previous '
                                      f'one (hook rc {hook_rc}: {hook_out[-300:]})'}
    left_stale = {a.lower() for a in after[0]}
    left_missing = {n.lower() for n in after[1]}
    return {'ok': hook_rc == 0,
            'removed': [a for a in stale if a.lower() not in left_stale],
            'added': [n for n in missing if n.lower() not in left_missing],
            'still_stale': after[0], 'still_missing': after[1],
            'backup': JAVA_CACERTS_BACKUP,
            **({} if hook_rc == 0 else {'error': f'hook rc {hook_rc}: {hook_out[-300:]}'})}


# ---------------------------------------------------------------------------
# ops #202 — the MediaMTX web editor's certifi drops distrusted roots (fixed-shape op)
# ---------------------------------------------------------------------------
# The MediaMTX module pip-installs requests, which brings certifi: Mozilla's CA list as of
# the install. Every MediaMTX deploy and update runs `pip3 install -U certifi` since
# v10.2.29, but Update Now deploys nothing, so an older install keeps its copy. Measured
# 2026-10-24 on two Ubuntu 22.04 boxes: certifi 2026.02.25 in /usr/local, still carrying
# emSign ECC Root CA - G3, for root's python3 and for the editor's (it runs as takwerx and
# has no copy of its own, so it loads the same one).
#
# The op takes NO arguments and only acts where the web editor is installed. It asks root's
# python3, then the editor user's, which certifi they load, and upgrades a pip-installed
# copy that still holds a distrusted root (matched by public key): root's in /usr/local,
# the user's own in its home with --user. A distro certifi is left alone: Debian and RHEL
# patch theirs to hand out the OS bundle, which the OS updates.
CERTIFI_EDITOR_DIR = '/opt/mediamtx-webeditor'
CERTIFI_EDITOR_USER = 'takwerx'          # mediamtx-webeditor.service User=
CERTIFI_PYTHON = '/usr/bin/python3'      # and its ExecStart interpreter
# ops #2214: on Rocky/RHEL 9 the editor's ExecStart interpreter is python3.12 (system python3 is 3.9). Its
# pip site is a different one, so it gets the same look. Skipped quietly where it is not installed.
CERTIFI_PYTHON_EXTRA = ('/usr/bin/python3.12',)
CERTIFI_ROOT_PIP_PREFIX = '/usr/local/'  # where root's `pip3 install` puts packages
# sha256 of the root's DER SubjectPublicKeyInfo. Add the next distrusted root here.
CERTIFI_DISTRUSTED_SPKI = {
    '8d417db2dd8bf5e3084d1e3f196d583849d81bdd4c00c70b9d39369e96b8c782': 'emSign ECC Root CA - G3',
}
_CERTIFI_ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C.UTF-8',
                'PIP_DISABLE_PIP_VERSION_CHECK': '1', 'PIP_NO_INPUT': '1'}
_CERTIFI_WHERE = 'import certifi, sys; sys.stdout.write(certifi.where())'
_PEM_CERT = re.compile(rb'-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----', re.S)


def _der_tlv(buf, i):
    """(tag, content_start, end) of the DER element at buf[i]."""
    tag, n = buf[i], buf[i + 1]
    j = i + 2
    if n & 0x80:
        k = n & 0x7f
        n = int.from_bytes(buf[j:j + k], 'big')
        j += k
    if j + n > len(buf):
        raise ValueError('truncated DER')
    return tag, j, j + n


def _cert_spki_sha256(der):
    """sha256 of a certificate's DER SubjectPublicKeyInfo — the same bytes `openssl x509
    -pubkey | openssl pkey -pubin -outform DER` gives — or None when it does not parse."""
    try:
        _, i, _ = _der_tlv(der, 0)               # Certificate
        _, i, end = _der_tlv(der, i)             # tbsCertificate
        fields = []
        while i < end and len(fields) < 7:
            tag, _, nxt = _der_tlv(der, i)
            fields.append((tag, i, nxt))
            i = nxt
        if fields and fields[0][0] == 0xA0:      # [0] version
            fields = fields[1:]
        # serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo
        tag, a, b = fields[5]
    except (IndexError, ValueError):
        return None
    return hashlib.sha256(der[a:b]).hexdigest() if tag == 0x30 else None


def _bundle_distrusted(path):
    """Names of the CERTIFI_DISTRUSTED_SPKI roots in a PEM bundle, or None if unreadable."""
    try:
        with open(path, 'rb') as f:
            data = f.read()
    except OSError:
        return None
    found = []
    for m in _PEM_CERT.finditer(data):
        try:
            der = base64.b64decode(b''.join(m.group(1).split()))
        except ValueError:
            continue
        name = CERTIFI_DISTRUSTED_SPKI.get(_cert_spki_sha256(der))
        if name and name not in found:
            found.append(name)
    return found


def _certifi_runner(user, py=None):
    """(argv prefix, python flags, env, home) to run CERTIFI_PYTHON as `user` (None: root),
    or None. Root runs -I: pip's root installs go to /usr/local, never /root/.local. The
    editor user runs -E only, because the service runs without -I and its user site counts.

    ops #2214: Rocky/RHEL's python3.12 adds /usr/local/lib/python3.12/site-packages only
    when the user site is on (measured on Rocky 9, 2026-12-15: -I and -s both drop it), so
    root's -I would never see the certifi that root's pip put there. For those interpreters
    root runs -E -P: no environment, no cwd on the path, and /usr/local stays."""
    if user is None:
        flags = ['-E', '-P'] if py in CERTIFI_PYTHON_EXTRA else ['-I']
        return [], flags, dict(_CERTIFI_ENV, HOME='/root'), None
    try:
        home = pwd.getpwnam(user).pw_dir
    except KeyError:
        return None
    runuser = _sudoers_safe_binaries('runuser')
    if not runuser:
        return None
    return ([runuser[0], '-u', user, '--'], ['-E'],
            dict(_CERTIFI_ENV, HOME=home, USER=user, LOGNAME=user), home)


def _certifi_view(user, py=None):
    """What `user`'s python3 loads: {'where', 'pip', 'distrusted'}; {} for no certifi or a
    distro one; None when it could not be asked."""
    run = _certifi_runner(user, py)
    if run is None:
        return None
    prefix, flags, env, home = run
    try:
        r = subprocess.run(prefix + [py or CERTIFI_PYTHON] + flags + ['-c', _CERTIFI_WHERE],
                           capture_output=True, text=True, encoding='utf-8', errors='replace',
                           timeout=60, env=env, cwd='/')
    except (OSError, subprocess.TimeoutExpired):
        return None
    where = (r.stdout or '').strip() if r.returncode == 0 else ''
    if not where:
        return {}                                 # no certifi for this python
    where = os.path.realpath(where)
    if os.path.basename(os.path.dirname(where)) != 'certifi':
        return {}                                 # distro certifi: the OS bundle
    if user is None:
        pip_copy = where.startswith(CERTIFI_ROOT_PIP_PREFIX)
    else:
        pip_copy = bool(home) and where.startswith(os.path.realpath(home).rstrip('/') + '/')
    return {'where': where, 'pip': pip_copy, 'distrusted': _bundle_distrusted(where) or []}


def _certifi_pip_upgrade(user, py=None):
    """(ok, output tail) of `python3 -m pip install -U certifi` as `user` (None: root)."""
    prefix, flags, env, _home = _certifi_runner(user, py)
    argv = (prefix + [py or CERTIFI_PYTHON] + flags +
            ['-m', 'pip', 'install', '--upgrade', '--only-binary', ':all:',
             '--timeout', '30', '--retries', '2'] + ([] if user is None else ['--user']) +
            ['certifi'])
    out = ''
    # An externally-managed python (Ubuntu 24.04, pip 23+) needs --break-system-packages;
    # Ubuntu 22.04's pip 22.0 does not know the option. Same fallback as the deploy.
    for extra in (['--break-system-packages'], []):
        try:
            r = subprocess.run(argv + extra, capture_output=True, text=True, encoding='utf-8',
                               errors='replace', timeout=240, env=env, cwd='/')
        except (OSError, subprocess.TimeoutExpired) as e:
            return False, str(e)[-300:]
        out = ((r.stdout or '') + (r.stderr or '')).strip()
        if r.returncode == 0:
            return True, out[-300:]
        if 'no such option' not in out:
            break
    return False, out[-300:]


def _check_certifi_upgrade(req):
    # Nothing in the request is read. Whether this box needs it is decided in
    # _do_certifi_upgrade and reported as a skip, never a denial.
    return


def _do_certifi_upgrade(req):
    if not os.path.isdir(CERTIFI_EDITOR_DIR):
        return {'ok': True, 'skipped': 'MediaMTX web editor is not installed'}
    try:
        st = os.stat(CERTIFI_PYTHON)
    except OSError:
        return {'ok': True, 'skipped': f'no {CERTIFI_PYTHON}'}
    # We run it as root, so it must be one only root could have put there.
    if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or (st.st_mode & 0o022):
        return {'ok': True, 'skipped': f'{CERTIFI_PYTHON} is not a root-owned file — not running it'}
    users = [None]
    try:
        pwd.getpwnam(CERTIFI_EDITOR_USER)
        users.append(CERTIFI_EDITOR_USER)
    except KeyError:
        pass
    upgraded, still, errors = [], [], []
    pythons = [CERTIFI_PYTHON]
    for extra in CERTIFI_PYTHON_EXTRA:               # ops #2214: only a root-owned file that is there
        try:
            xst = os.stat(extra)
        except OSError:
            continue
        if stat.S_ISREG(xst.st_mode) and xst.st_uid == 0 and not (xst.st_mode & 0o022):
            pythons.append(extra)
    for py in pythons:
        for user in users:                            # root first: the editor may share its copy
            label = user or 'root'
            before = _certifi_view(user, py)
            if not before or not before['distrusted']:
                continue
            if not before['pip']:
                still.append({'user': label, 'path': before['where'], 'roots': before['distrusted']})
                continue
            ok, out = _certifi_pip_upgrade(user, py)
            after = _certifi_view(user, py) or {}
            left = after.get('distrusted') or []
            if left or after.get('where') is None:
                still.append({'user': label, 'path': after.get('where') or before['where'],
                              'roots': left or before['distrusted']})
                errors.append(f'{label}: ' + (out if not ok else 'certifi still holds ' + ', '.join(left)))
            else:
                upgraded.append({'user': label, 'path': before['where'], 'removed': before['distrusted']})
    return {'ok': not errors, 'upgraded': upgraded, 'still_stale': still,
            **({'error': '; '.join(errors)[-600:]} if errors else {})}


# ── Caddy reload without --force (ops #814) ──────────────────────────────────
# Caddy's admin API is a unix socket that admits root and `caddy` only, so the
# console account cannot run `caddy reload` itself any more. `systemctl reload
# caddy` is the packaged ExecReload, which passes --force and rebuilds every
# server (it closes proxied WebSockets, GH #90). This is the same command without
# --force: Caddy compares the file with what it runs and does nothing when they
# match. Fixed argv, no field from the request, and it runs as `caddy`, the
# account that owns the socket and already reads this file on every reload.
CADDY_RELOAD_FILE = '/etc/caddy/Caddyfile'
CADDY_RELOAD_USER = 'caddy'


# ---------------------------------------------------------------------------
# ops #1872 — vendor RPM signing keys (fixed-shape op `rpm_import_key`)
#
# `dnf install https://…/epel-release-latest-9.noarch.rpm` checks no signature (a package given by URL
# is only checked with --setopt=localpkg_gpgcheck=1, and then only against a key already in the rpm
# database). A non-root console cannot run `rpm --import`, so this op does it: the request carries
# only the NAME of a vendor key; the URL and the expected fingerprint are fixed here. The key is
# downloaded to a private temp file, must be exactly one primary key with that fingerprint (a value may hold
# several, space separated: the current key and the next), and only
# then goes into the rpm database. The console holds the same fingerprints in app.py
# (tests/test_vendor_key_checks_ops1872.py keeps the two tables equal).
VENDOR_RPM_KEYS = {
    'epel-8': ('https://dl.fedoraproject.org/pub/epel/RPM-GPG-KEY-EPEL-8',
               '94E279EB8D8F25B21810ADF121EA45AB2F86D6A1'),
    'epel-9': ('https://dl.fedoraproject.org/pub/epel/RPM-GPG-KEY-EPEL-9',
               'FF8AD1344597106ECE813B918A3872BF3228467C'),
    'epel-10': ('https://dl.fedoraproject.org/pub/epel/RPM-GPG-KEY-EPEL-10',
                '7D8D15CBFC4E62688591FB2633D98517E37ED158'),
    'pgdg-rpm': ('https://download.postgresql.org/pub/repos/yum/keys/PGDG-RPM-GPG-KEY-RHEL',
                 'D4BF08AE67A0B4C7A1DBCCD240BCA2B408B40D20'),
    'pgdg-rpm-aarch64': ('https://download.postgresql.org/pub/repos/yum/keys/PGDG-RPM-GPG-KEY-AARCH64-RHEL',
                         'B031F89FC983E98262906B6E177B343BB9738825'),
}
_RPM_KEY_MAX_BYTES = 65536


def _check_rpm_import_key(req):
    vendor = req.get('vendor')
    if vendor not in VENDOR_RPM_KEYS:
        raise Denied(f'rpm_import_key: unknown vendor key: {str(vendor)[:40]}')


def _rpm_key_primary_fprs(data):
    """Primary-key fingerprints of an armored key (bytes), or None when gpg cannot read it."""
    gpg = shutil.which('gpg')
    if not gpg:
        return None
    home = tempfile.mkdtemp(prefix='rpmkey-gnupg-')
    try:
        os.chmod(home, 0o700)
        r = subprocess.run([gpg, '--batch', '--homedir', home, '--with-colons', '--show-keys'],
                           input=data, capture_output=True, timeout=30)
    except Exception:
        return None
    finally:
        shutil.rmtree(home, ignore_errors=True)
    if r.returncode != 0:
        return None
    out, want = [], False
    for line in r.stdout.decode('utf-8', 'replace').splitlines():
        f = line.split(':')
        if f[0] == 'pub':
            want = True
        elif f[0] == 'fpr' and want and len(f) > 9:
            out.append(f[9].strip().upper())
            want = False
    return out


def _do_rpm_import_key(req):
    vendor = req['vendor']
    url, fpr = VENDOR_RPM_KEYS[vendor]
    rpmkeys = shutil.which('rpmkeys')
    if not rpmkeys:
        return {'ok': False, 'error': 'rpmkeys is not installed'}
    try:
        import urllib.request
        with urllib.request.urlopen(url, timeout=60) as resp:     # https only (fixed table above)
            data = resp.read(_RPM_KEY_MAX_BYTES + 1)
    except Exception as e:
        return {'ok': False, 'error': f'could not download the {vendor} key: {str(e)[:120]}'}
    if not data or len(data) > _RPM_KEY_MAX_BYTES or b'BEGIN PGP PUBLIC KEY BLOCK' not in data:
        return {'ok': False, 'error': f'the {vendor} key download is not a PGP key'}
    fprs = _rpm_key_primary_fprs(data)
    if not (fprs and len(fprs) == 1 and fprs[0] in fpr.split()):     # fpr may hold several (current and next)
        return {'ok': False, 'refused': True, 'fingerprint': ','.join(fprs or []) or 'unreadable',
                'error': (f'the {vendor} signing key changed or could not be read (fingerprint '
                          f'{",".join(fprs or []) or "unreadable"}, expected {" or ".join(fpr.split())}); nothing was imported')}
    fd, path = tempfile.mkstemp(prefix='rpmkey-', suffix='.asc')
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
        r = subprocess.run([rpmkeys, '--import', path], capture_output=True, text=True, timeout=60)
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass
    if r.returncode != 0:
        return {'ok': False, 'error': f'rpmkeys --import failed: {((r.stderr or r.stdout) or "").strip()[:160]}'}
    return {'ok': True, 'vendor': vendor, 'fingerprint': fpr}


def _check_caddy_reload(req):
    if set(req) - {'op', 'timeout'}:
        raise Denied('caddy_reload: takes no fields')


def _do_caddy_reload(req):
    caddy = _sudoers_safe_binaries('caddy')
    runuser = _sudoers_safe_binaries('runuser')
    if not caddy or not runuser:
        return {'ok': False, 'error': 'no root-owned caddy or runuser on this server'}
    try:
        home = pwd.getpwnam(CADDY_RELOAD_USER).pw_dir
    except KeyError:
        return {'ok': False, 'error': 'no caddy account on this server'}
    argv = [runuser[0], '-u', CADDY_RELOAD_USER, '--', caddy[0], 'reload',
            '--config', CADDY_RELOAD_FILE, '--adapter', 'caddyfile']
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=60, cwd='/',
                           env={'PATH': BROKER_TRUSTED_PATH, 'HOME': home,
                                'USER': CADDY_RELOAD_USER, 'LOGNAME': CADDY_RELOAD_USER})
    except subprocess.TimeoutExpired:
        return {'ok': False, 'error': 'caddy reload did not return in 60s'}
    except OSError as e:
        return {'ok': False, 'error': f'caddy reload could not be run: {e}'}
    out = ((r.stdout or '') + (r.stderr or '')).strip()[-600:]
    return {'ok': r.returncode == 0, 'rc': r.returncode,
            **({} if r.returncode == 0 else {'error': out or f'rc={r.returncode}'})}


# ops #2412: the kernel TLS module (`tls`, CVE-2026-145930 "Dirty Wrap") loads by itself on Ubuntu
# 22.04 at the first TLS client call, so it is already loaded when Hardened writes the modprobe
# file, and the file only stops later loads. This op takes it out of the running kernel. FIXED:
# the argv is exactly `modprobe -r tls`. The request carries no module name, no flag, no path and
# no text, so a hacked console cannot unload any other module. modprobe is the root-owned one, run
# with the trusted PATH and a clean environment. It fails (and nothing else happens) when the module
# is in use; the console then asks for a restart.
UNLOAD_TLS_ARGV_TAIL = ('-r', 'tls')


def _check_unload_tls(req):
    if set(req) - {'op'}:
        raise Denied('unload_tls: takes no fields')


def _do_unload_tls(req):
    modprobe = _sudoers_safe_binaries('modprobe')
    if not modprobe:
        return {'ok': False, 'error': 'no root-owned modprobe on this server'}
    argv = [modprobe[0], *UNLOAD_TLS_ARGV_TAIL]
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=30, cwd='/',
                           env={'PATH': BROKER_TRUSTED_PATH, 'LANG': 'C'})
    except subprocess.TimeoutExpired:
        return {'ok': False, 'error': 'modprobe -r tls did not return in 30s'}
    except OSError as e:
        return {'ok': False, 'error': f'modprobe -r tls could not be run: {e}'}
    out = ((r.stdout or '') + (r.stderr or '')).strip()[-300:]
    return {'ok': r.returncode == 0, 'rc': r.returncode,
            **({} if r.returncode == 0 else {'error': out or f'rc={r.returncode}'})}


# ── CloudTAK video port guard (ops #2978) ──
# Docker publishes these ports with its own NAT and FORWARD rules, so closing them in ufw or firewalld
# does nothing. A closed or limited port is held in DOCKER-USER instead
# (https://docs.docker.com/engine/network/packet-filtering-firewalls/). The request names only a port from
# the fixed set, a flag and addresses; this file writes the script and the unit.
VPG_PORTS = ((8189, 'tcp'), (8189, 'udp'), (8190, 'tcp'), (8190, 'udp'),
             (11935, 'tcp'), (18554, 'tcp'), (18554, 'udp'), (18890, 'udp'))
VPG_SCRIPT = '/usr/local/sbin/infratak-video-port-guard'
VPG_UNIT_NAME = 'infratak-video-port-guard.service'
VPG_UNIT = '/etc/systemd/system/' + VPG_UNIT_NAME
VPG_MAX_ADDRESSES = 64


def _vpg_net(value):
    """(family, canonical CIDR) of one address the request carries. The canonical text is what goes in the script."""
    if not isinstance(value, str) or len(value) > 50 or '%' in value:
        raise Denied('video_port_guard: bad address')
    try:
        net = ipaddress.ip_network(value, strict=False)
    except ValueError:
        raise Denied('video_port_guard: bad address')
    return net.version, str(net)


def _vpg_rules(req):
    """{(port, proto): (closed, allow, deny)} for the rules that change something at Docker."""
    if set(req) - {'op', 'rules'}:
        raise Denied('video_port_guard: takes only rules')
    rules = req.get('rules')
    if not isinstance(rules, list) or len(rules) > len(VPG_PORTS):
        raise Denied('video_port_guard: rules must be a list, one entry for each port at most')
    out = {}
    for rule in rules:
        if not isinstance(rule, dict) or set(rule) != {'port', 'proto', 'closed', 'allow', 'deny'}:
            raise Denied('video_port_guard: a rule is port, proto, closed, allow and deny')
        port, proto, closed = rule['port'], rule['proto'], rule['closed']
        if type(port) is not int or (port, proto) not in VPG_PORTS:
            raise Denied('video_port_guard: not a CloudTAK video port')
        if type(closed) is not bool or (port, proto) in out:
            raise Denied('video_port_guard: bad or repeated rule')
        nets = {}
        for key in ('allow', 'deny'):
            if not isinstance(rule[key], list) or len(rule[key]) > VPG_MAX_ADDRESSES:
                raise Denied(f'video_port_guard: {key} must be a list of at most {VPG_MAX_ADDRESSES} addresses')
            nets[key] = sorted({_vpg_net(v) for v in rule[key]})
        out[(port, proto)] = (closed, nets['allow'], nets['deny'])
    return {k: v for k, v in out.items() if v[0] or v[2]}


def _vpg_chain_lines(tool, chain, closed, allow, deny, refuse):
    lines = [f'{tool} -N {chain} 2>/dev/null || {tool} -F {chain} || exit 1']
    lines += [f'{tool} -A {chain} -s {ip} -j DROP || exit 1' for ip in deny]
    if closed:
        lines += [f'{tool} -A {chain} -s {ip} -j RETURN || exit 1' for ip in allow]
        # A br-* that is not Docker's (an operator's LAN bridge) is outside traffic; containers are not.
        lines.append(f'for i in $NOTDOCKER; do {tool} -A {chain} -i "$i" {refuse} || exit 1; done')
        lines.append(f'{tool} -A {chain} -i docker0 -j RETURN || exit 1')
        lines.append(f'{tool} -A {chain} -i br-+ -j RETURN || exit 1')
        lines.append(f'{tool} -A {chain} {refuse} || exit 1')
    return lines


def _vpg_jump(tool, parent, match):
    return f'{tool} -C {parent} {match} 2>/dev/null || {tool} -I {parent} {match} || exit 1'


def _vpg_unjump(tool, parent, match):
    return [f'while {tool} -C {parent} {match} 2>/dev/null; do {tool} -D {parent} {match} || exit 1; done']


def _vpg_drop_chain(tool, chain):
    return [f'{tool} -F {chain} 2>/dev/null', f'{tool} -X {chain} 2>/dev/null']


def _vpg_files(rules):
    """(script, unit). Every port of the fixed set gets its rules, or the removal of them.

    DOCKER-USER matches the port before NAT. `raw` PREROUTING holds the same list, because a firewalld
    reload makes Docker skip DOCKER-USER for about 0.65 s (ops #1422); `--dst-type LOCAL` keeps it to
    packets for this server. IPv6 has no Docker NAT here: docker-proxy takes it through INPUT (ops #672)."""
    v4, raw, v6 = 'iptables -w', 'iptables -w -t raw', 'ip6tables -w'
    lines = ['#!/bin/sh',
             '# Written by infra-TAK (Firewall page). A closed or limited CloudTAK video port stays that way.',
             'command -v iptables >/dev/null 2>&1 || { echo "infratak-video-port-guard: iptables not found" >&2; exit 1; }',
             f'{v4} -N DOCKER-USER 2>/dev/null || true',
             'NOTDOCKER=""',
             'for d in /sys/class/net/br-*; do',
             '  [ -e "$d" ] || continue',
             '  i=${d##*/}',
             '  [ "$i" = br-cloudtak-etl ] && continue',
             "  printf '%s\\n' \"$i\" | grep -Eq '^br-[0-9a-f]{12}$' && continue",
             '  NOTDOCKER="$NOTDOCKER $i"',
             'done',
             'set -f',
             f'RAW=""; {raw} -S PREROUTING >/dev/null 2>&1 && RAW=1',
             f'V6=""; [ -e /proc/net/if_inet6 ] && {v6} -S INPUT >/dev/null 2>&1 && V6=1']
    for port, proto in VPG_PORTS:
        chain = f'INFRATAK-V{port}{proto[0].upper()}'
        flags = ' --tcp-flags SYN,RST,ACK SYN' if proto == 'tcp' else ''
        fwd = f'-p {proto} -m conntrack --ctorigdstport {port} --ctdir ORIGINAL -j {chain}'
        pre = f'-p {proto} --dport {port}{flags} -m addrtype --dst-type LOCAL ! -i lo -j {chain}-RAW'
        inp = f'-p {proto} --dport {port} -j {chain}'
        closed, allow, deny = rules.get((port, proto), (False, [], []))
        allow4, allow6 = ([ip for v, ip in allow if v == fam] for fam in (4, 6))
        deny4, deny6 = ([ip for v, ip in deny if v == fam] for fam in (4, 6))
        if closed or deny4:
            lines += _vpg_chain_lines(v4, chain, closed, allow4, deny4, '-j DROP')
            lines.append(_vpg_jump(v4, 'DOCKER-USER', fwd))
            lines.append('if [ -n "$RAW" ]; then')
            lines += _vpg_chain_lines(raw, f'{chain}-RAW', closed, allow4, deny4, '-j DROP')
            lines.append(_vpg_jump(raw, 'PREROUTING', pre))
            lines.append('fi')
        else:
            lines += _vpg_unjump(v4, 'DOCKER-USER', fwd) + _vpg_drop_chain(v4, chain)
            lines += _vpg_unjump(raw, 'PREROUTING', pre) + _vpg_drop_chain(raw, f'{chain}-RAW')
        if closed or deny6:
            # The kernel takes a TCP reset only on a rule that also matches TCP.
            refuse = '-p tcp -j REJECT --reject-with tcp-reset' if proto == 'tcp' else '-j DROP'
            lines.append('if [ -n "$V6" ]; then')
            body = _vpg_chain_lines(v6, chain, closed, allow6, deny6, refuse)
            lines += [body[0], f'{v6} -A {chain} -i lo -j RETURN || exit 1'] + body[1:]
            lines.append(_vpg_jump(v6, 'INPUT', inp))
            lines.append(f'if {v6} -S DOCKER-USER >/dev/null 2>&1; then')
            lines.append(_vpg_jump(v6, 'DOCKER-USER', fwd))
            lines.append('fi')
            lines.append('fi')
        else:
            lines += _vpg_unjump(v6, 'INPUT', inp) + _vpg_unjump(v6, 'DOCKER-USER', fwd) + _vpg_drop_chain(v6, chain)
    lines.append('exit 0')
    unit = ('[Unit]\n'
            'Description=infra-TAK video port guard: closed or limited CloudTAK video ports stay that way\n'
            'After=ufw.service firewalld.service netfilter-persistent.service\n'
            'Before=docker.service\n'
            'PartOf=docker.service\n\n'
            '[Service]\n'
            'Type=oneshot\n'
            'RemainAfterExit=yes\n'
            f'ExecStart={VPG_SCRIPT}\n\n'
            '[Install]\n'
            'WantedBy=docker.service multi-user.target\n')
    return '\n'.join(lines) + '\n', unit


def _check_video_port_guard(req):
    _vpg_rules(req)


def _do_video_port_guard(req):
    rules = _vpg_rules(req)
    if not rules and not (os.path.lexists(VPG_SCRIPT) or os.path.lexists(VPG_UNIT)):
        return {'ok': True, 'active': []}       # nothing is limited, and nothing was: leave the server alone
    if rules:
        if not shutil.which('iptables', path=BROKER_TRUSTED_PATH):
            return {'ok': False, 'error': 'the iptables command is missing on this server'}
        fb, _ = _wsrv_docker(['info', '--format', '{{.FirewallBackend.Driver}}'], 30)
        if fb is not None and fb.returncode == 0 and (fb.stdout or '').strip().lower().startswith('nft'):
            return {'ok': False, 'error': 'Docker on this server uses the nftables firewall, which this guard does not cover'}
    script, unit = _vpg_files(rules)
    try:
        _wsrv_atomic_root_file(VPG_SCRIPT, script, 0o750)
        _wsrv_atomic_root_file(VPG_UNIT, unit, 0o644)
    except OSError as e:
        return {'ok': False, 'error': f'could not write the guard: {e}'[:300]}
    _wazuh_run(['systemctl', 'daemon-reload'], 60)
    for verb in (('enable', 'restart') if rules else ('restart',)):
        r, err = _wazuh_run(['systemctl', verb, VPG_UNIT_NAME], 120)
        if r is None or r.returncode != 0:
            return {'ok': False, 'error': (err or (r.stderr or '').strip() or f'systemctl {verb} failed')[-300:]}
    if not rules:
        _wazuh_run(['systemctl', 'disable', VPG_UNIT_NAME], 60)
        for path in (VPG_SCRIPT, VPG_UNIT):
            try:
                os.unlink(path)
            except OSError:
                pass
        _wazuh_run(['systemctl', 'daemon-reload'], 60)
    return {'ok': True, 'active': [f'{p}/{pr}' for p, pr in sorted(rules)]}


# ── Wazuh agent (ops #1421; Security review ops #1422, conditions C1 to C12) ──
# ONE op, fixed actions, no generic exec. The console never sends config text: this
# file builds ossec.conf from a fixed template and validated fields, so a hacked
# console cannot turn active response, remote commands or remote config back on, and
# `verify` reads the files back and says whether the lock-down is still intact.
#   install        a pinned, SHA-256-checked package file (never a repo, never a name)
#   configure      the five files below, at exact paths, nothing else
#   service        start/stop/restart/enable/disable on the unit `wazuh-agent` only;
#                  start, restart and enable are refused while the lock-down is not intact
#   verify         lock-down problems, enrolled yes/no, last log lines (capped)
#   drop_password  delete the enrollment password file
#   lock           set /var/ossec/etc root:wazuh 750 once the agent holds a key (770 only while it has none)
#   uninstall      purge (Debian) or remove + rm /var/ossec (RPM), drop-in, SELinux module
WAZUH_VERSION = '4.14.12'
WAZUH_HOME = '/var/ossec'
WAZUH_ETC = WAZUH_HOME + '/etc'
WAZUH_OSSEC_CONF = WAZUH_ETC + '/ossec.conf'
WAZUH_LOCAL_OPTS = WAZUH_ETC + '/local_internal_options.conf'
WAZUH_CA_PEM = WAZUH_ETC + '/infratak-server-ca.pem'
WAZUH_PASS = WAZUH_ETC + '/authd.pass'
WAZUH_KEYS = WAZUH_ETC + '/client.keys'
WAZUH_MARK = WAZUH_ETC + '/.infratak-managed'
WAZUH_LOG = WAZUH_HOME + '/logs/ossec.log'
WAZUH_DROPIN_DIR = '/etc/systemd/system/wazuh-agent.service.d'
WAZUH_DROPIN = WAZUH_DROPIN_DIR + '/infratak.conf'
WAZUH_UNIT = 'wazuh-agent'
WAZUH_GROUP = 'wazuh'
# C1: the four files Security hashed (Nov 27, 2026; moved to 4.14.12 Dec 28, 2026, ops #2812: each
# SHA-256 equals the signed apt InRelease / yum repomd entry). Anything else named wazuh* is refused.
WAZUH_PKG_PINS = {
    'wazuh-agent_4.14.12-1_amd64.deb':
        '10400dd31d93939bf2720bf4d93db5818d067b23dc6cbe90d936b414ab020f6b',
    'wazuh-agent_4.14.12-1_arm64.deb':
        '6e535f6885faa6aea5f28e3d4d92c288b449ffdde49c379e94dfaecd829534b5',
    'wazuh-agent-4.14.12-1.x86_64.rpm':
        'e88574965576621ea5040526090f4d54a8f62d67dcbc6ec19097363787777f30',
    'wazuh-agent-4.14.12-1.aarch64.rpm':
        'f28c45071c251a034c0bd6e673b6942799d312b550986a402f11cfeabc9b6597',
}
# C7: the only log sources that can be ticked. Key -> (log_format, {family: exact file}).
WAZUH_SOURCES = {
    'ssh_auth': ('syslog', {'debian': '/var/log/auth.log', 'rhel': '/var/log/secure'}),
    'fail2ban': ('syslog', {'*': '/var/log/fail2ban.log'}),
    'caddy_access': ('json', {'*': '/var/log/caddy/takportal-access.log'}),
    'takserver_api': ('syslog', {'*': '/opt/tak/logs/takserver-api.log'}),
    'takserver_messaging': ('syslog', {'*': '/opt/tak/logs/takserver-messaging.log'}),
    'broker_audit': ('syslog', {'*': '/var/log/takwerx-broker/audit.log'}),
}
# C5: written whole, never merged. These four lines are the lock-down.
WAZUH_LOCAL_OPTS_TEXT = (
    '# local_internal_options.conf - written by infra-TAK. Do not edit: it is rewritten.\n'
    'agent.remote_conf=0\n'
    'logcollector.remote_commands=0\n'
    'wazuh_command.remote_commands=0\n'
    'sca.remote_commands=0\n')
# C9: resource keys only. Fleet constants (CLAUDE.md: no per-customer tiers).
WAZUH_DROPIN_KEYS = (
    ('MemoryMax', '256M'), ('CPUQuota', '50%'), ('TasksMax', '256'),
    ('OOMScoreAdjust', '500'), ('Nice', '10'), ('CPUWeight', '20'))
WAZUH_DROPIN_TEXT = ('# Written by infra-TAK. Resource limits only: the kernel stops the agent '
                     'before TAK Server.\n[Service]\n'
                     + ''.join(f'{k}={v}\n' for k, v in WAZUH_DROPIN_KEYS))
# FIM must not alert on files infra-TAK itself rewrites (C5).
WAZUH_FIM_IGNORES = ('/etc/caddy/Caddyfile', '/etc/fail2ban/jail.d', '/etc/fail2ban/action.d',
                     '/etc/ufw/user.rules', '/etc/ufw/user6.rules', '/etc/postfix/generic',
                     '/etc/postfix/generic.db', '/etc/resolv.conf')
_WAZUH_ACTIONS = {
    'install': ({'file'}, {'upgrade'}),
    'configure': ({'server', 'agent_name', 'sources'}, {'ca_pem', 'password'}),
    'service': ({'verb'}, set()),
    'verify': (set(), set()),
    'drop_password': (set(), set()),
    'lock': (set(), set()),
    'uninstall': (set(), set()),
}
_WAZUH_VERBS = ('start', 'stop', 'restart', 'enable', 'disable')
_WAZUH_NAME_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{1,62}$')
_WAZUH_DNS_RE = re.compile(
    r'^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$')
_WAZUH_PW_RE = re.compile(r'^[\x21-\x7e]([\x20-\x7e]{0,126}[\x21-\x7e])?$')
_WAZUH_PEM_RE = re.compile(r'-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END CERTIFICATE-----')
_WAZUH_OPTS_REQUIRED = ('agent.remote_conf', 'logcollector.remote_commands',
                        'wazuh_command.remote_commands', 'sca.remote_commands')


def _wazuh_family():
    if shutil.which('apt-get', path=BROKER_TRUSTED_PATH) and shutil.which('dpkg', path=BROKER_TRUSTED_PATH):
        return 'debian'
    if shutil.which('dnf', path=BROKER_TRUSTED_PATH) or shutil.which('yum', path=BROKER_TRUSTED_PATH):
        return 'rhel'
    return ''


def _wazuh_arch():
    m = os.uname().machine
    return {'x86_64': 'amd64', 'amd64': 'amd64', 'aarch64': 'arm64', 'arm64': 'arm64'}.get(m, '')


def _wazuh_pkg_name_for(family, arch):
    """The one pinned file name for this box, or ''."""
    for name in WAZUH_PKG_PINS:
        if family == 'debian' and name.endswith(f'_{arch}.deb'):
            return name
        if family == 'rhel' and name.endswith('.rpm') and name.endswith(
                {'amd64': '.x86_64.rpm', 'arm64': '.aarch64.rpm'}.get(arch, '.none')):
            return name
    return ''


def _verify_wazuh_pkg(path, name):
    """C1: SHA-256 of the staged copy must equal the pinned constant for this exact name."""
    want = WAZUH_PKG_PINS.get(name)
    if not want:
        _pkg_refuse(name, f'it is not one of the pinned Wazuh agent {WAZUH_VERSION} files. '
                          f'infra-TAK installs only those exact files, never a Wazuh repository.')
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    if h.hexdigest() != want:
        _pkg_refuse(name, 'its SHA-256 does not match the pinned value (damaged, or changed '
                          'after Wazuh published it). Download it again, then try again.')


def _wazuh_valid_server(v):
    if not isinstance(v, str) or not v or len(v) > 253:
        return False
    try:
        ip = ipaddress.ip_address(v)
        return not (ip.is_unspecified or ip.is_multicast)
    except ValueError:
        pass
    return bool(_WAZUH_DNS_RE.fullmatch(v)) and not v.replace('.', '').isdigit()


def _wazuh_xml(v):
    return (str(v).replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
            .replace('"', '&quot;').replace("'", '&apos;'))


def _wazuh_source_path(key, family):
    fmt, paths = WAZUH_SOURCES[key]
    return fmt, paths.get(family) or paths.get('*')


def _wazuh_render_ossec(server, agent_name, sources, family):
    """The whole ossec.conf. Fixed template; only server, agent_name and the ticked
    sources vary, and each is validated before it gets here."""
    s, n = _wazuh_xml(server), _wazuh_xml(agent_name)
    out = [
        '<!-- Written by infra-TAK. Rewritten on every install, Update Now and console start: '
        'edits are lost. -->',
        '<ossec_config>',
        '  <client>',
        '    <server>',
        f'      <address>{s}</address>',
        '      <port>1514</port>',
        '      <protocol>tcp</protocol>',
        '    </server>',
        '    <enrollment>',
        '      <enabled>yes</enabled>',
        f'      <manager_address>{s}</manager_address>',
        '      <port>1515</port>',
        f'      <agent_name>{n}</agent_name>',
        f'      <server_ca_path>{WAZUH_CA_PEM}</server_ca_path>',
        f'      <authorization_pass_path>{WAZUH_PASS}</authorization_pass_path>',
        '    </enrollment>',
        '    <notify_time>20</notify_time>',
        '    <time-reconnect>60</time-reconnect>',
        '    <auto_restart>yes</auto_restart>',
        '    <crypto_method>aes</crypto_method>',
        '  </client>',
        '  <client_buffer>',
        '    <disabled>no</disabled>',
        '    <queue_size>5000</queue_size>',
        '    <events_per_second>500</events_per_second>',
        '  </client_buffer>',
        '  <rootcheck>',
        '    <disabled>yes</disabled>',
        '  </rootcheck>',
        '  <wodle name="cis-cat">',
        '    <disabled>yes</disabled>',
        '  </wodle>',
        '  <wodle name="osquery">',
        '    <disabled>yes</disabled>',
        '  </wodle>',
        '  <wodle name="syscollector">',
        '    <disabled>no</disabled>',
        '    <interval>1h</interval>',
        '    <scan_on_start>yes</scan_on_start>',
        '    <hardware>yes</hardware>',
        '    <os>yes</os>',
        '    <network>yes</network>',
        '    <packages>yes</packages>',
        '    <ports all="yes">yes</ports>',
        '    <processes>no</processes>',
        '    <users>no</users>',
        '    <groups>no</groups>',
        '    <services>no</services>',
        '    <browser_extensions>no</browser_extensions>',
        '    <synchronization>',
        '      <max_eps>10</max_eps>',
        '    </synchronization>',
        '  </wodle>',
        '  <sca>',
        '    <enabled>no</enabled>',
        '  </sca>',
        '  <syscheck>',
        '    <disabled>no</disabled>',
        '    <frequency>43200</frequency>',
        '    <scan_on_start>yes</scan_on_start>',
        '    <directories>/etc,/usr/bin,/usr/sbin</directories>',
        '    <directories>/bin,/sbin,/boot</directories>',
    ]
    for p in ('/etc/mtab', '/etc/hosts.deny', '/etc/mail/statistics', '/etc/random-seed',
              '/etc/random.seed', '/etc/adjtime', '/etc/httpd/logs', '/etc/utmpx', '/etc/wtmpx',
              '/etc/cups/certs', '/etc/dumpdates', '/etc/svc/volatile') + WAZUH_FIM_IGNORES:
        out.append(f'    <ignore>{p}</ignore>')
    out += [
        '    <ignore type="sregex">.log$|.swp$</ignore>',
        '    <nodiff type="sregex">^/etc/ssl/private/|^/etc/pki/tls/private/</nodiff>',
        '    <nodiff>/etc/shadow</nodiff>',
        '    <nodiff>/etc/shadow-</nodiff>',
        '    <nodiff>/etc/gshadow</nodiff>',
        '    <nodiff>/etc/gshadow-</nodiff>',
        '    <skip_nfs>yes</skip_nfs>',
        '    <skip_dev>yes</skip_dev>',
        '    <skip_proc>yes</skip_proc>',
        '    <skip_sys>yes</skip_sys>',
        '    <process_priority>10</process_priority>',
        '    <max_eps>50</max_eps>',
        '    <synchronization>',
        '      <enabled>yes</enabled>',
        '      <interval>5m</interval>',
        '      <max_eps>10</max_eps>',
        '    </synchronization>',
        '  </syscheck>',
    ]
    for key in sources:
        fmt, path = _wazuh_source_path(key, family)
        out += ['  <localfile>', f'    <log_format>{fmt}</log_format>',
                f'    <location>{path}</location>', '  </localfile>']
    out += [
        '  <active-response>',
        '    <disabled>yes</disabled>',
        '    <ca_store>etc/wpk_root.pem</ca_store>',
        '    <ca_verification>yes</ca_verification>',
        '  </active-response>',
        '  <logging>',
        '    <log_format>plain</log_format>',
        '  </logging>',
        '</ossec_config>',
        '']
    return '\n'.join(out)


def _wazuh_conf_problems(ossec_text, opts_text, dropin_text=None):
    """C3/C5/C6: every way ossec.conf, local_internal_options.conf and the unit drop-in can be
    out of the lock-down. [] = intact. Works on text, so it judges a hostile file the same
    way it judges ours."""
    import xml.etree.ElementTree as ET
    p = []
    try:
        root = ET.fromstring(ossec_text)
    except ET.ParseError:
        return ['ossec.conf is not the single-block file infra-TAK writes (it does not parse)']
    if root.tag != 'ossec_config':
        return ['ossec.conf has no ossec_config root']
    allowed_top = {'client', 'client_buffer', 'rootcheck', 'wodle', 'sca', 'syscheck',
                   'localfile', 'active-response', 'logging'}
    for el in root:
        if el.tag not in allowed_top:
            p.append(f'<{el.tag}> is not allowed')
    ars = root.findall('active-response')
    if not ars or any((a.findtext('disabled') or '').strip().lower() != 'yes' for a in ars):
        p.append('active response is not disabled')
    if any((a.findtext('ca_verification') or '').strip().lower() != 'yes' for a in ars):
        p.append('active-response ca_verification is not yes')
    rcs = root.findall('rootcheck')
    if not rcs or any((r.findtext('disabled') or '').strip().lower() != 'yes' for r in rcs):
        p.append('rootcheck is not disabled')
    scas = root.findall('sca')
    if any((s.findtext('enabled') or '').strip().lower() != 'no' for s in scas):
        p.append('sca is not disabled')
    for w in root.findall('wodle'):
        name = w.get('name')
        if name in ('cis-cat', 'osquery'):
            if (w.findtext('disabled') or '').strip().lower() != 'yes':
                p.append(f'wodle {name} is not disabled')
        elif name == 'syscollector':
            for k in ('processes', 'users', 'groups', 'services', 'browser_extensions'):
                if (w.findtext(k) or '').strip().lower() != 'no':
                    p.append(f'syscollector {k} is not off')
        else:
            p.append(f'wodle {name!r} is not allowed')
    paths = set()
    for key in WAZUH_SOURCES:
        for fam in ('debian', 'rhel'):
            paths.add(_wazuh_source_path(key, fam)[1])
    for lf in root.findall('localfile'):
        fmt = (lf.findtext('log_format') or '').strip()
        loc = (lf.findtext('location') or '').strip()
        if lf.find('command') is not None or lf.find('alias') is not None or lf.find('frequency') is not None \
                or fmt not in ('syslog', 'json'):
            p.append(f'localfile {loc or fmt!r} runs a command or has a format that is not allowed')
        elif loc not in paths:
            p.append(f'localfile {loc!r} is not one of the log sources infra-TAK offers')
    for sc in root.findall('syscheck'):
        for d in sc.iter('directories'):
            for att in ('report_changes', 'whodata'):
                if (d.get(att) or '').lower() == 'yes':
                    p.append(f'syscheck {att} is on')
        if sc.find('audit') is not None:
            p.append('syscheck audit is on')
    cl = root.findall('client')
    if len(cl) != 1 or len(cl[0].findall('server')) != 1:
        p.append('there must be exactly one server')
    else:
        proto = (cl[0].find('server').findtext('protocol') or 'tcp').strip().lower()
        if proto != 'tcp':
            p.append('server protocol is not tcp')
        enr = cl[0].find('enrollment')
        if enr is None or (enr.findtext('server_ca_path') or '').strip() != WAZUH_CA_PEM:
            p.append('server certificate check (server_ca_path) is not set')
    opts = {}
    for ln in (opts_text or '').splitlines():
        ln = ln.strip()
        if ln and not ln.startswith('#') and '=' in ln:
            k, v = ln.split('=', 1)
            opts[k.strip()] = v.strip()
    for k in _WAZUH_OPTS_REQUIRED:
        if opts.get(k) != '0':
            p.append(f'{k} is not 0')
    for k, v in opts.items():
        if k not in _WAZUH_OPTS_REQUIRED and ('remote_commands' in k or 'remote_conf' in k) and v != '0':
            p.append(f'{k} is not 0')
    if dropin_text is not None:
        want = dict(WAZUH_DROPIN_KEYS)
        got, section_ok = {}, True
        for ln in dropin_text.splitlines():
            ln = ln.strip()
            if not ln or ln.startswith('#'):
                continue
            if ln.startswith('['):
                section_ok = section_ok and ln == '[Service]'
            elif '=' in ln:
                k, v = ln.split('=', 1)
                got[k.strip()] = v.strip()
        if not section_ok or got != want:
            p.append('systemd drop-in is not the resource-limit file infra-TAK writes')
    return p


def _wazuh_read(path, limit=1 << 20):
    try:
        return _read_small_nofollow(path, limit).decode('utf-8', 'replace')
    except OSError:
        return None


def _wazuh_root_dir(path):
    """A real (not symlinked), root-owned directory."""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISDIR(st.st_mode) and st.st_uid == 0


def _wazuh_home_ok():
    """/var/ossec must be a real, root-owned directory nobody else can write to, and
    /var/ossec/etc a real directory owned by root or by the `wazuh` account. The 4.14.11
    package makes etc `wazuh:wazuh 770` (read on a real box, ops #1421), so "root-owned"
    would refuse every install. Root only writes below /var/ossec through mkstemp + rename,
    which never follows a link, and `wazuh` cannot replace /var/ossec/etc itself (it has
    no write access to /var/ossec)."""
    try:
        home, etc = os.lstat(WAZUH_HOME), os.lstat(WAZUH_ETC)
    except OSError:
        return False
    try:
        wazuh_uid = pwd.getpwnam(WAZUH_GROUP).pw_uid
    except KeyError:
        wazuh_uid = 0
    return (stat.S_ISDIR(home.st_mode) and home.st_uid == 0 and not (home.st_mode & 0o022)
            and stat.S_ISDIR(etc.st_mode) and etc.st_uid in (0, wazuh_uid))


def _wazuh_keys_size():
    """Bytes in client.keys (0 when it is empty, missing or not a plain file)."""
    try:
        st = os.lstat(WAZUH_KEYS)
    except OSError:
        return 0
    return st.st_size if stat.S_ISREG(st.st_mode) else 0


def _wazuh_etc_unlocked():
    """Why /var/ossec/etc can still be changed by the agent's own account, or '' when it is fine.
    The package makes it `wazuh:wazuh 770` (read on a real box, ops #1421). The network-facing
    `wazuh-agentd` runs as `wazuh`, so it could swap ossec.conf, local_internal_options.conf or
    wpk_root.pem there and the root daemons would read the swap at the next start (Security,
    ops #1422). So once the agent holds a key the folder must be `root:wazuh 750`.
    While client.keys is EMPTY the folder is root:wazuh 770 on purpose: enrollment is the one thing
    agentd needs to write there (it creates client.keys.XXXXXX and renames it; plain 750 gave
    EACCES and no key on Ubuntu, Rocky and ARM, Nov 28, ops #1421)."""
    try:
        st = os.lstat(WAZUH_ETC)
    except OSError:
        return 'the agent configuration folder (/var/ossec/etc) is missing'
    if not stat.S_ISDIR(st.st_mode):
        return 'the agent configuration folder (/var/ossec/etc) is not a real folder'
    if st.st_mode & 0o002:
        return 'everyone can change the agent configuration folder (/var/ossec/etc)'
    if _wazuh_keys_size() > 0 and (st.st_uid != 0 or (st.st_mode & 0o022)):
        return ('the agent account can change its own configuration folder '
                '(/var/ossec/etc is not root:wazuh 750 although the agent is enrolled)')
    return ''


def _wazuh_lock_etc():
    """Set /var/ossec/etc by the enrollment state and keep client.keys an existing file the agent
    can write (wazuh:wazuh 660):
      client.keys has content  -> root:wazuh 750   (the agent is enrolled: nothing to write there)
      client.keys is empty     -> root:wazuh 770   (the enrollment window: agentd writes a temp file)
    Called on install, upgrade, every configure and after every enrollment, so the open state
    lasts only from the start of an enrollment until the key is stored. Works through a directory
    file descriptor opened with O_NOFOLLOW, so a link is never followed. Raises OSError."""
    gid = grp.getgrnam(WAZUH_GROUP).gr_gid
    try:
        uid = pwd.getpwnam(WAZUH_GROUP).pw_uid
    except KeyError:
        uid = 0
    dfd = os.open(WAZUH_ETC, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(dfd)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid not in (0, uid):
            raise OSError(f'{WAZUH_ETC} is not a directory root or the agent account owns')
        try:
            kfd = os.open('client.keys', os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dfd)
        except FileNotFoundError:
            kfd = os.open('client.keys', os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                          | os.O_NONBLOCK | os.O_CLOEXEC, 0o660, dir_fd=dfd)
        try:
            kst = os.fstat(kfd)
            if not stat.S_ISREG(kst.st_mode):
                raise OSError('client.keys is not a plain file')
            os.fchown(kfd, uid, gid)
            os.fchmod(kfd, 0o660)
            enrolled = kst.st_size > 0
        finally:
            os.close(kfd)
        os.fchown(dfd, 0, gid)
        os.fchmod(dfd, 0o750 if enrolled else 0o770)
    finally:
        os.close(dfd)


def _wazuh_close_etc():
    """Set /var/ossec/etc to root:wazuh 750 whether or not the agent holds a key. Used when an
    enrollment ended with no key: nothing is enrolling, so the folder must not stay open
    (Security condition, ops #1422, Sat Nov 28, 2:07 PM PT). Same fd-based, no-link walk as
    _wazuh_lock_etc. Raises OSError."""
    gid = grp.getgrnam(WAZUH_GROUP).gr_gid
    try:
        uid = pwd.getpwnam(WAZUH_GROUP).pw_uid
    except KeyError:
        uid = 0
    dfd = os.open(WAZUH_ETC, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(dfd)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid not in (0, uid):
            raise OSError(f'{WAZUH_ETC} is not a directory root or the agent account owns')
        os.fchown(dfd, 0, gid)
        os.fchmod(dfd, 0o750)
    finally:
        os.close(dfd)


def _wazuh_write(path, data, mode):
    """Atomic write of one of OUR exact paths, root:wazuh `mode`. Never follows a symlink."""
    if path not in (WAZUH_OSSEC_CONF, WAZUH_LOCAL_OPTS, WAZUH_CA_PEM, WAZUH_PASS, WAZUH_MARK):
        raise Denied(f'wazuh_agent: {path} is not a file this op writes')
    if not _wazuh_home_ok():
        raise Denied('wazuh_agent: /var/ossec is missing or not a root-owned directory')
    gid = grp.getgrnam(WAZUH_GROUP).gr_gid
    d = os.path.dirname(path)
    fd, tmp = tempfile.mkstemp(dir=d, prefix='.infratak-')
    try:
        with os.fdopen(fd, 'wb') as f:
            os.fchown(f.fileno(), 0, gid)
            os.fchmod(f.fileno(), mode)
            f.write(data if isinstance(data, bytes) else data.encode())
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        tmp = None
    finally:
        if tmp:
            try:
                os.unlink(tmp)
            except OSError:
                pass


def _wazuh_clean_pem(pem):
    """One certificate, not expired, rebuilt from its base64 body. Returns (pem_text, why)."""
    if not isinstance(pem, str) or not pem.strip() or len(pem) > 16384:
        return None, 'the server certificate is empty or larger than 16 KB'
    blocks = _WAZUH_PEM_RE.findall(pem)
    if len(blocks) != 1 or pem.count('BEGIN') != 1:
        return None, 'the file must hold exactly one certificate'
    body = ''.join(blocks[0].split())
    if not re.fullmatch(r'[A-Za-z0-9+/]+={0,2}', body):
        return None, 'the certificate is not valid PEM'
    clean = '-----BEGIN CERTIFICATE-----\n' + '\n'.join(
        body[i:i + 64] for i in range(0, len(body), 64)) + '\n-----END CERTIFICATE-----\n'
    openssl = shutil.which('openssl', path=BROKER_TRUSTED_PATH)
    if not openssl:
        return None, 'openssl is not installed, so the certificate cannot be checked'
    r = subprocess.run([openssl, 'x509', '-noout', '-checkend', '0'], input=clean.encode(),
                       capture_output=True, timeout=30, cwd='/', env={'PATH': BROKER_TRUSTED_PATH, 'LC_ALL': 'C'})
    if r.returncode != 0:
        out = (r.stdout + r.stderr).decode('utf-8', 'replace')
        return None, ('the certificate has expired' if 'will expire' in out
                      else 'the certificate does not parse')
    return clean, ''


def _check_wazuh_agent(req):
    action = req.get('action')
    if action not in _WAZUH_ACTIONS:
        raise Denied(f'wazuh_agent: unknown action {str(action)[:40]!r}')
    need, opt = _WAZUH_ACTIONS[action]
    got = set(req) - {'op', 'action', 'timeout'}
    if got - need - opt:
        raise Denied(f'wazuh_agent {action}: fields not allowed: {sorted(got - need - opt)}')
    if need - got:
        raise Denied(f'wazuh_agent {action}: missing fields: {sorted(need - got)}')
    if action == 'install':
        f = req.get('file')
        if not (isinstance(f, str) and f.startswith('/') and os.path.basename(f) in WAZUH_PKG_PINS):
            raise Denied('wazuh_agent install: file must be an absolute path to one of the pinned '
                         f'Wazuh agent {WAZUH_VERSION} package files')
        if 'upgrade' in req and not isinstance(req['upgrade'], bool):
            raise Denied('wazuh_agent install: upgrade must be true or false')
    elif action == 'configure':
        if not _wazuh_valid_server(req.get('server')):
            raise Denied('wazuh_agent configure: the server must be a host name or IP address')
        if not (isinstance(req.get('agent_name'), str) and _WAZUH_NAME_RE.fullmatch(req['agent_name'])):
            raise Denied('wazuh_agent configure: agent_name may use letters, digits, . _ - '
                         '(2 to 63 characters)')
        src = req.get('sources')
        if not (isinstance(src, list) and len(src) <= len(WAZUH_SOURCES)
                and all(isinstance(k, str) and k in WAZUH_SOURCES for k in src)
                and len(set(src)) == len(src)):
            raise Denied('wazuh_agent configure: sources must be a list of offered log sources')
        if 'password' in req and not (isinstance(req['password'], str)
                                      and _WAZUH_PW_RE.fullmatch(req['password'])):
            raise Denied('wazuh_agent configure: the password must be 1 to 128 printable '
                         'characters on one line')
        if 'ca_pem' in req:
            _clean, why = _wazuh_clean_pem(req['ca_pem'])
            if why:
                raise Denied(f'wazuh_agent configure: {why}')
    elif action == 'service':
        if req.get('verb') not in _WAZUH_VERBS:
            raise Denied(f'wazuh_agent service: verb must be one of {", ".join(_WAZUH_VERBS)}')


def _wazuh_run(argv, timeout=120):
    exe = shutil.which(os.path.basename(argv[0]), path=BROKER_TRUSTED_PATH)
    if not exe:
        return None, f'{argv[0]} not found'
    env = {'PATH': BROKER_TRUSTED_PATH, 'LC_ALL': 'C'}
    try:
        r = subprocess.run([exe] + list(argv[1:]), capture_output=True, text=True, timeout=timeout,
                           cwd='/', env=env)
    except subprocess.TimeoutExpired:
        return None, f'{argv[0]} did not finish in {timeout}s'
    except OSError as e:
        return None, f'{argv[0]} could not run: {e}'
    return r, ''


def _wazuh_pkg_installed(family):
    """True when the wazuh-agent package is installed."""
    if family == 'debian':
        r, _ = _wazuh_run(['dpkg-query', '-W', '-f', '${db:Status-Abbrev}', 'wazuh-agent'])
        return bool(r and r.returncode == 0 and r.stdout[:2] in ('ii', 'hi'))
    r, _ = _wazuh_run(['rpm', '-q', 'wazuh-agent'])
    return bool(r and r.returncode == 0)


def _wazuh_existing_wazuh(family):
    """Why a fresh install must refuse: something Wazuh is already on this box."""
    if os.path.lexists(WAZUH_HOME):
        return f'{WAZUH_HOME} already exists. It may be an agent someone installed by hand, so infra-TAK leaves it alone.'
    if family == 'debian':
        r, _ = _wazuh_run(['dpkg-query', '-W', '-f', '${Package} ${db:Status-Abbrev}\n', 'wazuh*'])
        lines = [ln for ln in ((r.stdout if r else '') or '').splitlines() if ln.strip()]
        if any(ln.rstrip()[-3:].strip() != 'un' for ln in lines):
            return 'a Wazuh package is already installed or has left files on this server'
    else:
        r, _ = _wazuh_run(['rpm', '-qa', 'wazuh*'])
        if r and r.stdout.strip():
            return 'a Wazuh package is already installed on this server'
    return ''


_WAZUH_UP_RE = re.compile(r'Connected to the server')
_WAZUH_DOWN_RE = re.compile(r'Unable to connect to any server|Lost connection|Server unavailable')


def _wazuh_read_log(path, window=65536):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return ''
    try:
        size = os.fstat(fd).st_size
        os.lseek(fd, max(0, size - window), os.SEEK_SET)
        return os.read(fd, window).decode('utf-8', 'replace')
    finally:
        os.close(fd)


def _wazuh_connected(text):
    """True when the newest 'Connected to the server' is newer than the newest loss. Read from a
    64 KB window, not the 40-line tail: the file-scan start-up writes hundreds of lines after it
    (found on the first update test, Nov 27: the card said not connected while the server saw the agent)."""
    up = max((m.start() for m in _WAZUH_UP_RE.finditer(text)), default=-1)
    down = max((m.start() for m in _WAZUH_DOWN_RE.finditer(text)), default=-1)
    return up > down


def _wazuh_tail(path, lines=40, cap=4096):
    return '\n'.join(_wazuh_read_log(path).splitlines()[-lines:])[-cap:]


def _wazuh_state():
    keys = 0
    try:
        keys = os.lstat(WAZUH_KEYS).st_size
    except OSError:
        pass
    ossec = _wazuh_read(WAZUH_OSSEC_CONF)
    problems = (['ossec.conf is missing'] if ossec is None else
                _wazuh_conf_problems(ossec, _wazuh_read(WAZUH_LOCAL_OPTS) or '',
                                     _wazuh_read(WAZUH_DROPIN)))
    if ossec is not None and _wazuh_read(WAZUH_DROPIN) is None:
        problems.append('systemd drop-in is missing')
    if ossec is not None and _wazuh_read(WAZUH_CA_PEM) is None:
        problems.append('server certificate file is missing')
    if ossec is not None:
        why = _wazuh_etc_unlocked()
        if why:
            problems.append(why)
    return {'enrolled': keys > 0, 'problems': problems,
            'password_file': os.path.lexists(WAZUH_PASS), 'managed': os.path.lexists(WAZUH_MARK)}


def _do_wazuh_agent(req):
    action = req['action']
    family = _wazuh_family()
    if not family:
        return {'ok': False, 'error': 'this server has neither apt-get nor dnf'}
    if action == 'install':
        return _wazuh_install(req, family)
    if action == 'configure':
        return _wazuh_configure(req, family)
    if action == 'service':
        return _wazuh_service(req)
    if action == 'verify':
        st = _wazuh_state()
        window = _wazuh_read_log(WAZUH_LOG)
        st.update(ok=True, log='\n'.join(window.splitlines()[-40:])[-4096:], connected=_wazuh_connected(window))
        return st
    if action == 'lock':
        # Called by the console right after an enrollment ends: closes the folder as soon as the key is stored.
        if not _wazuh_home_ok():
            return {'ok': False, 'error': 'the Wazuh agent is not installed (no /var/ossec)'}
        if _wazuh_keys_size() == 0:
            # The enrollment ended and no key was stored (certificate refused, wrong password, timeout).
            # Nothing is enrolling now, so the agent must not keep running and retrying with the
            # folder open: stop it (and keep it from starting at boot) and close the folder. The
            # next Deploy or Re-enroll opens it again through `configure` (Security, ops #1422).
            for verb in ('stop', 'disable'):
                _wazuh_run(['systemctl', verb, WAZUH_UNIT], 60)
            try:
                _wazuh_close_etc()
            except OSError as e:
                return {'ok': False, 'error': f'could not close /var/ossec/etc: {e}'}
            # `stopped` is what systemd says now, not what we asked for (Security, ops #1422).
            r, _ = _wazuh_run(['systemctl', 'is-active', WAZUH_UNIT], 30)
            stopped = bool(r and (r.stdout or '').strip() in ('inactive', 'failed', 'dead'))
            return {'ok': True, 'locked': not _wazuh_etc_unlocked(), 'enrolled': False, 'stopped': stopped}
        try:
            _wazuh_lock_etc()
        except OSError as e:
            return {'ok': False, 'error': f'could not set /var/ossec/etc: {e}'}
        return {'ok': True, 'locked': not _wazuh_etc_unlocked(), 'enrolled': _wazuh_keys_size() > 0}
    if action == 'drop_password':
        try:
            os.unlink(WAZUH_PASS)
        except FileNotFoundError:
            pass
        except OSError as e:
            return {'ok': False, 'error': f'could not remove the password file: {e}'}
        return {'ok': True}
    return _wazuh_uninstall(family)


def _wazuh_install(req, family):
    arch = _wazuh_arch()
    name = _wazuh_pkg_name_for(family, arch)
    if not name or os.path.basename(req['file']) != name:
        return {'ok': False, 'error': f'the pinned Wazuh file for this server is {name or "none (unsupported CPU)"}'}
    upgrade = bool(req.get('upgrade'))
    if upgrade:
        if not (os.path.lexists(WAZUH_MARK) and _wazuh_pkg_installed(family)):
            return {'ok': False, 'error': 'upgrade refused: this is not an agent infra-TAK installed'}
    else:
        why = _wazuh_existing_wazuh(family)
        if why:
            return {'ok': False, 'error': why}
    was_enabled = False
    if upgrade:
        r0, _ = _wazuh_run(['systemctl', 'is-enabled', WAZUH_UNIT], 30)
        was_enabled = bool(r0 and (r0.stdout or '').strip() == 'enabled')
    # No --allow-downgrades (Security, ops #1422): the pin is one version, so an update is
    # always an upgrade, and an older agent with known holes can never be put back.
    tool = ['apt-get', 'install', '-y'] if family == 'debian' else ['dnf', 'install', '-y']
    try:
        res = _do_exec({'op': 'exec', 'argv': tool + [req['file']], 'timeout': 900, 'cwd': '/'})
    except Denied as d:
        return {'ok': False, 'error': str(d)}
    rc = res.get('returncode')
    out = (base64.b64decode(res.get('stderr_b64') or b'') + base64.b64decode(res.get('stdout_b64') or b'')
           ).decode('utf-8', 'replace').strip()[-600:]
    # C2: nothing runs until we say so. Whatever the package scripts did, stop it now.
    for verb in ('stop', 'disable'):
        _wazuh_run(['systemctl', verb, WAZUH_UNIT], 60)
    _wazuh_run(['systemctl', 'daemon-reload'], 60)
    if upgrade and was_enabled and rc == 0:
        # an update must not turn off start-at-boot (found on the reboot test, Nov 27)
        _wazuh_run(['systemctl', 'enable', WAZUH_UNIT], 60)
    if rc == 0 and not upgrade and _wazuh_home_ok():
        # We just checked nothing Wazuh was on this box, so this agent is ours: mark it now.
        # Uninstall refuses an agent without this mark (Security, ops #1422), so a failed
        # configure after a good install can still be uninstalled.
        _wazuh_write(WAZUH_MARK, 'managed by infra-TAK\n', 0o640)
    if rc == 0 and _wazuh_home_ok():
        # The package (install and upgrade) hands /var/ossec/etc to the agent's account:
        # take it back before anything starts (Security, ops #1422).
        try:
            _wazuh_lock_etc()
        except OSError as e:
            return {'ok': False, 'rc': rc, 'error': f'could not lock /var/ossec/etc: {e}'}
    return {'ok': rc == 0, 'rc': rc, **({} if rc == 0 else {'error': out or f'rc={rc}'})}


def _wazuh_configure(req, family):
    if not _wazuh_home_ok():
        return {'ok': False, 'error': 'the Wazuh agent is not installed (no /var/ossec)'}
    try:
        _wazuh_lock_etc()        # every configure (install, re-enroll, Update Now, console start) re-asserts it
    except OSError as e:
        return {'ok': False, 'error': f'could not lock /var/ossec/etc: {e}'}
    if 'ca_pem' in req:
        pem, why = _wazuh_clean_pem(req['ca_pem'])
        if why:
            return {'ok': False, 'error': why}
        _wazuh_write(WAZUH_CA_PEM, pem, 0o644)
    else:
        pem, why = _wazuh_clean_pem(_wazuh_read(WAZUH_CA_PEM, 20000) or '')
        if why:
            return {'ok': False, 'error': f'no usable server certificate on file: {why}'}
    if 'password' in req:
        # A new enrollment (new server, new name, retry): an agent that already holds keys
        # does not enroll again, and the old keys belong to the old server. Stop the agent
        # and empty client.keys first (Wazuh's own way to re-register an agent).
        _wazuh_run(['systemctl', 'stop', WAZUH_UNIT], 90)
        try:
            fd = os.open(WAZUH_KEYS, os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                if stat.S_ISREG(os.fstat(fd).st_mode):
                    os.ftruncate(fd, 0)
            finally:
                os.close(fd)
        except FileNotFoundError:
            pass
        except OSError as e:
            return {'ok': False, 'error': f'could not reset the old agent keys: {e}'}
        try:
            _wazuh_lock_etc()       # keys are empty now: open the folder for this enrollment only
        except OSError as e:
            return {'ok': False, 'error': f'could not set /var/ossec/etc: {e}'}
        _wazuh_write(WAZUH_PASS, req['password'] + '\n', 0o640)
    _wazuh_write(WAZUH_OSSEC_CONF, _wazuh_render_ossec(req['server'], req['agent_name'],
                                                       req['sources'], family), 0o640)
    _wazuh_write(WAZUH_LOCAL_OPTS, WAZUH_LOCAL_OPTS_TEXT, 0o640)
    _wazuh_write(WAZUH_MARK, 'managed by infra-TAK\n', 0o640)
    # the drop-in: root-owned, 0644, in a root-owned directory
    os.makedirs(WAZUH_DROPIN_DIR, mode=0o755, exist_ok=True)
    if not _wazuh_root_dir(WAZUH_DROPIN_DIR):
        return {'ok': False, 'error': f'{WAZUH_DROPIN_DIR} is not a root-owned directory'}
    fd, tmp = tempfile.mkstemp(dir=WAZUH_DROPIN_DIR, prefix='.infratak-')
    try:
        with os.fdopen(fd, 'wb') as f:
            os.fchown(f.fileno(), 0, 0)
            os.fchmod(f.fileno(), 0o644)
            f.write(WAZUH_DROPIN_TEXT.encode())
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, WAZUH_DROPIN)
        tmp = None
    finally:
        if tmp:
            try:
                os.unlink(tmp)
            except OSError:
                pass
    _wazuh_run(['systemctl', 'daemon-reload'], 60)
    st = _wazuh_state()
    return {'ok': not st['problems'], 'problems': st['problems'], 'enrolled': st['enrolled'],
            **({} if not st['problems'] else {'error': 'lock-down check failed: ' + '; '.join(st['problems'])[:300]})}


def _wazuh_service(req):
    verb = req['verb']
    if verb in ('start', 'restart', 'enable'):
        st = _wazuh_state()
        if st['problems']:
            return {'ok': False, 'error': 'refused: the lock-down is not intact: '
                    + '; '.join(st['problems'])[:300]}
    r, err = _wazuh_run(['systemctl', verb, WAZUH_UNIT], 90)
    if r is None:
        return {'ok': False, 'error': err}
    out = ((r.stdout or '') + (r.stderr or '')).strip()[-400:]
    return {'ok': r.returncode == 0, 'rc': r.returncode, **({} if r.returncode == 0 else {'error': out})}


def _wazuh_uninstall(family):
    # Security, ops #1422: this op ends with rm -rf /var/ossec, so it works only on an agent
    # infra-TAK installed (the mark file is written at install, inside /var/ossec). An operator's
    # own hand-installed agent has no mark and is left byte-identical. A mark with no package
    # is a half-finished uninstall of ours: it may be cleaned up again.
    if not os.path.lexists(WAZUH_HOME) and not _wazuh_pkg_installed(family):
        return {'ok': True, 'nothing': True}        # already gone: a second press of Uninstall is not an error
    if not (_wazuh_root_dir(WAZUH_HOME) and os.path.isfile(WAZUH_MARK) and not os.path.islink(WAZUH_MARK)):
        return {'ok': False, 'error': 'uninstall refused: this is not an agent infra-TAK installed, '
                                      'so infra-TAK leaves it alone'}
    for verb in ('stop', 'disable'):
        _wazuh_run(['systemctl', verb, WAZUH_UNIT], 60)
    if family == 'debian':
        r, err = _wazuh_run(['apt-get', 'purge', '-y', 'wazuh-agent'], 600)
    else:
        r, err = _wazuh_run(['dnf', 'remove', '-y', 'wazuh-agent'], 600)
        if r is not None and r.returncode == 0:
            sm, _ = _wazuh_run(['semodule', '-l'], 60)
            if sm is not None and re.search(r'^wazuh\b', sm.stdout or '', re.M):
                _wazuh_run(['semodule', '-r', 'wazuh'], 120)
    if r is None:
        return {'ok': False, 'error': err}
    if r.returncode != 0 and _wazuh_pkg_installed(family):
        return {'ok': False, 'error': ((r.stderr or '') + (r.stdout or '')).strip()[-400:]}
    try:
        if _wazuh_root_dir(WAZUH_HOME):          # exact path, a real root-owned directory, never a link
            shutil.rmtree(WAZUH_HOME)
    except OSError as e:
        return {'ok': False, 'error': f'could not remove {WAZUH_HOME}: {e}'}
    shutil.rmtree(WAZUH_DROPIN_DIR, ignore_errors=True)
    _wazuh_run(['systemctl', 'daemon-reload'], 60)
    return {'ok': not os.path.lexists(WAZUH_HOME) and not _wazuh_pkg_installed(family)}
# ── Access hardening: sshd, sudo, cron (ops #1103 wave 2, Hardened posture only) ─────────────
# A fixed-shape op, like takportal_sudoers: the request carries an action and NOTHING else.
# The file text lives here, not in the console, because a root-read sshd or sudoers file is a
# way to run a command as root (`AuthorizedKeysCommand`, a sudo rule). The console cannot
# make this broker write any other line, and the two files it leaves behind (the sshd
# drop-in and /var/log/sudo.log) are on the deny list for the generic write path.
#   sshd   one drop-in, /etc/ssh/sshd_config.d/99-infra-tak-hardened.conf, ACCESS_SSHD_LINES
#          (plus 00-infra-tak-x11.conf with the one X11Forwarding key, only where Rocky's own
#          50-redhat.conf would win, ops #2977)
#          only. Never Port, PasswordAuthentication, PermitRootLogin, AllowUsers, forwarding,
#          ciphers or a Match block. Checked with `sshd -t`, then `sshd -T` to see what is in
#          effect, then a reload (not a restart: open sessions stay) and a probe of the real
#          listen address for the SSH banner. Any failure puts the old state back.
#   sudo   /etc/sudoers.d/99-infra-tak-hardened (`Defaults logfile`, `Defaults
#          timestamp_timeout`) and a logrotate file for that log; `visudo -cf` on a file sudo
#          does not read yet, then `visudo -c` after the rename.
#   cron   /etc/cron.* directories and /etc/crontab: modes only ever narrowed, never a
#          symlink, never a file root does not own, never a file with a second hard link.
# Old modes live in ACCESS_STATE (root-only, deny-listed for the console).
ACCESS_SSHD_DIR = '/etc/ssh/sshd_config.d'
ACCESS_SSHD_MAIN = '/etc/ssh/sshd_config'
ACCESS_SSHD_DROPIN = ACCESS_SSHD_DIR + '/99-infra-tak-hardened.conf'
# ops #2977: Rocky 9 ships /etc/ssh/sshd_config.d/50-redhat.conf with `X11Forwarding yes`. sshd keeps the
# first value it reads and 50- sorts before 99-, so our `X11Forwarding no` was never in effect. When that
# one distribution file is what wins, ONE key goes into a second drop-in that sorts before it. Never for
# a value an operator's file sets, and never for any other key: the 99- file stays behind operator files.
ACCESS_SSHD_X11 = ACCESS_SSHD_DIR + '/00-infra-tak-x11.conf'
ACCESS_X11_DISTRO_FILES = ('50-redhat.conf',)
# ops #2977 item 1: opt-in SSH keys only. A third drop-in, written only when the admin turns the
# switch on and only after at least one admin account is shown to have a usable key. It sorts
# first because sshd keeps the first value and cloud images ship PasswordAuthentication yes in
# 50-cloud-init.conf. Revert (Hardened off) removes it. The state of the switch is the file.
ACCESS_SSHD_KEYS_ONLY = ACCESS_SSHD_DIR + '/00-infra-tak-keys-only.conf'
ACCESS_SUDOERS = '/etc/sudoers.d/99-infra-tak-hardened'
ACCESS_SUDO_LOG = '/var/log/sudo.log'
ACCESS_LOGROTATE = '/etc/logrotate.d/infra-tak-sudo'
ACCESS_STATE = '/var/lib/takwerx-broker/access-harden.json'
ACCESS_KEYS_ONLY_ACTIONS = ('ssh_keys_only_check', 'ssh_keys_only_on', 'ssh_keys_only_off')   # ops #2977 item 1
ACCESS_PAM_ACTIONS = ('pam_policy_check', 'pam_policy_on', 'pam_policy_off')   # ops #2977 item 3
ACCESS_ACTIONS = ('status', 'apply', 'revert', 'auditd') + ACCESS_KEYS_ONLY_ACTIONS + ACCESS_PAM_ACTIONS   # auditd: ops #2977 item 2
# Keys and values from the CIS Ubuntu 22.04 profile (OpenSCAP). Keep this list short and
# lock-out safe: every line is a value sshd already uses by default or only drops a dead peer.
# MaxAuthTries is NOT here on purpose: at 4 an operator whose ssh-agent holds 5 keys or more is
# refused ("Too many authentication failures") before the right key or the password is tried
# (measured, Ubuntu 22.04 ARM64, ops #1103). The CIS rule sshd_set_max_auth_tries stays accepted.
ACCESS_SSHD_LINES = (
    ('ClientAliveInterval', '15'),
    ('ClientAliveCountMax', '3'),
    ('LoginGraceTime', '60'),
    ('MaxSessions', '10'),
    ('MaxStartups', '10:30:60'),
    ('LogLevel', 'INFO'),
    ('PermitEmptyPasswords', 'no'),
    ('IgnoreRhosts', 'yes'),
    ('PermitUserEnvironment', 'no'),
    ('PubkeyAuthentication', 'yes'),
    ('X11Forwarding', 'no'),
    ('X11UseLocalhost', 'yes'),
)
# 5 minutes is sudo's own default (upstream and RHEL); Ubuntu's build uses 15. One value on every
# box, and never longer than any distribution's default.
ACCESS_SUDO_LINES = (
    'Defaults logfile="%s"' % ACCESS_SUDO_LOG,
    'Defaults timestamp_timeout=5',
)
# sudo-rs (Ubuntu 25.10 and later, ops #2052) has no `logfile` setting: visudo refuses the file
# ("unknown setting: 'logfile'"), so Hardened could never be turned on. It logs to the system log
# only. On sudo-rs the file carries the timeout line alone, and no sudo log or logrotate file is made.
ACCESS_SUDO_LINES_RS = tuple(ln for ln in ACCESS_SUDO_LINES if not ln.startswith('Defaults logfile'))
ACCESS_CRON = (('/etc/cron.d', 0o700), ('/etc/cron.daily', 0o700), ('/etc/cron.hourly', 0o700),
               ('/etc/cron.monthly', 0o700), ('/etc/cron.weekly', 0o700), ('/etc/crontab', 0o600))
# ops #1103 wave 3: who may use `crontab` and `at` (CIS 5.1.x cron.allow and at.allow, STIG). Written
# once, when Hardened turns on, with root, the console user and every user that already has a
# crontab (or an `at` job) at that moment, so no existing job and no existing user is cut off. A
# user without one is refused afterwards: that is the control. A file the operator made first is
# never changed and never removed. System cron (/etc/cron.d, /etc/crontab) ignores these files.
ACCESS_CRON_ALLOW = '/etc/cron.allow'
ACCESS_AT_ALLOW = '/etc/at.allow'
ACCESS_ALLOW_MARK = '# Written by infra-TAK (ops #1103, Hardened posture).'
# Debian and Ubuntu keep crontabs in /var/spool/cron/crontabs and `at` jobs in /var/spool/cron/atjobs;
# RHEL family in /var/spool/cron and /var/spool/at. Directories inside a spool are skipped.
ACCESS_CRON_SPOOLS = ('/var/spool/cron/crontabs', '/var/spool/cron')
ACCESS_AT_SPOOLS = ('/var/spool/cron/atjobs', '/var/spool/at')
ACCESS_ALLOW_USERS = ('root', BROKER_USER)
_ACCESS_USER_RE = re.compile(r'[a-z_][a-z0-9_.-]{0,31}\$?')
_ACCESS_LOCK = threading.Lock()
ACCESS_OWNER_UID = 0          # only files root owns are touched (a test sets its own uid)
ACCESS_PROBE_WAIT = 15.0
ACCESS_PROBE_MAX_TARGETS = 4


def _access_sshd_text():
    return ('# Written by infra-TAK (ops #1103, Hardened posture). Turn Hardened off in the\n'
            '# console to remove this file. sshd uses the first value it reads, so a setting in\n'
            '# a file that sorts before this one wins.\n'
            + ''.join('%s %s\n' % kv for kv in ACCESS_SSHD_LINES))


def _access_x11_text():
    return ('# Written by infra-TAK (ops #2977, Hardened posture). Turn Hardened off in the\n'
            '# console to remove this file. The distribution file 50-redhat.conf sets X11Forwarding\n'
            '# yes and sshd uses the first value it reads, so this one key has to sort before it.\n'
            'X11Forwarding no\n')


_ACCESS_X11_LINE = re.compile(r'x11forwarding(?:\s+|\s*=\s*)(\S+)', re.I)
_ACCESS_MATCH_LINE = re.compile(r'match(?:\s|$)', re.I)


def _access_x11_setter():
    """The name of the first file in the drop-in folder that sets X11Forwarding outside a Match
    block (sshd keeps the first value), or None. Our own two files are not counted."""
    try:
        names = sorted(os.listdir(ACCESS_SSHD_DIR))
    except OSError:
        return None
    for n in names:
        path = os.path.join(ACCESS_SSHD_DIR, n)
        if not n.endswith('.conf') or path in (ACCESS_SSHD_DROPIN, ACCESS_SSHD_X11):
            continue
        try:
            with open(path, errors='replace') as f:
                lines = f.read().splitlines()
        except OSError:
            continue
        for ln in lines:
            ln = ln.strip()
            if _ACCESS_MATCH_LINE.match(ln):
                break                         # what follows is for some users only
            if _ACCESS_X11_LINE.match(ln):
                return n
    return None


def _access_x11_wanted(eff):
    """True when X11Forwarding is not `no` on the live config and the file that wins is a
    distribution file we may go ahead of. An operator's file is never overruled."""
    if eff.get('x11forwarding', '').lower() == 'no':
        return False
    return _access_x11_setter() in ACCESS_X11_DISTRO_FILES


def _access_sudo_is_rs():
    """True when `sudo` or `visudo` is the Rust rewrite (sudo-rs). Either one counts: visudo checks the
    file but sudo reads it, and a classic visudo accepts `logfile` that sudo-rs then cannot read."""
    for name in ('sudo', 'visudo'):
        for path in _sudoers_safe_binaries(name)[:1]:
            try:
                rc, out = _access_run([path, '--version'], timeout=10)
            except (OSError, subprocess.TimeoutExpired):
                continue
            if rc == 0 and '-rs' in out.split('\n', 1)[0].lower():
                return True
    return False


def _access_sudo_text():
    lines = ACCESS_SUDO_LINES_RS if _access_sudo_is_rs() else ACCESS_SUDO_LINES
    return ('# Written by infra-TAK (ops #1103, Hardened posture). Turn Hardened off in the\n'
            '# console to remove this file.\n' + '\n'.join(lines) + '\n')


def _access_logrotate_text():
    return ('# Written by infra-TAK (ops #1103, Hardened posture).\n'
            '%s {\n    su root root\n    weekly\n    rotate 8\n    missingok\n    notifempty\n'
            '    compress\n    delaycompress\n    create 0600 root root\n}\n' % ACCESS_SUDO_LOG)


def _check_access_harden(req):
    if set(req) - {'op', 'timeout', 'action'}:
        raise Denied('access_harden: takes only an action')
    if req.get('action') not in ACCESS_ACTIONS:
        raise Denied(f'access_harden: action must be one of {ACCESS_ACTIONS}')


def _access_state_load():
    """The saved old modes, checked: only the paths this op owns, only plain modes 0 to 0o777.
    Anything else in the file is dropped (the file is root-only; this is defence in depth)."""
    try:
        with open(ACCESS_STATE) as f:
            d = json.load(f)
    except (OSError, ValueError):
        return {}
    if not isinstance(d, dict):
        return {}
    cron_paths = {p for p, _ in ACCESS_CRON}
    clean = {}
    for group in ('cron_modes', 'sshd_modes'):
        out = {}
        g = d.get(group)
        for p, m in (g.items() if isinstance(g, dict) else ()):
            if not isinstance(p, str) or isinstance(m, bool) or not isinstance(m, int) or not 0 <= m <= 0o777:
                continue
            if group == 'cron_modes' and p not in cron_paths:
                continue
            if group == 'sshd_modes' and p != ACCESS_SSHD_MAIN and os.path.dirname(p) != ACCESS_SSHD_DIR:
                continue
            out[p] = m
        clean[group] = out
    sk = d.get('skipped')
    clean['skipped'] = [x for x in sk if x in ('ssh', 'sudo')] if isinstance(sk, list) else []
    am = d.get('allow_made')
    clean['allow_made'] = [x for x in am if x in (ACCESS_CRON_ALLOW, ACCESS_AT_ALLOW)] if isinstance(am, list) else []
    return clean


def _access_state_save(st):
    _write_root_file(ACCESS_STATE, json.dumps(st, sort_keys=True).encode(), 0o600)


def _access_run(argv, timeout=30):
    r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, cwd='/',
                       env={'PATH': BROKER_TRUSTED_PATH, 'LANG': 'C'})
    return r.returncode, ((r.stdout or '') + (r.stderr or '')).strip()


def _access_sshd_bin():
    b = _sudoers_safe_binaries('sshd')
    return b[0] if b else None


def _access_sshd_effective():
    """(dict of lower-case key -> value of `sshd -T`, listen list, error text)."""
    sshd = _access_sshd_bin()
    if not sshd:
        return {}, [], 'no root-owned sshd on this server'
    try:
        rc, out = _access_run([sshd, '-T'], timeout=20)
    except (OSError, subprocess.TimeoutExpired) as e:
        return {}, [], f'sshd -T could not be run: {e}'
    if rc != 0:
        return {}, [], 'sshd -T failed: ' + out[-300:]
    eff, listen = {}, []
    for ln in out.splitlines():
        k, _, v = ln.partition(' ')
        if k == 'listenaddress':
            listen.append(v.strip())
        else:
            eff.setdefault(k, v.strip())
    return eff, listen, ''


def _access_not_in_effect(eff):
    """Our sshd keys whose live value is not ours (an earlier file or the main file won)."""
    return ['%s is %s' % (k, eff.get(k.lower(), 'not set')) for k, v in ACCESS_SSHD_LINES
            if eff.get(k.lower(), '').lower() != v.lower()]


def _access_sshd_unit():
    """The running sshd unit name, 'socket' when sshd is started per connection by a socket unit
    (Ubuntu 24.04), or None (sshd is not running)."""
    sc = _sudoers_safe_binaries('systemctl')
    if not sc:
        return None
    for unit, name in (('ssh.service', 'ssh.service'), ('sshd.service', 'sshd.service'),
                       ('ssh.socket', 'socket'), ('sshd.socket', 'socket')):
        try:
            rc, _out = _access_run([sc[0], 'is-active', unit], timeout=15)
        except (OSError, subprocess.TimeoutExpired):
            continue
        if rc == 0:
            return name
    return None


def _access_sshd_reload():
    """(ok, text). Reload, not restart: sessions that are open stay open. A socket-activated
    sshd reads its config again for every connection, so there is nothing to reload."""
    unit = _access_sshd_unit()
    if not unit:
        return True, 'sshd is not running: nothing to reload'
    if unit == 'socket':
        return True, 'sshd is socket-activated: nothing to reload'
    sc = _sudoers_safe_binaries('systemctl')
    try:
        rc, out = _access_run([sc[0], 'reload', unit], timeout=30)
    except (OSError, subprocess.TimeoutExpired) as e:
        return False, f'reload of {unit} failed: {e}'
    return rc == 0, ('reloaded ' + unit) if rc == 0 else f'reload of {unit} failed: {out[-200:]}'


def _access_is_local(host):
    """True for a loopback address or an address this box holds (a bind to it works). A name is
    never probed: the broker connects to this box only."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    if ip.is_loopback:
        return True
    try:
        with socket.socket(socket.AF_INET6 if ip.version == 6 else socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind((str(ip), 0))
        return True
    except OSError:
        return False


def _access_probe_targets(listen):
    """(host, port) pairs on this box for the listen addresses sshd reports. The wildcard
    address is asked on loopback."""
    out = []
    for a in listen:
        host, _, port = a.rpartition(':')
        host = host.strip('[]')
        if not port.isdigit():
            continue
        try:
            ip = ipaddress.ip_address(host) if host else None
        except ValueError:
            ip = None
        if not host or (ip is not None and ip.is_unspecified):
            host = '::1' if (ip is not None and ip.version == 6) else '127.0.0.1'
        if _access_is_local(host) and (host, int(port)) not in out:
            out.append((host, int(port)))
    return out[:ACCESS_PROBE_MAX_TARGETS]


def _access_sshd_probe(listen, wait=None):
    """(ok, text): sshd answers on one of its listen addresses with an SSH banner. sshd re-executes
    itself on a reload and its listening socket is closed for a moment, so a refused connection is
    tried again for up to `wait` seconds (measured on Ubuntu 22.04: the first try after the reload
    was refused). A box where sshd is not running has nothing to probe."""
    if _access_sshd_unit() is None:
        return True, 'sshd not running'
    wait = ACCESS_PROBE_WAIT if wait is None else wait
    targets = _access_probe_targets(listen)
    last = 'no listen address on this box'
    deadline = time.monotonic() + wait
    while True:
        for host, port in targets:
            try:
                with socket.create_connection((host, port), timeout=5) as s:
                    s.settimeout(5)
                    if s.recv(64).startswith(b'SSH-'):
                        return True, f'banner on {host}:{port}'
                    last = f'no SSH banner on {host}:{port}'
            except OSError as e:
                last = f'{host}:{port}: {e.strerror or type(e).__name__}'
        if not targets or time.monotonic() >= deadline:
            return False, last
        time.sleep(0.5)


def _access_open(path):
    """(fd, stat) of a regular file or a directory that root owns, opened without following a link
    (a swapped-in symlink is refused) and, for a file, with no second hard link. (None, None) when
    it is anything else."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, 'O_CLOEXEC', 0))
    except OSError:
        return None, None
    try:
        st = os.fstat(fd)
    except OSError:
        os.close(fd)
        return None, None
    if st.st_uid != ACCESS_OWNER_UID or not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)) \
            or (stat.S_ISREG(st.st_mode) and st.st_nlink > 1):
        os.close(fd)
        return None, None
    return fd, st


def _access_narrow(path, want, record):
    """Drop the mode bits that are not in `want`. The old mode goes into `record` before the
    change, so a failure part-way can be put back. Returns True when it changed the mode. Never
    widens; refuses a link, a file root does not own and a file with another hard link."""
    fd, st = _access_open(path)
    if fd is None:
        return False
    try:
        cur = stat.S_IMODE(st.st_mode)
        new = cur & want
        if new == cur:
            return False
        record.setdefault(path, cur)
        os.fchmod(fd, new)
        return True
    finally:
        os.close(fd)


def _access_set_mode(path, mode):
    fd, _st = _access_open(path)
    if fd is None:
        return
    try:
        os.fchmod(fd, mode)
    finally:
        os.close(fd)


def _access_sshd_files():
    files = [ACCESS_SSHD_MAIN]
    try:
        for n in sorted(os.listdir(ACCESS_SSHD_DIR)):
            files.append(os.path.join(ACCESS_SSHD_DIR, n))
    except OSError:
        pass
    return [p for p in files if os.path.isfile(p) and not os.path.islink(p)]


def _access_restorecon(*paths):
    rc = _sudoers_safe_binaries('restorecon')
    if rc:
        try:
            _access_run([rc[0], '-F'] + list(paths), timeout=20)
        except (OSError, subprocess.TimeoutExpired):
            pass


def _access_remove(path):
    try:
        os.unlink(path)
        return True
    except FileNotFoundError:
        return False


def _access_apply_ssh(st, notes, skips):
    """Write the drop-in, check, reload, probe. Returns an error text, or '' when it worked
    or there was nothing safe to do. The caller takes everything back on an error."""
    if not os.path.isdir(ACCESS_SSHD_DIR):
        notes.append(f'{ACCESS_SSHD_DIR} is missing: sshd not changed')
        skips.append('ssh')
        return ''
    sshd = _access_sshd_bin()
    if not sshd:
        notes.append('no root-owned sshd: sshd not changed')
        skips.append('ssh')
        return ''
    rc, out = _access_run([sshd, '-t'])
    if rc != 0:                       # never touch a config that is already broken
        notes.append('sshd -t fails before the change, so sshd was not changed: ' + out[-200:])
        skips.append('ssh')
        return ''
    _eff0, listen0, err0 = _access_sshd_effective()
    if not err0 and _access_sshd_unit() is not None and not _access_probe_targets(listen0):
        notes.append('sshd listens on no address of this box that can be probed: sshd not changed')
        skips.append('ssh')
        return ''
    _write_root_file(ACCESS_SSHD_DROPIN, _access_sshd_text().encode(), 0o600)
    _access_restorecon(ACCESS_SSHD_DROPIN)
    rc, out = _access_run([sshd, '-t'])
    if rc != 0:
        return 'sshd -t rejected the drop-in: ' + out[-300:]
    eff, listen, err = _access_sshd_effective()
    if err:
        return err
    if _access_x11_wanted(eff) or os.path.exists(ACCESS_SSHD_X11):      # ops #2977
        _write_root_file(ACCESS_SSHD_X11, _access_x11_text().encode(), 0o600)
        _access_restorecon(ACCESS_SSHD_X11)
        rc, out = _access_run([sshd, '-t'])
        if rc != 0:
            return 'sshd -t rejected the X11 drop-in: ' + out[-300:]
        eff, listen, err = _access_sshd_effective()
        if err:
            return err
    modes = st.setdefault('sshd_modes', {})
    for p in _access_sshd_files():
        _access_narrow(p, 0o600, modes)
    ok, text = _access_sshd_reload()
    if not ok:
        return text
    ok, text = _access_sshd_probe(listen)
    if not ok:
        return 'sshd does not answer after the reload (' + text + ')'
    off = _access_not_in_effect(eff)
    if off:
        notes.append('not in effect (an earlier file or the main file wins): ' + '; '.join(off))
    return ''


def _access_sudo_log_ok():
    """True when /var/log/sudo.log is absent or a plain file root owns with one link: sudo opens
    it as root, so a link planted there must not be followed."""
    try:
        st = os.lstat(ACCESS_SUDO_LOG)
    except FileNotFoundError:
        return True
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode) and st.st_uid == ACCESS_OWNER_UID and st.st_nlink == 1


def _access_apply_sudo(notes, skips):
    visudo = _sudoers_safe_binaries('visudo')
    if not visudo or not os.path.isdir(os.path.dirname(ACCESS_SUDOERS)):
        notes.append('no visudo or no /etc/sudoers.d: sudo not changed')
        skips.append('sudo')
        return ''
    rs = _access_sudo_is_rs()
    if not rs and not _access_sudo_log_ok():
        notes.append(f'{ACCESS_SUDO_LOG} is not a plain file root owns: sudo not changed')
        skips.append('sudo')
        return ''
    if rs:
        notes.append('sudo-rs has no log file setting: password timeout set, no /var/log/sudo.log')
    # A name with a dot is not read by sudo, so the file is checked before sudo can see it.
    new = ACCESS_SUDOERS + '.new'
    _write_root_file(new, _access_sudo_text().encode(), 0o440)
    rc, out = _access_run([visudo[0], '-cf', new])
    if rc != 0:
        _access_remove(new)
        return 'visudo rejected the sudo drop-in (not installed): ' + out[-300:]
    os.replace(new, ACCESS_SUDOERS)
    rc, out = _access_run([visudo[0], '-c'])
    if rc != 0:
        # a drop-in sudo cannot read can take sudo down for every user: remove it now
        _access_remove(ACCESS_SUDOERS)
        return 'visudo -c failed after the sudo drop-in went in (removed): ' + out[-300:]
    _access_restorecon(ACCESS_SUDOERS)
    if not rs and os.path.isdir(os.path.dirname(ACCESS_LOGROTATE)):
        _write_root_file(ACCESS_LOGROTATE, _access_logrotate_text().encode(), 0o644)
        _access_restorecon(ACCESS_LOGROTATE)
    return ''


def _access_spool_users(dirs, by_owner):
    """Names of the users that have a file in a crontab or `at` spool. A crontab file is named for its
    user; an `at` job is named by a job id, so for those the owner counts. Only plain files, not a
    link, not a hidden file, and only names that are a real account with a plain login name."""
    names = set()
    for d in dirs:
        try:
            entries = sorted(os.listdir(d))
        except OSError:
            continue
        for n in entries:
            if n.startswith('.'):
                continue
            try:
                s = os.lstat(os.path.join(d, n))
            except OSError:
                continue
            if not stat.S_ISREG(s.st_mode):
                continue
            try:
                user = pwd.getpwuid(s.st_uid).pw_name if by_owner else pwd.getpwnam(n).pw_name
            except KeyError:
                continue                      # no such account: cron would skip it too
            if user == n or by_owner:
                if _ACCESS_USER_RE.fullmatch(user):
                    names.add(user)
    return names


def _access_allow_text():
    """One list for both files: root, takwerx, every user with a crontab file and every user with
    a waiting `at` job. A user who runs cron jobs today keeps `at` too."""
    names = set(ACCESS_ALLOW_USERS) | _access_spool_users(ACCESS_CRON_SPOOLS, False) \
        | _access_spool_users(ACCESS_AT_SPOOLS, True)
    ordered = [n for n in ACCESS_ALLOW_USERS if n in names] + sorted(names - set(ACCESS_ALLOW_USERS))
    return (ACCESS_ALLOW_MARK + '\n# Only these users may use this tool. Turn Hardened off in the console to remove\n'
            '# this file. Add a name here to let another user in.\n' + ''.join(n + '\n' for n in ordered))


def _access_allow_group(path):
    """The group that must be able to read the file. `crontab` and `at` run set-group-id on Debian and
    Ubuntu and read the list as that group, so a root-only file would refuse every user. On the
    RHEL family they run set-user-id root and root:root is enough. Returns (gid, mode)."""
    try:
        if grp.getgrnam('crontab'):
            name = 'crontab' if path == ACCESS_CRON_ALLOW else 'daemon'
            return grp.getgrnam(name).gr_gid, 0o640
    except KeyError:
        pass
    return 0, 0o600


def _access_allow_ours(path):
    """True when the file is a plain root-owned file that starts with our mark."""
    fd, st = _access_open(path)
    if fd is None:
        return False
    try:
        if not stat.S_ISREG(st.st_mode):
            return False
        with os.fdopen(os.dup(fd), 'rb') as f:
            return f.read(len(ACCESS_ALLOW_MARK) + 1).decode('utf-8', 'replace') == ACCESS_ALLOW_MARK + '\n'
    finally:
        os.close(fd)


def _access_apply_allow(st, notes):
    """cron.allow and at.allow: made once, never changed after. A file that is there and is not ours is
    the operator's: left alone and not removed. A file that is ours stays as it is (a user added by
    hand stays in it)."""
    made = list(st.get('allow_made') or [])
    text = None
    for path in (ACCESS_CRON_ALLOW, ACCESS_AT_ALLOW):
        try:
            os.lstat(path)
            exists = True
        except FileNotFoundError:
            exists = False
        except OSError:
            continue
        if not exists and path in made:
            notes.append('%s was removed by the operator: not made again' % path)
            continue
        if exists:
            if _access_allow_ours(path):
                if path not in made:
                    made.append(path)       # state was lost: it is still ours
            else:
                notes.append('%s was already there: left as it is' % path)
            continue
        gid, mode = _access_allow_group(path)
        if text is None:
            text = _access_allow_text().encode()
        _write_root_file(path, text, mode)
        made.append(path)                   # recorded before the group change, so a failure takes it back
        st['allow_made'] = made
        if gid:
            os.chown(path, -1, gid)         # the group only: the owner is root already
        _access_restorecon(path)
    st['allow_made'] = made


def _access_apply_cron(st, notes=None):
    modes = st.setdefault('cron_modes', {})
    for p, want in ACCESS_CRON:
        _access_narrow(p, want, modes)
    _access_apply_allow(st, notes if notes is not None else [])


def _access_status():
    eff, _listen, err = _access_sshd_effective()
    try:
        with open(ACCESS_SSHD_DROPIN) as f:
            ssh_match = f.read() == _access_sshd_text()
    except OSError:
        ssh_match = None
    try:
        with open(ACCESS_SSHD_X11) as f:
            x11_match = f.read() == _access_x11_text()
    except OSError:
        x11_match = None
    try:
        with open(ACCESS_SUDOERS) as f:
            sudo_match = f.read() == _access_sudo_text()
    except OSError:
        sudo_match = None
    cron = {}
    for p, want in ACCESS_CRON:
        try:
            s = os.lstat(p)
            cron[p] = {'mode': oct(stat.S_IMODE(s.st_mode)),
                       'ok': stat.S_ISLNK(s.st_mode) or s.st_uid != ACCESS_OWNER_UID
                             or (stat.S_IMODE(s.st_mode) & ~want) == 0}
        except OSError:
            cron[p] = {'mode': None, 'ok': True}
    files_ok = True
    for p in _access_sshd_files():
        try:
            s = os.lstat(p)
        except OSError:
            continue                  # gone since the listing
        if s.st_uid == ACCESS_OWNER_UID and stat.S_IMODE(s.st_mode) & 0o077:
            files_ok = False
    allow = {}
    made = _access_state_load().get('allow_made') or []
    for p in (ACCESS_CRON_ALLOW, ACCESS_AT_ALLOW):
        try:
            s = os.lstat(p)
            allow[p] = {'present': True, 'ours': p in made and _access_allow_ours(p),
                        'mode': oct(stat.S_IMODE(s.st_mode))}
        except OSError:
            allow[p] = {'present': False, 'ours': False, 'mode': None, 'removed': p in made}
    return {'ok': True,
            'allow': allow,
            'ssh': {'dropin_present': ssh_match is not None, 'dropin_matches': bool(ssh_match),
                    'not_in_effect': [] if err else _access_not_in_effect(eff),
                    'effective_error': err, 'files_ok': files_ok,
                    'x11_dropin_present': x11_match is not None, 'x11_dropin_matches': bool(x11_match),
                    'x11_fixable': (not err) and _access_x11_wanted(eff)},
            'sudo': {'present': sudo_match is not None, 'matches': bool(sudo_match),
                     'logrotate': os.path.exists(ACCESS_LOGROTATE)},
            'cron': cron, 'saved': bool(_access_state_load()),
            'skipped': list(_access_state_load().get('skipped') or []),
            'auditd': _access_auditd_state(),
            'keys_only': _access_keys_only_state(),
            'pam_policy': _access_pam_state()}


def _access_revert_files(st, options=True):
    """Put everything back. Returns a list of problems (empty when clean)."""
    problems = []
    for p in (ACCESS_SUDOERS, ACCESS_SUDOERS + '.new', ACCESS_LOGROTATE):
        try:
            _access_remove(p)
        except OSError as e:
            problems.append(f'{p}: {e}')
    for group in ('cron_modes', 'sshd_modes'):
        for p, old in (st.get(group) or {}).items():
            try:
                _access_set_mode(p, old)
            except OSError as e:
                problems.append(f'{p}: {e}')
    for p in st.get('allow_made') or []:
        try:
            if _access_allow_ours(p):       # only a file that still carries our mark
                _access_remove(p)
        except OSError as e:
            problems.append(f'{p}: {e}')
    gone = False
    for p in (ACCESS_SSHD_X11, ACCESS_SSHD_DROPIN) + ((ACCESS_SSHD_KEYS_ONLY,) if options else ()):
        try:
            gone = _access_remove(p) or gone
        except OSError as e:
            problems.append(f'{p}: {e}')
    if gone:
        ok, text = _access_sshd_reload()
        if not ok:
            problems.append(text)
    if options:                                    # ops #2977 item 3: the lockout switch goes with Hardened
        problems.extend(_access_pam_remove_all())
    return problems


def _access_sshd_after_rollback():
    """One line on whether sshd still has a good config and answers, after a rollback."""
    sshd = _access_sshd_bin()
    if not sshd:
        return ''
    try:
        rc, out = _access_run([sshd, '-t'])
        if rc != 0:
            return ' | AFTER THE ROLLBACK sshd -t FAILS: ' + out[-200:]
        _eff, listen, err = _access_sshd_effective()
        ok, text = _access_sshd_probe(listen, wait=ACCESS_PROBE_WAIT) if not err else (True, '')
        return '' if ok else ' | AFTER THE ROLLBACK sshd does not answer: ' + text
    except (OSError, subprocess.TimeoutExpired) as e:
        return f' | the sshd check after the rollback did not run: {e}'


def _access_apply():
    st = _access_state_load()
    notes, skips = [], []
    try:
        err = _access_apply_ssh(st, notes, skips) or _access_apply_sudo(notes, skips)
        if not err:
            _access_apply_cron(st, notes)
            st['skipped'] = skips
            _access_state_save(st)
    except Exception as e:                  # a timeout or an OSError part-way is a failed step too
        err = f'{type(e).__name__}: {str(e)[:200]}'
    if err:                                 # all or nothing: take back whatever was written
        problems = _access_revert_files(st, options=False)   # a failed W9 re-apply must not undo the opt-in switch
        err += _access_sshd_after_rollback()
        if problems:
            err += ' | not put back: ' + '; '.join(problems)[:300]
        else:
            _access_remove(ACCESS_STATE)
        return {'ok': False, 'error': err[:900]}
    out = _access_status()
    out['notes'] = notes
    return out


# ── SSH keys only (ops #2977 item 1) ─────────────────────────────────────────────────────────
ACCESS_ADMIN_GROUPS = ('sudo', 'wheel', 'admin')
ACCESS_NO_LOGIN_SHELLS = ('nologin', 'false', 'sync', 'shutdown', 'halt', 'true')
ACCESS_KEY_TYPES = ('ssh-ed25519', 'ssh-rsa', 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384',
                    'ecdsa-sha2-nistp521', 'sk-ssh-ed25519@openssh.com',
                    'sk-ecdsa-sha2-nistp256@openssh.com')
ACCESS_KEYFILE_MAX = 1 << 20
_ACCESS_KEY_BAD_OPTIONS = ('command=', 'restrict', 'no-pty', 'cert-authority')


def _access_keys_only_text(kbd='KbdInteractiveAuthentication'):
    return ('# Written by infra-TAK (ops #2977, Hardened posture, switch "SSH keys only").\n'
            '# Turn the switch off, or Hardened off, in the console to remove this file. sshd uses the\n'
            '# first value it reads, so this file sorts before 50-cloud-init.conf and 50-redhat.conf.\n'
            'PasswordAuthentication no\n'
            + kbd + ' no\n')


def _access_sshd_all_values():
    """`sshd -T` as key -> list of values (allowusers and its kin are printed one per line)."""
    sshd = _access_sshd_bin()
    if not sshd:
        return {}, 'no root-owned sshd on this server'
    try:
        rc, out = _access_run([sshd, '-T'], timeout=20)
    except (OSError, subprocess.TimeoutExpired) as e:
        return {}, f'sshd -T could not be run: {e}'
    if rc != 0:
        return {}, 'sshd -T failed: ' + out[-300:]
    vals = {}
    for ln in out.splitlines():
        k, _, v = ln.partition(' ')
        vals.setdefault(k, []).append(v.strip())
    return vals, ''


def _access_split_options(line):
    """(options text, key type, blob) of one authorized_keys line, or None. Quotes in the options
    are honoured, so a key type inside command="..." is not mistaken for the key."""
    toks, cur, q = [], '', False
    for ch in line.strip():
        if ch == '"':
            q = not q
        if ch in ' \t' and not q:
            if cur:
                toks.append(cur)
            cur = ''
        else:
            cur += ch
    if cur:
        toks.append(cur)
    for i, t in enumerate(toks[:-1]):
        if t in ACCESS_KEY_TYPES:
            return ' '.join(toks[:i]), t, toks[i + 1]
    return None


def _access_key_blob_ok(ktype, blob):
    try:
        raw = base64.b64decode(blob, validate=True)
    except (ValueError, TypeError):
        return False
    n = struct.pack('>I', len(ktype)) + ktype.encode()
    return len(raw) > len(n) + 4 and raw.startswith(n)


def _access_usable_key_lines(text):
    """How many lines of an authorized_keys text hold a key a person can sign in with."""
    n = 0
    for ln in text.splitlines():
        ln = ln.strip()
        if not ln or ln.startswith('#'):
            continue
        parts = _access_split_options(ln)
        if not parts:
            continue
        opts, ktype, blob = parts
        low = opts.lower()
        if any(b in low for b in _ACCESS_KEY_BAD_OPTIONS):
            continue                     # a forced command or a key with no shell is not a way in
        if _access_key_blob_ok(ktype, blob):
            n += 1
    return n


def _access_keyfile_paths(patterns, acct):
    name, uid, _gid, home, _shell = acct
    out = []
    for pat in patterns:
        if pat == 'none':
            continue
        p = re.sub(r'%(.)', lambda m: {'h': home, 'u': name, 'U': str(uid), '%': '%'}.get(m.group(1), m.group(0)), pat)
        if '%' in p:
            continue                     # a token we cannot expand: do not guess
        out.append(p if os.path.isabs(p) else os.path.join(home, p))
    return out


def _access_path_modes_ok(path, uid, home):
    """sshd StrictModes: the key file, its folder and the home folder belong to the user or root
    and nobody else can write them."""
    for p in (path, os.path.dirname(path), home):
        try:
            s = os.stat(p)
        except OSError:
            return False
        if s.st_uid not in (uid, 0) or s.st_mode & 0o022:
            return False
    return True


def _access_account_keys(acct, patterns, strict):
    """Number of usable keys this account can sign in with. 0 when none or when the file would
    be refused by sshd."""
    name, uid, _gid, home, _shell = acct
    total = 0
    for path in _access_keyfile_paths(patterns, acct):
        if strict and not _access_path_modes_ok(path, uid, home):
            continue
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NOCTTY | os.O_NONBLOCK)
        except OSError:
            continue
        try:
            s = os.fstat(fd)
            if not stat.S_ISREG(s.st_mode) or s.st_size > ACCESS_KEYFILE_MAX:
                continue
            with os.fdopen(os.dup(fd), errors='replace') as f:
                total += _access_usable_key_lines(f.read())
        finally:
            os.close(fd)
    return total


def _access_admin_accounts(root_ok):
    """(name, uid, gid, home, shell) of root (when sshd lets root in by a key) and of every member
    of sudo, wheel or admin with a real login shell."""
    seen, out = set(), []

    def add(pw):
        if pw.pw_name in seen or os.path.basename(pw.pw_shell or '') in ACCESS_NO_LOGIN_SHELLS or not pw.pw_shell:
            return
        seen.add(pw.pw_name)
        out.append((pw.pw_name, pw.pw_uid, pw.pw_gid, pw.pw_dir, pw.pw_shell))

    if root_ok:
        try:
            add(pwd.getpwuid(0))
        except KeyError:
            pass
    for g in ACCESS_ADMIN_GROUPS:
        try:
            gr = grp.getgrnam(g)
        except KeyError:
            continue
        for m in gr.gr_mem:
            try:
                add(pwd.getpwnam(m))
            except KeyError:
                pass
        for pw in pwd.getpwall():
            if pw.pw_gid == gr.gr_gid:
                add(pw)
    return out


def _access_account_groups(acct):
    try:
        gids = os.getgrouplist(acct[0], acct[2])
    except OSError:
        return []
    names = []
    for g in gids:
        try:
            names.append(grp.getgrgid(g).gr_name)
        except KeyError:
            pass                         # a group id with no name (a primary group often has none)
    return names


def _access_sshd_lets_in(acct, vals):
    """False when AllowUsers, AllowGroups, DenyUsers or DenyGroups keep this account out. A pattern
    with a host part (user@host) cannot be judged here: it counts as a deny and never as an allow."""
    name = acct[0]
    groups = _access_account_groups(acct)

    def hit(pats, who, deny):
        for pat in pats:
            if '@' in pat:
                if deny:
                    return True
                continue
            if any(fnmatch.fnmatchcase(w, pat) for w in who):
                return True
        return False

    def flat(key):
        return [x for v in vals.get(key, []) for x in v.split() if x != 'none']

    if hit(flat('denyusers'), [name], True) or hit(flat('denygroups'), groups, True):
        return False
    au, ag = flat('allowusers'), flat('allowgroups')
    if au and not hit(au, [name], False) and not (ag and hit(ag, groups, False)):
        return False
    if ag and not hit(ag, groups, False) and not (au and hit(au, [name], False)):
        return False
    return True


def _access_match_blocks_allow_password():
    """Names of sshd files whose Match block turns password or keyboard-interactive sign-in on for
    some users. They stay in force after our global lines, so the operator is told."""
    files, hits = [ACCESS_SSHD_MAIN], []
    try:
        files += [os.path.join(ACCESS_SSHD_DIR, n) for n in sorted(os.listdir(ACCESS_SSHD_DIR)) if n.endswith('.conf')]
    except OSError:
        pass
    for path in files:
        if path == ACCESS_SSHD_KEYS_ONLY:
            continue
        try:
            with open(path, errors='replace') as f:
                lines = f.read().splitlines()
        except OSError:
            continue
        in_match = False
        for ln in lines:
            ln = ln.strip()
            if _ACCESS_MATCH_LINE.match(ln):
                in_match = True
            elif in_match and re.match(r'(passwordauthentication|kbdinteractiveauthentication|challengeresponseauthentication)'
                                       r'(\s+|\s*=\s*)yes\b', ln, re.I):
                hits.append(os.path.basename(path))
                break
    return hits


def _access_keys_only_check():
    """(allowed, reason or '', names of accounts with a usable key). Changes nothing."""
    if not os.path.exists(ACCESS_SSHD_DROPIN):
        return False, 'Hardened is not on, or sshd was not changed by it: turn Hardened on first', []
    vals, err = _access_sshd_all_values()
    if err:
        return False, err, []
    one = {k: v[0].lower() for k, v in vals.items()}
    if one.get('pubkeyauthentication', 'yes') != 'yes':
        return False, 'PubkeyAuthentication is not yes in the sshd config, so keys cannot work', []
    ak_cmd = one.get('authorizedkeyscommand', 'none')
    if ak_cmd not in ('none', ''):
        return False, 'AuthorizedKeysCommand is set (keys come from a program): keys cannot be checked here', []
    if one.get('authenticationmethods', 'any') != 'any':
        return False, 'AuthenticationMethods is set in the sshd config: it needs a person to review it', []
    patterns = [t for v in vals.get('authorizedkeysfile', ['.ssh/authorized_keys .ssh/authorized_keys2'])
                for t in v.split()]
    strict = one.get('strictmodes', 'yes') != 'no'
    root_ok = one.get('permitrootlogin', 'prohibit-password') in ('yes', 'prohibit-password', 'without-password')
    found = []
    for acct in _access_admin_accounts(root_ok):
        if not _access_sshd_lets_in(acct, vals):
            continue
        if _access_account_keys(acct, patterns, strict) > 0:
            found.append(acct[0])
    if not found:
        return False, ('no admin account has a usable SSH key: root (when sshd lets root in by key) and the '
                       'members of sudo, wheel or admin were checked. Add a public key to ~/.ssh/authorized_keys '
                       '(owned by that user, not writable by group or others) first'), []
    return True, '', found


def _access_kbd_key(eff):
    """(option name to write, live value). OpenSSH before 8.7 knows only ChallengeResponseAuthentication
    and prints that name in `sshd -T`."""
    if 'kbdinteractiveauthentication' in eff or 'challengeresponseauthentication' not in eff:
        return 'KbdInteractiveAuthentication', eff.get('kbdinteractiveauthentication', '').lower()
    return 'ChallengeResponseAuthentication', eff.get('challengeresponseauthentication', '').lower()


def _access_keys_only_state():
    """The switch as it is on the box now. The file is the truth."""
    try:
        with open(ACCESS_SSHD_KEYS_ONLY) as f:
            body = f.read()
        present, matches = True, body in (_access_keys_only_text(), _access_keys_only_text('ChallengeResponseAuthentication'))
    except OSError:
        present = matches = False
    in_effect = None
    if present:
        eff, _l, err = _access_sshd_effective()
        in_effect = (not err and eff.get('passwordauthentication', '').lower() == 'no'
                     and _access_kbd_key(eff)[1] == 'no')
    return {'present': present, 'matches': matches, 'in_effect': in_effect}


def _access_keys_only_take_back(why):
    """Remove the file, reload, and say what happened. The text goes into the error."""
    try:
        gone = _access_remove(ACCESS_SSHD_KEYS_ONLY)
    except OSError as e:
        return f'{why} | AND THE FILE COULD NOT BE REMOVED: {e}'
    note = ''
    if gone:
        ok, text = _access_sshd_reload()
        if not ok:
            note = ' | reload after the removal failed: ' + text
    return why + note + _access_sshd_after_rollback()


def _access_keys_only_on():
    if _access_keys_only_state()['present']:
        st = _access_keys_only_state()
        if st['matches'] and st['in_effect']:
            return {'ok': True, 'keys_only': st, 'notes': ['SSH keys only was already on']}
    allowed, why, who = _access_keys_only_check()
    if not allowed:
        return {'ok': False, 'refused': True, 'error': why[:600]}
    sshd = _access_sshd_bin()
    _eff0, listen0, err0 = _access_sshd_effective()
    if err0:
        return {'ok': False, 'refused': True, 'error': err0[:300]}
    if _access_sshd_unit() is not None and not _access_probe_targets(listen0):
        return {'ok': False, 'refused': True,
                'error': 'sshd listens on no address of this box that can be probed: sshd not changed'}
    kbd = _access_kbd_key(_eff0)[0]
    try:
        _write_root_file(ACCESS_SSHD_KEYS_ONLY, _access_keys_only_text(kbd).encode(), 0o600)
        _access_restorecon(ACCESS_SSHD_KEYS_ONLY)
        rc, out = _access_run([sshd, '-t'])
        if rc != 0:
            return {'ok': False, 'error': _access_keys_only_take_back('sshd -t rejected the file: ' + out[-300:])[:900]}
        eff, listen, err = _access_sshd_effective()
        if err:
            return {'ok': False, 'error': _access_keys_only_take_back(err)[:900]}
        bad = [k for k in ('passwordauthentication', kbd.lower())
               if eff.get(k, '').lower() != 'no']
        if bad:
            return {'ok': False, 'refused': True, 'error': _access_keys_only_take_back(
                'an earlier setting wins, so password sign-in would stay on (%s is %s)' % (
                    bad[0], eff.get(bad[0], 'not set')))[:900]}
        ok, text = _access_sshd_reload()
        if not ok:
            return {'ok': False, 'error': _access_keys_only_take_back(text)[:900]}
        ok, text = _access_sshd_probe(listen)
        if not ok:
            return {'ok': False, 'error': _access_keys_only_take_back(
                'sshd does not answer after the reload (' + text + ')')[:900]}
    except Exception as e:                       # a timeout or an OSError part-way is a failed step too
        return {'ok': False, 'error': _access_keys_only_take_back(f'{type(e).__name__}: {str(e)[:200]}')[:900]}
    notes = ['SSH keys only is on; keys found for: ' + ', '.join(who)]
    mb = _access_match_blocks_allow_password()
    if mb:
        notes.append('a Match block in %s still lets some users sign in with a password' % ', '.join(sorted(set(mb))))
    return {'ok': True, 'keys_only': _access_keys_only_state(), 'notes': notes}


def _access_keys_only_off():
    try:
        gone = _access_remove(ACCESS_SSHD_KEYS_ONLY)
    except OSError as e:
        return {'ok': False, 'error': f'{ACCESS_SSHD_KEYS_ONLY}: {e}'}
    if gone:
        ok, text = _access_sshd_reload()
        if not ok:
            return {'ok': False, 'error': text[:300]}
    return {'ok': True, 'keys_only': _access_keys_only_state(),
            'notes': ['SSH keys only is off'] if gone else []}


# ── Account lockout and password rules (ops #2977 item 3) ─────────────────────────────────────
# An opt-in switch on top of Hardened. We never hand-edit /etc/pam.d. The OS tool does it:
#   Debian, Ubuntu  pam-auth-update with two profiles we ship (check before the password, count after)
#   Rocky, RHEL     authselect enable-feature with-faillock
# Values go in /etc/security/faillock.conf (a marked block, other lines kept) and
# /etc/security/pwquality.conf.d/99-infra-tak.conf. Root is never locked (no even_deny_root) and
# SSH key sign-in does not run the PAM auth stack, so an admin with a key cannot be shut out.
ACCESS_PAM_FAILLOCK_CONF = '/etc/security/faillock.conf'
ACCESS_PAM_PWQUALITY = '/etc/security/pwquality.conf.d/99-infra-tak.conf'
ACCESS_PAM_PROFILE_DIR = '/usr/share/pam-configs'
ACCESS_PAM_PROFILE_NAMES = ('infra-tak-faillock-pre', 'infra-tak-faillock')    # before the password, after it
ACCESS_PAM_PROFILES = {
    'infra-tak-faillock-pre': (
        'Name: infra-TAK account lockout (check before the password)\n'
        'Default: no\n'
        'Priority: 512\n'
        'Auth-Type: Primary\n'
        'Auth:\n'
        '\trequisite\t\t\tpam_faillock.so preauth\n'),
    'infra-tak-faillock': (
        'Name: infra-TAK account lockout (count failures)\n'
        'Default: no\n'
        'Priority: 0\n'
        'Auth-Type: Primary\n'
        'Auth:\n'
        '\t[default=die]\t\t\tpam_faillock.so authfail\n'
        'Account-Type: Primary\n'
        'Account:\n'
        '\trequired\t\t\tpam_faillock.so\n'),
}
ACCESS_PAM_AUTH = {'debian': '/etc/pam.d/common-auth', 'rhel': '/etc/pam.d/system-auth'}
ACCESS_PAM_ACCOUNT = {'debian': '/etc/pam.d/common-account', 'rhel': '/etc/pam.d/system-auth'}
ACCESS_PAM_PASSWORD = {'debian': '/etc/pam.d/common-password', 'rhel': '/etc/pam.d/system-auth'}
ACCESS_PAM_STATE = '/var/lib/takwerx-broker/pam-policy.json'
ACCESS_PAM_MODULE_GLOBS = ('/lib/*/security/pam_faillock.so', '/usr/lib/*/security/pam_faillock.so',
                           '/lib*/security/pam_faillock.so', '/usr/lib*/security/pam_faillock.so')
ACCESS_PAM_DENY = 5            # failed tries before the lock
ACCESS_PAM_UNLOCK = 900        # seconds locked, and the window the tries count in
ACCESS_PAM_MINLEN = 12
ACCESS_PAM_MINCLASS = 3
ACCESS_PAM_BEGIN = '# BEGIN infra-TAK (ops #2977): written by the Hardened account lockout switch'
ACCESS_PAM_END = '# END infra-TAK'
ACCESS_PAM_TOOL_TIMEOUT = 120


def _access_pam_family():
    return _wazuh_family()


def _access_read_text(path, limit=1 << 20):
    """Text of a plain file root owns (no link followed), or None."""
    fd, st = _access_open(path)
    if fd is None:
        return None
    if not stat.S_ISREG(st.st_mode):
        os.close(fd)
        return None
    try:
        with os.fdopen(fd, 'rb') as f:
            return f.read(limit).decode('utf-8', 'replace')
    except OSError:
        return None


ACCESS_PAM_AUTHSELECT_DIR = '/etc/authselect/'


def _access_pam_stack_text(path):
    """Text of a PAM stack file. On Rocky and RHEL /etc/pam.d/system-auth is a link into
    /etc/authselect: follow it only there, never anywhere else."""
    try:
        if path and os.path.islink(path):
            real = os.path.realpath(path)
            if real.startswith(ACCESS_PAM_AUTHSELECT_DIR):
                path = real
    except OSError:
        return None
    return _access_read_text(path)


def _access_pam_conf_lines():
    return ['deny = %d' % ACCESS_PAM_DENY, 'fail_interval = %d' % ACCESS_PAM_UNLOCK,
            'unlock_time = %d' % ACCESS_PAM_UNLOCK]


def _access_pam_block():
    return ACCESS_PAM_BEGIN + '\n' + ''.join(ln + '\n' for ln in _access_pam_conf_lines()) + ACCESS_PAM_END + '\n'


def _access_pam_strip(text):
    """The file text without our marked block."""
    lines = text.splitlines(True)
    out, skip = [], False
    for i, ln in enumerate(lines):
        s = ln.strip()
        # A BEGIN line with no END after it is a hand edit: drop the marker line only, never the rest.
        if s == ACCESS_PAM_BEGIN and any(x.strip() == ACCESS_PAM_END for x in lines[i + 1:]):
            skip = True
            continue
        if skip:
            if s == ACCESS_PAM_END:
                skip = False
            continue
        if s == ACCESS_PAM_BEGIN:
            continue
        out.append(ln)
    return ''.join(out)


def _access_pam_pw_text():
    return ('# Written by infra-TAK (ops #2977). Turn the account lockout switch off in the console to remove.\n'
            'minlen = %d\nminclass = %d\n' % (ACCESS_PAM_MINLEN, ACCESS_PAM_MINCLASS))


def _access_pam_conf_write():
    old = _access_read_text(ACCESS_PAM_FAILLOCK_CONF)
    if old is None and os.path.lexists(ACCESS_PAM_FAILLOCK_CONF):
        raise OSError('%s is not a plain file root owns' % ACCESS_PAM_FAILLOCK_CONF)
    base = _access_pam_strip(old or '')
    if base and not base.endswith('\n'):
        base += '\n'
    _write_root_file(ACCESS_PAM_FAILLOCK_CONF, (base + _access_pam_block()).encode(), 0o644)
    _access_restorecon(ACCESS_PAM_FAILLOCK_CONF)


def _access_pam_conf_remove():
    old = _access_read_text(ACCESS_PAM_FAILLOCK_CONF)
    if old is None or ACCESS_PAM_BEGIN not in old:
        return
    rest = _access_pam_strip(old)
    if rest.strip():
        _write_root_file(ACCESS_PAM_FAILLOCK_CONF, rest.encode(), 0o644)
    else:
        _access_remove(ACCESS_PAM_FAILLOCK_CONF)


def _access_pam_state_load():
    txt = _access_read_text(ACCESS_PAM_STATE, 4096)
    try:
        d = json.loads(txt) if txt else {}
    except ValueError:
        d = {}
    return d if isinstance(d, dict) else {}


def _access_pam_active_lines(text):
    return [ln.strip() for ln in (text or '').splitlines() if ln.strip() and not ln.strip().startswith('#')]


def _access_pam_stack_ok(auth, account):
    """Debian: preauth sits before the first pam_unix line, authfail after it, and the account line is there."""
    lines = _access_pam_active_lines(auth)
    unix = [i for i, ln in enumerate(lines) if 'pam_unix.so' in ln]
    pre = [i for i, ln in enumerate(lines) if 'pam_faillock.so' in ln and 'preauth' in ln]
    fail = [i for i, ln in enumerate(lines) if 'pam_faillock.so' in ln and 'authfail' in ln]
    if not unix or not pre or not fail or not (pre[0] < unix[0] < fail[0]):
        return False
    return any('pam_faillock.so' in ln for ln in _access_pam_active_lines(account))


def _access_pam_state():
    """The switch as it is on the box now. Reads files only; never raises."""
    try:
        fam = _access_pam_family()
        auth = _access_pam_stack_text(ACCESS_PAM_AUTH.get(fam, '')) if fam in ACCESS_PAM_AUTH else None
        in_stack = 'pam_faillock.so' in _access_pam_active_lines_text(auth)
        if fam == 'debian':
            ours = all(os.path.exists(os.path.join(ACCESS_PAM_PROFILE_DIR, n)) for n in ACCESS_PAM_PROFILE_NAMES)
        else:
            ours = bool(_access_pam_state_load().get('authselect'))
        conf = ACCESS_PAM_BEGIN in (_access_read_text(ACCESS_PAM_FAILLOCK_CONF) or '')
        pw = os.path.exists(ACCESS_PAM_PWQUALITY)
        pwtext = _access_pam_stack_text(ACCESS_PAM_PASSWORD.get(fam, '')) if fam in ACCESS_PAM_PASSWORD else None
        return {'present': bool(ours or conf or pw), 'ours': ours, 'conf': conf, 'password_rules': pw,
                'in_effect': bool(ours and in_stack and conf), 'lockout_in_stack': in_stack,
                'pwquality_in_stack': 'pam_pwquality.so' in _access_pam_active_lines_text(pwtext),
                'deny': ACCESS_PAM_DENY, 'unlock_seconds': ACCESS_PAM_UNLOCK,
                'minlen': ACCESS_PAM_MINLEN, 'minclass': ACCESS_PAM_MINCLASS}
    except Exception:
        return {'present': False, 'ours': False, 'conf': False, 'password_rules': False, 'in_effect': False,
                'lockout_in_stack': False, 'pwquality_in_stack': False}


def _access_pam_active_lines_text(text):
    return '\n'.join(_access_pam_active_lines(text))


def _access_authselect_features(tool):
    """(ok, set of enabled features, text). ok is False when authselect has no configuration."""
    rc, out = _access_pkg_run([tool, 'current'], ACCESS_PAM_TOOL_TIMEOUT)
    if rc != 0 or 'Profile ID' not in out:
        return False, set(), out[-200:]
    feats = {ln.strip()[1:].strip() for ln in out.splitlines() if ln.strip().startswith('- ')}
    return True, feats, out


def _access_pam_check():
    """(allowed, reason or '', names of admin accounts with a usable SSH key). Changes nothing."""
    fam = _access_pam_family()
    if fam not in ('debian', 'rhel'):
        return False, 'this server has no apt-get or dnf: PAM not changed', []
    allowed, why, who = _access_keys_only_check()
    if not allowed:
        return False, ('an admin must be able to sign in with an SSH key first (a key sign-in is never '
                       'blocked by the lockout): ' + why), []
    if not any(glob.glob(g) for g in ACCESS_PAM_MODULE_GLOBS):
        return False, 'pam_faillock.so is not installed on this server: PAM not changed', []
    ours = _access_pam_state()['ours']
    if fam == 'debian':
        if not shutil.which('pam-auth-update', path=BROKER_TRUSTED_PATH) or not os.path.isdir(ACCESS_PAM_PROFILE_DIR):
            return False, 'pam-auth-update is not on this server: PAM not changed', []
        auth = _access_pam_stack_text(ACCESS_PAM_AUTH['debian'])
        acct = _access_pam_stack_text(ACCESS_PAM_ACCOUNT['debian'])
        for txt in (auth, acct):
            if txt is None or 'pam_unix.so' not in txt or '"Primary" block' not in txt:
                return False, ('the PAM files are not the ones pam-auth-update writes (set up by hand?): '
                               'PAM not changed'), []
        if 'pam_faillock.so' in _access_pam_active_lines_text(auth) and not ours:
            return False, 'the server already has an account lockout set up outside Hardened: PAM not changed', []
    else:
        tool = shutil.which('authselect', path=BROKER_TRUSTED_PATH)
        if not tool:
            return False, 'authselect is not on this server: PAM not changed', []
        ok, feats, text = _access_authselect_features(tool)
        if not ok:
            return False, 'authselect has no active profile (%s): PAM not changed' % text[:120], []
        rc, out = _access_pkg_run([tool, 'check'], ACCESS_PAM_TOOL_TIMEOUT)
        if rc != 0:
            return False, 'authselect check fails (%s): PAM not changed' % out[-120:].replace('\n', ' '), []
        auth = _access_pam_stack_text(ACCESS_PAM_AUTH['rhel'])
        if ('with-faillock' in feats or 'pam_faillock.so' in _access_pam_active_lines_text(auth)) and not ours:
            return False, 'the server already has an account lockout set up outside Hardened: PAM not changed', []
    return True, '', who


def _access_pam_remove_all():
    """Take everything back. Returns a list of problems (empty when clean). A no-op when we never turned it on."""
    problems = []
    fam = _access_pam_family()
    if fam == 'debian':
        have = [n for n in ACCESS_PAM_PROFILE_NAMES if os.path.exists(os.path.join(ACCESS_PAM_PROFILE_DIR, n))]
        if have:
            tool = shutil.which('pam-auth-update', path=BROKER_TRUSTED_PATH)
            if not tool:
                problems.append('pam-auth-update is missing: the lockout profiles stay')
            else:
                for n in have:
                    rc, out = _access_pkg_run([tool, '--remove', n], ACCESS_PAM_TOOL_TIMEOUT)
                    if rc != 0 and 'pam_faillock.so' in _access_pam_active_lines_text(
                            _access_pam_stack_text(ACCESS_PAM_AUTH['debian'])):
                        problems.append('pam-auth-update --remove %s: %s' % (n, out[-120:].replace('\n', ' ')))
            if not problems:
                for n in have:
                    try:
                        _access_remove(os.path.join(ACCESS_PAM_PROFILE_DIR, n))
                    except OSError as e:
                        problems.append('%s: %s' % (n, e))
    elif fam == 'rhel' and _access_pam_state_load().get('authselect'):
        tool = shutil.which('authselect', path=BROKER_TRUSTED_PATH)
        if not tool:
            problems.append('authselect is missing: the lockout feature stays')
        else:
            ok, feats, text = _access_authselect_features(tool)
            if ok and 'with-faillock' in feats:
                rc, out = _access_pkg_run([tool, 'disable-feature', 'with-faillock'], ACCESS_PAM_TOOL_TIMEOUT)
                if rc != 0:
                    problems.append('authselect disable-feature: %s' % out[-120:].replace('\n', ' '))
            if not problems:
                try:
                    _access_remove(ACCESS_PAM_STATE)
                except OSError as e:
                    problems.append('%s: %s' % (ACCESS_PAM_STATE, e))
    if problems:               # the stack may still call pam_faillock: keep our values in place
        return problems
    for fn in (_access_pam_conf_remove, lambda: _access_remove(ACCESS_PAM_PWQUALITY)):
        try:
            fn()
        except OSError as e:
            problems.append(str(e)[:120])
    return problems


def _access_pam_take_back(why):
    problems = _access_pam_remove_all()
    if problems:
        return why + ' | NOT ALL PUT BACK: ' + '; '.join(problems)[:300]
    return why


def _access_pam_on():
    stt = _access_pam_state()
    if stt['ours'] and stt['in_effect']:
        return {'ok': True, 'pam_policy': stt, 'notes': ['Account lockout and password rules were already on']}
    allowed, why, who = _access_pam_check()
    if not allowed:
        return {'ok': False, 'refused': True, 'error': why[:600]}
    fam = _access_pam_family()
    try:
        _access_pam_conf_write()
        _write_root_file(ACCESS_PAM_PWQUALITY, _access_pam_pw_text().encode(), 0o644)
        _access_restorecon(ACCESS_PAM_PWQUALITY)
        if fam == 'debian':
            tool = shutil.which('pam-auth-update', path=BROKER_TRUSTED_PATH)
            for n in ACCESS_PAM_PROFILE_NAMES:
                _write_root_file(os.path.join(ACCESS_PAM_PROFILE_DIR, n), ACCESS_PAM_PROFILES[n].encode(), 0o644)
                _access_restorecon(os.path.join(ACCESS_PAM_PROFILE_DIR, n))
            for n in ACCESS_PAM_PROFILE_NAMES:
                rc, out = _access_pkg_run([tool, '--enable', n], ACCESS_PAM_TOOL_TIMEOUT)
                if rc != 0:
                    return {'ok': False, 'error': _access_pam_take_back(
                        'pam-auth-update --enable %s failed: %s' % (n, out[-200:].replace('\n', ' ')))[:900]}
            if not _access_pam_stack_ok(_access_pam_stack_text(ACCESS_PAM_AUTH['debian']),
                                        _access_pam_stack_text(ACCESS_PAM_ACCOUNT['debian'])):
                return {'ok': False, 'error': _access_pam_take_back(
                    'the PAM files do not look right after the change (local edits kept pam-auth-update out?)')[:900]}
        else:
            tool = shutil.which('authselect', path=BROKER_TRUSTED_PATH)
            _write_root_file(ACCESS_PAM_STATE, json.dumps({'authselect': True}).encode(), 0o600)
            rc, out = _access_pkg_run([tool, 'enable-feature', 'with-faillock'], ACCESS_PAM_TOOL_TIMEOUT)
            if rc != 0:
                return {'ok': False, 'error': _access_pam_take_back(
                    'authselect enable-feature with-faillock failed: ' + out[-200:].replace('\n', ' '))[:900]}
            rc, out = _access_pkg_run([tool, 'check'], ACCESS_PAM_TOOL_TIMEOUT)
            auth = _access_pam_stack_text(ACCESS_PAM_AUTH['rhel'])
            if rc != 0 or 'pam_faillock.so' not in _access_pam_active_lines_text(auth):
                return {'ok': False, 'error': _access_pam_take_back(
                    'authselect check fails or pam_faillock is not in the stack after the change')[:900]}
    except Exception as e:                       # a timeout or an OSError part-way is a failed step too
        return {'ok': False, 'error': _access_pam_take_back('%s: %s' % (type(e).__name__, str(e)[:200]))[:900]}
    stt = _access_pam_state()
    notes = ['Account lockout is on: %d failed tries lock a password sign-in for %d minutes (root is never '
             'locked; SSH key sign-in is not blocked, but a locked account cannot use sudo with a password until the time ends). Password rules: at least %d characters, %d kinds.'
             % (ACCESS_PAM_DENY, ACCESS_PAM_UNLOCK // 60, ACCESS_PAM_MINLEN, ACCESS_PAM_MINCLASS)]
    if not stt['pwquality_in_stack']:
        notes.append('pam_pwquality is not in the password stack of this server: the password rules do not apply')
    return {'ok': True, 'pam_policy': stt, 'notes': notes}


def _access_pam_off():
    problems = _access_pam_remove_all()
    if problems:
        return {'ok': False, 'error': '; '.join(problems)[:600]}
    return {'ok': True, 'pam_policy': _access_pam_state(), 'notes': ['Account lockout and password rules are off']}



# ── auditd (ops #2977 item 2): Hardened installs auditd and turns it on where the OS has not ──
# Fixed argv only. No package name, path or option comes from a request. Revert leaves auditd
# alone (you do not un-audit; on Rocky and RHEL systemd refuses to stop auditd anyway).
ACCESS_AUDITD_APT_LOCK_WAIT = 300
ACCESS_AUDITD_INSTALL_TIMEOUT = 600


def _access_pkg_run(argv, timeout=600):
    """Run a package manager with a fixed argv. Absolute binary, fixed environment."""
    exe = shutil.which(os.path.basename(argv[0]), path=BROKER_TRUSTED_PATH)
    if not exe:
        return 127, f'{argv[0]} not found'
    env = {'PATH': BROKER_TRUSTED_PATH, 'LC_ALL': 'C', 'DEBIAN_FRONTEND': 'noninteractive'}
    try:
        r = subprocess.run([exe] + list(argv[1:]), capture_output=True, text=True, timeout=timeout,
                           cwd='/', env=env)
    except subprocess.TimeoutExpired:
        return 124, f'{argv[0]} did not finish in {timeout}s'
    except OSError as e:
        return 126, f'{argv[0]} could not run: {e}'
    return r.returncode, ((r.stdout or '') + (r.stderr or '')).strip()


def _access_auditd_state():
    """What auditd looks like now: installed, active (running), enabled (starts at boot)."""
    installed = bool(shutil.which('auditd', path=BROKER_TRUSTED_PATH))
    sc = shutil.which('systemctl', path=BROKER_TRUSTED_PATH)
    active = enabled = False
    if installed and sc:
        try:
            rc, out = _access_run([sc, 'is-active', 'auditd'], timeout=20)
            active = rc == 0 and out.strip() == 'active'
            rc, out = _access_run([sc, 'is-enabled', 'auditd'], timeout=20)
            enabled = rc == 0 and out.strip().split('\n')[0] in ('enabled', 'enabled-runtime', 'static',
                                                                    'alias', 'indirect', 'generated')
        except (OSError, subprocess.TimeoutExpired):
            pass
    return {'installed': installed, 'active': active, 'enabled': enabled}


def _access_auditd_install():
    """Install the package with a fixed argv. Returns an error text, or '' when it worked."""
    fam = _wazuh_family()
    if fam == 'debian':
        install = ['apt-get', '-o', f'DPkg::Lock::Timeout={ACCESS_AUDITD_APT_LOCK_WAIT}',
                   'install', '-y', '-q', 'auditd']
        rc, out = _access_pkg_run(install, ACCESS_AUDITD_INSTALL_TIMEOUT)
        if rc != 0 and 'Unable to locate package' in out:     # a box that never ran apt-get update
            _access_pkg_run(['apt-get', '-o', f'DPkg::Lock::Timeout={ACCESS_AUDITD_APT_LOCK_WAIT}',
                             'update', '-q'], ACCESS_AUDITD_INSTALL_TIMEOUT)
            rc, out = _access_pkg_run(install, ACCESS_AUDITD_INSTALL_TIMEOUT)
    elif fam == 'rhel':
        mgr = 'dnf' if shutil.which('dnf', path=BROKER_TRUSTED_PATH) else 'yum'
        rc, out = _access_pkg_run([mgr, '-y', '-q', 'install', 'audit'], ACCESS_AUDITD_INSTALL_TIMEOUT)
    else:
        return 'no apt-get or dnf on this server'
    if rc != 0:
        return ('the package install failed: ' + out[-200:].replace('\n', ' '))[:260]
    return ''


def _access_auditd_apply():
    """Idempotent. Never a failure of the whole Hardened apply: a box that cannot get the package
    (no network, no repo) answers ok with `skipped` text and the console shows it."""
    notes = []
    stt = _access_auditd_state()
    if not stt['installed']:
        err = _access_auditd_install()
        stt = _access_auditd_state()
        if err or not stt['installed']:
            return {'ok': True, 'auditd': stt, 'skipped': err or 'auditd is not on the server after the install',
                    'notes': notes}
        notes.append('auditd installed')
    sc = shutil.which('systemctl', path=BROKER_TRUSTED_PATH)
    if not sc:
        return {'ok': True, 'auditd': stt, 'skipped': 'no systemctl on this server', 'notes': notes}
    problems = []
    try:
        if not stt['enabled']:
            rc, out = _access_run([sc, 'enable', 'auditd'], timeout=60)
            if rc != 0 and not _access_auditd_state()['enabled']:
                problems.append('enable: ' + out[-120:].replace('\n', ' '))
            else:
                notes.append('auditd enabled at boot')
        if not stt['active']:
            rc, out = _access_run([sc, 'start', 'auditd'], timeout=60)
            if rc != 0 and not _access_auditd_state()['active']:
                problems.append('start: ' + out[-120:].replace('\n', ' '))
            else:
                notes.append('auditd started')
    except (OSError, subprocess.TimeoutExpired) as e:
        problems.append(f'{type(e).__name__}: {str(e)[:100]}')
    stt = _access_auditd_state()
    out = {'ok': True, 'auditd': stt, 'notes': notes}
    if problems or not stt['active']:
        out['skipped'] = ('auditd is not running: ' + '; '.join(problems))[:260]
    return out


def _do_access_harden(req):
    action = req.get('action')
    with _ACCESS_LOCK:
        if action == 'status':
            return _access_status()
        if action == 'apply':
            return _access_apply()
        if action == 'auditd':
            return _access_auditd_apply()
        if action == 'ssh_keys_only_check':
            allowed, why, who = _access_keys_only_check()
            return {'ok': True, 'allowed': allowed, 'reason': why[:600], 'accounts': who,
                    'keys_only': _access_keys_only_state()}
        if action == 'ssh_keys_only_on':
            return _access_keys_only_on()
        if action == 'ssh_keys_only_off':
            return _access_keys_only_off()
        if action == 'pam_policy_check':
            allowed, why, who = _access_pam_check()
            return {'ok': True, 'allowed': allowed, 'reason': why[:600], 'accounts': who,
                    'pam_policy': _access_pam_state()}
        if action == 'pam_policy_on':
            return _access_pam_on()
        if action == 'pam_policy_off':
            return _access_pam_off()
        problems = _access_revert_files(_access_state_load())
        if not problems:
            _access_remove(ACCESS_STATE)
        return {'ok': not problems, 'reverted': True,
                **({'error': '; '.join(problems)[:300]} if problems else {})}


# ── Wazuh SERVER (SIEM phase 2a): manager, indexer and dashboard as three containers ───────
# ops #1421. Security approved the design on ops #1422 (Nov 28, 2026: Q1 to Q6, G1 to G6).
# One op, `wazuh_server`, with FIXED actions. There is no generic exec, no free argv, no path in
# any request, no `docker run` with caller text:
#   preflight       read only: arch, free RAM and disk, Docker, ports, what is already here
#   install         make /opt/infratak-wazuh: certificates, passwords, config files, compose file
#                   (rendered from ONE template below), the sysctl file, the port guard files
#   pull            `docker pull` of one of the three pinned images (by digest)
#   up / down       `docker compose up -d` / `stop` on the one compose file
#   status          container states, disk use, whether the enrollment window is open
#   enroll_open     new enrollment password, port 1515 open to the named addresses for 15 minutes
#   enroll_close    new random password (kept secret), port 1515 closed again
#   allow           replace the list of addresses allowed to reach port 1514
#   read_alerts     the tail of alerts.json, opened with no link at any step, size capped (G1)
#   prune           delete rotated manager log files older than 14 days (disk)
#   uninstall       remove the containers, files, guard and sysctl file; data only with `purge`
# Fleet constants, never operator fields: image digests, memory limits, ports, retention, paths.
# The operator fields are the allow-list addresses, the server address (certificate name) and
# the typed `purge` flag. Each is validated here; the console's checks are not trusted.
WSRV_VERSION = '4.14.12'
WSRV_HOME = '/opt/infratak-wazuh'
WSRV_PROJECT = 'infratak-wazuh'
WSRV_COMPOSE = WSRV_HOME + '/compose.yml'
WSRV_SYSCTL = '/etc/sysctl.d/99-infratak-wazuh.conf'
WSRV_SYSCTL_TEXT = 'vm.max_map_count=262144\n'
WSRV_GUARD_SCRIPT = '/usr/local/sbin/infratak-wazuh-guard'
WSRV_GUARD_UNIT_NAME = 'infratak-wazuh-guard.service'
WSRV_GUARD_UNIT = '/etc/systemd/system/' + WSRV_GUARD_UNIT_NAME
WSRV_ALERTS = WSRV_HOME + '/logs/alerts/alerts.json'
WSRV_ARCHES = ('x86_64',)            # arm64 images exist but no box has run them: not offered yet
WSRV_MIN_RAM_MB = 8192               # Wazuh's table for server + indexer + dashboard on one host
WSRV_MIN_DISK_GB = 30               # free; the indexer stops writing at 10 GB free, so at least 20 GB to work in
WSRV_WINDOW_SECONDS = 15 * 60        # port 1515 stays open this long after enroll_open
WSRV_WATCH_SECONDS = 60              # the broker checks the open window and the guard rules this often (Security W2, W6)
WSRV_GUARD_CHAINS = ((1514, 'INFRATAK-WAZUHEV'), (1515, 'INFRATAK-WAZUHENR'))
WSRV_LOG_KEEP_DAYS = 14
WSRV_MAX_ALLOW = 64
WSRV_ALERTS_MAX_BYTES = 256 * 1024
WSRV_ALERTS_MAX_LINE = 16 * 1024
WSRV_CONFIRM_PURGE = 'delete wazuh data'
# manifest-list digests (amd64 + arm64), read from Docker Hub on Dec 28, 2026 (4.14.12, ops #2812). The pin moves only
# through an [upgrade] issue and a full test (Security Q5).
WSRV_IMAGES = {
    'manager': 'wazuh/wazuh-manager:4.14.12@sha256:f7886406c49da4aa4fe3636f3e9e2d564c8b97c45e72c28d6c73f011114a2290',
    'indexer': 'wazuh/wazuh-indexer:4.14.12@sha256:0f2510adb97bd9fb7032138728c4cb71bc296824f6f399a7fd3412ff37b5dfcf',
    'dashboard': 'wazuh/wazuh-dashboard:4.14.12@sha256:c4e3395ac49013d4d948ddbe90614927e6753462a6796c7deda393af94c3caf8',
}
WSRV_CONTAINERS = {k: f'infratak-wazuh-{k}' for k in WSRV_IMAGES}
# Passwords Wazuh ships (every user, not only the indexer admin; Security Q2.1). A generated
# password never equals one of these, and `status` reports any file that holds one.
WSRV_DEFAULT_PASSWORDS = ('admin', 'SecretPassword', 'kibanaserver', 'wazuh', 'wazuh-wui',
                          'MyS3cr37P450r.*-', 'kibanaro', 'logstash', 'readall', 'snapshotrestore')
WSRV_DN = '/C=US/L=California/O=Wazuh/OU=Wazuh/CN='
_WSRV_UID = 0                        # who must own /opt/infratak-wazuh (a test sets its own user)
_WSRV_ACTIONS = {
    'preflight': (set(), set()),
    'install': ({'server'}, {'allow'}),
    'pull': ({'image'}, set()),
    'up': (set(), set()),
    'down': (set(), set()),
    'status': (set(), set()),
    'enroll_open': ({'addresses'}, {'replace_agent'}),
    'enroll_close': (set(), set()),
    'allow': ({'addresses'}, set()),
    'read_alerts': (set(), set()),
    'prune': (set(), set()),
    'uninstall': (set(), {'purge', 'confirm'}),
}
_WSRV_SUBDIRS = ('certs', 'config', 'secrets', 'data', 'logs')


def _wsrv_valid_ipv4(v):
    """A plain dotted IPv4 address a remote agent or the box itself could have. Not 0.0.0.0, not
    a multicast or reserved address. Never a name, never a network."""
    if not isinstance(v, str) or not re.fullmatch(r'\d{1,3}(\.\d{1,3}){3}', v):
        return False
    try:
        a = ipaddress.IPv4Address(v)
    except ValueError:
        return False
    return not (a.is_unspecified or a.is_multicast or a.is_reserved or a.is_link_local) \
        and str(a) == v


def _wsrv_valid_addresses(v, allow_empty=True):
    if not isinstance(v, list) or len(v) > WSRV_MAX_ALLOW or (not v and not allow_empty):
        return False
    return all(_wsrv_valid_ipv4(a) for a in v) and len(set(v)) == len(v)


def _wsrv_valid_server(v):
    """The name or address agents use to reach this server: it goes into the enrollment
    certificate. Same rule as the agent's server field."""
    return _wazuh_valid_server(v)


def _check_wazuh_server(req):
    action = req.get('action')
    if action not in _WSRV_ACTIONS:
        raise Denied(f'wazuh_server: unknown action {str(action)[:40]!r}')
    need, opt = _WSRV_ACTIONS[action]
    got = set(req) - {'op', 'action', 'timeout'}
    if got - need - opt:
        raise Denied(f'wazuh_server {action}: fields not allowed: {sorted(got - need - opt)}')
    if need - got:
        raise Denied(f'wazuh_server {action}: missing fields: {sorted(need - got)}')
    if action == 'install':
        if not _wsrv_valid_server(req.get('server')):
            raise Denied('wazuh_server install: the server must be a host name or IP address')
        if 'allow' in req and not _wsrv_valid_addresses(req['allow']):
            raise Denied('wazuh_server install: allow must be a list of up to 64 different IPv4 addresses')
    elif action == 'pull':
        if req.get('image') not in WSRV_IMAGES:
            raise Denied(f'wazuh_server pull: image must be one of {", ".join(WSRV_IMAGES)}')
    elif action == 'enroll_open':
        if not _wsrv_valid_addresses(req.get('addresses'), allow_empty=False):
            raise Denied('wazuh_server enroll_open: addresses must be 1 to 64 different IPv4 addresses')
        if 'replace_agent' in req and not _wsrv_valid_agent_name(req['replace_agent']):
            raise Denied('wazuh_server enroll_open: replace_agent must be one agent name (letters, digits, . _ -)')
    elif action == 'allow':
        if not _wsrv_valid_addresses(req.get('addresses')):
            raise Denied('wazuh_server allow: addresses must be a list of up to 64 different IPv4 addresses')
    elif action == 'uninstall':
        if 'purge' in req and not isinstance(req['purge'], bool):
            raise Denied('wazuh_server uninstall: purge must be true or false')
        if req.get('purge') and req.get('confirm') != WSRV_CONFIRM_PURGE:
            raise Denied('wazuh_server uninstall: deleting the alert history needs the typed confirmation')
        if 'confirm' in req and not isinstance(req['confirm'], str):
            raise Denied('wazuh_server uninstall: confirm must be text')


# ---- the one compose template. Nothing in it comes from a request. ------------------------
# Hardening (Security Q1): no privileged, no host network, no host PID, no docker.sock, no host
# bind except folders this op makes, no-new-privileges, cap_drop ALL with only the caps a box
# test proved are needed (box test, Dec 2, 2026: the indexer and the dashboard need NONE; the
# manager needs all nine it lists, each removed alone made it fail to start), memory and CPU
# limits. Passwords are NOT in the compose file, in
# `environment:` or in `env_file:` (docker inspect shows all three): each container starts through
# a small wrapper that reads a mode-600 file mounted at /run/infratak/env and then runs the
# image's own entrypoint (Security Q2.2). Ports: only 1514 and 1515 reach the host (IPv4
# only, so Docker makes no IPv6 listener); the dashboard listens on 127.0.0.1; 9200, 55000 and
# 514 are never published.
def _wsrv_compose_text():
    H = WSRV_HOME
    # A label holding a hash of the config files a container reads makes `compose up` recreate that
    # container (and only that one) when a release changes its template. The enrollment password
    # is left out on purpose: it changes through an explicit recreate.
    hx = hashlib.sha256(_wsrv_opensearch_yml().encode()).hexdigest()[:16]
    hm = hashlib.sha256(_wsrv_ossec_conf().encode()).hexdigest()[:16]
    hd = hashlib.sha256(_wsrv_dashboard_yml().encode()).hexdigest()[:16]
    return f"""# Written by infra-TAK from one fixed template. Edits are overwritten at every Install and Start.
name: {WSRV_PROJECT}
services:
  wazuh.indexer:
    image: {WSRV_IMAGES['indexer']}
    container_name: {WSRV_CONTAINERS['indexer']}
    hostname: wazuh.indexer
    restart: unless-stopped
    labels: {{com.infratak.config: "{hx}"}}
    security_opt: ["no-new-privileges:true"]
    cap_drop: ["ALL"]
    mem_limit: 3g
    cpus: 2
    environment:
      OPENSEARCH_JAVA_OPTS: "-Xms1g -Xmx1g"
    ulimits:
      memlock: {{soft: -1, hard: -1}}
      nofile: {{soft: 65536, hard: 65536}}
    volumes:
      - {H}/data/indexer:/var/lib/wazuh-indexer
      - {H}/certs/root-ca.pem:/usr/share/wazuh-indexer/config/certs/root-ca.pem:ro
      - {H}/certs/indexer.pem:/usr/share/wazuh-indexer/config/certs/wazuh.indexer.pem:ro
      - {H}/certs/indexer-key.pem:/usr/share/wazuh-indexer/config/certs/wazuh.indexer.key:ro
      - {H}/certs/admin.pem:/usr/share/wazuh-indexer/config/certs/admin.pem:ro
      - {H}/certs/admin-key.pem:/usr/share/wazuh-indexer/config/certs/admin-key.pem:ro
      - {H}/config/opensearch.yml:/usr/share/wazuh-indexer/config/opensearch.yml:ro
      - {H}/config/internal_users.yml:/usr/share/wazuh-indexer/config/opensearch-security/internal_users.yml:ro
    networks: [wazuh]
  wazuh.manager:
    image: {WSRV_IMAGES['manager']}
    container_name: {WSRV_CONTAINERS['manager']}
    hostname: wazuh.manager
    restart: unless-stopped
    labels: {{com.infratak.config: "{hm}"}}
    depends_on: [wazuh.indexer]
    security_opt: ["no-new-privileges:true"]
    cap_drop: ["ALL"]
    cap_add: ["CHOWN", "DAC_OVERRIDE", "FOWNER", "KILL", "SETGID", "SETUID", "SYS_CHROOT"]
    mem_limit: 2g
    cpus: 2
    entrypoint: ["/bin/bash", "-c", "set -a; . /run/infratak/env; set +a; exec /init"]
    environment:
      INDEXER_URL: "https://wazuh.indexer:9200"
      FILEBEAT_SSL_VERIFICATION_MODE: full
      SSL_CERTIFICATE_AUTHORITIES: /etc/ssl/root-ca.pem
      SSL_CERTIFICATE: /etc/ssl/filebeat.pem
      SSL_KEY: /etc/ssl/filebeat.key
    ulimits:
      memlock: {{soft: -1, hard: -1}}
      nofile: {{soft: 655360, hard: 655360}}
    ports:
      - "0.0.0.0:1514:1514/tcp"
      - "0.0.0.0:1515:1515/tcp"
    volumes:
      - {H}/secrets/manager.env:/run/infratak/env:ro
      - {H}/logs:/var/ossec/logs
      - {H}/certs/root-ca.pem:/etc/ssl/root-ca.pem:ro
      - {H}/certs/manager.pem:/etc/ssl/filebeat.pem:ro
      - {H}/certs/manager-key.pem:/etc/ssl/filebeat.key:ro
      - {H}/config/manager:/wazuh-config-mount:ro
      - wazuh_api_configuration:/var/ossec/api/configuration
      - wazuh_etc:/var/ossec/etc
      - wazuh_queue:/var/ossec/queue
      - wazuh_var_multigroups:/var/ossec/var/multigroups
      - wazuh_integrations:/var/ossec/integrations
      - wazuh_active_response:/var/ossec/active-response/bin
      - wazuh_agentless:/var/ossec/agentless
      - wazuh_wodles:/var/ossec/wodles
      - filebeat_etc:/etc/filebeat
      - filebeat_var:/var/lib/filebeat
    networks: [wazuh]
  wazuh.dashboard:
    image: {WSRV_IMAGES['dashboard']}
    container_name: {WSRV_CONTAINERS['dashboard']}
    hostname: wazuh.dashboard
    restart: unless-stopped
    labels: {{com.infratak.config: "{hd}"}}
    depends_on: [wazuh.indexer, wazuh.manager]
    security_opt: ["no-new-privileges:true"]
    cap_drop: ["ALL"]
    mem_limit: 1g
    cpus: 1
    entrypoint: ["/bin/bash", "-c", "set -a; . /run/infratak/env; set +a; exec /entrypoint.sh"]
    environment:
      WAZUH_API_URL: "https://wazuh.manager"
    ports:
      - "127.0.0.1:5601:5601/tcp"
    volumes:
      - {H}/secrets/dashboard.env:/run/infratak/env:ro
      - {H}/certs/dashboard.pem:/usr/share/wazuh-dashboard/certs/wazuh-dashboard.pem:ro
      - {H}/certs/dashboard-key.pem:/usr/share/wazuh-dashboard/certs/wazuh-dashboard-key.pem:ro
      - {H}/certs/root-ca.pem:/usr/share/wazuh-dashboard/certs/root-ca.pem:ro
      - {H}/config/opensearch_dashboards.yml:/usr/share/wazuh-dashboard/config/opensearch_dashboards.yml:ro
      - wazuh_dashboard_config:/usr/share/wazuh-dashboard/data/wazuh/config
      - wazuh_dashboard_custom:/usr/share/wazuh-dashboard/plugins/wazuh/public/assets/custom
    networks: [wazuh]
networks:
  wazuh:
    name: {WSRV_PROJECT}
volumes:
  wazuh_api_configuration:
  wazuh_etc:
  wazuh_queue:
  wazuh_var_multigroups:
  wazuh_integrations:
  wazuh_active_response:
  wazuh_agentless:
  wazuh_wodles:
  filebeat_etc:
  filebeat_var:
  wazuh_dashboard_config:
  wazuh_dashboard_custom:
"""


def _wsrv_opensearch_yml():
    # Our own file (option names from Wazuh's and OpenSearch's documentation). The disk
    # watermarks are ON with absolute free-space numbers: the indexer stops accepting writes
    # while the disk still has room for TAK Server (lead's disk gap, ops #1421).
    return """# Written by infra-TAK. Edits are overwritten at every Install and Start.
network.host: "0.0.0.0"
node.name: "wazuh.indexer"
cluster.name: "wazuh-cluster"
path.data: /var/lib/wazuh-indexer
path.logs: /var/log/wazuh-indexer
discovery.type: single-node
compatibility.override_main_response_version: true
plugins.security.ssl.http.pemcert_filepath: /usr/share/wazuh-indexer/config/certs/wazuh.indexer.pem
plugins.security.ssl.http.pemkey_filepath: /usr/share/wazuh-indexer/config/certs/wazuh.indexer.key
plugins.security.ssl.http.pemtrustedcas_filepath: /usr/share/wazuh-indexer/config/certs/root-ca.pem
plugins.security.ssl.transport.pemcert_filepath: /usr/share/wazuh-indexer/config/certs/wazuh.indexer.pem
plugins.security.ssl.transport.pemkey_filepath: /usr/share/wazuh-indexer/config/certs/wazuh.indexer.key
plugins.security.ssl.transport.pemtrustedcas_filepath: /usr/share/wazuh-indexer/config/certs/root-ca.pem
plugins.security.ssl.http.enabled: true
plugins.security.ssl.transport.enforce_hostname_verification: false
plugins.security.ssl.transport.resolve_hostname: false
plugins.security.ssl.http.enabled_protocols:
  - "TLSv1.2"
plugins.security.authcz.admin_dn:
  - "CN=admin,OU=Wazuh,O=Wazuh,L=California,C=US"
plugins.security.nodes_dn:
  - "CN=wazuh.indexer,OU=Wazuh,O=Wazuh,L=California,C=US"
plugins.security.restapi.roles_enabled:
  - "all_access"
  - "security_rest_api_access"
plugins.security.system_indices.enabled: true
plugins.security.allow_default_init_securityindex: true
cluster.routing.allocation.disk.threshold_enabled: true
cluster.routing.allocation.disk.watermark.enable_for_single_data_node: true
cluster.routing.allocation.disk.watermark.low: 20gb
cluster.routing.allocation.disk.watermark.high: 15gb
cluster.routing.allocation.disk.watermark.flood_stage: 10gb
"""


def _wsrv_dashboard_yml():
    return """# Written by infra-TAK. Edits are overwritten at every Install and Start.
server.host: 0.0.0.0
server.port: 5601
opensearch.hosts: https://wazuh.indexer:9200
opensearch.ssl.verificationMode: certificate
opensearch.requestHeadersWhitelist: ["securitytenant","Authorization"]
opensearch_security.multitenancy.enabled: false
opensearch_security.readonly_mode.roles: ["kibana_read_only"]
server.ssl.enabled: true
server.ssl.key: "/usr/share/wazuh-dashboard/certs/wazuh-dashboard-key.pem"
server.ssl.certificate: "/usr/share/wazuh-dashboard/certs/wazuh-dashboard.pem"
opensearch.ssl.certificateAuthorities: ["/usr/share/wazuh-dashboard/certs/root-ca.pem"]
uiSettings.overrides.defaultRoute: /app/wz-home
opensearch_security.cookie.ttl: 900000
opensearch_security.session.ttl: 900000
opensearch_security.session.keepalive: true
"""


def _wsrv_ossec_conf():
    """The manager's own configuration, written from Wazuh's reference. Differences from the
    image default, each on purpose: enrollment needs the password (use_password yes); no active
    response commands at all (Security: active response stays off); no rootcheck or file
    integrity of the container itself (the agents do that on the servers); the container-local
    cluster section is left out. Vulnerability detection is OFF: its content database is about
    11 GB on disk (queue/vd, measured on a real box, Dec 1, 2026) and is unpacked again at every
    manager start (about 4 minutes). It comes back as a separate, opt-in step with its own disk
    line, decided by the lead. `update_check` is OFF: with Wazuh's default (yes) the manager's API
    process asks https://cti.wazuh.com/api/v1/ping for new Wazuh versions at every start and then
    once a day, sending this install's random id, its version and a Wazuh user-agent (source:
    framework/wazuh/core/manager.py and api/api/signals.py, tag v4.14.11). A server on a closed
    network must not call out by itself, and the call tells the vendor that the box runs Wazuh."""
    return """<!-- Written by infra-TAK. Edits are overwritten at every Install and Start. -->
<ossec_config>
  <global>
    <update_check>no</update_check>
    <jsonout_output>yes</jsonout_output>
    <alerts_log>yes</alerts_log>
    <logall>no</logall>
    <logall_json>no</logall_json>
    <email_notification>no</email_notification>
    <agents_disconnection_time>10m</agents_disconnection_time>
    <agents_disconnection_alert_time>0</agents_disconnection_alert_time>
  </global>
  <alerts>
    <log_alert_level>3</log_alert_level>
  </alerts>
  <logging>
    <log_format>plain</log_format>
  </logging>
  <remote>
    <connection>secure</connection>
    <port>1514</port>
    <protocol>tcp</protocol>
    <queue_size>131072</queue_size>
  </remote>
  <rootcheck>
    <disabled>yes</disabled>
  </rootcheck>
  <syscheck>
    <disabled>yes</disabled>
  </syscheck>
  <sca>
    <enabled>no</enabled>
  </sca>
  <vulnerability-detection>
    <enabled>no</enabled>
  </vulnerability-detection>
  <indexer>
    <enabled>yes</enabled>
    <hosts>
      <host>https://wazuh.indexer:9200</host>
    </hosts>
    <ssl>
      <certificate_authorities>
        <ca>/etc/ssl/root-ca.pem</ca>
      </certificate_authorities>
      <certificate>/etc/ssl/filebeat.pem</certificate>
      <key>/etc/ssl/filebeat.key</key>
    </ssl>
  </indexer>
  <ruleset>
    <decoder_dir>ruleset/decoders</decoder_dir>
    <rule_dir>ruleset/rules</rule_dir>
    <decoder_dir>etc/decoders</decoder_dir>
    <rule_dir>etc/rules</rule_dir>
  </ruleset>
  <auth>
    <disabled>no</disabled>
    <port>1515</port>
    <use_source_ip>no</use_source_ip>
    <purge>yes</purge>
    <use_password>yes</use_password>
    <ciphers>HIGH:!ADH:!EXP:!MD5:!RC4:!3DES:!CAMELLIA:@STRENGTH</ciphers>
    <ssl_verify_host>no</ssl_verify_host>
    <ssl_manager_cert>etc/sslmanager.cert</ssl_manager_cert>
    <ssl_manager_key>etc/sslmanager.key</ssl_manager_key>
    <ssl_auto_negotiate>no</ssl_auto_negotiate>
  </auth>
</ossec_config>
"""


_WSRV_PW_ALPHA = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789'
_WSRV_PW_SYMBOLS = '.-_*'


def _wsrv_new_password(n=24):
    """24 characters from `secrets`: at least one upper case, lower case, digit and symbol (the
    Wazuh API asks for all four). No quote, dollar, hash, backslash or space, so the same text
    is safe in an env file and in YAML. Never one of Wazuh's shipped passwords."""
    import secrets as _secrets
    while True:
        chars = [_secrets.choice(_WSRV_PW_ALPHA + _WSRV_PW_SYMBOLS) for _ in range(n)]
        pw = ''.join(chars)
        if (any(c.isupper() for c in pw) and any(c.islower() for c in pw)
                and any(c.isdigit() for c in pw) and any(c in _WSRV_PW_SYMBOLS for c in pw)
                and pw not in WSRV_DEFAULT_PASSWORDS):
            return pw


def _wsrv_docker(args, timeout=120):
    """`docker` with a fixed argument list built by this file. Never anything from a request."""
    return _wazuh_run(['docker'] + list(args), timeout)


def _wsrv_compose(args, timeout=600):
    return _wsrv_docker(['compose', '-p', WSRV_PROJECT, '-f', WSRV_COMPOSE] + list(args), timeout)


def _wsrv_home_ok():
    """/opt/infratak-wazuh: a real directory owned by root and not writable by anyone else."""
    try:
        st = os.lstat(WSRV_HOME)
    except OSError:
        return False
    return stat.S_ISDIR(st.st_mode) and st.st_uid == _WSRV_UID and not (st.st_mode & 0o022)


def _wsrv_write(rel, data, mode, uid=0, gid=0):
    """Atomic write of one file under WSRV_HOME (relative path, no `..`), never through a link."""
    if os.path.isabs(rel) or '..' in rel.split('/'):
        raise Denied(f'wazuh_server: {rel} is not a file this op writes')
    if not _wsrv_home_ok():
        raise Denied('wazuh_server: /opt/infratak-wazuh is missing or not a root-owned folder')
    path = os.path.join(WSRV_HOME, rel)
    d = os.path.dirname(path)
    # every parent below the home must be a real folder, not a link
    cur = WSRV_HOME
    for part in os.path.relpath(d, WSRV_HOME).split('/'):
        if part in ('', '.'):
            continue
        cur = os.path.join(cur, part)
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            os.mkdir(cur, 0o750)
            st = os.lstat(cur)
        if not stat.S_ISDIR(st.st_mode):
            raise Denied(f'wazuh_server: {cur} is not a real folder')
    fd, tmp = tempfile.mkstemp(dir=d, prefix='.infratak-')
    try:
        with os.fdopen(fd, 'wb') as f:
            os.fchown(f.fileno(), uid, gid)
            os.fchmod(f.fileno(), mode)
            f.write(data if isinstance(data, bytes) else data.encode())
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        tmp = None
    finally:
        if tmp:
            try:
                os.unlink(tmp)
            except OSError:
                pass


def _wsrv_read(rel, limit=1 << 20):
    try:
        return _read_small_nofollow(os.path.join(WSRV_HOME, rel), limit).decode('utf-8', 'replace')
    except OSError:
        return None


def _wsrv_meminfo_mb():
    try:
        for ln in open('/proc/meminfo'):
            if ln.startswith('MemAvailable:'):
                return int(ln.split()[1]) // 1024
    except (OSError, ValueError, IndexError):
        pass
    return 0


def _wsrv_free_gb(path):
    p = path
    while not os.path.exists(p) and p != '/':
        p = os.path.dirname(p)
    st = os.statvfs(p)
    return (st.f_bavail * st.f_frsize) // (1 << 30)


def _wsrv_port_busy(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(('0.0.0.0', port))
        return False
    except OSError:
        return True
    finally:
        s.close()


def _wsrv_containers():
    """{name: state} of this project's containers, from Docker, never from a folder."""
    r, _ = _wsrv_docker(['ps', '-a', '--filter', f'label=com.docker.compose.project={WSRV_PROJECT}',
                         '--format', '{{.Names}}|{{.State}}|{{.Status}}'], 60)
    out = {}
    if r is not None and r.returncode == 0:
        for ln in (r.stdout or '').splitlines():
            parts = ln.split('|', 2)
            if len(parts) == 3:
                out[parts[0]] = {'state': parts[1], 'status': parts[2]}
    return out


def _wsrv_preflight():
    problems = []
    arch = os.uname().machine
    if arch not in WSRV_ARCHES:
        problems.append(f'not available on this processor type ({arch}) yet')
    ram = _wsrv_meminfo_mb()
    if ram < WSRV_MIN_RAM_MB:
        problems.append(f'this server has {ram // 1024} GiB of memory free; the Wazuh server needs '
                        f'{WSRV_MIN_RAM_MB // 1024} GiB free after TAK Server and the other modules. '
                        'Use another server.')
    disk = _wsrv_free_gb('/opt')
    if disk < WSRV_MIN_DISK_GB:
        problems.append(f'this server has {disk} GB of disk free; the Wazuh server needs {WSRV_MIN_DISK_GB} GB')
    r, _ = _wsrv_docker(['info', '--format', '{{.ServerVersion}}'], 30)
    docker_ok = bool(r and r.returncode == 0 and (r.stdout or '').strip())
    if not docker_ok:
        problems.append('Docker is not installed or not running on this server')
    # Security W2: the port guard is iptables rules in DOCKER-USER. Without iptables, or with Docker's
    # nftables firewall backend (that chain is not used there), the guard would do nothing and the
    # ports would be open to everybody. Refuse in plain words instead of installing a guard that guards nothing.
    if not shutil.which('iptables', path=BROKER_TRUSTED_PATH):
        problems.append('the iptables command is missing; the Wazuh server needs it to keep ports 1514 and 1515 '
                        'closed to other computers')
    elif docker_ok:
        fb, _ = _wsrv_docker(['info', '--format', '{{.FirewallBackend.Driver}}'], 30)
        driver = (fb.stdout or '').strip().lower() if (fb is not None and fb.returncode == 0) else ''
        if driver.startswith('nft'):
            problems.append('Docker on this server uses the nftables firewall; the Wazuh server port guard needs '
                            'the iptables one, so it would not protect ports 1514 and 1515')
    have = _wsrv_containers() if docker_ok else {}
    for port in (1514, 1515):
        if _wsrv_port_busy(port) and not have:
            problems.append(f'port {port} is already in use on this server')
    return {'ok': not problems, 'problems': problems, 'arch': arch, 'ram_free_mb': ram,
            'disk_free_gb': disk, 'docker': docker_ok, 'installed': os.path.isdir(WSRV_HOME),
            'containers': sorted(have)}


def _wsrv_raw_chain(chain):
    """The raw-table twin of a guard chain (a chain belongs to one table)."""
    return f'{chain}-RAW'


def _wsrv_raw_rule(port, chain):
    """The raw PREROUTING jump (a string for the script, split for a direct iptables call). `raw` PREROUTING
    runs before NAT and before Docker's FORWARD rules, on the port the stranger asked for. `! -i lo`: the agent
    on this server, and anything else that starts on the box, comes in on lo and is exempt, as it always was
    (DOCKER-USER never saw it). `--tcp-flags SYN,RST,ACK SYN`: only a packet that asks for a NEW connection.
    `raw` runs before connection tracking, so a match on the port alone would also take the reply packets of an
    outgoing connection that leaves from this source port (Security, ops #1422; same form as the other modules'
    port guards, infra-TAK PR 921). https://man7.org/linux/man-pages/man8/iptables-extensions.8.html (tcp)"""
    return f'-p tcp --dport {int(port)} --tcp-flags SYN,RST,ACK SYN ! -i lo -j {_wsrv_raw_chain(chain)}'


def _wsrv_raw_rule_old(port, chain):
    """The jump of the first 2a builds (the port alone). Only used to take it away: a box that got the guard
    in that form is offered Update (REVISION 3), and the script must not leave both forms in the chain."""
    return f'-p tcp --dport {int(port)} ! -i lo -j {_wsrv_raw_chain(chain)}'


def _wsrv_guard_files(ev_ips, enr_ips):
    """(script, unit): only the listed IPv4 addresses reach the Docker-published ports 1514
    (events) and 1515 (enrollment). Docker publishes around ufw and firewalld, so the rule goes in
    DOCKER-USER, matched on the port before NAT (ops #615, same method as the other modules'
    port guards; https://docs.docker.com/engine/network/packet-filtering-firewalls/), and again in
    `raw` PREROUTING (Security W2: a firewalld reload makes Docker skip DOCKER-USER for about 0.65 s).
    The ports are published on 0.0.0.0 (IPv4 only), so Docker makes no IPv6 listener. The unit runs before
    Docker starts, so no connection is accepted between a boot and the rules. Every address was
    validated by _wsrv_valid_ipv4 before it gets here."""
    for ip in list(ev_ips) + list(enr_ips):
        if not _wsrv_valid_ipv4(ip):
            raise Denied('wazuh_server: bad address in the guard list')
    lines = ['#!/bin/sh',
             '# Written by infra-TAK (Wazuh server). Only the listed addresses reach ports 1514 and 1515.',
             'command -v iptables >/dev/null 2>&1 || { echo "infratak-wazuh-guard: iptables not found" >&2; exit 1; }',
             'iptables -w -N DOCKER-USER 2>/dev/null || true']
    for chain, port, ips in (('INFRATAK-WAZUHEV', 1514, sorted(ev_ips)), ('INFRATAK-WAZUHENR', 1515, sorted(enr_ips))):
        lines.append(f'iptables -w -N {chain} 2>/dev/null || iptables -w -F {chain} || exit 1')
        lines += [f'iptables -w -A {chain} -s {ip} -j RETURN || exit 1' for ip in ips]
        lines.append(f'iptables -w -A {chain} -j DROP || exit 1')
        m = f'-p tcp -m conntrack --ctorigdstport {port} --ctdir ORIGINAL -j {chain}'
        lines.append(f'iptables -w -C DOCKER-USER {m} 2>/dev/null || iptables -w -I DOCKER-USER {m} || exit 1')
        # Security W2 (ops #1422, Dec 3, measured on Rocky 9 with Docker 29): while firewalld reloads, Docker puts
        # its own FORWARD jump ahead of DOCKER-USER for about 0.65 s, so DOCKER-USER sees nothing then. The same
        # allow-list sits in `raw` PREROUTING too, which runs before NAT and before any FORWARD rule.
        rc = _wsrv_raw_chain(chain)
        lines.append(f'iptables -w -t raw -N {rc} 2>/dev/null || iptables -w -t raw -F {rc} || exit 1')
        lines += [f'iptables -w -t raw -A {rc} -s {ip} -j RETURN || exit 1' for ip in ips]
        lines.append(f'iptables -w -t raw -A {rc} -j DROP || exit 1')
        r = _wsrv_raw_rule(port, chain)
        lines.append(f'iptables -w -t raw -C PREROUTING {r} 2>/dev/null || iptables -w -t raw -I PREROUTING {r} || exit 1')
        # the earlier form (port alone) goes only after the new one is in, so there is no gap
        o = _wsrv_raw_rule_old(port, chain)
        lines.append(f'while iptables -w -t raw -C PREROUTING {o} 2>/dev/null; do iptables -w -t raw -D PREROUTING {o} || break; done')
    script = '\n'.join(lines) + '\n'
    unit = ('[Unit]\n'
            'Description=infra-TAK Wazuh server port guard: only listed addresses reach ports 1514 and 1515\n'
            'Before=docker.service\n'
            'PartOf=docker.service\n\n'
            '[Service]\n'
            'Type=oneshot\n'
            'RemainAfterExit=yes\n'
            f'ExecStart={WSRV_GUARD_SCRIPT}\n\n'
            '[Install]\n'
            'WantedBy=docker.service multi-user.target\n')
    return script, unit


def _wsrv_atomic_root_file(path, data, mode):
    """Write a root-owned file at one of our two fixed system paths (guard script, guard unit,
    sysctl file), never through a link."""
    if path not in (WSRV_GUARD_SCRIPT, WSRV_GUARD_UNIT, WSRV_SYSCTL, VPG_SCRIPT, VPG_UNIT):
        raise Denied(f'wazuh_server: {path} is not a file this op writes')
    d = os.path.dirname(path)
    fd, tmp = tempfile.mkstemp(dir=d, prefix='.infratak-')
    try:
        with os.fdopen(fd, 'wb') as f:
            os.fchown(f.fileno(), 0, 0)
            os.fchmod(f.fileno(), mode)
            f.write(data.encode())
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        tmp = None
    finally:
        if tmp:
            try:
                os.unlink(tmp)
            except OSError:
                pass


def _wsrv_state_lists():
    """(events, enrollment, window_started) read back from the files this op wrote."""
    ev, enr, started = [], [], 0
    try:
        txt = _read_small_nofollow(WSRV_GUARD_SCRIPT, 1 << 18).decode('utf-8', 'replace')
    except OSError:
        txt = ''
    for chain, out in (('INFRATAK-WAZUHEV', ev), ('INFRATAK-WAZUHENR', enr)):
        for m in re.finditer(rf'-A {chain} -s (\d{{1,3}}(?:\.\d{{1,3}}){{3}}) -j RETURN', txt):
            if _wsrv_valid_ipv4(m.group(1)):
                out.append(m.group(1))
    w = _wsrv_read('secrets/enroll-window')
    if w and w.strip().isdigit():
        started = int(w.strip())
    return ev, enr, started


def _wsrv_apply_guard(ev_ips, enr_ips):
    script, unit = _wsrv_guard_files(ev_ips, enr_ips)
    _wsrv_atomic_root_file(WSRV_GUARD_SCRIPT, script, 0o750)
    _wsrv_atomic_root_file(WSRV_GUARD_UNIT, unit, 0o644)
    _wazuh_run(['systemctl', 'daemon-reload'], 60)
    r, err = _wazuh_run(['systemctl', 'enable', WSRV_GUARD_UNIT_NAME], 60)
    if r is None or r.returncode != 0:
        return False, (err or ((r.stderr or '').strip()[-300:]))
    r, err = _wazuh_run(['systemctl', 'restart', WSRV_GUARD_UNIT_NAME], 60)
    if r is None or r.returncode != 0:
        return False, (err or ((r.stderr or '').strip()[-300:]))
    return True, ''


def _wsrv_openssl(args, tmp, what):
    r, err = _wazuh_run(['openssl'] + list(args), 120)
    if r is None or r.returncode != 0:
        raise OSError(f'openssl {what} failed: {err or (r.stderr or "").strip()[-200:]}')
    return r


def _wsrv_make_certs(tmp, server):
    """Our own certificates, new at every first install (Security Q2.3). One CA signs the four
    inside-the-network certificates; the CA key is deleted as soon as they exist, so nothing on
    the box can issue another. The enrollment certificate (port 1515) is self-signed for the name
    the agents use, so a phase 1 agent can pin it. 3650 days, like Wazuh's own tool."""
    d = tmp
    _wsrv_openssl(['genrsa', '-out', f'{d}/root-ca.key', '2048'], d, 'ca key')
    _wsrv_openssl(['req', '-new', '-x509', '-sha256', '-key', f'{d}/root-ca.key', '-out', f'{d}/root-ca.pem',
                   '-days', '3650', '-subj', WSRV_DN + 'infratak-wazuh-root-ca'], d, 'ca')
    for node, cn, extra in (('indexer', 'wazuh.indexer', ''), ('manager', 'wazuh.manager', ''),
                            ('dashboard', 'wazuh.dashboard', ''), ('admin', 'admin', '')):
        _wsrv_openssl(['req', '-new', '-nodes', '-newkey', 'rsa:2048', '-keyout', f'{d}/{node}-key-temp.pem',
                       '-out', f'{d}/{node}.csr', '-subj', WSRV_DN + cn], d, f'{node} request')
        ext = f'{d}/{node}.ext'
        with open(ext, 'w') as f:
            f.write(f'subjectAltName=DNS:{cn}\n' if node != 'admin' else 'basicConstraints=CA:FALSE\n')
        _wsrv_openssl(['x509', '-req', '-in', f'{d}/{node}.csr', '-CA', f'{d}/root-ca.pem',
                       '-CAkey', f'{d}/root-ca.key', '-CAcreateserial', '-out', f'{d}/{node}.pem',
                       '-days', '3650', '-sha256', '-extfile', ext], d, f'{node} certificate')
        _wsrv_openssl(['pkcs8', '-inform', 'PEM', '-outform', 'PEM', '-in', f'{d}/{node}-key-temp.pem',
                       '-topk8', '-nocrypt', '-out', f'{d}/{node}-key.pem'], d, f'{node} key')
    os.unlink(f'{d}/root-ca.key')            # nothing can issue another certificate now
    _wsrv_authd_cert(d, server)


def _wsrv_authd_cert(d, server):
    san = (f'IP:{server}' if re.fullmatch(r'\d{1,3}(\.\d{1,3}){3}', server) else f'DNS:{server}')
    _wsrv_openssl(['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-sha256', '-days', '3650',
                   '-keyout', f'{d}/sslmanager.key', '-out', f'{d}/sslmanager.cert',
                   '-subj', WSRV_DN + 'wazuh-enrollment', '-addext', f'subjectAltName={san},DNS:wazuh.manager'],
                  d, 'enrollment certificate')


def _wsrv_hash(pw, tmp):
    """bcrypt hash for internal_users.yml with the indexer image's own tool. The password goes
    in through an env file (mode 600) that Docker reads; never on a command line (Security Q2.2)."""
    envf = f'{tmp}/hash.env'
    fd = os.open(envf, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as f:
        f.write(f'WZ_HASH_PW={pw}\n')
    try:
        r, err = _wsrv_docker(['run', '--rm', '--env-file', envf, '--network', 'none', '--cap-drop', 'ALL',
                               '--security-opt', 'no-new-privileges:true', '--entrypoint', 'bash',
                               WSRV_IMAGES['indexer'], '-c',
                               'export JAVA_HOME=/usr/share/wazuh-indexer/jdk; '
                               'bash /usr/share/wazuh-indexer/plugins/opensearch-security/tools/hash.sh -env WZ_HASH_PW'], 300)
    finally:
        try:
            os.unlink(envf)
        except OSError:
            pass
    if r is None or r.returncode != 0:
        raise OSError('could not make the password hash: ' + (err or (r.stderr or '').strip()[-200:]))
    m = re.search(r'(\$2[aby]\$\d\d\$[./A-Za-z0-9]{53})', r.stdout or '')
    if not m:
        raise OSError('the hash tool printed no hash')
    return m.group(1)


def _wsrv_install(req):
    server = req['server']
    ours = os.path.isfile(os.path.join(WSRV_HOME, '.infratak-managed'))
    pre = _wsrv_preflight()
    problems = pre['problems']
    if ours and pre['containers']:
        # our own containers hold the memory and ports; judge only Docker and the processor type
        problems = [p for p in problems if p.startswith('not available') or p.startswith('Docker')]
    if problems:
        return {'ok': False, 'error': 'refused: ' + '; '.join(problems)[:400], 'problems': problems}
    if os.path.lexists(WSRV_HOME) and not (ours or _wsrv_dir_empty(WSRV_HOME)):
        return {'ok': False, 'error': f'{WSRV_HOME} already exists and was not made by infra-TAK, so it is left alone'}
    steps = []
    try:
        if not os.path.lexists(WSRV_HOME):
            os.mkdir(WSRV_HOME, 0o750)
        os.chown(WSRV_HOME, _WSRV_UID, 0)
        os.chmod(WSRV_HOME, 0o750)
        _wsrv_write('.infratak-managed', f'wazuh server {WSRV_VERSION}\n', 0o644)   # first: a cut-off install is still ours
        for sub in _WSRV_SUBDIRS:
            p = os.path.join(WSRV_HOME, sub)
            if not os.path.lexists(p):
                os.mkdir(p, 0o750)
            elif not stat.S_ISDIR(os.lstat(p).st_mode):
                return {'ok': False, 'error': f'{p} is not a real folder'}
        for sub, uid in (('data/indexer', 1000),):
            p = os.path.join(WSRV_HOME, sub)
            if not os.path.lexists(p):
                os.mkdir(p, 0o750)
            os.chown(p, uid, uid)
        os.chmod(os.path.join(WSRV_HOME, 'secrets'), 0o700)
        # first install, or a cut-off one: certificates and passwords are made once and kept
        if not os.path.isfile(os.path.join(WSRV_HOME, 'secrets', '.complete')):
            _wsrv_first_time(server)
            steps.append('made certificates and passwords')
        elif (_wsrv_read('secrets/server') or '').strip() != server:
            tmp = tempfile.mkdtemp(dir=WSRV_HOME, prefix='.build-')
            try:
                _wsrv_authd_cert(tmp, server)
                for n in ('sslmanager.cert', 'sslmanager.key'):
                    _wsrv_write(f'config/manager/etc/{n}', open(f'{tmp}/{n}', 'rb').read(), 0o600)
                _wsrv_write('secrets/server', server + '\n', 0o600)
            finally:
                shutil.rmtree(tmp, ignore_errors=True)
            steps.append('made a new enrollment certificate for the new server name')
        # config and compose are written from the fixed templates at every install
        _wsrv_write('config/opensearch.yml', _wsrv_opensearch_yml(), 0o644)
        _wsrv_write('config/opensearch_dashboards.yml', _wsrv_dashboard_yml(), 0o644, 1000, 1000)
        _wsrv_write('config/manager/etc/ossec.conf', _wsrv_ossec_conf(), 0o640)
        _wsrv_write('compose.yml', _wsrv_compose_text(), 0o640)
        steps.append('wrote the configuration and the compose file')
        _wsrv_atomic_root_file(WSRV_SYSCTL, WSRV_SYSCTL_TEXT, 0o644)
        r, err = _wazuh_run(['sysctl', '-w', 'vm.max_map_count=262144'], 30)
        if r is None or r.returncode != 0:
            return {'ok': False, 'error': 'could not set vm.max_map_count: ' + (err or (r.stderr or '').strip()[-200:])}
        steps.append('set vm.max_map_count')
        ev, enr, _ = _wsrv_state_lists()
        if 'allow' in req:
            ev = list(req['allow'])
        ok, why = _wsrv_apply_guard(ev, [] if not ours else enr)
        if not ok:
            return {'ok': False, 'error': 'could not start the port guard: ' + why}
        steps.append('closed ports 1514 and 1515 to everyone but the listed addresses')
    except (OSError, Denied) as e:
        return {'ok': False, 'error': f'install stopped: {e}'[:400], 'steps': steps}
    return {'ok': True, 'steps': steps}


def _wsrv_dir_empty(p):
    try:
        return stat.S_ISDIR(os.lstat(p).st_mode) and not os.listdir(p)
    except OSError:
        return False


def _wsrv_first_time(server):
    """Certificates, passwords and the user file, built in a private folder and moved into place
    only when all of them exist. A run cut off in the middle leaves nothing half-finished that
    the next run would trust: `.complete` is written last."""
    tmp = tempfile.mkdtemp(dir=WSRV_HOME, prefix='.build-')
    try:
        os.chmod(tmp, 0o700)
        _wsrv_make_certs(tmp, server)
        pw_admin, pw_kibana, pw_api, pw_enroll = (_wsrv_new_password() for _ in range(4))
        h_admin, h_kibana = _wsrv_hash(pw_admin, tmp), _wsrv_hash(pw_kibana, tmp)
        users = ('---\n_meta:\n  type: "internalusers"\n  config_version: 2\n\n'
                 'admin:\n  hash: "%s"\n  reserved: true\n  backend_roles:\n  - "admin"\n'
                 '  description: "infra-TAK administrator"\n\n'
                 'kibanaserver:\n  hash: "%s"\n  reserved: true\n  description: "dashboard service user"\n'
                 % (h_admin, h_kibana))
        # who reads which file: the two non-root containers run as uid 1000
        for name, own in (('root-ca.pem', 0), ('indexer.pem', 1000), ('indexer-key.pem', 1000),
                          ('admin.pem', 1000), ('admin-key.pem', 1000), ('manager.pem', 0),
                          ('manager-key.pem', 0), ('dashboard.pem', 1000), ('dashboard-key.pem', 1000)):
            _wsrv_write(f'certs/{name}', open(f'{tmp}/{name}', 'rb').read(),
                        0o444 if not name.endswith('key.pem') else 0o400, own, own)
        for n in ('sslmanager.cert', 'sslmanager.key'):
            _wsrv_write(f'config/manager/etc/{n}', open(f'{tmp}/{n}', 'rb').read(), 0o600)
        _wsrv_write('config/internal_users.yml', users, 0o644, 1000, 1000)
        _wsrv_write('config/manager/etc/authd.pass', pw_enroll + '\n', 0o600)
        _wsrv_write('secrets/manager.env',
                    f'INDEXER_USERNAME=admin\nINDEXER_PASSWORD={pw_admin}\nAPI_USERNAME=wazuh-wui\nAPI_PASSWORD={pw_api}\n', 0o600)
        # the dashboard runs as uid 1000, so it must be able to read its own file; no one else can
        _wsrv_write('secrets/dashboard.env',
                    f'INDEXER_USERNAME=admin\nINDEXER_PASSWORD={pw_admin}\nDASHBOARD_USERNAME=kibanaserver\n'
                    f'DASHBOARD_PASSWORD={pw_kibana}\nAPI_USERNAME=wazuh-wui\nAPI_PASSWORD={pw_api}\n', 0o400, 1000, 1000)
        _wsrv_write('secrets/admin.pw', pw_admin + '\n', 0o600)
        _wsrv_write('secrets/server', server + '\n', 0o600)
        _wsrv_write('secrets/.complete', 'ok\n', 0o600)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _wsrv_pull(req):
    ref = WSRV_IMAGES[req['image']]
    r, err = _wsrv_docker(['pull', ref], 1800)
    if r is None:
        return {'ok': False, 'error': err}
    if r.returncode != 0:
        return {'ok': False, 'error': ((r.stderr or '') + (r.stdout or '')).strip()[-400:]}
    return {'ok': True, 'image': ref}


def _wsrv_up(req):
    if not os.path.isfile(os.path.join(WSRV_HOME, '.infratak-managed')) or not os.path.isfile(WSRV_COMPOSE):
        return {'ok': False, 'error': 'the Wazuh server is not installed'}
    r, err = _wsrv_compose(['up', '-d', '--no-build', '--pull', 'never', '--remove-orphans'], 600)
    if r is None:
        return {'ok': False, 'error': err}
    if r.returncode != 0:
        return {'ok': False, 'error': ((r.stderr or '') + (r.stdout or '')).strip()[-400:]}
    deadline = time.time() + 120
    while time.time() < deadline:
        c = _wsrv_containers()
        if len(c) == 3 and all(v['state'] == 'running' for v in c.values()):
            return {'ok': True, 'containers': c}
        time.sleep(3)
    return {'ok': False, 'error': 'the containers did not all reach "running" in 2 minutes',
            'containers': _wsrv_containers()}


def _wsrv_down(req):
    if not os.path.isfile(WSRV_COMPOSE):
        return {'ok': True, 'nothing': True}
    r, err = _wsrv_compose(['stop', '--timeout', '60'], 300)
    if r is None:
        return {'ok': False, 'error': err}
    return {'ok': r.returncode == 0, **({} if r.returncode == 0 else
                                         {'error': ((r.stderr or '') + (r.stdout or '')).strip()[-400:]})}


def _wsrv_manager_ready(seconds=150):
    """True when the manager's enrollment service (authd) and event service (remoted) run."""
    deadline = time.time() + seconds
    while time.time() < deadline:
        r, _ = _wsrv_docker(['exec', WSRV_CONTAINERS['manager'], '/var/ossec/bin/wazuh-control', 'status'], 30)
        out = (r.stdout or '') if r is not None else ''
        if 'wazuh-authd is running' in out and 'wazuh-remoted is running' in out:
            return True
        time.sleep(3)
    return False


def _wsrv_restart_manager():
    """RECREATE the manager container. A plain `docker restart` is not enough: the image's init
    script deletes its own data_tmp folder on the first start and then fails at the next start,
    so the files we mount (the enrollment password) are not copied again (found on a real box,
    Dec 1, 2026). A new container runs the whole init again; the data is in volumes."""
    r, err = _wsrv_compose(['up', '-d', '--no-build', '--pull', 'never', '--force-recreate', '--no-deps',
                            'wazuh.manager'], 300)
    if r is None or r.returncode != 0:
        return False, err or ((r.stderr or '').strip()[-200:] if r else '')
    if not _wsrv_manager_ready():
        return False, 'the manager did not come back in 150 seconds'
    return True, ''


def _wsrv_guard_missing():
    """Ports whose guard is NOT in force right now (Security W2). `systemctl is-active` is no proof:
    the guard unit is a one-shot, so it stays "active" after a firewall reload wiped its rules.
    So ask iptables itself: the jump in DOCKER-USER and the jump in raw PREROUTING, and the closing DROP of each of the two chains."""
    missing = []
    for port, chain in WSRV_GUARD_CHAINS:
        jump = ['iptables', '-w', '-C', 'DOCKER-USER', '-p', 'tcp', '-m', 'conntrack',
                '--ctorigdstport', str(port), '--ctdir', 'ORIGINAL', '-j', chain]
        drop = ['iptables', '-w', '-C', chain, '-j', 'DROP']
        raw_jump = ['iptables', '-w', '-t', 'raw', '-C', 'PREROUTING'] + _wsrv_raw_rule(port, chain).split()
        raw_drop = ['iptables', '-w', '-t', 'raw', '-C', _wsrv_raw_chain(chain), '-j', 'DROP']
        ok = True
        for argv in (jump, drop, raw_jump, raw_drop):
            r, _ = _wazuh_run(argv, 30)
            if r is None or r.returncode != 0:
                ok = False
        if not ok:
            missing.append(port)
    return missing


def _wsrv_guard_repair(cont, window_open, enr):
    """Put the guard back when rules are missing, from the lists the guard script holds. Only for a
    server that is installed and has containers; after Remove the guard is gone on purpose.
    Returns (still_missing, repaired). A box with no Wazuh containers pays nothing: no iptables call."""
    if not cont or not os.path.isfile(os.path.join(WSRV_HOME, 'secrets', '.complete')):
        return [], False
    missing = _wsrv_guard_missing()
    if not missing:
        return [], False
    ev, _, _ = _wsrv_state_lists()
    ok, _why = _wsrv_apply_guard(ev, enr if window_open else [])
    again = _wsrv_guard_missing() if ok else missing
    if AUDIT:
        AUDIT.info(json.dumps({'op': 'wazuh_server', 'verdict': 'INFO' if not again else 'ERROR',
                               'summary': f'port guard rules were missing for {missing}; '
                                          f'{"put back" if not again else "could NOT be put back"}'}))
    return again, not again


# Security W1: the logins Wazuh ships. Each is tried from INSIDE the container that serves it (the API
# and the indexer are never published). A 401 is the answer we want; a 200 is a finding. These are the
# public vendor defaults, not secrets, so they may appear in a command line.
WSRV_DEFAULT_LOGINS = (
    ('manager', 'manager API', 'wazuh', 'wazuh', ['-X', 'POST', 'https://localhost:55000/security/user/authenticate']),
    ('manager', 'manager API', 'wazuh-wui', 'wazuh-wui', ['-X', 'POST', 'https://localhost:55000/security/user/authenticate']),
    ('manager', 'manager API', 'wazuh-wui', 'MyS3cr37P450r.*-', ['-X', 'POST', 'https://localhost:55000/security/user/authenticate']),
    ('indexer', 'indexer', 'admin', 'admin', ['https://localhost:9200/']),
    ('indexer', 'indexer', 'admin', 'SecretPassword', ['https://localhost:9200/']),
    ('indexer', 'indexer', 'kibanaserver', 'kibanaserver', ['https://localhost:9200/']),
)
WSRV_PROBE_EVERY = 600                 # seconds between two probes; status is read every few seconds
_WSRV_PROBE = {'at': 0.0, 'accepted': [], 'unchecked': []}


def _wsrv_default_logins(cont, force=False):
    """(accepted, unchecked): the default logins that WORK, and the ones that could not be tried
    (container not running, no curl). Cached for WSRV_PROBE_EVERY seconds. A login counts as
    refused only on a real HTTP answer other than 200: no answer is "unchecked", never a pass."""
    now = time.time()
    if not force and _WSRV_PROBE['at'] and now - _WSRV_PROBE['at'] < WSRV_PROBE_EVERY:
        return list(_WSRV_PROBE['accepted']), list(_WSRV_PROBE['unchecked'])
    accepted, unchecked = [], []
    for key, label, user, pw, tail in WSRV_DEFAULT_LOGINS:
        name = WSRV_CONTAINERS[key]
        if (cont.get(name) or {}).get('state') != 'running':
            unchecked.append(f'{label} {user}')
            continue
        r, _ = _wsrv_docker(['exec', name, 'curl', '-sk', '-o', '/dev/null', '-w', '%{http_code}',
                             '--max-time', '15', '-u', f'{user}:{pw}'] + tail, 40)
        code = (r.stdout or '').strip() if (r is not None and r.returncode == 0) else ''
        if code == '200':
            accepted.append(f'{label} {user}')
        elif not re.fullmatch(r'[1-5]\d\d', code):
            unchecked.append(f'{label} {user}')
    if not unchecked:          # a half answer is not cached for ten minutes: try again next time
        _WSRV_PROBE.update(at=now, accepted=list(accepted), unchecked=[])
    return accepted, unchecked


def _wsrv_status():
    ev, enr, started = _wsrv_state_lists()
    now = int(time.time())
    window_open = bool(enr) and started > 0 and now - started <= WSRV_WINDOW_SECONDS
    closed_now = False
    if enr and not window_open:          # the window ran out (or the console never closed it)
        with _WSRV_LOCK:
            res = _wsrv_enroll_close({})
        closed_now = bool(res.get('ok'))
        enr = [] if closed_now else enr
    cont = _wsrv_containers()
    problems = []
    guard_missing, guard_repaired = _wsrv_guard_repair(cont, window_open, enr)
    if guard_missing:
        problems.append('the port guard is not in force for port ' +
                        ' and '.join(str(p) for p in guard_missing) +
                        ' (a firewall reload or a Docker restart removed it, and it could not be put back)')
    if not _wsrv_home_ok():
        problems.append('the Wazuh server folder is missing or not owned by root')
    leaked = []
    for rel in ('secrets/manager.env', 'secrets/dashboard.env', 'secrets/admin.pw'):
        txt = _wsrv_read(rel) or ''
        for ln in txt.splitlines():
            key, sep, val = ln.partition('=')
            if not sep:
                key, val = 'PASSWORD', ln          # admin.pw is the bare password
            if 'PASSWORD' in key.upper() and val.strip() in WSRV_DEFAULT_PASSWORDS:
                leaked.append(rel)
    if leaked:
        problems.append('a Wazuh default password is in use: ' + ', '.join(sorted(set(leaked))))
    running = [n for n in WSRV_CONTAINERS.values() if (cont.get(n) or {}).get('state') == 'running']
    default_ok, default_unchecked = [], []
    if running:
        default_ok, default_unchecked = _wsrv_default_logins(cont)
    if default_ok:
        problems.append('a Wazuh default login still works: ' + ', '.join(default_ok))
    try:
        sysctl_ok = open('/proc/sys/vm/max_map_count').read().strip() == '262144' or \
            int(open('/proc/sys/vm/max_map_count').read().strip()) >= 262144
    except (OSError, ValueError):
        sysctl_ok = False
    g, _ = _wazuh_run(['systemctl', 'is-active', WSRV_GUARD_UNIT_NAME], 30)
    guard = (g.stdout or '').strip() if g is not None else 'unknown'
    return {'ok': True, 'installed': bool(cont),
            'data_kept': os.path.isfile(os.path.join(WSRV_HOME, '.infratak-managed')) and not cont,
            'complete': os.path.isfile(os.path.join(WSRV_HOME, 'secrets', '.complete')),
            'containers': cont, 'allow': ev, 'enroll_open': window_open, 'enroll_addresses': enr,
            'enroll_seconds_left': max(0, WSRV_WINDOW_SECONDS - (now - started)) if window_open else 0,
            'enroll_closed_now': closed_now, 'guard': guard, 'guard_rules_missing': guard_missing,
            'guard_repaired': guard_repaired, 'default_logins_working': default_ok,
            'default_logins_unchecked': default_unchecked, 'sysctl_ok': sysctl_ok,
            'disk_free_gb': _wsrv_free_gb('/opt'), 'ram_free_mb': _wsrv_meminfo_mb(),
            'images': {k: v.split('@', 1)[1] for k, v in WSRV_IMAGES.items()},   # Security W4: the pinned digests
            'problems': problems}


def _wsrv_valid_agent_name(v):
    """One exact agent name: what the agent module itself makes (letters, digits, dot, underscore,
    hyphen; up to 63 characters). Never a pattern, never a list, never an ID."""
    return isinstance(v, str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,62}', v) is not None


def _wsrv_remove_agent(name):
    """Remove the agent called exactly `name` from the manager's registry (Wazuh's own tool,
    `manage_agents -r ID`, run inside the manager container). Other agents are never touched.
    Returns (ok, text). A name that is not in the registry is fine: there is nothing to remove.
    Why: an agent that was installed here before, then the server was removed without purge,
    is still in the registry; Wazuh refuses a new agent with the same name for 1 hour after
    its sign-up or while it counts as connected (auth <force> defaults, 4.14 docs)."""
    r, err = _wsrv_docker(['exec', WSRV_CONTAINERS['manager'], 'cat', '/var/ossec/etc/client.keys'], 30)
    if r is None:
        return False, err
    if r.returncode != 0:
        return False, 'could not read the manager agent list'
    ids = []
    for line in (r.stdout or '').splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1] == name and re.fullmatch(r'\d{1,6}', parts[0]):
            ids.append(parts[0])
    for aid in ids:
        r, err = _wsrv_docker(['exec', WSRV_CONTAINERS['manager'], '/var/ossec/bin/manage_agents', '-r', aid], 60)
        if r is None or r.returncode != 0:
            return False, 'could not remove the old agent ' + name
    return True, ('removed %d' % len(ids)) if ids else 'none'


def _wsrv_enroll_open(req):
    if not os.path.isfile(os.path.join(WSRV_HOME, 'secrets', '.complete')):
        return {'ok': False, 'error': 'the Wazuh server is not installed'}
    pw = _wsrv_new_password()
    ev, _, _ = _wsrv_state_lists()
    _wsrv_write('config/manager/etc/authd.pass', pw + '\n', 0o600)
    _wsrv_write('secrets/enroll-window', str(int(time.time())) + '\n', 0o600)
    ok, why = _wsrv_apply_guard(ev, req['addresses'])
    if not ok:
        return {'ok': False, 'error': 'could not open port 1515: ' + why}
    if _wsrv_containers():
        ok, why = _wsrv_restart_manager()
        if not ok:
            return {'ok': False, 'error': 'the manager did not restart: ' + why}
    removed = None
    mgr = _wsrv_containers().get(WSRV_CONTAINERS['manager']) or {}
    if req.get('replace_agent') and mgr.get('state') == 'running':
        ok, why = _wsrv_remove_agent(req['replace_agent'])
        if not ok:
            return {'ok': False, 'error': why}
        removed = why
    cert = _wsrv_read('config/manager/etc/sslmanager.cert', 1 << 16) or ''
    res = {'ok': True, 'password': pw, 'certificate': cert, 'seconds': WSRV_WINDOW_SECONDS}
    if removed is not None:
        res['old_agent'] = removed
    return res


def _wsrv_enroll_close(req):
    if not os.path.isfile(os.path.join(WSRV_HOME, 'secrets', '.complete')):
        return {'ok': True, 'nothing': True}
    ev, _, _ = _wsrv_state_lists()
    _wsrv_write('config/manager/etc/authd.pass', _wsrv_new_password() + '\n', 0o600)   # nobody knows it
    try:
        os.unlink(os.path.join(WSRV_HOME, 'secrets', 'enroll-window'))
    except OSError:
        pass
    ok, why = _wsrv_apply_guard(ev, [])
    if not ok:
        return {'ok': False, 'error': 'could not close port 1515: ' + why}
    if _wsrv_containers():
        ok, why = _wsrv_restart_manager()
        if not ok:
            return {'ok': False, 'error': 'the manager did not restart: ' + why}
    return {'ok': True}


def _wsrv_allow(req):
    _, enr, _ = _wsrv_state_lists()
    ok, why = _wsrv_apply_guard(req['addresses'], enr)
    return {'ok': ok, **({} if ok else {'error': why})}


def _wsrv_read_alerts():
    """The tail of alerts.json. A container writes that tree, so a compromised manager could
    swap any part of it for a link to a root-only file. Each step is opened with O_NOFOLLOW from
    a directory descriptor, the last one must be a regular file, and the read is capped in bytes,
    in line length and in line count (Security G1)."""
    parts = os.path.relpath(WSRV_ALERTS, WSRV_HOME).split('/')
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
    try:
        dfd = os.open(WSRV_HOME, flags | os.O_DIRECTORY)
    except OSError:
        return {'ok': False, 'error': 'no Wazuh server folder'}
    fd = None
    try:
        st = os.fstat(dfd)
        if st.st_uid != _WSRV_UID or st.st_mode & 0o022:
            return {'ok': False, 'error': 'the Wazuh server folder is not owned by root'}
        for name in parts[:-1]:
            nfd = os.open(name, flags | os.O_DIRECTORY, dir_fd=dfd)
            os.close(dfd)
            dfd = nfd
        fd = os.open(parts[-1], flags | os.O_NONBLOCK, dir_fd=dfd)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return {'ok': False, 'error': 'alerts.json is not a plain file'}
        start = max(0, st.st_size - WSRV_ALERTS_MAX_BYTES)
        os.lseek(fd, start, os.SEEK_SET)
        data = os.read(fd, WSRV_ALERTS_MAX_BYTES)
    except OSError as e:
        return {'ok': False, 'error': f'could not read alerts.json: {e.strerror or e}'}
    finally:
        if fd is not None:
            os.close(fd)
        os.close(dfd)
    lines = data.decode('utf-8', 'replace').split('\n')
    if start > 0:
        lines = lines[1:]                  # the first line is cut in the middle
    keep = [ln for ln in lines if ln and len(ln) <= WSRV_ALERTS_MAX_LINE]
    return {'ok': True, 'lines': keep[-200:], 'dropped': len(lines) - len(keep)}


_WSRV_LOG_RE = re.compile(r'ossec-(alerts|archive|firewall)-\d\d\.(json|log)(\.gz|\.sum)?')    # used with fullmatch


def _wsrv_prune_dir(dfd, cutoff, depth, counts):
    for name in os.listdir(dfd):
        try:
            st = os.lstat(name, dir_fd=dfd)
        except OSError:
            continue
        if stat.S_ISDIR(st.st_mode) and depth < 3:
            try:
                sub = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dfd)
            except OSError:
                continue
            try:
                _wsrv_prune_dir(sub, cutoff, depth + 1, counts)
            finally:
                os.close(sub)
        elif stat.S_ISREG(st.st_mode) and _WSRV_LOG_RE.fullmatch(name) and st.st_mtime < cutoff:
            try:
                os.unlink(name, dir_fd=dfd)
                counts[0] += 1
                counts[1] += st.st_size
            except OSError:
                pass


def _wsrv_prune():
    """Delete rotated manager log files (alerts, archives, firewall) older than 14 days. Wazuh
    keeps them forever; on a box shared with TAK Server that is a slow disk leak. Only files with
    Wazuh's own rotated names, found through directory descriptors that never follow a link."""
    cutoff = time.time() - WSRV_LOG_KEEP_DAYS * 86400
    counts = [0, 0]
    for top in ('alerts', 'archives', 'firewall'):
        try:
            hfd = os.open(WSRV_HOME, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except OSError:
            return {'ok': False, 'error': 'no Wazuh server folder'}
        try:
            lfd = os.open('logs', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=hfd)
            try:
                tfd = os.open(top, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=lfd)
            except OSError:
                continue
            finally:
                os.close(lfd)
            try:
                _wsrv_prune_dir(tfd, cutoff, 0, counts)
            finally:
                os.close(tfd)
        except OSError:
            continue
        finally:
            os.close(hfd)
    return {'ok': True, 'files': counts[0], 'bytes': counts[1]}


def _wsrv_remove_guard():
    for chain, port in (('INFRATAK-WAZUHEV', 1514), ('INFRATAK-WAZUHENR', 1515)):
        m = ['-p', 'tcp', '-m', 'conntrack', '--ctorigdstport', str(port), '--ctdir', 'ORIGINAL', '-j', chain]
        _wazuh_run(['iptables', '-w', '-D', 'DOCKER-USER'] + m, 30)
        _wazuh_run(['iptables', '-w', '-t', 'raw', '-D', 'PREROUTING'] + _wsrv_raw_rule(port, chain).split(), 30)
        _wazuh_run(['iptables', '-w', '-t', 'raw', '-D', 'PREROUTING'] + _wsrv_raw_rule_old(port, chain).split(), 30)
        _wazuh_run(['iptables', '-w', '-t', 'raw', '-F', _wsrv_raw_chain(chain)], 30)
        _wazuh_run(['iptables', '-w', '-t', 'raw', '-X', _wsrv_raw_chain(chain)], 30)
        _wazuh_run(['iptables', '-w', '-F', chain], 30)
        _wazuh_run(['iptables', '-w', '-X', chain], 30)
    for verb in ('stop', 'disable'):
        _wazuh_run(['systemctl', verb, WSRV_GUARD_UNIT_NAME], 60)
    for p in (WSRV_GUARD_SCRIPT, WSRV_GUARD_UNIT, WSRV_SYSCTL):
        try:
            os.unlink(p)
        except OSError:
            pass
    _wazuh_run(['systemctl', 'daemon-reload'], 60)


def _wsrv_uninstall(req):
    """Containers, the guard and the sysctl file always go. The alert history (the indexer data,
    the manager's volumes and logs, the certificates and passwords) goes only with `purge` and
    the typed confirmation (Security G6). Without it a later Install finds everything as it was.
    A folder this op did not make is never touched."""
    purge = bool(req.get('purge'))
    marked = os.path.isfile(os.path.join(WSRV_HOME, '.infratak-managed'))
    if not marked and not _wsrv_containers():
        return {'ok': True, 'nothing': True}
    if os.path.lexists(WSRV_HOME) and not _wsrv_home_ok():
        return {'ok': False, 'error': 'uninstall refused: the Wazuh server folder is not a root-owned folder'}
    steps = []
    if os.path.isfile(WSRV_COMPOSE):
        args = ['down', '--remove-orphans', '--timeout', '60'] + (['-v'] if purge else [])
        r, err = _wsrv_compose(args, 600)
        if r is None or r.returncode != 0:
            return {'ok': False, 'error': 'could not remove the containers: ' + (err or (r.stderr or '').strip()[-300:])}
        steps.append('removed the containers' + (' and their volumes' if purge else ''))
    _wsrv_remove_guard()
    steps.append('removed the port guard and the sysctl file')
    if purge:
        for ref in WSRV_IMAGES.values():
            _wsrv_docker(['image', 'rm', ref], 120)
        try:
            shutil.rmtree(WSRV_HOME)
        except OSError as e:
            return {'ok': False, 'error': f'could not remove {WSRV_HOME}: {e}', 'steps': steps}
        steps.append('deleted the alert history, certificates and passwords')
    else:
        steps.append('kept the alert history, certificates and passwords')
    return {'ok': True, 'steps': steps}


_WSRV_LOCK = threading.RLock()          # one enroll_open, enroll_close or watch pass at a time
_WSRV_WATCH = {'started': False}


def _wsrv_watch_once():
    """One pass of the broker's own watch (Security W2 and W6). Reading status closes a sign-up window
    that ran out and puts missing port-guard rules back, so a console that is stopped, crashed or
    slow never leaves port 1515 open past 15 minutes, and a firewall reload never leaves a port
    unguarded for long. A box with no Wazuh server pays one file check."""
    if not os.path.isfile(os.path.join(WSRV_HOME, 'secrets', '.complete')):
        return None
    with _WSRV_LOCK:
        st = _wsrv_status()
    if AUDIT and (st.get('enroll_closed_now') or st.get('guard_repaired')):
        AUDIT.info(json.dumps({'op': 'wazuh_server', 'verdict': 'INFO',
                               'summary': 'broker watch: ' + ('closed the sign-up window that ran out; '
                                                              if st.get('enroll_closed_now') else '') +
                                          ('put the port guard rules back' if st.get('guard_repaired') else '')}))
    return st


def _wsrv_watch():
    while True:
        try:
            _wsrv_watch_once()
        except Exception as e:  # noqa: BLE001 — the watch must outlive one bad pass
            if AUDIT:
                AUDIT.info(json.dumps({'op': 'wazuh_server', 'verdict': 'ERROR',
                                       'summary': f'broker watch failed: {e}'[:300]}))
        time.sleep(WSRV_WATCH_SECONDS)


def _wsrv_watch_start():
    with _WSRV_LOCK:
        if _WSRV_WATCH['started']:
            return False
        _WSRV_WATCH['started'] = True
    threading.Thread(target=_wsrv_watch, daemon=True, name='wazuh-server-watch').start()
    return True


def _do_wazuh_server(req):
    action = req['action']
    if action == 'preflight':
        return _wsrv_preflight()
    if action == 'install':
        return _wsrv_install(req)
    if action == 'pull':
        return _wsrv_pull(req)
    if action == 'up':
        return _wsrv_up(req)
    if action == 'down':
        return _wsrv_down(req)
    if action == 'status':
        return _wsrv_status()
    if action == 'enroll_open':
        with _WSRV_LOCK:
            return _wsrv_enroll_open(req)
    if action == 'enroll_close':
        with _WSRV_LOCK:
            return _wsrv_enroll_close(req)
    if action == 'allow':
        return _wsrv_allow(req)
    if action == 'read_alerts':
        return _wsrv_read_alerts()
    if action == 'prune':
        return _wsrv_prune()
    if action == 'uninstall':
        return _wsrv_uninstall(req)
    return {'ok': False, 'error': 'unknown action'}


# ── Leftover PostgreSQL 15 cluster after the TAK 5.8 migration (GH #273) ──────
# upgrade-db.sh runs pg_upgrade in COPY mode, so the 15 cluster stays on disk,
# stopped, as the rollback. Nothing ever removes it: the reporter's sat at 15 GB for
# weeks next to a 14 GB PostgreSQL 18 cluster. `inspect` reports it (the console user
# cannot read a postgres 0700 data dir, let alone `du` it); `drop` removes it.
#   * The request carries an action and NOTHING else — no path, no major, no argv.
#     Both majors and both layouts are constants here.
#   * `drop` re-checks everything itself at call time and refuses unless the 15
#     cluster is stopped AND a PostgreSQL 18 cluster is running. The console's own
#     gates (password, confirmation, "18 is healthy") are not trusted in its place.
#   * Never follows a symlink, and PG_VERSION must say 15, so the op cannot be pointed
#     at anything but a real PostgreSQL 15 data directory.
_PG_OLD_MAJOR = 15
_PG_NEW_MAJOR = 18
_PG_CLUSTER_LAYOUTS = (
    ('debian', '/var/lib/postgresql/{major}/main'),     # postgresql-common
    ('rhel', '/var/lib/pgsql/{major}/data'),            # PGDG on EL
)


def _pg_cluster_dir(major):
    """(family, data_dir) of a real `major` cluster, or (None, None)."""
    for fam, tmpl in _PG_CLUSTER_LAYOUTS:
        p = tmpl.format(major=major)
        try:
            st = os.lstat(p)
        except OSError:
            continue
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            continue
        try:
            with open(os.path.join(p, 'PG_VERSION')) as fh:
                if fh.read().strip() != str(major):
                    continue
        except OSError:
            continue
        return fam, p
    return None, None


def _pg_cluster_running(path):
    # postmaster.pid exists while the postmaster runs. A crash can leave a stale one;
    # that reads as "running" and refuses the drop, which is the safe direction.
    return os.path.lexists(os.path.join(path, 'postmaster.pid'))


def _pg_dir_bytes(path):
    """Disk use of a directory tree, like `du -sb` (os.walk never follows symlinks)."""
    total = 0
    for root, _dirs, files in os.walk(path):
        for n in files:
            try:
                total += os.lstat(os.path.join(root, n)).st_blocks * 512
            except OSError:
                pass
    return total


def _check_pg_old_cluster(req):
    if req.get('action') not in ('inspect', 'drop'):
        raise Denied(f"pg_old_cluster: action must be 'inspect' or 'drop': {req.get('action')!r}")
    extra = set(req) - {'op', 'action', 'timeout'}
    if extra:
        raise Denied(f'pg_old_cluster: takes no other fields: {sorted(extra)}')


def _pg_old_cluster_facts():
    fam, old = _pg_cluster_dir(_PG_OLD_MAJOR)
    if not old:
        return {'ok': True, 'found': False, 'major': _PG_OLD_MAJOR}
    _nf, new = _pg_cluster_dir(_PG_NEW_MAJOR)
    return {'ok': True, 'found': True, 'major': _PG_OLD_MAJOR, 'family': fam, 'path': old,
            'running': _pg_cluster_running(old), 'bytes': _pg_dir_bytes(old),
            'new_major': _PG_NEW_MAJOR, 'new_path': new,
            'new_running': bool(new) and _pg_cluster_running(new)}


def _do_pg_old_cluster(req):
    _check_pg_old_cluster(req)
    f = _pg_old_cluster_facts()
    if req.get('action') == 'inspect' or not f.get('found'):
        if req.get('action') == 'drop':
            return {**f, 'ok': False, 'error': f'no PostgreSQL {_PG_OLD_MAJOR} cluster found'}
        return f
    if f['running']:
        return {**f, 'ok': False, 'error': f'the PostgreSQL {_PG_OLD_MAJOR} cluster is running '
                                           f'(postmaster.pid in {f["path"]}) — not removing it'}
    if not f['new_running']:
        return {**f, 'ok': False, 'error': f'no running PostgreSQL {_PG_NEW_MAJOR} cluster — the '
                                           f'{_PG_OLD_MAJOR} cluster may still be the only database'}
    out = ''
    drop = shutil.which('pg_dropcluster', path=BROKER_TRUSTED_PATH) if f['family'] == 'debian' else None
    if drop:
        # The supported removal: data dir AND /etc/postgresql/15/main, cluster unregistered.
        try:
            r = subprocess.run([drop, str(_PG_OLD_MAJOR), 'main'], cwd='/', capture_output=True,
                               text=True, timeout=1800)
            out = ((r.stdout or '') + (r.stderr or '')).strip()[-2000:]
        except subprocess.SubprocessError as e:
            out = str(e)[:300]
    else:
        systemctl = shutil.which('systemctl', path=BROKER_TRUSTED_PATH)
        if systemctl:
            subprocess.run([systemctl, 'disable', f'postgresql-{_PG_OLD_MAJOR}'],
                           capture_output=True, timeout=30)
    if os.path.isdir(f['path']) and not os.path.islink(f['path']):
        # EL has no pg_dropcluster; on Debian this is the fallback if it failed.
        shutil.rmtree(f['path'], ignore_errors=True)
    gone = not os.path.lexists(f['path'])
    return {**f, 'ok': gone, 'removed': gone, 'freed_bytes': f['bytes'] if gone else 0,
            'output': out, **({} if gone else {'error': f'{f["path"]} is still present'})}


# ---------------------------------------------------------------------------
# ETL Runner (v10.4.0 W2): the only door the etl-shim container has to Docker.
#
# The shim answers CloudTAK's AWS calls and runs each ETL invocation as a container.
# The spike mounted docker.sock into it, which is host root. Instead the shim gets ONE
# verb over its own socket (/run/takwerx-etl/broker.sock, directory-mounted so a broker
# restart's fresh socket is still visible inside the container), and only the dedicated
# `takwerx-etl` uid may connect there. Every container it can start is forced onto the
# same hardened profile: the image is etl-local:<task>, the network is cloudtak_etl, no
# mounts, no caps, read-only root, uid 1000, memory capped. A compromised shim can run
# an ETL image it was already given, on the ETL network, and nothing else.
# ---------------------------------------------------------------------------
ETL_USER = 'takwerx-etl'
ETL_SOCKET_DIR = '/run/takwerx-etl'
ETL_SOCKET = ETL_SOCKET_DIR + '/broker.sock'
ETL_DATA_DIR = '/var/lib/takwerx-etl'
ETL_NETWORK = 'cloudtak_etl'
ETL_IMAGE_RE = re.compile(r'^etl-local:etl-[A-Za-z0-9-]{1,64}-v\d{1,4}\.\d{1,4}\.\d{1,4}$')
ETL_FN_RE = re.compile(r'^[A-Za-z0-9_-]{1,128}$')
ETL_ID_RE = re.compile(r'^[0-9a-f]{12,64}$')
ETL_ENV_KEY_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_]{0,127}$')
ETL_MEM_MIN_MB, ETL_MEM_MAX_MB = 128, 3008      # Lambda's classic range; above that is not an ETL
ETL_MAX_CONTAINERS = 64                         # bounds what a runaway/compromised shim can start
ETL_NANO_CPUS = 1_000_000_000                   # 1 CPU per run: a miner/fork-heavy ETL cannot starve TAK
ETL_MEM_TOTAL_FRACTION = 0.5                    # all live ETL containers together: at most half the RAM
_ETL_RUN_LOCK = threading.Lock()                # count + create are one step (parallel connections)
ETL_MAX_ENV = 64
ETL_MAX_ENV_BYTES = 64 * 1024
ETL_MAX_LOG_BYTES = 1024 * 1024
ETL_LABEL = 'etl-shim'
ETL_RUN_USER = '1000:1000'
ETL_ACTIONS = ('run', 'stop', 'logs', 'inspect', 'list', 'list-images', 'net')
ETL_MUTATING = ('run', 'stop')
DOCKER_SOCK = '/var/run/docker.sock'
# W6/W11: CloudTAK builds a real-AWS SQS QueueUrl, and the SDK ignores the endpoint override for
# it, so the shim answers that hostname over TLS (network alias) with a cert from a per-box CA.
# Root-owned, NOT under ETL_DATA_DIR: the shim owns that directory, so it could swap a path
# there for a symlink and redirect root's writes. root:<etl group> 0750, mounted read-only.
ETL_TLS_DIR = '/var/lib/takwerx-etl-tls'
ETL_SQS_HOST = 'sqs.us-east-1.amazonaws.com'     # fleet constant; the overlay pins AWS_REGION to match
ETL_TLS_DAYS = 3650
ETL_TLS_RENEW_SEC = 30 * 86400


class _DockerConn(http.client.HTTPConnection):
    def __init__(self, timeout=60):
        super().__init__('localhost', timeout=timeout)

    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect(DOCKER_SOCK)
        self.sock = s


def _docker_api(method, path, body=None, timeout=60):
    """(status, bytes) from the Docker Engine API. Paths are built here from validated
    values only — nothing from the request is ever concatenated in unchecked."""
    c = _DockerConn(timeout)
    try:
        data = json.dumps(body).encode() if body is not None else None
        c.request(method, path, body=data,
                  headers={'Content-Type': 'application/json'} if data else {})
        r = c.getresponse()
        return r.status, r.read(ETL_MAX_LOG_BYTES * 2)
    finally:
        c.close()


def _docker_json(method, path, body=None, ok=(200,)):
    st, buf = _docker_api(method, path, body)
    if st not in ok:
        raise RuntimeError(f'docker {method} {path.split("?")[0]}: {st} {buf[:300].decode(errors="replace")}')
    return json.loads(buf.decode()) if buf else {}


def _etl_demux(buf):
    """Docker's multiplexed log stream (8-byte frame headers) -> text. A TTY-less
    container always uses it; anything malformed just stops the decode."""
    out, i = [], 0
    while i + 8 <= len(buf):
        n = struct.unpack('>I', buf[i + 4:i + 8])[0]
        out.append(buf[i + 8:i + 8 + n].decode(errors='replace'))
        i += 8 + n
    return ''.join(out)


def _check_etl(req):
    """Fixed schema per action. Raises Denied. Shape errors are denials, never
    best-effort: an unexpected field is how a 'small' extension sneaks in."""
    a = req.get('action')
    if a not in ETL_ACTIONS:
        raise Denied(f'etl: unknown action {a!r}')
    fields = {'run': {'fn', 'image', 'env', 'memory_mb'},
              'stop': {'id'}, 'logs': {'id', 'since'}, 'inspect': {'id'},
              'list': set(), 'list-images': set(), 'net': set()}[a]
    extra = set(req) - {'op', 'action', 'timeout'} - fields
    if extra:
        raise Denied(f'etl {a}: unexpected fields {sorted(extra)}')
    if a == 'run':
        if not isinstance(req.get('fn'), str) or not ETL_FN_RE.fullmatch(req['fn']):
            raise Denied('etl run: fn must match ' + ETL_FN_RE.pattern)
        if not isinstance(req.get('image'), str) or not ETL_IMAGE_RE.fullmatch(req['image']):
            raise Denied('etl run: image must match ' + ETL_IMAGE_RE.pattern)
        mem = req.get('memory_mb')
        if not isinstance(mem, int) or isinstance(mem, bool) or not ETL_MEM_MIN_MB <= mem <= ETL_MEM_MAX_MB:
            raise Denied(f'etl run: memory_mb must be an int {ETL_MEM_MIN_MB}..{ETL_MEM_MAX_MB}')
        env = req.get('env', {})
        if not isinstance(env, dict) or len(env) > ETL_MAX_ENV:
            raise Denied(f'etl run: env must be an object of at most {ETL_MAX_ENV} entries')
        size = 0
        for k, v in env.items():
            if not ETL_ENV_KEY_RE.fullmatch(k) or not isinstance(v, str) or '\x00' in v:
                raise Denied(f'etl run: bad env entry {k[:40]!r}')
            size += len(k) + len(v)
        if size > ETL_MAX_ENV_BYTES:
            raise Denied('etl run: env too large')
    if a in ('stop', 'logs', 'inspect'):
        if not isinstance(req.get('id'), str) or not ETL_ID_RE.fullmatch(req['id']):
            raise Denied('etl: id must be a docker container id (hex)')
    if a == 'logs':
        since = req.get('since', 0)
        if not isinstance(since, int) or isinstance(since, bool) or since < 0:
            raise Denied('etl logs: since must be a non-negative int (epoch seconds)')


def _etl_host_config(mem_mb):
    """The hardened profile (W4). Built here, never taken from the request."""
    b = mem_mb * 1048576
    return {'NetworkMode': ETL_NETWORK, 'Memory': b, 'MemorySwap': b, 'NanoCpus': ETL_NANO_CPUS,
            'ReadonlyRootfs': True, 'Tmpfs': {'/tmp': f'rw,noexec,nosuid,size={mem_mb}m'},
            'CapDrop': ['ALL'], 'SecurityOpt': ['no-new-privileges'], 'PidsLimit': 256,
            'Privileged': False, 'Binds': [], 'Mounts': [], 'Devices': [],
            'AutoRemove': False, 'RestartPolicy': {'Name': 'no'},
            'LogConfig': {'Type': 'json-file', 'Config': {'max-size': '1m', 'max-file': '1'}}}


def _etl_owned(cid):
    """Inspect a container and refuse anything this verb did not start."""
    info = _docker_json('GET', f'/containers/{cid}/json')
    if (info.get('Config') or {}).get('Labels', {}).get(ETL_LABEL) != '1':
        raise Denied('etl: container is not an ETL run')
    return info


def _etl_list():
    flt = urllib.parse.quote(json.dumps({'label': [f'{ETL_LABEL}=1']}))
    return _docker_json('GET', f'/containers/json?all=1&filters={flt}')


def _do_etl(req):
    _check_etl(req)
    a = req['action']
    if a == 'net':
        net = _docker_json('GET', f'/networks/{ETL_NETWORK}')
        subs = [c.get('Subnet') for c in (net.get('IPAM') or {}).get('Config') or [] if '.' in (c.get('Subnet') or '')]
        return {'ok': True, 'network': ETL_NETWORK, 'subnets': subs}
    if a == 'list':
        return {'ok': True, 'containers': [
            {'id': c['Id'], 'name': (c.get('Names') or [''])[0].lstrip('/'),
             'fn': (c.get('Labels') or {}).get(ETL_LABEL + '.fn', ''), 'state': c.get('State')}
            for c in _etl_list()]}
    if a == 'list-images':
        out = []
        for im in _docker_json('GET', '/images/json'):
            for t in im.get('RepoTags') or []:
                if ETL_IMAGE_RE.fullmatch(t):
                    out.append({'tag': t.split(':', 1)[1], 'digest': im.get('Id'),
                                'capabilities': (im.get('Labels') or {}).get('com.cloudtak.capabilities')})
        return {'ok': True, 'images': out}
    if a == 'run':
        why = _etl_egress_gate()
        if why:
            return {'ok': False, 'code': 'EGRESS_NOT_ENFORCED', 'error': why}
        img = _docker_json('GET', f'/images/{urllib.parse.quote(req["image"], safe=":")}/json')
        if (img.get('Config') or {}).get('Volumes'):
            # A VOLUME would give a writable host-disk volume past ReadonlyRootfs (and outlive the run).
            return {'ok': False, 'code': 'IMAGE_VOLUMES', 'error': 'etl: image declares VOLUMEs; refused'}
        with _ETL_RUN_LOCK:
            live = _etl_list()
            if len(live) >= ETL_MAX_CONTAINERS:
                return {'ok': False, 'code': 'LIMIT', 'error': f'{ETL_MAX_CONTAINERS} ETL containers already exist'}
            used = sum(int((c.get('Labels') or {}).get(ETL_LABEL + '.mb') or ETL_MEM_MIN_MB) for c in live)
            cap = _etl_mem_cap_mb()
            if used + req['memory_mb'] > cap:
                return {'ok': False, 'code': 'LIMIT',
                        'error': f'ETL containers would use {used + req["memory_mb"]} MB (limit {cap} MB)'}
            name = f'etl-run-{req["fn"]}-{int(time.time() * 1000)}'
            body = {'Image': req['image'], 'User': ETL_RUN_USER,
                    'Env': [f'{k}={v}' for k, v in (req.get('env') or {}).items()],
                    'Labels': {ETL_LABEL: '1', ETL_LABEL + '.fn': req['fn'],
                               ETL_LABEL + '.mb': str(req['memory_mb'])},
                    'NetworkDisabled': False, 'HostConfig': _etl_host_config(req['memory_mb'])}
            # Engine API create never pulls: an image that is not already local is a 404.
            created = _docker_json('POST', f'/containers/create?name={urllib.parse.quote(name)}', body, ok=(201,))
        cid = created['Id']
        try:
            _docker_json('POST', f'/containers/{cid}/start', ok=(204, 304))
            info = _docker_json('GET', f'/containers/{cid}/json')
        except Exception:
            _docker_api('DELETE', f'/containers/{cid}?force=1&v=1')
            raise
        ip = (((info.get('NetworkSettings') or {}).get('Networks') or {}).get(ETL_NETWORK) or {}).get('IPAddress')
        return {'ok': True, 'id': cid, 'name': name, 'ip': ip}
    cid = req['id']
    info = _etl_owned(cid)
    if a == 'inspect':
        st = info.get('State') or {}
        ip = (((info.get('NetworkSettings') or {}).get('Networks') or {}).get(ETL_NETWORK) or {}).get('IPAddress')
        return {'ok': True, 'id': info.get('Id'), 'running': bool(st.get('Running')),
                'exit_code': st.get('ExitCode'), 'oom_killed': bool(st.get('OOMKilled')),
                'image': (info.get('Config') or {}).get('Image'), 'ip': ip}
    if a == 'logs':
        st, buf = _docker_api('GET', f'/containers/{cid}/logs?stdout=1&stderr=1&timestamps=1&since={int(req.get("since", 0))}')
        if st != 200:
            raise RuntimeError(f'docker logs: {st}')
        text = _etl_demux(buf)
        return {'ok': True, 'logs': text[-ETL_MAX_LOG_BYTES:], 'truncated': len(text) > ETL_MAX_LOG_BYTES}
    # stop: force-remove (an ETL run is throwaway; nothing to keep)
    st, buf = _docker_api('DELETE', f'/containers/{info["Id"]}?force=1&v=1')
    if st not in (204, 404):
        raise RuntimeError(f'docker rm: {st} {buf[:200].decode(errors="replace")}')
    return {'ok': True}


def _etl_summary(req):
    a = req.get('action')
    if a == 'run':
        return f"run fn={str(req.get('fn'))[:128]} image={str(req.get('image'))[:100]} mem={req.get('memory_mb')}"
    if a in ('stop', 'logs', 'inspect'):
        return f"{a} id={str(req.get('id'))[:64]}"
    return str(a)[:40]


def _etl_uid():
    try:
        return pwd.getpwnam(ETL_USER).pw_uid
    except KeyError:
        return None


def _do_etl_setup(req):
    """Console-only (main socket): create the takwerx-etl system user if missing and
    start the ETL listener. Idempotent. Returns the uid/gid the shim container runs as."""
    extra = set(req) - {'op', 'timeout'}
    if extra:
        raise Denied(f'etl_setup: takes no fields: {sorted(extra)}')
    if _etl_uid() is None:
        useradd = shutil.which('useradd', path=BROKER_TRUSTED_PATH)
        nologin = next((p for p in ('/usr/sbin/nologin', '/sbin/nologin') if os.path.exists(p)), '/bin/false')
        if not useradd:
            return {'ok': False, 'error': 'useradd not found'}
        r = subprocess.run([useradd, '--system', '--no-create-home', '--home-dir', '/nonexistent',
                            '--shell', nologin, '--user-group', ETL_USER],
                           capture_output=True, text=True, timeout=60)
        if r.returncode != 0 and _etl_uid() is None:
            return {'ok': False, 'error': (r.stderr or r.stdout).strip()[-300:]}
    pw = pwd.getpwnam(ETL_USER)
    # The shim's state (stacks, run history). Owned by the ETL user, nobody else reads it:
    # it holds the layer env CloudTAK put in the template, which includes the layer token.
    if os.path.islink(ETL_DATA_DIR):
        return {'ok': False, 'error': f'{ETL_DATA_DIR} is a symlink — refusing'}
    os.makedirs(ETL_DATA_DIR, exist_ok=True)
    os.chown(ETL_DATA_DIR, pw.pw_uid, pw.pw_gid)
    os.chmod(ETL_DATA_DIR, 0o700)
    try:
        tls = _etl_tls_ensure(pw.pw_gid)
    except (OSError, subprocess.SubprocessError, RuntimeError) as e:
        return {'ok': False, 'error': f'etl tls: {e}'[-300:]}
    started = _etl_listener_start()
    return {'ok': True, 'user': ETL_USER, 'uid': pw.pw_uid, 'gid': pw.pw_gid,
            'socket_dir': ETL_SOCKET_DIR, 'data_dir': ETL_DATA_DIR,
            'tls_dir': ETL_TLS_DIR, 'sqs_host': ETL_SQS_HOST, 'ca_pem': tls['ca_pem'],
            'tls': tls['state'], 'listener': 'started' if started else 'running'}


def _etl_tls_valid(openssl):
    """The leaf in ETL_TLS_DIR exists, is for ETL_SQS_HOST, chains to the CA next to it and
    is not within ETL_TLS_RENEW_SEC of expiry."""
    ca, leaf, key = (os.path.join(ETL_TLS_DIR, n) for n in ('ca.pem', 'tls.pem', 'tls.key'))
    if not all(os.path.isfile(p) and not os.path.islink(p) for p in (ca, leaf, key)):
        return False
    v = subprocess.run([openssl, 'verify', '-CAfile', ca, '-verify_hostname', ETL_SQS_HOST, leaf],
                       capture_output=True, text=True, timeout=30)
    if v.returncode != 0:
        return False
    e = subprocess.run([openssl, 'x509', '-noout', '-checkend', str(ETL_TLS_RENEW_SEC), '-in', leaf],
                       capture_output=True, text=True, timeout=30)
    return e.returncode == 0


def _etl_tls_ensure(etl_gid):
    """Create (or renew) the per-box CA + leaf the shim serves ETL_SQS_HOST with. Idempotent:
    a valid pair is left alone. The CA key never lands in ETL_TLS_DIR — it is created in a
    root-only temp dir and deleted once the leaf is signed, so nothing can mint another cert
    CloudTAK's `api`/`events` would trust. Returns {'ca_pem', 'state'}."""
    openssl = shutil.which('openssl', path=BROKER_TRUSTED_PATH)
    if not openssl:
        raise RuntimeError('openssl not found')
    if os.path.islink(ETL_TLS_DIR):
        raise RuntimeError(f'{ETL_TLS_DIR} is a symlink — refusing')
    os.makedirs(ETL_TLS_DIR, exist_ok=True)
    os.chown(ETL_TLS_DIR, 0, etl_gid)
    os.chmod(ETL_TLS_DIR, 0o750)
    state = 'kept'
    if not _etl_tls_valid(openssl):
        state = 'created'
        with tempfile.TemporaryDirectory(prefix='etl-tls-') as tmp:   # 0700, root
            def ossl(*args):
                r = subprocess.run([openssl, *args], capture_output=True, text=True, timeout=60, cwd=tmp)
                if r.returncode != 0:
                    raise RuntimeError(f'openssl {args[0]}: {(r.stderr or r.stdout).strip()[-200:]}')
            ext = os.path.join(tmp, 'leaf.ext')
            with open(ext, 'w') as f:
                f.write('basicConstraints=critical,CA:FALSE\n'
                        'keyUsage=critical,digitalSignature\n'
                        'extendedKeyUsage=serverAuth\n'
                        f'subjectAltName=DNS:{ETL_SQS_HOST}\n')
            ossl('req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes',
                 '-keyout', 'ca.key', '-out', 'ca.pem', '-days', str(ETL_TLS_DAYS),
                 '-subj', '/CN=infra-TAK ETL Runner local CA',
                 '-addext', 'basicConstraints=critical,CA:TRUE,pathlen:0',
                 '-addext', 'keyUsage=critical,keyCertSign,cRLSign')
            ossl('req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes',
                 '-keyout', 'tls.key', '-out', 'tls.csr', '-subj', f'/CN={ETL_SQS_HOST}')
            ossl('x509', '-req', '-in', 'tls.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key',
                 '-set_serial', '0x' + os.urandom(16).hex(), '-days', str(ETL_TLS_DAYS),
                 '-sha256', '-extfile', ext, '-out', 'tls.pem')
            # Into the root-owned dir: write next to the target, then rename (atomic per file).
            for name, mode in (('tls.key', 0o640), ('tls.pem', 0o644), ('ca.pem', 0o644)):
                dst = os.path.join(ETL_TLS_DIR, name)
                part = dst + '.new'
                shutil.copyfile(os.path.join(tmp, name), part)
                os.chown(part, 0, etl_gid)
                os.chmod(part, mode)
                os.replace(part, dst)
        # ca.key goes with the temp dir.
    with open(os.path.join(ETL_TLS_DIR, 'ca.pem')) as f:
        return {'ca_pem': f.read(), 'state': state}


# ---------------------------------------------------------------------------
# ETL Runner W5 (v10.4.0): egress block for ETL containers.
#
# ETLs run third-party code with network access. Docker already keeps them off CloudTAK's
# other networks, but two paths stay open without this: (1) through the bridge to any
# private / CGNAT / link-local address — the LAN, other boxes, a cloud's metadata service
# (169.254.169.254 hands out instance credentials); (2) to the HOST itself (console :5001,
# TAK :8443/:8089, every published container port), which is INPUT, not FORWARD, so
# DOCKER-USER never sees it. The ETL network has a fixed bridge name, so both rule sets
# match the interface and survive container restarts. Allowed: the ETL network itself
# (ETL -> api:5000), DNS, the public internet, and admin-listed private CIDRs (FORWARD
# only — the allow-list can never open the host). Rejected, not dropped, so a blocked ETL
# fails fast with a clear error instead of hanging to its timeout.
# State: ETL_EGRESS_CONF (root 0600). Present = enforced; the egress-watch thread re-asserts
# the rules every ETL_EGRESS_HEAL_SEC (reboot, docker restart, firewall reload).
# ---------------------------------------------------------------------------
def _etl_mem_cap_mb():
    try:
        with open('/proc/meminfo') as f:
            kb = int(re.search(r'^MemTotal:\s+(\d+)\s+kB', f.read(), re.M).group(1))
        return max(ETL_MEM_MAX_MB, int(kb / 1024 * ETL_MEM_TOTAL_FRACTION))
    except (OSError, AttributeError, ValueError):
        return ETL_MEM_MAX_MB


def _etl_egress_gate():
    """None when an ETL container may start, else the reason. No run without the egress block:
    the conf must exist, the rules converge now (this also closes the boot window where Docker
    put its own FORWARD rules above ours), the network must use the bridge the rules match, and
    an IPv6-enabled network needs the IPv6 rules."""
    allow = _etl_egress_conf_read()
    if allow is None:
        return 'egress block is not configured (turn ETL on from the console)'
    try:
        with _ETL_EGRESS_LOCK:
            st = _etl_egress_converge(allow)
        net = _docker_json('GET', f'/networks/{ETL_NETWORK}')
    except Exception as e:  # noqa: BLE001 — any failure means not enforced
        return f'egress block could not be verified: {e}'[:300]
    if (net.get('Options') or {}).get('com.docker.network.bridge.name') != ETL_BRIDGE:
        return f'{ETL_NETWORK} does not use bridge {ETL_BRIDGE}; the egress rules would not match it'
    if net.get('EnableIPv6') and st.get('v6') not in ('applied', 'kept'):
        return f'{ETL_NETWORK} has IPv6 but the IPv6 egress rules are not in place ({st.get("v6")})'
    return None


ETL_BRIDGE = 'br-cloudtak-etl'                  # 15 chars: the Linux IFNAMSIZ limit
ETL_EGRESS_CHAIN = 'TAKWERX-ETL'
ETL_EGRESS_CHAIN_IN = 'TAKWERX-ETL-IN'
ETL_EGRESS_CONF = '/var/lib/takwerx-etl-egress.json'
ETL_EGRESS_HEAL_SEC = 60
ETL_EGRESS_MAX_ALLOW = 32
ETL_EGRESS_BLOCK = {
    4: ('0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16',
        '172.16.0.0/12', '192.0.0.0/24', '192.168.0.0/16', '198.18.0.0/15', '224.0.0.0/4',
        '240.0.0.0/4',
        '168.63.129.16/32'),   # Azure WireServer: public address, VM goal state (DNS on 53 stays reachable)
    6: ('::1/128', 'fc00::/7', 'fe80::/10', 'ff00::/8'),
}
_ETL_EGRESS_LOCK = threading.Lock()
_ETL_EGRESS_WATCH = {'started': False}


def _etl_egress_allow_norm(allow):
    """Validate the admin allow-list. Every entry must be a private / CGNAT network (that is
    the only thing the block stops, so anything else is a mistake) and never loopback or
    link-local — the metadata service stays blocked whatever an admin types. Returns the
    sorted, de-duplicated canonical strings. Raises Denied."""
    if not isinstance(allow, list) or len(allow) > ETL_EGRESS_MAX_ALLOW:
        raise Denied(f'etl_egress: allow must be a list of at most {ETL_EGRESS_MAX_ALLOW} CIDRs')
    out = set()
    cgnat = ipaddress.ip_network('100.64.0.0/10')
    for a in allow:
        if not isinstance(a, str) or not re.fullmatch(r'[0-9A-Fa-f:./]{2,49}', a):
            raise Denied(f'etl_egress: bad CIDR: {str(a)[:60]!r}')
        try:
            n = ipaddress.ip_network(a, strict=False)
        except ValueError:
            raise Denied(f'etl_egress: bad CIDR: {a!r}')
        if n.is_loopback or n.is_link_local or n.is_multicast or n.is_unspecified or n.is_reserved \
                or (n.version == 4 and n.overlaps(ipaddress.ip_network('0.0.0.0/8'))):
            raise Denied(f'etl_egress: {n} can never be allowed (loopback / link-local / multicast / reserved)')
        if n.prefixlen < (8 if n.version == 4 else 16):
            raise Denied(f'etl_egress: {n} is too wide')
        if not (n.is_private or (n.version == 4 and n.subnet_of(cgnat))):
            raise Denied(f'etl_egress: {n} is not a private network (public addresses are already allowed)')
        out.add(str(n))
    return sorted(out, key=lambda s: (ipaddress.ip_network(s).version, s))


def _etl_egress_specs(version, allow):
    """(forward_rules, input_rules) for one IP family, each rule an argv tail after
    `-A <chain>`. The first FORWARD rule carries a hash of the whole set, so a check is one
    `-S` and a grep, independent of how a given iptables version prints the rest."""
    fwd = [['-m', 'conntrack', '--ctstate', 'ESTABLISHED,RELATED', '-j', 'RETURN'],
           ['-o', ETL_BRIDGE, '-j', 'RETURN'],
           ['-p', 'udp', '--dport', '53', '-j', 'RETURN'],
           ['-p', 'tcp', '--dport', '53', '-j', 'RETURN']]
    fwd += [['-d', a, '-j', 'RETURN'] for a in allow if ipaddress.ip_network(a).version == version]
    rej = 'icmp-admin-prohibited' if version == 4 else 'adm-prohibited'
    fwd += [['-d', b, '-j', 'REJECT', '--reject-with', rej] for b in ETL_EGRESS_BLOCK[version]]
    inp = [['-m', 'conntrack', '--ctstate', 'ESTABLISHED,RELATED', '-j', 'RETURN'],
           ['-j', 'REJECT', '--reject-with', rej]]
    tag = hashlib.sha256(json.dumps([fwd, inp]).encode()).hexdigest()[:16]
    for rules in (fwd, inp):
        rules.insert(0, ['-m', 'comment', '--comment', f'takwerx-etl-{tag}'])
    return fwd, inp, tag


def _etl_egress_tools():
    """[(version, iptables-binary)] for the families this box has. IPv4 is required."""
    out = []
    for v, name in ((4, 'iptables'), (6, 'ip6tables')):
        b = shutil.which(name, path=BROKER_TRUSTED_PATH)
        if b:
            out.append((v, b))
    return out


def _ipt(binary, *args):
    return subprocess.run([binary, '-w', '10', *args], capture_output=True, text=True, timeout=30)


def _etl_egress_converge(allow):
    """Make the rules exactly what `allow` says, for every family. Idempotent and cheap when
    already right (a few -S/-C calls). Returns {'v4': state, 'v6': state}; raises
    RuntimeError if IPv4 could not be enforced."""
    states = {}
    tools = _etl_egress_tools()
    if not any(v == 4 for v, _ in tools):
        raise RuntimeError('iptables not found')
    for v, ipt in tools:
        fwd, inp, tag = _etl_egress_specs(v, allow)
        try:
            changed = False
            for chain, rules in ((ETL_EGRESS_CHAIN, fwd), (ETL_EGRESS_CHAIN_IN, inp)):
                cur = _ipt(ipt, '-S', chain)
                if cur.returncode != 0:
                    r = _ipt(ipt, '-N', chain)
                    if r.returncode != 0:
                        raise RuntimeError(f'-N {chain}: {r.stderr.strip()[-200:]}')
                    cur_lines = []
                else:
                    cur_lines = [ln for ln in cur.stdout.splitlines() if ln.startswith('-A ')]
                ok = (len(cur_lines) == len(rules)
                      and f'takwerx-etl-{tag}' in (cur_lines[0] if cur_lines else ''))
                if not ok:
                    _ipt(ipt, '-F', chain)
                    for spec in rules:
                        r = _ipt(ipt, '-A', chain, *spec)
                        if r.returncode != 0:
                            raise RuntimeError(f'-A {chain} {" ".join(spec)}: {r.stderr.strip()[-200:]}')
                    changed = True
            # Hooks. FORWARD goes through DOCKER-USER when Docker made it (Docker keeps that
            # jump first in FORWARD); otherwise FORWARD itself.
            hook = 'DOCKER-USER' if _ipt(ipt, '-S', 'DOCKER-USER').returncode == 0 else 'FORWARD'
            if hook == 'DOCKER-USER':
                # A boot where the broker beat Docker hooked FORWARD; DOCKER-USER now covers it.
                for _ in range(8):
                    if _ipt(ipt, '-D', 'FORWARD', '-i', ETL_BRIDGE, '-j', ETL_EGRESS_CHAIN).returncode != 0:
                        break
            if hook == 'FORWARD':
                # Docker (started after us) inserts its own FORWARD rules at the top, which would
                # ACCEPT ETL traffic before our jump. Keep our jump first until DOCKER-USER exists.
                first = [ln for ln in _ipt(ipt, '-S', 'FORWARD').stdout.splitlines() if ln.startswith('-A ')][:1]
                if first and f'-j {ETL_EGRESS_CHAIN}' not in first[0]:
                    for _ in range(8):
                        if _ipt(ipt, '-D', 'FORWARD', '-i', ETL_BRIDGE, '-j', ETL_EGRESS_CHAIN).returncode != 0:
                            break
            for parent, child in ((hook, ETL_EGRESS_CHAIN), ('INPUT', ETL_EGRESS_CHAIN_IN)):
                jump = ['-i', ETL_BRIDGE, '-j', child]
                if _ipt(ipt, '-C', parent, *jump).returncode != 0:
                    r = _ipt(ipt, '-I', parent, '1', *jump)
                    if r.returncode != 0:
                        raise RuntimeError(f'-I {parent}: {r.stderr.strip()[-200:]}')
                    changed = True
            states[f'v{v}'] = 'applied' if changed else 'kept'
        except (RuntimeError, OSError, subprocess.SubprocessError) as e:
            if v == 4:
                raise RuntimeError(f'IPv4: {e}')
            states[f'v{v}'] = f'error: {e}'[:200]     # IPv6 off / no ip6 filter table
    return states


def _etl_egress_teardown():
    """Remove every hook and both chains, all families. Idempotent."""
    for _v, ipt in _etl_egress_tools():
        for parent, child in (('DOCKER-USER', ETL_EGRESS_CHAIN), ('FORWARD', ETL_EGRESS_CHAIN),
                              ('INPUT', ETL_EGRESS_CHAIN_IN)):
            for _ in range(8):           # duplicates from an older bug must not survive
                if _ipt(ipt, '-D', parent, '-i', ETL_BRIDGE, '-j', child).returncode != 0:
                    break
        for chain in (ETL_EGRESS_CHAIN, ETL_EGRESS_CHAIN_IN):
            _ipt(ipt, '-F', chain)
            _ipt(ipt, '-X', chain)


def _etl_egress_conf_read():
    try:
        with open(ETL_EGRESS_CONF) as f:
            c = json.load(f)
        return _etl_egress_allow_norm(c.get('allow') or [])
    except FileNotFoundError:
        return None
    except (OSError, ValueError, Denied):
        return []        # damaged state: enforce with no allow-list (fail closed)


def _etl_egress_conf_write(allow):
    if os.path.islink(ETL_EGRESS_CONF):
        os.unlink(ETL_EGRESS_CONF)
    part = ETL_EGRESS_CONF + '.new'
    fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as f:
        json.dump({'allow': allow}, f)
    os.replace(part, ETL_EGRESS_CONF)


def _etl_egress_watch():
    while True:
        time.sleep(ETL_EGRESS_HEAL_SEC)
        try:
            with _ETL_EGRESS_LOCK:
                allow = _etl_egress_conf_read()
                if allow is None:
                    continue
                st = _etl_egress_converge(allow)
            if 'applied' in st.values() and AUDIT:
                AUDIT.info(json.dumps({'op': 'etl_egress', 'verdict': 'INFO',
                                       'summary': f'egress rules re-applied: {st}'}))
        except Exception as e:  # noqa: BLE001 — the watch must outlive one bad pass
            if AUDIT:
                AUDIT.info(json.dumps({'op': 'etl_egress', 'verdict': 'ERROR',
                                       'summary': f'egress heal failed: {e}'[:300]}))


def _etl_egress_watch_start():
    with _ETL_EGRESS_LOCK:
        if _ETL_EGRESS_WATCH['started']:
            return
        _ETL_EGRESS_WATCH['started'] = True
    if _etl_egress_conf_read() is not None:
        try:
            with _ETL_EGRESS_LOCK:
                _etl_egress_converge(_etl_egress_conf_read())
        except Exception:  # noqa: BLE001 — the watch retries in a minute
            pass
    threading.Thread(target=_etl_egress_watch, daemon=True, name='etl-egress-watch').start()


def _check_etl_egress(req):
    extra = set(req) - {'op', 'action', 'allow', 'timeout'}
    if extra:
        raise Denied(f'etl_egress: unknown fields: {sorted(extra)}')
    action = req.get('action')
    if action not in ('apply', 'remove', 'status'):
        raise Denied(f'etl_egress: unknown action: {action!r}')
    if action == 'apply':
        _etl_egress_allow_norm(req.get('allow', []))
    elif 'allow' in req:
        raise Denied(f'etl_egress {action}: takes no allow')


def _do_etl_egress(req):
    action = req['action']
    with _ETL_EGRESS_LOCK:
        if action == 'apply':
            allow = _etl_egress_allow_norm(req.get('allow', []))
            # An allow entry over a Docker network would open other stacks' containers (Postgres,
            # Authentik, TAK) to every ETL. Refuse it; the ETL net reaches its own peers anyway.
            for net in _docker_json('GET', '/networks'):
                for c in (net.get('IPAM') or {}).get('Config') or []:
                    try:
                        dn = ipaddress.ip_network(c.get('Subnet') or '', strict=False)
                    except ValueError:
                        continue
                    for a in allow:
                        n = ipaddress.ip_network(a)
                        if n.version == dn.version and n.overlaps(dn):
                            raise Denied(f'etl_egress: {n} overlaps Docker network '
                                         f'{str(net.get("Name"))[:64]} ({dn}); refused')
            _etl_egress_conf_write(allow)        # first: the watch enforces even if this pass fails
            try:
                st = _etl_egress_converge(allow)
            except RuntimeError as e:
                return {'ok': False, 'error': str(e)[-300:]}
            return {'ok': True, 'allow': allow, 'state': st}
        if action == 'remove':
            if os.path.lexists(ETL_EGRESS_CONF):
                os.unlink(ETL_EGRESS_CONF)
            _etl_egress_teardown()
            return {'ok': True}
        allow = _etl_egress_conf_read()
        out = {'ok': True, 'enforced': allow is not None, 'allow': allow or [],
               'bridge': os.path.isdir(f'/sys/class/net/{ETL_BRIDGE}')}
        for v, ipt in _etl_egress_tools():
            _fwd, _inp, tag = _etl_egress_specs(v, allow or [])
            hook = 'DOCKER-USER' if _ipt(ipt, '-S', 'DOCKER-USER').returncode == 0 else 'FORWARD'
            s = _ipt(ipt, '-S', ETL_EGRESS_CHAIN)
            si = _ipt(ipt, '-S', ETL_EGRESS_CHAIN_IN)
            out[f'v{v}'] = bool(
                s.returncode == 0 and f'takwerx-etl-{tag}' in s.stdout
                and si.returncode == 0 and f'takwerx-etl-{tag}' in si.stdout
                and _ipt(ipt, '-C', hook, '-i', ETL_BRIDGE, '-j', ETL_EGRESS_CHAIN).returncode == 0
                and _ipt(ipt, '-C', 'INPUT', '-i', ETL_BRIDGE, '-j', ETL_EGRESS_CHAIN_IN).returncode == 0)
        return out


_ETL_SRV = {'srv': None}
_ETL_SRV_LOCK = threading.Lock()


def _etl_listener_start():
    """Serve the ETL socket if the ETL user exists. Returns True if it started now.
    The directory is root:<etl group> 0750 and the socket 0660, so only root and the
    ETL user can even reach it; the handler checks the peer uid again regardless."""
    with _ETL_SRV_LOCK:
        if _ETL_SRV['srv'] is not None:
            return False
        try:
            pw = pwd.getpwnam(ETL_USER)
        except KeyError:
            return False
        try:
            if os.path.islink(ETL_SOCKET_DIR):
                os.unlink(ETL_SOCKET_DIR)
            os.makedirs(ETL_SOCKET_DIR, exist_ok=True)
            os.chown(ETL_SOCKET_DIR, 0, pw.pw_gid)
            os.chmod(ETL_SOCKET_DIR, 0o750)
            if os.path.lexists(ETL_SOCKET):
                os.unlink(ETL_SOCKET)
            srv = _Server(ETL_SOCKET, _EtlHandler)
            os.chown(ETL_SOCKET, 0, pw.pw_gid)
            os.chmod(ETL_SOCKET, 0o660)
        except OSError as e:
            if AUDIT:
                AUDIT.info(json.dumps({'op': 'startup', 'verdict': 'ERROR',
                                       'summary': f'etl listener: {e}'}))
            return False
        _ETL_SRV['srv'] = srv
        threading.Thread(target=srv.serve_forever, daemon=True, name='etl-listener').start()
        if AUDIT:
            AUDIT.info(json.dumps({'op': 'startup', 'verdict': 'INFO',
                                   'summary': f'listening on {ETL_SOCKET} (uid {pw.pw_uid} only)'}))
        return True


def _etl_dispatch(req, peer):
    """The ETL socket's whole surface: ping + etl. Fail-closed in both broker modes."""
    op = req.get('op')
    if op == 'ping':
        return {'ok': True, 'pong': True}
    if op != 'etl':
        audit(peer, str(op)[:40], '', 'DENY', 'etl socket serves only the etl verb')
        return {'ok': False, 'code': 'DENIED', 'error': 'etl socket serves only the etl verb'}
    verdict, reason = _evaluate(req)
    if verdict == 'DENY':
        audit(peer, 'etl', _etl_summary(req), 'DENY', reason)
        return {'ok': False, 'code': 'DENIED', 'error': reason}
    # Runs happen every minute per layer; audit what changes state, not every read — and
    # audit the OUTCOME: stop's ownership check runs inside _do_etl, so logging ALLOW up
    # front recorded refused stops as allowed (seen live on etlspike, 2026-11-05).
    try:
        resp = _do_etl(req)
    except Denied as d:
        audit(peer, 'etl', _etl_summary(req), 'DENY', str(d))
        return {'ok': False, 'code': 'DENIED', 'error': str(d)}
    except Exception as e:  # noqa: BLE001 — recorded here with the real summary, then re-raised
        audit(peer, 'etl', _etl_summary(req), 'ERROR', f'{type(e).__name__}: {e}'[:300])
        raise _EtlAudited(e)
    if req.get('action') in ETL_MUTATING:
        audit(peer, 'etl', _etl_summary(req), 'ALLOW' if resp.get('ok') else 'ERROR',
              '' if resp.get('ok') else str(resp.get('error'))[:300])
    return resp


class _EtlAudited(Exception):
    """An ETL failure already written to the audit log; the handler must not log it twice."""
    def __init__(self, inner):
        super().__init__(f'{type(inner).__name__}: {inner}')


def _evaluate(req):
    """Return ('ALLOW'|'DENY', reason) for a data-plane request WITHOUT executing
    it. Never raises."""
    op = req.get('op')
    try:
        if op == 'write':
            _write_perm(req.get('perm'))        # ops #3055: no setuid/setgid, on every path
        if op == 'exec':
            # has_stdin uses the same test as _do_exec (`if inp`): keep the two the same.
            check_exec(req.get('argv') or [], req.get('cwd'), has_stdin=bool(req.get('input_b64')),
                       input_b64=req.get('input_b64'))
        elif op == 'write' and _abs(req.get('path')) == _OPENSSL_CNF:
            _check_openssl_cnf_write(req)      # exact-patch gate, not a blanket allow
        elif op in ('write', 'read'):
            try:
                _path_allowed(req.get('path'), readonly=(op == 'read'))
            except Denied as first:
                if op != 'write':
                    raise
                try:
                    _check_postinst_stub_write(req)  # ops #3045: the one fixed placeholder
                except Denied:
                    raise first                      # keep the first, more exact reason
            if op == 'write':
                _check_validated_write(req)     # ops #645 W2
        elif op == 'pg_dump':
            _check_pg_dump(req)
        elif op == 'stack_pg_dump':
            _check_stack_pg_dump(req)
        elif op == 'stack_nodered_tar':
            _check_stack_nodered_tar(req)
        elif op == 'stack_pg_restore':
            _check_stack_pg_restore(req)
        elif op == 'pg_restore':
            _check_pg_restore(req)
        elif op == 'pgminer_scan':
            _check_pgminer_scan(req)
        elif op == 'disk_reclaim':
            _check_disk_reclaim(req)
        elif op == 'takportal_sudoers':
            _check_takportal_sudoers(req)
        elif op == 'tak58_upgrade_db':
            _check_tak58_upgrade_db(req)
        elif op == 'tak58_setup_db':
            _check_tak58_setup_db(req)
        elif op == 'tak_check_coreconfig':
            _check_tak_check_coreconfig(req)    # ops #2776
        elif op == 'tak_java_default':
            _check_tak_java_default(req)    # 10.5.0 T1
        elif op == 'java_cacerts_sync':
            _check_java_cacerts_sync(req)
        elif op == 'certifi_upgrade':
            _check_certifi_upgrade(req)
        elif op == 'rpm_import_key':
            _check_rpm_import_key(req)
        elif op == 'pg_old_cluster':
            _check_pg_old_cluster(req)
        elif op == 'etl':
            _check_etl(req)
        elif op == 'etl_setup':
            if set(req) - {'op', 'timeout'}:
                raise Denied('etl_setup: takes no fields')
        elif op == 'etl_egress':
            _check_etl_egress(req)
        elif op == 'mediamtx_account':
            _check_mediamtx_account(req)
        elif op == 'meshrelay_account':
            _check_meshrelay_account(req)
        elif op == 'gd_render':
            _check_gd_render(req)           # ops #645 W2 part 2a
        elif op == 'gd_remove':
            _check_gd_remove(req)           # ops #645 W2 part 2b
        elif op == 'relay_return_routes':
            _check_relay_return_routes(req)  # ops #2749
        elif op == 'caddy_reload':
            _check_caddy_reload(req)        # ops #814
        elif op == 'unload_tls':
            _check_unload_tls(req)          # ops #2412
        elif op == 'video_port_guard':
            _check_video_port_guard(req)    # ops #2978
        elif op == 'wazuh_agent':
            _check_wazuh_agent(req)         # ops #1421
        elif op == 'wazuh_server':
            _check_wazuh_server(req)        # ops #1421 phase 2a
        elif op == 'access_harden':
            _check_access_harden(req)       # ops #1103 wave 2
        elif op == 'custom_module':
            _check_custom_module(req)       # Marketplace custom modules
        else:
            return ('DENY', f'unknown op: {op}')
        return ('ALLOW', '')
    except Denied as d:
        return ('DENY', str(d))


def _summary(req):
    op = req.get('op')
    if op == 'exec':
        argv = [str(a) for a in (req.get('argv') or [])]
        # Redact secrets that legitimately ride in argv (v10.1.0: the nmcli WiFi
        # profile shapes carry the operator-entered PSK — it must never reach
        # the persistent audit log or journald; CJIS "secrets never logged").
        # Generic rule: the token FOLLOWING a literal password-ish key.
        for i, a in enumerate(argv[:-1]):
            if a in _SECRET_VALUE_FLAGS:
                argv[i + 1] = '***'
        # In-token secrets (v10.1.4 WS15): the CloudTAK postgis sync rides the DB
        # password INSIDE a single argv token, so the following-token rule above
        # misses it — `psql ... -c "ALTER USER docker WITH PASSWORD 'secret'"` and
        # the env-assignment `PGPASSWORD=secret`. Redact the secret substring in
        # place (CJIS "secrets never logged"; the audit dir is root-only 0750, this
        # closes the last plaintext-DB-password path into the log + journald).
        argv = [_redact_inline_secrets(a) for a in argv]
        return ' '.join(argv)[:200]
    return str(req.get('path'))[:200]


# Argv keys whose NEXT token is a secret: nmcli WiFi PSK, keytool store/key
# passwords (ops #347: `keytool -storepass <pw>` was logged in clear), openssl
# -passin/-passout (`pass:<pw>`).
_SECRET_VALUE_FLAGS = frozenset((
    'password', 'wifi-sec.psk',
    '-storepass', '-keypass', '-srcstorepass', '-deststorepass', '-srckeypass',
    '-destkeypass', '-passin', '-passout', '-passwd',
))

_INLINE_SECRET_RES = (
    # PASSWORD '...' / PASSWORD "..." (SQL role DDL — quote style preserved, value masked)
    re.compile(r"(?i)(PASSWORD\s+)('[^']*'|\"[^\"]*\"|\S+)"),
    # PGPASSWORD=... / *_PASSWORD=... / *PASSWD=... / *TOKEN=... / *SECRET=... env assignments
    re.compile(r"(?i)\b([A-Z0-9_]*(?:PASSWORD|PASSWD|TOKEN|SECRET|API_?KEY)=)(\S+)"),
)


def _redact_inline_secrets(s):
    """Mask secret values embedded inside a single argv token (SQL PASSWORD '…'
    and NAME=value env assignments). Never raises."""
    try:
        out = s
        for rx in _INLINE_SECRET_RES:
            out = rx.sub(lambda m: m.group(1) + '***', out)
        return out
    except Exception:
        return s


def _summary_safe(req, field=None):
    """Best-effort summary/op for audit on the exception paths, where `req` may be
    empty or unparsed. `field='op'` returns the op name; otherwise the summary.
    Never raises — these run inside `except` handlers."""
    try:
        if not isinstance(req, dict):
            return 'unknown' if field == 'op' else ''
        if field == 'op':
            return str(req.get('op') or 'unknown')
        return _summary(req)
    except Exception:
        return 'unknown' if field == 'op' else ''


def _dispatch(req, peer):
    op = req.get('op')
    if op == 'ping':
        audit(peer, 'ping', '', 'ALLOW')
        return {'ok': True, 'pong': True, 'enforce': ENFORCE,
                'enforce_info': ENFORCE_INFO, 'deny_count': _DENY_COUNT,
                'readiness': _enforce_readiness(fresh=False),
                'src_sha': RUNNING_SRC_SHA, 'src_path': SELF_PATH,
                # ops #645 W1: '' until the broker runs from the root-owned layout
                'installed_commit': _installed_commit(),
                'root_install': dict(ROOT_MOVE_STATE),
                'security_level': BROKER_SECURITY_LEVEL}
    if op == 'broker_update':
        # ops #645 W1: fixed shape, fail-closed in both modes. Root fetches the
        # commit itself and installs it only if it is on GitHub main/dev/v* and
        # not below this broker's security level (_root_install).
        commit = req.get('commit')
        summary = str(commit)[:64]
        if set(req) - {'op', 'commit'} or not (
                isinstance(commit, str) and _COMMIT_RE.fullmatch(commit)):
            audit(peer, op, summary, 'DENY', 'bad broker_update request')
            return {'ok': False, 'code': 'DENIED',
                    'error': 'broker_update takes only a full 40-character commit id'}
        audit(peer, op, summary, 'ALLOW')
        r = _do_broker_update(req)
        if not r.get('ok'):
            audit(peer, op, summary, 'ERROR', r.get('error', '')[:300])
        return r
    if op == 'enforce_enable':
        # Operator opts the box in to enforcement (ratchet — enable only). Audited.
        audit(peer, 'enforce_enable', '', 'ALLOW')
        return _do_enforce_enable(req)
    # dry-run: report what the rulebook WOULD do, without executing. Used by the
    # self-test to verify deny rules even while the broker runs permissive.
    if op == 'check':
        inner = req.get('req') or {}
        verdict, reason = _evaluate(inner)
        return {'ok': True, 'verdict': verdict, 'reason': reason, 'enforce': ENFORCE}
    if op in ('pg_dump', 'stack_pg_dump', 'stack_nodered_tar', 'stack_pg_restore', 'pg_restore', 'pgminer_scan', 'disk_reclaim',
              'takportal_sudoers', 'tak58_upgrade_db', 'tak58_setup_db', 'tak_check_coreconfig', 'tak_java_default', 'java_cacerts_sync', 'certifi_upgrade',
              'rpm_import_key', 'pg_old_cluster', 'mediamtx_account', 'meshrelay_account', 'gd_render', 'gd_remove', 'caddy_reload',
              'relay_return_routes', 'access_harden', 'wazuh_agent', 'wazuh_server', 'unload_tls',
              'video_port_guard', 'custom_module'):
        verdict, reason = _evaluate(req)
        if op == 'pgminer_scan':
            summary = req.get('container', '')
        elif op == 'java_cacerts_sync':
            summary = JAVA_CACERTS
        elif op == 'certifi_upgrade':
            summary = CERTIFI_EDITOR_DIR
        elif op == 'rpm_import_key':
            summary = str(req.get('vendor'))
        elif op == 'stack_nodered_tar':
            summary = f"{_STACK_NODERED_CONTAINER} -> {req.get('path')}"
        elif op in ('stack_pg_dump', 'stack_pg_restore'):
            summary = f"{req.get('container')} {'->' if op == 'stack_pg_dump' else '<-'} {req.get('path')}"
        elif op == 'pg_old_cluster':
            summary = f"action={req.get('action')} major={_PG_OLD_MAJOR}"
        elif op == 'mediamtx_account':
            summary = MEDIAMTX_USER
        elif op == 'meshrelay_account':
            summary = MESHRELAY_USER
        elif op == 'disk_reclaim':
            summary = f"mode={req.get('mode')} lv={req.get('confirm_lv') or '-'}"
        elif op == 'takportal_sudoers':
            summary = f"action={req.get('action')} user={BROKER_USER}"
        elif op == 'tak58_upgrade_db':
            summary = _TAK58_UPGRADE_DB
        elif op == 'tak58_setup_db':
            summary = _TAK58_SETUP_DB
        elif op == 'tak_check_coreconfig':
            summary = '/opt/tak/CoreConfig.xml (check only)'
        elif op == 'tak_java_default':
            summary = f"java -> {str(req.get('major'))[:8]}"
        elif op == 'gd_render':
            summary = f"{GD_DIR}/{str(req.get('name'))[:80]} keys={','.join(sorted(map(str, req.get('values') or {})))[:200]}"
        elif op == 'gd_remove':
            summary = f"{GD_DIR}/{str(req.get('name'))[:80]}"
        elif op == 'relay_return_routes':
            summary = f"{RELAY_RR_PATH} action={str(req.get('action'))[:20]}"   # never the text
        elif op == 'caddy_reload':
            summary = CADDY_RELOAD_FILE
        elif op == 'unload_tls':
            summary = 'modprobe -r tls'
        elif op == 'video_port_guard':
            _r = req.get('rules') if isinstance(req.get('rules'), list) else []
            summary = ('video port guard: ' + (', '.join(
                f"{x.get('port')}/{x.get('proto')}" for x in _r[:8] if isinstance(x, dict)) or 'none'))[:160]
        elif op == 'wazuh_agent':
            # never the password, the certificate text or any file text (ops #1421 C3)
            summary = f"action={str(req.get('action'))[:20]} server={str(req.get('server', '-'))[:80]}"
        elif op == 'wazuh_server':
            # never a password or file text; addresses only as a count (ops #1421 phase 2a)
            _n = len(req.get('addresses') or req.get('allow') or [])
            summary = f"action={str(req.get('action'))[:20]} server={str(req.get('server', '-'))[:80]} addresses={_n}"
        elif op == 'access_harden':
            summary = f"action={req.get('action')}"
        elif op == 'custom_module':
            # fields only, never file text (there is none)
            summary = f"action={str(req.get('action'))[:20]} id={str(req.get('id'))[:20]}"
        else:
            summary = _summary(req)
        if verdict == 'DENY':
            # fail-closed in BOTH modes — new ops, nothing legacy to preserve
            audit(peer, op, summary, 'DENY', reason)
            return {'ok': False, 'code': 'DENIED', 'error': reason}
        audit(peer, op, summary, 'ALLOW')
        if op == 'pg_dump':
            return _do_pg_dump(req)
        if op == 'stack_pg_dump':
            return _do_stack_pg_dump(req)
        if op == 'stack_nodered_tar':
            return _do_stack_nodered_tar(req)
        if op == 'stack_pg_restore':
            return _do_stack_pg_restore(req)
        if op == 'pg_restore':
            return _do_pg_restore(req)
        if op == 'disk_reclaim':
            try:
                return _do_disk_reclaim(req)
            finally:
                _nosuid_apply_logged('after disk_reclaim')   # ops #645 W2.5: re-apply
        if op == 'takportal_sudoers':
            return _do_takportal_sudoers(req)
        if op == 'tak58_upgrade_db':
            return _do_tak58_upgrade_db(req)
        if op == 'tak58_setup_db':
            return _do_tak58_setup_db(req)
        if op == 'tak_check_coreconfig':
            return _do_tak_check_coreconfig(req)
        if op == 'tak_java_default':
            return _do_tak_java_default(req)
        if op == 'java_cacerts_sync':
            return _do_java_cacerts_sync(req)
        if op == 'certifi_upgrade':
            return _do_certifi_upgrade(req)
        if op == 'rpm_import_key':
            return _do_rpm_import_key(req)
        if op == 'pg_old_cluster':
            return _do_pg_old_cluster(req)
        if op == 'mediamtx_account':
            return _do_mediamtx_account(req)
        if op == 'meshrelay_account':
            return _do_meshrelay_account(req)
        if op == 'gd_render':
            return _do_gd_render(req)
        if op == 'gd_remove':
            return _do_gd_remove(req)
        if op == 'relay_return_routes':
            return _do_relay_return_routes(req)
        if op == 'caddy_reload':
            return _do_caddy_reload(req)
        if op == 'unload_tls':
            return _do_unload_tls(req)
        if op == 'video_port_guard':
            return _do_video_port_guard(req)
        if op == 'wazuh_agent':
            return _do_wazuh_agent(req)
        if op == 'wazuh_server':
            return _do_wazuh_server(req)
        if op == 'access_harden':
            return _do_access_harden(req)
        if op == 'custom_module':
            return _do_custom_module(req)
        return _do_pgminer_scan(req)
    if op == 'etl':
        # The console reaches the same verb on the main socket (status, uninstall
        # clean-up). Same schema, same fail-closed gate as the ETL socket.
        return _etl_dispatch(req, peer)
    if op == 'etl_setup':
        verdict, reason = _evaluate(req)
        audit(peer, 'etl_setup', ETL_USER, verdict, reason)
        if verdict == 'DENY':
            return {'ok': False, 'code': 'DENIED', 'error': reason}
        return _do_etl_setup(req)
    if op == 'etl_egress':
        # Console-only (main socket). Not reachable from the ETL socket: the shim must never
        # be able to loosen the box's own egress block.
        verdict, reason = _evaluate(req)
        audit(peer, 'etl_egress', f"{req.get('action')} allow={req.get('allow') or []}"[:300],
              verdict, reason)
        if verdict == 'DENY':
            return {'ok': False, 'code': 'DENIED', 'error': reason}
        return _do_etl_egress(req)
    if op in ('exec', 'write', 'read'):
        verdict, reason = _evaluate(req)
        summary = _summary(req)
        if verdict == 'DENY':
            if ENFORCE:
                audit(peer, op, summary, 'DENY', reason)
                return {'ok': False, 'code': 'DENIED', 'error': reason}
            # permissive: record what WOULD be denied, then execute anyway (the
            # console is root today, so this is mediation+audit, not a new hole).
            audit(peer, op, summary, 'WOULD-DENY', reason)
        else:
            audit(peer, op, summary, 'ALLOW')
        if op == 'exec':
            return _do_exec(req)
        if op == 'write':
            return _do_write(req)
        return _do_read(req)
    audit(peer, str(op), '', 'DENY', 'unknown op')
    return {'ok': False, 'code': 'DENIED', 'error': f'unknown op: {op}'}


# ---------------------------------------------------------------------------
# MediaMTX profile (ops #643)
# ---------------------------------------------------------------------------
# MediaMTX and its web editor (internet-facing) run as their own account, not the
# console's. They used to share `takwerx`, so an editor bug could edit the console's
# code in /opt/infratak or send the broker anything the console may. They still need
# a few root actions (upgrade/rollback the MediaMTX binary, restart their own units,
# install codec packages, open their stream ports), so they get their OWN socket and
# only the argv shapes the editor actually sends (mediamtx-installer
# config-editor/mediamtx_config_editor.py: _mtx_broker_exec / mtx_copy_priv /
# mtx_install_binary / _firewall_exec / deps install). Always enforced: there is no
# permissive mode on this socket, and every request is audited with the peer uid.
MEDIAMTX_USER = 'mediamtx'
MEDIAMTX_SOCKET_PATH = os.environ.get('TAKWERX_BROKER_MEDIAMTX_SOCKET',
                                      '/run/takwerx-broker-mediamtx.sock')
_MTX_BIN = '/usr/local/bin/mediamtx'
_MTX_CONF = '/usr/local/etc/mediamtx.yml'
_MTX_CONF_BACKUPS = '/usr/local/etc/mediamtx_backups/'
_MTX_EDITOR_DIR = '/opt/mediamtx-webeditor/'
_MTX_BIN_STAGED = '/opt/mediamtx-webeditor/binstage/mediamtx'
_MTX_UNITS = frozenset(('mediamtx', 'mediamtx.service',
                        'mediamtx-webeditor', 'mediamtx-webeditor.service'))
_MTX_SYSTEMCTL_VERBS = frozenset(('is-active', 'is-enabled', 'status',
                                  'start', 'stop', 'restart'))
# The editor's own DEPS_PACKAGES (Dependencies tab), nothing else.
_MTX_PKGS = {
    'apt': frozenset(('ffmpeg', 'gstreamer1.0-tools', 'gstreamer1.0-plugins-base',
                      'gstreamer1.0-plugins-good', 'gstreamer1.0-plugins-bad',
                      'gstreamer1.0-libav', 'gstreamer1.0-rtsp')),
    'dnf': frozenset(('ffmpeg', 'gstreamer1', 'gstreamer1-plugins-base',
                      'gstreamer1-plugins-good', 'gstreamer1-plugins-bad-free',
                      'gstreamer1-plugins-ugly-free', 'gstreamer1-libav',
                      'gstreamer1-plugins-bad-freeworld', 'gstreamer1-plugins-ugly',
                      'gstreamer1-rtsp-server')),
}
# Stream ports are the operator's choice in the editor, so any port may be opened or
# closed EXCEPT these: SSH/HTTP(S) access to the box and the loopback-only admin
# surfaces of infra-TAK and its modules. Opening one of those to the internet, or
# closing SSH or 443, is not something a streaming editor ever needs to do.
_MTX_FW_PROTECTED_PORTS = frozenset((
    22, 80, 443,
    5001,                     # infra-TAK console
    5080, 9898, 8888,         # MediaMTX web editor, MediaMTX API, HLS (Caddy only)
    9996, 9997, 9998, 9999,   # MediaMTX playback/CloudTAK media API/metrics/pprof
    8080, 8443, 8444, 8446, 8089, 9001,   # TAK Server
    9000, 9090, 9443,         # Authentik
    5432, 6432,               # Postgres, pgbouncer
    1880,                     # Node-RED
))
_MTX_PORT_RE = re.compile(r'^([0-9]{1,5})/(tcp|udp)$')
_MTX_BACKUP_NAME_RE = re.compile(r'^[A-Za-z0-9._-]+$')
_ELF_MAGIC = b'\x7fELF'


def _mtx_uid():
    try:
        return pwd.getpwnam(MEDIAMTX_USER).pw_uid
    except KeyError:
        return None


def _mtx_clean_path(p):
    """Absolute, normalised, no NUL and no `..` — else Denied."""
    if not isinstance(p, str) or not p.startswith('/') or '\x00' in p:
        raise Denied(f'mediamtx: bad path {p!r}')
    if os.path.normpath(p) != p.rstrip('/') or '/../' in p + '/':
        raise Denied(f'mediamtx: path not normalised: {p}')
    return p


def _mtx_own_path(p):
    """True for paths that belong to MediaMTX itself: the editor dir, the config file
    and its backups. A copy between these runs AS the mediamtx account, so a symlink
    it planted can only reach what it could already read or write."""
    return (p.startswith(_MTX_EDITOR_DIR) or p.startswith(_MTX_CONF_BACKUPS)
            or p == _MTX_CONF or (p.startswith(_MTX_CONF + '.')
                                  and _MTX_BACKUP_NAME_RE.fullmatch(os.path.basename(p))))


def _mtx_port_ok(spec):
    m = _MTX_PORT_RE.fullmatch(spec or '')
    if not m:
        raise Denied(f'mediamtx: bad port spec {spec!r}')
    port = int(m.group(1))
    if not 1 <= port <= 65535:
        raise Denied(f'mediamtx: bad port {port}')
    if port in _MTX_FW_PROTECTED_PORTS:
        raise Denied(f'mediamtx: port {port} is not a stream port')
    return True


def check_mediamtx_exec(argv):
    """Classify one exec request from the mediamtx account.

    Returns 'root' (run as root, exact shape checked here), 'user' (run as the
    mediamtx account) or 'install' (the staged-binary swap, done in-process by
    _mtx_install_binary). Raises Denied for everything else."""
    if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
        raise Denied('mediamtx: argv must be a non-empty list of strings')
    if any('\x00' in a for a in argv):
        raise Denied('mediamtx: NUL in argv')
    cmd, args = argv[0], argv[1:]
    if '/' in cmd:
        raise Denied(f'mediamtx: bare command names only: {cmd}')
    if cmd == 'systemctl':
        if len(args) == 2 and args[0] == 'is-active' and args[1] == 'takwerx-broker':
            return 'root'                       # the editor's "is the broker there" probe
        if len(args) == 2 and args[0] in _MTX_SYSTEMCTL_VERBS and args[1] in _MTX_UNITS:
            return 'root'
        raise Denied(f'mediamtx: systemctl {" ".join(args)[:80]} not allowed')
    if cmd == 'test':
        # Cert-file existence check (resolve_existing_cert): only cert/key names.
        if (len(args) == 2 and args[0] == '-f'
                and _mtx_clean_path(args[1]).endswith(('.crt', '.key', '.pem', '.cer'))):
            return 'root'
        raise Denied('mediamtx: test only as `test -f <cert or key file>`')
    if cmd == 'cp':
        if len(args) != 2:
            raise Denied('mediamtx: cp takes exactly SRC DST (no flags)')
        src, dst = _mtx_clean_path(args[0]), _mtx_clean_path(args[1])
        if src == _MTX_BIN_STAGED and dst == _MTX_BIN:
            return 'install'
        if dst == _MTX_BIN:
            raise Denied(f'mediamtx: the binary is installed only from {_MTX_BIN_STAGED}')
        if (src == _MTX_BIN or _mtx_own_path(src)) and _mtx_own_path(dst):
            return 'user'
        raise Denied(f'mediamtx: cp {src} -> {dst} not allowed')
    if cmd == 'chmod':
        if args == ['755', _MTX_BIN]:
            return 'root'
        raise Denied('mediamtx: chmod only as `chmod 755 /usr/local/bin/mediamtx`')
    if cmd == 'restorecon':
        if args == [_MTX_BIN]:
            return 'root'
        raise Denied('mediamtx: restorecon only on /usr/local/bin/mediamtx')
    if cmd in ('apt-get', 'dnf'):
        pm = 'apt' if cmd == 'apt-get' else 'dnf'
        if args == (['update', '-qq'] if pm == 'apt' else ['-q', 'makecache']):
            return 'root'
        fixed = ['install', '-y', '-q'] if pm == 'apt' else ['install', '-y']
        if args[:len(fixed)] == fixed:
            pkgs = args[len(fixed):]
            if pkgs and all(p in _MTX_PKGS[pm] for p in pkgs):
                return 'root'
        raise Denied(f'mediamtx: {cmd} {" ".join(args)[:120]} not allowed')
    if cmd == 'ufw':
        if args == ['status']:
            return 'root'
        if len(args) == 2 and args[0] == 'allow' and _mtx_port_ok(args[1]):
            return 'root'
        if len(args) == 3 and args[:2] == ['delete', 'allow'] and _mtx_port_ok(args[2]):
            return 'root'
        raise Denied(f'mediamtx: ufw {" ".join(args)[:80]} not allowed')
    if cmd == 'firewall-cmd':
        if args == ['--list-ports']:
            return 'root'
        rest = args[1:] if args[:1] == ['--permanent'] else args
        if len(rest) == 1:
            for flag in ('--add-port=', '--remove-port='):
                if rest[0].startswith(flag) and _mtx_port_ok(rest[0][len(flag):]):
                    return 'root'
        raise Denied(f'mediamtx: firewall-cmd {" ".join(args)[:80]} not allowed')
    raise Denied(f'mediamtx: command not allowed: {cmd}')


def _mtx_install_binary():
    """Swap the staged MediaMTX binary into /usr/local/bin as root, without ever
    following a link the mediamtx account could plant: the staged file is opened
    O_NOFOLLOW from a dir whose real path is checked, must be a regular file owned by
    the mediamtx account, and must be an ELF. Written to a temp file next to the
    target (root-owned dir) and renamed over it. The binary is never run here."""
    uid = _mtx_uid()
    if uid is None:
        raise Denied('mediamtx: account missing')
    stage_dir = os.path.dirname(_MTX_BIN_STAGED)
    if os.path.realpath(stage_dir) != stage_dir:
        raise Denied('mediamtx: staging dir is a link')
    fd = os.open(_MTX_BIN_STAGED, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != uid:
            raise Denied('mediamtx: staged binary must be a regular file owned by mediamtx')
        if st.st_size > 512 * 1024 * 1024:
            raise Denied('mediamtx: staged binary too large')
        with os.fdopen(os.dup(fd), 'rb') as src:
            head = src.read(4)
            if head != _ELF_MAGIC:
                raise Denied('mediamtx: staged file is not an ELF binary')
            tmp_fd, tmp = tempfile.mkstemp(dir=os.path.dirname(_MTX_BIN), prefix='.mediamtx-new-')
            try:
                with os.fdopen(tmp_fd, 'wb') as out:
                    out.write(head)
                    shutil.copyfileobj(src, out, 1024 * 1024)
                    os.fchmod(out.fileno(), 0o755)
                os.replace(tmp, _MTX_BIN)
            except BaseException:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
                raise
    finally:
        os.close(fd)
    return {'ok': True, 'returncode': 0, 'stdout_b64': '', 'stderr_b64': ''}


def _mtx_run(argv, timeout, as_user):
    """Run an already-classified argv. `as_user` drops to the mediamtx account."""
    resolved = shutil.which(argv[0], path=BROKER_TRUSTED_PATH)
    if not resolved:
        raise Denied(f'mediamtx: {argv[0]} not on the trusted PATH')
    kw = {}
    env = None
    if as_user:
        uid = _mtx_uid()
        if uid is None:
            raise Denied('mediamtx: account missing')
        pw = pwd.getpwuid(uid)
        kw = {'user': uid, 'group': pw.pw_gid, 'extra_groups': []}
        env = {'PATH': BROKER_TRUSTED_PATH, 'HOME': '/', 'LC_ALL': 'C'}
    elif os.path.basename(resolved) == 'apt-get':
        env = dict(os.environ)
        env.setdefault('DEBIAN_FRONTEND', 'noninteractive')
        env.setdefault('NEEDRESTART_MODE', 'l')
        env.setdefault('DPKG_FORCE', 'confdef,confold')
    proc = _run_maybe_ufw_locked([resolved] + list(argv[1:]), capture_output=True,
                                 timeout=timeout, cwd='/', env=env, **kw)
    return {
        'ok': True,
        'returncode': proc.returncode,
        'stdout_b64': base64.b64encode(proc.stdout or b'').decode(),
        'stderr_b64': base64.b64encode(proc.stderr or b'').decode(),
    }


def _dispatch_mediamtx(req, peer):
    """The whole rulebook for the mediamtx socket. Fail closed in every mode."""
    op = req.get('op') if isinstance(req, dict) else None
    if op != 'exec':
        audit(peer, f'mediamtx:{op}', '', 'DENY', 'only exec is served to mediamtx')
        return {'ok': False, 'code': 'DENIED', 'error': f'op not allowed for mediamtx: {op}'}
    argv = req.get('argv')
    summary = _summary(req)
    try:
        kind = check_mediamtx_exec(argv)
    except Denied as d:
        audit(peer, 'mediamtx:exec', summary, 'DENY', str(d))
        return {'ok': False, 'code': 'DENIED', 'error': str(d)}
    audit(peer, 'mediamtx:exec', summary, 'ALLOW', kind)
    timeout = min(int(req.get('timeout') or DEFAULT_TIMEOUT), MAX_TIMEOUT)
    if kind == 'install':
        return _mtx_install_binary()
    return _mtx_run(argv, timeout, as_user=(kind == 'user'))


def _allowed_mediamtx_peer(uid):
    """The mediamtx socket serves the mediamtx account (and root, for checks) only.
    The console account is refused here: it has its own socket and rulebook."""
    return uid == 0 or (uid is not None and uid >= 0 and uid == _mtx_uid())


_MTX_SRV = None
_MTX_SRV_LOCK = threading.Lock()


def _check_mediamtx_account(req):
    """Fixed-shape op: no arguments are read, so there is nothing to validate."""
    extra = set(req) - {'op'}
    if extra:
        raise Denied(f'mediamtx_account takes no arguments: {sorted(extra)}')


def _mtx_account_problem():
    """Why an existing `mediamtx` account is unfit to run MediaMTX, or ''."""
    try:
        pw = pwd.getpwnam(MEDIAMTX_USER)
    except KeyError:
        return 'missing'
    if pw.pw_uid == 0 or pw.pw_gid == 0:
        return 'mediamtx account is uid/gid 0'
    try:
        if MEDIAMTX_USER in grp.getgrnam(BROKER_USER).gr_mem:
            return f'mediamtx account is in group {BROKER_USER}'
        if pw.pw_gid == grp.getgrnam(BROKER_USER).gr_gid:
            return f'mediamtx account has primary group {BROKER_USER}'
    except KeyError:
        pass
    return ''


def _do_mediamtx_account(req):
    """Create the `mediamtx` system account (own group, no home, no shell) when it is
    missing, then serve the mediamtx socket. The console asks for this before it moves
    the MediaMTX units off its own account. Never adds groups to an existing account."""
    global _MTX_SRV
    created = False
    if _mtx_account_problem() == 'missing':
        groupadd = shutil.which('groupadd', path=BROKER_TRUSTED_PATH)
        useradd = shutil.which('useradd', path=BROKER_TRUSTED_PATH)
        if not groupadd or not useradd:
            return {'ok': False, 'code': 'ERROR', 'error': 'groupadd/useradd not found'}
        try:
            grp.getgrnam(MEDIAMTX_USER)
        except KeyError:
            subprocess.run([groupadd, '--system', MEDIAMTX_USER],
                           capture_output=True, timeout=30)
        nologin = '/usr/sbin/nologin' if os.path.exists('/usr/sbin/nologin') else '/sbin/nologin'
        r = subprocess.run([useradd, '--system', '-g', MEDIAMTX_USER, '-M', '-d', '/nonexistent',
                            '-s', nologin, MEDIAMTX_USER], capture_output=True, timeout=30)
        if r.returncode != 0 and _mtx_account_problem() == 'missing':
            return {'ok': False, 'code': 'ERROR',
                    'error': 'useradd failed: ' + (r.stderr or b'').decode(errors='replace')[-200:]}
        created = True
    problem = _mtx_account_problem()
    if problem:
        return {'ok': False, 'code': 'ERROR', 'error': problem}
    with _MTX_SRV_LOCK:
        if _MTX_SRV is None or not os.path.exists(MEDIAMTX_SOCKET_PATH):
            _MTX_SRV = _start_mediamtx_listener()
    return {'ok': True, 'created': created, 'uid': _mtx_uid(),
            'socket': MEDIAMTX_SOCKET_PATH if _MTX_SRV is not None else ''}


def _check_meshrelay_account(req):
    """Fixed-shape op (ops #973): no arguments are read, so there is nothing to validate."""
    extra = set(req) - {'op'}
    if extra:
        raise Denied(f'meshrelay_account takes no arguments: {sorted(extra)}')


_NO_LOGIN_SHELLS = frozenset({'/usr/sbin/nologin', '/sbin/nologin', '/bin/false', '/usr/bin/false'})


def _meshrelay_account_problem():
    """Why an existing `ptt` account is unfit to run the MeshRelay server, or ''.
    It faces the internet, so it must be exactly what the op creates: uid/gid not 0, no login
    shell, its own group as the primary group, and no other group at all (a `ptt` in docker,
    sudo, wheel, disk, shadow or adm would run the server with that reach; Security, ops #980)."""
    try:
        pw = pwd.getpwnam(MESHRELAY_USER)
    except KeyError:
        return 'missing'
    if pw.pw_uid == 0 or pw.pw_gid == 0:
        return 'ptt account is uid/gid 0'
    if pw.pw_shell not in _NO_LOGIN_SHELLS:
        return f'ptt account has a login shell: {pw.pw_shell}'
    try:
        primary = grp.getgrgid(pw.pw_gid).gr_name
    except KeyError:
        return 'ptt account has a primary group that does not exist'
    if primary != MESHRELAY_USER:
        return f'ptt account has primary group {primary}, not {MESHRELAY_USER}'
    extra = sorted(g.gr_name for g in grp.getgrall()
                   if MESHRELAY_USER in g.gr_mem and g.gr_name != MESHRELAY_USER)
    if extra:
        return f'ptt account is in other groups: {", ".join(extra)}'
    return ''


def _do_meshrelay_account(req):
    """Create the `ptt` system account (own group, no home, no shell) when it is missing.
    Never adds groups to an existing account, and refuses an existing one that is uid 0, has a
    login shell, or is in any group besides its own (`_meshrelay_account_problem`). The
    MeshRelay unit runs as this account (ops #973)."""
    created = False
    if _meshrelay_account_problem() == 'missing':
        groupadd = shutil.which('groupadd', path=BROKER_TRUSTED_PATH)
        useradd = shutil.which('useradd', path=BROKER_TRUSTED_PATH)
        if not groupadd or not useradd:
            return {'ok': False, 'code': 'ERROR', 'error': 'groupadd/useradd not found'}
        try:
            grp.getgrnam(MESHRELAY_USER)
        except KeyError:
            subprocess.run([groupadd, '--system', MESHRELAY_USER],
                           capture_output=True, timeout=30)
        nologin = '/usr/sbin/nologin' if os.path.exists('/usr/sbin/nologin') else '/sbin/nologin'
        r = subprocess.run([useradd, '--system', '-g', MESHRELAY_USER, '-M', '-d', '/nonexistent',
                            '-s', nologin, MESHRELAY_USER], capture_output=True, timeout=30)
        if r.returncode != 0 and _meshrelay_account_problem() == 'missing':
            return {'ok': False, 'code': 'ERROR',
                    'error': 'useradd failed: ' + (r.stderr or b'').decode(errors='replace')[-200:]}
        created = True
    problem = _meshrelay_account_problem()
    if problem:
        return {'ok': False, 'code': 'ERROR', 'error': problem}
    pw = pwd.getpwnam(MESHRELAY_USER)
    return {'ok': True, 'created': created, 'uid': pw.pw_uid, 'gid': pw.pw_gid}


# ── Custom modules (Marketplace → Custom modules) ─────────────────────────────
# A module the operator installs from their own private GitHub repository. Root never runs
# the module's code: each module has its own system user (infratak-mod-<id>: no login shell,
# no group but its own), install.sh runs as that user in a sandboxed transient unit, and the
# module's service runs as that user from a unit THIS file writes from validated fields. The
# console never sends unit text, Caddy text or a script for root. The Caddy route is part of
# the console's generated Caddyfile (modules/custom_modules.caddy_lines). One op, fixed
# actions, each a small job:
#   create_user  the account and /opt/infratak-mod-<id>/{src,data}
#   install      unpack the console's download (git archive of the pinned commit, no .git)
#                as the module user, then run install.sh as the module user; on failure the
#                previous src/ comes back
#   write_unit   /etc/systemd/system/infratak-mod-<id>.service, then (re)start it and check
#                that it listens on 127.0.0.1 only
#   service      start / stop / restart / status of that unit only
#   remove       stop and delete the unit, the folder and the account
# Every check here repeats modules/custom_modules.py (tests keep them in step).
CMOD_USER_PREFIX = 'infratak-mod-'
CMOD_ROOT = '/opt'
CMOD_UNIT_DIR = '/etc/systemd/system'
CMOD_LOG_DIR = '/var/log'
CMOD_INSTALL_TIMEOUT = 1800                    # seconds; install.sh is killed after this
CMOD_SETTLE_CHECKS = 3                         # listener checks (1 s apart) after the port is up
_CMOD_ID_RE = re.compile(r'[a-z0-9][a-z0-9-]{0,18}')
_CMOD_REL_RE = re.compile(r'[A-Za-z0-9._][A-Za-z0-9._/-]{0,199}')
_CMOD_ARG_RE = re.compile(r'[A-Za-z0-9@+=:,./_-]{1,200}')
_CMOD_ENV_KEY_RE = re.compile(r'[A-Z][A-Z0-9_]{0,63}')
_CMOD_ENV_VALUE_RE = re.compile(r'[A-Za-z0-9@+=:,./_-]{0,200}')
_CMOD_ENV_DENY_PREFIXES = ('INFRATAK_', 'LD_', 'SYSTEMD_')
_CMOD_ENV_DENY = frozenset({'HOME', 'USER', 'LOGNAME', 'SHELL', 'PATH', 'NOTIFY_SOCKET'})
_CMOD_PORT_MIN, _CMOD_PORT_MAX = 1025, 65535
# Ports a module may never take, whatever the console says: SSH/HTTP(S), Caddy's admin API
# and the loopback services of infra-TAK and the stacks it deploys.
_CMOD_RESERVED_PORTS = frozenset((
    2019, 3000, 5001, 5080, 5432, 6432, 8080, 8089, 8443, 8444, 8446, 8888, 9000, 9001,
    9090, 9100, 9443, 9896, 9897, 9898, 9996, 9997, 9998, 9999, 1880, 18888))
_CMOD_ACTIONS = {
    'create_user': (set(), set()),
    'install': ({'install', 'install_args', 'private_lan'}, set()),
    'write_unit': ({'exec', 'env', 'port', 'private_lan'}, set()),
    'service': ({'verb'}, set()),
    'remove': (set(), set()),
}
_CMOD_VERBS = ('start', 'stop', 'restart', 'status')
# Paths a module never sees, on top of ProtectHome= and the private /opt: the edge's
# config and keys, the console's state, the broker's audit log, certificates, backups.
_CMOD_HIDDEN = ('/etc/caddy', '/var/lib/caddy', '/var/lib/takwerx-console', '/var/log/takwerx-broker',
                '/etc/letsencrypt', '/var/lib/infratak-backups', '/etc/takwerx', '/root')
# Outbound addresses a module never reaches: the cloud metadata services (they hand out
# instance credentials on a VPS) and the rest of link-local. 169.254.169.254 serves AWS, GCP,
# Azure IMDS, DigitalOcean and others; fd00:ec2::254 is AWS's IPv6 one; 168.63.129.16 is
# Azure's WireServer (a public address, so no range below covers it); 100.100.100.200 is
# Alibaba's (inside 100.64/10, so private_lan=true would open it). The private LAN ranges
# too, unless the manifest asked for them (the operator saw that before install). Loopback
# stays reachable: Caddy reaches the module there, and the module can reach this server's
# other loopback services (documented: a module is trusted code). The DNS servers in
# /etc/resolv.conf are allowed by address, so name lookups work wherever they point, except a
# metadata host (_CMOD_METADATA_HOSTS): systemd lets IPAddressAllow= win over IPAddressDeny=,
# and the address cannot be opened for port 53 alone.
_CMOD_METADATA_HOSTS = ('169.254.169.254', 'fd00:ec2::254', '168.63.129.16', '100.100.100.200')
_CMOD_METADATA_DENY = ('169.254.0.0/16', 'fe80::/10', 'fd00:ec2::254/128', '168.63.129.16/32',
                       '100.100.100.200/32')
_CMOD_LAN_DENY = ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', 'fc00::/7')
CMOD_RESOLV_CONF = '/etc/resolv.conf'


def _cmod_dns_servers(path=None):
    """The nameserver addresses of resolv.conf, as host prefixes (max 3, like libc)."""
    out = []
    try:
        with open(path or CMOD_RESOLV_CONF) as f:
            for ln in f:
                parts = ln.split()
                if len(parts) >= 2 and parts[0] == 'nameserver':
                    try:
                        ip = ipaddress.ip_address(parts[1].split('%', 1)[0])
                    except ValueError:
                        continue
                    if not ip.is_loopback:
                        out.append(f'{ip}/{ip.max_prefixlen}')
    except OSError:
        pass
    return out[:3]


def _cmod_names(mod_id):
    user = CMOD_USER_PREFIX + mod_id
    return {'user': user, 'dir': f'{CMOD_ROOT}/{user}', 'unit': f'{user}.service',
            'install_unit': f'{user}-install', 'log': f'{CMOD_LOG_DIR}/{user}.log'}


def _cmod_rel_ok(v):
    return (isinstance(v, str) and bool(_CMOD_REL_RE.fullmatch(v)) and not v.startswith('/')
            and '..' not in v.split('/') and '//' not in v)


def _cmod_port_ok(port):
    return (isinstance(port, int) and not isinstance(port, bool)
            and _CMOD_PORT_MIN <= port <= _CMOD_PORT_MAX and port not in _CMOD_RESERVED_PORTS)


def _check_custom_module(req):
    action = req.get('action')
    if action not in _CMOD_ACTIONS:
        raise Denied(f'custom_module: unknown action: {str(action)[:40]}')
    required, optional = _CMOD_ACTIONS[action]
    extra = set(req) - {'op', 'action', 'id', 'timeout'} - required - optional
    if extra:
        raise Denied(f'custom_module {action}: unexpected fields {sorted(extra)}')
    missing = required - set(req)
    if missing:
        raise Denied(f'custom_module {action}: missing fields {sorted(missing)}')
    mod_id = req.get('id')
    if not isinstance(mod_id, str) or not _CMOD_ID_RE.fullmatch(mod_id):
        raise Denied('custom_module: bad module id')
    if 'private_lan' in req and not isinstance(req['private_lan'], bool):
        raise Denied(f'custom_module {action}: private_lan must be true or false')
    if action == 'install':
        if not _cmod_rel_ok(req['install']):
            raise Denied('custom_module install: the install script must be a path inside the repository')
        args = req['install_args']
        if not isinstance(args, list) or len(args) > 30 or not all(
                isinstance(a, str) and _CMOD_ARG_RE.fullmatch(a) for a in args):
            raise Denied('custom_module install: install_args must be plain words')
    elif action == 'write_unit':
        if not _cmod_port_ok(req['port']):
            raise Denied(f'custom_module write_unit: port must be {_CMOD_PORT_MIN}-{_CMOD_PORT_MAX} '
                         'and not one infra-TAK uses')
        exe, env = req['exec'], req['env']
        if not isinstance(exe, list) or not 1 <= len(exe) <= 30 or not _cmod_rel_ok(exe[0]) or not all(
                isinstance(w, str) and _CMOD_ARG_RE.fullmatch(w) for w in exe[1:]):
            raise Denied('custom_module write_unit: exec must be a program inside the module folder, '
                         'then plain words')
        if not isinstance(env, dict) or len(env) > 30:
            raise Denied('custom_module write_unit: env must be an object')
        for k, v in env.items():
            if (not isinstance(k, str) or not _CMOD_ENV_KEY_RE.fullmatch(k) or k in _CMOD_ENV_DENY
                    or k.startswith(_CMOD_ENV_DENY_PREFIXES)):
                raise Denied(f'custom_module write_unit: env name not allowed: {str(k)[:64]}')
            if not isinstance(v, str) or not _CMOD_ENV_VALUE_RE.fullmatch(v):
                raise Denied(f'custom_module write_unit: env value of {k} must be a plain word')
    elif action == 'service':
        if req['verb'] not in _CMOD_VERBS:
            raise Denied(f'custom_module service: verb must be one of {_CMOD_VERBS}')


def _cmod_sandbox(mod_id, console_dir=None, private_lan=False, dns=None):
    """systemd settings shared by the service and the install job: the module sees its own
    folder under an empty /opt, no /home, none of _CMOD_HIDDEN, cannot gain privileges, and
    cannot reach the metadata service (nor the private LAN unless private_lan)."""
    n = _cmod_names(mod_id)
    hidden = list(_CMOD_HIDDEN)
    cdir = console_dir if console_dir is not None else _console_repo_dir()
    if cdir and cdir.startswith('/') and not cdir.startswith(('/opt/', '/home/')) and cdir != '/nonexistent':
        hidden.append(cdir)
    return [('NoNewPrivileges', 'yes'), ('ProtectSystem', 'strict'), ('ProtectHome', 'yes'),
            ('PrivateTmp', 'yes'), ('PrivateDevices', 'yes'), ('ProtectKernelTunables', 'yes'),
            ('ProtectKernelModules', 'yes'), ('ProtectKernelLogs', 'yes'),
            ('ProtectControlGroups', 'yes'), ('ProtectClock', 'yes'), ('ProtectHostname', 'yes'),
            ('RestrictSUIDSGID', 'yes'), ('RestrictRealtime', 'yes'), ('RestrictNamespaces', 'yes'),
            ('LockPersonality', 'yes'), ('CapabilityBoundingSet', ''), ('AmbientCapabilities', ''),
            ('RestrictAddressFamilies', 'AF_INET AF_INET6 AF_UNIX'), ('UMask', '0077'),
            ('TemporaryFileSystem', '/opt:ro'), ('BindPaths', n['dir']),
            ('InaccessiblePaths', ' '.join('-' + p for p in hidden))] + _cmod_ip_rules(private_lan, dns)


def _cmod_ip_rules(private_lan, dns=None):
    deny = list(_CMOD_METADATA_DENY) + ([] if private_lan else list(_CMOD_LAN_DENY))
    rules = [('IPAddressDeny', ' '.join(deny))]
    allow = _cmod_dns_servers() if dns is None else list(dns)
    allow = [a for a in allow if a.split('/', 1)[0] not in _CMOD_METADATA_HOSTS]
    if allow:
        rules.append(('IPAddressAllow', ' '.join(allow)))
    return rules


def _cmod_unit_text(mod_id, exe, env, port, console_dir=None, private_lan=False, dns=None):
    """The whole unit, from fields. exe[0] is relative to src/; nothing in exe or env can
    hold a space, quote, %, $, ; or backslash (_check_custom_module)."""
    n = _cmod_names(mod_id)
    src = n['dir'] + '/src'
    lines = [f'# Written by infra-TAK for custom module {mod_id} from its infratak-module.json.',
             '# Do not edit: infra-TAK rewrites it on every install and update.',
             '[Unit]', f'Description=infra-TAK custom module {mod_id}',
             'After=network-online.target', 'Wants=network-online.target', '',
             '[Service]', 'Type=simple', f'User={n["user"]}', f'Group={n["user"]}',
             f'WorkingDirectory={src}',
             'ExecStart=' + ' '.join([f'{src}/{exe[0]}'] + list(exe[1:])),
             f'Environment=HOME={n["dir"]}/data',
             'Environment=PATH=/usr/local/bin:/usr/bin:/bin',
             'Environment=INFRATAK_MODULE_HOST=127.0.0.1',
             f'Environment=INFRATAK_MODULE_PORT={port}',
             f'Environment=INFRATAK_MODULE_DATA={n["dir"]}/data']
    lines += [f'Environment={k}={v}' for k, v in sorted(env.items())]
    lines += ['Restart=on-failure', 'RestartSec=5',
              f'StandardOutput=append:{n["log"]}', f'StandardError=append:{n["log"]}']
    lines += [f'{k}={v}' for k, v in _cmod_sandbox(mod_id, console_dir, private_lan, dns)]
    # The one port it may bind, where systemd can enforce it: SocketBind*= needs a systemd
    # built with BPF_FRAMEWORK. Ubuntu 22.04 (249), 24.04 (255) and RHEL 9 (252) are not, so
    # there the lines are accepted and do nothing. Where they do nothing, the only rule is the
    # check _cmod_write_unit makes once, after each install and update: a listener other than
    # 127.0.0.1:<port> stops the service. Nothing watches what the module binds later.
    lines += [f'SocketBindAllow=tcp:{port}', 'SocketBindDeny=any', '',
              '[Install]', 'WantedBy=multi-user.target', '']
    return '\n'.join(lines)


def _cmod_install_argv(mod_id, script, args, uid, gid, console_dir=None, private_lan=False, dns=None):
    """systemd-run for install.sh as the module user: waits, sandboxed, killed after
    CMOD_INSTALL_TIMEOUT, output appended to the module log."""
    n = _cmod_names(mod_id)
    src = n['dir'] + '/src'
    argv = ['systemd-run', '--quiet', '--wait', '--collect', f'--unit={n["install_unit"]}',
            f'--description=infra-TAK custom module {mod_id}: install.sh as {n["user"]}',
            f'--uid={uid}', f'--gid={gid}', f'--working-directory={src}',
            f'--property=RuntimeMaxSec={CMOD_INSTALL_TIMEOUT}',
            f'--property=StandardOutput=append:{n["log"]}',
            f'--property=StandardError=append:{n["log"]}',
            f'--setenv=HOME={n["dir"]}/data', '--setenv=PATH=/usr/local/bin:/usr/bin:/bin',
            '--setenv=LC_ALL=C.UTF-8', f'--setenv=INFRATAK_MODULE_DATA={n["dir"]}/data',
            f'--setenv=INFRATAK_MODULE_ID={mod_id}']
    argv += [f'--property={k}={v}' for k, v in _cmod_sandbox(mod_id, console_dir, private_lan, dns)]
    return argv + ['--', '/bin/bash', f'{src}/{script}'] + list(args)


def _cmod_user_problem(user):
    """Why the account is unfit to run a module, or 'missing'/''. Exactly what create_user
    makes: not uid/gid 0, no login shell, own group, in no other group."""
    try:
        pw = pwd.getpwnam(user)
    except KeyError:
        return 'missing'
    if pw.pw_uid == 0 or pw.pw_gid == 0:
        return f'{user} is uid/gid 0'
    if pw.pw_shell not in _NO_LOGIN_SHELLS:
        return f'{user} has a login shell: {pw.pw_shell}'
    try:
        primary = grp.getgrgid(pw.pw_gid).gr_name
    except KeyError:
        return f'{user} has a primary group that does not exist'
    if primary != user:
        return f'{user} has primary group {primary}, not {user}'
    extra = sorted(g.gr_name for g in grp.getgrall() if user in g.gr_mem and g.gr_name != user)
    if extra:
        return f'{user} is in other groups: {", ".join(extra)}'
    return ''


def _cmod_tool(name):
    return shutil.which(name, path=BROKER_TRUSTED_PATH)


def _cmod_run(argv, timeout=60, **kw):
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, cwd='/',
                           env={'PATH': BROKER_TRUSTED_PATH, 'LC_ALL': 'C'}, **kw)
        return r.returncode, ((r.stdout or '') + (r.stderr or '')).strip()[-600:]
    except subprocess.TimeoutExpired:
        return 124, f'{os.path.basename(argv[0])} did not return in {timeout}s'
    except OSError as e:
        return 127, str(e)


def _cmod_plain_dir(path, uid=0, gid=0):
    """True when path is a real directory (not a link) owned by uid:gid."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    return stat.S_ISDIR(st.st_mode) and st.st_uid == uid and st.st_gid == gid


def _cmod_log(path, line):
    try:
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    except OSError:
        return
    try:
        os.fchown(fd, 0, 0)
        os.fchmod(fd, 0o600)
        os.write(fd, (line.rstrip('\n') + '\n').encode('utf-8', 'replace'))
    finally:
        os.close(fd)


def _cmod_create_user(mod_id):
    n = _cmod_names(mod_id)
    user = n['user']
    created = False
    if _cmod_user_problem(user) == 'missing':
        groupadd, useradd = _cmod_tool('groupadd'), _cmod_tool('useradd')
        if not groupadd or not useradd:
            return {'ok': False, 'code': 'ERROR', 'error': 'groupadd/useradd not found'}
        try:
            grp.getgrnam(user)
        except KeyError:
            _cmod_run([groupadd, '--system', user], timeout=30)
        nologin = '/usr/sbin/nologin' if os.path.exists('/usr/sbin/nologin') else '/sbin/nologin'
        rc, out = _cmod_run([useradd, '--system', '-g', user, '-M', '-d', n['dir'] + '/data',
                             '-s', nologin, user], timeout=30)
        if rc != 0 and _cmod_user_problem(user) == 'missing':
            return {'ok': False, 'code': 'ERROR', 'error': f'useradd failed: {out[-200:]}'}
        created = True
    problem = _cmod_user_problem(user)
    if problem:
        return {'ok': False, 'code': 'ERROR', 'error': problem}
    pw = pwd.getpwnam(user)
    # /opt/infratak-mod-<id> is root's (the module cannot rename or replace what is in it);
    # src/ and data/ are the module's, 0700, so other modules cannot read them either.
    top = n['dir']
    if os.path.lexists(top) and not _cmod_plain_dir(top):
        return {'ok': False, 'code': 'DENIED',
                'error': f'{top} exists and is not a root-owned folder: move it aside first'}
    os.makedirs(top, mode=0o755, exist_ok=True)
    os.chmod(top, 0o755)
    for sub in ('src', 'data'):
        p = f'{top}/{sub}'
        if os.path.islink(p) or (os.path.lexists(p) and not os.path.isdir(p)):
            return {'ok': False, 'code': 'DENIED', 'error': f'{p} is not a folder'}
        if not os.path.lexists(p):
            os.mkdir(p, 0o700)
        fd = os.open(p, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fchown(fd, pw.pw_uid, pw.pw_gid)
            os.fchmod(fd, 0o700)
        finally:
            os.close(fd)
    _cmod_log(n['log'], f'==> [infra-TAK] {user} ready ({"created" if created else "already there"})')
    return {'ok': True, 'created': created, 'uid': pw.pw_uid, 'gid': pw.pw_gid, 'dir': top}


def _cmod_download_fd(mod_id):
    """Open the console's download <console>/.config/custom-modules/<id>/src.tar without
    following a link at any step below the console folder. It must be a plain file the
    console user owns."""
    base = _console_repo_dir()
    parts = ['.config', 'custom-modules', mod_id, 'src.tar']
    try:
        console_uid = pwd.getpwnam(BROKER_USER).pw_uid
    except KeyError:
        console_uid = None
    fd = os.open(base, os.O_RDONLY | os.O_DIRECTORY)
    try:
        for i, part in enumerate(parts):
            last = i == len(parts) - 1
            flags = os.O_RDONLY | os.O_NOFOLLOW | (os.O_NONBLOCK if last else os.O_DIRECTORY)
            nfd = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = nfd
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError('not a file')
        if console_uid is not None and st.st_uid not in (console_uid, 0):
            raise OSError('not the console\'s file')
        return fd
    except BaseException:
        os.close(fd)
        raise


def _cmod_rm_tree(path):
    """rm never follows a link; the parent is root's, so nothing can be swapped under it."""
    rm = _cmod_tool('rm')
    if rm and os.path.lexists(path):
        _cmod_run([rm, '-rf', '--one-file-system', '--', path], timeout=600)
    return not os.path.lexists(path)


def _cmod_install(req):
    mod_id = req['id']
    n = _cmod_names(mod_id)
    problem = _cmod_user_problem(n['user'])
    if problem:
        return {'ok': False, 'code': 'DENIED',
                'error': 'run create_user first' if problem == 'missing' else problem}
    pw = pwd.getpwnam(n['user'])
    top, src, prev = n['dir'], n['dir'] + '/src', n['dir'] + '/src.prev'
    if not _cmod_plain_dir(top):
        return {'ok': False, 'code': 'DENIED', 'error': f'{top} is not a root-owned folder'}
    tar, systemd_run, systemctl = _cmod_tool('tar'), _cmod_tool('systemd-run'), _cmod_tool('systemctl')
    if not (tar and systemd_run and systemctl):
        return {'ok': False, 'code': 'ERROR', 'error': 'tar/systemd-run/systemctl not found'}
    try:
        tfd = _cmod_download_fd(mod_id)
    except OSError as e:
        return {'ok': False, 'code': 'DENIED', 'error': f'the console\'s download is missing or unusable: {e}'}
    _cmod_log(n['log'], f'==> [infra-TAK] install {mod_id} '
                        f'({time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())})')
    try:
        _cmod_run([systemctl, 'stop', n['unit']], timeout=120)
        _cmod_rm_tree(prev)
        # create_user leaves src/ empty: only a src/ with files is a version to put back
        had_src = os.path.isdir(src) and not os.path.islink(src) and bool(os.listdir(src))
        if had_src:
            os.rename(src, prev)
        elif os.path.lexists(src):
            _cmod_rm_tree(src)
        os.mkdir(src, 0o700)
        os.chown(src, pw.pw_uid, pw.pw_gid, follow_symlinks=False)
        # tar reads the download on stdin and writes as the module user: root never parses it.
        try:
            r = subprocess.run([tar, '-x', '-f', '-', '--no-same-owner', '--no-same-permissions', '-C', src],
                               stdin=tfd, capture_output=True, text=True, timeout=600, cwd='/',
                               user=pw.pw_uid, group=pw.pw_gid, extra_groups=[], umask=0o077,
                               env={'PATH': BROKER_TRUSTED_PATH, 'LC_ALL': 'C'})
            rc, out = r.returncode, ((r.stdout or '') + (r.stderr or '')).strip()[-400:]
        except subprocess.TimeoutExpired:
            rc, out = 124, 'tar did not finish in 600s'
        if rc != 0:
            _cmod_log(n['log'], f'==> [infra-TAK] unpack failed: {out}')
            return _cmod_rollback(n, had_src, f'unpacking the download failed: {out[-200:]}')
        script = f'{src}/{req["install"]}'
        if not os.path.isfile(script):
            return _cmod_rollback(n, had_src, f'{req["install"]} is not in the repository')
        _cmod_run([systemctl, 'reset-failed', n['install_unit']], timeout=30)
        argv = [systemd_run] + _cmod_install_argv(mod_id, req['install'], req['install_args'],
                                                  pw.pw_uid, pw.pw_gid,
                                                  private_lan=req['private_lan'])[1:]
        _cmod_log(n['log'], f'==> [infra-TAK] running {req["install"]} as {n["user"]}')
        rc, out = _cmod_run(argv, timeout=CMOD_INSTALL_TIMEOUT + 120)
        if rc != 0:
            _cmod_log(n['log'], f'==> [infra-TAK] {req["install"]} failed (exit {rc}) {out}')
            return _cmod_rollback(n, had_src, f'{req["install"]} failed (exit {rc}); see the log')
        _cmod_log(n['log'], f'==> [infra-TAK] {req["install"]} finished')
        return {'ok': True, 'rc': 0}
    finally:
        os.close(tfd)


def _cmod_rollback(n, had_src, error):
    """Put the previous src/ back and start the service again when there was one."""
    src, prev = n['dir'] + '/src', n['dir'] + '/src.prev'
    restored = False
    if had_src and os.path.isdir(prev) and not os.path.islink(prev):
        _cmod_rm_tree(src)
        try:
            os.rename(prev, src)
            restored = True
        except OSError:
            pass
    if restored and os.path.exists(f'{CMOD_UNIT_DIR}/{n["unit"]}'):
        _cmod_run([_cmod_tool('systemctl') or 'systemctl', 'start', n['unit']], timeout=120)
    _cmod_log(n['log'], f'==> [infra-TAK] {"previous version restored" if restored else "nothing to restore"}')
    return {'ok': False, 'code': 'ERROR', 'error': error, 'restored': restored}


def _cmod_listeners(uid, proc_net='/proc/net'):
    """[(proto, ip, port)] of the sockets uid has bound for listening (TCP LISTEN, any UDP),
    read from /proc/net/{tcp,tcp6,udp,udp6} (the uid column is the socket owner)."""
    out = []
    for name in ('tcp', 'tcp6', 'udp', 'udp6'):
        try:
            with open(os.path.join(proc_net, name)) as f:
                rows = f.read().splitlines()[1:]
        except OSError:
            continue
        for row in rows:
            cols = row.split()
            if len(cols) < 8 or cols[7] != str(uid):
                continue
            if name.startswith('tcp') and cols[3] != '0A':
                continue
            addr, _, port = cols[1].partition(':')
            try:
                raw = bytes.fromhex(addr)
                if len(raw) == 4:
                    ip = str(ipaddress.IPv4Address(raw[::-1]))
                else:
                    words = b''.join(raw[i:i + 4][::-1] for i in range(0, 16, 4))
                    ip6 = ipaddress.IPv6Address(words)
                    ip = str(ip6.ipv4_mapped or ip6)
                out.append((name.rstrip('6'), ip, int(port, 16)))
            except ValueError:
                continue
    return out


def _cmod_loopback(ip):
    try:
        return ipaddress.ip_address(ip).is_loopback
    except ValueError:
        return False


def _cmod_bad_listeners(seen, port):
    """The sockets that break the one-port rule: anything not on loopback, and any TCP listener
    on a port other than the module's own (a loopback port it takes could be one that Authentik
    or another stack needs after a reboot). SocketBindDeny= would refuse these in bind(2), but
    not on every systemd (_cmod_unit_text). This check runs once, after each install and
    update (_cmod_write_unit); it does not watch the module afterwards."""
    return [s for s in seen if not _cmod_loopback(s[1]) or (s[0] == 'tcp' and s[2] != port)]


def _cmod_write_unit(req, wait=15.0, sleep=time.sleep):
    mod_id = req['id']
    n = _cmod_names(mod_id)
    problem = _cmod_user_problem(n['user'])
    if problem:
        return {'ok': False, 'code': 'DENIED', 'error': problem}
    systemctl = _cmod_tool('systemctl')
    if not systemctl:
        return {'ok': False, 'code': 'ERROR', 'error': 'systemctl not found'}
    exe_path = f'{n["dir"]}/src/{req["exec"][0]}'
    if not os.path.isfile(exe_path):
        return {'ok': False, 'code': 'ERROR', 'error': f'{req["exec"][0]} is not there after install.sh'}
    text = _cmod_unit_text(mod_id, req['exec'], req['env'], req['port'], private_lan=req['private_lan'])
    path = f'{CMOD_UNIT_DIR}/{n["unit"]}'
    tmp = f'{CMOD_UNIT_DIR}/.{n["unit"]}.tmp{os.getpid()}'
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    try:
        os.write(fd, text.encode())
        os.fchown(fd, 0, 0)
        os.fchmod(fd, 0o644)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)
    for verb in (['daemon-reload'], ['enable', n['unit']], ['restart', n['unit']]):
        rc, out = _cmod_run([systemctl] + verb, timeout=120)
        if rc != 0:
            return {'ok': False, 'code': 'ERROR', 'error': f'systemctl {verb[0]} failed: {out[-200:]}'}
    uid = pwd.getpwnam(n['user']).pw_uid
    deadline = time.monotonic() + wait
    seen = []
    settle = 0
    while True:
        seen = _cmod_listeners(uid)
        bad = _cmod_bad_listeners(seen, req['port'])
        if bad:
            _cmod_run([systemctl, 'disable', '--now', n['unit']], timeout=120)
            _cmod_log(n['log'], f'==> [infra-TAK] stopped: listens on {bad[0][1]}:{bad[0][2]}, '
                                f'not 127.0.0.1:{req["port"]}')
            return {'ok': False, 'code': 'DENIED',
                    'error': f'the service listened on {bad[0][1]}:{bad[0][2]}; it must bind '
                             f'127.0.0.1:{req["port"]} only. It was stopped.'}
        # Once its port is up, keep looking a few more seconds: a module that opens a second
        # port just after its first is caught too. Still bounded by `wait`.
        if any(s[0] == 'tcp' and s[2] == req['port'] for s in seen):
            settle += 1
        if settle > CMOD_SETTLE_CHECKS or time.monotonic() >= deadline:
            break
        sleep(1.0)
    listening = any(s[0] == 'tcp' and s[2] == req['port'] for s in seen)
    rc, state = _cmod_run([systemctl, 'is-active', n['unit']], timeout=30)
    return {'ok': True, 'active': state.strip() == 'active', 'listening': listening}


def _cmod_service(req):
    n = _cmod_names(req['id'])
    systemctl = _cmod_tool('systemctl')
    if not systemctl:
        return {'ok': False, 'code': 'ERROR', 'error': 'systemctl not found'}
    if not os.path.exists(f'{CMOD_UNIT_DIR}/{n["unit"]}'):
        return {'ok': True, 'unit': False, 'active': False, 'state': 'not installed'}
    if req['verb'] != 'status':
        rc, out = _cmod_run([systemctl, req['verb'], n['unit']], timeout=120)
        if rc != 0:
            return {'ok': False, 'code': 'ERROR', 'error': f'systemctl {req["verb"]} failed: {out[-200:]}'}
    rc, state = _cmod_run([systemctl, 'is-active', n['unit']], timeout=30)
    return {'ok': True, 'unit': True, 'active': state.strip() == 'active', 'state': state.strip()[:40]}


def _cmod_remove(req):
    mod_id = req['id']
    n = _cmod_names(mod_id)
    systemctl = _cmod_tool('systemctl')
    if not systemctl:
        return {'ok': False, 'code': 'ERROR', 'error': 'systemctl not found'}
    _cmod_log(n['log'], f'==> [infra-TAK] remove {mod_id}')
    _cmod_run([systemctl, 'stop', n['install_unit']], timeout=120)
    _cmod_run([systemctl, 'disable', '--now', n['unit']], timeout=120)
    unit_path = f'{CMOD_UNIT_DIR}/{n["unit"]}'
    if os.path.lexists(unit_path):
        os.unlink(unit_path)
    _cmod_run([systemctl, 'daemon-reload'], timeout=120)
    _cmod_run([systemctl, 'reset-failed', n['unit']], timeout=30)
    problem = _cmod_user_problem(n['user'])
    if problem == '':
        pkill = _cmod_tool('pkill')
        if pkill:
            _cmod_run([pkill, '-KILL', '-u', n['user']], timeout=30)
    top = n['dir']
    if os.path.lexists(top):
        if os.path.islink(top) or not os.path.isdir(top):
            return {'ok': False, 'code': 'DENIED', 'error': f'{top} is not a folder; left alone'}
        # src.prev first, by name: it is the copy an update keeps for rollback.
        for part in (top + '/src.prev', top):
            if not _cmod_rm_tree(part):
                return {'ok': False, 'code': 'ERROR', 'error': f'could not delete {part}'}
    if problem != 'missing':
        if problem:
            # Not an account create_user made: leave it, say so.
            return {'ok': False, 'code': 'DENIED', 'error': f'{problem}; the account was left alone'}
        userdel, groupdel = _cmod_tool('userdel'), _cmod_tool('groupdel')
        if userdel:
            _cmod_run([userdel, n['user']], timeout=30)
        try:
            grp.getgrnam(n['user'])
            if groupdel:
                _cmod_run([groupdel, n['user']], timeout=30)
        except KeyError:
            pass
    # Last: the module's log goes too (written to above while the remove ran).
    log = n['log']
    if os.path.lexists(log) and not os.path.isdir(log):
        try:
            os.unlink(log)
        except OSError:
            return {'ok': False, 'code': 'ERROR', 'error': f'could not delete {log}'}
    return {'ok': True}


def _do_custom_module(req):
    action = req['action']
    if action == 'create_user':
        return _cmod_create_user(req['id'])
    if action == 'install':
        return _cmod_install(req)
    if action == 'write_unit':
        return _cmod_write_unit(req)
    if action == 'service':
        return _cmod_service(req)
    return _cmod_remove(req)


def _unlink_mediamtx_socket():
    try:
        os.unlink(MEDIAMTX_SOCKET_PATH)
    except OSError:
        pass


def _start_mediamtx_listener():
    """Serve the mediamtx socket in a daemon thread when the account exists.
    Returns the server, or None (no fit account yet, so nothing to serve)."""
    if _mtx_account_problem():
        return None
    gid = pwd.getpwnam(MEDIAMTX_USER).pw_gid
    _unlink_mediamtx_socket()
    srv = _Server(MEDIAMTX_SOCKET_PATH, _MediamtxHandler)
    try:
        os.chown(MEDIAMTX_SOCKET_PATH, 0, gid)
        os.chmod(MEDIAMTX_SOCKET_PATH, 0o660)
    except OSError as e:
        srv.server_close()
        _unlink_mediamtx_socket()
        sys.stderr.write(f'takwerx-broker: mediamtx socket perms failed, not serving it: {e}\n')
        return None
    threading.Thread(target=srv.serve_forever, daemon=True, name='mediamtx-socket').start()
    return srv


class _Handler(socketserver.BaseRequestHandler):
    def handle(self):
        # v10.2.8 W3: every request is counted while it runs, so the daily recycle can
        # wait for an idle moment instead of killing work in flight (_recycle_watch).
        _inflight_add(1)
        try:
            self._handle()
        finally:
            _inflight_add(-1)

    def _peer_ok(self, uid):
        return _allowed_peer(uid)

    def _route(self, req, peer):
        return _dispatch(req, peer)

    def _handle(self):
        conn = self.request
        peer = _peercred(conn)
        if not self._peer_ok(peer[1]):
            audit(peer, 'connect', '', 'DENY', 'unauthorized peer uid')
            try:
                conn.sendall(json.dumps({'ok': False, 'code': 'DENIED',
                                         'error': 'unauthorized peer'}).encode())
            except OSError:
                pass
            return
        req = {}
        try:
            raw = _recv_all(conn)
            req = json.loads(raw.decode())
            if not isinstance(req, dict):
                raise Denied('request must be a JSON object')
            resp = self._route(req, peer)
        except Denied as d:
            # A Denied raised OUTSIDE _evaluate (so _dispatch never audited it) —
            # log it here so EVERY refusal hits the audit chokepoint, not just
            # rulebook denials. Without this a refusal surfaces to the client as a
            # bare exit-126 with nothing in the audit log (the v10.0.5 anomaly).
            resp = {'ok': False, 'code': 'DENIED', 'error': str(d)}
            audit(peer, _summary_safe(req, 'op'), _summary_safe(req), 'DENY', str(d))
        except subprocess.TimeoutExpired:
            resp = {'ok': False, 'code': 'TIMEOUT', 'error': 'command timed out'}
            audit(peer, _summary_safe(req, 'op'), _summary_safe(req), 'ERROR', 'command timed out')
        except _EtlAudited as e:
            resp = {'ok': False, 'code': 'ERROR', 'error': str(e)}
        except Exception as e:  # noqa: BLE001 — broker must never crash a worker thread
            resp = {'ok': False, 'code': 'ERROR', 'error': f'{type(e).__name__}: {e}'}
            audit(peer, _summary_safe(req, 'op'), _summary_safe(req), 'ERROR', f'{type(e).__name__}: {e}')
        try:
            data = json.dumps(resp).encode()
            if len(data) > MAX_MSG:
                audit(peer, _summary_safe(req, 'op'), _summary_safe(req), 'ERROR',
                      'response exceeds MAX_MSG')
                data = json.dumps({'ok': False, 'code': 'ERROR',
                                   'error': 'response exceeds MAX_MSG'}).encode()
            conn.sendall(data)
        except OSError:
            pass


class _EtlHandler(_Handler):
    """/run/takwerx-etl/broker.sock: root or the takwerx-etl uid only, etl verb only.
    The console user is deliberately NOT admitted here — it has the main socket."""
    def _peer_ok(self, uid):
        return uid == 0 or (uid >= 0 and uid == _etl_uid())

    def _route(self, req, peer):
        return _etl_dispatch(req, peer)


class _MediamtxHandler(socketserver.BaseRequestHandler):
    """The mediamtx socket (ops #643): same framing as _Handler, its own rulebook."""

    def handle(self):
        _inflight_add(1)
        try:
            self._handle()
        finally:
            _inflight_add(-1)

    def _handle(self):
        conn = self.request
        peer = _peercred(conn)
        if not _allowed_mediamtx_peer(peer[1]):
            audit(peer, 'mediamtx:connect', '', 'DENY', 'unauthorized peer uid')
            try:
                conn.sendall(json.dumps({'ok': False, 'code': 'DENIED',
                                         'error': 'unauthorized peer'}).encode())
            except OSError:
                pass
            return
        req = {}
        try:
            req = json.loads(_recv_all(conn).decode())
            resp = _dispatch_mediamtx(req, peer)
        except Denied as d:
            resp = {'ok': False, 'code': 'DENIED', 'error': str(d)}
            audit(peer, 'mediamtx:exec', _summary_safe(req), 'DENY', str(d))
        except subprocess.TimeoutExpired:
            resp = {'ok': False, 'code': 'TIMEOUT', 'error': 'command timed out'}
            audit(peer, 'mediamtx:exec', _summary_safe(req), 'ERROR', 'command timed out')
        except Exception as e:  # noqa: BLE001 — never crash a worker thread
            resp = {'ok': False, 'code': 'ERROR', 'error': f'{type(e).__name__}: {e}'}
            audit(peer, 'mediamtx:exec', _summary_safe(req), 'ERROR', f'{type(e).__name__}: {e}')
        try:
            data = json.dumps(resp).encode()
            if len(data) > MAX_MSG:
                data = json.dumps({'ok': False, 'code': 'ERROR',
                                   'error': 'response exceeds MAX_MSG'}).encode()
            conn.sendall(data)
        except OSError:
            pass


class _Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = True


def _audit_line_ts(line):
    """Epoch seconds from an audit line's asctime prefix, or None."""
    try:
        return time.mktime(time.strptime(line[:19], '%Y-%m-%d %H:%M:%S'))
    except (ValueError, OverflowError):
        return None


def _audit_ts_reader():
    """_audit_line_ts with the last minute remembered, for reading a whole log in order. strptime on
    each of about a million lines held the broker's start for 17-37 s (v10.4.0 T&E); the console
    waits 30 s. Same answer for every line: anything but plain 'MM:SS' goes to _audit_line_ts."""
    last_minute, base = None, None

    def read(line):
        nonlocal last_minute, base
        sec = line[17:19]
        if line[16:17] != ':' or len(sec) != 2 or not (sec.isascii() and sec.isdigit()) or sec > '59':
            return _audit_line_ts(line)
        minute = line[:16]
        if minute != last_minute:
            last_minute, base = minute, _audit_line_ts(minute + ':00')
        return None if base is None else base + int(sec)
    return read


def _audit_clean_window(now=None):
    """Evaluate the ENFORCE flip gate against the broker's own audit history:
    returns (clean: bool, why: str, clean_since: str|None). Clean means the log
    holds at least ENFORCE_CLEAN_SECS of history AND no WOULD-DENY inside that
    window. A fresh/empty log is NOT clean — no evidence, no flip."""
    now = now or time.time()
    files = [AUDIT_LOG + (('.%d' % i) if i else '') for i in range(10, -1, -1)]
    oldest_ts = None
    newest_wd = None
    line_ts = _audit_ts_reader()
    for fp in files:
        if not os.path.isfile(fp):
            continue
        try:
            with open(fp, errors='replace') as f:
                for line in f:
                    ts = line_ts(line)
                    if ts is None:
                        continue
                    if oldest_ts is None or ts < oldest_ts:
                        oldest_ts = ts
                    if '"verdict": "WOULD-DENY"' in line and (newest_wd is None or ts > newest_wd):
                        newest_wd = ts
        except OSError:
            continue
    if oldest_ts is None:
        return False, 'no audit history yet', None
    if now - oldest_ts < ENFORCE_CLEAN_SECS:
        return False, ('audit history spans only %.1fh (< %dh required)'
                       % ((now - oldest_ts) / 3600.0, ENFORCE_CLEAN_SECS // 3600)), None
    if newest_wd is not None and now - newest_wd < ENFORCE_CLEAN_SECS:
        return False, ('WOULD-DENY seen %.1fh ago (need %dh clean)'
                       % ((now - newest_wd) / 3600.0, ENFORCE_CLEAN_SECS // 3600)), None
    since = newest_wd or oldest_ts
    return True, '', time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(since))


# v10.3.0: the audit window is up to 11 x 20 MB of JSON lines. Scanning it on every
# `ping` took 50 s on a box with weeks of history (test6, 216 MB), so every caller
# with a timeout -- the OS-upgrade preflight (45 s), the broker card (5 s) -- failed,
# and concurrent pings each re-read the whole log. The answer changes on the scale
# of hours (the window is 72 h), so `ping` serves a cached result and refreshes it
# in the background; only the enforce decision paths wait for a fresh scan.
_READINESS_TTL = 600
_READINESS_LOCK = threading.Lock()
_READINESS_CACHE = {'at': 0.0, 'val': None, 'busy': False}


def _audit_clean_window_safe():
    try:
        return _audit_clean_window()
    except Exception as e:
        return False, f'gate evaluation error: {e}', None


def _readiness_refresh():
    try:
        val = _audit_clean_window_safe()
        with _READINESS_LOCK:
            _READINESS_CACHE.update(at=time.time(), val=val)
    finally:
        with _READINESS_LOCK:
            _READINESS_CACHE['busy'] = False


def _audit_clean_window_cached():
    """Never blocks on the scan: returns the last result (refreshing it in the
    background once older than _READINESS_TTL), or a 'still checking' answer
    before the first scan has finished."""
    with _READINESS_LOCK:
        val, age, busy = _READINESS_CACHE['val'], time.time() - _READINESS_CACHE['at'], _READINESS_CACHE['busy']
        if (val is None or age > _READINESS_TTL) and not busy:
            _READINESS_CACHE['busy'] = True
            threading.Thread(target=_readiness_refresh, daemon=True).start()
    if val is None:
        return False, 'checking the audit history', None
    return val


def _enforce_readiness(fresh=True):
    """Report the box's enforce readiness for the console card WITHOUT changing
    mode. Returns a dict: opted_in, clean, ready, reason, clean_since. Never
    raises. `ready` = opted_in is not required — a box is 'ready' (eligible) once
    its audit window is clean, whether or not the operator has opted in yet.
    fresh=False (ping) answers from the background cache instead of scanning."""
    try:
        opted_in = os.path.exists(ENFORCE_OPTIN_FILE)
    except OSError:
        opted_in = False
    if fresh:
        clean, why, since = _audit_clean_window_safe()
        with _READINESS_LOCK:
            _READINESS_CACHE.update(at=time.time(), val=(clean, why, since))
    else:
        clean, why, since = _audit_clean_window_cached()
    return {'opted_in': opted_in, 'clean': clean, 'ready': clean,
            'reason': why, 'clean_since': since,
            'clean_secs_required': ENFORCE_CLEAN_SECS}


def _resolve_enforce():
    """Decide the broker mode at daemon start (see the ENFORCE block up top).
    OPT-IN: a box enforces only if the operator has opted in AND the audit window
    is clean. It never flips on its own. Returns (enforce, info). Never raises."""
    env = os.environ.get('TAKWERX_BROKER_ENFORCE')
    if env == '0':
        return False, {'source': 'env-killswitch',
                       'stay_permissive_reason': 'TAKWERX_BROKER_ENFORCE=0 kill switch set'}
    if env == '1':
        return True, {'source': 'env', 'flipped_at': 'install'}
    # Sticky stamp: once a box has enforced (opted-in + clean), keep enforcing
    # across restarts even if new WOULD-DENYs appear (they can't, in enforce mode).
    try:
        with open(ENFORCE_STATE_FILE) as f:
            state = json.load(f)
        if state.get('flipped_at'):
            state.setdefault('source', 'opt-in')
            return True, state
    except (OSError, ValueError):
        pass
    rd = _enforce_readiness()
    if not rd['opted_in']:
        # Operator has not turned enforcement on — stay in watch mode regardless
        # of readiness. This is the production-safe default.
        msg = ('operator has not enabled enforcement; ' +
               ('READY to enable (audit clean)' if rd['clean']
                else 'not yet eligible — %s' % rd['reason']))
        return False, {'source': 'opt-in', 'opted_in': False, 'ready': rd['clean'],
                       'stay_permissive_reason': msg, 'clean_since': rd['clean_since']}
    if not rd['clean']:
        # Opted in but not yet proven clean (e.g. a fresh box in its first 72h, or
        # a box still shaking out coverage) — watch until the window is clean.
        return False, {'source': 'opt-in', 'opted_in': True, 'ready': False,
                       'stay_permissive_reason':
                           'enforcement enabled — waiting for clean window: %s' % rd['reason']}
    # Opted in AND clean -> enforce, and stamp it sticky.
    state = {'source': 'opt-in', 'opted_in': True,
             'flipped_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
             'clean_since': rd['clean_since']}
    try:
        os.makedirs(os.path.dirname(ENFORCE_STATE_FILE), exist_ok=True)
        tmp = ENFORCE_STATE_FILE + '.tmp'
        with open(tmp, 'w') as f:
            json.dump(state, f)
        os.chmod(tmp, 0o600)
        os.replace(tmp, ENFORCE_STATE_FILE)
    except OSError as e:
        state['stamp_warning'] = str(e)
    return True, state


def _do_enforce_enable(req):
    """Create the opt-in marker (RATCHET — only ever enables). The box will then
    enforce on the NEXT broker start IF its audit window is clean; the console
    restarts the broker right after calling this. Never removes the marker —
    turning enforcement off is the SSH-only ENFORCE=0 kill switch."""
    try:
        os.makedirs(os.path.dirname(ENFORCE_OPTIN_FILE), exist_ok=True)
        with open(ENFORCE_OPTIN_FILE, 'w') as f:
            f.write(time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()) + '\n')
        os.chmod(ENFORCE_OPTIN_FILE, 0o644)
    except OSError as e:
        return {'ok': False, 'error': f'could not write opt-in marker: {e}'}
    rd = _enforce_readiness()
    return {'ok': True, 'opted_in': True, 'ready': rd['clean'], 'reason': rd['reason'],
            'note': ('will enforce on next broker restart (audit clean)' if rd['clean']
                     else 'opted in; will enforce once the audit window is clean — %s' % rd['reason'])}


# ops #2115 (module 2.6): the MediaMTX API listens on loopback tcp 9898. The stock policy
# labels that port postgresql_port_t (5432 and 9898), so the console's name_connect to it
# was denied (about one line every 10 s from the Go Live mirror loop). A rule for
# postgresql_port_t would also open 5432, so the port gets http_port_t instead: the confined
# console may already connect to that type, so no new allow rule and no wider reach.
MEDIAMTX_API_PORT = 9898


def _selinux_label_mediamtx_api_port():
    """Root only. Idempotent: label tcp 9898 http_port_t (`semanage port -a`, then `-m` when
    policy already defines the port under another type). Never raises and never blocks the
    module refresh: a failure is one audit line and the next broker start tries again."""
    port = str(MEDIAMTX_API_PORT)
    try:
        semanage = shutil.which('semanage')
        if not semanage and shutil.which('dnf'):
            subprocess.run(['dnf', 'install', '-y', 'policycoreutils-python-utils'],
                           capture_output=True, timeout=300)
            semanage = shutil.which('semanage')
        if not semanage:
            AUDIT.info(json.dumps({'op': 'selinux-policy', 'verdict': 'ERROR',
                                   'summary': f'tcp/{port} not labelled http_port_t: semanage unavailable'}))
            return False
        cur = subprocess.run([semanage, 'port', '-l'], capture_output=True, text=True,
                             timeout=60).stdout or ''
        for ln in cur.splitlines():
            f = ln.split()
            if (len(f) >= 3 and f[0] == 'http_port_t' and f[1] == 'tcp'
                    and port in [p.strip(',') for p in f[2:]]):
                return False   # already labelled
        err = ''
        for flag in ('-a', '-m'):
            r = subprocess.run([semanage, 'port', flag, '-t', 'http_port_t', '-p', 'tcp', port],
                               capture_output=True, text=True, timeout=120)
            if r.returncode == 0:
                AUDIT.info(json.dumps({'op': 'selinux-policy', 'verdict': 'INFO',
                                       'summary': f'tcp/{port} (MediaMTX API) labelled http_port_t'}))
                return True
            err = (r.stderr or r.stdout or '').strip()
        AUDIT.info(json.dumps({'op': 'selinux-policy', 'verdict': 'ERROR',
                               'summary': f'tcp/{port} not labelled http_port_t: {err[:300]}'}))
    except Exception as e:
        AUDIT.info(json.dumps({'op': 'selinux-policy', 'verdict': 'ERROR',
                               'summary': f'tcp/{port} label: {type(e).__name__}: {e}'}))
    return False


def _selinux_policy_converge():
    """v10.1.18 (SELinux enforce-the-domain): refresh the console's shipped
    SELinux modules on EXISTING boxes. start.sh installs them at provision time,
    but the console-update path never re-runs start.sh, so .te version bumps
    (0.2 -> 0.3 -> 1.0/enforcing) historically only reached freshly-provisioned
    boxes — the NUC burned 50-70k would-deny AVCs/day on a stale module for
    three weeks. The broker daemon executes from the repo and is restarted onto
    new source by the console's boot converge (app.py
    _broker_converge_running_source), so THIS hook runs root-side on every
    update that changes broker code, and the console's read-only canary
    (_startup_selinux_policy_canary) requests one extra broker restart for
    .te-only bumps. REFRESH-ONLY by design: a module a box was never
    provisioned with (root installs) is not first-installed here. Not a client
    op — no rulebook surface is added.
    """
    if os.geteuid() != 0 or not shutil.which('getenforce'):
        return
    try:
        r = subprocess.run(['getenforce'], capture_output=True, text=True, timeout=10)
        if (r.stdout or '').strip() == 'Disabled':
            return
    except Exception:
        return
    selinux_dir = os.path.join(os.path.dirname(os.path.dirname(SELF_PATH)), 'selinux')
    try:
        listed = subprocess.run(['semodule', '-l'], capture_output=True, text=True,
                                timeout=60).stdout or ''
    except Exception as e:
        AUDIT.info(json.dumps({'op': 'selinux-policy', 'verdict': 'ERROR',
                               'summary': f'semodule -l failed: {e}'}))
        return
    installed = {ln.strip().split()[0] for ln in listed.splitlines() if ln.strip()}
    for name in ('takwerx_console', 'takwerx_console_confined'):
        te = os.path.join(selinux_dir, name + '.te')
        if name not in installed or not os.path.isfile(te):
            continue
        want = ''
        try:
            with open(te) as f:
                m = re.match(r'^module\s+%s\s+([0-9.]+)' % re.escape(name), f.readline())
            want = m.group(1) if m else ''
        except OSError:
            continue
        stamp = '/etc/selinux/.takwerx-%s.ver' % name    # same stamp start.sh writes
        try:
            with open(stamp) as f:
                have = f.read().strip()
        except OSError:
            have = ''
        if not want or have == want:
            continue
        # checkpolicy ships checkmodule/semodule_package; start.sh installs it on
        # provision but a minimal image may lack it. dnf-only is deliberate: this
        # code is gated on getenforce (SELinux hosts = RHEL family here); guard
        # anyway so a missing dnf can't kill the converge thread.
        if not shutil.which('checkmodule') and shutil.which('dnf'):
            try:
                subprocess.run(['dnf', 'install', '-y', 'checkpolicy'],
                               capture_output=True, timeout=300)
            except Exception:
                pass
        if not (shutil.which('checkmodule') and shutil.which('semodule_package')):
            AUDIT.info(json.dumps({'op': 'selinux-policy', 'verdict': 'ERROR',
                                   'summary': f'{name}: checkpolicy tools unavailable — module stays at {have or "unknown"}'}))
            continue
        import tempfile
        tmp = tempfile.mkdtemp(prefix='takwerx-selinux-')
        try:
            mod, pp = os.path.join(tmp, name + '.mod'), os.path.join(tmp, name + '.pp')
            for argv in (['checkmodule', '-M', '-m', '-o', mod, te],
                         ['semodule_package', '-o', pp, '-m', mod],
                         ['semodule', '-i', pp]):
                r = subprocess.run(argv, capture_output=True, text=True, timeout=600)
                if r.returncode != 0:
                    AUDIT.info(json.dumps({'op': 'selinux-policy', 'verdict': 'ERROR',
                                           'summary': f'{name} {have or "?"} -> {want}: {argv[0]} failed: {(r.stderr or r.stdout or "")[:300]}'}))
                    break
            else:
                with open(stamp, 'w') as f:
                    f.write(want + '\n')
                os.chmod(stamp, 0o644)
                AUDIT.info(json.dumps({'op': 'selinux-policy', 'verdict': 'INFO',
                                       'summary': f'{name} refreshed {have or "unstamped"} -> {want}'}))
        except Exception as e:
            AUDIT.info(json.dumps({'op': 'selinux-policy', 'verdict': 'ERROR',
                                   'summary': f'{name}: {type(e).__name__}: {e}'}))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    # ops #2115 (module 2.6): the port label that goes with the confined module. Runs on
    # every broker start, not only when the stamp differs, so a box whose first try failed
    # is retried. Same refresh-only rule: only where the confined module is installed.
    if 'takwerx_console_confined' in installed:
        _selinux_label_mediamtx_api_port()


# ---------------------------------------------------------------------------
# v10.2.8 W3: recycle once a day — but only when idle
# ---------------------------------------------------------------------------
# Until 10.2.8 the unit carried `RuntimeMaxSec=24h`, so systemd stopped the broker every
# 24 h whatever it was doing. A stop SIGTERMs the whole cgroup, children included, so a
# brokered `docker compose build` that spanned the moment died with it (T&E 2026-10-08,
# test6: "Service reached runtime time limit" cut a CloudTAK build 30 s in → the console
# saw `cannot reach broker: Expecting value` → exit 125). Draining on SIGTERM cannot fix
# that — the child is already signalled. So the unit no longer has a runtime limit and the
# broker recycles itself: after RECYCLE_AFTER_SECS of uptime it waits for a moment with no
# request in flight, stops accepting, and exits 0; `Restart=always` brings it back in 2 s
# (the same window the old recycle had). Code staleness stays bounded separately — the
# console restarts the broker whenever its source hash changes.
# 23 h, not 24: a box that took this release still runs under the OLD unit's
# RuntimeMaxSec=24h until _converge_own_unit() lands, and the idle recycle must win that
# race whenever the broker is idle.
RECYCLE_AFTER_SECS = 23 * 3600
RECYCLE_POLL_SECS = 5
RECYCLE_NOTE_SECS = 3600        # how often a deferred recycle says so in the audit log
RECYCLE_DRAIN_MAX_SECS = 6 * 3600
# ops #113: "nothing in flight at this instant" is not idle. The console's privileged calls
# arrive one after another, each a few ms, so a 5 s poll almost always sees zero in flight
# — even mid-burst. test6, 2026-10-20 13:14:58Z: the recycle fired between two calls of the
# post-update Guard Dog timer loop (calls every <1 s), and the console's next calls in the
# 3.3 s gap failed. So the recycle also waits for RECYCLE_QUIET_SECS with no request at all.
# 15 s, not more: test6's audit log has a background request every ~30 s all day (no 60 s
# gap in 36 h), so a longer window would defer the recycle forever. RECYCLE_QUIET_MAX_SECS
# bounds that anyway — the console waits out a restarting broker now, so a recycle that
# never finds a quiet window still goes at the next idle moment instead of never.
RECYCLE_QUIET_SECS = 15
RECYCLE_QUIET_MAX_SECS = 3600
# After unlinking the socket, how long the accept loop keeps running so a client that
# connected just before the unlink is served instead of reset with its request unread.
RECYCLE_UNLINK_GRACE_SECS = 1

_INFLIGHT = 0
_INFLIGHT_LOCK = threading.Lock()
_LAST_ACTIVITY = None           # monotonic time a request last started or finished


def _inflight_add(n):
    global _INFLIGHT, _LAST_ACTIVITY
    with _INFLIGHT_LOCK:
        _INFLIGHT += n
        _LAST_ACTIVITY = time.monotonic()
        return _INFLIGHT


def _inflight():
    with _INFLIGHT_LOCK:
        return _INFLIGHT


def _last_activity():
    with _INFLIGHT_LOCK:
        return _LAST_ACTIVITY


def _recycle_after_secs():
    """RECYCLE_AFTER_SECS, unless TAKWERX_BROKER_RECYCLE_SECS is set. That variable is a
    TEST HOOK for the T&E drill only (a unit drop-in, root-written) — never a fleet knob;
    floored at 60 s so a typo cannot turn the broker into a restart loop."""
    v = os.environ.get('TAKWERX_BROKER_RECYCLE_SECS', '').strip()
    if not v:
        return RECYCLE_AFTER_SECS
    try:
        return max(60, int(v))
    except ValueError:
        return RECYCLE_AFTER_SECS


def _unlink_socket():
    try:
        os.unlink(SOCKET_PATH)
    except OSError:
        pass


def _recycle_watch(srv, after, started, clock=time.monotonic, sleep=time.sleep,
                   poll=RECYCLE_POLL_SECS, note_every=RECYCLE_NOTE_SECS, log=None,
                   quiet=RECYCLE_QUIET_SECS, quiet_max=RECYCLE_QUIET_MAX_SECS,
                   unlink=None, grace=RECYCLE_UNLINK_GRACE_SECS):
    """Stop `srv` once uptime >= `after`, nothing is in flight AND no request started or
    finished in the last `quiet` seconds (or, after `quiet_max` past `after` without such a
    window, at the first moment nothing is in flight). Returns 'idle'.

    The socket is unlinked first, so a new client waits for the restarted broker (ENOENT)
    rather than queueing on a socket nobody will accept on; the accept loop keeps running
    for `grace` to serve anything that connected just before. `srv.shutdown()` only stops
    the accept loop; requests already accepted keep running, and serve() waits for them
    before it exits — so the in-flight count can only fall after this decides."""
    log = log or (lambda summary: AUDIT and AUDIT.info(json.dumps(
        {'op': 'recycle', 'verdict': 'INFO', 'summary': summary})))
    last_note = None
    while True:
        sleep(poll)
        now = clock()
        up = now - started
        if up < after:
            continue
        n = _inflight()
        last = _last_activity()
        idle_for = None if last is None else now - last
        if n == 0 and (idle_for is None or idle_for >= quiet or up - after >= quiet_max):
            log('recycle: idle after %.1fh uptime (%s) — exiting for a clean restart'
                % (up / 3600.0, 'no request yet' if idle_for is None
                   else 'last request %.0fs ago' % idle_for))
            if unlink:
                unlink()
            sleep(grace)
            srv.shutdown()
            return 'idle'
        if last_note is None or now - last_note >= note_every:
            log('recycle deferred: %d request(s) in flight' % n if n else
                'recycle deferred: busy (last request %.0fs ago, waiting for %ds quiet)'
                % (idle_for, quiet))
            last_note = now


# Lines this broker removes from its OWN unit at startup. Nothing else in the unit is
# touched — in particular the TAKWERX_BROKER_ENFORCE line start.sh writes.
OWN_UNIT_DROP_PREFIXES = ('RuntimeMaxSec=',)


def _converge_own_unit(unit_path=BROKER_UNIT, run=None):
    """v10.2.8 W3: drop `RuntimeMaxSec=` from this broker's own unit, then daemon-reload.

    The console cannot do it: on a non-root box `_startup_ensure_broker()` writes the
    unit with a raw open(), which fails as `takwerx` (and the rulebook refuses writes to
    the broker's unit, on purpose). Measured on test6, 2026-10-08: the unit was last
    written 2026-07-01 and still carried RuntimeMaxSec=24h after the console took the
    release. The broker runs as root and owns this file, so it converges it itself —
    no request-driven op, no new surface. Returns True when it changed the unit.
    """
    run = run or subprocess.run
    try:
        with open(unit_path) as f:
            cur = f.read()
    except OSError:
        return None
    lines = cur.splitlines(keepends=True)
    keep = [ln for ln in lines if not ln.strip().startswith(OWN_UNIT_DROP_PREFIXES)]
    if len(keep) == len(lines):
        return False
    tmp = unit_path + '.takwerx-tmp'
    with open(tmp, 'w') as f:
        f.write(''.join(keep))
    os.chmod(tmp, 0o644)
    os.replace(tmp, unit_path)
    systemctl = shutil.which('systemctl', path=BROKER_TRUSTED_PATH) or '/bin/systemctl'
    run([systemctl, 'daemon-reload'], capture_output=True, timeout=60)
    return True


# ---------------------------------------------------------------------------
# ops #645 W1 — root-owned broker code, installed only from verified GitHub commits
# ---------------------------------------------------------------------------
# Layout:  ROOT_CODE_DIR/<commit>/{broker,selinux}/  root 0755/0644 (git archive)
#          ROOT_CODE_DIR/<commit>/<each of _ARCHIVE_PATHS the commit has>
#          ROOT_CODE_CURRENT -> <commit>              (atomic symlink swap)
#          ROOT_SRC_GIT                               bare, blob-less mirror, root 0700
#          ROOT_CONF  console_dir=<console repo>      root 0644
# Unit:    ROOT_EXEC_START (system python, -I: no script dir, user site or PYTHON* env)
# A commit is installed only when root itself fetched it from BROKER_SRC_URL (never
# the console's git config), it is on main, dev or a v* tag there, and its broker
# declares BROKER_ROOT_LAYOUT and a BROKER_SECURITY_LEVEL not below this one.
_COMMIT_RE = re.compile(r'^[0-9a-f]{40}$')
_SRC_REFSPECS = ('+refs/heads/main:refs/heads/main', '+refs/heads/dev:refs/heads/dev',
                 '+refs/tags/v*:refs/tags/v*')
_SRC_ALLOWED_REFS = ('refs/heads/main', 'refs/heads/dev', 'refs/tags/v*')
# ops #1875: the last two are scripts an OPERATOR runs as root (`sudo bash <path>`).
# In the console repo the console user owns them; root runs only what root owns.
# The console's text and the docs name the copy under ROOT_CODE_CURRENT. A script added here must not run anything from the console
# repo as root (no venv python, no sourcing a file from there).
OPERATOR_SCRIPTS = ('scripts/authentik-restore-dump.sh', 'reset-console-password.sh')
_ARCHIVE_PATHS = ('broker', 'selinux', 'scripts/guarddog') + OPERATOR_SCRIPTS   # W2 part 2a: Guard Dog templates
_ROOT_KEEP = 3                       # commit dirs kept (current + 2 to roll back to)
_ROOT_LOCK = threading.Lock()
ROOT_MOVE_STATE = {'state': 'installed' if RUNNING_FROM_ROOT else 'not-started',
                   'reason': ''}


def _installed_commit():
    """The commit this broker runs from (root layout), else ''."""
    if not RUNNING_FROM_ROOT:
        return ''
    c = os.path.basename(os.path.dirname(os.path.dirname(SELF_PATH)))
    return c if _COMMIT_RE.fullmatch(c) else ''


def _src_git(args, timeout=600):
    """git as root on the root-only mirror: no system/global config, no hooks."""
    git = shutil.which('git', path=BROKER_TRUSTED_PATH)
    if not git:
        raise Denied('broker update: git is not installed')
    env = {'PATH': BROKER_TRUSTED_PATH, 'LC_ALL': 'C', 'HOME': os.path.dirname(ROOT_SRC_GIT),
           'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': os.devnull,
           'GIT_TERMINAL_PROMPT': '0', 'GIT_DIR': ROOT_SRC_GIT}
    return subprocess.run([git, '-c', 'core.hooksPath=' + os.devnull,
                           '-c', 'core.fsmonitor=false'] + list(args),
                          capture_output=True, text=True, timeout=timeout, env=env, cwd='/')


def _src_ok(r, what):
    if r.returncode != 0:
        raise Denied(f'broker update: {what} failed: {(r.stderr or r.stdout).strip()[:300]}')
    return r.stdout


def _src_fetch():
    """Create/refresh the root-only mirror from BROKER_SRC_URL (commits + trees;
    blobs come on demand at archive time)."""
    parent = os.path.dirname(ROOT_SRC_GIT)
    os.makedirs(parent, mode=0o755, exist_ok=True)
    if not os.path.isdir(ROOT_SRC_GIT):
        _src_ok(_src_git(['init', '-q', '--bare', ROOT_SRC_GIT]), 'git init')
    if os.path.islink(ROOT_SRC_GIT):
        raise Denied('broker update: source mirror is a symlink')
    os.chown(ROOT_SRC_GIT, 0, 0)
    os.chmod(ROOT_SRC_GIT, 0o700)
    for k, v in (('remote.origin.url', BROKER_SRC_URL), ('remote.origin.promisor', 'true'),
                 ('remote.origin.partialclonefilter', 'blob:none'),
                 ('extensions.partialclone', 'origin')):
        _src_ok(_src_git(['config', k, v]), 'git config')
    _src_ok(_src_git(['fetch', '-q', '--prune', '--no-tags', '--filter=blob:none',
                      'origin'] + list(_SRC_REFSPECS), timeout=900), 'fetch from GitHub')


def _src_verify(commit):
    """Refuse (Denied) unless `commit` is on main, dev or a v* tag of the mirror."""
    if not isinstance(commit, str) or not _COMMIT_RE.fullmatch(commit):
        raise Denied('broker update: commit must be a full 40-character commit id')
    if _src_git(['cat-file', '-e', commit + '^{commit}']).returncode != 0:
        raise Denied(f'broker update: commit {commit[:12]} is not on GitHub '
                     f'({BROKER_SRC_URL})')
    refs = _src_ok(_src_git(['for-each-ref', '--format=%(refname)', '--contains', commit]
                            + list(_SRC_ALLOWED_REFS)), 'for-each-ref').split()
    if not refs:
        raise Denied(f'broker update: commit {commit[:12]} is not on main, dev or a '
                     f'release tag')
    return refs


def _src_level(text):
    """(root_layout, security_level) declared by a broker source file."""
    lay = re.search(r'^BROKER_ROOT_LAYOUT = (\d+)\s*$', text, re.M)
    lvl = re.search(r'^BROKER_SECURITY_LEVEL = (\d+)\s*$', text, re.M)
    return (int(lay.group(1)) if lay else 0, int(lvl.group(1)) if lvl else 0)


def _fix_tree_perms(top):
    for root, dirs, files in os.walk(top):
        for n in dirs + files:
            p = os.path.join(root, n)
            if os.path.islink(p):
                raise Denied(f'broker update: symlink in the archive: {p}')
            os.chown(p, 0, 0)
            os.chmod(p, 0o755 if os.path.isdir(p) else 0o644)
    os.chown(top, 0, 0)
    os.chmod(top, 0o755)


def _src_unpack(commit, want, tmp, timeout=900):
    """Unpack the paths of `want` that `commit` has from root's mirror into `tmp`,
    root-owned 0755/0644. Returns the paths it unpacked (a path the commit does not
    have is left out: an older commit has fewer). Raises Denied."""
    have = _src_ok(_src_git(['ls-tree', '--name-only', commit, '--'] + list(want)),
                   'ls-tree').split()
    paths = [x for x in want if x in have]
    if not paths:
        return paths
    tar = os.path.join(tmp, '.src.tar')
    _src_ok(_src_git(['archive', '--format=tar', '-o', tar, commit, '--'] + paths,
                     timeout=timeout), 'git archive')
    tarbin = shutil.which('tar', path=BROKER_TRUSTED_PATH) or 'tar'
    r = subprocess.run([tarbin, '-x', '-f', tar, '-C', tmp, '--no-same-owner',
                        '--no-same-permissions'], capture_output=True, text=True,
                       timeout=300, cwd='/', env={'PATH': BROKER_TRUSTED_PATH,
                                                  'LC_ALL': 'C'})
    _src_ok(r, 'unpack')
    os.unlink(tar)
    _fix_tree_perms(tmp)
    return paths


def _root_install(commit, fetch=True):
    """Fetch, verify and install `commit` under ROOT_CODE_DIR, then point `current`
    at it. Returns the install dir. Raises Denied with a plain reason."""
    with _ROOT_LOCK:
        if fetch:
            _src_fetch()
        _src_verify(commit)
        os.makedirs(ROOT_CODE_DIR, mode=0o755, exist_ok=True)
        if os.path.islink(ROOT_CODE_DIR) or not os.path.isdir(ROOT_CODE_DIR):
            raise Denied('broker update: code dir is not a plain directory')
        os.chown(ROOT_CODE_DIR, 0, 0)
        os.chmod(ROOT_CODE_DIR, 0o755)
        dest = os.path.join(ROOT_CODE_DIR, commit)
        tmp = tempfile.mkdtemp(prefix='.new-', dir=ROOT_CODE_DIR)
        try:
            # only the listed paths the commit has (a broker-only test commit has no
            # scripts/; an older infra-TAK commit has no operator scripts)
            paths = _src_unpack(commit, _ARCHIVE_PATHS, tmp)
            if 'broker' not in paths:
                raise Denied(f'broker update: commit {commit[:12]} has no broker')
            src = os.path.join(tmp, 'broker', 'takwerx_broker.py')
            try:
                with open(src) as f:
                    text = f.read()
            except OSError:
                raise Denied(f'broker update: commit {commit[:12]} has no broker')
            lay, lvl = _src_level(text)
            if lay < 1:
                raise Denied(f'broker update: commit {commit[:12]} predates the root-owned '
                             f'broker layout')
            if lvl < BROKER_SECURITY_LEVEL:
                raise Denied(f'broker update: commit {commit[:12]} has broker security '
                             f'level {lvl}, below this broker\'s {BROKER_SECURITY_LEVEL}')
            py = SYSTEM_PYTHON if os.path.exists(SYSTEM_PYTHON) else sys.executable
            r = subprocess.run([py, '-I', '-c', 'import ast,sys; ast.parse(open(sys.argv[1]).read())',
                                src], capture_output=True, text=True, timeout=120, cwd='/',
                               env={'PATH': BROKER_TRUSTED_PATH, 'LC_ALL': 'C'})
            _src_ok(r, f'syntax check with {py}')
            if os.path.lexists(dest):
                shutil.rmtree(dest, ignore_errors=True)
            os.rename(tmp, dest)
        except BaseException:
            shutil.rmtree(tmp, ignore_errors=True)
            raise
        link = os.path.join(ROOT_CODE_DIR, '.current.new')
        if os.path.lexists(link):
            os.unlink(link)
        os.symlink(commit, link)
        os.replace(link, ROOT_CODE_CURRENT)
        _root_prune(commit)
        return dest


def _root_complete_tree(log=None):
    """ops #1875: add the _ARCHIVE_PATHS this broker's own commit folder does not
    have yet. On Update Now the OLDER broker unpacks the new commit with ITS path
    list, so a path that is new in this broker is missing until this runs. The
    files come from the same commit in root's mirror (the commit this broker
    already runs as root), so nothing new is trusted. Never raises: a failure is
    logged and the next broker start tries again. Returns the paths it added."""
    log = log or (lambda v, s: AUDIT and AUDIT.info(json.dumps(
        {'op': 'root-complete', 'verdict': v, 'summary': s})))
    tmp = ''
    try:
        commit = _installed_commit()
        if not commit or os.geteuid() != 0:
            return []
        dest = os.path.join(ROOT_CODE_DIR, commit)
        with _ROOT_LOCK:
            missing = [x for x in _ARCHIVE_PATHS
                       if not os.path.lexists(os.path.join(dest, x))]
            if not missing:
                return []
            if _src_git(['cat-file', '-e', commit + '^{commit}']).returncode != 0:
                raise Denied(f"commit {commit[:12]} is not in root's copy of the source")
            tmp = tempfile.mkdtemp(prefix='.new-', dir=ROOT_CODE_DIR)
            # a short wait: this holds _ROOT_LOCK, and an update must not queue long
            # behind it when GitHub does not answer
            paths = _src_unpack(commit, missing, tmp, timeout=180)
            for x in paths:
                parent = os.path.dirname(os.path.join(dest, x))
                if os.path.islink(parent):
                    raise Denied(f'{parent} is a symlink')
                if not os.path.isdir(parent):
                    os.makedirs(parent, mode=0o755)
                    os.chown(parent, 0, 0)
                    os.chmod(parent, 0o755)
                os.rename(os.path.join(tmp, x), os.path.join(dest, x))
        if paths:
            log('INFO', f'added to the root-owned copy of {commit[:12]}: ' + ', '.join(paths))
        return paths
    except Exception as e:  # noqa: BLE001 — never let this stop the broker
        log('ERROR', 'could not add the missing files to the root-owned copy (the next '
                     f'broker start tries again): {type(e).__name__}: {str(e)[:300]}')
        return []
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)


def _root_prune(keep_commit):
    """Keep the newest _ROOT_KEEP commit dirs (always the current and the running one)."""
    try:
        dirs = [n for n in os.listdir(ROOT_CODE_DIR) if _COMMIT_RE.fullmatch(n)]
        dirs.sort(key=lambda n: os.lstat(os.path.join(ROOT_CODE_DIR, n)).st_mtime, reverse=True)
        keep = set(dirs[:_ROOT_KEEP]) | {keep_commit, _installed_commit()}
        for n in dirs:
            if n not in keep:
                shutil.rmtree(os.path.join(ROOT_CODE_DIR, n), ignore_errors=True)
        for n in os.listdir(ROOT_CODE_DIR):
            if n.startswith('.new-'):
                shutil.rmtree(os.path.join(ROOT_CODE_DIR, n), ignore_errors=True)
    except OSError:
        pass


def _write_root_conf(console_dir):
    os.makedirs(ROOT_CONF_DIR, mode=0o755, exist_ok=True)
    os.chown(ROOT_CONF_DIR, 0, 0)
    os.chmod(ROOT_CONF_DIR, 0o755)
    tmp = ROOT_CONF + '.tmp'
    with open(tmp, 'w') as f:
        f.write('# infra-TAK broker (ops #645 W1). Written by root; the console cannot change it.\n'
                f'console_dir={console_dir}\n')
    os.chown(tmp, 0, 0)
    os.chmod(tmp, 0o644)
    os.replace(tmp, ROOT_CONF)


def _unit_point_at_root(unit_path=BROKER_UNIT, run=None):
    """Point this broker's unit at the root-owned code (ROOT_EXEC_START), keeping every
    other line (ENFORCE env, SELinux context). Returns True when it changed the unit."""
    run = run or subprocess.run
    with open(unit_path) as f:
        cur = f.read()
    lines = cur.splitlines(keepends=True)
    out = [ROOT_EXEC_START + '\n' if ln.strip().startswith('ExecStart=') else ln for ln in lines]
    if out == lines:
        return False
    if not any(ln.strip().startswith('ExecStart=') for ln in lines):
        raise Denied('broker update: own unit has no ExecStart line')
    tmp = unit_path + '.takwerx-tmp'
    with open(tmp, 'w') as f:
        f.write(''.join(out))
    os.chmod(tmp, 0o644)
    os.replace(tmp, unit_path)
    systemctl = shutil.which('systemctl', path=BROKER_TRUSTED_PATH) or '/bin/systemctl'
    run([systemctl, 'daemon-reload'], capture_output=True, timeout=60)
    return True


# v10.4.0 T&E (aws-arm, 2026-11-16 00:02:41Z): a restart signals the whole unit cgroup, so a
# self-restart in the middle of a brokered command kills that command. The first root move
# restarted 2 s after the broker came up, while the console's startup was running a CloudTAK
# `docker compose up -d --force-recreate` through it:
#     takwerx-broker.service: Killing process 824020 (docker) with signal SIGKILL.
# cloudtak-api-1 was left removed until the next console start. So the self-restart waits for
# nothing in flight first (the broker keeps serving meanwhile — the console only waits 30 s
# for a missing socket), then unlinks the socket so new callers wait for the new broker,
# serves what connected just before for `grace`, drains that, and only then restarts.
SELF_RESTART_DRAIN_MAX_SECS = 900       # longer than any compose up/recreate the console runs
SELF_RESTART_LATE_DRAIN_SECS = 20       # inside the console's 30 s missing-socket wait


def _self_restart_when_idle(run, systemctl, drain=None, unlink=None, sleep=time.sleep,
                            grace=RECYCLE_UNLINK_GRACE_SECS, log=None):
    drain = drain or _drain
    unlink = unlink or _unlink_socket
    log = log or (lambda v, s: AUDIT and AUDIT.info(json.dumps(
        {'op': 'self-restart', 'verdict': v, 'summary': s})))
    if _inflight() > 0:
        log('INFO', 'self-restart: waiting for %d request(s) in flight' % _inflight())
    if not drain(max_secs=SELF_RESTART_DRAIN_MAX_SECS):
        log('ERROR', 'self-restart: %d request(s) still running after %ds — restarting anyway'
            % (_inflight(), SELF_RESTART_DRAIN_MAX_SECS))
    unlink()
    sleep(grace)
    if not drain(max_secs=SELF_RESTART_LATE_DRAIN_SECS):
        log('ERROR', 'self-restart: %d late request(s) still running after %ds — restarting anyway'
            % (_inflight(), SELF_RESTART_LATE_DRAIN_SECS))
    run([systemctl, '--no-block', 'restart', 'takwerx-broker'], capture_output=True,
        timeout=30)


def _restart_self_later(delay=2.0, run=None):
    """Restart this broker after the reply went out (the restart kills this process), once
    nothing is in flight (see _self_restart_when_idle)."""
    run = run or subprocess.run
    systemctl = shutil.which('systemctl', path=BROKER_TRUSTED_PATH) or '/bin/systemctl'
    t = threading.Timer(delay, _self_restart_when_idle, args=(run, systemctl))
    t.daemon = True
    t.start()
    return t


def _do_broker_update(req, restart=_restart_self_later):
    """op broker_update {commit}: install a verified commit and restart onto it."""
    commit = req.get('commit')
    if RUNNING_FROM_ROOT and commit == _installed_commit():
        return {'ok': True, 'installed_commit': commit, 'changed': False}
    try:
        _root_install(commit)
        if not RUNNING_FROM_ROOT:
            _write_root_conf(CONSOLE_REPO_DIR)
        _unit_point_at_root()
    except Denied as e:
        return {'ok': False, 'code': 'DENIED', 'error': str(e)}
    except Exception as e:  # noqa: BLE001 — report, never crash the daemon
        return {'ok': False, 'error': f'broker update failed: {type(e).__name__}: {e}'}
    restart()
    return {'ok': True, 'installed_commit': commit, 'changed': True, 'restarting': True}


def _repo_head_commit(repo):
    """The commit checked out in the console repo, read from .git files as text (root
    never runs git in a repo the console user owns). '' when it cannot tell.
    Only plain files inside a real .git dir are read: .git itself must not be a
    link, a path whose realpath leaves .git is refused (a linked parent dir), and
    the open is non-blocking so a FIFO planted as a ref cannot hang the broker."""
    gd = os.path.join(repo, '.git')
    try:
        if not stat.S_ISDIR(os.lstat(gd).st_mode):
            return ''
        gd_real = os.path.realpath(gd)
    except OSError:
        return ''

    def _read(p, n=4096):
        try:
            if os.path.commonpath([os.path.realpath(p), gd_real]) != gd_real:
                return ''
            fd = os.open(p, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)
                         | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_CLOEXEC', 0))
            with os.fdopen(fd) as f:
                if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                    return ''
                return f.read(n)
        except (OSError, UnicodeDecodeError, ValueError):
            return ''
    head = _read(os.path.join(gd, 'HEAD')).strip()
    if _COMMIT_RE.fullmatch(head):
        return head
    m = re.fullmatch(r'^ref: (refs/[A-Za-z0-9._/-]+)$', head)
    if not m or '..' in m.group(1):
        return ''
    val = _read(os.path.join(gd, *m.group(1).split('/'))).strip()
    if _COMMIT_RE.fullmatch(val):
        return val
    for ln in _read(os.path.join(gd, 'packed-refs'), 1 << 22).splitlines():
        parts = ln.split()
        if len(parts) == 2 and parts[1] == m.group(1) and _COMMIT_RE.fullmatch(parts[0]):
            return parts[0]
    return ''


def _root_move_first(restart=_restart_self_later, log=None):
    """At start from the repo path (pre-W1 boxes): install the console's checked-out
    commit under the root layout and restart onto it. On any failure, stay on the
    repo path and say why in ping (`root_install`); the next start retries."""
    log = log or (lambda v, s: AUDIT and AUDIT.info(json.dumps(
        {'op': 'root-move', 'verdict': v, 'summary': s})))
    if RUNNING_FROM_ROOT or os.geteuid() != 0:
        return False
    commit = _repo_head_commit(CONSOLE_REPO_DIR)
    if not commit:
        ROOT_MOVE_STATE.update(state='pending', reason='cannot read the console commit')
        log('ERROR', 'root move pending: cannot read the console commit')
        return False
    ROOT_MOVE_STATE.update(state='running', reason=commit[:12])
    r = _do_broker_update({'commit': commit}, restart=restart)
    if not r.get('ok'):
        ROOT_MOVE_STATE.update(state='pending', reason=r.get('error', '')[:300])
        log('ERROR', 'root move pending: ' + r.get('error', '')[:300])
        return False
    ROOT_MOVE_STATE.update(state='installed', reason=commit[:12])
    log('INFO', f'root move: installed {commit[:12]} under {ROOT_CODE_DIR}, restarting onto it')
    return True


def _drain(max_secs=RECYCLE_DRAIN_MAX_SECS, clock=time.monotonic, sleep=time.sleep):
    """Wait for in-flight requests to finish (bounded). True when drained."""
    t0 = clock()
    while _inflight() > 0:
        if clock() - t0 >= max_secs:
            return False
        sleep(1)
    return True


# ---------------------------------------------------------------------------
# ops #645 W2.5: no setuid and no device files in folders the console can write.
# A root container with a rw bind of a console folder (authentik-worker-1 binds
# <home>/authentik/{data,certs,…} on test6 and test12) could drop a setuid-root copy
# of sh there (`docker exec -u 0 … chmod 4755`), and `/` has no nosuid, so the
# console then ran it as root. A root-owned boot unit, written by the broker (the
# console cannot write it: PATH_DENY_EXACT, nor stop/disable/mask it: _check_systemctl),
# remounts those folders nosuid,nodev before Docker and the console start. A folder
# that is not its own mount point is first bound onto itself (mount --rbind D D).
# ---------------------------------------------------------------------------
NOSUID_FLAGS = ('nosuid', 'nodev')
_NOSUID_SYSTEM_DIRS = ('/tmp', '/var/tmp', '/dev/shm')
NOSUID_UNIT_TEXT = (
    '# Written by takwerx-broker (ops #645 W2.5). Do not edit: the broker rewrites it.\n'
    '[Unit]\n'
    'Description=infra-TAK: no setuid or device files in folders the console can write\n'
    'DefaultDependencies=no\n'
    'After=local-fs.target\n'
    'Before=docker.service containerd.service takwerx-console.service '
    'takwerx-broker.service sysinit.target\n'
    f'ConditionPathExists={ROOT_CODE_CURRENT}/broker/takwerx_broker.py\n'
    '\n'
    '[Service]\n'
    'Type=oneshot\n'
    'RemainAfterExit=yes\n'
    f'ExecStart={SYSTEM_PYTHON} -I {ROOT_CODE_CURRENT}/broker/takwerx_broker.py nosuid\n'
    '\n'
    '[Install]\n'
    'WantedBy=sysinit.target\n'
)


def _nosuid_targets():
    """Folders the console user can write that a root process might exec from or a
    root container may bind: its home(s), its own repo, and the shared temp dirs.
    Only existing folders that are not links; a folder inside another one on the
    list is covered by that one (rbind keeps the flags of the top mount)."""
    cands = [h for h in _HOME_ROOTS]
    if CONSOLE_REPO_DIR and CONSOLE_REPO_DIR != '/nonexistent':
        cands.append(CONSOLE_REPO_DIR)
    cands += list(_NOSUID_SYSTEM_DIRS)
    out = []
    for d in dict.fromkeys(os.path.normpath(c) for c in cands if c and c.startswith('/')):
        if d == '/' or os.path.islink(d) or not os.path.isdir(d):
            continue
        out.append(d)
    out.sort(key=len)
    keep = []
    for d in out:
        if not any(d == k or d.startswith(k + '/') for k in keep):
            keep.append(d)
    return keep


def _mountinfo(text=None):
    """{mount point: set(per-mount options)} from /proc/self/mountinfo (the last
    entry for a point wins: it is the one on top)."""
    if text is None:
        try:
            with open('/proc/self/mountinfo') as f:
                text = f.read()
        except OSError:
            return {}
    out = {}
    for line in text.splitlines():
        f = line.split(' ')
        if len(f) < 6:
            continue
        mp = re.sub(r'\\([0-7]{3})', lambda m: chr(int(m.group(1), 8)), f[4])
        out[mp] = set(f[5].split(','))
    return out


def _nosuid_plan(targets, mounts):
    """Commands that make each target nosuid,nodev, given the current mounts."""
    cmds = []
    for d in targets:
        opts = mounts.get(d)
        if opts is not None and all(x in opts for x in NOSUID_FLAGS):
            continue
        if opts is None:
            cmds.append(['mount', '--rbind', d, d])
        cmds.append(['mount', '-o', 'remount,bind,' + ','.join(NOSUID_FLAGS), d])
    return cmds


# ops #1229: with the policy capability nnp_nosuid_transition=1 (Rocky/RHEL 9), systemd
# can start a confined service from a nosuid mount only if the policy has
# `allow init_t <domain>:process2 nosuid_transition`. takwerx_console_confined has it
# from 2.2. Applying the mounts under 2.1 or older made the console unable to restart
# (203/EXEC, Permission denied, nuc Tue Nov 24, 2026). So the mounts wait for 2.2.
NOSUID_SELINUX_CAP = '/sys/fs/selinux/policy_capabilities/nnp_nosuid_transition'
CONSOLE_UNIT_FILE = '/etc/systemd/system/takwerx-console.service'
CONFINED_DOMAIN_CONTEXT = 'SELinuxContext=system_u:system_r:takwerx_console_t'
CONFINED_MODULE_STAMP = '/etc/selinux/.takwerx-takwerx_console_confined.ver'
CONFINED_NOSUID_MIN = (2, 2)
_SELINUX_CONVERGED = threading.Event()   # set when the module refresh pass has ended


def _ver_tuple(text):
    m = re.match(r'^\s*(\d+(?:\.\d+)*)', text or '')
    return tuple(int(x) for x in m.group(1).split('.')) if m else ()


def _nosuid_selinux_block(cap=None, unit=None, stamp=None):
    """None when the nosuid mounts are safe to apply, else the reason they are not:
    the kernel checks nosuid transitions and the console unit runs in the confined
    domain but its module is older than the one that allows the transition."""
    try:
        with open(cap or NOSUID_SELINUX_CAP) as f:
            if f.read().strip() != '1':
                return None
    except OSError:
        return None          # no SELinux, or a kernel that does not check: nothing in the way
    try:
        with open(unit or CONSOLE_UNIT_FILE) as f:
            if CONFINED_DOMAIN_CONTEXT not in f.read():
                return None  # the console is not in the confined domain
    except OSError:
        return None
    try:
        with open(stamp or CONFINED_MODULE_STAMP) as f:
            have = f.read().strip()
    except OSError:
        have = ''
    if _ver_tuple(have) >= CONFINED_NOSUID_MIN:
        return None
    return ('takwerx_console_confined is %s, needs %s or newer (nosuid_transition) '
            'before the console folders go nosuid'
            % (have or 'not stamped', '.'.join(str(x) for x in CONFINED_NOSUID_MIN)))


def _selinux_policy_converge_signalled():
    try:
        _selinux_policy_converge()
    finally:
        _SELINUX_CONVERGED.set()


def _apply_nosuid_mounts(run=None):
    """Root only. Returns (ok, [log lines])."""
    block = _nosuid_selinux_block()
    if block:
        return True, ['nosuid mounts skipped: ' + block]
    run = run or subprocess.run
    mount = shutil.which('mount', path=BROKER_TRUSTED_PATH) or '/bin/mount'
    log, ok = [], True
    for cmd in _nosuid_plan(_nosuid_targets(), _mountinfo()):
        r = run([mount] + cmd[1:], capture_output=True, text=True, timeout=60)
        if r.returncode != 0:
            ok = False
            log.append('%s failed: %s' % (' '.join(cmd), (r.stderr or '').strip()[:200]))
        else:
            log.append(' '.join(cmd))
    return ok, log


def _nosuid_release_under(top, log=None, run=None):
    """Lift the nosuid binds below `top` (deepest first) so `umount top` can work."""
    run = run or subprocess.run
    umount = shutil.which('umount', path=BROKER_TRUSTED_PATH) or '/bin/umount'
    for d in sorted(_nosuid_targets(), key=len, reverse=True):
        if d.startswith(top.rstrip('/') + '/') and d in _mountinfo():
            r = run([umount, '-R', d], capture_output=True, text=True, timeout=60)
            if log is not None:
                log.append('nosuid bind of %s lifted for the fold (rc=%s)' % (d, r.returncode))


def _nosuid_apply_logged(why):
    try:
        ok, lines = _apply_nosuid_mounts()
        if lines and AUDIT is not None:
            AUDIT.info(json.dumps({'op': 'nosuid', 'verdict': 'INFO' if ok else 'ERROR',
                                   'summary': '%s: %s' % (why, '; '.join(lines))}))
    except Exception as e:  # noqa: BLE001 — never let this stop the broker
        if AUDIT is not None:
            AUDIT.info(json.dumps({'op': 'nosuid', 'verdict': 'ERROR',
                                   'summary': '%s: %s' % (why, e)}))


def _converge_nosuid_unit(run=None):
    """At broker start (root layout only: the unit runs the root copy): write the
    unit if it differs, enable it, and apply the mounts now (the unit does it at
    every boot, before Docker and the console). Returns True when the unit changed."""
    if not RUNNING_FROM_ROOT:
        return None
    try:
        pwd.getpwnam(BROKER_USER)
    except KeyError:
        return None                          # no console user: nothing to protect
    run = run or subprocess.run
    changed = False
    try:
        with open(NOSUID_UNIT) as f:
            cur = f.read()
    except OSError:
        cur = None
    if cur != NOSUID_UNIT_TEXT:
        tmp = NOSUID_UNIT + '.takwerx-tmp'
        with open(tmp, 'w') as f:
            f.write(NOSUID_UNIT_TEXT)
        os.chmod(tmp, 0o644)
        os.replace(tmp, NOSUID_UNIT)
        changed = True
    systemctl = shutil.which('systemctl', path=BROKER_TRUSTED_PATH) or '/bin/systemctl'
    if changed:
        run([systemctl, 'daemon-reload'], capture_output=True, timeout=60)
    run([systemctl, 'unmask', NOSUID_UNIT_NAME], capture_output=True, timeout=60)
    run([systemctl, 'enable', NOSUID_UNIT_NAME], capture_output=True, timeout=60)
    _nosuid_apply_logged('broker start')
    return changed


def _converge_nosuid_logged():
    # ops #1229: the SELinux module refresh goes first (it adds the rule the console
    # needs to start from a nosuid folder). If it fails or runs long, the gate in
    # _apply_nosuid_mounts keeps the folders as they are.
    _SELINUX_CONVERGED.wait(timeout=1800)
    try:
        if _converge_nosuid_unit():
            AUDIT.info(json.dumps({'op': 'startup', 'verdict': 'INFO',
                                   'summary': 'nosuid boot unit written and enabled (ops #645)'}))
    except Exception as e:  # noqa: BLE001 — never let this stop the broker
        AUDIT.info(json.dumps({'op': 'startup', 'verdict': 'ERROR',
                               'summary': 'nosuid unit converge failed: %s' % e}))


def serve():
    global AUDIT, ENFORCE, ENFORCE_INFO, _MTX_SRV
    if os.geteuid() != 0:
        sys.stderr.write('takwerx-broker: serve must run as root\n')
        return 2
    AUDIT = _make_audit_logger()
    ENFORCE, ENFORCE_INFO = _resolve_enforce()
    if ENFORCE:
        _mode_msg = ('broker ENFORCE enabled (source=%s%s)'
                     % (ENFORCE_INFO.get('source'),
                        ', audit clean since %s' % ENFORCE_INFO['clean_since']
                        if ENFORCE_INFO.get('clean_since') else ''))
    else:
        _mode_msg = ('broker staying PERMISSIVE: %s'
                     % ENFORCE_INFO.get('stay_permissive_reason', 'unknown'))
    AUDIT.info(json.dumps({'op': 'startup', 'verdict': 'INFO', 'summary': _mode_msg}))
    # fresh socket
    try:
        if os.path.exists(SOCKET_PATH):
            os.unlink(SOCKET_PATH)
    except OSError:
        pass
    srv = _Server(SOCKET_PATH, _Handler)
    # root:takwerx 0660 — only root and the console user may connect.
    try:
        gid = grp.getgrnam(BROKER_USER).gr_gid
    except KeyError:
        gid = 0
    try:
        os.chown(SOCKET_PATH, 0, gid)
        os.chmod(SOCKET_PATH, 0o660)
    except OSError as e:
        sys.stderr.write(f'takwerx-broker: socket perms warning: {e}\n')
    AUDIT.info(json.dumps({'op': 'startup', 'verdict': 'INFO',
                           'summary': f'listening on {SOCKET_PATH}'}))
    # ops #643: MediaMTX + its editor get their own socket and short list (only once
    # their account exists; the console's startup migration creates it).
    try:
        with _MTX_SRV_LOCK:
            _MTX_SRV = _start_mediamtx_listener()
    except Exception as e:  # noqa: BLE001 — never let this stop the main socket
        sys.stderr.write(f'takwerx-broker: mediamtx socket not started: {e}\n')
    if _MTX_SRV is not None:
        AUDIT.info(json.dumps({'op': 'startup', 'verdict': 'INFO',
                               'summary': f'listening on {MEDIAMTX_SOCKET_PATH} (mediamtx list)'}))
    # SELinux module refresh runs AFTER the socket is up (a policy rebuild can
    # take tens of seconds; the console's boot ping must not wait on it).
    threading.Thread(target=_selinux_policy_converge_signalled, daemon=True,
                     name='selinux-policy-converge').start()
    try:
        if _converge_own_unit():
            AUDIT.info(json.dumps({'op': 'startup', 'verdict': 'INFO',
                                   'summary': 'own unit converged: RuntimeMaxSec removed '
                                              '(daily recycle is idle-only now) + daemon-reload'}))
    except Exception as e:  # noqa: BLE001 — never let a unit tidy-up stop the broker
        AUDIT.info(json.dumps({'op': 'startup', 'verdict': 'ERROR',
                               'summary': 'own unit converge failed: %s' % e}))
    # ops #645 W2.5: in a thread. systemctl daemon-reload/enable took 12 s on a loaded
    # test6 (load 10), and the main loop must answer the console's boot ping first.
    threading.Thread(target=_converge_nosuid_logged, daemon=True,
                     name='nosuid-converge').start()
    # ops #645 W1: a broker still started from the console repo moves itself to
    # the root-owned layout (after the socket is up; a fetch can take a while).
    if not RUNNING_FROM_ROOT:
        threading.Thread(target=_root_move_first, daemon=True, name='root-move').start()
    else:
        # ops #1875: a broker put here by an older broker lacks the paths that are
        # new in its own _ARCHIVE_PATHS (the operator scripts). In a thread: the
        # files come from GitHub and the main loop must answer the boot ping first.
        threading.Thread(target=_root_complete_tree, daemon=True,
                         name='root-complete').start()
    _after = _recycle_after_secs()
    threading.Thread(target=_recycle_watch, args=(srv, _after, time.monotonic()),
                     kwargs={'unlink': _unlink_socket},
                     daemon=True, name='recycle-watch').start()
    if _after != RECYCLE_AFTER_SECS:
        AUDIT.info(json.dumps({'op': 'startup', 'verdict': 'INFO',
                               'summary': 'recycle threshold overridden to %ds '
                                          '(TAKWERX_BROKER_RECYCLE_SECS test hook)' % _after}))
    _audit_clean_window_cached()   # warm the readiness cache so the first ping is fast
    _etl_listener_start()          # no-op unless the ETL Runner created its user (v10.4.0)
    _etl_egress_watch_start()      # re-asserts the ETL egress block while it is configured (W5)
    _wsrv_watch_start()            # closes a Wazuh sign-up window that ran out, re-asserts its port guard (ops #1421)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        # Unlink first so a new client fails fast (ENOENT) instead of waiting in the
        # backlog of a socket nobody will accept on; then let accepted work finish.
        # (The idle recycle has already unlinked it; this covers every other exit.)
        _unlink_socket()
        try:
            srv.server_close()
        except OSError:
            pass
        if _MTX_SRV is not None:
            _unlink_mediamtx_socket()
            try:
                _MTX_SRV.shutdown()
                _MTX_SRV.server_close()
            except OSError:
                pass
        if not _drain():
            AUDIT.info(json.dumps({'op': 'recycle', 'verdict': 'ERROR',
                                   'summary': 'recycle: %d request(s) still running after '
                                              '%ds — exiting anyway' % (_inflight(),
                                                                        RECYCLE_DRAIN_MAX_SECS)}))
    return 0


# ---------------------------------------------------------------------------
# Client  (used by the CLI proxy + selftest; app.py has its own in-process copy)
# ---------------------------------------------------------------------------
# ops #262: a first Print install from TAK Portal's marketplace (`docker compose ... up -d
# --build cloudtak-print`, 2 GB Chromium image) was killed at exactly the 600 s default on a
# busy box and the job showed failed although the image finished building. That call comes
# from TAK Portal through the docker shim, so no caller sets TAKWERX_BROKER_TIMEOUT for it.
# When the env is unset, an image-build or image-pull command gets BUILD_TIMEOUT instead.
# Everything else keeps the default; an explicit TAKWERX_BROKER_TIMEOUT always wins.
BUILD_TIMEOUT = 3600
_DOCKER_VALUE_FLAGS = frozenset((
    '-c', '--context', '-H', '--host', '-l', '--log-level', '--config',          # docker
    '-f', '--file', '-p', '--project-name', '--profile', '--env-file',           # compose
    '--project-directory', '--progress', '--ansi', '--parallel'))


def _is_etl_build(argv):
    """True for `docker build ... --network cloudtak_etl ...` (also `--network=`)."""
    if not argv or os.path.basename(argv[0]) != 'docker' or 'build' not in argv[1:2]:
        return False
    for i, a in enumerate(argv):
        if a == '--network' and i + 1 < len(argv) and argv[i + 1] == ETL_NETWORK:
            return True
        if a == f'--network={ETL_NETWORK}':
            return True
    return False


def default_timeout(argv):
    """BUILD_TIMEOUT for `docker build|pull`, `docker buildx build` and `docker compose
    build|up|pull|create`; 0 (no opinion, the daemon's own default) for anything else."""
    if not argv or os.path.basename(argv[0]) != 'docker':
        return 0
    words, skip = [], False
    for a in argv[1:]:
        if skip:
            skip = False
        elif a.startswith('-'):
            skip = a in _DOCKER_VALUE_FLAGS
        else:
            words.append(a)
            if len(words) == 2:
                break
    if words[:1] in (['build'], ['pull']):
        return BUILD_TIMEOUT
    if words[:2] == ['buildx', 'build']:
        return BUILD_TIMEOUT
    if words[:1] == ['compose'] and words[1:2] and words[1] in ('build', 'up', 'pull', 'create'):
        return BUILD_TIMEOUT
    return 0


def compose_project_dir(argv):
    """The existing absolute directory named by `docker compose --project-directory D ...`
    (also `--project-directory=D`), or None. Only compose's own flags before its subcommand
    count, so a `--project-directory` that is an argument of something else (`run`, `exec`)
    is never read."""
    if not argv or os.path.basename(argv[0]) != 'docker':
        return None
    words, skip, found = [], False, None
    pending = False
    for a in argv[1:]:
        if skip:
            skip = False
            if pending:
                found, pending = a, False
            continue
        if a.startswith('-'):
            if len(words) == 1 and a.startswith('--project-directory='):
                found = a.split('=', 1)[1]
            elif a in _DOCKER_VALUE_FLAGS:
                skip = True
                pending = len(words) == 1 and a == '--project-directory'
            continue
        words.append(a)
        if len(words) == 1 and a != 'compose':
            return None
        if len(words) == 2:
            break
    if found and found.startswith('/') and os.path.isdir(found):
        return found
    return None


def client_send(req, timeout=DEFAULT_TIMEOUT):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    s.connect(SOCKET_PATH)
    s.sendall(json.dumps(req).encode())
    s.shutdown(socket.SHUT_WR)
    buf = bytearray()
    while True:
        chunk = s.recv(65536)
        if not chunk:
            break
        buf.extend(chunk)
        if len(buf) > MAX_MSG:
            break
    s.close()
    return json.loads(bytes(buf).decode())


def cli_exec(args):
    """`takwerx_broker.py exec -- <argv...>` — proxy a command to the daemon,
    preserving the subprocess.run(list, ...) contract the console relies on.
    stdin -> input; cwd is forwarded so callers' cwd= reaches the real command;
    daemon stdout/stderr are written back; exit code mirrors the command."""
    if args and args[0] == '--':
        args = args[1:]
    if not args:
        sys.stderr.write('takwerx_broker exec: no command\n')
        return 2
    stdin_data = b''
    if not sys.stdin.isatty():
        try:
            stdin_data = sys.stdin.buffer.read()
        except Exception:
            stdin_data = b''
    req = {
        'op': 'exec',
        'argv': args,
        'cwd': os.getcwd(),
        'input_b64': base64.b64encode(stdin_data).decode() if stdin_data else None,
    }
    # Long-command support: callers (app.py build paths) export TAKWERX_BROKER_TIMEOUT
    # (seconds) so a CloudTAK --no-cache rebuild isn't killed at the 600s default. The
    # value rides the request (daemon clamps to MAX_TIMEOUT) and stretches the client
    # socket wait past the daemon-side subprocess deadline. Timeout-only — the daemon
    # still ignores all caller env for the child process itself.
    try:
        _env_t = int(os.environ.get('TAKWERX_BROKER_TIMEOUT') or 0)
    except ValueError:
        _env_t = 0
    if _env_t > 0:
        req['timeout'] = min(_env_t, MAX_TIMEOUT)
    elif default_timeout(args):
        req['timeout'] = default_timeout(args)
    try:
        resp = client_send(req, timeout=(req.get('timeout') or DEFAULT_TIMEOUT) + 60)
    except (OSError, socket.timeout, ValueError) as e:
        # v10.1.40 (B3a): ValueError covers json.JSONDecodeError (and UnicodeDecodeError),
        # which client_send's closing json.loads() raises whenever the daemon dies
        # mid-request and the response comes back empty or truncated. It was NOT caught
        # here, so it escaped main() as an unhandled traceback and the process exited 1
        # instead of the 125 this path documents. The console's _startup_ensure_broker()
        # then read rc=1 as a FAILED restart, refused (correctly, v10.1.13) to stamp it,
        # and the stale .broker_srcstamp made it restart the broker again on the NEXT
        # console start — forever, on every box in the fleet. Any mid-request daemon
        # death hit this, not just the self-restart; see PLAN-v10.1.40 §4B.
        sys.stderr.write(f'takwerx_broker: cannot reach broker: {e}\n')
        return 125
    if not resp.get('ok'):
        sys.stderr.write(f"takwerx_broker: {resp.get('code')}: {resp.get('error')}\n")
        return 126
    sys.stdout.buffer.write(base64.b64decode(resp.get('stdout_b64') or ''))
    sys.stdout.buffer.flush()
    sys.stderr.buffer.write(base64.b64decode(resp.get('stderr_b64') or ''))
    sys.stderr.buffer.flush()
    return int(resp.get('returncode', 0))


def cli_selftest():
    """Prove the broker path end-to-end: ping, an allowed read, an allowed
    exec, and confirm two dangerous requests are DENIED. Prints PASS/FAIL."""
    results = []

    def check(name, cond, detail=''):
        results.append((name, bool(cond), detail))

    # 1. ping
    try:
        r = client_send({'op': 'ping'})
        check('ping', r.get('ok') and r.get('pong'), str(r))
    except Exception as e:
        check('ping', False, str(e))
        _print_selftest(results)
        return 1

    # 2. allowed exec (read-only): getenforce or systemctl --version
    try:
        r = client_send({'op': 'exec', 'argv': ['systemctl', '--version']})
        check('exec(systemctl --version)', r.get('ok') and r.get('returncode') == 0)
    except Exception as e:
        check('exec(systemctl --version)', False, str(e))

    # 3. allowed read: /etc/os-release
    try:
        r = client_send({'op': 'read', 'path': '/etc/os-release'})
        ok = r.get('ok') and base64.b64decode(r.get('content_b64') or '')
        check('read(/etc/os-release)', ok)
    except Exception as e:
        check('read(/etc/os-release)', False, str(e))

    # 4. allowed write+read round-trip under an allowed prefix (the broker's own
    #    log dir always exists, unlike module dirs which may not be deployed)
    probe = os.path.join(AUDIT_DIR, '.selftest')
    try:
        r1 = client_send({'op': 'write', 'path': probe,
                          'content_b64': base64.b64encode(b'ok').decode()})
        r2 = client_send({'op': 'read', 'path': probe})
        got = base64.b64decode(r2.get('content_b64') or '') if r2.get('ok') else b''
        check('write+read round-trip', r1.get('ok') and got == b'ok')
        client_send({'op': 'exec', 'argv': ['rm', '-f', probe]})
    except Exception as e:
        check('write+read round-trip', False, str(e))

    # 5. policy DENIES write to sudoers (dry-run — valid in permissive mode too)
    try:
        r = client_send({'op': 'check', 'req': {'op': 'write', 'path': '/etc/sudoers.d/evil'}})
        check('Policy blocks sudoers write', r.get('ok') and r.get('verdict') == 'DENY', str(r))
    except Exception as e:
        check('Policy blocks sudoers write', False, str(e))

    # 6. policy DENIES arbitrary shell
    try:
        r = client_send({'op': 'check', 'req': {'op': 'exec', 'argv': ['bash', '-c', 'id']}})
        check('Policy blocks arbitrary shell', r.get('ok') and r.get('verdict') == 'DENY', str(r))
    except Exception as e:
        check('Policy blocks arbitrary shell', False, str(e))

    # 7. v10.0.8 gates: git outside module dirs, pg_dump outside the snapshot
    #    tree, and a WRITE to the read-only /root/.ssh grant — all DENY.
    for name, req in (
        ('Policy blocks git outside module dirs',
         {'op': 'exec', 'argv': ['git', '-C', '/etc', 'rev-parse', 'HEAD']}),
        ('Policy blocks pg_dump outside snapshots',
         {'op': 'pg_dump', 'path': '/etc/evil.pgdump'}),
        ('Policy blocks stack_pg_dump outside the backup tree',
         {'op': 'stack_pg_dump', 'container': 'authentik-postgresql-1',
          'path': '/etc/evil.pgdump'}),
        ('Policy blocks stack_nodered_tar outside the backup tree',
         {'op': 'stack_nodered_tar', 'path': '/etc/evil.tar'}),
        ('Policy blocks stack_nodered_tar of another file name',
         {'op': 'stack_nodered_tar', 'path': '/var/lib/infratak-backups/x/other.tar'}),
        ('Policy blocks stack_pg_restore outside the backup tree',
         {'op': 'stack_pg_restore', 'container': 'authentik-postgresql-1',
          'path': '/opt/tak/snapshots/x/cot.pgdump'}),
        ('Policy blocks stack_pg_dump of an unlisted container',
         {'op': 'stack_pg_dump', 'container': 'evil',
          'path': '/var/lib/infratak-backups/x/evil.pgdump'}),
        ('Policy blocks write to /root/.ssh',
         {'op': 'write', 'path': '/root/.ssh/authorized_keys'}),
        ('Policy blocks non-patch openssl.cnf write',
         {'op': 'write', 'path': '/etc/ssl/openssl.cnf',
          'content_b64': base64.b64encode(b'engines=/tmp/evil.so\n').decode()}),
        ('Policy blocks pgminer_scan of an unlisted container',
         {'op': 'pgminer_scan', 'container': 'evil'}),
    ):
        try:
            r = client_send({'op': 'check', 'req': req})
            check(name, r.get('ok') and r.get('verdict') == 'DENY', str(r))
        except Exception as e:
            check(name, False, str(e))

    return _print_selftest(results)


def _print_selftest(results):
    allok = all(ok for _, ok, _ in results)
    for name, ok, detail in results:
        line = f"  [{'PASS' if ok else 'FAIL'}] {name}"
        if not ok and detail:
            line += f"   -- {detail}"
        print(line)
    print('SELFTEST', 'PASS' if allok else 'FAIL')
    return 0 if allok else 1


def cli_tak_tree(args):
    """`takwerx_broker.py tak-tree -- <argv...>` (ops #2545). A console that runs as
    root has no daemon to send its chown, chmod and tee to (and, from ops #2605, its
    cp, mv, rm, mkdir, rmdir and install), so _sudo_wrap runs those through this command. It takes the same step as the daemon's `exec` op: a name
    below TAK_TREE_ROOT is never resolved through a symbolic link, and a link there
    is refused (exit 126, the `exec` exit for a DENIED). Any other argv runs as it is.
    Root only: it runs the command with this process's own rights."""
    if args and args[0] == '--':
        args = args[1:]
    if not args:
        sys.stderr.write('takwerx_broker tak-tree: no command\n')
        return 2
    if os.geteuid() != 0:
        sys.stderr.write('tak-tree must run as root\n')
        return 2
    stdin_data = None
    tool = os.path.basename(str(args[0]))
    # sed reads its script from stdin with `-f /dev/stdin` (ops #2610)
    if tool == 'tee' or (tool == 'sed' and any(
            str(a) in ('-', '/dev/stdin') or str(a).endswith('=/dev/stdin')
            for a in args[1:])):
        stdin_data = b''
        try:
            if sys.stdin is not None and not sys.stdin.isatty():
                stdin_data = sys.stdin.buffer.read()
        except Exception:
            stdin_data = b''
    try:
        cwd = os.getcwd()
    except OSError:
        cwd = '/'
    try:
        resp = _tak_tree_exec(args, cwd, stdin_data, None, None)
    except Denied as d:
        sys.stderr.write(f'takwerx_broker: DENIED: {d}\n')
        return 126
    if resp is None:
        try:
            return subprocess.run(args, input=stdin_data).returncode
        except FileNotFoundError:
            sys.stderr.write(f'takwerx_broker tak-tree: {args[0]}: command not found\n')
            return 127
    for stream, key in ((sys.stdout, 'stdout_b64'), (sys.stderr, 'stderr_b64')):
        data = base64.b64decode(resp.get(key) or '')
        if data:
            stream.buffer.write(data)
            stream.flush()
    return int(resp.get('returncode', 1))


def main(argv):
    if not argv:
        sys.stderr.write('usage: takwerx_broker.py {serve|exec -- <cmd>|tak-tree -- <cmd>|ping|selftest}\n')
        return 2
    cmd = argv[0]
    if cmd == 'serve':
        return serve()
    if cmd == 'exec':
        return cli_exec(argv[1:])
    if cmd == 'tak-tree':
        return cli_tak_tree(argv[1:])
    if cmd == 'ping':
        try:
            r = client_send({'op': 'ping'})
            print(json.dumps(r))
            return 0 if r.get('ok') else 1
        except Exception as e:
            sys.stderr.write(f'ping failed: {e}\n')
            return 1
    if cmd == 'selftest':
        return cli_selftest()
    if cmd == 'nosuid':
        # ops #645 W2.5: run by infratak-nosuid.service at boot (root)
        if os.geteuid() != 0:
            sys.stderr.write('nosuid must run as root\n')
            return 2
        ok, lines = _apply_nosuid_mounts()
        for ln in lines:
            print(ln)
        return 0 if ok else 1
    if cmd == 'update' and len(argv) == 2:
        # ops #645 W1: ask the broker to install a verified commit (console converge)
        try:
            r = client_send({'op': 'broker_update', 'commit': argv[1]}, timeout=1200)
            print(json.dumps(r))
            return 0 if r.get('ok') else 1
        except Exception as e:
            sys.stderr.write(f'update failed: {e}\n')
            return 1
    sys.stderr.write(f'unknown command: {cmd}\n')
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
