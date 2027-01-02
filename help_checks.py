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
"""infra-TAK — Help "Ask" box checks (v10.6.0, S2, ops #2557).

A check answers one yes/no question about THIS box ("is a module down?") with a status
(ok | problem | unknown) and a few evidence lines. Rules, all enforced by tests:

* READ ONLY. A check never installs, restarts, clears or repairs anything.
* Imports nothing from app.py. Everything it needs arrives in the `ctx` dict (app.py builds
  it), so this file can be tested on its own and a half-finished update cannot break it.
* The ONE optional input is validated here with a strict pattern and is never put in a shell
  string. A bad input is rejected before any check code runs.
* Evidence lines never name another user, never hold a secret, and go through ctx['redact']
  before they leave.
* A fact the box cannot give is `unknown`, never a guess.

ctx keys (every one is optional; a missing one makes the check `unknown`):
    redact(text) -> text        run(argv, timeout) -> text      tail(path, nbytes) -> [lines]|None
    modules() -> {id: {...}}    disk(path) -> (total, used)     tls_enddates() -> [(label, enddate_text)]
    latest_version() -> str|None   version -> str   bootstrap_user -> str   now() -> float
"""

import calendar
import ipaddress
import re
import time

_USERNAME_RE = re.compile(r'^[A-Za-z0-9._@-]{1,64}$')
DISK_FULL_PCT = 90        # fleet constant, not a per-box setting
CERT_WARN_DAYS = 14       # fleet constant
LDAP_WINDOW_S = 3600

REGISTRY = {}


def check(check_id, title, input_kind=None, input_label=None):
    """Register fn(ctx, value) -> (status, [evidence lines]) under check_id."""
    def deco(fn):
        REGISTRY[check_id] = {'id': check_id, 'title': title, 'input': input_kind,
                              'input_label': input_label, 'fn': fn}
        return fn
    return deco


def validate_input(kind, raw):
    """(ok, clean_value_or_error). `kind` None means the check takes no input."""
    if kind is None:
        return (raw in (None, ''), None if raw in (None, '') else 'this check takes no input')
    if raw is None or raw == '':
        return True, ''
    if not isinstance(raw, str) or len(raw) > 64:
        return False, 'input is too long'
    if kind == 'username':
        if not _USERNAME_RE.match(raw):
            return False, 'use letters, digits and . _ @ - only (64 characters at most)'
        return True, raw
    if kind == 'ip':
        try:
            return True, str(ipaddress.ip_address(raw))
        except ValueError:
            return False, 'enter one IP address, for example 203.0.113.7'
    return False, 'unknown input kind'


def list_checks():
    return [{'id': c['id'], 'title': c['title'], 'input': c['input'], 'input_label': c['input_label']}
            for c in REGISTRY.values()]


def run_check(check_id, raw_input, ctx):
    """Run one registered check. Returns {ok, id, status, evidence} or {ok: False, error}.
    Never raises: a check that fails reports `unknown`."""
    c = REGISTRY.get(check_id)
    if c is None:
        return {'ok': False, 'error': 'unknown check'}
    good, val = validate_input(c['input'], raw_input)
    if not good:
        return {'ok': False, 'error': val}
    try:
        status, evidence = c['fn'](ctx, val)
        if status not in ('ok', 'problem', 'unknown'):
            status, evidence = 'unknown', ['the check gave no usable answer']
    except Exception as e:
        status, evidence = 'unknown', [f'the check could not run ({type(e).__name__})']
    red = ctx.get('redact') or (lambda t: t)
    lines = [red(str(l))[:240] for l in (evidence or [])][:20]
    return {'ok': True, 'id': check_id, 'status': status, 'evidence': lines}


# ── the starter checks ────────────────────────────────────────────────────────

@check('cloudtak-admin-user', 'CloudTAK admin user', 'username', 'Which user name did you sign in to CloudTAK with?')
def _cloudtak_admin_user(ctx, value):
    boot = (ctx.get('bootstrap_user') or '').strip()
    if not boot:
        return 'unknown', ['this console does not know which account is the CloudTAK admin']
    if not value:
        return 'unknown', ['type the user name you signed in with, then run the check again']
    # Only says whether the typed name is the admin account. The admin name itself and every
    # other user are never shown.
    if value.lower() == boot.lower():
        return 'ok', ['the name you typed is the CloudTAK admin account on this box']
    return 'problem', ['the name you typed is not the CloudTAK admin account on this box',
                       'only the admin account sees the Admin section']


@check('f2b-banned', 'Blocked by fail2ban', 'ip', 'Which IP address are you connecting from? (optional)')
def _f2b_banned(ctx, value):
    run = ctx.get('run')
    if not run:
        return 'unknown', ['this box cannot read fail2ban']
    jails_raw = run(['fail2ban-client', 'status'], 10)
    if 'Jail list' not in (jails_raw or ''):
        return 'unknown', ['fail2ban is not installed or not readable on this box']
    jails = [j.strip() for j in re.findall(r'Jail list:\s*(.*)', jails_raw)[0].split(',') if j.strip()]
    banned = set()
    for j in jails:
        if not re.match(r'^[A-Za-z0-9_.-]{1,64}$', j):
            continue
        js = run(['fail2ban-client', 'status', j], 10) or ''
        for m in re.findall(r'Banned IP list:\s*(.*)', js):
            banned.update(m.split())
    if value:
        if value in banned:
            return 'problem', ['that IP address is blocked by fail2ban right now']
        return 'ok', ['that IP address is not blocked right now']
    # No IP typed: a count only. The list of blocked addresses is not shown.
    if banned:
        return 'problem', [f'{len(banned)} IP address(es) are blocked right now',
                           'type your IP address to see if yours is one of them']
    return 'ok', ['no IP address is blocked right now']


@check('cert-expiry', 'Certificate expiry')
def _cert_expiry(ctx, value):
    fn = ctx.get('tls_enddates')
    if not fn:
        return 'unknown', ['this box cannot read its certificates']
    now = (ctx.get('now') or time.time)()
    lines, worst = [], 'ok'
    for label, enddate in fn() or []:
        m = re.search(r'notAfter=(\w{3}\s+\d{1,2}\s+\d\d:\d\d:\d\d\s+\d{4}\s+GMT)', enddate or '')   # openssl pads the day: 'Jan  1'
        if not m:
            lines.append(f'{label}: no certificate')
            continue
        try:
            end = calendar.timegm(time.strptime(m.group(1), '%b %d %H:%M:%S %Y %Z'))
        except ValueError:
            lines.append(f'{label}: date not readable')
            continue
        days = int((end - now) // 86400)
        lines.append(f'{label}: {days} day(s) left' if days >= 0 else f'{label}: EXPIRED {-days} day(s) ago')
        if days < 0 or days < CERT_WARN_DAYS:
            worst = 'problem'
    if not lines:
        return 'unknown', ['no certificate was found']
    return worst, lines


@check('module-down', 'Modules that are not running')
def _module_down(ctx, value):
    fn = ctx.get('modules')
    if not fn:
        return 'unknown', ['this box cannot list its modules']
    mods = fn() or {}
    down = sorted(str((m or {}).get('name') or k) for k, m in mods.items()
                  if (m or {}).get('installed') and not (m or {}).get('running'))
    if down:
        return 'problem', [f'not running: {", ".join(down)}']
    return 'ok', ['every installed module is running']


@check('ldap-49-recent', 'Recent LDAP sign-in failures')
def _ldap_49(ctx, value):
    run = ctx.get('run')
    if not run:
        return 'unknown', ['this box cannot read the LDAP log']
    out = run(['docker', 'logs', 'authentik-ldap-1', '--since', '1h', '--tail', '5000'], 30) or ''
    if not out or 'No such container' in out or 'Error response' in out:
        return 'unknown', ['the LDAP container is not available on this box']
    n = sum(1 for l in out.splitlines() if re.search(r'invalid cred|result.{0,4}\b49\b|"bindResult":\s*49', l, re.I))
    if n:
        return 'problem', [f'{n} failed LDAP sign-in(s) in the last hour']
    return 'ok', ['no failed LDAP sign-in in the last hour']


@check('guarddog-red', 'Guard Dog alerts')
def _guarddog_red(ctx, value):
    tail = ctx.get('tail')
    if not tail:
        return 'unknown', ['this box cannot read the Guard Dog log']
    lines = tail('/var/log/takguard/restarts.log', 512 * 1024)
    if lines is None:
        return 'unknown', ['Guard Dog is not deployed, or its log is not readable']
    cutoff = (ctx.get('now') or time.time)() - 3600
    n = 0
    for l in lines:
        m = re.match(r'^\[?(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})', l)
        if not m:
            continue
        try:
            ts = time.mktime(time.strptime(m.group(1).replace('T', ' '), '%Y-%m-%d %H:%M:%S'))
        except ValueError:
            continue
        if ts >= cutoff and re.search(r'restart|alert|fail|unhealthy|down', l, re.I) \
                and 'fail2ban: Banned' not in l:
            n += 1
    if n:
        return 'problem', [f'{n} Guard Dog restart or alert line(s) in the last hour']
    return 'ok', ['no Guard Dog restart or alert in the last hour']


@check('disk-full', 'Disk space')
def _disk_full(ctx, value):
    fn = ctx.get('disk')
    if not fn:
        return 'unknown', ['this box cannot read disk space']
    lines, worst = [], 'ok'
    for path in ('/', '/var/lib/docker'):
        try:
            total, used = fn(path)
        except OSError:
            continue
        if not total:
            continue
        pct = int(used * 100 / total)
        lines.append(f'{path}: {pct}% used')
        if pct >= DISK_FULL_PCT:
            worst = 'problem'
    if not lines:
        return 'unknown', ['no disk could be read']
    return worst, lines


def _ver_tuple(v):
    parts = re.findall(r'\d+', (v or '').split('-')[0].lstrip('v'))
    return tuple(int(p) for p in parts[:4]) if parts else None


@check('version-behind', 'Console version')
def _version_behind(ctx, value):
    cur, latest = ctx.get('version'), (ctx.get('latest_version') or (lambda: None))()
    a, b = _ver_tuple(cur), _ver_tuple(latest)
    if not a or not b:
        return 'unknown', [f'this console is v{cur}; the newest release could not be read']
    if a < b:
        return 'problem', [f'this console is v{cur}; the newest release is {latest}']
    return 'ok', [f'this console is v{cur}, the newest release']
