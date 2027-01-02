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
"""Wazuh server (SIEM, phase 2a): the Wazuh manager, indexer and dashboard as three containers
on this server. ops #1421; Security design review ops #1422 (G1 to G6, Q1 to Q6).

What this file decides, and what it does not:
  * The BROKER is the lock (`wazuh_server` op in broker/takwerx_broker.py): fixed actions, one
    compose template, pinned image digests, own certificates and passwords. This file never sends
    a path, a command, an image name that is not on the broker's list, or config text.
  * This file validates the few operator fields (server name, allowed addresses), runs the
    long steps as one background job with a plain log, and shows what the broker reports.
  * Only "this server" is offered in 2a. "Another server" is shown, with the reason it is not
    available yet, so the choice is visible and nobody installs a 8 GB stack on a box that is short.
  * The vulnerability scan is OFF (lead decision, ops #1421, Wed Dec 2, 1:10 AM PT): its database
    is 11 GB and is unpacked again at every manager start. It comes back later as its own step.
  * The dashboard listens on 127.0.0.1 only. The way in is step 2a-ii: a Caddy host that sends every
    request through Authentik (an application for the admin group only, policy mode "all") and then
    to the dashboard on loopback over TLS. Caddy checks the dashboard's certificate against our own
    root CA (the public half, read through the broker) and the name `wazuh.dashboard`; it never skips
    the check (Security G4). The dashboard keeps its own login behind that.
Module files import nothing from app.py; every seam arrives through `ctx`.
"""

import base64
import ipaddress
import json
import os
import re
import threading
import time

from . import register_module, job_log, job_start, job_state
from . import wazuh as _agent
from . import wazuh_alerts as _alerts
from . import wazuh_mail as _mail

KEY = 'wazuh_server'
SETTINGS_KEY = 'wazuh_server'
PIN_VERSION = '4.14.12'
REVISION = 3                 # bumped when the broker's template changes; Update re-applies it
#   1 = first 2a build; 2 = Security W2 to W6 and W5 changed the compose file (capabilities, label) and
#   the manager config (update_check no). A box installed at 1 is offered Update and gets both.
#   3 = the raw PREROUTING guard matches new connections only (--tcp-flags SYN,RST,ACK SYN); Update swaps the old jump.
IMAGES = ('indexer', 'manager', 'dashboard')     # the broker owns the digests; these are its names
HOME = '/opt/infratak-wazuh'

# 2a-ii: the way in. The service-domain key is `wazuh` (setting `wazuh_domain`, default wazuh.<fqdn>).
DOMAIN_KEY = 'wazuh'
APP_SLUG = 'wazuh'
PROVIDER_NAME = 'Wazuh Proxy'
DASHBOARD_PORT = 5601                       # the broker's compose file publishes it on 127.0.0.1 only
DASHBOARD_TLS_NAME = 'wazuh.dashboard'      # the one name in the dashboard certificate
CA_FILE = '/etc/caddy/wazuh-dashboard-ca.pem'   # public certificate; Caddy reads it as the `caddy` user

# The same numbers as the broker (WSRV_MIN_RAM_MB, WSRV_MIN_DISK_GB). A test keeps them equal.
MIN_RAM_MB = 8192
MIN_DISK_GB = 30
CONFIRM_PURGE = 'delete wazuh data'
MAX_ALLOW = 64
AGENT_DEFAULT_SOURCES = ('ssh_auth', 'fail2ban', 'broker_audit')    # none of them holds callsigns

DISK_NOTE = ('The Wazuh server needs 30 GB of free disk to install. Its data store stops writing new '
             'alerts when only 10 GB is free, so that is the room it needs to work in.')
SCOPE_NOTE = ('The Wazuh server stores and shows alerts from the servers you connect to it. In this step it '
              'runs on this server, next to TAK Server. Its dashboard is not open to the network: it opens '
              'only on its own web address, behind the Authentik sign-in for administrators. The scan for known software '
              'vulnerabilities is off for now (it needs about 12 GB more disk).')
OTHER_SERVER_NOTE = ('Installing on another server is not available yet. If this server is short of memory or disk, '
                     'do not install here.')

_DER_B64_RE = re.compile(r'^[A-Za-z0-9+/]{100,3000}={0,2}$')

_BUSY = threading.Lock()
_CACHE = {'at': 0.0, 'val': None}
_CACHE_SECONDS = 20


# ── pure helpers ─────────────────────────────────────────────────────────────────

def valid_address(v):
    """A plain dotted IPv4 address, written the way the broker writes it. Same rule as the broker's."""
    if not isinstance(v, str) or not re.fullmatch(r'\d{1,3}(\.\d{1,3}){3}', v):
        return False
    try:
        a = ipaddress.IPv4Address(v)
    except ValueError:
        return False
    return not (a.is_unspecified or a.is_multicast or a.is_reserved or a.is_link_local) and str(a) == v


def parse_addresses(raw, allow_empty=True):
    """(list, error). Accepts a list or text separated by commas, spaces or new lines."""
    if raw is None or raw == '':
        items = []
    elif isinstance(raw, str):
        items = [x for x in re.split(r'[\s,;]+', raw.strip()) if x]
    elif isinstance(raw, list) and all(isinstance(x, str) for x in raw):
        items = [x.strip() for x in raw if x.strip()]
    else:
        return None, 'Enter IPv4 addresses, one per line.'
    if len(items) > MAX_ALLOW:
        return None, f'At most {MAX_ALLOW} addresses.'
    for x in items:
        if not valid_address(x):
            return None, f'"{x[:40]}" is not a usable IPv4 address.'
    if len(set(items)) != len(items):
        return None, 'An address is listed twice.'
    if not items and not allow_empty:
        return None, 'Enter at least one IPv4 address.'
    return items, ''


def default_server(ctx):
    """The name or address the agents will use to reach this server: the console's own FQDN or IP."""
    s = ctx['load_settings']() or {}
    for k in ('fqdn', 'server_ip'):
        v = (s.get(k) or '').strip()
        if v and _agent.valid_server(v):
            return v
    return ''


def deploy_validate(data):
    """(params, error). Everything the page sends is checked here and again by the broker."""
    d = data or {}
    where = d.get('where', 'same')
    if where != 'same':
        return None, OTHER_SERVER_NOTE
    server = (d.get('server') or '').strip()
    if not _agent.valid_server(server):
        return None, 'Enter the name or address other servers will use to reach this Wazuh server.'
    allow, why = parse_addresses(d.get('allow'))
    if why:
        return None, why
    connect = d.get('connect_agent', True)
    if not isinstance(connect, bool):
        return None, 'Connect agent must be yes or no.'
    return {'where': 'same', 'server': server, 'allow': allow, 'connect_agent': connect}, ''


def parse_alerts(lines, limit=100):
    """Rows for the page from alerts.json lines. Newest first. Only fields we choose; never `full_log`
    (it holds callsigns and client addresses; Security G1)."""
    rows = []
    for ln in reversed(lines or []):
        try:
            j = json.loads(ln)
        except (ValueError, TypeError, RecursionError):       # a deeply nested line is skipped, never fatal
            continue
        if not isinstance(j, dict):
            continue
        rule, agent = j.get('rule') or {}, j.get('agent') or {}
        if not isinstance(rule, dict) or not isinstance(agent, dict):
            continue
        try:
            level = int(rule.get('level', 0))
        except (TypeError, ValueError, OverflowError):
            level = 0
        level = max(0, min(level, 15))
        raw_groups = rule.get('groups')
        groups = []
        if isinstance(raw_groups, list):
            for g in raw_groups[:_alerts.MAX_GROUPS]:
                g = _alerts.clean(g, 40) if isinstance(g, str) else ''
                if g:
                    groups.append(g)
        rid = _alerts.clean(rule.get('id', ''), 12)
        text = _alerts.clean(rule.get('description', ''), 200)
        plain = _alerts.explain(rid, level, text, groups)
        rows.append({'id': _alerts.clean(j.get('id', ''), 40), 'time': _alerts.clean(j.get('timestamp', ''), 40),
                     'level': level,
                     'rule': rid, 'text': text, 'agent': _alerts.clean(agent.get('name', ''), 64),
                     'groups': groups, 'kind': plain['kind'], 'title': plain['title'], 'what': plain['what'],
                     'why': plain['why'], 'todo': plain['todo'], 'priority': plain['priority'],
                     'priority_name': _alerts.PRIORITY_NAMES[plain['priority']], 'source': plain['source']})
        if len(rows) >= limit:
            break
    return rows


def _kind(e):
    return e.__class__.__name__


# ── email for severe alerts (step 2d-b) ──────────────────────────────────────────

MAIL_FIRST_DELAY_S = 180      # let the box settle after a start
MAIL_EVERY_S = 300            # fleet constant: one look at the alerts every 5 minutes
MAIL_STATE_FILE = 'wazuh_mail_state.json'
_MAIL_THREAD = {'started': False}
_MAIL_MEM = {}     # state by path, kept in memory too: a full disk must not turn one mail into a mail every sweep


def _mail_state_path(ctx):
    return os.path.join(ctx['CONFIG_DIR'], MAIL_STATE_FILE)


def _mail_state_read(ctx):
    try:
        with open(_mail_state_path(ctx)) as f:
            st = _mail.load_state(json.load(f))
    except (OSError, ValueError, RecursionError):
        st = _mail.new_state()
    mem = _MAIL_MEM.get(_mail_state_path(ctx))
    if mem and mem['init'] and (not st['init'] or mem['last_mail'] > st['last_mail']):
        return _mail.load_state(mem)
    return st


def _mail_state_write(ctx, state):
    """Atomic, mode 600. Returns False when the file could not be written; the state stays in memory."""
    import tempfile
    _MAIL_MEM[_mail_state_path(ctx)] = _mail.load_state(state)
    d = ctx['CONFIG_DIR']
    tmp = None
    try:
        os.makedirs(d, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=d, prefix='.wazuh-mail-', suffix='.tmp')
        with os.fdopen(fd, 'w') as f:
            json.dump(state, f)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, _mail_state_path(ctx))
        return True
    except OSError:
        if tmp:
            try:
                os.unlink(tmp)
            except OSError:
                pass
        return False


def _mail_state_delete(ctx):
    _MAIL_MEM.pop(_mail_state_path(ctx), None)
    try:
        os.unlink(_mail_state_path(ctx))
    except OSError:
        pass


_SWEEP_NOTED = {'dropped': 0, 'read_failed': False}     # so a repeating condition is written to the journal once


def mail_sweep(ctx, now=None, today=None):
    """One look at the alerts; mail the severe new ones. Returns a short word (tests and the journal use it).
    Never raises. Nothing is sent unless a server is installed and the Guard Dog address is set."""
    try:
        if not _saved(ctx):
            return 'not-installed'
        now = time.time() if now is None else now
        today = today or time.strftime('%Y-%m-%d', time.gmtime(now))
        r = op(ctx, {'action': 'read_alerts'}, 60)
        if not r.get('ok'):
            if not _SWEEP_NOTED['read_failed']:
                print('[wazuh_server] severe-alert mail: the alerts could not be read', flush=True)
            _SWEEP_NOTED['read_failed'] = True
            return 'read-failed'
        _SWEEP_NOTED['read_failed'] = False
        rows = parse_alerts(r.get('lines'), limit=200)
        try:
            dropped = max(0, int(r.get('dropped') or 0))
        except (TypeError, ValueError, OverflowError):
            dropped = 0
        if dropped != _SWEEP_NOTED['dropped']:
            _SWEEP_NOTED['dropped'] = dropped
            if dropped:
                print(f'[wazuh_server] severe-alert mail: {dropped} alert line(s) were too long to read', flush=True)

        def save(state):
            # an uninstall that began during this sweep must not get its state file back (Security, item 7)
            if not _saved(ctx):
                return False
            return _mail_state_write(ctx, state)

        prev = _mail_state_read(ctx)
        cut = r.get('truncated') is True        # the broker cut the file short (byte limit or line limit)
        gap = _mail.missed(prev, rows, cut)
        action, fresh, st = _mail.decide(prev, rows, now, today, cut)
        if action == 'init':
            if not save(st):
                print('[wazuh_server] severe-alert mail: the state file could not be saved', flush=True)
            return action
        if action == 'nothing':
            if st != prev:
                save(st)
            return action
        if action == 'wait':
            return action
        if action == 'day-cap':
            return action
        ident = default_server(ctx) or (_saved(ctx).get('server') or '')
        if action == 'cap-notice':
            subj, text, key = _mail.cap_subject(ident), _mail.cap_body(ident), 'cap-notice'
        else:
            notes = ([_mail.NOTE_GAP] if gap else []) + ([_mail.NOTE_DROPPED] if dropped else []) \
                + ([_mail.NOTE_RESERVE] if st['day_count'] >= _mail.PER_DAY else [])
            subj, text, key = _mail.subject(len(fresh), ident), _mail.body(fresh, ident, notes), _mail.set_key(fresh, gap)
            if gap:
                print('[wazuh_server] severe-alert mail: alerts may have been missed (the view moved on)', flush=True)
        repeat = prev.get('held_key') == key
        try:
            # a set Guard Dog already holds is asked about again without a new hold record
            res = ctx['_wazuh_alert_mail'](subj, text, repeat=True) if repeat else ctx['_wazuh_alert_mail'](subj, text)
        except Exception as e:      # noqa: BLE001 — not marked as sent: the next sweep tries again
            print(f'[wazuh_server] severe-alert mail failed: {_kind(e)}', flush=True)
            return 'send-failed'
        if res == 'no-recipient':
            print('[wazuh_server] severe-alert mail not sent: no Guard Dog alert address is set', flush=True)
            return 'no-recipient'
        if res != 'sent':
            if not repeat:
                st['held_key'] = key           # paused or in a quiet window: Guard Dog's own rule
                save(st)
            return 'held'
        if action == 'cap-notice':
            if not save(_mail.after_cap_notice(st, now, today)):
                print('[wazuh_server] daily-limit mail sent but the state file could not be saved', flush=True)
            _audit(ctx, 'wazuh_server_alert_mail', 'daily-limit notice')
            print('[wazuh_server] severe-alert mail: the daily limit was reached; one notice sent', flush=True)
            return 'cap-notice'
        if not save(_mail.after_send(st, rows, fresh, now, today)):
            print('[wazuh_server] severe-alert mail sent but the state file could not be saved', flush=True)
        _audit(ctx, 'wazuh_server_alert_mail', f'alerts={len(fresh)}')
        print(f'[wazuh_server] severe-alert mail sent ({len(fresh)} alerts)', flush=True)
        return 'sent'
    except Exception as e:      # noqa: BLE001 — a bad sweep must never stop the thread
        print(f'[wazuh_server] severe-alert sweep failed: {_kind(e)}', flush=True)
        return 'error'


def _mail_loop(ctx):
    time.sleep(MAIL_FIRST_DELAY_S)
    while True:
        mail_sweep(ctx)
        time.sleep(MAIL_EVERY_S)


def start_mail_sweep(ctx):
    """One daemon thread (the console runs one gunicorn worker). Only when the console gave us the send seam."""
    if _MAIL_THREAD['started'] or not callable((ctx or {}).get('_wazuh_alert_mail')):
        return False
    _MAIL_THREAD['started'] = True
    threading.Thread(target=_mail_loop, args=(ctx,), daemon=True, name='wazuh-alert-mail').start()
    return True


# ── broker, on-box facts ─────────────────────────────────────────────────────────

def op(ctx, req, timeout=900):
    """One call to the broker op. Never raises; always a dict with `ok`."""
    try:
        r = ctx['_wazuh_server_op'](dict(req, op='wazuh_server'), timeout)
    except Exception as e:      # noqa: BLE001 — the page shows the reason, the journal keeps the type
        print(f'[wazuh_server] broker call failed: {_kind(e)}', flush=True)
        return {'ok': False, 'error': f'The broker could not be reached ({_kind(e)}).'}
    return r if isinstance(r, dict) else {'ok': False, 'error': 'The broker gave no answer.'}


def _audit(ctx, event, detail=''):
    try:
        ctx['audit'](event, detail)
    except Exception:    # noqa: BLE001 — audit must never break the action
        pass


def _need_ok(r, what):
    if not r.get('ok'):
        raise RuntimeError(f"{what}: {r.get('error') or 'refused'}")
    return r


def _saved(ctx):
    return (ctx['load_settings']() or {}).get(SETTINGS_KEY) or {}


def _save(ctx, value):
    s = ctx['load_settings']()
    if value is None:
        s.pop(SETTINGS_KEY, None)
    else:
        s[SETTINGS_KEY] = value
    ctx['save_settings'](s)
    _CACHE['at'] = 0.0


# ── the way in: Authentik, then Caddy (2a-ii, Security G4 and Q3) ────────────────

def valid_ca_der(v):
    """True for one base64 DER certificate, the shape the broker's `dashboard_ca` answer has."""
    if not isinstance(v, str) or not _DER_B64_RE.match(v) or len(v) % 4:
        return False
    try:
        raw = base64.b64decode(v, validate=True)
    except (ValueError, TypeError):
        return False
    return raw[:1] == b'\x30' and 64 <= len(raw) <= 2300     # a DER SEQUENCE of a sane size


def ca_pem(der_b64):
    """The PEM text for the file Caddy reads. Empty when the input is not a valid certificate."""
    if not valid_ca_der(der_b64):
        return ''
    return ('-----BEGIN CERTIFICATE-----\n'
            + ''.join(der_b64[i:i + 64] + '\n' for i in range(0, len(der_b64), 64))
            + '-----END CERTIFICATE-----\n')


def published(settings):
    """True when the Wazuh server is installed, its Authentik application is verified admin-only, and the
    dashboard's CA is on record. Only then does the Caddyfile get a host for it (it fails closed)."""
    cfg = (settings or {}).get(SETTINGS_KEY) or {}
    return bool(cfg.get('published')) and valid_ca_der(cfg.get('dashboard_ca'))


def append_caddy_vhost(lines, host, authentik, ak_up, strip_header, emit_rescue, root_url, forward_auth_lines=(),
                       ca_file=CA_FILE):
    """Append the dashboard's Caddy site block to `lines` (Security G4).

    Every request goes through Authentik forward_auth (the console's one writer builds those lines and
    hands them in). The upstream is the dashboard on loopback over TLS: Caddy checks the certificate
    against our CA file and the name `wazuh.dashboard`, and never skips the check. Without Authentik,
    without the forward_auth lines or without the CA file the host answers 503: the dashboard is never
    published bare (Security LOW 2)."""
    lines.append("# Wazuh server dashboard (ops #1421, 2a-ii)")
    lines.append(f"{host} {{")
    forward_auth_lines = list(forward_auth_lines or ())
    if authentik and ca_file and forward_auth_lines:
        lines.append("    route {")
        lines.append(f"        {strip_header}")
        emit_rescue(root_url)
        lines.append(f"        reverse_proxy /outpost.goauthentik.io/* {ak_up}")
        lines.extend(forward_auth_lines)
        lines.append(f"        reverse_proxy https://127.0.0.1:{DASHBOARD_PORT} {{")
        lines.append("            transport http {")
        lines.append(f"                tls_trusted_ca_certs {ca_file}")
        lines.append(f"                tls_server_name {DASHBOARD_TLS_NAME}")
        lines.append("            }")
        lines.append("        }")
        lines.append("    }")
    else:
        lines.append('    respond "The Wazuh dashboard needs Authentik in front of it." 503')
    lines.append("}")
    lines.append("")


def _dashboard_host(ctx):
    """The host name the dashboard answers on, or '' when it is not published. Never raises."""
    try:
        st = ctx['load_settings']() or {}
        return (ctx['_get_service_domain'](st, DOMAIN_KEY) or '').strip() if published(st) else ''
    except Exception:      # noqa: BLE001 — the status page must still load
        return ''


def _fetch_dashboard_ca(ctx):
    """The dashboard CA from the broker, or '' when it gives none we accept."""
    r = op(ctx, {'action': 'dashboard_ca'}, 60)
    v = r.get('der_b64') if r.get('ok') else ''
    return v if valid_ca_der(v) else ''


def _reassert_mfa(ctx, plog):
    """A new Authentik application on a Hardened box has no MFA binding until the console's sweep runs;
    a module install does not restart the console. Does nothing when Hardening is not applied."""
    sweep = (ctx or {}).get('_w1_reassert_app_mfa')
    if not sweep:
        return False
    try:
        return bool(sweep(plog))
    except Exception as e:      # noqa: BLE001
        plog(f'  Could not check the MFA requirement: {_kind(e)}')
        return False


def publish(ctx, plog):
    """Give the dashboard its way in. Order matters: the CA is recorded first, then the Authentik
    application is made and checked admin-only, and only then is `published` set and Caddy told.
    Returns True when the host is live. Never raises: the install is already done and the page says
    what is missing. When the host was live before and this run cannot confirm it (Update, Open the
    dashboard), the old host is taken out of Caddy too, so "stays closed" is true."""
    was_live = published(_settings_or_empty(ctx))
    ok = False
    try:
        ok = _publish_steps(ctx, plog)
    except Exception as e:      # noqa: BLE001
        plog(f'The way in to the dashboard failed: {_kind(e)}. The dashboard stays closed.')
    if not ok and was_live:
        _close_host(ctx, plog)
    return ok


def _settings_or_empty(ctx):
    try:
        return ctx['load_settings']() or {}
    except Exception:      # noqa: BLE001
        return {}


def _close_host(ctx, plog):
    """Take a host that was live out of the running Caddy config."""
    try:
        cfg = dict(_saved(ctx))
        cfg['published'] = False
        _save(ctx, cfg)
        ctx['generate_caddyfile'](ctx['load_settings']() or {})
        if ctx['_caddy_reload'](plog):
            plog('The dashboard address was open before and is now closed. Press Open the dashboard to try again.')
            return
    except Exception as e:      # noqa: BLE001
        plog(f'Closing the dashboard address failed: {_kind(e)}.')
    plog('The old dashboard address may still answer until Caddy reloads.')


def _publish_steps(ctx, plog):
    ca = _fetch_dashboard_ca(ctx)
    cfg = dict(_saved(ctx))
    if not ca:
        cfg['published'] = False
        _save(ctx, cfg)
        plog('The dashboard certificate could not be read, so the dashboard stays closed.')
        return False
    cfg['dashboard_ca'] = ca
    cfg['published'] = False
    _save(ctx, cfg)
    s = ctx['load_settings']() or {}
    fqdn = (s.get('fqdn') or '').strip()
    token = (ctx['_get_authentik_env_value'](s, 'AUTHENTIK_TOKEN')
             or ctx['_get_authentik_env_value'](s, 'AUTHENTIK_BOOTSTRAP_TOKEN'))
    if not (fqdn and token):
        plog('Authentik is not set up on this server, so the dashboard stays closed (no host is published).')
        return False
    plog('Making the Authentik application (administrators only) …')
    if not ctx['_ensure_authentik_wazuh_app'](fqdn, token, plog=plog, settings=s):
        plog('The Authentik application is not confirmed admin-only, so the dashboard stays closed.')
        return False
    _reassert_mfa(ctx, plog)       # before the host exists, so it never answers without the MFA binding (Security LOW 1)
    cfg['published'] = True
    _save(ctx, cfg)
    s = ctx['load_settings']() or {}
    ctx['generate_caddyfile'](s)
    if ctx['_caddy_reload'](plog):
        plog('✓ Caddy reloaded')
    host = (ctx['_get_service_domain'](s, DOMAIN_KEY) or '').strip()
    plog(f'✓ Dashboard: https://{host}/ (Authentik administrators only)')
    return True


def unpublish(ctx, steps):
    """Take the host and the Authentik application away. Each step is logged with its true result and
    none stops the next: an uninstall must finish when Authentik is down (Security LOW 3)."""
    by_hand = (f'Remove the "{APP_SLUG}" application in Authentik by hand.')
    s = {}
    try:
        s = ctx['load_settings']() or {}
        ctx['generate_caddyfile'](s)        # the settings record is gone, so no host is written
        if ctx['_caddy_reload']():
            steps.append('Caddy host removed')
        else:
            steps.append('The Caddy host could not be taken out of the running Caddy. '
                         'Reload Caddy from its page.')
    except Exception as e:      # noqa: BLE001
        steps.append(f'The Caddy host could not be removed ({_kind(e)}). Reload Caddy from its page.')
    try:
        if ctx['_deregister_authentik_proxy_app'](s, APP_SLUG, PROVIDER_NAME):
            steps.append('Authentik application removed')
        else:
            steps.append('The Authentik application could not be removed. ' + by_hand)
    except Exception as e:      # noqa: BLE001
        steps.append(f'The Authentik application could not be removed ({_kind(e)}). ' + by_hand)


def is_running(containers):
    return len(containers or {}) == len(IMAGES) and all(
        (v or {}).get('state') == 'running' for v in containers.values())


def get_version_info(ctx):
    """Shape the console's update sweep reads. Pinned: a newer Wazuh is never offered until Security
    and the T&E have passed it (Security Q5)."""
    s = _saved(ctx)
    have = (s.get('version'), s.get('revision'))
    installed = bool(s)
    return {'installed': installed, 'version': s.get('version', ''),
            'latest': f'{PIN_VERSION}.{REVISION}',
            'update_available': bool(installed and have != (PIN_VERSION, REVISION))}


def detect(ctx):
    """Tile state. The folder test is free; the container check is cached for 20 seconds so a page
    that lists modules never asks Docker twice in a row."""
    if not os.path.isdir(HOME):
        return {'installed': False, 'running': False}
    now = time.time()
    if _CACHE['val'] is not None and now - _CACHE['at'] < _CACHE_SECONDS:
        return _CACHE['val']
    r = op(ctx, {'action': 'status'}, 60)
    cont = r.get('containers') if r.get('ok') else None
    val = {'installed': bool(cont) or bool(_saved(ctx)), 'running': is_running(cont)}
    _CACHE.update({'at': now, 'val': val})
    return val


def status(ctx):
    """Everything the page shows."""
    r = op(ctx, {'action': 'status'}, 60)
    s = _saved(ctx)
    out = {'ok': bool(r.get('ok')), 'error': '' if r.get('ok') else r.get('error', ''),
           'installed': bool(r.get('installed')), 'data_kept': bool(r.get('data_kept')),
           'running': is_running(r.get('containers')), 'containers': r.get('containers') or {},
           'allow': r.get('allow') or [], 'enroll_open': bool(r.get('enroll_open')),
           'enroll_addresses': r.get('enroll_addresses') or [],
           'enroll_seconds_left': r.get('enroll_seconds_left', 0), 'guard': r.get('guard', ''),
           'sysctl_ok': r.get('sysctl_ok'), 'disk_free_gb': r.get('disk_free_gb'),
           'ram_free_mb': r.get('ram_free_mb'), 'problems': list(r.get('problems') or []),
           'images': r.get('images') or {},
           'server': s.get('server', ''), 'version': s.get('version', ''), 'pinned': PIN_VERSION,
           'dashboard_open': bool(_dashboard_host(ctx)), 'dashboard_host': _dashboard_host(ctx),
           'update_available': get_version_info(ctx)['update_available'],
           'min_ram_gb': MIN_RAM_MB // 1024, 'min_disk_gb': MIN_DISK_GB}
    if not out['installed']:
        p = op(ctx, {'action': 'preflight'}, 120)
        out['preflight'] = {'ok': bool(p.get('ok')), 'problems': list(p.get('problems') or
                                                                       ([p['error']] if p.get('error') else []))}
    ag = _agent.installed_info(ctx)[0]
    out['agent_installed'] = bool(ag)
    out['agent_connected'] = False
    if ag:
        try:
            out['agent_connected'] = bool(_agent.status(ctx).get('connected'))
        except Exception as e:      # noqa: BLE001
            print(f'[wazuh_server] agent status skipped: {_kind(e)}', flush=True)
    return out


# ── the agent on this server signs up by itself (nothing pasted) ──────────────────

def _own_address(ctx):
    s = ctx['load_settings']() or {}
    v = (s.get('server_ip') or '').strip()
    return v if valid_address(v) else '127.0.0.1'


def connect_agent(ctx, plog, repoint=False):
    """Open the enrollment window for this server's own address, give the agent the one-time password
    and the server's certificate, close the window again. The window is closed whatever happens.
    An agent that already sends to ANOTHER Wazuh server (the phase 1 agent page) is left alone unless
    `repoint` is true, which only the explicit button sets: an install must never move it silently."""
    s = _saved(ctx)
    server = s.get('server') or default_server(ctx)
    if not server:
        raise RuntimeError('No server name is saved. Install the Wazuh server first.')
    cur = (ctx['load_settings']() or {}).get(_agent.SETTINGS_KEY) or {}
    if not repoint and cur.get('server') and cur['server'] != server and _agent.installed_info(ctx)[0]:
        plog('The Wazuh agent on this server already sends to another Wazuh server. It was left as it is. '
             'Use "Connect the agent on this server" to move it here.')
        return False
    if job_state(_agent.KEY).get('running'):
        raise RuntimeError('The Wazuh agent page is running an action. Wait for it to finish.')
    err = None
    try:
        agent_set = (ctx['load_settings']() or {}).get(_agent.SETTINGS_KEY) or {}
        agent_name = agent_set.get('agent_name') or _agent.default_agent_name()
        plog('Opening the sign-up window for this server only …')
        # An old agent of this same server (same name) can still be in the manager after a remove
        # without purge. Wazuh refuses a new agent with that name, so the manager drops it first.
        r = _need_ok(op(ctx, {'action': 'enroll_open', 'addresses': [_own_address(ctx)],
                              'replace_agent': agent_name}, 400), 'Sign-up window')
        if r.get('old_agent') not in (None, 'none'):
            plog('✓ The old sign-up of this server (%s) was removed from the Wazuh server' % agent_name)
        pem, why = _agent.clean_pem(r.get('certificate'))
        if why:
            raise RuntimeError('The Wazuh server gave no usable certificate: ' + why)
        params = {'server': server, 'ca_pem': pem, 'ca_sha256': _agent.fingerprint(pem),
                  'password': r['password'],
                  'agent_name': agent_name,
                  'sources': agent_set.get('sources') if agent_set.get('server') else list(AGENT_DEFAULT_SOURCES)}
        installed = _agent.installed_info(ctx)[0]
        if not installed:
            problem = _agent.pin_problem(ctx)
            if problem:
                raise RuntimeError(problem)
            name = _agent.pkg_name(ctx['os_type'](), ctx['_host_arch']())
            plog(f'Wazuh agent {_agent.PIN_VERSION} for this server')
            path = _agent.download(ctx, name, plog)
            _need_ok(_agent.op(ctx, {'action': 'install', 'file': path}, 900), 'Agent install')
            plog('✓ Agent installed (checked file, no Wazuh package source added)')
        try:
            _agent._enroll(ctx, params, plog)
        finally:
            params.pop('password', None)
    except Exception as e:      # noqa: BLE001 — the window is closed below for every failure
        err = e
    finally:
        c = op(ctx, {'action': 'enroll_close'}, 400)
    if not c.get('ok'):
        plog('⚠ The sign-up window could not be closed: ' + (c.get('error') or 'refused') +
             '. It closes by itself after 15 minutes.')
    else:
        plog('✓ Sign-up window closed, password changed')
    if err is not None:
        raise RuntimeError(str(err)) from err
    _audit(ctx, 'wazuh_server_agent_connected', f'server={server}')
    return True


# ── jobs ─────────────────────────────────────────────────────────────────────────

def _pull_and_start(ctx, plog):
    for name in IMAGES:
        plog(f'Downloading the {name} image (checked by its fixed digest) …')
        _need_ok(op(ctx, {'action': 'pull', 'image': name}, 1900), f'Download {name}')
    plog('Starting the three containers …')
    _need_ok(op(ctx, {'action': 'up'}, 700), 'Start')
    plog('✓ Manager, data store and dashboard are running')


def deploy(ctx, job, params):
    plog = lambda m: job_log(KEY, m)   # noqa: E731
    plog('Checking this server (memory, disk, Docker, ports) …')
    pre = op(ctx, {'action': 'preflight'}, 120)
    if not pre.get('ok'):
        problems = pre.get('problems') or [pre.get('error') or 'refused']
        raise RuntimeError('This server cannot run the Wazuh server: ' + ' '.join(problems))
    plog(f"✓ {pre.get('ram_free_mb', 0) // 1024} GiB memory and {pre.get('disk_free_gb')} GB disk free")
    plog('Writing certificates, passwords, configuration and the port guard …')
    r = _need_ok(op(ctx, {'action': 'install', 'server': params['server'], 'allow': params['allow']}, 300), 'Install')
    for step in r.get('steps', []):
        plog('  ' + step)
    _pull_and_start(ctx, plog)
    _save(ctx, {'server': params['server'], 'where': 'same', 'allow': params['allow'],
                'version': PIN_VERSION, 'revision': REVISION, 'installed_at': int(time.time())})
    _audit(ctx, 'wazuh_server_install', f'server={params["server"]} allow={len(params["allow"])}')
    plog('Opening the dashboard behind Authentik and Caddy …')
    publish(ctx, plog)      # never raises; if it cannot finish, the page says the dashboard is closed
    if params.get('connect_agent'):
        plog('Connecting the Wazuh agent on this server …')
        try:
            connect_agent(ctx, plog)
        except Exception as e:      # noqa: BLE001 — the server stays installed; the page has a retry button
            raise RuntimeError(f'The Wazuh server is installed and running, but the agent on this server did not '
                               f'connect: {e} Use "Connect the agent on this server" to try again.') from e
    job['complete'] = True


def connect_job(ctx, job, params):
    plog = lambda m: job_log(KEY, m)   # noqa: E731
    connect_agent(ctx, plog, repoint=True)
    job['complete'] = True


def update(ctx, plog=None):
    """Re-apply the broker's template and the pinned images. Keeps certificates, passwords and the alert
    history (the broker never changes them on a repeat install)."""
    plog = plog or (lambda m: job_log(KEY, m))
    s = _saved(ctx)
    if not s.get('server'):
        return {'success': False, 'error': 'infra-TAK has no saved Wazuh server to update.'}
    if not get_version_info(ctx)['update_available']:
        return {'success': False, 'error': 'The Wazuh server is already at the pinned version.'}
    try:
        _need_ok(op(ctx, {'action': 'install', 'server': s['server'], 'allow': s.get('allow', [])}, 300), 'Update')
        _pull_and_start(ctx, plog)
    except RuntimeError as e:
        return {'success': False, 'error': str(e)}
    s.update({'version': PIN_VERSION, 'revision': REVISION})
    _save(ctx, s)
    publish(ctx, plog)
    _audit(ctx, 'wazuh_server_update', f'to={PIN_VERSION}.{REVISION}')
    return {'success': True}


def uninstall(ctx, job, params):
    """Containers, guard and sysctl file go. The alert history goes only with the typed words (G6)."""
    purge = bool((params or {}).get('purge'))
    req = {'action': 'uninstall', 'purge': purge}
    if purge:
        if (params or {}).get('confirm') != CONFIRM_PURGE:
            return {'success': False, 'error': f'To delete the alert history, type exactly: {CONFIRM_PURGE}'}
        req['confirm'] = CONFIRM_PURGE
    r = op(ctx, req, 900)
    if not r.get('ok'):
        return {'success': False, 'error': f"Uninstall: {r.get('error') or 'refused'}"}
    steps = list(r.get('steps') or [])
    _save(ctx, None)
    unpublish(ctx, steps)
    _mail_state_delete(ctx)
    _audit(ctx, 'wazuh_server_uninstall', f'purge={purge}')
    if _agent.installed_info(ctx)[0]:
        steps.append('The Wazuh agent on this server is still installed. It cannot reach its server now: '
                     'remove it on the Wazuh agent page, or point it at another server.')
    return {'success': True, 'steps': steps}


# ── routes ───────────────────────────────────────────────────────────────────────

def register(ctx):
    from flask import jsonify, request
    start_mail_sweep(ctx)

    def _busy():
        if job_state(KEY).get('running') or not _BUSY.acquire(blocking=False):
            return jsonify({'success': False, 'error': 'The Wazuh server is busy: wait for the running action.'}), 409
        return None

    def status_view():
        return jsonify(status(ctx))

    def alerts_view():
        r = op(ctx, {'action': 'read_alerts'}, 60)
        if not r.get('ok'):
            return jsonify({'ok': False, 'error': r.get('error', ''), 'rows': []})
        return jsonify({'ok': True, 'rows': parse_alerts(r.get('lines'))})

    def service_view():
        d = request.get_json(silent=True) or {}
        verb = d.get('verb')
        if verb not in ('start', 'stop'):
            return jsonify({'success': False, 'error': 'Unknown action'}), 400
        refused = _busy()
        if refused:
            return refused
        try:
            r = op(ctx, {'action': 'up' if verb == 'start' else 'down'}, 700)
        finally:
            _BUSY.release()
        _CACHE['at'] = 0.0
        _audit(ctx, 'wazuh_server_service', f'verb={verb} ok={bool(r.get("ok"))}')
        return jsonify({'success': bool(r.get('ok')), 'error': r.get('error', '')})

    def allow_view():
        d = request.get_json(silent=True) or {}
        addrs, why = parse_addresses(d.get('addresses'))
        if why:
            return jsonify({'success': False, 'error': why})
        r = op(ctx, {'action': 'allow', 'addresses': addrs}, 120)
        if r.get('ok'):
            s = _saved(ctx)
            if s:
                s['allow'] = addrs
                _save(ctx, s)
        _audit(ctx, 'wazuh_server_allow', f'count={len(addrs)} ok={bool(r.get("ok"))}')
        return jsonify({'success': bool(r.get('ok')), 'error': r.get('error', '')})

    def enroll_open_view():
        """For an agent on ANOTHER server: opens the sign-up window for the named addresses and shows the
        one-time password and the certificate once. The agent page on that server needs both."""
        d = request.get_json(silent=True) or {}
        addrs, why = parse_addresses(d.get('addresses'), allow_empty=False)
        if why:
            return jsonify({'success': False, 'error': why})
        refused = _busy()
        if refused:
            return refused
        try:
            r = op(ctx, {'action': 'enroll_open', 'addresses': addrs}, 400)
        finally:
            _BUSY.release()
        _audit(ctx, 'wazuh_server_enroll_open', f'count={len(addrs)} ok={bool(r.get("ok"))}')
        if not r.get('ok'):
            return jsonify({'success': False, 'error': r.get('error', 'refused')})
        return jsonify({'success': True, 'password': r.get('password', ''), 'certificate': r.get('certificate', ''),
                        'seconds': r.get('seconds', 0)})

    def enroll_close_view():
        refused = _busy()
        if refused:
            return refused
        try:
            r = op(ctx, {'action': 'enroll_close'}, 400)
        finally:
            _BUSY.release()
        _audit(ctx, 'wazuh_server_enroll_close', f'ok={bool(r.get("ok"))}')
        return jsonify({'success': bool(r.get('ok')), 'error': r.get('error', '')})

    def connect_view():
        if not _saved(ctx):
            return jsonify({'success': False, 'error': 'Install the Wazuh server first.'})
        if not job_start(KEY, 'connect', connect_job, (ctx, job_state(KEY), {})):
            return jsonify({'success': False, 'error': 'A Wazuh server action is already running.'})
        return jsonify({'success': True})

    def update_view():
        refused = _busy()
        if refused:
            return refused
        try:
            r = update(ctx)
        finally:
            _BUSY.release()
        return jsonify(r), (200 if r.get('success') else 500)

    def open_dashboard_view():
        """Try the way in again (for example after Authentik was set up). Same steps as at install."""
        if not _saved(ctx):
            return jsonify({'success': False, 'error': 'Install the Wazuh server first.'})
        refused = _busy()
        if refused:
            return refused
        lines = []
        try:
            ok = publish(ctx, lines.append)
        finally:
            _BUSY.release()
        _audit(ctx, 'wazuh_server_open_dashboard', f'ok={ok}')
        return jsonify({'success': bool(ok), 'error': '' if ok else (lines[-1] if lines else 'Not opened.')})

    def prune_view():
        r = op(ctx, {'action': 'prune'}, 120)
        return jsonify({'success': bool(r.get('ok')), 'files': r.get('files', 0), 'bytes': r.get('bytes', 0),
                        'error': r.get('error', '')})

    register_module({
        'key': KEY,
        'name': 'Wazuh server',
        'description': 'Collects and shows security alerts from your servers (Wazuh SIEM)',
        'icon': '🛰️',
        'route': '/wazuh-server',
        'api_base': '/api/wazuh-server',
        'template': 'wazuh_server.html',
        'priority': 16,
        'detect': detect,
        'deploy': deploy,
        'deploy_validate': deploy_validate,
        'uninstall': uninstall,
        'control_map': {},      # start and stop go through the broker op's fixed actions
        'extra_routes': [
            {'url': '/api/wazuh-server/status', 'methods': ['GET'], 'endpoint': 'wazuh_server_status', 'view': status_view},
            {'url': '/api/wazuh-server/alerts', 'methods': ['GET'], 'endpoint': 'wazuh_server_alerts', 'view': alerts_view},
            {'url': '/api/wazuh-server/service', 'methods': ['POST'], 'endpoint': 'wazuh_server_service', 'view': service_view},
            {'url': '/api/wazuh-server/allow', 'methods': ['POST'], 'endpoint': 'wazuh_server_allow', 'view': allow_view},
            {'url': '/api/wazuh-server/enroll-open', 'methods': ['POST'], 'endpoint': 'wazuh_server_enroll_open',
             'view': enroll_open_view},
            {'url': '/api/wazuh-server/enroll-close', 'methods': ['POST'], 'endpoint': 'wazuh_server_enroll_close',
             'view': enroll_close_view},
            {'url': '/api/wazuh-server/connect', 'methods': ['POST'], 'endpoint': 'wazuh_server_connect', 'view': connect_view},
            {'url': '/api/wazuh-server/update', 'methods': ['POST'], 'endpoint': 'wazuh_server_update', 'view': update_view},
            {'url': '/api/wazuh-server/prune', 'methods': ['POST'], 'endpoint': 'wazuh_server_prune', 'view': prune_view},
            {'url': '/api/wazuh-server/open-dashboard', 'methods': ['POST'], 'endpoint': 'wazuh_server_open_dashboard',
             'view': open_dashboard_view},
        ],
        'ports': [],              # 1514 and 1515 are opened and closed by the broker's own guard, never by a firewall call here
        'service_units': [],
        'settings_keys': [SETTINGS_KEY],
        'conflicts': [],
        'requires_modules': [],
    })
