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
"""Dynamic DNS for a box with a changing public IP (ops #2555, PLAN-v10.6.0-ddns W1-W3).

Pure helpers only: this file imports nothing from app.py. app.py owns the routes and starts the
`ddns-updater` thread; every path that needs the console (login, config dir, public-IP lookup)
arrives as an argument.

v1 has ONE provider, DuckDNS. `PROVIDERS` and the dispatch in `push()` are the seam for a second
one later; no other provider is written here on purpose.

HIDDEN UNTIL DONE (AJ, Dec 10): `UI_ENABLED` stayed False until every phase of the plan was done.
While it is False the routes answer 404, the updater thread does nothing, and the page shows no
card. The last phase flipped this one constant to True (10.5.3, AJ, Dec 30). Set it back to False
to hide the whole module again.

The token is a secret. It is stored only in `<config dir>/ddns.json` (mode 0600), and is never
returned by an API, never written to a log or to the ring buffer, and is deleted by `delete()`.
"""
import ipaddress
import json
import os
import re
import socket
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from collections import deque

# Flipped to True by the last phase of ops #2555. Not read from settings or the environment: a
# hidden module must not be switchable by a request or by a stray variable.
UI_ENABLED = True

CONFIG_NAME = 'ddns.json'
FORCE_INTERVAL = 24 * 3600      # push again after this long even when the IP did not change
TICK_SECONDS = 300              # the updater looks every 5 minutes
START_DELAY = 180               # let the console finish its startup migrations first
BACKOFF_BASE = 300              # first retry after a failure; doubles each time
BACKOFF_MAX = 3600
HTTP_TIMEOUT = 10
DRIFT_GRACE = 900               # W7: the name may lag this long after a push before it counts as drift
DRIFT_REPEAT = 24 * 3600        # W7: one alert per drift; repeat once a day while it lasts

PROVIDERS = {
    'duckdns': {
        'name': 'DuckDNS',
        'update_url': 'https://www.duckdns.org/update',
        'domain_suffix': '.duckdns.org',
    },
}
DEFAULT_PROVIDER = 'duckdns'

_LABEL_RE = re.compile(r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$')
_TOKEN_RE = re.compile(r'^[A-Za-z0-9-]{8,64}$')
_IPV4_RE = re.compile(r'^\d{1,3}(?:\.\d{1,3}){3}$')

LOCK = threading.Lock()   # the updater holds it for a whole tick; routes take it to save or delete
_LOG = deque(maxlen=200)


def enabled():
    """True once the module is released. Every route and the updater check this first."""
    return bool(UI_ENABLED)


# ── config file ──────────────────────────────────────────────────────────────

def config_path(config_dir):
    return os.path.join(config_dir, CONFIG_NAME)


def load(config_dir):
    """The saved config as a dict. A missing, unreadable or wrong-typed file is {} (not configured)."""
    try:
        with open(config_path(config_dir), 'r') as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def save(config_dir, cfg):
    """Write the config atomically with mode 0600 from the first byte (no world-readable window)."""
    os.makedirs(config_dir, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix='.ddns-', suffix='.tmp', dir=config_dir)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, 'w') as f:
            json.dump(cfg, f, indent=2, sort_keys=True)
        os.replace(tmp, config_path(config_dir))
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    os.chmod(config_path(config_dir), 0o600)


def save_if_present(config_dir, cfg):
    """Save only while the config file still exists. The updater uses this so a Disable that
    lands during a tick is final: the tick must never write the deleted token back."""
    if not os.path.exists(config_path(config_dir)):
        return False
    save(config_dir, cfg)
    return True


def delete(config_dir):
    """Remove the config and with it the token. Returns True when no file is left."""
    try:
        os.unlink(config_path(config_dir))
    except FileNotFoundError:
        pass
    except OSError:
        return False
    return not os.path.exists(config_path(config_dir))


# ── input checks ─────────────────────────────────────────────────────────────

def normalize_hostname(provider, value):
    """(label, full_hostname) for a DuckDNS name, or (None, why). Accepts `box` or `box.duckdns.org`."""
    p = PROVIDERS.get(provider)
    if not p:
        return None, 'Unknown provider.'
    v = (value or '').strip().lower().rstrip('.')
    suffix = p['domain_suffix']
    if v.endswith(suffix):
        v = v[:-len(suffix)]
    if not _LABEL_RE.match(v):
        return None, 'The name may hold only letters, digits and hyphens (no dots), 1 to 63 characters.'
    return v, v + suffix


def valid_token(token):
    return isinstance(token, str) and bool(_TOKEN_RE.match(token))


def is_public_ipv4(text):
    if not isinstance(text, str) or not _IPV4_RE.match(text):
        return False
    try:
        ip = ipaddress.IPv4Address(text)
    except ValueError:
        return False
    return ip.is_global


# ── ring buffer (token-free) ─────────────────────────────────────────────────

def log(msg, secrets=()):
    """Append one line. Any secret in `secrets` is masked, as a second line of defence."""
    text = str(msg)
    for s in secrets:
        if s:
            text = text.replace(s, '***')
    _LOG.append({'at': int(time.time()), 'msg': text[:300]})


def log_entries():
    return list(_LOG)


def log_clear():
    _LOG.clear()


# ── network ──────────────────────────────────────────────────────────────────

def public_ip_echo(opener=None):
    """Public IPv4 from an echo service, or None. app.py tries the cloud metadata first."""
    opener = opener or urllib.request.urlopen
    for url in ('https://api.ipify.org', 'https://ifconfig.me'):
        try:
            with opener(url, timeout=3) as r:
                body = (r.read() or b'').decode('utf-8', 'replace').strip()
        except Exception:
            continue
        if is_public_ipv4(body):
            return body
    return None


def resolve(hostname, resolver=None):
    """The A record of `hostname` as seen by this box, or None."""
    resolver = resolver or socket.gethostbyname
    try:
        return resolver(hostname)
    except Exception:
        return None


def push(cfg, ip, opener=None, base_url=None):
    """Tell the provider that cfg's hostname is now `ip`. Returns (ok, message).

    The message never holds the token. `opener` and `base_url` exist for tests only: the URL is
    never taken from the saved config, so a config file cannot point the console at another host.
    """
    provider = cfg.get('provider') or DEFAULT_PROVIDER
    if provider == 'duckdns':
        return _push_duckdns(cfg, ip, opener, base_url)
    return False, 'Unknown provider.'


def _push_duckdns(cfg, ip, opener, base_url):
    token = cfg.get('token') or ''
    label, full = normalize_hostname('duckdns', cfg.get('hostname'))
    if not label:
        return False, 'The hostname is not valid.'
    if not valid_token(token):
        return False, 'The token is missing or not valid.'
    if not is_public_ipv4(ip):
        return False, 'No public IPv4 address to send.'
    url = (base_url or PROVIDERS['duckdns']['update_url']) + '?' + urllib.parse.urlencode(
        {'domains': label, 'token': token, 'ip': ip})
    opener = opener or urllib.request.urlopen
    try:
        with opener(url, timeout=HTTP_TIMEOUT) as r:
            body = (r.read(64) or b'').decode('utf-8', 'replace').strip()
    except Exception as e:
        # A URLError text can hold the URL, and the URL holds the token: report the type only.
        return False, 'Could not reach DuckDNS (%s).' % type(e).__name__
    if body.startswith('OK'):
        return True, '%s now points to %s.' % (full, ip)
    if body.startswith('KO'):
        return False, 'DuckDNS refused the update (KO). Check the name and the token.'
    return False, 'DuckDNS gave an answer this console does not know.'


# ── status (never the token) ─────────────────────────────────────────────────

_PUBLIC_KEYS = ('provider', 'hostname', 'enabled', 'last_ip', 'last_success_at', 'last_check_at',
                'last_outcome', 'last_error', 'fail_count', 'next_retry_at')


def public_status(cfg):
    """What an API may show: the config minus the token. `configured` is the only hint of it."""
    out = {'configured': bool(cfg.get('token'))}
    for k in _PUBLIC_KEYS:
        out[k] = cfg.get(k)
    return out


# ── the updater ──────────────────────────────────────────────────────────────

def _backoff(fail_count):
    return min(BACKOFF_MAX, BACKOFF_BASE * (2 ** max(0, fail_count - 1)))


def step(config_dir, ip_fn, push_fn=None, now=None):
    """One updater tick. Returns the outcome word. Reads the config live, stamps every outcome.

    Outcomes: hidden, idle, backoff, no-ip, unchanged, updated, failed.
    A push happens only when the IP changed, the last attempt failed, or FORCE_INTERVAL passed since
    the last success.
    """
    if not enabled():
        return 'hidden'
    now = time.time() if now is None else now
    push_fn = push_fn or push
    with LOCK:
        cfg = load(config_dir)
        if not cfg.get('token') or not cfg.get('enabled', True):
            return 'idle'
        if float(cfg.get('next_retry_at') or 0) > now:
            return 'backoff'
        secrets = (cfg.get('token'),)
        cfg['last_check_at'] = int(now)
        ip = None
        try:
            ip = ip_fn()
        except Exception:
            ip = None
        if not is_public_ipv4(ip):
            return _fail(config_dir, cfg, now, 'no-ip', 'Could not find this box\'s public IP.', secrets)
        # After an error always push: the last attempt did not land, and its error text stays until one does.
        fresh = (not cfg.get('last_error') and ip == cfg.get('last_ip')
                 and (now - float(cfg.get('last_success_at') or 0)) < FORCE_INTERVAL)
        if fresh:
            cfg['last_outcome'] = 'unchanged'
            save_if_present(config_dir, cfg)
            return 'unchanged'
        ok, msg = push_fn(cfg, ip)
        if ok:
            cfg.update(last_ip=ip, last_success_at=int(now), last_error=None, fail_count=0,
                       next_retry_at=0, last_outcome='updated')
            save_if_present(config_dir, cfg)
            log(msg, secrets)
            return 'updated'
        return _fail(config_dir, cfg, now, 'failed', msg, secrets)


def _fail(config_dir, cfg, now, outcome, msg, secrets):
    n = int(cfg.get('fail_count') or 0) + 1
    cfg.update(fail_count=n, last_error=str(msg)[:200], last_outcome=outcome,
               next_retry_at=int(now + _backoff(n)))
    save_if_present(config_dir, cfg)
    log(msg, secrets)
    return outcome


def check_drift(config_dir, ip_fn, alert_fn, resolver=None, now=None, hold_fn=None):
    """W7: alert when the hostname's A record is not this box's public IP. Returns the outcome word.

    Outcomes: hidden, idle, grace, no-ip, ok, alerted, alert-failed, quiet (drift already alerted),
    held (`hold_fn()` is true: Guard Dog maintenance mode is on, so no mail and no log line; the
    next tick looks again, and a drift that is still there when maintenance ends gets its mail).
    The name gets DRIFT_GRACE seconds after the last successful push to catch up. One alert per
    drift (per IP), repeated at most once a day. `alert_fn(subject, body)` sends the mail; it never
    gets the token. A drift that ends clears the memory, so the next drift alerts again.
    """
    if not enabled():
        return 'hidden'
    now = time.time() if now is None else now
    with LOCK:
        cfg = load(config_dir)
        if not cfg.get('token') or not cfg.get('enabled', True) or not cfg.get('hostname'):
            return 'idle'
        if now - float(cfg.get('last_success_at') or 0) < DRIFT_GRACE:
            return 'grace'
        try:
            ip = ip_fn()
        except Exception:
            ip = None
        if not is_public_ipv4(ip):
            return 'no-ip'
        seen = resolve(cfg['hostname'], resolver)
        if seen == ip:
            if cfg.get('drift_alerted_ip') or cfg.get('drift_alerted_at'):
                cfg.pop('drift_alerted_ip', None)
                cfg.pop('drift_alerted_at', None)
                save_if_present(config_dir, cfg)
            return 'ok'
        if (cfg.get('drift_alerted_ip') == ip
                and now - float(cfg.get('drift_alerted_at') or 0) < DRIFT_REPEAT):
            return 'quiet'
        try:
            if hold_fn and hold_fn():
                return 'held'
        except Exception:
            pass
        subject = 'Dynamic DNS: %s does not point to this box' % cfg['hostname']
        body = ('The name %s answers %s. This box\'s public IP is %s.\n'
                'Clients that use the name will not reach this box.\n'
                'Open Connectivity > Dynamic DNS in the console and check the last error.'
                % (cfg['hostname'], seen or 'nothing', ip))
        sent = False
        try:
            sent = alert_fn(subject, body) is not False
        except Exception as e:
            log('drift alert not sent: %s' % type(e).__name__)
        log('drift: %s answers %s, box is %s (alert %s)' % (cfg['hostname'], seen or 'nothing', ip,
                                                           'sent' if sent else 'not sent'))
        if sent:
            cfg['drift_alerted_ip'] = ip
            cfg['drift_alerted_at'] = int(now)
            save_if_present(config_dir, cfg)
            return 'alerted'
        return 'alert-failed'


# ── W4a: the port-forward step, spelled out for this router ─────────────────
# (pattern, name, reservation path, forward path). The pattern reads the `Server` header and page title of the
# router's own web page. Menus move between firmware versions, so the card says "usually". A router that is not
# here gets the general words: never a wrong guess. First match wins, so the narrow names come first.
_ROUTERS = (
    (r'\bedgeos\b|\bedgerouter\b', 'Ubiquiti EdgeRouter', 'Services > DHCP Server > View Leases > Map Static IP', 'Firewall/NAT > Port Forwarding'),
    (r'\bunifi\b', 'Ubiquiti UniFi', 'Client Devices > this box > Settings > Fixed IP Address', 'Settings > Port Forwarding (search the settings for it)'),
    (r'\bnetgear\b', 'Netgear', 'Advanced > Setup > LAN Setup > Address Reservation', 'Advanced > Advanced Setup > Port Forwarding / Port Triggering'),
    (r'\basus\b|\brt-a[cx]\d', 'ASUS', 'LAN > DHCP Server > Manual Assignment', 'WAN > Virtual Server / Port Forwarding'),
    (r'\btp-link\b|\barcher\b', 'TP-Link', 'Advanced > Network > DHCP Server > Address Reservation', 'Advanced > NAT Forwarding > Port Forwarding (older models: Virtual Servers)'),
    (r'\blinksys\b', 'Linksys', 'Connectivity > Local Network > DHCP Reservations', 'Security > Apps and Gaming > Single Port Forwarding'),
    (r'\bpfsense\b', 'pfSense', 'Services > DHCP Server > Static Mappings', 'Firewall > NAT > Port Forward'),
    (r'\bopnsense\b', 'OPNsense', 'Services > the DHCP server you use > Reservations', 'Firewall > NAT > Port Forward'),
    (r'\brouteros\b|\bmikrotik\b', 'MikroTik', 'IP > DHCP Server > Leases > Make Static', 'IP > Firewall > NAT (dst-nat rules)'),
    (r'\bopenwrt\b|\bluci\b', 'OpenWrt', 'Network > DHCP and DNS > Static Leases', 'Network > Firewall > Port Forwards'),
    (r'fritz!box', 'FRITZ!Box', 'Home Network > Network > this box > Always assign the same IPv4 address', 'Internet > Permit Access > Port Sharing'),
)


def match_router(fingerprint):
    """{'name', 'reserve', 'forward'} for a router we know, else None. Only our own text comes back: the header
    and the title are written by another device and are never shown."""
    fp = fingerprint if isinstance(fingerprint, dict) else {}
    text = ('%s %s' % (fp.get('title') or '', fp.get('server') or ''))[:400].lower()
    for pattern, name, reserve, forward in _ROUTERS:
        if re.search(pattern, text):
            return {'name': name, 'reserve': reserve, 'forward': forward}
    return None


def lan_ip(local):
    """The address of this box that the router sees: on the interface that holds the default route, in the
    router's own subnet when there are several. '' when that is not certain."""
    local = local if isinstance(local, dict) else {}
    mine = [i for i in local.get('interfaces') or [] if i.get('iface') == local.get('gateway_iface')]
    for i in mine:
        try:
            if ipaddress.ip_address(local.get('gateway')) in ipaddress.ip_network(
                    '%s/%s' % (i['ip'], i['prefix']), strict=False):
                return i['ip']
        except (KeyError, TypeError, ValueError):
            continue
    return mine[0].get('ip') or '' if len(mine) == 1 else ''


# Ports the reachability check cannot probe (UDP), by the TCP port that shows the same module is deployed.
_ALSO_UDP = {8189: None, 8190: None}
_UDP_WITH = {
    8322: ('8890', 'Video SRT (MediaMTX)'),
    8555: ('8890', 'Video SRT (TAK Video Restreamer)'),
    18554: ('18890', 'CloudTAK video SRT'),
}


def forward_rows(ports, box_ip):
    """One row per forward to type into the router, from the console's own list of (port, label, required)."""
    rows, seen = [], set()

    def add(port, proto, label):
        if (port, proto) not in seen:
            seen.add((port, proto))
            rows.append({'port': port, 'proto': proto, 'label': label,
                         'target': '%s:%s' % (box_ip, port) if box_ip else ''})
    for port, label, _required in ports:
        add(str(port), 'TCP + UDP' if port in _ALSO_UDP else 'TCP', label)
        if port in _UDP_WITH:
            add(_UDP_WITH[port][0], 'UDP', _UDP_WITH[port][1])
        if port == 8448:
            add('3479', 'TCP + UDP', 'EUD Remote Assist: control')
            add('50000-50050', 'UDP', 'EUD Remote Assist: screen video')
    return rows


def router_steps(local, fingerprint, ports):
    """What the card shows: the router, this box's LAN address and the exact forwards. The admin link is offered
    only for a private address, so a box on a cloud network never links to somebody else's machine."""
    local = local if isinstance(local, dict) else {}
    try:
        gw = ipaddress.ip_address(local.get('gateway') or '')
        gateway = str(gw) if gw.version == 4 and gw.is_private and not gw.is_loopback else ''
    except ValueError:
        gateway = ''
    box = lan_ip(local)
    return {'gateway': gateway, 'lan_ip': box, 'router': match_router(fingerprint), 'rows': forward_rows(ports, box)}


# ── W5: use the name as this server's name (ops #2555) ──────────────────────────
# The decision lives here as a pure function; app.py gathers the facts and does the Caddy change by
# calling the existing domain-change code. Nothing in this file touches settings, Caddy or a cert.
ADOPT_KEY = 'ddns_adopt_previous'   # settings.json: {'fqdn', 'ssl_mode', 'hostname'} the box had before adoption


def normalize_ssl_mode(ssl_mode, fqdn):
    """The value app.py's own heal gives: an unset mode is 'fqdn' when a name exists, else 'self-signed'.
    Any other text is returned lower-case and trimmed, so an odd value is never taken for a known one."""
    mode = str(ssl_mode or '').strip().lower()
    if mode:
        return mode
    return 'fqdn' if str(fqdn or '').strip() else 'self-signed'


def adoption_state(hostname, resolves_to, public_ip, relay_ip, fqdn, ssl_mode, caddy_installed, port80=None):
    """Whether the saved DDNS name may become this server's name, and why not.

    port80 is what the reachability probe said: 'green', 'red', 'unverified' (a box that cannot reach its own
    public address, no NAT hairpin), or None (not probed). Returns a dict with
      allowed          True only when the operator may press the step
      reason           one sentence for the operator when allowed is False
      needs_accept     True when allowed, but only after the operator accepts a port 80 that nobody proved
      already          the name is already this server's name
      ssl_mode, fqdn   what the box has now (the values the rollback restores)
    The step is never offered for a custom certificate: the uploaded cert names another domain."""
    host = str(hostname or '').strip().lower()
    cur = str(fqdn or '').strip().lower()
    mode = normalize_ssl_mode(ssl_mode, cur)
    out = {'allowed': False, 'reason': '', 'needs_accept': False, 'already': False,
           'ssl_mode': mode, 'fqdn': cur, 'hostname': host}
    if not host:
        out['reason'] = 'Save a name first.'
        return out
    if mode == 'custom':
        out['reason'] = ('This server uses your own certificate. It names your own domain, so a DuckDNS name '
                         'cannot replace it. Nothing was changed.')
        return out
    if mode not in ('fqdn', 'self-signed'):
        out['reason'] = 'The certificate mode of this box (%s) is not one this step knows. Nothing was changed.' % mode[:40]
        return out
    if host == cur:
        out.update(already=True, reason='This name is already the name of this server.')
        return out
    if not caddy_installed:
        out['reason'] = ('This box has no Caddy yet, so it has no name for its web pages. Set up Caddy on the Caddy '
                         'page and enter this name as the domain there. Nothing was changed.')
        return out
    ips = [resolves_to] if isinstance(resolves_to, str) else list(resolves_to or [])
    ips = [i for i in ips if i]
    if not ips:
        out['reason'] = 'The name does not answer yet. Wait a minute, press Save again, then try this step.'
        return out
    # Behind a relay the internet (and Let's Encrypt) reaches this box through the relay's address, never through
    # the home address, so only the relay address is a good answer there. The plan keeps DDNS for boxes without a relay.
    want = [relay_ip] if relay_ip else ([public_ip] if public_ip else [])
    if not want:
        out['reason'] = 'This box cannot tell its own public address, so it cannot check the name points here.'
        return out
    if not set(ips) & set(want):
        where = 'reaches the internet through its relay at' if relay_ip else 'is at'
        out['reason'] = 'The name points to %s, but this box %s %s. Nothing was changed.' % (', '.join(ips), where, want[0])
        return out
    if port80 == 'red':
        out['reason'] = ('Port 80 does not answer from the address clients use. Let\'s Encrypt needs port 80 to give '
                         'a certificate, so this step would leave every web name of this box without one. '
                         'Open or forward port 80, then try again. Nothing was changed.')
        return out
    if port80 != 'green':
        out['needs_accept'] = True
    out['allowed'] = True
    return out


def run_loop(config_dir, ip_fn, sleep=time.sleep, keep_going=lambda: True, alert_fn=None, hold_fn=None):
    """The body of the `ddns-updater` thread. A tick error never ends the loop."""
    sleep(START_DELAY)
    while keep_going():
        try:
            step(config_dir, ip_fn)
        except Exception as e:
            log('updater tick error: %s' % type(e).__name__)
        if alert_fn:
            try:
                check_drift(config_dir, ip_fn, alert_fn, hold_fn=hold_fn)
            except Exception as e:
                log('drift check error: %s' % type(e).__name__)
        sleep(TICK_SECONDS)
