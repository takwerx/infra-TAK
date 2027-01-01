# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Michael Leckliter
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
# infra-TAK — admin networks for the console (ops #2975)
"""Pure helpers for the `console_admin_networks` setting.

The setting is a list of IPv4/IPv6 networks. When it is set, only those networks
(plus loopback) may reach the infra-TAK console: through the Caddy console site
(443) and through the console port (5001). User sites are not changed.

This module imports nothing from app.py. It holds the parts that can be tested
without a running console: input checks, the address check that both doors share,
and the Caddy text. Nothing typed by an operator reaches the Caddyfile except a
network that `parse_networks` returned in its normalized form.
"""
import ipaddress
import re

MAX_NETWORKS = 32

# The relay tunnel (connectivity relay, home-lab only). A browser peer inside this
# network means the relay did not keep the client's source address.
RELAY_TUNNEL_NET = ipaddress.ip_network('172.31.99.0/24')

# Loopback is never limited: an SSH tunnel to 127.0.0.1:5001 must always work.
LOOPBACK_NETS = ('127.0.0.0/8', '::1/128')

_CHARSET = re.compile(r'^[0-9A-Fa-f:./]+$')
_SPLIT = re.compile(r'[\s,;]+')

# Caddy site paths that stay open to every address while the setting is on. Exact
# paths only: `/health` is the Guard Dog agent. The feed shapes are the ArcGIS
# FeatureServer URLs served by the console (token = 43 url-safe characters). The
# token itself never goes into the Caddyfile (it is a secret).
HEALTH_PATH = '/health'
FEED_PATH_REGEXP = (r'^/feed/[A-Za-z0-9_-]+/(FeatureServer(/[0-9]+(/query)?)?'
                    r'|rest/info'
                    r'|rest/services/[A-Za-z0-9_-]+/FeatureServer(/[0-9]+(/query)?)?)$')

BLOCK_BODY = 'Forbidden'

# After Save the page asks "Keep this?". No answer within this many seconds: go back.
CONFIRM_SECONDS = 120


def _one(item):
    """Return (normalized text, None) or (None, error) for one entry."""
    text = (item or '').strip() if isinstance(item, str) else ''
    if not text:
        return None, 'empty entry'
    if len(text) > 49:
        return None, '%s...: too long' % text[:20]
    if not _CHARSET.match(text):
        return None, '%s: not an IP address or network' % text[:49]
    if text.count('/') > 1:
        return None, '%s: not an IP address or network' % text
    try:
        if '/' in text:
            net = ipaddress.ip_network(text, strict=True)
        else:
            addr = ipaddress.ip_address(text)
            net = ipaddress.ip_network('%s/%d' % (addr, addr.max_prefixlen))
    except ValueError as exc:
        msg = str(exc)
        if 'host bits' in msg:
            try:
                hint = str(ipaddress.ip_network(text, strict=False))
            except ValueError:
                hint = ''
            return None, '%s: has host bits set%s' % (
                text, (' (did you mean %s?)' % hint) if hint else '')
        return None, '%s: not an IP address or network' % text
    if net.prefixlen == 0:
        return None, '%s: /0 would allow every address' % text
    if net.network_address.is_unspecified:
        return None, '%s: not a usable network' % text
    if net.network_address.is_multicast:
        return None, '%s: multicast is not a client network' % text
    if net.network_address.is_loopback:
        return None, '%s: loopback is always allowed, do not list it' % text
    if net.version == 6 and net.network_address.ipv4_mapped is not None:
        return None, '%s: write the IPv4 network, not the mapped form' % text
    return str(net), None


def parse_networks(raw):
    """Check an operator-typed list. Returns (normalized_networks, errors).

    `raw` is a list of strings, or one string split on commas, spaces and
    newlines. Any error means the whole list is refused (the caller saves nothing):
    an operator who typed a typo must not end up with half a list. A bare address
    becomes a /32 or /128. Entries are deduplicated and kept in the order typed.
    """
    if raw is None:
        return [], []
    if isinstance(raw, str):
        items = [p for p in _SPLIT.split(raw.strip()) if p]
    elif isinstance(raw, (list, tuple)):
        items = list(raw)
    else:
        return [], ['the list must be text or a list of text']
    out, errors = [], []
    for item in items:
        norm, err = _one(item)
        if err:
            errors.append(err)
        elif norm not in out:
            out.append(norm)
    if len(out) > MAX_NETWORKS:
        errors.append('too many networks (%d); the limit is %d' % (len(out), MAX_NETWORKS))
    return out, errors


def valid_networks(raw):
    """Reader for the SAVED setting: the valid entries only, never raises.

    The setting can be edited by hand. One bad entry must not stop the console from
    building its Caddyfile, so a bad entry is dropped here (parse_networks, used by the
    save route, refuses the whole list instead). An all-bad list means the setting is off.
    """
    if not raw:
        return []
    if isinstance(raw, str):
        items = [p for p in _SPLIT.split(raw.strip()) if p]
    elif isinstance(raw, (list, tuple)):
        items = list(raw)
    else:
        return []
    out = []
    for item in items:
        norm, err = _one(item)
        if norm and norm not in out:
            out.append(norm)
    return out[:MAX_NETWORKS]


def pending_state(pending, now):
    """Where is a not-yet-confirmed save? Returns (state, seconds_left).

    state is 'none' (nothing pending), 'wait' (arm a timer for seconds_left) or
    'expired' (go back now). A damaged record counts as expired: when in doubt,
    go back to the list that was working before the save.
    """
    if not pending:
        return 'none', 0
    try:
        left = float(pending.get('deadline')) - float(now)
    except (TypeError, ValueError, AttributeError):
        return 'expired', 0
    if left <= 0:
        return 'expired', 0
    return 'wait', left


def rollback_warning(nets):
    """Plain words for the rollback preview when the setting is on, else ''.

    An older release does not know `console_admin_networks`. It builds a Caddyfile with no
    gate, so the console opens on 443 to everyone. The 5001 firewall rules stay.
    """
    if not nets:
        return ''
    return ('The console opens to everyone on 443 until you update: that version does not know '
            'the admin networks setting (the port 5001 rules stay).')


def _addr(ip):
    try:
        addr = ipaddress.ip_address(str(ip or '').strip().split('%')[0])
    except ValueError:
        return None
    if addr.version == 6 and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def is_loopback(ip):
    addr = _addr(ip)
    return addr is not None and addr.is_loopback


def ip_in_networks(ip, nets):
    """True when `ip` is inside one of `nets` (strings). Loopback always counts as inside."""
    addr = _addr(ip)
    if addr is None:
        return False
    if addr.is_loopback:
        return True
    for n in nets or ():
        try:
            if addr in ipaddress.ip_network(n, strict=False):
                return True
        except ValueError:
            continue
    return False


def browser_address(remote_addr, forwarded_for):
    """The address Caddy's `remote_ip` sees for this request: the TCP peer of Caddy.

    Behind Caddy the Flask peer is loopback and Caddy has put the TCP peer in
    X-Forwarded-For (Caddy overwrites a client-sent value because the Caddyfile has
    no `trusted_proxies`). We take the LAST entry, the one Caddy added. A direct
    connection on 5001 has the real peer in `remote_addr`; X-Forwarded-For from a
    non-loopback peer is never read. Returns (address text, direct_loopback): a
    loopback peer with no X-Forwarded-For is a local caller (an SSH tunnel).
    """
    peer = (remote_addr or '').strip()
    if not is_loopback(peer):
        return peer, False
    xff = (forwarded_for or '').strip()
    if not xff:
        return peer, True
    last = xff.split(',')[-1].strip()
    if _addr(last) is None:
        return peer, False
    return last, False


def peer_warning(ip):
    """A short warning when this address may not be a real client address, else ''."""
    addr = _addr(ip)
    if addr is None:
        return ''
    if addr.version == 4 and addr in RELAY_TUNNEL_NET:
        return 'relay tunnel address: the relay is not keeping your source address'
    if addr.is_private or (addr.version == 4 and addr in ipaddress.ip_network('100.64.0.0/10')):
        return ('private address: if a load balancer or proxy sits in front of this box, '
                'every visitor shows as this address')
    return ''


def _checked(nets):
    clean, errors = parse_networks(list(nets or ()))
    if errors or clean != list(nets or ()):
        raise ValueError('console_admin_networks is not a normalized list')
    return clean


def _peers(clean):
    return ' '.join(list(clean) + list(LOOPBACK_NETS))


def wrap_console_block(body, nets, indent='    ', feed_enabled=False, log=False):
    """Put the admin-network gate in front of the whole console site.

    `body` is the list of Caddyfile lines inside the console site block (the
    `/health*` route, the 404 routes, the feed route, the proxy routes). With no
    `nets` (setting off) `body` is returned unchanged, so a box that never set the
    list gets a Caddyfile byte-identical to before.

    The gate and the old body go together inside ONE `route { }`. Caddy keeps the
    written order inside a `route`. A gate written as a sibling `route { }` is
    sorted after every `route /path* { }` of the site (a route with no path matcher
    sorts last), so `/health*` and the 404 routes would run before it. Measured
    with `caddy adapt` (Caddy 2.11, ops #2975).

    `remote_ip` is the TCP peer of Caddy, not X-Forwarded-For. Every `nets` entry
    must come from `parse_networks`: anything else is refused here, so a bad entry
    can never be written into a Caddyfile.
    """
    if not nets:
        return list(body)
    clean = _checked(nets)
    peers = _peers(clean)
    i1, i2, i3 = indent, indent * 2, indent * 3
    gate = [
        '%s@outside_admin {' % i2,
        '%s    not remote_ip %s' % (i2, peers),
        '%s    not path %s' % (i2, HEALTH_PATH),
    ]
    if feed_enabled:
        gate.append('%s    not path_regexp "%s"' % (i2, FEED_PATH_REGEXP))
    gate += [
        '%s}' % i2,
        '%srespond @outside_admin "%s" 403' % (i2, BLOCK_BODY),
    ]
    out = ['%sroute {' % i1] + gate + list(body) + ['%s}' % i1]
    if log:
        # One log line per request from outside the list. Needs Caddy 2.7 (`log_skip`).
        out += ['%s@admin_ok remote_ip %s' % (i1, peers), '%slog' % i1,
                '%slog_skip @admin_ok' % i1]
    return out


def firewall_sources(nets, container_subnets=()):
    """Networks that may reach port 5001: the admin list plus the local container bridges.

    The CloudTAK API container reaches the console at host.docker.internal:5001, so
    the bridge subnets must stay open. We take the real bridge subnets (private
    ranges only) and never the whole 172.16.0.0/12 block: that block holds the
    relay tunnel and would defeat the relay guard.
    """
    out = []
    for n in list(nets or ()):
        try:
            norm = str(ipaddress.ip_network(n, strict=False))
        except ValueError:
            continue
        if norm not in out:
            out.append(norm)
    for n in list(container_subnets or ()):
        try:
            net = ipaddress.ip_network(n, strict=False)
        except ValueError:
            continue
        if not net.is_private or net.prefixlen == 0 or net.overlaps(RELAY_TUNNEL_NET):
            continue                        # never open a range that holds the relay tunnel
        if str(net) not in out:
            out.append(str(net))
    return out
