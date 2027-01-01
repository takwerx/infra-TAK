"""MeshRelay inside CloudTAK: the pure checks and text edits (ops #3103, infra-TAK #1391).

Split out of modules/meshrelay.py, which is at its size limit. Nothing here reads or writes a file,
runs a command or talks to the network. modules/meshrelay.py re-exports every name, and does the work
(the switch, the rollback, the page state). See the comment block "Show MeshRelay inside CloudTAK" there.
"""
import json
import re

from . import takportal_verified as _tpv      # version compare

CLOUDTAK_KEY = 'meshrelay_cloudtak'          # settings.json. Only `true` is on. Uninstall removes it.
ORIGINS_ENV = 'MESHRELAY_CONSOLE_ORIGINS'
ORIGINS_MARK = ('# infra-TAK: lets CloudTAK show the MeshRelay console '
                '(MeshRelay page, "Show MeshRelay inside CloudTAK")')
MAX_ORIGINS = 8                              # the most origins MeshRelay reads
_HOSTPORT_RE = re.compile(r'[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?')
_ORIGIN_RE = re.compile(r'https?://[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?')
# Second level labels under a 2 letter country code (example.co.uk), and shared dynamic DNS domains,
# where a registered domain has one more label.
_SLD_LABELS = frozenset(('co', 'com', 'net', 'org', 'gov', 'ac', 'edu', 'mil', 'go', 'gob', 'gouv',
                         'gub', 'govt', 'or', 'ne'))
_SHARED_DOMAINS = frozenset(('duckdns.org', 'ddns.net', 'hopto.org', 'zapto.org', 'dyndns.org', 'github.io'))


def _version_at_least(have, want):
    """True when `have` (a tag like v4.26.0, or 14.21.12) is at least `want` (same form or a tuple)."""
    h = _tpv.version_tuple(have) or _tpv.version_tuple(str(have or '').split('-')[0].split('+')[0])
    w = want if isinstance(want, tuple) else _tpv.version_tuple(want)
    return bool(h and w and h >= w)


def registered_domain(host):
    """The registered domain of `host`: the last two labels, or three under a two letter country code
    with a second level label (example.co.uk) and under a shared dynamic DNS domain (name.duckdns.org).
    CloudTAK and MeshRelay must share it, or the browser does not send the sign-on cookie to MeshRelay."""
    labels = [x for x in (host or '').lower().split('.') if x]
    if len(labels) <= 2:
        return '.'.join(labels)
    if '.'.join(labels[-2:]) in _SHARED_DOMAINS:
        return '.'.join(labels[-3:])
    if len(labels[-1]) == 2 and labels[-2] in _SLD_LABELS:
        return '.'.join(labels[-3:])
    return '.'.join(labels[-2:])


def _split_hostport(hostport):
    """(host, port text or '') of a checked `name[:port]`, or None when it is not one: an IP address, a
    name with no dot, or anything outside letters, digits, dots, hyphens and one port."""
    v = (hostport or '').strip().lower()
    if not _HOSTPORT_RE.fullmatch(v):
        return None
    host, _, port = v.partition(':')
    if port and not 0 < int(port) < 65536:
        return None
    if port == '443':
        port = ''
    if '.' not in host or all(c.isdigit() or c == '.' for c in host):
        return None
    return host, port


def cloudtak_addresses(mr_hostport, ct_hostport):
    """(wss source for CloudTAK's CSP, https origin for MeshRelay, problem). The problem is '' when both
    addresses are usable. Each comes from the console's own names for the two sites, and is checked again
    here because it goes into a compose file and a root-written unit."""
    if not (mr_hostport or '').strip():
        return '', '', 'MeshRelay has no domain name yet. Set it on the Caddy page first.'
    if not (ct_hostport or '').strip():
        return '', '', 'CloudTAK has no domain name yet. Set it on the Caddy page first.'
    mr, ct = _split_hostport(mr_hostport), _split_hostport(ct_hostport)
    if not mr or not ct:
        return '', '', ('MeshRelay and CloudTAK each need a domain name, not an IP address. '
                        'Set them on the Caddy page first.')
    if registered_domain(mr[0]) != registered_domain(ct[0]):
        return '', '', ('MeshRelay (%s) and CloudTAK (%s) must be under one domain name, for example '
                        'meshrelay.example.com and cloudtak.example.com. Otherwise the browser does not '
                        'send the sign-on cookie to MeshRelay.' % (mr[0], ct[0]))
    return ('wss://' + mr[0] + (':' + mr[1] if mr[1] else ''),
            'https://' + ct[0] + (':' + ct[1] if ct[1] else ''), '')


def cloudtak_on(settings):
    """The administrator's setting. Off unless it is exactly `true`."""
    return isinstance(settings, dict) and settings.get(CLOUDTAK_KEY) is True


def cloudtak_csp_source(settings, mr_hostport):
    """The one source app.py puts in CloudTAK's override: `wss://host[:port]` when the switch is on and
    MeshRelay's address is usable, else ''. Every other install gets no line, byte for byte."""
    if not cloudtak_on(settings):
        return ''
    parts = _split_hostport(mr_hostport)
    if not parts:
        return ''
    return 'wss://' + parts[0] + (':' + parts[1] if parts[1] else '')


def config_console_origins(text):
    """The `console_origins` list in config.json: [] when there is none, a list of origins, or None when
    the value is not one infra-TAK can carry over (not a list of plain http(s) origins: no wildcards,
    paths or spaces)."""
    try:
        cfg = json.loads(text or '')
    except ValueError:
        return None
    if not isinstance(cfg, dict):
        return None
    got = cfg.get('console_origins')
    if got is None:
        return []
    if not isinstance(got, list) or not all(isinstance(o, str) and _ORIGIN_RE.fullmatch(o) for o in got):
        return None
    return list(got)


def merged_origins(origin, file_origins):
    """The origins the unit line carries: the ones from config.json, then ours, each once."""
    out = []
    for o in list(file_origins or []) + [origin]:
        if o not in out:
            out.append(o)
    return out


def console_origins_env_lines(origin, file_origins):
    """The unit lines: a marker comment and `Environment=MESHRELAY_CONSOLE_ORIGINS=a,b`. Checked again
    here, because the unit is written by root."""
    if not _ORIGIN_RE.fullmatch(origin or '') or not all(_ORIGIN_RE.fullmatch(o) for o in (file_origins or [])):
        raise ValueError('refusing to write the console origins: unsafe address')
    origins = merged_origins(origin, file_origins)
    if len(origins) > MAX_ORIGINS:
        raise ValueError('refusing to write the console origins: more than %d' % MAX_ORIGINS)
    return [ORIGINS_MARK, f'Environment={ORIGINS_ENV}={",".join(origins)}']


def _has_origins_env(ln):
    s = ln.strip()
    return bool(s) and not s.startswith('#') and (ORIGINS_ENV + '=') in s


def unit_origins_state(text):
    """'none' (no line), 'ours' (the marker and the line under it) or 'operator' (any other line
    that sets the variable: the operator's own, which infra-TAK never changes)."""
    lines = (text or '').split('\n')
    state = 'none'
    for i, ln in enumerate(lines):
        if not _has_origins_env(ln):
            continue
        if i > 0 and lines[i - 1].strip() == ORIGINS_MARK:
            state = 'ours' if state != 'operator' else state
        else:
            state = 'operator'
    return state


def unit_with_console_origins(text, lines):
    """An installed unit with our marker and origins line replaced by `lines`, or removed when `lines` is
    empty. Every other line stays. None when there are lines to add and the unit has no [Service]."""
    kept, skip = [], False
    for ln in (text or '').split('\n'):
        if ln.strip() == ORIGINS_MARK:
            skip = True
            continue
        if skip and _has_origins_env(ln):
            skip = False
            continue
        skip = False
        kept.append(ln)
    if not lines:
        return '\n'.join(kept)
    anchors = [i for i, ln in enumerate(kept) if ln.strip().startswith('ReadWritePaths=')]
    if not anchors:
        anchors = [i for i, ln in enumerate(kept) if ln.strip() == '[Service]']
    if not anchors:
        return None
    kept[anchors[0] + 1:anchors[0] + 1] = list(lines)
    return '\n'.join(kept)


def csp_from_compose_output(out):
    """The api's NGINX_CSP_CONNECT_SRC from the text of `docker compose config --format json`.
    The console's compose helper returns stdout and stderr joined, and Compose writes warnings to
    stderr (for example 'The "CLOUDTAK_Hub_URL" variable is not set'), so the JSON is the first
    object in the text and anything after it is ignored. '' when the api sets none; None when the
    text holds no usable answer."""
    text = str(out or '')
    start = text.find('{')
    if start < 0:
        return None
    try:
        data, _end = json.JSONDecoder().raw_decode(text[start:])
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    api = (data.get('services') or {}).get('api')
    if not isinstance(api, dict):
        return None
    env = api.get('environment') or {}
    if isinstance(env, list):
        env = dict(e.split('=', 1) for e in env if isinstance(e, str) and '=' in e)
    if not isinstance(env, dict):
        return None
    return str(env.get('NGINX_CSP_CONNECT_SRC') or '').strip()


# ── the page and the switch: what is set where (ops #3103, Ryan on #1391) ──
CLOUDTAK_FILE_ORIGIN = ("MeshRelay's own config.json still lists {origin}, so MeshRelay still accepts CloudTAK. "
                        'infra-TAK does not change that file.')
CLOUDTAK_ON_NOT_LISTED = ("But CloudTAK's settings do not list the MeshRelay address now, so the MeshRelay console "
                          'cannot connect. Switch it off and on again.')
CSP_STATE_MAX_AGE = 30                      # seconds the page may reuse CloudTAK's settings it read


def clean_line(text, limit=300):
    """One printable line for the page."""
    return ' '.join(''.join(c if c.isprintable() else ' ' for c in str(text or '')).split())[:limit]


def served_has(served, source):
    """True when the CSP connect-src directive CloudTAK serves lists `source`."""
    return source in (served or '').split()


def csp_is_ours(ctx, settings, have, source):
    """True when `have` (CloudTAK's resolved NGINX_CSP_CONNECT_SRC) is exactly the one source infra-TAK
    writes AND infra-TAK's own override is what supplies it. The same text in the operator's
    docker-compose.custom.yml is not ours: we would never take it out again (Ryan, #1391)."""
    if have != source:
        return False
    if cloudtak_on(settings):
        return True
    try:
        return bool(ctx['cloudtak_override_has_csp']())
    except Exception:
        return False


def csp_conflict_text(have, source):
    """Why the switch stays locked: a NGINX_CSP_CONNECT_SRC set in a file infra-TAK does not own."""
    shown = clean_line(have)
    if served_has(have.replace(',', ' '), source):
        return ('CloudTAK already lists %s in its own NGINX_CSP_CONNECT_SRC (%s). It is set in a file '
                'infra-TAK does not own, so infra-TAK does not change it.' % (source, shown))
    return ('CloudTAK already has its own NGINX_CSP_CONNECT_SRC (%s). It comes from a file infra-TAK '
            'does not own: TAK Portal\'s Marketplace (docker-compose.marketplace.yml) or your own '
            'edit. That file loads before docker-compose.custom.yml, so infra-TAK cannot add to it. '
            'In docker-compose.custom.yml, under the api '
            'service, set: NGINX_CSP_CONNECT_SRC: "%s,%s". CloudTAK then allows MeshRelay, and this '
            'switch stays locked.' % (shown, shown, source))
