"""Traccar GPS tracking server (ops #115, infra-TAK #184 / #186).

A Marketplace module in the style of TVR: a compose project under ~/traccar with two
containers, both pinned by tag AND digest (Docker Hub only — Traccar is not on GHCR):

    traccar/traccar:6.16-alpine   the server, web UI on 127.0.0.1:8082 behind Caddy
    postgres:16-alpine            its own database, on a Docker-internal network, no host port

How devices reach it
  * Phone apps (Traccar Client = OsmAnd protocol) send over HTTPS 443 through the Caddy path
    route /osmand to loopback 5055. No public port. OwnTracks is left out: its Android app in
    HTTP mode always sends the id 'owntracks/http/<tid>', and Traccar 6.16 refuses any device
    identifier with '/' (Device.INVALID_UNIQUE_ID), so no OwnTracks phone could ever report.
  * Hardware trackers need a raw TCP port. The operator ticks brands on the module page;
    ONLY those ports are published and opened in the firewall, and Traccar is told to start
    only those protocols (`protocols.enable`). Never a port range: the 5000-5300 block holds
    the console (5001) and CloudTAK's loopback bind (5002).

Login: plain Traccar accounts (the module creates the first admin over loopback BEFORE the
vhost goes live and turns self-registration off), plus Authentik OIDC for administrators
(Pattern A, admin-only application) when Authentik has a public https URL.

This file imports NOTHING from app.py — every seam arrives through the ctx dict.
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
from xml.sax.saxutils import escape as _xml_escape

from . import register_module, job_log, job_state
from .logtimes import LOG_TIMESTAMPS_FLAG, format_lines

TRACCAR_DIR = os.path.expanduser('~/traccar')
TRACCAR_VERSION = '6.16'
TRACCAR_IMAGE = ('traccar/traccar:6.16-alpine@sha256:'
                 '03ebb7ed2b219d4f25c326873bd022f5062f80bcae622a9d9422846b51951eda')
POSTGRES_IMAGE = ('postgres:16-alpine@sha256:'
                  '38fc304aa5b136f221507ef048367b45c83eb46f171b72bb944de128966a79d6')
# Moving a pin is a version bump: re-check both digests in the registry (index, amd64 + arm64)
# and /module-scan the new tag. Recorded in settings at deploy, so an older box is offered the update.
TRACCAR_PIN_REV = hashlib.sha256((TRACCAR_IMAGE + POSTGRES_IMAGE).encode()).hexdigest()[:12]

WEB_PORT = 8082          # loopback only
OSMAND_PORT = 5055       # loopback only: phone apps arrive through Caddy
DB_NAME = DB_USER = 'traccar'
CONTAINER = 'traccar'
DB_CONTAINER = 'traccar-db'

# Hardware tracker brands the operator can tick. Port = Traccar's own default for the protocol
# (checked in ProtocolsConfig / Keys of 6.16); `protocol` is the name `protocols.enable` takes.
# TCP only: every brand here works over TCP and the Teltonika SMS below says TCP (2006:0).
# Left out on purpose: Coban / GPS103 (default 5001 = the console port) and TK103 (5002 = the
# CloudTAK loopback bind). Docker could not publish 5002 while CloudTAK holds 127.0.0.1:5002.
TRACCAR_BRANDS = {
    'teltonika': {'name': 'Teltonika (FMB / FMC / FMT)', 'port': 5027, 'protocol': 'teltonika'},
    'gt06':      {'name': 'GT06 / Concox / Wetrack',     'port': 5023, 'protocol': 'gt06'},
    'h02':       {'name': 'H02 / Sinotrack',             'port': 5013, 'protocol': 'h02'},
    'gl200':     {'name': 'Queclink (GL / GV, e.g. GV500)', 'port': 5004, 'protocol': 'gl200'},
    'meitrack':  {'name': 'Meitrack',                    'port': 5020, 'protocol': 'meitrack'},
    'suntech':   {'name': 'Suntech',                     'port': 5011, 'protocol': 'suntech'},
    'watch':     {'name': 'Kids / smart watch (Watch)',  'port': 5093, 'protocol': 'watch'},
}
TRACCAR_PHONE_PROTOCOLS = ('osmand',)   # no OwnTracks: see the module docstring

# Ports a brand must never use: other infra-TAK services, the console, TAK Server, SSH, web.
TRACCAR_RESERVED_PORTS = {
    22: 'SSH', 80: 'HTTP (Caddy)', 443: 'HTTPS (Caddy)', 1880: 'Node-RED', 1935: 'RTMP (TVR)',
    3000: 'TAK Portal', 3100: 'TVR web UI', 3478: 'TURN', 5001: 'infra-TAK console',
    5002: 'CloudTAK loopback', 5055: 'Traccar OsmAnd (loopback)',
    5432: 'PostgreSQL', 8080: 'web', 8082: 'Traccar web UI (loopback)', 8089: 'TAK Server',
    8443: 'TAK Server', 8444: 'TAK Server', 8446: 'TAK Server', 8554: 'RTSP', 8555: 'RTSPS',
    8890: 'SRT', 9000: 'Authentik', 9090: 'Authentik', 9091: 'TAK Server', 9092: 'TAK Server',
}

TELTONIKA_SMS_FMT = '  setparam 2001:APN;2002:;2003:;2004:{domain};2005:5027;2006:0'

# Queclink (@Track protocol, Traccar `gl200`): set up by SMS with AT+GTBSI (APN) and AT+GTSRI (server).
# The field order of AT+GTSRI is not the same on every model and firmware (ops #115: two sources for the
# GV500 family disagree on where the heartbeat field sits), so the page names the values to set and does
# not print a full command that could be wrong for the operator's model.
QUECLINK_SETUP_FMT = (
    ('APN command', 'AT+GTBSI (set the APN of your SIM)'),
    ('Server command', 'AT+GTSRI'),
    ('Report mode', '3 (TCP long connection)'),
    ('Main server', '{domain}'),
    ('Main port', '5004'),
)

_COMPOSE = '''\
# Written by infra-TAK (Traccar module). Rewritten on redeploy and update: edits are lost.
services:
  db:
    image: {postgres_image}
    container_name: {db_container}
    restart: unless-stopped
    environment:
      POSTGRES_DB: {db_name}
      POSTGRES_USER: {db_user}
      POSTGRES_PASSWORD: "{db_pass}"
    volumes:
      - traccar-db:/var/lib/postgresql/data
    networks:
      - internal
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U {db_user} -d {db_name}"]
      interval: 10s
      timeout: 5s
      retries: 10
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"
  traccar:
    image: {traccar_image}
    container_name: {container}
    restart: unless-stopped
    depends_on:
      db:
        condition: service_healthy
    ports:
      - "127.0.0.1:{web_port}:{web_port}"
      - "127.0.0.1:{osmand_port}:{osmand_port}"
{brand_ports}    volumes:
      - {dir}/traccar.xml:/opt/traccar/conf/traccar.xml:ro,z
    networks:
      - internal
      - edge
{shared_member}    healthcheck:
      test: ["CMD-SHELL", "wget -q -O /dev/null http://127.0.0.1:{web_port}/api/server || exit 1"]
      interval: 30s
      timeout: 10s
      retries: 5
      start_period: 90s
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "5"
networks:
  internal:
    internal: true
  edge: {{}}
{shared_def}volumes:
  traccar-db:
'''

_CONFIG = '''\
<?xml version='1.0' encoding='UTF-8'?>
<!DOCTYPE properties SYSTEM 'http://java.sun.com/dtd/properties.dtd'>
<!-- Written by infra-TAK (Traccar module), mode 600. Rewritten on redeploy and update. -->
<properties>
{entries}</properties>
'''


def _plog(msg):
    return job_log('traccar', msg)


# --- pure helpers (unit-tested) ---------------------------------------------------------

def validate_brands(raw):
    """-> (sorted brand keys, error). Input is a list of catalog keys; anything else is refused."""
    if raw is None:
        raw = []
    if not isinstance(raw, list) or len(raw) > len(TRACCAR_BRANDS):
        return None, 'brands must be a list of tracker brand keys'
    out = []
    for item in raw:
        if not isinstance(item, str) or item not in TRACCAR_BRANDS:
            return None, 'unknown tracker brand'
        if item not in out:
            out.append(item)
    return [k for k in TRACCAR_BRANDS if k in out], None


def brand_ports(brands):
    return [TRACCAR_BRANDS[k]['port'] for k in brands]


def protocols_enable(brands):
    return ','.join(list(TRACCAR_PHONE_PROTOCOLS) + [TRACCAR_BRANDS[k]['protocol'] for k in brands])


def teltonika_sms(domain):
    return TELTONIKA_SMS_FMT.format(domain=domain)


def queclink_setup(domain):
    return [(label, value.format(domain=domain)) for label, value in QUECLINK_SETUP_FMT]


def brand_cards(brands, host):
    """What the page shows per ticked brand: the exact server address, port and protocol."""
    cards = []
    for k in brands:
        b = TRACCAR_BRANDS[k]
        card = {'key': k, 'name': b['name'], 'server': host, 'port': b['port'], 'protocol': 'TCP'}
        if k == 'teltonika':
            card['sms'] = teltonika_sms(host)
        elif k == 'gl200':
            card['setup'] = queclink_setup(host)
        cards.append(card)
    return cards


def _clean(value, what):
    s = str(value)
    if any(ord(c) < 32 or ord(c) == 127 for c in s):
        raise ValueError(f'{what} has a control character')
    return s


SHARED_NETWORK = 'infratak'          # app.py INFRATAK_DOCKER_NETWORK: Authentik's server is on it
AUTHENTIK_INTERNAL = 'http://authentik-server-1:9000'   # same name TAK Portal uses on that network


def render_compose(db_pass, brands, directory=TRACCAR_DIR, shared_net=False):
    """`shared_net`: also join the shared infratak network, so Traccar reaches a LOCAL Authentik
    for the OIDC token and userinfo calls without going out through Caddy (ops #115)."""
    for ch in str(db_pass):
        if not (ch.isalnum()):
            raise ValueError('database password must be alphanumeric')
    # Tracker ports MUST listen on every interface: a GPS tracker reaches us from the internet.
    # Justified: only ports the operator ticked are published (brand_ports allow-list), each one is
    # opened in the host firewall by _fw_allow and closed again by _fw_remove, and the 5000-5300
    # range is never opened as a whole. The web UI and the database are NOT here (loopback / none).
    ports = ''.join(f'      - "0.0.0.0:{p}:{p}"\n' for p in brand_ports(brands))
    return _COMPOSE.format(
        postgres_image=POSTGRES_IMAGE, traccar_image=TRACCAR_IMAGE, db_container=DB_CONTAINER,
        container=CONTAINER, db_name=DB_NAME, db_user=DB_USER, db_pass=db_pass, web_port=WEB_PORT,
        osmand_port=OSMAND_PORT, brand_ports=ports, dir=directory,
        shared_member=(f'      - {SHARED_NETWORK}\n' if shared_net else ''),
        shared_def=(f'  {SHARED_NETWORK}:\n    external: true\n' if shared_net else ''))


def _origin(url):
    m = re.match(r'^(https?://[^/?#]+)', str(url or '').strip())
    return m.group(1) if m else ''


def render_config(db_pass, brands, web_url, oidc=None):
    """traccar.xml. `oidc` = (client_id, client_secret, issuer_url[, backchannel_base]) or None.
    The file holds the database password and the OIDC secret, so the caller writes it mode 600.

    No `openid.issuerUrl` on purpose (ops #115, found on a box): with it, Traccar 6.16 fetches
    Authentik's discovery document the first time a page asks /api/server, and while that fails
    (Authentik down, or a certificate Java does not trust) EVERY page answers 500, plain Traccar
    logins included. Fixed endpoint URLs make no call at start. The browser goes to the public
    authorize URL; Traccar itself calls token and userinfo at `backchannel_base` (the Docker-internal
    Authentik address), so no TLS trust and no trip out through a relay. Traccar does not check the
    ID token issuer (it reads the groups from userinfo), so the internal address is enough."""
    entries = [
        ('config.default', './conf/default.xml'),
        ('database.driver', 'org.postgresql.Driver'),
        ('database.url', f'jdbc:postgresql://db:5432/{DB_NAME}'),
        ('database.user', DB_USER),
        ('database.password', db_pass),
        # web.address is left unset: Traccar then listens on all interfaces INSIDE the container, so
        # Docker's published port (127.0.0.1 only, see the compose file) reaches it.
        ('web.port', str(WEB_PORT)),
        ('web.url', web_url),
        ('protocols.enable', protocols_enable(brands)),
        ('logger.console', 'true'),
    ]
    if oidc and all(oidc[:3]) and _origin(oidc[2]):
        public = _origin(oidc[2])
        back = (str(oidc[3]).rstrip('/') if len(oidc) > 3 and oidc[3] else '') or public
        entries += [
            ('openid.clientId', oidc[0]),
            ('openid.clientSecret', oidc[1]),
            ('openid.authUrl', f'{public}/application/o/authorize/'),
            ('openid.tokenUrl', f'{back}/application/o/token/'),
            ('openid.userInfoUrl', f'{back}/application/o/userinfo/'),
            ('openid.adminGroup', 'authentik Admins'),
            ('openid.allowRegistration', 'true'),
        ]
    body = ''.join(f"  <entry key='{_xml_escape(k)}'>{_xml_escape(_clean(v, k))}</entry>\n" for k, v in entries)
    return _CONFIG.format(entries=body)


def parse_ss_ports(text):
    """Ports in LISTEN from `ss -H -ltn` output."""
    ports = set()
    for line in (text or '').splitlines():
        cols = line.split()
        if len(cols) >= 4:
            m = re.search(r':(\d+)$', cols[3])
            if m:
                ports.add(int(m.group(1)))
    return ports


def _write_private(path, text):
    """Mode 600 from the first byte (the file holds secrets): mkstemp, fchmod, os.replace."""
    folder = os.path.dirname(path) or '.'
    fd, tmp = tempfile.mkstemp(prefix='.' + os.path.basename(path) + '.', suffix='.tmp', dir=folder)
    try:
        try:
            os.fchmod(fd, 0o600)
            view = memoryview(text.encode('utf-8'))
            while view:
                view = view[os.write(fd, view):]
        finally:
            os.close(fd)
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


# --- seams ------------------------------------------------------------------------------

def _compose(ctx, action, timeout=180):
    return ctx['_broker_compose'](TRACCAR_DIR, action, timeout=timeout)


def _compose_argv(ctx, *action):
    return ['docker', 'compose', '--project-directory', TRACCAR_DIR] + list(action)


def _host_for(ctx, s):
    """(host a tracker or phone types, is_domain). Domain when the box has an FQDN, else its IP."""
    try:
        host = (ctx['_get_service_domain'](s, 'traccar') or '').strip() if (s.get('fqdn') or '').strip() else ''
    except Exception:
        host = ''
    if host:
        return host, True
    return (s.get('server_ip') or '').strip(), False


def _web_base(ctx, s):
    host, is_domain = _host_for(ctx, s)
    if not is_domain:
        return ''
    ph = ctx.get('_pub_hostport')
    return 'https://' + (ph(host, s) if ph else host)


def _busy_ports(ctx, ports):
    r = ctx['probe_run'](['ss', '-H', '-ltn'], capture_output=True, text=True, timeout=8)
    listening = parse_ss_ports(getattr(r, 'stdout', '') or '')
    return sorted(set(ports) & listening)


def _container_running(ctx):
    try:
        r = ctx['probe_run'](['docker', 'inspect', '--format', '{{.State.Running}}', CONTAINER],
                             capture_output=True, text=True, timeout=3)
        return (r.stdout or '').strip() == 'true'
    except Exception:
        return False


def _api(method, path, body=None, auth=None, timeout=10):
    """Loopback call to Traccar's own API. Returns (status, parsed json or None)."""
    headers = {'Content-Type': 'application/json', 'Accept': 'application/json'}
    if auth:
        import base64
        headers['Authorization'] = 'Basic ' + base64.b64encode(f'{auth[0]}:{auth[1]}'.encode()).decode()
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(f'http://127.0.0.1:{WEB_PORT}{path}', data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode('utf-8', 'replace')
            return resp.status, (json.loads(raw) if raw.strip() else None)
    except urllib.error.HTTPError as e:
        return e.code, None
    except Exception:
        return 0, None


def _wait_ready(plog, timeout=240):
    start = time.time()
    while time.time() - start < timeout:
        if _api('GET', '/api/server')[0] == 200:
            return True
        time.sleep(4)
    return False


def _admin_setup(ctx, plog, s):
    """Create the first admin (Traccar makes the first registered user an administrator), then
    turn self-registration off and prove it. Runs over loopback before any vhost exists."""
    email, pw = s['traccar_admin_email'], s['traccar_admin_password']
    code, _ = _api('POST', '/api/users', {'name': 'admin', 'email': email, 'password': pw})
    if code == 200:
        plog('  ✓ Admin account created')
    # Not GET /api/session: it reads only the session cookie and answers 404 to Basic auth.
    code, _ = _api('GET', '/api/devices', auth=(email, pw))
    if code != 200:
        # Redeploy over kept data: the operator may have changed this password in Traccar.
        plog('  ⚠ The stored admin login does not work (it was changed inside Traccar). '
             'Registration could not be checked; sign in with your own admin account and turn Registration off.')
        return False
    code, srv = _api('GET', '/api/server', auth=(email, pw))
    if code == 200 and isinstance(srv, dict) and srv.get('registration') is not False:
        srv['registration'] = False
        _api('PUT', '/api/server', srv, auth=(email, pw))
    code, pub = _api('GET', '/api/server')
    if code == 200 and isinstance(pub, dict) and pub.get('registration') is False:
        plog('  ✓ Self-registration is off')
        return True
    plog('  ✗ Self-registration is still on. Turn it off in Traccar (Settings > Server).')
    return False


def _oidc(ctx, s, plog):
    fn = ctx.get('_ensure_authentik_traccar_oidc')
    base = _web_base(ctx, s)
    if not (fn and base):
        return None
    try:
        got = fn(s, base, plog=plog)
    except Exception as e:
        plog(f'  ⚠ OIDC setup error: {str(e)[:120]}')
        return None
    return got if (got and all(got)) else None


def _authentik_backchannel(ctx, s):
    """(base URL Traccar calls for token + userinfo, join the shared network?).
    Local Authentik: its container name on the infratak network (plain HTTP inside Docker, no
    certificate for Java to trust). Remote Authentik: '' = use the public HTTPS address, so the
    client secret never goes over plain HTTP between hosts."""
    try:
        up = ctx['_get_authentik_upstream'](s)
    except Exception:
        up = '127.0.0.1:9090'
    if not str(up).startswith('127.0.0.1:'):
        return '', False
    try:
        ctx['_ensure_infratak_docker_network']()
        ctx['_ensure_infratak_network_for_authentik']()
    except Exception:
        return '', False
    return AUTHENTIK_INTERNAL, True


def _converge(ctx, plog, s, brands, pull=False):
    """Write compose + traccar.xml for `brands`, start or recreate what changed, wait ready.
    Shared by deploy, update and a brand change. `s` must hold traccar_db_password."""
    os.makedirs(TRACCAR_DIR, mode=0o700, exist_ok=True)
    compose_path = os.path.join(TRACCAR_DIR, 'docker-compose.yml')
    conf_path = os.path.join(TRACCAR_DIR, 'traccar.xml')
    oidc = _oidc(ctx, s, plog)
    shared = False
    if oidc:
        back, shared = _authentik_backchannel(ctx, s)
        oidc = tuple(oidc[:3]) + (back,)
    base = _web_base(ctx, s)
    new_conf = render_config(s['traccar_db_password'], brands, base or f'http://127.0.0.1:{WEB_PORT}', oidc)
    new_compose = render_compose(s['traccar_db_password'], brands, shared_net=shared)
    try:
        old = (ctx['_read_priv'](conf_path), ctx['_read_priv'](compose_path))
    except Exception:
        old = ('', '')
    changed = old != (new_conf, new_compose)
    _write_private(conf_path, new_conf)
    _write_private(compose_path, new_compose)
    plog('✓ docker-compose.yml and traccar.xml written (mode 600)')
    if pull:
        plog('  Pulling images (Docker Hub)...')
        r = _compose(ctx, 'pull', timeout=900)
        text = (r.stdout or '') + (r.stderr or '')
        if r.returncode != 0:
            if 'toomanyrequests' in text or '429' in text:
                raise RuntimeError('Docker Hub rate limit reached (429). Wait a while, or run "docker login" on this box, then try again.')
            raise RuntimeError(f'docker compose pull failed: {text[-300:]}')
    action = 'up -d --force-recreate' if changed else 'up -d'
    r = _compose(ctx, action, timeout=600)
    if r.returncode != 0:
        text = ((r.stdout or '') + (r.stderr or ''))[-400:]
        if 'toomanyrequests' in text or '429' in text:
            raise RuntimeError('Docker Hub rate limit reached (429). Wait a while, or run "docker login" on this box, then try again.')
        raise RuntimeError(f'docker compose up failed: {text}')
    plog('  Waiting for Traccar to start (the first start builds its database)...')
    if not _wait_ready(plog):
        raise RuntimeError('Traccar did not answer on 127.0.0.1:%d in 4 minutes (see the container logs)' % WEB_PORT)
    plog('✓ Traccar is up')
    return bool(oidc)


def _open_ports(ctx, plog, old, new):
    for p in sorted(set(old) - set(new)):
        ctx['_fw_remove'](p, 'tcp')
        plog(f'  ✓ Firewall: closed {p}/tcp')
    for p in sorted(new):
        ok, msg = ctx['_fw_allow'](p, 'tcp')
        plog(f'  ✓ Firewall: opened {p}/tcp' if ok else f'  ⚠ Firewall: could not open {p}/tcp: {str(msg)[:100]}')


def _check_ports(ctx, brands, previous):
    """Refuse a ticked port that something else already listens on. Ports our own running
    container holds (a redeploy or a brand change) are not busy."""
    want = set(brand_ports(brands)) | {WEB_PORT, OSMAND_PORT}
    if _container_running(ctx):
        # Ask Docker too: a deploy that failed after its start (ops #115 box find) never saved
        # traccar_brand_ports, but its container still holds them, and the retry must not refuse.
        want -= set(previous) | {WEB_PORT, OSMAND_PORT} | _own_published_ports(ctx)
    return _busy_ports(ctx, sorted(want))


def _own_published_ports(ctx):
    """Host ports the traccar container publishes (`docker port` lines like '5027/tcp -> 0.0.0.0:5027')."""
    try:
        r = ctx['probe_run'](['docker', 'port', CONTAINER], capture_output=True, text=True, timeout=5)
    except Exception:
        return set()
    return {int(m) for m in re.findall(r'->\s*\S*:(\d+)\s*$', r.stdout or '', re.M)}


# --- lifecycle --------------------------------------------------------------------------

def detect(ctx):
    s = ctx['load_settings']()
    enabled = bool(s.get('traccar_enabled', False))
    running = _container_running(ctx)
    if running and not enabled:
        s['traccar_enabled'] = True          # self-heal: the stack runs but the flag was lost
        ctx['save_settings'](s)
        enabled = True
    return {'installed': enabled, 'running': running}


def deploy_validate(data):
    brands, err = validate_brands((data or {}).get('brands'))
    if err:
        return None, err
    return {'brands': brands}, None


def deploy(ctx, job, params):
    import secrets as _sec
    plog = _plog
    try:
        brands = list((params or {}).get('brands') or [])
        s = ctx['load_settings']()
        plog('━━━ Step 1/5: Checking Docker ━━━')
        rc, dv = ctx['_docker_probe']()
        if rc != 0:
            plog('  Docker not found — installing...')
            if not ctx['_install_docker_engine'](plog):
                raise RuntimeError('Docker install failed — see log above')
            plog('✓ Docker installed')
        else:
            plog(f'✓ Docker present: {dv}')

        plog('')
        plog('━━━ Step 2/5: Checking ports ━━━')
        busy = _check_ports(ctx, brands, s.get('traccar_brand_ports') or [])
        if busy:
            raise RuntimeError('port(s) already in use on this box: ' + ', '.join(str(p) for p in busy)
                               + '. Untick that brand or stop what uses the port.')
        plog('✓ Ports are free' + (': ' + ', '.join(str(p) for p in brand_ports(brands)) if brands else ' (no tracker brands ticked)'))

        plog('')
        plog('━━━ Step 3/5: Writing configuration and starting ━━━')
        # Passwords are stored BEFORE the first start: a retry must reuse them, or it locks the
        # operator out of its own database.
        host, is_domain = _host_for(ctx, s)
        s['traccar_db_password'] = s.get('traccar_db_password') or _sec.token_hex(16)
        s['traccar_admin_password'] = s.get('traccar_admin_password') or _sec.token_hex(12)
        s['traccar_admin_email'] = s.get('traccar_admin_email') or ('admin@' + ((s.get('fqdn') or '').strip() or 'traccar.local'))
        ctx['save_settings'](s)
        oidc_on = _converge(ctx, plog, s, brands)

        plog('')
        plog('━━━ Step 4/5: Admin account ━━━')
        _admin_setup(ctx, plog, s)

        plog('')
        plog('━━━ Step 5/5: Firewall, Caddy, registering ━━━')
        previous = list(s.get('traccar_brand_ports') or [])
        _open_ports(ctx, plog, previous, brand_ports(brands))
        s = ctx['load_settings']()
        s.update({'traccar_enabled': True, 'traccar_brands': brands, 'traccar_brand_ports': brand_ports(brands),
                  'traccar_pin': TRACCAR_PIN_REV, 'traccar_version': TRACCAR_VERSION, 'traccar_oidc': oidc_on})
        ctx['save_settings'](s)
        if is_domain:
            ctx['generate_caddyfile'](s)
            if ctx['_caddy_reload'](plog):
                plog('✓ Caddy reloaded')
        else:
            plog('  No domain set: the web UI stays on this box (127.0.0.1:%d). Set a domain to reach it and to use phone apps.' % WEB_PORT)
        plog('')
        plog('✓ Traccar deployed.')
        if is_domain:
            ph = ctx.get('_pub_hostport')
            plog(f'  Web UI: https://{ph(host, s) if ph else host}/  (admin login on the Traccar page)')
        for c in brand_cards(brands, host or '<this box>'):
            plog(f'  {c["name"]}: server {c["server"]}, port {c["port"]}, {c["protocol"]}')
        job.update({'running': False, 'complete': True, 'error': False})
    except Exception as exc:
        plog(f'ERROR: {exc}')
        job.update({'running': False, 'complete': False, 'error': True})


def uninstall(ctx, job, params):
    """Compose down, firewall, Caddy and Authentik off. Data volumes (positions, accounts) are
    KEPT unless params['delete_data'] is true; the passwords stay in settings while the data stays."""
    steps = []
    delete = bool((params or {}).get('delete_data') is True)
    s = ctx['load_settings']()
    if os.path.exists(os.path.join(TRACCAR_DIR, 'docker-compose.yml')):
        _compose(ctx, 'down --remove-orphans' + (' -v' if delete else ''), timeout=120)
        steps.append('Containers stopped and removed' + (' (data deleted)' if delete else ' (data kept)'))
    for p in s.get('traccar_brand_ports') or []:
        ctx['_fw_remove'](p, 'tcp')
    steps.append('Tracker ports closed')
    s['traccar_enabled'] = False
    s['traccar_brands'] = []
    s['traccar_brand_ports'] = []
    s['traccar_oidc'] = False
    if delete:
        for k in ('traccar_db_password', 'traccar_admin_password', 'traccar_admin_email', 'traccar_pin', 'traccar_version'):
            s.pop(k, None)
    ctx['save_settings'](s)
    for name in ('traccar.xml',) + (('docker-compose.yml',) if delete else ()):
        try:
            os.unlink(os.path.join(TRACCAR_DIR, name))
        except OSError:
            pass
    if delete:
        shutil.rmtree(TRACCAR_DIR, ignore_errors=True)
    ctx['generate_caddyfile'](s)
    ctx['_caddy_reload']()
    steps.append('Caddy subdomain removed')
    dereg = ctx.get('_deregister_authentik_oauth2_app')
    if dereg:
        try:
            dereg(s, 'traccar', 'Traccar OIDC')
            steps.append('Authentik application removed')
        except Exception:
            pass
    return {'success': True, 'steps': steps}


# --- update / brand change ---------------------------------------------------------------

_update_status = {'running': False, 'complete': False, 'error': False, 'log': []}


#: Bytes read back from the db container per `docker exec`. ⚠️ **Never the whole dump at once.**
#: On a non-root console `docker` is the broker shim: the broker returns a command's WHOLE stdout,
#: base64-encoded, in one reply capped at 32 MiB (`MAX_MSG`). A Traccar database with months of
#: positions is past that, and every Update would stop at its backup with "response exceeds
#: MAX_MSG". Same size as ATLAS (`atlas_backup.CHUNK`, CORAZ, Dec 5 2026).
BACKUP_CHUNK = 8 * 1024 * 1024
#: Where pg_dump writes INSIDE the db container before it is read back in parts. Fixed name:
#: one update runs at a time, and a stale file is overwritten.
BACKUP_STAGE = '/tmp/infratak-traccar-backup.dump'


def _backup(ctx, plog):
    """pg_dump -Fc inside the db container, staged there, then read back in BACKUP_CHUNK parts
    into ~/traccar/backups (dir 700, file 600).
    Raises when it fails: an update never runs without a restore point."""
    bdir = os.path.join(TRACCAR_DIR, 'backups')
    os.makedirs(bdir, mode=0o700, exist_ok=True)
    os.chmod(bdir, 0o700)
    stamp = time.strftime('%Y%m%d-%H%M%S')
    dest = os.path.join(bdir, f'traccar-{stamp}.dump')

    def run(argv, timeout):
        r = subprocess.run(ctx['_sudo_wrap'](argv), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           timeout=timeout)
        return r.returncode, r.stdout or b'', (r.stderr or b'').decode('utf-8', 'replace')[-200:]

    def fail(why):
        raise RuntimeError('database backup failed: ' + why)

    # The parts go into OUR file: it belongs to the console user from the start and is mode 600.
    # (docker cp made a root-owned file; the console, which is not root, then could not chmod it.)
    fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    ok = False
    try:
        with os.fdopen(fd, 'wb') as out:
            rc, _, err = run(['docker', 'exec', DB_CONTAINER, 'sh', '-c', 'pg_dump -U "$1" -d "$2" -Fc -f "$3"',
                              'sh', DB_USER, DB_NAME, BACKUP_STAGE], 1800)
            if rc != 0:
                fail(err)
            rc, so, err = run(['docker', 'exec', DB_CONTAINER, 'sh', '-c', 'wc -c < "$1"', 'sh', BACKUP_STAGE], 60)
            if rc != 0:
                fail('cannot read the dump size: ' + err)
            try:
                total = int(so.decode('ascii', 'replace').strip())
            except ValueError:
                fail('cannot read the dump size: %r' % (so[:80],))
            if total <= 0:
                fail('the dump is empty')
            got = index = 0
            while got < total:
                want = min(BACKUP_CHUNK, total - got)
                rc, part, err = run(['docker', 'exec', DB_CONTAINER, 'sh', '-c',
                                     'dd if="$1" bs="$2" skip="$3" count=1 2>/dev/null', 'sh',
                                     BACKUP_STAGE, str(BACKUP_CHUNK), str(index)], 300)
                if rc != 0:
                    fail('reading part %d of the dump: %s' % (index, err))
                if len(part) != want:
                    fail('part %d of the dump is %d bytes, expected %d' % (index, len(part), want))
                out.write(part)
                got += want
                index += 1
        ok = True
    finally:
        try:
            run(['docker', 'exec', DB_CONTAINER, 'rm', '-f', BACKUP_STAGE], 60)
        except Exception:
            pass
        if not ok:
            try:
                os.unlink(dest)
            except OSError:
                pass
    dumps = sorted(f for f in os.listdir(bdir) if f.startswith('traccar-') and f.endswith('.dump'))
    for old in dumps[:-3]:
        try:
            os.unlink(os.path.join(bdir, old))
        except OSError:
            pass
    plog(f'✓ Backup saved: {dest}')


def _run_update(ctx, brands=None):
    global _update_status
    log = []

    def plog(msg):
        log.append(msg)
        _update_status['log'] = list(log)
    try:
        s = ctx['load_settings']()
        if not s.get('traccar_db_password'):
            raise RuntimeError('Traccar is not deployed on this box')
        use = list(s.get('traccar_brands') or []) if brands is None else brands
        old_ports = list(s.get('traccar_brand_ports') or [])
        if brands is None:
            plog('━━━ Step 1/3: Backing up the database ━━━')
            _backup(ctx, plog)
        else:
            busy = _check_ports(ctx, use, old_ports)
            if busy:
                raise RuntimeError('port(s) already in use on this box: ' + ', '.join(str(p) for p in busy))
        plog('')
        plog('━━━ Applying configuration ━━━')
        oidc_on = _converge(ctx, plog, s, use, pull=(brands is None))
        _open_ports(ctx, plog, old_ports, brand_ports(use))
        s = ctx['load_settings']()
        s.update({'traccar_brands': use, 'traccar_brand_ports': brand_ports(use), 'traccar_oidc': oidc_on})
        if brands is None:
            s.update({'traccar_pin': TRACCAR_PIN_REV, 'traccar_version': TRACCAR_VERSION})
        ctx['save_settings'](s)
        plog('✓ Done')
        _update_status.update({'running': False, 'complete': True, 'error': False})
    except Exception as exc:
        plog(f'ERROR: {exc}')
        _update_status.update({'running': False, 'complete': False, 'error': str(exc)})


def _run_update_recorded(ctx, brands=None):
    start, finish = ctx.get('mod_result_start'), ctx.get('tracked_finish')
    if callable(start):
        start('traccar', 'update', '', '')
    exc = None
    try:
        return _run_update(ctx, brands)
    except Exception as e:
        exc = e
        raise
    finally:
        if callable(finish):
            finish('traccar', _update_status, _update_status.get('log'), exc=exc)


def get_version_info(ctx):
    s = ctx['load_settings']()
    installed = bool(s.get('traccar_enabled'))
    return {'version': s.get('traccar_version') or '', 'latest': TRACCAR_VERSION,
            'update_available': bool(installed and s.get('traccar_pin') != TRACCAR_PIN_REV)}


def page_info(ctx):
    """Everything the page shows, computed on the server so the text is the tested text."""
    s = ctx['load_settings']()
    host, is_domain = _host_for(ctx, s)
    brands = [b for b in (s.get('traccar_brands') or []) if b in TRACCAR_BRANDS]
    base = _web_base(ctx, s)
    return {
        'installed': bool(s.get('traccar_enabled')),
        'host': host, 'is_domain': is_domain, 'web_url': base,
        'brands': brands, 'cards': brand_cards(brands, host or '<your domain>'),
        'catalog': [{'key': k, 'name': v['name'], 'port': v['port']} for k, v in TRACCAR_BRANDS.items()],
        'osmand_url': f'{base}/osmand' if base else '',
        'admin_email': s.get('traccar_admin_email', ''),
        'oidc': bool(s.get('traccar_oidc')),
        'version': s.get('traccar_version') or '', 'latest': TRACCAR_VERSION,
    }


def register(ctx):
    from flask import request, jsonify

    def deploy_status_view():
        job = job_state('traccar')
        return jsonify({'running': job['running'], 'complete': job['complete'],
                        'error': job['error'], 'log': list(job['log'])})

    def logs_view():
        try:
            r = subprocess.run(ctx['_sudo_wrap'](['docker', 'logs', LOG_TIMESTAMPS_FLAG, '--tail', '200', CONTAINER]),
                               capture_output=True, text=True, timeout=15)
            shown = format_lines((r.stdout + r.stderr).splitlines()[-200:])
            return jsonify({'lines': shown['entries'], 'last_line_at': shown['last_line_at']})
        except Exception as e:
            return jsonify({'lines': [], 'error': str(e)})

    def info_view():
        return jsonify(page_info(ctx))

    def credentials_view():
        # The admin login is shown on the page behind the console login, like TVR's.
        s = ctx['load_settings']()
        return jsonify({'email': s.get('traccar_admin_email', ''), 'password': s.get('traccar_admin_password', '')})

    def start_thread(brands):
        global _update_status
        if _update_status.get('running'):
            return jsonify({'started': False, 'error': 'Another change is already running'})
        _update_status = {'running': True, 'complete': False, 'error': False, 'log': []}
        threading.Thread(target=_run_update_recorded, args=(ctx, brands), daemon=True).start()
        return jsonify({'started': True})

    def update_view():
        return start_thread(None)

    def brands_view():
        brands, err = validate_brands((request.get_json(silent=True) or {}).get('brands'))
        if err:
            return jsonify({'error': err}), 400
        if not ctx['load_settings']().get('traccar_enabled'):
            return jsonify({'error': 'Traccar is not deployed'}), 400
        return start_thread(brands)

    def update_status_view():
        return jsonify(_update_status)

    register_module({
        'key': 'traccar',
        'api_base': '/api/traccar',
        'name': 'Traccar',
        'description': 'GPS tracking server — phone apps and hardware trackers (Teltonika and more)',
        'icon': '\U0001F4CD',   # pin, as an escape (Edit-tool surrogate trap)
        'route': '/traccar',
        'template': 'traccar.html',
        'priority': 14,
        'detect': detect,
        'deploy': deploy,
        'deploy_validate': deploy_validate,
        'uninstall': uninstall,
        'control_map': {
            'start':   lambda c: _compose_argv(c, 'up', '-d'),
            'stop':    lambda c: _compose_argv(c, 'stop'),
            'restart': lambda c: _compose_argv(c, 'restart'),
        },
        'extra_routes': [
            {'url': '/api/traccar/deploy-status', 'methods': ['GET'], 'endpoint': 'traccar_deploy_status', 'view': deploy_status_view},
            {'url': '/api/traccar/logs', 'methods': ['GET'], 'endpoint': 'traccar_logs', 'view': logs_view},
            {'url': '/api/traccar/info', 'methods': ['GET'], 'endpoint': 'traccar_info', 'view': info_view},
            {'url': '/api/traccar/credentials', 'methods': ['GET'], 'endpoint': 'traccar_credentials', 'view': credentials_view},
            {'url': '/api/traccar/brands', 'methods': ['POST'], 'endpoint': 'traccar_brands', 'view': brands_view},
            {'url': '/api/traccar/update', 'methods': ['POST'], 'endpoint': 'traccar_update', 'view': update_view},
            {'url': '/api/traccar/update-status', 'methods': ['GET'], 'endpoint': 'traccar_update_status', 'view': update_status_view},
        ],
        # Opened in the firewall ONLY while a brand is ticked; listed so the relay forwards them.
        # A literal list: tests/test_relay_forwards_module_ports.py reads it with ast. A test below
        # keeps it equal to TRACCAR_BRANDS.
        'ports': ['5027/tcp', '5023/tcp', '5013/tcp', '5004/tcp', '5020/tcp', '5011/tcp', '5093/tcp'],
        'service_units': [],
        'settings_keys': ['traccar_enabled', 'traccar_brands', 'traccar_brand_ports', 'traccar_db_password',
                          'traccar_admin_email', 'traccar_admin_password', 'traccar_pin', 'traccar_version',
                          'traccar_oidc', 'traccar_domain'],
    })
