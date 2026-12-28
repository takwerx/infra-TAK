#!/usr/bin/env python3
"""Lightweight health endpoint for a TAK Server database server (Server One).
Deployed by Guard Dog in two-server mode. Listens on port 8080 and exposes
/health which checks PostgreSQL cluster status and cot database reachability.
No dependencies beyond Python 3 stdlib + psql on the host.

Port 8080 is open to the network, so one caller must not be able to make this answer late
or not at all, because then Guard Dog reports a healthy database as down (ops #2206, the
same rules as the console's health endpoint, ops #815):
- each connection has its own thread, a socket timeout and a deadline for the whole
  request, so a caller that sends nothing, or one byte now and then, holds one thread
  for a few seconds, not the whole service;
- the number of connections served at once is capped, in total and per outside address;
  one over a cap is closed;
- a request line or header block that is too long is refused;
- the answer is kept for a few seconds, so a steady caller does not start sudo, psql and
  df for every request; and while one caller waits for new checks, the others get the
  last answer at once.

Who gets an answer (ops #2843). The console installs CONF_PATH (root only) next to this
file: a shared token and the addresses to listen on.
- A caller on this box itself (127.0.0.1) needs no token: the console's check over SSH and
  the database-server update check ask from here.
- Every other caller must send the token in the X-Guarddog-Token header. Without the
  right token the answer is 401 for every path and method, with no health data. With no
  token installed, no caller from the network gets an answer.
- The answer carries "agent_auth" ("token", or "unset" when no token is installed), so the
  console can tell this agent from an older one that has no sign-in.
- With addresses in the file, the agent listens on 127.0.0.1 and on those only, not on
  every address of the box. With none it listens on every address, as before."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import subprocess, json, os, glob, hmac, ipaddress, shutil, socket, socketserver, sys, threading, time

PORT = 8080
CONF_PATH = '/opt/tak-guarddog/db-health-agent.conf'
TOKEN_HEADER = 'X-Guarddog-Token'
TOKEN_MIN_LEN = 32         # a shorter token counts as not set

REQUEST_TIMEOUT_S = 5      # per read or write on a connection
REQUEST_DEADLINE_S = 20    # per connection, from accept to the end of the answer (the checks
                           # below may take up to 5 + 10 + 5 s)
CACHE_TTL_S = 3            # one set of checks answers every caller for this long
MAX_CONNECTIONS = 64       # served at once
MAX_PER_ADDRESS = 4        # served at once for one outside address (this box itself is
                           # not counted)
MAX_REQUEST_LINE = 2048    # bytes; a longer request line gets 414 (see the handler)
MAX_HEADER_BYTES = 8192    # all header lines together
MAX_HEADERS = 50

_cache_lock = threading.Lock()
_cache = {'at': None, 'checks': None}
_slots_lock = threading.Lock()
_slots = {'total': 0, 'by_address': {}}


def _find_pg_bin(name):
    """Resolve a PostgreSQL client binary. On Debian it's on PATH, but on RHEL/Rocky the
    PGDG packages install it under /usr/pgsql-*/bin — which is NOT on the systemd service's
    PATH, so a bare `pg_isready`/`psql` raised FileNotFoundError and crashed /health."""
    p = shutil.which(name)
    if p:
        return p
    for base in sorted(glob.glob('/usr/pgsql-*/bin'), reverse=True) + \
            sorted(glob.glob('/usr/lib/postgresql/*/bin'), reverse=True):
        cand = os.path.join(base, name)
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return name  # fall back to bare name (may fail; the check below catches it)


_PG_ISREADY = _find_pg_bin('pg_isready')
_PSQL = _find_pg_bin('psql')


def load_conf(path=None):
    """The token and the listen addresses from the file the console installs. A file that
    is missing, unreadable or not as expected gives no token and no addresses: then no
    network caller is answered, and the agent listens as it always did."""
    conf = {'token': '', 'bind': []}
    try:
        with open(path or CONF_PATH, encoding='utf-8') as f:
            raw = json.load(f)
    except (OSError, ValueError):
        return conf
    if not isinstance(raw, dict):
        return conf
    token = raw.get('token')
    if isinstance(token, str) and len(token.strip()) >= TOKEN_MIN_LEN:
        conf['token'] = token.strip()
    bind = raw.get('bind')
    for item in bind if isinstance(bind, list) else []:
        try:
            address = ipaddress.IPv4Address(str(item).strip())
        except ValueError:
            continue
        if address.is_unspecified or address.is_loopback or address.is_multicast:
            continue
        if str(address) not in conf['bind']:
            conf['bind'].append(str(address))
    return conf


_CONF = load_conf()


def listen_addresses(conf=None):
    """Where to listen: every address when the file names none, else this box itself and
    the named ones."""
    bind = (_CONF if conf is None else conf).get('bind') or []
    return ['127.0.0.1'] + list(bind) if bind else ['0.0.0.0']


def token_ok(sent):
    """True when a token is installed and `sent` is that token."""
    want = _CONF.get('token') or ''
    if not want or not isinstance(sent, str):
        return False
    return hmac.compare_digest(sent.strip().encode('utf-8', 'replace'), want.encode('utf-8'))


def _is_loopback(address):
    return address.startswith('127.') or address in ('::1', '::ffff:127.0.0.1')


def take_slot(address):
    """True when this connection may be served. Every True needs one give_slot()."""
    with _slots_lock:
        if _slots['total'] >= MAX_CONNECTIONS:
            return False
        if not _is_loopback(address):
            if _slots['by_address'].get(address, 0) >= MAX_PER_ADDRESS:
                return False
            _slots['by_address'][address] = _slots['by_address'].get(address, 0) + 1
        _slots['total'] += 1
        return True


def give_slot(address):
    with _slots_lock:
        _slots['total'] = max(0, _slots['total'] - 1)
        if not _is_loopback(address):
            left = _slots['by_address'].get(address, 0) - 1
            if left > 0:
                _slots['by_address'][address] = left
            else:
                _slots['by_address'].pop(address, None)


def run_checks():
    checks = {}
    # PostgreSQL cluster running. As postgres, like the psql below: run as this service's
    # user (root) it connected as role "root", which does not exist, and the server logged
    # `FATAL: role "root" does not exist` on every /health poll (ops #132).
    try:
        r = subprocess.run(['sudo', '-u', 'postgres', _PG_ISREADY, '-q'],
                           capture_output=True, timeout=5, cwd='/')
        checks['pg_ready'] = r.returncode == 0
    except Exception as e:
        checks['pg_ready'] = False
        # The type only: the text of a timeout names the program path and the account.
        checks['pg_ready_err'] = type(e).__name__

    # cot database exists and is accessible
    try:
        r = subprocess.run(
            ['sudo', '-u', 'postgres', _PSQL, '-lqt'],
            capture_output=True, text=True, timeout=10, cwd='/'
        )
        checks['cot_db'] = 'cot' in (r.stdout or '') if r.returncode == 0 else False
    except Exception as e:
        checks['cot_db'] = False
        checks['cot_db_err'] = type(e).__name__

    # Disk usage on root
    try:
        r = subprocess.run(['df', '--output=pcent', '/'], capture_output=True, text=True, timeout=5)
        pct = int(r.stdout.strip().split('\n')[-1].strip().rstrip('%'))
        checks['disk_ok'] = pct < 90
        checks['disk_pct'] = pct
    except Exception:
        checks['disk_ok'] = True
        checks['disk_pct'] = -1

    checks['healthy'] = bool(checks.get('pg_ready') and checks.get('cot_db') and checks.get('disk_ok'))
    return checks


def _safe_run_checks():
    # A missing binary / unexpected error must NEVER crash the handler — that drops the
    # TCP connection (curl 000) and Guard Dog can't tell "unhealthy" from "agent broken".
    try:
        return run_checks()
    except Exception as e:
        return {'healthy': False, 'error': type(e).__name__}


def cached_checks():
    """The checks, at most CACHE_TTL_S old when nobody is running them. One caller at a
    time runs them; callers that arrive meanwhile get the last answer at once (only
    before the first answer exists do they wait for it)."""
    answer, at = _cache['checks'], _cache['at']
    if answer is not None and time.monotonic() - at < CACHE_TTL_S:
        return dict(answer)
    if not _cache_lock.acquire(blocking=answer is None):
        return dict(answer)
    try:
        if _cache['at'] is None or time.monotonic() - _cache['at'] >= CACHE_TTL_S:
            fresh = _safe_run_checks()
            _cache['checks'], _cache['at'] = fresh, time.monotonic()
        return dict(_cache['checks'])
    finally:
        _cache_lock.release()


class DBHealthHandler(BaseHTTPRequestHandler):
    timeout = REQUEST_TIMEOUT_S     # socket timeout, set by StreamRequestHandler.setup()

    def version_string(self):
        # The Server header of every answer, a refusal too. Not the Python version.
        return 'tak-db-health'

    def setup(self):
        super().setup()
        # The socket timeout is per read, so a caller that sends one byte every few
        # seconds would never reach it. This ends the connection whatever it does.
        self._deadline = threading.Timer(REQUEST_DEADLINE_S, self._too_slow)
        self._deadline.daemon = True
        self._deadline.start()

    def _too_slow(self):
        try:
            self.connection.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def finish(self):
        self._deadline.cancel()
        try:
            super().finish()
        except OSError:
            pass

    def handle_one_request(self):
        # The standard reader accepts a request line of 64 KiB and 100 headers of 64 KiB.
        # Read the request line here with a smaller limit; parse_request() reads the
        # headers, and they are checked after it (see parse_request).
        try:
            self.raw_requestline = self.rfile.readline(MAX_REQUEST_LINE + 1)
            if len(self.raw_requestline) > MAX_REQUEST_LINE:
                self.requestline = ''
                self.request_version = ''
                self.command = ''
                self.send_error(414)
                self.close_connection = True
                return
            if not self.raw_requestline:
                self.close_connection = True
                return
            if not self.parse_request():
                return
            mname = 'do_' + self.command
            if not hasattr(self, mname):
                # Not GET or HEAD. A caller without the token gets the same 401 as for
                # any other request, not a different answer for each method.
                if not self._authorized():
                    self._refuse()
                else:
                    self.send_error(501, "Unsupported method (%r)" % self.command)
                return
            getattr(self, mname)()
            self.wfile.flush()
        except (socket.timeout, OSError):
            self.close_connection = True

    def parse_request(self):
        # http.client.parse_headers() already refuses more than 100 headers and a header
        # line over 64 KiB. Cap it lower: this endpoint reads one short header (the token).
        ok = super().parse_request()
        if ok and (len(self.headers.keys()) > MAX_HEADERS
                   or sum(len(k) + len(v) for k, v in self.headers.items()) > MAX_HEADER_BYTES):
            self.send_error(431)
            return False
        return ok

    def log_message(self, format, *args):
        pass

    def _check(self):
        return run_checks()

    def _safe_check(self):
        return cached_checks()

    def _authorized(self):
        """This box itself, or a caller with the token. Checked before anything else is
        done for the request, so a refused caller starts no check and learns no path."""
        if _is_loopback(self.client_address[0]):
            return True
        return token_ok(self.headers.get(TOKEN_HEADER))

    def _refuse(self, body=True):
        self.send_response(401)
        self.send_header('Content-type', 'text/plain')
        self.end_headers()
        if body:
            self.wfile.write(b'Unauthorized\n')
        self.close_connection = True

    def do_HEAD(self):
        if not self._authorized():
            return self._refuse(body=False)
        checks = self._safe_check()
        self.send_response(200 if checks.get('healthy') else 503)
        self.send_header('Content-type', 'application/json')
        self.end_headers()

    def do_GET(self):
        if not self._authorized():
            return self._refuse()
        if self.path == '/health':
            checks = self._safe_check()
            checks['agent_auth'] = 'token' if _CONF.get('token') else 'unset'
            self.send_response(200 if checks.get('healthy') else 503)
            self.send_header('Content-type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps(checks).encode() + b'\n')
        else:
            self.send_response(404)
            self.send_header('Content-type', 'text/plain')
            self.end_headers()
            self.wfile.write(b'Not Found\n')


class DBHealthServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64

    def server_bind(self):
        # A named address may not be up yet when the box starts (the unit only waits for
        # network.target). IP_FREEBIND lets the bind work now; callers get in once it is up.
        if sys.platform.startswith('linux') and self.server_address[0] not in ('0.0.0.0', '127.0.0.1'):
            try:
                self.socket.setsockopt(socket.IPPROTO_IP, getattr(socket, 'IP_FREEBIND', 15), 1)
            except OSError:
                pass
        # Not HTTPServer.server_bind(): it also looks up a name for the address. For a named
        # address that is a DNS query, and on a box with no resolver in reach the agent would
        # answer nobody until it times out. Nothing here uses the name.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]

    def process_request(self, request, client_address):
        if not take_slot(client_address[0]):
            self.shutdown_request(request)      # over a cap: close, start no thread
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            give_slot(client_address[0])
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            give_slot(client_address[0])

    def handle_error(self, request, client_address):
        # A caller that timed out or hung up is not worth a line; anything else is.
        exc = sys.exc_info()[1]
        if not isinstance(exc, OSError):
            print('db health agent error: %s: %s' % (type(exc).__name__, str(exc)[:200]),
                  file=sys.stderr, flush=True)


def make_servers(addresses, port=PORT):
    """One server per address. If one of the named addresses cannot be bound, listen on
    every address instead: the token still decides who gets an answer."""
    servers = []
    try:
        for address in addresses:
            servers.append(DBHealthServer((address, port), DBHealthHandler))
    except OSError as e:
        for server in servers:
            server.server_close()
        if list(addresses) == ['0.0.0.0']:
            raise
        print('db health agent: could not listen on %s (%s); listening on every address'
              % (', '.join(addresses), type(e).__name__), file=sys.stderr, flush=True)
        servers = [DBHealthServer(('0.0.0.0', port), DBHealthHandler)]
    return servers


def serve(servers):
    """Serve them all; return when one of them stops (systemd then starts the agent again)."""
    threads = [threading.Thread(target=server.serve_forever, daemon=True) for server in servers]
    for thread in threads:
        thread.start()
    while all(thread.is_alive() for thread in threads):
        time.sleep(1)


if __name__ == '__main__':
    serve(make_servers(listen_addresses()))
