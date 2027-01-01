"""offbox_logs: collect TAK Server, sign-in and system log lines for off-box shipping (ops #2979, part 2).

The console's W7 shipper already sends its own audit trail to a syslog or S3 Object-Lock sink.
This module adds a second feed for the same sink: new lines from the TAK Server logs, the
Authentik sign-in log, sshd/sudo (auth.log, secure or the journal) and fail2ban.

Rules this module keeps (each one has a test):
  * Read only. It opens log files for reading and runs one read-only command (journalctl).
  * New lines only. On the first look at a source it starts at the end: no history is sent.
  * It never loses a line it could read. The read position moves only after the lines are in
    the spool. A full spool PAUSES reading (position stays); it never drops.
  * A half-written line waits for its newline. A rotated or truncated file is read from its start.
  * A line is scrubbed of passwords, tokens and keys before it is spooled.
  * Every source reports its state (ok, missing, unreadable) so a silent gap cannot hide.

This module imports nothing from app.py. The console gives it paths, a command runner and the
spool locations.
"""
import json
import os
import ipaddress
import re
import stat
import threading
import time
from datetime import datetime, timezone

SPOOL_CAP_BYTES = 64 * 1024 * 1024      # reading pauses at this size (nothing is dropped)
READ_BYTES = 1024 * 1024                # most bytes read from one source in one cycle
READ_LINES = 2000                       # most lines taken from one source in one cycle
SHIP_BATCH_LINES = 2000                 # most lines in one send (one S3 object)
SHIP_BATCH_BYTES = 1024 * 1024
MAX_DETAIL = 1000                       # characters kept of one line

# ---- scrub ---------------------------------------------------------------------------------
_KEYWORDS = (r'pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|'
             r'session[_-]?id|credential')
# key=value where the key NAME holds a secret word (db_password, client_secret, accessToken, ...).
# No leading [\w.-]*: it would make a long line of word characters cost time in the square.
_SECRET_RE = re.compile(
    r'(?i)((?:' + _KEYWORDS + r')[\w.-]{0,40})(["\']?\s*[:=]\s*)((?:basic|bearer)\s+)?'
    r'(?:"[^"]*"|\'[^\']*\'|[^\s,;&"\'}]+)')
# header-like keys: an unquoted value runs to the end of the line (Cookie: a=1; b=2)
_HEADER_RE = re.compile(
    r'(?i)\b(authorization|cookie|set-cookie)\b(["\']?\s*[:=]\s*)(?:"[^"]*"|\'[^\']*\'|[^\r\n]*)')
_CLI_RE = re.compile(r'(?i)(--(?:' + _KEYWORDS + r')[\w-]{0,40}[ =]+)(?!-)\S+')
_URLCRED_RE = re.compile(r'(?i)(\b[a-z][a-z0-9+.-]*://[^\s:/@]+:)[^\s@/]+(@)')
_BEARER_RE = re.compile(r'(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}')


SCRUB_INPUT_MAX = 4000      # the scrub never sees more than this (records keep 1000 characters)


def scrub(text):
    """Remove the value after password/token/secret/key/authorization words."""
    text = text[:SCRUB_INPUT_MAX]
    text = _HEADER_RE.sub(lambda m: m.group(1) + m.group(2) + '***', text)
    text = _SECRET_RE.sub(lambda m: m.group(1) + m.group(2) + '***', text)
    text = _CLI_RE.sub(lambda m: m.group(1) + '***', text)
    text = _URLCRED_RE.sub(lambda m: m.group(1) + '***' + m.group(2), text)
    return _BEARER_RE.sub(lambda m: m.group(1) + ' ***', text)


# ---- line filters: a line -> record dict, or None to drop it -------------------------------
_IP_RE = re.compile(r'\b(\d{1,3}(?:\.\d{1,3}){3})\b')
_LEVEL_RE = re.compile(r'\b(WARN|WARNING|ERROR|FATAL|SEVERE)\b')
_TAK_AUTH_RE = re.compile(r'(?i)authenticat|unauthori[sz]ed|access denied|login|certificate|invalid user')
_SUB_RE = re.compile(r'Set client for subscription: \S+ to (?P<callsign>.*?) \((?P<uid>[^()\s]+)\) source=(?P<ip>[^:\s]+)')
_HS_RE = re.compile(r'NioNettyServerHandler error\..*?Remote address: (?P<ip>[^;\s]+);')
_SSH_RE = re.compile(r'(?P<what>Accepted|Failed) (?P<method>\S+) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)')
_SSH_INVALID_RE = re.compile(r'Invalid user (?P<user>\S*) from (?P<ip>\S+)')
_SUDO_RE = re.compile(r'sudo(?:\[\d+\])?:\s+(?P<user>\S+)\s*:')
_SUDO_SESSION_RE = re.compile(r'pam_unix\(sudo(?:-i)?:session\): session (?:opened|closed) for user \S+'
                              r'(?: by (?P<by>[^\s(]+))?')
_F2B_RE = re.compile(r'\b(?P<act>Ban|Unban)\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})')


def _now():
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


_CTRL_RE = re.compile(r'[\x00-\x1f\x7f]')
MAX_USER = 128


def _clean_ip(ip):
    """Only a real IP address is kept: the field comes from attacker-influenced text."""
    try:
        return str(ipaddress.ip_address(str(ip).strip()))
    except ValueError:
        return ''


def _rec(event, detail, user='', ip='', source=''):
    """One record. Every field is cut to a fixed size, so one record can never outgrow a batch."""
    return {'ts': _now(), 'user': _CTRL_RE.sub(' ', scrub(str(user)))[:MAX_USER], 'ip': _clean_ip(ip),
            'event': _CTRL_RE.sub(' ', str(event))[:80],
            'detail': _CTRL_RE.sub(' ', scrub(detail.strip()))[:MAX_DETAIL], 'source': source}


def filter_tak(line):
    m = _SUB_RE.search(line)
    if m:
        return _rec('tak:client-connect', line, m.group('callsign'), m.group('ip'))
    m = _HS_RE.search(line)
    if m:
        return _rec('tak:handshake-failed', line, '', m.group('ip'))
    lv = _LEVEL_RE.search(line)
    if lv:
        ipm = _IP_RE.search(line)
        ev = 'tak:error' if lv.group(1) in ('ERROR', 'FATAL', 'SEVERE') else 'tak:warn'
        return _rec(ev, line, '', ipm.group(1) if ipm else '')
    if _TAK_AUTH_RE.search(line):
        ipm = _IP_RE.search(line)
        return _rec('tak:auth', line, '', ipm.group(1) if ipm else '')
    return None


def filter_auth(line):
    """sshd and sudo lines from auth.log, secure or the journal."""
    m = _SSH_RE.search(line)
    if m:
        ev = 'ssh:accepted' if m.group('what') == 'Accepted' else 'ssh:failed'
        return _rec(ev, line, m.group('user'), m.group('ip'))
    m = _SSH_INVALID_RE.search(line)
    if m:
        return _rec('ssh:invalid-user', line, m.group('user'), m.group('ip'))
    m = _SUDO_SESSION_RE.search(line)
    if m:       # pam_unix(sudo:session): session opened for user root(uid=0) by labadmin(uid=1000)
        return _rec('sudo:session', line, m.group('by') or '')
    m = _SUDO_RE.search(line)
    if m:
        return _rec('sudo:command', line, m.group('user'))
    if 'sshd' in line and ('session opened' in line or 'session closed' in line
                           or 'Connection closed by authenticating' in line):
        ipm = _IP_RE.search(line)
        return _rec('ssh:session', line, '', ipm.group(1) if ipm else '')
    return None


def filter_fail2ban(line):
    m = _F2B_RE.search(line)
    if m:
        return _rec('fail2ban:' + m.group('act').lower(), line, '', m.group('ip'))
    return None


def filter_authentik(line):
    """/var/log/authentik/auth.log holds JSON lines. The exact keys differ by version, so read
    several names and keep any line that looks like a sign-in or token event."""
    s = line.strip()
    if not s:
        return None
    try:
        o = json.loads(s)
    except ValueError:
        o = None
    if isinstance(o, dict):
        ev = str(o.get('event') or o.get('action') or '')
        blob = ev.lower()
        if not re.search(r'login|logout|auth|password|token|mfa|session|denied|fail', blob):
            return None
        user = str(o.get('username') or o.get('user') or (o.get('context') or {}).get('username') or '')
        ip = str(o.get('client_ip') or o.get('remote_ip') or o.get('ip') or '')
        return _rec('authentik:' + (ev[:60] or 'event'), s, user, ip)
    if re.search(r'(?i)login|authenticat|password|denied|failed', s):
        ipm = _IP_RE.search(s)
        return _rec('authentik:event', s, '', ipm.group(1) if ipm else '')
    return None


# ---- file tail -----------------------------------------------------------------------------
def read_new(path, st, max_bytes=READ_BYTES, max_lines=READ_LINES):
    """New whole lines of `path` since position `st`.
    Returns (lines, new_state, status); status is 'ok', 'missing' or 'unreadable'.
    A source seen for the first time starts at its end (no history)."""
    try:
        # O_NOFOLLOW: a log path that is a symbolic link is refused (ELOOP). The TAK log folder is
        # owned by the tak account; a root console must not read a link that account planted (ops #3127).
        # O_NONBLOCK: opening a planted named pipe must not hang the collector thread (no effect on files).
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return [], st, 'missing'
    except OSError:                         # includes ELOOP (a link) and permission errors
        return [], st, 'unreadable'
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):   # a pipe, device or folder is not a log file
            os.close(fd)
            return [], st, 'unreadable'
        f = os.fdopen(fd, 'rb')
    except OSError:
        os.close(fd)
        return [], st, 'unreadable'
    with f:
        try:
            ino, size = fst.st_ino, fst.st_size
            if not st or 'offset' not in st:
                return [], {'inode': ino, 'offset': size}, 'ok'
            off = int(st.get('offset') or 0)
            if st.get('inode') != ino or size < off:
                off = 0                     # rotated or truncated: read the new file from its start
            if size == off:
                return [], {'inode': ino, 'offset': off}, 'ok'
            f.seek(off)
            data = f.read(max_bytes)
        except OSError:
            return [], st, 'unreadable'
    lines, used = [], 0
    parts = data.split(b'\n')
    parts.pop()                             # the text after the last newline is half written: wait
    for raw in parts:                       # split on \n only: a stray \r must not stall the source
        used += len(raw) + 1
        lines.append(raw.decode('utf-8', 'replace').rstrip('\r'))
        if len(lines) >= max_lines:
            break
    if not lines and len(data) >= max_bytes:
        used = len(data)                    # one line longer than the read window: skip it
    return lines, {'inode': ino, 'offset': off + used}, 'ok'


JOURNAL_LINES = 500         # one journal reply stays far below the broker's 32 MiB cap (a journal line is up to 48 KiB)
# OpenSSH 9.8 and later log as sshd-session (and 10.x as sshd-auth): Rocky 9.9 on nuc, Ubuntu 25.04 and later.
# Found on nuc on Thu Dec 31, 2026: the query with only "sshd" returned no ssh entry at all.
_SSH_NAMES = ('sshd', 'sshd-session', 'sshd-auth')


def read_journal(run_cmd, st, max_lines=READ_LINES):
    """New sshd and sudo journal entries after the saved cursor. `run_cmd(argv)` returns the
    command output as text (the console passes its broker-aware runner).
    First look: take only the cursor of the newest entry, send nothing (no history)."""
    base = ['journalctl', '--no-pager', '-o', 'json', '--output-fields=MESSAGE,SYSLOG_IDENTIFIER']
    base += ['SYSLOG_IDENTIFIER=' + n for n in _SSH_NAMES + ('sudo',)]
    base += ['_COMM=' + n for n in _SSH_NAMES + ('sudo',)]
    cur = (st or {}).get('cursor')
    argv = base + (['--after-cursor', cur, '-n', str(min(max_lines, JOURNAL_LINES))] if cur else ['-n', '1'])
    out = (run_cmd(argv) or '').strip()
    if out and not out.startswith('{'):
        return [], st, 'unreadable'         # error text, not journal entries
    lines, last = [], cur
    for ln in out.splitlines():
        try:
            o = json.loads(ln)
        except ValueError:
            continue
        last = o.get('__CURSOR') or last
        msg = o.get('MESSAGE')
        if cur and isinstance(msg, str):
            lines.append((o.get('SYSLOG_IDENTIFIER') or '') + ': ' + msg)
    return lines, ({'cursor': last} if last else st), 'ok'


# ---- sources -------------------------------------------------------------------------------
class Source(object):
    def __init__(self, key, label, paths, filt, journal_fallback=False):
        self.key, self.label, self.paths, self.filt = key, label, list(paths), filt
        self.journal_fallback = journal_fallback


def default_sources(config_dir=''):
    return [
        Source('tak_messaging', 'TAK Server messaging log', ['/opt/tak/logs/takserver-messaging.log'], filter_tak),
        Source('tak_api', 'TAK Server API log', ['/opt/tak/logs/takserver-api.log'], filter_tak),
        Source('authentik', 'Authentik sign-in log', ['/var/log/authentik/auth.log'], filter_authentik),
        Source('ssh_sudo', 'sshd and sudo (auth.log, secure or journal)',
               ['/var/log/auth.log', '/var/log/secure'], filter_auth, journal_fallback=True),
        Source('fail2ban', 'fail2ban log', ['/var/log/fail2ban.log'], filter_fail2ban),
    ]


# ---- collector -----------------------------------------------------------------------------
class Collector(object):
    """Reads the sources into a spool file; the shipper takes lines from the spool."""

    def __init__(self, spool_path, state_path, sources=None, run_cmd=None, spool_cap=SPOOL_CAP_BYTES):
        self.spool_path, self.state_path = spool_path, state_path
        self.sources = sources if sources is not None else default_sources()
        self.run_cmd = run_cmd
        self.spool_cap = spool_cap
        self.lock = threading.Lock()
        self.status = {}                    # key -> {state, lines_total, last_line_ts, note}
        self.paused = False
        self._last_snap = None
        self._state = self._load()

    # state file: {'src': {key: position}, 'spool_off': int}
    def _load(self):
        try:
            with open(self.state_path) as f:
                d = json.load(f)
            if isinstance(d, dict):
                d.setdefault('src', {})
                d.setdefault('spool_off', 0)
                return d
        except (OSError, ValueError):
            pass
        return {'src': {}, 'spool_off': 0}

    def _save(self):
        tmp = self.state_path + '.tmp'
        try:
            os.makedirs(os.path.dirname(self.state_path), exist_ok=True)
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, 'w') as f:
                json.dump(self._state, f)
            os.replace(tmp, self.state_path)
        except OSError:
            pass

    def _spool_size(self):
        try:
            return os.path.getsize(self.spool_path)
        except OSError:
            return 0

    def _fix_off(self):
        """A saved position past the end of the spool (file deleted or cut) would hide every new
        line until the file grew past it. Start the spool over instead."""
        if int(self._state.get('spool_off') or 0) > self._spool_size():
            self._state['spool_off'] = 0

    def backlog_bytes(self):
        return max(0, self._spool_size() - int(self._state.get('spool_off') or 0))

    def backlog_lines(self):
        try:
            with open(self.spool_path, 'rb') as f:
                f.seek(int(self._state.get('spool_off') or 0))
                return sum(1 for ln in f if ln.strip())
        except OSError:
            return 0

    def _append(self, recs):
        os.makedirs(os.path.dirname(self.spool_path), exist_ok=True)
        fd = os.open(self.spool_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, 'a') as f:
            for r in recs:
                f.write(json.dumps(r, separators=(',', ':')) + '\n')

    def _note(self, key, state, n=0, note=''):
        s = self.status.setdefault(key, {'state': 'new', 'lines_total': 0, 'last_line_ts': None, 'note': ''})
        s['state'], s['note'] = state, note
        if n:
            s['lines_total'] += n
            s['last_line_ts'] = _now()

    def collect_once(self):
        """One pass over every source. Never raises. Returns the number of lines spooled."""
        total = 0
        with self.lock:
            if self._spool_size() >= self.spool_cap:
                self.paused = True          # position stays: nothing is lost while the file exists
                return 0
            self.paused = False
            changed = False
            for src in self.sources:
                try:
                    total += self._collect_source(src)
                    changed = True
                except Exception as e:      # one source must never stop the others
                    self._note(src.key, 'unreadable', note=str(e)[:100])
            if changed:
                self._save()
        return total

    def _collect_source(self, src):
        st = self._state['src'].get(src.key) or {}
        lines, new, status, used_journal = [], st, 'missing', False
        if not st.get('cursor'):
            for p in src.paths:
                lines, new, status = read_new(p, st if st.get('path') == p else None)
                if status == 'ok':
                    new = dict(new, path=p)
                    break
        # The journal is the fallback only when no file of this source ever worked here.
        if status != 'ok' and src.journal_fallback and self.run_cmd and not st.get('path'):
            lines, new, status = read_journal(self.run_cmd, st if st.get('cursor') else None)
            used_journal = status == 'ok'
        if status != 'ok':
            self._note(src.key, status, note='no such file on this box' if status == 'missing'
                       else 'this console cannot read it')
            return 0
        recs = []
        for ln in lines:
            r = src.filt(ln)
            if r:
                r['source'] = src.key
                recs.append(r)
        if recs:
            self._append(recs)              # spool first, then move the position
        self._state['src'][src.key] = new
        self._note(src.key, 'ok', len(recs), 'journal' if used_journal else new.get('path', ''))
        return len(recs)

    # ---- shipping side ----
    def take_batch(self, max_lines=SHIP_BATCH_LINES, max_bytes=SHIP_BATCH_BYTES):
        """Next unsent spool lines (whole lines only)."""
        with self.lock:
            self._fix_off()
            off = int(self._state.get('spool_off') or 0)
            out, used = [], 0
            try:
                with open(self.spool_path, 'rb') as f:
                    f.seek(off)
                    data = f.read(max_bytes + 65536)
            except OSError:
                return []
            parts = data.split(b'\n')
            parts.pop()                     # text after the last newline is half written
            for raw in parts:
                used += len(raw) + 1
                s = raw.decode('utf-8', 'replace').strip()
                if s:
                    out.append(s)
                if len(out) >= max_lines or used >= max_bytes:
                    break
            return out

    def mark_shipped(self, lines, n):
        """The sink accepted the first `n` of `lines` (from take_batch). Move the position."""
        if n <= 0:
            return
        with self.lock:
            pos = int(self._state.get('spool_off') or 0) + sum(len(l.encode('utf-8')) + 1 for l in lines[:n])
            self._state['spool_off'] = pos
            if pos >= self._spool_size():   # all sent: start the file over
                try:
                    with open(self.spool_path, 'w'):
                        pass
                    os.chmod(self.spool_path, 0o600)
                    self._state['spool_off'] = 0
                except OSError:
                    pass
            self._save()

    def snapshot(self):
        # collect_once holds the lock while a journal command runs (up to 20 s): the status page
        # must not wait for it, so it gets the last snapshot instead.
        if not self.lock.acquire(timeout=0.5):
            return dict(self._last_snap) if self._last_snap else {
                'sources': {}, 'backlog_bytes': 0, 'backlog_lines': None, 'paused_full': self.paused}
        try:
            self._fix_off()
            nbytes = self.backlog_bytes()
            self._last_snap = {
                'sources': {k: dict(v) for k, v in self.status.items()},
                'backlog_bytes': nbytes,
                'backlog_lines': self.backlog_lines() if nbytes < 4 * 1024 * 1024 else None,
                'paused_full': self.paused,
            }
            return dict(self._last_snap)
        finally:
            self.lock.release()
