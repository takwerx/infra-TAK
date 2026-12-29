# SPDX-License-Identifier: AGPL-3.0-or-later
"""ops #2115 (module 2.6): the console may connect to tcp 9898, the MediaMTX API, and to no
other port it could not reach before.

T&E 10.5.2 on Rocky 9 (ops #2727): about 92 would-deny lines in the soak, one every 10 s:

  avc: denied { name_connect } comm="gunicorn" dest=9898
       scontext=...:takwerx_console_t:s0 tcontext=...:postgresql_port_t:s0 tclass=tcp_socket

The stock policy labels tcp 9898 `postgresql_port_t` (5432 and 9898). A module rule for that
type would also open 5432 to the console. So the module has no new allow rule. The port is
labelled `http_port_t`, a type the console may already connect to. A loadable module cannot
carry `portcon`, so root sets the label: the broker on each start, start.sh on a fresh install.

Nothing here touches SELinux: the broker is loaded as a module and subprocess is a stub.
"""
import importlib.util
import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
TE = REPO / 'selinux' / 'takwerx_console_confined.te'
START_SH = (REPO / 'start.sh').read_text(encoding='utf-8')


def _broker():
    spec = importlib.util.spec_from_file_location('takwerx_broker_2115_9898',
                                                  REPO / 'broker' / 'takwerx_broker.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


B = _broker()

# What `semanage port -l` prints on Rocky 9 (one line per type and protocol).
LIST_STOCK = (
    'http_port_t                    tcp      80, 81, 443, 488, 8008, 8009, 8443, 9000\n'
    'http_port_t                    udp      80, 81, 443, 488, 8008, 8009, 8443, 9000\n'
    'postgresql_port_t              tcp      5432, 9898\n')
LIST_LABELLED = (
    'http_port_t                    tcp      9898, 80, 81, 443, 488, 8008, 8009, 8443, 9000\n'
    'http_port_t                    udp      80, 81, 443, 488, 8008, 8009, 8443, 9000\n'
    'postgresql_port_t              tcp      5432\n')


class _Audit:
    def __init__(self):
        self.lines = []

    def info(self, line):
        self.lines.append(line)


class _Run:
    """A stand-in for subprocess.run. `fail` holds the flags (-a, -m) that exit 1."""
    def __init__(self, listing, fail=()):
        self.listing, self.fail, self.calls = listing, set(fail), []

    def __call__(self, argv, **kw):
        self.calls.append(list(argv))

        class R:
            returncode, stdout, stderr = 0, '', ''
        r = R()
        if argv[1:3] == ['port', '-l']:
            r.stdout = self.listing
        elif argv[1:2] == ['port'] and argv[2] in self.fail:
            r.returncode, r.stderr = 1, 'ValueError: Port tcp/9898 already defined'
        return r

    def semanage_writes(self):
        return [c for c in self.calls if c[1:2] == ['port'] and c[2] in ('-a', '-m')]


@pytest.fixture
def broker(monkeypatch):
    monkeypatch.setattr(B, 'AUDIT', _Audit(), raising=False)
    monkeypatch.setattr(B.shutil, 'which',
                        lambda n: '/usr/sbin/semanage' if n == 'semanage' else None)
    return B


def _text():
    return TE.read_text()


# --- 1. The module -----------------------------------------------------------------------
def test_module_version_is_2_6_or_newer_so_existing_boxes_reload_it():
    m = re.match(r'module takwerx_console_confined (\d+)\.(\d+);', _text().splitlines()[0])
    assert m and (int(m.group(1)), int(m.group(2))) >= (2, 6)


def test_module_has_a_history_entry_for_2_6():
    assert re.search(r'^#\s+2\.6\s+ops #2115', _text(), re.M)


def test_module_does_not_open_postgresql_ports():
    # The narrow fix. An allow rule for postgresql_port_t would reach tcp 5432 as well.
    assert not re.search(r'^\s*allow\s+\S+\s+postgresql_port_t\b', _text(), re.M)
    assert 'postgresql_port_t' not in re.search(r'^require \{(.*?)^\}', _text(), re.M | re.S).group(1)


def test_module_still_lets_the_console_connect_to_http_port_t():
    # The label only works while this rule is there.
    assert re.search(r'^allow takwerx_console_t http_port_t:tcp_socket name_connect;', _text(), re.M)


# --- 2. The broker sets the label --------------------------------------------------------
def test_broker_labels_9898_http_port_t_when_it_is_postgresql(broker, monkeypatch):
    run = _Run(LIST_STOCK)
    monkeypatch.setattr(B.subprocess, 'run', run)
    assert B._selinux_label_mediamtx_api_port() is True
    assert run.semanage_writes() == [['/usr/sbin/semanage', 'port', '-a', '-t', 'http_port_t',
                                      '-p', 'tcp', '9898']]


def test_broker_falls_back_to_modify_when_add_says_already_defined(broker, monkeypatch):
    # Policy defines tcp 9898 itself, so `-a` fails and `-m` is the call that works.
    run = _Run(LIST_STOCK, fail={'-a'})
    monkeypatch.setattr(B.subprocess, 'run', run)
    assert B._selinux_label_mediamtx_api_port() is True
    assert [c[2] for c in run.semanage_writes()] == ['-a', '-m']
    assert run.semanage_writes()[-1][3:] == ['-t', 'http_port_t', '-p', 'tcp', '9898']


def test_broker_does_nothing_when_the_label_is_there(broker, monkeypatch):
    run = _Run(LIST_LABELLED)
    monkeypatch.setattr(B.subprocess, 'run', run)
    assert B._selinux_label_mediamtx_api_port() is False
    assert run.semanage_writes() == []


def test_broker_labels_only_tcp_9898_and_only_http_port_t(broker, monkeypatch):
    run = _Run(LIST_STOCK)
    monkeypatch.setattr(B.subprocess, 'run', run)
    B._selinux_label_mediamtx_api_port()
    for argv in run.semanage_writes():
        assert argv[3:] == ['-t', 'http_port_t', '-p', 'tcp', '9898']


def test_broker_logs_and_does_not_raise_when_both_calls_fail(broker, monkeypatch):
    run = _Run(LIST_STOCK, fail={'-a', '-m'})
    monkeypatch.setattr(B.subprocess, 'run', run)
    assert B._selinux_label_mediamtx_api_port() is False
    assert any('ERROR' in ln and '9898' in ln for ln in B.AUDIT.lines)


def test_broker_logs_and_does_not_raise_without_semanage(broker, monkeypatch):
    monkeypatch.setattr(B.shutil, 'which', lambda n: None)
    assert B._selinux_label_mediamtx_api_port() is False
    assert any('semanage unavailable' in ln for ln in B.AUDIT.lines)


# --- 3. The refresh pass calls it --------------------------------------------------------
def _converge(monkeypatch, installed_modules):
    calls = []

    def run(argv, **kw):
        class R:
            returncode, stderr = 0, ''
            stdout = ''
        r = R()
        if argv[0] == 'getenforce':
            r.stdout = 'Enforcing\n'
        elif argv[0] == 'semodule':
            r.stdout = ''.join(f'{m}\n' for m in installed_modules)
        return r
    monkeypatch.setattr(B.subprocess, 'run', run)
    monkeypatch.setattr(B.os, 'geteuid', lambda: 0)
    monkeypatch.setattr(B.shutil, 'which', lambda n: '/usr/sbin/getenforce' if n == 'getenforce' else None)
    monkeypatch.setattr(B, 'AUDIT', _Audit(), raising=False)
    monkeypatch.setattr(B, '_selinux_label_mediamtx_api_port', lambda: calls.append(1))
    B._selinux_policy_converge()
    return calls


def test_refresh_pass_labels_the_port_when_the_confined_module_is_installed(monkeypatch):
    assert _converge(monkeypatch, ['takwerx_console_confined']) == [1]


def test_refresh_pass_leaves_the_port_alone_when_the_module_is_not_installed(monkeypatch):
    # Refresh-only: a box that was never given the confined module (root install, Ubuntu).
    assert _converge(monkeypatch, ['takwerx_console']) == []


# --- 4. A fresh install -------------------------------------------------------------------
def test_start_sh_labels_the_port_after_the_confined_module_installs():
    assert re.search(r'^_label_mediamtx_api_port\(\) \{', START_SH, re.M)
    body = START_SH.split('_label_mediamtx_api_port() {', 1)[1].split('\n}\n', 1)[0]
    assert 'semanage port -a -t http_port_t -p tcp 9898' in body
    assert 'semanage port -m -t http_port_t -p tcp 9898' in body
    install = START_SH.split('install_selinux_console_policy() {', 1)[1].split('\n}\n', 1)[0]
    assert install.index('CONFINED_POLICY_OK=1') < install.index('_label_mediamtx_api_port')


def test_start_sh_check_for_an_existing_label_matches_real_semanage_output():
    # The grep in start.sh must see 9898 in the http_port_t tcp line and not in the postgresql one.
    body = START_SH.split('_label_mediamtx_api_port() {', 1)[1].split('\n}\n', 1)[0]
    pat = re.search(r"grep -E '([^']+)'", body).group(1)
    # grep -E's POSIX classes map to Python's: [[:space:]] -> \s
    py = pat.replace('[:space:]', r'\s')
    assert not any(re.search(py, ln) for ln in LIST_STOCK.splitlines())
    assert any(re.search(py, ln) for ln in LIST_LABELLED.splitlines())
    assert re.search(py, 'http_port_t   tcp   80, 443, 9898')
