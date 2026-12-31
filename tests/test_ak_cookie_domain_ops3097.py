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
"""A stale AUTHENTIK_COOKIE_DOMAIN must be repaired, not looped on (ops #3097).

test12: the domain sync wrote the DDNS trial's cookie domain, a later step wrote only
AUTHENTIK_HOST back. Authentik then set its session cookie for the wrong domain, the LDAP
outpost's cookie jar dropped it, every login flow looped ("exceeded stage recursion depth")
and the service-account bind answered 49 about 100 times an hour with the password right.
The watchdog reset that password and recreated the outpost every 5-12 minutes, for hours.

app.py cannot be imported in a test. The helpers are cut out of it and run with stand-ins;
the two call sites are checked on the syntax tree.
"""

import ast
import pathlib
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = (ROOT / 'app.py').read_text()
TREE = ast.parse(APP)

FQDN = 'test12.taktical.net'
STALE = '.takwerx-ddns-test.duckdns.org'


def _func(name):
    for n in ast.walk(TREE):
        if isinstance(n, ast.FunctionDef) and n.name == name:
            return n
    raise AssertionError(f'{name} not found in app.py')


def _src(name):
    return ast.get_source_segment(APP, _func(name))


class _Done:
    def __init__(self, rc=0, out=''):
        self.returncode, self.stdout = rc, out


def _build(tmp_home, container_env=None, compose_rc=0, lock_busy=False):
    """Exec the helpers with stand-ins; return (namespace, list of compose calls)."""
    calls = []

    def run_locked(args, holder, plog, cwd, timeout=120, wait=0):
        calls.append(list(args))
        return None if lock_busy else _Done(compose_rc)

    import contextlib

    @contextlib.contextmanager
    def open_secret_w(path):
        import io
        buf = io.StringIO()
        yield buf
        pathlib.Path(path).write_text(buf.getvalue())

    import os
    ns = {
        'os': os, 'time': time,
        '_get_authentik_host': lambda s: f'tak.{s["fqdn"]}',
        '_ak_container_env_value': lambda c, k: container_env,
        '_ak_compose_run_locked': run_locked,
        '_AK_COMPOSE_LOCK_WAIT_LONG_S': 1,
        '_open_secret_w': open_secret_w,
        '_get_authentik_env_value': lambda s, k: 'tok' if k == 'AUTHENTIK_TOKEN' else '',
        '_get_authentik_api_url': lambda s: 'http://127.0.0.1:9090',
        '_wait_for_authentik_api': lambda *a, **k: True,
    }
    for name in ('_ak_cookie_domain_covers', '_ak_cookie_domain_drift',
                 '_ak_cookie_domain_find_drift', '_ak_converge_cookie_domain'):
        exec(compile(_src(name), name, 'exec'), ns)
    return ns, calls


def _home(tmp_path, monkeypatch, cookie_line):
    ak = tmp_path / 'authentik'
    ak.mkdir(exist_ok=True)
    lines = ['PG_PASS=x\n', f'AUTHENTIK_HOST=https://tak.{FQDN}\n']
    if cookie_line is not None:
        lines.append(cookie_line + '\n')
    (ak / '.env').write_text(''.join(lines))
    monkeypatch.setenv('HOME', str(tmp_path))
    return ak / '.env'


# ── what counts as a wrong cookie domain ─────────────────────────────────────

def test_a_cookie_domain_of_another_domain_is_drift():
    ns, _ = _build(None)
    assert ns['_ak_cookie_domain_drift'](STALE, f'tak.{FQDN}', FQDN) == (STALE, f'.{FQDN}')


def test_the_right_parent_missing_or_quoted_domain_is_not_drift():
    ns, _ = _build(None)
    d = ns['_ak_cookie_domain_drift']
    assert d(f'.{FQDN}', f'tak.{FQDN}', FQDN) is None
    assert d('.taktical.net', f'tak.{FQDN}', FQDN) is None          # a parent still matches the host
    assert d(f"'.{FQDN}'", f'tak.{FQDN}', FQDN) is None
    assert d(None, f'tak.{FQDN}', FQDN) is None                      # missing: Reconfigure adds it
    assert d('', f'tak.{FQDN}', FQDN) is None
    assert d(STALE, f'tak.{FQDN}', '') is None                       # no FQDN: nothing to compare


def test_a_lookalike_suffix_is_not_a_match():
    ns, _ = _build(None)
    assert ns['_ak_cookie_domain_drift']('.test12.taktical.net.evil.com', f'tak.{FQDN}', FQDN) is not None
    assert ns['_ak_cookie_domain_drift']('.ktical.net', f'tak.{FQDN}', FQDN) is not None


# ── the repair ───────────────────────────────────────────────────────────────

def test_stale_env_is_rewritten_with_a_backup_and_authentik_is_recreated(tmp_path, monkeypatch):
    env = _home(tmp_path, monkeypatch, f'AUTHENTIK_COOKIE_DOMAIN={STALE}')
    ns, calls = _build(tmp_path)
    changed, msg = ns['_ak_converge_cookie_domain']({'fqdn': FQDN}, lambda m: None)
    assert changed and STALE in msg and f'.{FQDN}' in msg
    text = env.read_text()
    assert f'AUTHENTIK_COOKIE_DOMAIN=.{FQDN}\n' in text and STALE not in text
    assert 'PG_PASS=x' in text and f'AUTHENTIK_HOST=https://tak.{FQDN}' in text   # nothing else touched
    assert list(env.parent.glob('.env.bak.cookie-domain.*'))                       # backup kept
    assert calls[0] == ['up', '-d']                                                # recreate, never `restart`
    assert calls[-1] == ['up', '-d', '--force-recreate', 'ldap']                   # drops the cached refusal


def test_right_env_and_right_container_do_nothing(tmp_path, monkeypatch):
    env = _home(tmp_path, monkeypatch, f'AUTHENTIK_COOKIE_DOMAIN=.{FQDN}')
    before = env.read_text()
    ns, calls = _build(tmp_path, container_env=f'.{FQDN}')
    assert ns['_ak_converge_cookie_domain']({'fqdn': FQDN}, lambda m: None) == (False, '')
    assert calls == [] and env.read_text() == before


def test_env_right_but_server_still_running_the_old_value_is_recreated(tmp_path, monkeypatch):
    # a lock-busy run (or an old `restart`) fixed .env but never gave the container the new value
    env = _home(tmp_path, monkeypatch, f'AUTHENTIK_COOKIE_DOMAIN=.{FQDN}')
    ns, calls = _build(tmp_path, container_env=STALE)
    changed, _ = ns['_ak_converge_cookie_domain']({'fqdn': FQDN}, lambda m: None)
    assert changed and calls[0] == ['up', '-d']
    assert not list(env.parent.glob('.env.bak.*'))                                 # .env was already right


def test_a_missing_cookie_domain_or_a_box_without_authentik_is_left_alone(tmp_path, monkeypatch):
    _home(tmp_path, monkeypatch, None)
    ns, calls = _build(tmp_path)
    assert ns['_ak_converge_cookie_domain']({'fqdn': FQDN}, lambda m: None) == (False, '')
    assert ns['_ak_converge_cookie_domain']({'fqdn': ''}, lambda m: None) == (False, '')
    (tmp_path / 'authentik' / '.env').unlink()
    assert ns['_ak_converge_cookie_domain']({'fqdn': FQDN}, lambda m: None) == (False, '')
    assert calls == []


def test_a_failed_or_blocked_recreate_is_reported_not_claimed(tmp_path, monkeypatch):
    _home(tmp_path, monkeypatch, f'AUTHENTIK_COOKIE_DOMAIN={STALE}')
    ns, _ = _build(tmp_path, compose_rc=1)
    changed, msg = ns['_ak_converge_cookie_domain']({'fqdn': FQDN}, lambda m: None)
    assert not changed and 'failed' in msg
    _home(tmp_path, monkeypatch, f'AUTHENTIK_COOKIE_DOMAIN={STALE}')    # the first run rewrote .env
    ns, _ = _build(tmp_path, lock_busy=True)
    changed, msg = ns['_ak_converge_cookie_domain']({'fqdn': FQDN}, lambda m: None)
    assert not changed and 'lock busy' in msg


# ── the two places that must call it ─────────────────────────────────────────

def test_the_watchdog_repairs_the_cookie_domain_before_it_resets_the_password():
    src = _src('_authentik_ldap_sa_bind_watchdog_loop')
    assert '_ak_cookie_domain_find_drift(' in src and '_ak_converge_cookie_domain(' in src
    assert src.index('_ak_converge_cookie_domain(') < src.index('= _ensure_authentik_ldap_service_account(')


def test_reconfigure_corrects_a_cookie_domain_that_is_set_but_wrong():
    src = _src('run_authentik_deploy')
    assert '_ak_converge_cookie_domain(' in src
