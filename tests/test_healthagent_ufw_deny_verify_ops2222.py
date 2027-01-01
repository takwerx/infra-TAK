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
"""The database VM's ufw denies for 8080 and the database port must be checked (ops #2222).

`_remote_healthagent_fw_step` deletes the two deny rules, adds the allows, then adds the two
denies last, with all output thrown away. In split test fi-20261214-144247 the allows were
there and BOTH denies were missing, and nothing said so. The step now checks both denies
exist afterwards, retries the missing ones once, and prints `FW_WARN: ...` if one is still
missing. It never fails the deploy.

The shell snippet runs for real under `sh` against fake ufw / sudo / sleep / logger binaries
that keep their state in files, so the tests check what the box would end up with.
"""

import ast
import os
import pathlib
import re
import stat
import subprocess

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)

CONSOLE = '203.0.113.5'
DB = 5432


def _src(*names):
    parts = []
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name in names:
            parts.append(ast.get_source_segment(APP, n))
    return '\n\n'.join(parts)


def _ns():
    ns = {'re': re}
    exec(compile(_src('_ufw_deny_verify_sh', '_fw_warn_text', '_remote_healthagent_fw_step'),
                 'app.py', 'exec'), ns)
    return ns


# A fake ufw. State: $FAKE/rules (one rule per line, in order, like `ufw show added`),
# $FAKE/active (exists when ufw is on), $FAKE/deny_fail (a count: that many `ufw deny` calls
# are dropped with exit 1, like a ufw call that failed), $FAKE/deny_fail_ports (those ports'
# denies are always dropped).
_UFW = r'''#!/bin/sh
D="$FAKE"; echo "ufw $*" >> "$D/calls"
[ "$1" = "--force" ] && shift
case "$1" in
  status)
    if [ -f "$D/active" ]; then
      echo "Status: active"; echo; echo "To                         Action      From"
      echo "--                         ------      ----"
      while read -r a b c d e f g h; do
        case "$a" in
          deny) echo "$b                   DENY        Anywhere"; echo "${b%/tcp}/tcp (v6)             DENY        Anywhere (v6)" ;;
          allow) case "$b" in from) echo "$g/tcp                   ALLOW       $c" ;; esac ;;
        esac
      done < "$D/rules"
    else echo "Status: inactive"; fi ;;
  show)
    echo "Added user rules (see 'ufw status' for running firewall):"
    if [ -s "$D/rules" ]; then sed 's/^/ufw /' "$D/rules"; else echo "(none)"; fi ;;
  delete) shift; grep -vxF "$*" "$D/rules" > "$D/r.tmp"; mv "$D/r.tmp" "$D/rules" ;;
  allow|deny)
    if [ "$1" = "deny" ]; then
      for p in $(cat "$D/deny_fail_ports" 2>/dev/null); do
        [ "$2" = "$p/tcp" ] && exit 1
      done
      n=$(cat "$D/deny_fail" 2>/dev/null || echo 0)
      if [ "$n" -gt 0 ]; then echo $((n-1)) > "$D/deny_fail"; exit 1; fi
    fi
    grep -qxF "$*" "$D/rules" || echo "$*" >> "$D/rules" ;;
esac
exit 0
'''
_SUDO = '#!/bin/sh\n[ "$1" = "-n" ] && shift\nexec "$@"\n'
_SLEEP = '#!/bin/sh\necho "sleep $*" >> "$FAKE/calls"\nexit 0\n'
_LOGGER = '#!/bin/sh\necho "logger $*" >> "$FAKE/calls"\nexit 0\n'


def _write(path, text):
    path.write_text(text)
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


class Box:
    def __init__(self, tmp, active=True, deny_fail=0, deny_fail_ports=(), rules=()):
        self.d = tmp
        (tmp / 'bin').mkdir()
        _write(tmp / 'bin' / 'ufw', _UFW)
        _write(tmp / 'bin' / 'sudo', _SUDO)
        _write(tmp / 'bin' / 'sleep', _SLEEP)
        _write(tmp / 'bin' / 'logger', _LOGGER)
        (tmp / 'rules').write_text(''.join(r + '\n' for r in rules))
        (tmp / 'calls').write_text('')
        (tmp / 'deny_fail').write_text(str(deny_fail))
        (tmp / 'deny_fail_ports').write_text(' '.join(str(p) for p in deny_fail_ports))
        if active:
            (tmp / 'active').write_text('')

    def run(self, step):
        """The step as the deploy runs it: SRC set first, then the step, then `echo AGENT_OK`."""
        cmd = f'SRC={CONSOLE}; ' + step + 'echo AGENT_OK'
        env = {'PATH': f'{self.d / "bin"}:/usr/bin:/bin', 'FAKE': str(self.d)}
        r = subprocess.run(['sh', '-c', cmd], env=env, capture_output=True, text=True, timeout=30)
        return r.returncode, (r.stdout or '') + (r.stderr or '')

    def calls(self):
        return (self.d / 'calls').read_text().splitlines()

    def rules(self):
        return (self.d / 'rules').read_text().splitlines()


def _step(extra_src=''):
    return _ns()['_remote_healthagent_fw_step'](DB, extra_src)


def _denies(box):
    return [r for r in box.rules() if r.startswith('deny ')]


# ── the proof: a deny that failed once is put back, and a deny that cannot be put back is said ──

def test_denies_that_failed_once_are_put_back_by_the_retry(tmp_path):
    """The bug: both `ufw deny` calls failed, both denies stayed missing, nothing said so."""
    box = Box(tmp_path, deny_fail=2)
    rc, out = box.run(_step())
    assert rc == 0 and out.strip().endswith('AGENT_OK')
    assert sorted(_denies(box)) == ['deny 5432/tcp', 'deny 8080/tcp']
    assert 'FW_WARN' not in out


def test_a_deny_that_cannot_be_added_prints_a_warning_naming_the_port(tmp_path):
    box = Box(tmp_path, deny_fail_ports=(5432,))
    rc, out = box.run(_step())
    assert rc == 0 and out.strip().endswith('AGENT_OK')     # never fails the deploy
    assert _denies(box) == ['deny 8080/tcp']
    warn = [l for l in out.splitlines() if l.startswith('FW_WARN:')]
    assert len(warn) == 1 and '5432' in warn[0] and '8080' not in warn[0]
    assert any(c.startswith('logger ') and 'FW_WARN' in c for c in box.calls())   # syslog line


def test_both_denies_missing_for_good_warns_for_both_ports(tmp_path):
    box = Box(tmp_path, deny_fail_ports=(8080, 5432))
    rc, out = box.run(_step())
    assert rc == 0 and out.strip().endswith('AGENT_OK')
    warn = [l for l in out.splitlines() if l.startswith('FW_WARN:')]
    assert len(warn) == 1 and '8080' in warn[0] and '5432' in warn[0]


def test_the_retry_happens_once(tmp_path):
    box = Box(tmp_path, deny_fail_ports=(8080,))
    box.run(_step())
    denies_8080 = [c for c in box.calls() if c == 'ufw deny 8080/tcp']
    assert len(denies_8080) == 2           # the first try in the step, one retry, no more


# ── no change when nothing is wrong ──

def test_denies_present_means_no_retry_no_warning_no_wait(tmp_path):
    box = Box(tmp_path)
    rc, out = box.run(_step())
    assert rc == 0 and out.strip() == 'AGENT_OK'
    assert [c for c in box.calls() if c.startswith('ufw deny')] == ['ufw deny 8080/tcp', 'ufw deny 5432/tcp']
    assert not [c for c in box.calls() if c.startswith('sleep')]
    assert not [c for c in box.calls() if c.startswith('logger')]


def test_rules_and_order_are_what_they_were(tmp_path):
    """Allows for the console first, the two denies last (ufw takes the first match)."""
    box = Box(tmp_path, rules=('deny 5432/tcp', 'allow 5432/tcp'))
    box.run(_step('198.51.100.7'))
    assert box.rules() == [
        f'allow from {CONSOLE} to any port 8080 proto tcp',
        f'allow from {CONSOLE} to any port 5432 proto tcp',
        'allow from 198.51.100.7 to any port 8080 proto tcp',
        'allow from 198.51.100.7 to any port 5432 proto tcp',
        'deny 8080/tcp',
        'deny 5432/tcp',
    ]


# ── customer states ──

def test_ufw_installed_but_inactive_does_not_warn_for_nothing(tmp_path):
    """Stock cloud images ship ufw off: `ufw status` lists no rules, `ufw show added` does."""
    box = Box(tmp_path, active=False)
    rc, out = box.run(_step())
    assert rc == 0 and out.strip() == 'AGENT_OK'
    assert sorted(_denies(box)) == ['deny 5432/tcp', 'deny 8080/tcp']
    assert not [c for c in box.calls() if c.startswith('sleep')]


def test_ufw_inactive_and_a_deny_that_cannot_be_added_still_warns(tmp_path):
    box = Box(tmp_path, active=False, deny_fail_ports=(8080,))
    rc, out = box.run(_step())
    assert rc == 0 and 'FW_WARN' in out and '8080' in out


def test_a_non_default_database_port_is_the_one_checked(tmp_path):
    box = Box(tmp_path, deny_fail_ports=(5433,))
    rc, out = box.run(_ns()['_remote_healthagent_fw_step'](5433, ''))
    assert rc == 0 and 'FW_WARN' in out and '5433' in out and '8080' not in out.split('FW_WARN')[1]


def test_firewalld_branch_is_untouched_when_ufw_is_not_there(tmp_path):
    """No ufw binary: the ufw branch (and its check) never runs."""
    box = Box(tmp_path)
    os.remove(tmp_path / 'bin' / 'ufw')
    rc, out = box.run(_step())
    assert rc == 0 and out.strip() == 'AGENT_OK'
    assert box.calls() == []


# ── the callers show the warning ──

def test_fw_warn_text_picks_out_only_the_warning_lines():
    f = _ns()['_fw_warn_text']
    assert f('') == '' and f(None) == '' and f('AGENT_OK') == ''
    assert f('x\nFW_WARN: ufw deny rule missing after retry for port(s): 5432\nAGENT_OK') == \
        'FW_WARN: ufw deny rule missing after retry for port(s): 5432'


def test_health_agent_deploy_returns_the_warning_with_the_success_message():
    ns = _ns()
    # The deploy also installs the agent's sign-in token; that part has its own tests, so here
    # the token, the state check and the file text are plain stand-ins.
    ns.update(os=os, BASE_DIR=str(REPO), load_settings=lambda: {},
              _fedhub_caddy_source_ip=lambda s: CONSOLE,
              _remotedb_host_port_from_tak_settings=lambda: ('db', DB),
              _s1_stage_health_agent=lambda cfg, src: ({}, '/tmp/stage', ''),
              _module_stage_release=lambda cfg: None,
              _gd_agent_token=lambda create=False: 'x' * 43,
              _gd_agent_install_lock=__import__('threading').Lock(),
              _gd_agent_conf_install_sh=lambda: 'true && ',
              _s1_health_agent_state=lambda cfg: (True, {'installed': False, 'address': ''}, ''),
              _gd_agent_conf_for=lambda cfg, state, token: '{}')
    exec(compile(_src('_deploy_health_agent_to_server_one'), 'app.py', 'exec'), ns)
    warn = 'FW_WARN: ufw deny rule missing after retry for port(s): 5432'
    ns['_ssh_probe'] = lambda cfg, cmd, timeout=15, stdin_data=None: (True, warn + '\nAGENT_OK')
    ok, msg = ns['_deploy_health_agent_to_server_one']({'host': 'x'})
    assert ok and warn in msg
    ns['_ssh_probe'] = lambda cfg, cmd, timeout=15, stdin_data=None: (True, 'AGENT_OK')
    ok, msg = ns['_deploy_health_agent_to_server_one']({'host': 'x'})
    assert ok and 'FW_WARN' not in msg and msg.startswith('Health agent deployed')


def test_guard_dog_deploy_log_shows_the_warning():
    """run_guarddog_deploy is too large to run here: check its source shows the warning.
    It installs the agent through _deploy_health_agent_to_server_one now (it had its own copy
    of those steps), and that function puts the firewall warning after a ⚠ in its message
    (test above). The deploy log prints that part."""
    i = APP.index('Health agent running on Server One')
    after = APP[i:i + 400]
    assert "if '⚠' in (_gd_ha_msg or '')" in after
    assert 'plog(f"⚠ Server One firewall: {_gd_ha_msg.split(\'⚠\', 1)[1].strip()}")' in after
    j = APP.rindex('_gd_ha_ok, _gd_ha_msg = _deploy_health_agent_to_server_one(', 0, i)
    assert i - j < 400
