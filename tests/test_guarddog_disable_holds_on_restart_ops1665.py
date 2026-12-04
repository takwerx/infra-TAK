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
"""Guard Dog Disable holds after a console restart (ops #1665).

The Disable button stops and disables every Guard Dog timer. A console start then turned some back
on, with no check that Guard Dog is switched off:
  * the "v10.1.1 (F8)" startup migration enabled takdbrepack.timer and takretentionguard.timer;
  * _auto_update_guarddog enabled takjvmguard, takclientgate, taksessionguard and
    takbuildcachereclaim when it wrote their unit text, and restarted takremotedbauthguard.timer
    after a script update (a restart starts a stopped timer).
Found on nuc (Rocky 9, non-root) after Disable + console restart: both F8 timers came back.

The REAL startup code runs here with systemctl and the file helpers faked. "Guard Dog is switched
on" is what the product uses: tak8089guard.timer is enabled. Each case is a box state; what is
compared is the set of `systemctl enable` / `restart` calls the start makes.
"""

import ast
import os
import pathlib
import re
import textwrap
import types
from datetime import datetime

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)
GD = '/opt/tak-guarddog'
UNIT_DIR = '/etc/systemd/system'
CORE = 'tak8089guard.timer'          # what _guarddog_is_enabled() reads
F8 = ('takdbrepack.timer', 'takretentionguard.timer')
GROUP2 = ('takjvmguard.timer', 'takclientgate.timer', 'taksessionguard.timer', 'takbuildcachereclaim.timer')
AUTH = 'takremotedbauthguard.timer'
ALWAYS_ON = 'takclientgate.timer'


def _top_assign(name):
    for node in TREE.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
            return ast.get_source_segment(APP, node)
    return None


def _func_source(name):
    for node in TREE.body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return ast.get_source_segment(APP, node)
    return None


class _Box:
    """A fake systemd: which timers are enabled, and a log of the calls the console made."""

    def __init__(self, enabled=(), unit_files=None, guard_state_unreadable=False):
        self.enabled = set(enabled)
        self.unit_files = dict(unit_files or {})
        self.enable_calls = []
        self.restart_calls = []
        self.unreadable = guard_state_unreadable

    def run(self, argv, **kw):
        argv = list(argv)
        if argv[:2] == ['systemctl', 'is-enabled']:
            unit = argv[2]
            if self.unreadable and unit == CORE:
                raise TimeoutError('systemctl is-enabled timed out')
            on = unit in self.enabled
            return types.SimpleNamespace(returncode=0 if on else 1, stdout='enabled\n' if on else 'disabled\n', stderr='')
        if argv[:2] == ['systemctl', 'enable']:
            unit = argv[-1]
            self.enable_calls.append(unit)
            self.enabled.add(unit)
        elif argv[:2] == ['systemctl', 'restart']:
            self.restart_calls.append(argv[2])
        return types.SimpleNamespace(returncode=0, stdout='', stderr='')


def _install_helpers(ns):
    """Put the product's Guard Dog helpers into ns. Absent on the base commit: then the startup
    code does not use them either."""
    for const in ('_GD_STARTUP_ALWAYS_ON_TIMERS', '_GD_REMOTEDB_AUTH_TIMER'):   # the 2nd: PR 892, once it lands
        src = _top_assign(const)
        if src:
            exec(src, ns)
    for fn in ('_guarddog_is_enabled', '_gd_startup_may_enable', '_gd_startup_enable_timer', '_gd_startup_log',
               '_gd_arm_remotedb_auth_timer'):
        src = _func_source(fn)
        if src:
            exec(src, ns)


# ---------------------------------------------------------------- the F8 startup migration

F8_START = APP.index("        try:\n            for _gd_t in ('takdbrepack.timer', 'takretentionguard.timer'):")
F8_END = APP.index('\n', APP.index('GD maintenance-timer enable error', F8_START))
F8_SRC = textwrap.dedent(APP[F8_START:F8_END])


def _run_f8(box, monkeypatch, capsys):
    ns = {'os': os, 'subprocess': types.SimpleNamespace(run=box.run, TimeoutExpired=TimeoutError),
          '_sudo_wrap': lambda a: list(a)}
    _install_helpers(ns)
    body = 'def _step():\n' + textwrap.indent(F8_SRC, '    ')
    exec(body, ns)
    monkeypatch.setattr(os.path, 'exists', lambda p: p.startswith(UNIT_DIR + '/'))   # unit files are on the box
    capsys.readouterr()
    ns['_step']()
    return capsys.readouterr().out


def test_f8_step_leaves_the_timers_off_when_guard_dog_is_switched_off(monkeypatch, capsys):
    box = _Box(enabled=())                      # Disable pressed: every timer off, tak8089guard too
    _run_f8(box, monkeypatch, capsys)
    assert box.enable_calls == [], f'a console start turned timers back on after Disable: {box.enable_calls}'


def test_f8_step_still_enables_both_timers_on_an_old_box_with_guard_dog_on(monkeypatch, capsys):
    """A box from before v10.1.1 never had them enabled; with Guard Dog on it must still get them."""
    box = _Box(enabled=(CORE, 'takoomguard.timer'))
    out = _run_f8(box, monkeypatch, capsys)
    assert sorted(box.enable_calls) == sorted(F8)
    assert 'Startup migration: enabled takdbrepack.timer' in out


def test_f8_step_does_nothing_when_both_are_already_on(monkeypatch, capsys):
    box = _Box(enabled=(CORE,) + F8)
    _run_f8(box, monkeypatch, capsys)
    assert box.enable_calls == []


def test_f8_step_does_not_guess_when_guard_dog_state_cannot_be_read(monkeypatch, capsys):
    """systemctl timing out at boot: skip (the next start catches up); never undo a Disable."""
    box = _Box(enabled=(), guard_state_unreadable=True)
    _run_f8(box, monkeypatch, capsys)
    assert box.enable_calls == []


# ---------------------------------------------------------------- _auto_update_guarddog

STARTUP_SRC = APP[APP.index('def _auto_update_guarddog():'):APP.index('\n_auto_update_guarddog()\n')]
GD_HELPER_SRC = APP[APP.index('_GD_PLACEHOLDER_RE = re.compile('):APP.index('def _write_priv(')]
SCRIPT_FILES = {'tak-jvm-watch.sh', 'tak-client-gate.sh', 'tak-buildcache-reclaim.sh'}


def _units():
    """The unit files a current console writes for the four timers, as the product defines them."""
    ns = {}
    for const in ('_TAK_JVM_GUARD_UNITS', '_CLIENT_GATE_UNITS'):
        exec(_top_assign(const), ns)
    units = {UNIT_DIR + '/' + n: b for n, b in ns['_TAK_JVM_GUARD_UNITS'] + ns['_CLIENT_GATE_UNITS']}
    # The build-cache timer is written inline by the startup step; on a current box it is the hourly one.
    units[UNIT_DIR + '/takbuildcachereclaim.timer'] = '[Timer]\nOnBootSec=45min\nOnUnitActiveSec=1h\n'
    return units


def _run_startup(box, monkeypatch, capsys, scripts_updated=False, two_server=False):
    """Run the real _auto_update_guarddog to its end. Returns (console output, unit files written)."""
    written = {}

    def _read_priv(path):
        if path in box.unit_files:
            return box.unit_files[path]
        raise FileNotFoundError(path)

    def _write_priv(path, content, mode='w', perm=None, atomic=None):
        if path.startswith(UNIT_DIR + '/'):
            written[path] = content
            box.unit_files[path] = content

    ns = {
        'os': os, 're': re, 'datetime': datetime, 'BASE_DIR': str(REPO), 'VERSION': '10.4.99-alpha',
        'AUTHENTIK_VETTED_RELEASE': '2025.10', 'subprocess': types.SimpleNamespace(run=box.run, TimeoutExpired=TimeoutError),
        '_sudo_wrap': lambda a: list(a), '_makedirs_priv': lambda d: None,
        '_read_priv': _read_priv, '_write_priv': _write_priv, '_chmod_priv': lambda p, m: None,
        '_gd_baked_remote_values': lambda p: None, '_gd_stamp_console_version': lambda: None,
        '_gd_restart_health_endpoint': lambda: None,
        '_guarddog_server_identifier': lambda s: 'test-box',
        '_guarddog_apply_diskio_timer': lambda s=None: None,
        '_guarddog_sync_diskio_email_off_file': lambda s=None: None,
        'load_settings': lambda: {'guarddog_alert_email': 'ops@example.com'},
        '_get_tak_deployment_config': lambda s: ({'mode': 'two_server', 'server_one': {'host': '10.20.30.40', 'ssh_user': 'root'},
                                                  'database': {'port': 5432}} if two_server else {'mode': 'single_server'}),
        '_find_ssh_key_for_server_one': lambda s1: '/home/x/.ssh/infratak_serverone',
        '_get_fedhub_deployment_config': lambda s: {},
        '_guarddog_alert_recipient_warning': lambda s: '',
        '_safe_alert_email_list': lambda e: e or '',
        '_get_tak_cert_password': lambda s: 'atakatak',
        '_broker_should_route': lambda: False,
        '_gd_stop_stray_timers': lambda *a, **k: [],   # ops #1770: its own file (test_guarddog_stray_timers_ops1770.py)
    }
    for const in ('_GD_OPTIONAL_SCRIPTS', '_GD_HEALTH_SCRIPT', '_TAK_JVM_GUARD_UNITS', '_CLIENT_GATE_UNITS'):
        exec(_top_assign(const), ns)
    _install_helpers(ns)
    exec(GD_HELPER_SRC, ns)
    ns['_gd_install_script'] = lambda name, template, vals, perm=0o755: scripts_updated   # after the helpers: replaces the real one
    exec(STARTUP_SRC, ns)

    real_isfile, real_exists, real_isdir = os.path.isfile, os.path.exists, os.path.isdir

    def _isfile(p):
        if p.startswith(GD + '/'):
            return os.path.basename(p) in SCRIPT_FILES
        if p.startswith(UNIT_DIR + '/'):
            return p in box.unit_files
        return real_isfile(p)

    monkeypatch.setattr(os.path, 'isfile', _isfile)
    monkeypatch.setattr(os.path, 'exists', lambda p: True if p in ('/opt/tak', GD) else
                        (_isfile(p) if p.startswith((GD + '/', UNIT_DIR + '/')) else real_exists(p)))
    monkeypatch.setattr(os.path, 'isdir', lambda p: True if p == GD else real_isdir(p))
    capsys.readouterr()
    ns['_auto_update_guarddog']()
    out = capsys.readouterr().out
    assert 'auto-update skipped' not in out, out     # the harness itself must not be what stopped it
    return out, written


def test_startup_keeps_a_disabled_box_disabled_but_still_writes_the_unit_files(monkeypatch, capsys):
    """Fresh unit files (an update that adds or changes them), Disable pressed before: no timer on
    except the 8089 gate release, and no restart of the database-password timer."""
    box = _Box(enabled=())
    _, written = _run_startup(box, monkeypatch, capsys, scripts_updated=True, two_server=True)
    assert set(box.enable_calls) <= {ALWAYS_ON}, f'a console start turned timers back on after Disable: {box.enable_calls}'
    assert box.restart_calls == [], f'a restart started a stopped timer after Disable: {box.restart_calls}'
    for t in GROUP2:       # the Enable button needs the unit files on the box
        assert UNIT_DIR + '/' + t in written, f'{t} unit file was not written'


def test_startup_keeps_the_gate_release_on_for_a_disabled_box(monkeypatch, capsys):
    """takclientgate opens port 8089 after the boot sequencer closed it: Disable must not strand clients."""
    box = _Box(enabled=(), unit_files=_units())
    _run_startup(box, monkeypatch, capsys)
    assert box.enable_calls == [ALWAYS_ON]


def test_startup_enables_everything_on_a_box_with_guard_dog_on_as_before(monkeypatch, capsys):
    box = _Box(enabled=(CORE,))
    _, written = _run_startup(box, monkeypatch, capsys, scripts_updated=True, two_server=True)
    assert set(GROUP2) <= set(box.enable_calls), box.enable_calls
    assert box.restart_calls == [AUTH]


def test_startup_does_nothing_when_all_four_are_already_on_and_unchanged(monkeypatch, capsys):
    box = _Box(enabled=(CORE,) + GROUP2, unit_files=_units())
    _run_startup(box, monkeypatch, capsys)
    assert box.enable_calls == [] and box.restart_calls == []


def test_a_skipped_enable_catches_up_on_the_next_start_when_guard_dog_is_on(monkeypatch, capsys):
    """Covers a start where the 'is Guard Dog on' read failed: units are on disk and unchanged, so
    nothing rewrote them, yet the next start must still turn the timers on."""
    box = _Box(enabled=(CORE,), unit_files=_units())
    _run_startup(box, monkeypatch, capsys)
    assert set(box.enable_calls) == set(GROUP2), box.enable_calls


def test_startup_does_not_guess_when_guard_dog_state_cannot_be_read(monkeypatch, capsys):
    box = _Box(enabled=(CORE,), guard_state_unreadable=True)
    _run_startup(box, monkeypatch, capsys, scripts_updated=True, two_server=True)
    assert set(box.enable_calls) <= {ALWAYS_ON}, box.enable_calls
    assert box.restart_calls == []


def test_no_startup_step_enables_a_guard_dog_timer_without_the_guard():
    """Drift guard: the start-up code goes through the Guard Dog check, never a bare enable or restart."""
    assert "'enable'" not in STARTUP_SRC, '_auto_update_guarddog calls systemctl enable directly'
    assert '_gd_startup_may_enable(_gd_t)' in F8_SRC, 'the F8 step enables without the Guard Dog check'
    assert re.search(r"if _gd_startup_may_enable\('takremotedbauthguard\.timer'\):\s*\n\s*subprocess\.run\(_sudo_wrap\(\['systemctl', 'restart', 'takremotedbauthguard\.timer'\]",
                     STARTUP_SRC), 'the database-password timer is restarted without the Guard Dog check'


# ---------------------------------------------------------------- the post-update re-deploy (Update Now)

DEPLOY_SRC = _func_source('run_guarddog_deploy')
SERVICES = ('tak-health.service', 'tak-metrics-collector.service', 'tak-post-start.service', 'takrestartwatch.service')


def _run_deploy(tmp_path, monkeypatch, keep_off=None):
    """Run the real run_guarddog_deploy to its end on a single-server box with the systemd and file
    helpers faked. Returns (units enabled, units started, deploy log, unit files written)."""
    scripts = tmp_path / 'repo' / 'scripts' / 'guarddog'
    scripts.mkdir(parents=True)
    box = tmp_path / 'box'
    box.mkdir()
    written, enabled, started, log, saved = {}, [], [], [], {}
    for n in set(re.findall(r"'((?:_gd-|gd-|send-|tak-)[\w.-]+\.(?:sh|py))'", DEPLOY_SRC)):
        (scripts / n).write_text(f'#!/bin/bash\n# {n}\n')

    def _read_priv(path):
        if path.startswith(GD + '/'):
            return (box / path[len(GD) + 1:]).read_text()
        return ''

    def _write_priv(path, content, mode='w', perm=None, atomic=None):
        if path.startswith(GD + '/'):
            (box / path[len(GD) + 1:]).write_text(content)
        elif path.startswith(UNIT_DIR + '/'):
            written[os.path.basename(path)] = content

    def fake_run(argv, **kw):
        if argv[:2] == ['systemctl', 'enable']:
            enabled.append(argv[2])
        if argv[:2] == ['systemctl', 'start']:
            started.append(argv[2])
        out = '10\n' if argv[0] == 'sysctl' else '/swapfile\n'
        return types.SimpleNamespace(returncode=0, stdout=out, stderr='')

    status = {}
    ns = {
        'os': os, 're': re, 'datetime': datetime, 'BASE_DIR': str(tmp_path / 'repo'), 'VERSION': '10.4.99-alpha',
        'AUTHENTIK_VETTED_RELEASE': '2025.10', 'TAK_CONTAINER': 'takserver', 'TAK_DB_CONTAINER': 'takserver-db',
        'guarddog_deploy_log': log, 'guarddog_deploy_status': status,
        'subprocess': types.SimpleNamespace(run=fake_run, TimeoutExpired=TimeoutError),
        '_sudo_wrap': lambda a: list(a), '_makedirs_priv': lambda d: None,
        '_read_priv': _read_priv, '_write_priv': _write_priv, '_chmod_priv': lambda p, m: None,
        '_tak_is_container': lambda: True, '_hands_off_sync_guarddog': lambda: None,
        'load_settings': lambda: {'guarddog_alert_email': 'ops@example.com'},
        'save_settings': lambda s: saved.update(s),
        '_get_tak_deployment_config': lambda s: {'mode': 'single_server'},
        '_find_ssh_key_for_server_one': lambda s1: '',
        '_get_fedhub_deployment_config': lambda s: {},
        '_guarddog_alert_recipient_warning': lambda s: '', '_safe_alert_email_list': lambda e: e or '',
        '_get_tak_cert_password': lambda s: 'atakatak', '_write_guarddog_conf': lambda s, extra=None: (True, 'written'),
        '_guarddog_server_identifier': lambda s: 'test-box', '_broker_should_route': lambda: False,
        '_PG_SVC_AFTER': 'postgresql.service', '_AUTHENTIK_TASKLOG_PURGE_SCRIPT': '#!/bin/bash\n',
        '_guarddog_apply_diskio_timer': lambda s=None: None, '_guarddog_sync_diskio_email_off_file': lambda s=None: None,
        '_auto_harden_guarddog_8080': lambda s=None, plog=None: None, '_gd_restart_health_endpoint': lambda: None,
        '_guarddog_is_enabled': lambda: True,      # the real check reads systemd; not under test in this harness
        '_gd_stop_stray_timers': lambda *a, **k: [],   # ops #1770: its own file (test_guarddog_stray_timers_ops1770.py)
    }
    for const in ('_GD_OPTIONAL_SCRIPTS', '_GD_HEALTH_SCRIPT', '_METRICS_COLLECTOR_UNIT', '_CLIENT_GATE_UNITS',
                  '_TAK_JVM_GUARD_UNITS', '_GD_STARTUP_ALWAYS_ON_TIMERS'):
        src = _top_assign(const)
        if src:
            exec(src, ns)
    exec(GD_HELPER_SRC, ns)
    exec(DEPLOY_SRC, ns)
    monkeypatch.setattr(os.path, 'exists', lambda p: True)
    if keep_off is None:
        ns['run_guarddog_deploy']('ops@example.com')
    else:
        ns['run_guarddog_deploy']('ops@example.com', keep_off=keep_off)
    assert status.get('complete') and not status.get('error'), f'deploy did not finish: {status} {log[-3:]}'
    return enabled, started, log, written


def test_the_deploy_still_enables_every_timer_by_default(tmp_path, monkeypatch):
    """The Guard Dog page's Update and Deploy buttons, and a first install, enable everything."""
    enabled, started, log, written = _run_deploy(tmp_path, monkeypatch)
    assert CORE in enabled and ALWAYS_ON in enabled and 'taksessionguard.timer' in enabled
    assert 'tak-health.service' in enabled and 'tak-health.service' in started


def test_a_post_update_deploy_of_a_switched_off_box_leaves_the_timers_and_health_off(tmp_path, monkeypatch):
    """Update Now re-deploys Guard Dog after the restart. Disable must hold across it."""
    enabled, started, log, written = _run_deploy(tmp_path, monkeypatch, keep_off=True)
    timers = [u for u in enabled if u.endswith('.timer')]
    assert timers == [ALWAYS_ON], f'a switched-off Guard Dog got timers turned on by the update: {timers}'
    assert 'tak-health.service' not in enabled and 'tak-health.service' not in started
    for t in ('tak8089guard.timer', 'takjvmguard.timer', 'taksessionguard.timer'):
        assert t in written, f'{t} unit file must still be written so Enable finds it'
    assert any('switched off' in l for l in log)


# ---------------------------------------------------------------- the decision, and the call site

def _switched_off(settings, enabled, monkeypatch, installed=True, state_readable=True):
    ns = {'os': os, 'load_settings': lambda: settings}
    box = _Box(enabled=enabled, guard_state_unreadable=not state_readable)
    ns['subprocess'] = types.SimpleNamespace(run=box.run, TimeoutExpired=TimeoutError)
    ns['_sudo_wrap'] = lambda a: list(a)
    _install_helpers(ns)
    exec(_func_source('_gd_is_switched_off'), ns)
    monkeypatch.setattr(os.path, 'exists', lambda p: installed if p == GD else True)
    return ns['_gd_is_switched_off']()


def test_switched_off_means_deployed_before_and_timers_off(monkeypatch):
    deployed = {'guarddog_deployed_version': '10.4.11-alpha'}
    assert _switched_off(deployed, (), monkeypatch) is True
    assert _switched_off(deployed, (CORE,), monkeypatch) is False        # Guard Dog is on


def test_a_box_that_never_finished_its_install_is_not_switched_off(monkeypatch):
    """A failed or half-finished install has no deployed version: the update's re-deploy still finishes it."""
    assert _switched_off({}, (), monkeypatch) is False
    assert _switched_off({'guarddog_deployed_version': ''}, (), monkeypatch) is False


def test_no_guard_dog_installed_is_not_switched_off(monkeypatch):
    assert _switched_off({'guarddog_deployed_version': '10.4.11-alpha'}, (), monkeypatch, installed=False) is False


def test_unreadable_state_counts_as_switched_off(monkeypatch):
    """Never undo a Disable on a guess: the Enable button repairs a skipped enable."""
    assert _switched_off({'guarddog_deployed_version': '10.4.11-alpha'}, (), monkeypatch, state_readable=False) is True


def test_the_post_update_step_hands_the_decision_to_the_deploy():
    src = _func_source('_post_update_auto_deploy')
    assert 'run_guarddog_deploy(alert_email, keep_off=_gd_off)' in src
    assert '_gd_off = _gd_is_switched_off()' in src
