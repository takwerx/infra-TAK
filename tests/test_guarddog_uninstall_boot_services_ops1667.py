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
"""Guard Dog Uninstall removes every unit the deploy writes, boot services included (ops #1667).

ops #1663 made Uninstall reach every TIMER the deploy enables. Three SERVICES the deploy enables
directly (no timer) were still left behind, enabled, with /opt/tak-guarddog deleted under them:

  tak-metrics-collector.service   Restart=always: exits 2 and starts again every few seconds, for ever
  tak-post-start.service          boot oneshot: `failed` at the next boot
  takrestartwatch.service         boot oneshot: `failed` at the next boot

Two more units the deploy writes were left on disk too: takwerx-setup-ap.service (the Setup AP
start/stop handle) and takremotedbauthguard.timer (two-server boxes; a console update restarts it, so
it keeps firing a service whose script is gone until the next reboot).

The REAL run_guarddog_deploy() runs with systemd and the file helpers faked (the harness from the
ops #1663 test), then the REAL guarddog_uninstall() runs against a fake systemctl. What is compared
is what a box gets: every unit file the deploy writes against every unit file Uninstall removes.
"""

import os
import re
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))
from test_guarddog_disable_uninstall_timers_ops1663 import (   # noqa: E402  the ops #1663 harness
    APP, DEPLOY_SRC, GD, SHAPES, FakeBox, _route_ns, _run_deploy,
)

THE_THREE = ('tak-metrics-collector.service', 'tak-post-start.service', 'takrestartwatch.service')
ALSO_WRITTEN = ('takwerx-setup-ap.service', 'takremotedbauthguard.timer', 'takremotedbauthguard.service')


def _uninstall(box):
    assert _route_ns(box)['guarddog_uninstall']() == {'success': True}


@pytest.mark.parametrize('shape', sorted(SHAPES))
def test_uninstall_removes_every_unit_file_the_deploy_writes(shape, tmp_path, monkeypatch):
    """The proof test. A unit the deploy writes and Uninstall does not remove stays on the box with
    its script gone: a boot service shows `failed`, Restart=always one restarts for ever."""
    written, _enabled = _run_deploy(tmp_path, monkeypatch, SHAPES[shape])
    assert len(written) > 30, 'the deploy wrote almost nothing: the harness is not running the real one'
    box = FakeBox()
    _uninstall(box)
    left = sorted(set(written) - set(box.removed()))
    assert not left, f'{shape}: Uninstall left these unit files the deploy wrote: {left}'


@pytest.mark.parametrize('shape', sorted(SHAPES))
def test_the_three_boot_services_are_stopped_disabled_and_removed_before_the_scripts_go(shape, tmp_path, monkeypatch):
    written, _enabled = _run_deploy(tmp_path, monkeypatch, SHAPES[shape])
    assert set(THE_THREE) <= set(written)
    box = FakeBox()
    _uninstall(box)
    stopped, disabled, removed = set(box.systemctl('stop')), set(box.systemctl('disable')), set(box.removed())
    for unit in THE_THREE:
        assert unit in stopped, f'{unit}: Uninstall did not stop it'
        assert unit in disabled, f'{unit}: Uninstall left it enabled (it fails at boot or restarts for ever)'
        assert unit in removed, f'{unit}: Uninstall left its unit file'
        # stop and disable come before the scripts directory goes, and daemon-reload after the unit files
        rm_dir = box.calls.index(['rm', '-rf', GD])
        assert box.calls.index(['systemctl', 'stop', unit]) < rm_dir
        assert box.calls.index(['systemctl', 'disable', unit]) < rm_dir
        assert box.calls.index(['rm', '-f', f'/etc/systemd/system/{unit}']) < box.calls.index(['systemctl', 'daemon-reload'])


@pytest.mark.parametrize('shape', sorted(SHAPES))
def test_the_other_units_the_deploy_writes_are_stopped_before_they_are_removed(shape, tmp_path, monkeypatch):
    """takwerx-setup-ap.service has an ExecStop that gives a box its wifi back: it must run (while
    the script still exists) when the AP is up. takremotedbauthguard.timer is stopped so it stops firing."""
    written, _enabled = _run_deploy(tmp_path, monkeypatch, SHAPES[shape])
    box = FakeBox()
    _uninstall(box)
    stopped = set(box.systemctl('stop'))
    rm_dir = box.calls.index(['rm', '-rf', GD])
    for unit in ALSO_WRITTEN:
        if unit not in written:      # the remote-DB pair is written on two-server boxes only
            continue
        if unit.endswith('.timer') or unit == 'takwerx-setup-ap.service':
            assert unit in stopped, f'{unit}: not stopped'
            assert box.calls.index(['systemctl', 'stop', unit]) < rm_dir


def test_every_service_the_deploy_enables_by_name_is_in_uninstall():
    """Catches the NEXT one: a `systemctl enable X.service` added to the deploy without a matching
    stop, disable and removal in Uninstall. Read from the deploy's own source, so a new line fails here."""
    named = set(re.findall(r"\['systemctl', 'enable', '([\w.@-]+\.service)'\]", DEPLOY_SRC))
    assert set(THE_THREE) <= named, f'the deploy no longer enables: {sorted(set(THE_THREE) - named)}'
    box = FakeBox()
    _uninstall(box)
    stopped, disabled, removed = set(box.systemctl('stop')), set(box.systemctl('disable')), set(box.removed())
    for unit in sorted(named):
        assert unit in stopped and unit in disabled and unit in removed, (
            f'{unit}: the deploy enables it by name but Uninstall does not stop, disable and remove it '
            f'(stop={unit in stopped} disable={unit in disabled} remove={unit in removed})')


def test_uninstall_without_a_password_changes_nothing():
    box = FakeBox()
    out = _route_ns(box, password_ok=False)['guarddog_uninstall']()
    assert out[1] == 403 and box.calls == []


def test_disable_and_enable_do_not_touch_the_boot_services():
    """Scope: Disable stops the monitors and leaves boot ordering and the metrics collector alone,
    as before. Only Uninstall removes these three."""
    for verb in ('guarddog_disable', 'guarddog_enable'):
        box = FakeBox()
        _route_ns(box)[verb]()
        touched = {c[2] for c in box.calls if c[:1] == ['systemctl'] and len(c) > 2}
        assert not (touched & set(THE_THREE)), f'{verb} touched {sorted(touched & set(THE_THREE))}'
