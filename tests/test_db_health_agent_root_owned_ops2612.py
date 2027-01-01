# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""Tighter file handling on Server One: the health agent and its unit are root's files (ops #2612).

A deploy installs both as root. The check that the Guard Dog Update and every console start run
also looks at the owner and mode, so an existing install is corrected one time.

The console's real functions write the command text, and that text runs in a real shell
(ShellServerOne in test_db_health_agent_token_ops2843.py, with the owner of each file modelled)."""

import os
import re
import shutil
import stat

import app_ns
import pytest

from test_db_health_agent_token_ops2843 import AGENT, ShellServerOne

S1 = {'host': '10.0.0.5'}
UNIT_TEXT = '[Service]\nExecStart=/usr/bin/python3 /opt/tak-guarddog/tak-db-health-agent.py\n# a line of the operator\n'


@pytest.fixture
def s1(tmp_path):
    if not shutil.which('sha256sum'):
        pytest.skip('this machine has no sha256sum (Server One always has it)')
    return ShellServerOne(tmp_path / 's1')


def _agent(s1):
    return s1.opt / 'tak-db-health-agent.py'


def _unit(s1):
    return s1.units / 'tak-db-health.service'


def _mode(path):
    return stat.S_IMODE(path.stat().st_mode)


def _as_an_older_version_left_it(s1, c):
    """A deploy, then the two files with the right text and the owner that `mv` kept."""
    assert c.deploy(S1)[0]
    for path in (_agent(s1), _unit(s1)):
        os.utime(path)
        assert s1.owner(path) == 'login'
    s1.log.write_text('')


def _restarts(s1):
    return s1.log.read_text().count('sudo systemctl restart tak-db-health.service')


def test_deploy_leaves_the_agent_and_its_unit_to_root(s1, tmp_path):
    c = s1.console(tmp_path)
    ok, msg = c.deploy(S1)
    assert ok, msg
    for path in (_agent(s1), _unit(s1)):
        assert s1.owner(path) == 'root', path.name
        assert _mode(path) == 0o644
    assert _agent(s1).read_bytes() == AGENT.read_bytes()
    assert 'WantedBy=multi-user.target' in _unit(s1).read_text()
    assert not list(s1.opt.glob('*.new')) and not list(s1.units.glob('*.new'))
    assert c.refresh(S1) == (False, 'already current')


def test_deploy_over_an_older_install_corrects_the_owner(s1, tmp_path):
    c = s1.console(tmp_path)
    _as_an_older_version_left_it(s1, c)
    assert c.deploy(S1)[0]
    assert s1.owner(_agent(s1)) == 'root' and s1.owner(_unit(s1)) == 'root'


def test_update_corrects_an_older_install_one_time(s1, tmp_path):
    c = s1.console(tmp_path)
    _as_an_older_version_left_it(s1, c)
    _unit(s1).write_text(UNIT_TEXT)
    changed, msg = c.refresh(S1)
    assert changed, msg
    assert s1.owner(_agent(s1)) == 'root' and s1.owner(_unit(s1)) == 'root'
    assert _agent(s1).read_bytes() == AGENT.read_bytes()
    assert _unit(s1).read_text() == UNIT_TEXT                 # the operator's text stays
    assert 'systemctl daemon-reload' in s1.log.read_text() and _restarts(s1) == 1
    # every console start runs this check: nothing more to do, no second restart
    assert c.refresh(S1) == (False, 'already current')
    assert _restarts(s1) == 1


def test_update_corrects_the_unit_alone_without_a_new_copy_of_the_agent(s1, tmp_path):
    c = s1.console(tmp_path)
    assert c.deploy(S1)[0]
    os.utime(_unit(s1))
    copies = len(c.scps)
    assert c.refresh(S1) == (True, 'health agent file owner corrected on Server One')
    assert s1.owner(_unit(s1)) == 'root' and len(c.scps) == copies
    assert c.refresh(S1) == (False, 'already current')


@pytest.mark.parametrize('mode', [0o664, 0o646, 0o666])
def test_update_corrects_a_root_file_that_others_can_write(s1, tmp_path, mode):
    c = s1.console(tmp_path)
    assert c.deploy(S1)[0]
    _agent(s1).chmod(mode)
    assert c.refresh(S1)[0]
    assert _mode(_agent(s1)) == 0o644
    assert c.refresh(S1) == (False, 'already current')


def test_update_corrects_the_folder_before_it_writes_there(s1, tmp_path):
    c = s1.console(tmp_path)
    assert c.deploy(S1)[0]
    (s1.root / 'folders-of-1000').write_text(str(s1.opt))
    s1.opt.chmod(0o777)
    s1.log.write_text('')
    assert c.refresh(S1)[0]
    assert s1.owner(s1.opt) == 'root' and _mode(s1.opt) == 0o755
    changes = [line for line in s1.log.read_text().splitlines()
               if line.startswith('sudo ') and not line.startswith('sudo sha256sum ')]
    assert changes[0] == 'sudo chown root:root %s' % s1.opt
    assert c.refresh(S1) == (False, 'already current')


@pytest.mark.parametrize('unit', ['masked', 'missing'])
def test_a_masked_or_missing_unit_is_left_alone(s1, tmp_path, unit):
    c = s1.console(tmp_path)
    assert c.deploy(S1)[0]
    _unit(s1).unlink()
    if unit == 'masked':
        _unit(s1).symlink_to('/dev/null')
    assert c.refresh(S1) == (False, 'already current')
    os.utime(_agent(s1))                                      # and the agent is still corrected
    assert c.refresh(S1)[0]
    assert s1.owner(_agent(s1)) == 'root'
    assert _unit(s1).is_symlink() == (unit == 'masked')
    assert not (s1.units / 'tak-db-health.service.new').exists()
    assert c.refresh(S1) == (False, 'already current')


def test_a_failed_copy_keeps_the_old_agent(s1, tmp_path):
    c = s1.console(tmp_path)
    _as_an_older_version_left_it(s1, c)
    (s1.root / 'bin' / 'install').write_text('#!/bin/bash\necho "No space left on device" >&2\nexit 1\n')
    changed, msg = c.refresh(S1)
    assert not changed and 'No space left' in msg
    assert _agent(s1).read_bytes() == AGENT.read_bytes() and _restarts(s1) == 0


@pytest.mark.parametrize('line,wrong', [
    ('OWN=0 81a4 /opt/a', False), ('OWN=1000 81a4 /opt/a', True), ('OWN=0 81b4 /opt/a', True),
    ('OWN=0 41ed /opt', False), ('OWN=1000 41ed /opt', True),
    ('OWN=1000 a1ff /opt/a', False),                          # a link (a masked unit)
    ('OWN= 81a4 /opt/a', False), ('OWN=x', False), ('', False), ('NOT_INSTALLED', False),
])
def test_what_counts_as_a_wrong_owner(line, wrong):
    got = app_ns.load('_gd_agent_wrong_owner', re=re)['_gd_agent_wrong_owner']('CONF_SHA=\n' + line + '\nS1_ADDR=')
    assert got == ([line.split()[-1]] if wrong else [])
