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
"""ops #2612: TAK Server folder, the SELinux step.

`bash /opt/tak/apply-selinux.sh` does not run the file in place. Root reads the script
and takserver-policy.te without following a link, compares each with the digest the
package database (dpkg md5sums or rpm) holds for it, and runs a copy of the two in a
new root-only folder, which it removes after. A file that differs from the package, a
link, a second hard link or a file no package lists is refused and nothing runs. The
root console sends the same argv through `takwerx_broker.py tak-tree`.
"""

import base64
import hashlib
import importlib.util
import os
import pathlib
import shlex
import shutil
import sys

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
SCRIPT = str(REPO / 'broker' / 'takwerx_broker.py')
ARGV = ['bash', '/opt/tak/apply-selinux.sh']


def _broker():
    spec = importlib.util.spec_from_file_location('takwerx_broker_ops2612_selinux', SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


B = _broker()

TE = b'module takserver-policy 1.0;\nrequire { type unconfined_t; }\n'


def _script(marker):
    # Prints where it runs and what it sees, and leaves a mark outside its folder,
    # so a test can tell whether (and where) it ran.
    return ('#!/bin/bash\n'
            'pwd\n'
            'ls\n'
            'cat takserver-policy.te >/dev/null || exit 3\n'
            'touch takserver-policy.mod\n'
            f'touch {shlex.quote(str(marker))}\n').encode()


@pytest.fixture
def box(tmp_path, monkeypatch):
    """A stand-in TAK folder, a stand-in package database and a stage folder."""
    root = tmp_path / 'tak'
    root.mkdir()
    marker = tmp_path / 'ran'
    (root / 'apply-selinux.sh').write_bytes(_script(marker))
    (root / 'takserver-policy.te').write_bytes(TE)
    stage = tmp_path / 'broker' / 'selinux-stage'
    monkeypatch.setattr(B, 'TAK_TREE_ROOT', str(root))
    # raising=False: before ops #2612 these names did not exist, and the test must then
    # fail on what the step does, not on the set-up.
    monkeypatch.setattr(B, '_TAK_SELINUX_STAGE_ROOT', str(stage), raising=False)
    db = {'/opt/tak/apply-selinux.sh': ('md5', hashlib.md5(_script(marker)).hexdigest()),
          '/opt/tak/takserver-policy.te': ('sha256', hashlib.sha256(TE).hexdigest())}
    monkeypatch.setattr(B, '_tak_pkg_digest',
                        lambda p: db.get(p, (None, 'no installed package lists it')),
                        raising=False)
    return root, marker, stage, db


def _run(argv=ARGV):
    resp = B._do_exec({'op': 'exec', 'argv': list(argv), 'cwd': '/', 'timeout': 30})
    return (resp['returncode'], base64.b64decode(resp['stdout_b64']).decode(),
            base64.b64decode(resp['stderr_b64']).decode())


def _no_mod_in(root):
    return not (root / 'takserver-policy.mod').exists()


# ── the copy runs, the file in place does not ──

def test_runs_a_copy_in_a_root_only_folder_and_removes_it(box):
    root, marker, stage, _ = box
    rc, out, err = _run()
    assert rc == 0, err
    assert marker.exists()
    lines = out.split()
    ran_in = lines[0]
    assert os.path.realpath(ran_in).startswith(os.path.realpath(str(stage)) + os.sep)
    assert 'apply-selinux.sh' in lines and 'takserver-policy.te' in lines
    assert _no_mod_in(root)                                  # the TAK folder is not used
    assert not os.path.exists(ran_in)                        # the copy is gone
    assert os.listdir(stage) == []
    assert (os.stat(stage).st_mode & 0o777) == 0o700


def test_a_changed_script_is_refused_and_does_not_run(box):
    root, marker, _, _ = box
    (root / 'apply-selinux.sh').write_bytes(_script(marker) + b'id\n')
    with pytest.raises(B.Denied) as e:
        _run()
    assert 'not the file the TAK Server package installed' in str(e.value)
    assert 'Reinstall the TAK Server package' in str(e.value)
    assert not marker.exists()


def test_a_changed_policy_source_is_refused(box):
    root, marker, _, _ = box
    (root / 'takserver-policy.te').write_bytes(TE + b'allow x y:file write;\n')
    with pytest.raises(B.Denied) as e:
        _run()
    assert 'takserver-policy.te' in str(e.value)
    assert not marker.exists()


def test_a_link_at_the_script_is_refused(box, tmp_path):
    root, marker, _, _ = box
    other = tmp_path / 'other.sh'
    other.write_bytes(_script(marker))
    (root / 'apply-selinux.sh').unlink()
    (root / 'apply-selinux.sh').symlink_to(other)
    with pytest.raises(B.Denied) as e:
        _run()
    assert 'symbolic link' in str(e.value)
    assert not marker.exists()


def test_a_link_at_the_policy_source_is_refused(box, tmp_path):
    root, marker, _, _ = box
    other = tmp_path / 'secret'
    other.write_bytes(TE)
    (root / 'takserver-policy.te').unlink()
    (root / 'takserver-policy.te').symlink_to(other)
    with pytest.raises(B.Denied):
        _run()
    assert not marker.exists()


def test_a_second_hard_link_is_refused(box, tmp_path, monkeypatch):
    root, marker, _, _ = box
    monkeypatch.setattr(B, '_hardlinks_protected', lambda: False)
    os.link(root / 'apply-selinux.sh', tmp_path / 'second')
    with pytest.raises(B.Denied) as e:
        _run()
    assert 'hard link' in str(e.value)
    assert not marker.exists()


def test_a_file_no_package_lists_is_refused(box):
    root, marker, _, db = box
    del db['/opt/tak/takserver-policy.te']
    with pytest.raises(B.Denied) as e:
        _run()
    assert 'no installed package lists it' in str(e.value)
    assert not marker.exists()


def test_a_missing_script_gets_the_bash_message(box):
    root, marker, _, _ = box
    (root / 'apply-selinux.sh').unlink()
    rc, _, err = _run()
    assert rc == 127 and 'No such file' in err
    assert not marker.exists()


def test_a_missing_policy_source_is_refused(box):
    root, marker, _, _ = box
    (root / 'takserver-policy.te').unlink()
    with pytest.raises(B.Denied):
        _run()
    assert not marker.exists()


def test_other_bash_shapes_are_not_taken_by_this_step(box):
    assert B._tak_tree_exec(['bash', '/opt/tak/other.sh'], '/', None, 30, None) is None
    assert B._tak_tree_exec(['bash', '-c', 'id'], '/', None, 30, None) is None


def test_the_policy_source_is_on_the_write_deny_list():
    assert '/opt/tak/takserver-policy.te' in B.PATH_DENY_EXACT
    assert '/opt/tak/apply-selinux.sh' in B.PATH_DENY_EXACT


# ── the package database ──

MD5SUMS = ('7739065c2e7573a7bf0eef2bc91f5a35  opt/tak/apply-selinux.sh\n'
           '58f1208dc566fa8098c7671dadb8de7e  opt/tak/takserver-policy.te\n'
           '481aa3261ea2ea08e993ca17d12d3d87  opt/tak/conf/retention/retention-policy.yml\n')


def test_dpkg_parsers():
    assert B._parse_dpkg_owners('takserver: /opt/tak/apply-selinux.sh\n',
                                '/opt/tak/apply-selinux.sh') == ['takserver']
    assert B._parse_dpkg_owners('takserver-core, takserver:amd64: /opt/tak/x\n',
                                '/opt/tak/x') == ['takserver-core', 'takserver:amd64']
    assert B._parse_dpkg_owners('../../etc: /opt/tak/x\n', '/opt/tak/x') == []
    assert B._parse_dpkg_owners('takserver: /opt/tak/y\n', '/opt/tak/x') == []
    assert B._parse_md5sums(MD5SUMS, '/opt/tak/takserver-policy.te') == \
        '58f1208dc566fa8098c7671dadb8de7e'
    assert B._parse_md5sums(MD5SUMS, '/opt/tak/policy.te') is None


def test_rpm_parser():
    d = 'ab' * 32
    text = f'/opt/tak/apply-selinux.sh\t{d}\n/opt/tak/takserver-policy.te\t{"cd" * 32}\n'
    assert B._parse_rpm_digests(text, '/opt/tak/apply-selinux.sh') == d
    assert B._parse_rpm_digests(text, '/opt/tak/x') is None


def _which(names):
    return lambda n, path=None: ('/usr/bin/' + n) if n in names else None


def test_digest_from_dpkg(tmp_path, monkeypatch):
    info = tmp_path / 'info'
    info.mkdir()
    (info / 'takserver.md5sums').write_text(MD5SUMS)
    monkeypatch.setattr(B, '_DPKG_INFO_DIR', str(info))
    monkeypatch.setattr(B.shutil, 'which', _which({'dpkg-query'}))
    monkeypatch.setattr(B, '_pkg_db_run', lambda argv: 'takserver: %s\n' % argv[-1])
    assert B._tak_pkg_digest('/opt/tak/apply-selinux.sh') == \
        ('md5', '7739065c2e7573a7bf0eef2bc91f5a35')
    assert B._tak_pkg_digest('/opt/tak/nope.sh')[0] is None


def test_digest_from_rpm(tmp_path, monkeypatch):
    monkeypatch.setattr(B, '_DPKG_INFO_DIR', str(tmp_path / 'no-dpkg'))
    monkeypatch.setattr(B.shutil, 'which', _which({'rpm'}))
    d = 'ef' * 32
    monkeypatch.setattr(B, '_pkg_db_run', lambda argv: '%s\t%s\n' % (argv[-1], d))
    assert B._tak_pkg_digest('/opt/tak/apply-selinux.sh') == ('sha256', d)
    monkeypatch.setattr(B, '_pkg_db_run', lambda argv: '%s\tnot-hex\n' % argv[-1])
    assert B._tak_pkg_digest('/opt/tak/apply-selinux.sh')[0] is None


def test_no_package_database(tmp_path, monkeypatch):
    monkeypatch.setattr(B, '_DPKG_INFO_DIR', str(tmp_path / 'no-dpkg'))
    monkeypatch.setattr(B.shutil, 'which', _which(set()))
    algo, why = B._tak_pkg_digest('/opt/tak/apply-selinux.sh')
    assert algo is None and 'no package database' in why


# ── the root console sends the same argv through tak-tree ──

class _RootOs:
    path = os.path

    @staticmethod
    def getuid():
        return 0


def _wrap_ns():
    ns = {'os': _RootOs, 'shutil': shutil, '_sys': sys, 'shlex': shlex, '_BROKER_SCRIPT': SCRIPT,
          '_BROKER_CLIENT': '/x/brokerctl.py', '_BROKER_CLIENT_PYFLAGS': ['-I', '-S'],
          '_UFW_LOCK_PATH': '/run/infratak-ufw.lock', '_TAK_TREE_ROOT': '/opt/tak',
          '_broker_should_route': lambda: False, '_broker_available': lambda: False}
    src = APP[APP.index('def _sudo_wrap('):APP.index('# The one lock every ufw call')]
    exec(compile(src, 'app_sudo_wrap_slice', 'exec'), ns)
    return ns


def test_root_console_routes_the_selinux_step_through_tak_tree():
    ns = _wrap_ns()
    assert ns['_sudo_wrap'](ARGV) == [sys.executable, '-I', SCRIPT, 'tak-tree', '--'] + ARGV
    for other in (['bash', '-c', 'id'], ['bash', '/opt/tak/other.sh'],
                  ['bash', '/opt/tak/apply-selinux.sh', 'x']):
        assert ns['_sudo_wrap'](other) == other


def test_every_call_site_uses_the_checked_helper():
    assert APP.count("_sudo_wrap(['bash', '/opt/tak/apply-selinux.sh'])") == 1
    assert APP.count('_tak_apply_selinux(ulog)') == 2
    assert APP.count('_tak_apply_selinux(log_step)') == 1
