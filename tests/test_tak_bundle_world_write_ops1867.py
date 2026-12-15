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
"""ops #1867: nothing in an unpacked TAK Docker bundle is writable by every local account.

The tak.gov Docker zips record most files as 666 or 777 (5.8-105 and 5.9-24: 171 of 180
files). `_safe_extract_zip(apply_modes=True)` copied those modes to disk, so any local account
could edit makeCert.sh, setenv.sh or the health scripts, and the edit ran at the next
certificate action or TAK start. Three parts are tested here:

1. the unpack never keeps a write bit for group or others;
2. `_tak_bundle_drop_world_write` repairs a tree already on disk (console start, TAK update);
3. both callers are wired, and the broker accepts the root-container call for entries the
   console does not own.

The code under test is taken from app.py by name and run on real files in a temp folder.
"""

import ast
import importlib.util
import io
import os
import pathlib
import shutil
import stat
import types
import zipfile

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)

pytestmark = pytest.mark.skipif(os.name != 'posix', reason='unix file modes')


def _src(kind, name):
    for n in TREE.body:
        if kind == 'def' and isinstance(n, ast.FunctionDef) and n.name == name:
            return ast.get_source_segment(APP, n)
        if kind == 'assign' and isinstance(n, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id == name for t in n.targets):
            return ast.get_source_segment(APP, n)
    raise AssertionError(f'{name} was renamed or removed (ops #1867)')


def _mode(p):
    return stat.S_IMODE(os.lstat(p).st_mode)


# ── 1. the unpack ────────────────────────────────────────────────────────────────────────

def _unpack_ns():
    import re
    ns = {'os': os, 're': re, 'shutil': shutil, 'zipfile': zipfile}
    for n in ('_safe_archive_name', '_safe_extract_zip'):
        exec(compile(_src('def', n), f'app.py:{n}', 'exec'), ns)
    return ns


def _zip(entries):
    """[(name, mode), ...] -> an open ZipFile whose entries record those unix modes."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w') as zf:
        for name, mode in entries:
            info = zipfile.ZipInfo(name)
            if name.endswith('/'):
                info.external_attr = ((0o040000 | mode) << 16) | 0x10
                zf.writestr(info, '')
            else:
                info.external_attr = (0o100000 | mode) << 16
                zf.writestr(info, '#!/bin/sh\n')
    return zipfile.ZipFile(buf)


# The shape of takserver-docker-hardened-5.8-RELEASE-105.zip (modes read from the real zip).
BUNDLE = [
    ('b/tak/', 0o755),
    ('b/tak/certs/', 0o777),
    ('b/tak/certs/makeCert.sh', 0o777),
    ('b/tak/certs/makeRootCa.sh', 0o777),
    ('b/tak/certs/revokeCert.sh', 0o777),
    ('b/tak/certs/cert-metadata.sh', 0o666),
    ('b/tak/setenv.sh', 0o666),
    ('b/tak/configureInDocker.sh', 0o777),
    ('b/tak/db-utils/configureInDocker.sh', 0o666),
    ('b/tak/CoreConfig.example.xml', 0o666),
    ('b/tak/health/takserver/health_check.sh', 0o666),
    ('b/tak/takserver.war', 0o644),
    ('b/docker/Dockerfile.hardened-takserver', 0o666),
]


def test_unpack_writes_nothing_group_or_other_writable(tmp_path):
    """The proof test: red on dev, where 171 of 180 bundle files landed 666 or 777."""
    dest = tmp_path / 'tak-docker'
    dest.mkdir()
    written = _unpack_ns()['_safe_extract_zip'](_zip(BUNDLE), str(dest), apply_modes=True)
    assert len(written) == 11
    open_files = [(p[len(str(dest)) + 1:], oct(_mode(p))) for p in written if _mode(p) & 0o022]
    assert open_files == []
    open_dirs = [str(d) for d, _dirs, _files in os.walk(dest) if _mode(d) & 0o002]
    assert open_dirs == []


def test_unpack_keeps_read_and_execute_bits(tmp_path):
    """The containers start before the group step and reach the tree as "other": the read and
    execute bits the zip records must stay (the database entrypoint is run that way)."""
    dest = tmp_path / 'd'
    dest.mkdir()
    _unpack_ns()['_safe_extract_zip'](_zip(BUNDLE), str(dest), apply_modes=True)
    assert _mode(dest / 'b/tak/certs/makeCert.sh') == 0o755
    assert _mode(dest / 'b/tak/configureInDocker.sh') == 0o755
    assert _mode(dest / 'b/tak/setenv.sh') == 0o644
    assert _mode(dest / 'b/tak/CoreConfig.example.xml') == 0o644
    assert _mode(dest / 'b/tak/takserver.war') == 0o644


@pytest.mark.parametrize('recorded', [0o777, 0o775, 0o757, 0o766, 0o666, 0o664, 0o646, 0o722,
                                      0o602, 0o620, 0o755, 0o750, 0o700, 0o644, 0o600, 0o444,
                                      0o4777, 0o2777, 0o1777])
def test_unpack_mode_is_the_recorded_mode_without_group_and_other_write(tmp_path, recorded):
    dest = tmp_path / 'd'
    dest.mkdir()
    _unpack_ns()['_safe_extract_zip'](_zip([('f.sh', recorded)]), str(dest), apply_modes=True)
    assert _mode(dest / 'f.sh') == recorded & 0o755


def test_unpack_without_apply_modes_is_unchanged(tmp_path):
    """The Cesium tiles upload never applied zip modes: files get the process default."""
    dest = tmp_path / 'd'
    dest.mkdir()
    old = os.umask(0o022)
    try:
        _unpack_ns()['_safe_extract_zip'](_zip([('f.sh', 0o777)]), str(dest))
    finally:
        os.umask(old)
    assert _mode(dest / 'f.sh') == 0o644


# ── 2. the repair of a tree already on disk ──────────────────────────────────────────────

class _Runner:
    """Stands in for subprocess.run. `works=True` does what root in the TAK image would do:
    `chmod o-w` on each named entry under the mounted root."""

    def __init__(self, works=True):
        self.works = works
        self.calls = []

    def run(self, argv, **kw):
        argv = list(argv)
        self.calls.append(argv)
        if self.works:
            root = argv[argv.index('-v') + 1].split(':')[0]
            for rel in argv[argv.index('sh', argv.index('-c')) + 1:]:
                p = os.path.join(root, rel)
                os.chmod(p, _mode(p) & ~0o002)
        return types.SimpleNamespace(returncode=0, stdout='', stderr='')


def _repair_ns(runner=None, not_mine=(), docker_root=None, bundle_dirs=()):
    """app.py's repair with the box stubbed out. `not_mine`: paths the console cannot open
    (another account's entries)."""
    runner = runner or _Runner()
    said, audits = [], []
    real_open = os.open

    def _open(path, flags, *a, **k):
        if str(path) in {str(p) for p in not_mine}:
            raise PermissionError(13, 'Permission denied', str(path))
        return real_open(path, flags, *a, **k)

    fake_os = types.SimpleNamespace(**{k: getattr(os, k) for k in dir(os) if not k.startswith('__')})
    fake_os.open = _open
    ns = {'os': fake_os, '_stat': stat,
          'subprocess': types.SimpleNamespace(run=runner.run),
          '_sudo_wrap': lambda a: list(a),
          'TAK_CONTAINER': 'takserver',
          'TAK_DOCKER_ROOT': str(docker_root) if docker_root else '/nonexistent/tak-docker',
          '_tak_is_bundle_dir': lambda p: str(p) in {str(b) for b in bundle_dirs},
          'audit': lambda *a, **k: audits.append(a)}
    for kind, n in (('assign', '_TAK_BUNDLE_WW_BATCH'), ('def', '_tak_bundle_roots'),
                    ('def', '_tak_bundle_drop_world_write')):
        exec(compile(_src(kind, n), f'app.py:{n}', 'exec'), ns)
    ns['_said'], ns['_audits'], ns['_runner'] = said, audits, runner
    return ns


def _tree(tmp_path):
    """A bundle as every release up to 10.4.13 left it, plus the group step (g+rwX)."""
    root = tmp_path / 'tak-docker'
    certs = root / 'bundle' / 'tak' / 'certs'
    (certs / 'files').mkdir(parents=True)
    modes = {
        certs / 'makeCert.sh': 0o777,
        certs / 'makeRootCa.sh': 0o777,
        certs / 'cert-metadata.sh': 0o666,
        root / 'bundle' / 'tak' / 'setenv.sh': 0o666,
        root / 'bundle' / 'tak' / 'takserver.war': 0o664,
        certs / 'files' / 'takserver.jks': 0o660,
        certs / 'files' / 'admin.pem': 0o644,
    }
    for p, m in modes.items():
        p.write_text('x')
        os.chmod(p, m)
    os.chmod(certs, 0o775)
    os.chmod(root / 'bundle' / 'tak', 0o775)
    return root, certs, modes


def test_repair_takes_other_write_off_files_and_keeps_every_other_bit(tmp_path):
    root, certs, modes = _tree(tmp_path)
    ns = _repair_ns()
    fixed, left = ns['_tak_bundle_drop_world_write']([str(root)], ns['_said'].append)
    assert (fixed, left) == (4, [])
    for p, m in modes.items():
        assert _mode(p) == m & ~0o002, p
    assert _mode(certs / 'makeCert.sh') == 0o775            # group 0 (the container) keeps write
    assert _mode(certs) == 0o775
    assert ns['_runner'].calls == []                        # the console's own files: no root step
    assert len(ns['_said']) == 1 and '4 file(s) and folder(s)' in ns['_said'][0]
    assert ns['_audits'] == [('tak_bundle_world_write_fix', 'entries=4 left=0')]


def test_repair_is_idempotent_and_silent_when_nothing_is_open(tmp_path):
    root, _certs, _modes = _tree(tmp_path)
    ns = _repair_ns()
    ns['_tak_bundle_drop_world_write']([str(root)], ns['_said'].append)
    del ns['_said'][:], ns['_audits'][:]
    assert ns['_tak_bundle_drop_world_write']([str(root)], ns['_said'].append) == (0, [])
    assert ns['_said'] == [] and ns['_audits'] == [] and ns['_runner'].calls == []


def test_repair_closes_an_open_folder_and_the_root_itself(tmp_path):
    root, certs, _modes = _tree(tmp_path)
    os.chmod(certs, 0o777)
    os.chmod(root, 0o777)
    ns = _repair_ns()
    fixed, left = ns['_tak_bundle_drop_world_write']([str(root)], ns['_said'].append)
    assert (fixed, left) == (6, [])
    assert _mode(certs) == 0o775 and _mode(root) == 0o775


def test_repair_leaves_a_sticky_folder_alone(tmp_path):
    root, _certs, _modes = _tree(tmp_path)
    shared = root / 'bundle' / 'tak' / 'tmp'
    shared.mkdir()
    os.chmod(shared, 0o1777)
    ns = _repair_ns()
    fixed, left = ns['_tak_bundle_drop_world_write']([str(root)], ns['_said'].append)
    assert (fixed, left) == (4, [])
    assert _mode(shared) == 0o1777


def test_repair_never_follows_a_link_out_of_the_tree(tmp_path):
    root, certs, _modes = _tree(tmp_path)
    outside = tmp_path / 'outside'
    outside.mkdir()
    victim = outside / 'victim.sh'
    victim.write_text('x')
    os.chmod(victim, 0o666)
    os.chmod(outside, 0o777)
    os.symlink(victim, certs / 'link-to-file.sh')
    os.symlink(outside, certs / 'link-to-folder')
    ns = _repair_ns()
    fixed, left = ns['_tak_bundle_drop_world_write']([str(root)], ns['_said'].append)
    assert (fixed, left) == (4, [])
    assert _mode(victim) == 0o666 and _mode(outside) == 0o777


def test_repair_refuses_a_root_that_is_a_link(tmp_path):
    root, certs, _modes = _tree(tmp_path)
    link = tmp_path / 'link-root'
    os.symlink(root, link)
    ns = _repair_ns()
    assert ns['_tak_bundle_drop_world_write']([str(link)], ns['_said'].append) == (0, [])
    assert _mode(certs / 'makeCert.sh') == 0o777


def test_own_chmod_does_not_follow_a_link_swapped_in_after_the_scan(tmp_path):
    """The scan saw a file; a link stands there when the console opens it. O_NOFOLLOW refuses
    it, so the link's target keeps its mode (it then goes to the root-container step, where a
    link can only point inside that container)."""
    root, certs, _modes = _tree(tmp_path)
    victim = tmp_path / 'victim'
    victim.write_text('x')
    os.chmod(victim, 0o666)
    target = certs / 'makeCert.sh'
    ns = _repair_ns(runner=_Runner(works=False))
    real_lstat = os.lstat
    state = {'swapped': False}

    def _lstat(p, *a, **k):
        st = real_lstat(p, *a, **k)
        if str(p) == str(target) and not state['swapped']:
            state['swapped'] = True
            os.unlink(target)
            os.symlink(victim, target)
        return st

    ns['os'].lstat = _lstat
    ns['_tak_bundle_drop_world_write']([str(root)], ns['_said'].append)
    assert _mode(victim) == 0o666
    assert os.path.islink(target)


def test_entries_of_another_account_go_to_root_in_the_tak_image(tmp_path):
    root, certs, _modes = _tree(tmp_path)
    foreign = [certs / 'makeCert.sh', certs / 'cert-metadata.sh']
    ns = _repair_ns(not_mine=foreign)
    fixed, left = ns['_tak_bundle_drop_world_write']([str(root)], ns['_said'].append)
    assert (fixed, left) == (4, [])
    assert _mode(certs / 'makeCert.sh') == 0o775 and _mode(certs / 'cert-metadata.sh') == 0o664
    assert len(ns['_runner'].calls) == 1
    argv = ns['_runner'].calls[0]
    assert argv[:argv.index('-c') + 2] == [
        'docker', 'run', '--rm', '--network', 'none', '--user', '0',
        '-v', f'{root}:/mnt/takown', '--entrypoint', 'sh', 'takserver', '-c',
        'cd /mnt/takown && chmod o-w -- "$@"']
    assert sorted(argv[argv.index('-c') + 3:]) == ['bundle/tak/certs/cert-metadata.sh',
                                                   'bundle/tak/certs/makeCert.sh']
    assert 'chmod' not in argv[:2]                          # never a host chmod as root


def test_what_cannot_be_changed_is_reported_not_hidden(tmp_path):
    root, certs, _modes = _tree(tmp_path)
    foreign = [certs / 'makeCert.sh']
    ns = _repair_ns(runner=_Runner(works=False), not_mine=foreign)
    fixed, left = ns['_tak_bundle_drop_world_write']([str(root)], ns['_said'].append)
    assert fixed == 3 and left == [str(certs / 'makeCert.sh')]
    assert _mode(certs / 'makeCert.sh') == 0o777
    warn = [m for m in ns['_said'] if m.startswith('⚠')]
    assert len(warn) == 1 and str(certs / 'makeCert.sh') in warn[0] and 'chmod o-w' in warn[0]
    assert ns['_audits'] == [('tak_bundle_world_write_fix', 'entries=3 left=1')]


def test_root_container_calls_are_batched(tmp_path):
    root = tmp_path / 'tak-docker'
    root.mkdir()
    files = []
    for i in range(450):
        p = root / f'f{i:03d}.sh'
        p.write_text('x')
        os.chmod(p, 0o777)
        files.append(p)
    ns = _repair_ns(not_mine=files)
    fixed, left = ns['_tak_bundle_drop_world_write']([str(root)], ns['_said'].append)
    assert (fixed, left) == (450, [])
    sizes = [len(c[c.index('-c') + 3:]) for c in ns['_runner'].calls]
    assert sizes == [200, 200, 50]


def test_no_bundle_on_the_box_means_no_work(tmp_path):
    ns = _repair_ns(docker_root=tmp_path / 'missing')
    assert ns['_tak_bundle_roots']() == []
    assert ns['_tak_bundle_drop_world_write'](plog=ns['_said'].append) == (0, [])
    assert ns['_said'] == [] and ns['_runner'].calls == []


def test_roots_are_the_unzip_folder_and_never_a_link(tmp_path):
    root = tmp_path / 'tak-docker'
    root.mkdir()
    ns = _repair_ns(docker_root=root)
    assert ns['_tak_bundle_roots']() == [os.path.realpath(root)]
    link = tmp_path / 'link'
    os.symlink(root, link)
    assert _repair_ns(docker_root=link)['_tak_bundle_roots']() == []


def test_roots_add_the_bundle_opt_tak_points_into_when_it_is_elsewhere(tmp_path):
    """An older layout: /opt/tak is a link into a bundle outside the unzip folder. Only a real
    bundle folder is added (never `/` or a native /opt/tak)."""
    root = tmp_path / 'tak-docker'
    root.mkdir()
    old_bundle = tmp_path / 'old' / 'takserver-docker-5.5'
    (old_bundle / 'tak').mkdir(parents=True)
    for bundle_dirs, want in (((old_bundle,), [os.path.realpath(root), os.path.realpath(old_bundle)]),
                              ((), [os.path.realpath(root)])):
        ns = _repair_ns(docker_root=root, bundle_dirs=[os.path.realpath(b) for b in bundle_dirs])
        real = os.path
        ns['os'].path = types.SimpleNamespace(
            isdir=real.isdir, join=real.join, dirname=real.dirname, sep=real.sep,
            islink=lambda p: p == '/opt/tak' or real.islink(p),
            realpath=lambda p: real.realpath(old_bundle / 'tak') if p == '/opt/tak' else real.realpath(p))
        assert ns['_tak_bundle_roots']() == want


# ── 3. wiring ────────────────────────────────────────────────────────────────────────────

def test_console_start_runs_the_repair():
    i = APP.index('# ops #1867 — existing Docker TAK boxes')
    block = APP[i:i + 900]
    assert '_tak_bundle_drop_world_write(plog=' in block
    assert 'non-fatal' in block                              # a failure never stops the console


def test_docker_tak_update_repairs_before_the_containers_start():
    up = _src('def', 'run_takserver_upgrade_container')
    fix = up.index('_tak_bundle_drop_world_write([new_ctx], ulog)')
    assert up.index('_safe_extract_zip(zf, TAK_DOCKER_ROOT, apply_modes=True)') < fix
    assert up.index('_tak_setenv_carry(old_tak, new_tak') < fix
    assert fix < up.index('_container_own_tree(new_tak, ulog)') < up.index('_start_stack(new_ctx, new_tak')


def test_both_bundle_unpacks_go_through_the_masked_helper():
    """No second unpack path that could bring the zip's modes back."""
    for fn in ('run_takserver_upgrade_container', '_deploy_takserver_container'):
        src = _src('def', fn)
        assert '_safe_extract_zip(zf, TAK_DOCKER_ROOT, apply_modes=True)' in src
        assert 'extractall' not in src and 'os.chmod(' not in src
    helper = _src('def', '_safe_extract_zip')
    assert '& ~0o022' in helper


def test_exec_bit_repair_adds_no_write_bit_for_group_or_others(tmp_path):
    """_tak_bundle_repair_exec_bits runs right after the unpack: 644 -> 755, never 775 or 777."""
    f = tmp_path / 'configureInDocker.sh'
    f.write_text('x')
    os.chmod(f, 0o644)
    ns = {'os': os, '_with_authentik_deploy_guard': lambda fn: fn}
    exec(compile(_src('def', '_tak_bundle_repair_exec_bits'), 'app.py', 'exec'), ns)
    assert ns['_tak_bundle_repair_exec_bits'](str(tmp_path)) == 1
    assert _mode(f) == 0o755


def _broker():
    spec = importlib.util.spec_from_file_location('takwerx_broker_ops1867',
                                                  REPO / 'broker' / 'takwerx_broker.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_broker_accepts_the_root_container_call_of_a_non_root_console():
    """A non-root console sends the fallback through the broker: it must pass the rulebook
    as sent, and the same call with a mount outside the bundle folder must not."""
    B = _broker()
    root = B._NONROOT_HOME + '/tak-docker'

    def argv(mount):
        return ['docker', 'run', '--rm', '--network', 'none', '--user', '0',
                '-v', f'{mount}:/mnt/takown', '--entrypoint', 'sh', 'takserver', '-c',
                'cd /mnt/takown && chmod o-w -- "$@"', 'sh',
                'takserver-docker-hardened-5.8-RELEASE-105/tak/certs/makeCert.sh']

    B.check_exec(argv(root))                                              # raises Denied if refused
    B.check_exec(argv(root + '/takserver-docker-hardened-5.8-RELEASE-105'))
    for bad in ('/etc', '/', B._NONROOT_HOME):
        with pytest.raises(B.Denied):
            B.check_exec(argv(bad))
