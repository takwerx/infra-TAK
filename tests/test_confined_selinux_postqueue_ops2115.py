# SPDX-License-Identifier: AGPL-3.0-or-later
"""ops #2115: the confined console policy covers the calls 2.3 missed.

The 10.4.15 release test counted would-deny lines from the console on a fresh Rocky 9 box and
on nuc, outside the four families module 2.3 (ops #1918) covers:

  * `postqueue -p` / `postqueue -f`   Email Relay health banner and the retry button. Postfix's
                                      own tool runs IN the console domain, about 17 lines a call
                                      (nuc: 105 lines in 3 hours).
  * stat of /etc/docker               container_config_t, getattr
  * read of /proc/sys/fs/suid_dumpable   the core-dump check at startup (ops #1103)
  * ioctl on a cgroup file            python's text-mode open() on cgroup.procs (psutil)
  * execute of ~/.local/bin/caddy     user_home_t where policy says home_bin_t: LABEL DRIFT, so
                                      the file is relabelled and no rule is added for user_home_t

The domain is still permissive: these tests keep the rules and the heal in step with the code.
"""
import ast
import re
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
TE = REPO / 'selinux' / 'takwerx_console_confined.te'
APP_TEXT = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP_TEXT)


def _text():
    return TE.read_text()


def _allow_perms(text, target, tclass, source='takwerx_console_t'):
    perms = set()
    pat = r'^allow %s %s:%s\s+(\{[^}]*\}|\w+);' % (re.escape(source), re.escape(target), re.escape(tclass))
    for m in re.finditer(pat, text, re.M):
        perms |= set(m.group(1).strip('{} ').split())
    return perms


def _required_types(text):
    block = re.search(r'^require \{(.*?)^\}', text, re.M | re.S).group(1)
    return set(re.findall(r'^\s*type (\w+);', block, re.M))


def _required_class_perms(text, cls):
    block = re.search(r'^require \{(.*?)^\}', text, re.M | re.S).group(1)
    m = re.search(r'^\s*class %s\s+(\{[^}]*\}|\w+);' % re.escape(cls), block, re.M)
    return set(m.group(1).strip('{} ').split()) if m else set()


# --- 1. The rules are there ----------------------------------------------------------------
def test_module_version_is_2_4_or_newer_so_existing_boxes_reload_it():
    m = re.match(r'module takwerx_console_confined (\d+)\.(\d+);', _text().splitlines()[0])
    assert m and (int(m.group(1)), int(m.group(2))) >= (2, 4)


@pytest.mark.parametrize('target,tclass,perms', [
    ('postfix_etc_t', 'dir', {'getattr', 'open', 'read', 'search'}),
    ('postfix_etc_t', 'file', {'getattr', 'open', 'read'}),
    ('postfix_spool_t', 'dir', {'search'}),
    ('postfix_public_t', 'dir', {'search'}),
    ('postfix_public_t', 'sock_file', {'getattr', 'write'}),
    ('postfix_master_t', 'unix_stream_socket', {'connectto'}),
    ('devlog_t', 'lnk_file', {'read'}),
    ('devlog_t', 'sock_file', {'write'}),
    ('syslogd_var_run_t', 'dir', {'search'}),
    ('kernel_t', 'unix_dgram_socket', {'sendto'}),
    ('container_config_t', 'dir', {'getattr'}),
    ('sysctl_fs_t', 'dir', {'search'}),
    ('proc_security_t', 'file', {'getattr', 'ioctl', 'open', 'read'}),
    ('cgroup_t', 'file', {'ioctl', 'open', 'read'}),
])
def test_console_has_the_permission_seen_in_the_audit_log(target, tclass, perms):
    assert perms <= _allow_perms(_text(), target, tclass), (target, tclass)


def test_console_may_create_and_connect_a_unix_datagram_socket_for_dev_log():
    assert {'create', 'connect'} <= _allow_perms(_text(), 'self', 'unix_dgram_socket')


def test_every_new_type_is_declared_in_the_require_block():
    # A type that is used but not declared makes checkmodule fail, and then the box keeps the
    # old module with only a line in the broker audit log.
    have = _required_types(_text())
    for t in ('container_config_t', 'proc_security_t', 'sysctl_fs_t', 'postfix_etc_t', 'postfix_spool_t',
              'postfix_public_t', 'postfix_master_t', 'devlog_t', 'syslogd_var_run_t'):
        assert t in have, t


def test_the_new_unix_datagram_permissions_are_declared_as_a_class():
    assert {'connect', 'create', 'sendto', 'getattr'} <= _required_class_perms(_text(), 'unix_dgram_socket')


def test_every_type_the_rules_name_is_declared():
    """Any `allow takwerx_console_t X:` target type must be in require { } (or be the domain)."""
    text = _text()
    have = _required_types(text) | {'takwerx_console_t', 'self'}
    named = set(re.findall(r'^allow takwerx_console_t (\w+):', text, re.M))
    assert named - have - {'domain', 'exec_type', 'logfile'} == set()


# --- 2. Nothing is wider than the call that was seen -----------------------------------------
def test_postfix_files_are_read_only_and_the_queue_is_never_opened():
    t = _text()
    assert not ({'write', 'create', 'unlink', 'rename', 'append', 'setattr'}
                & (_allow_perms(t, 'postfix_etc_t', 'file') | _allow_perms(t, 'postfix_etc_t', 'dir')))
    assert _allow_perms(t, 'postfix_spool_t', 'dir') == {'search'}
    assert _allow_perms(t, 'postfix_spool_t', 'file') == set()
    assert _allow_perms(t, 'postfix_public_t', 'sock_file') == {'getattr', 'write'}
    assert _allow_perms(t, 'postfix_master_t', 'unix_stream_socket') == {'connectto'}


def test_docker_config_folder_is_stat_only():
    t = _text()
    assert _allow_perms(t, 'container_config_t', 'dir') == {'getattr'}
    assert _allow_perms(t, 'container_config_t', 'file') == set()


def test_kernel_sysctl_is_read_only():
    t = _text()
    assert not ({'write', 'setattr', 'append'} & _allow_perms(t, 'proc_security_t', 'file'))


def test_no_rule_grants_execute_on_user_home_t_for_the_caddy_label_drift():
    # The caddy helper's wrong label is fixed by a relabel. The 2.3 rule on home_bin_t stays;
    # nothing may be added for user_home_t (it would put the drift into the policy for good).
    assert 'execute' not in _allow_perms(_text(), 'user_home_t', 'file')
    assert 'execute_no_trans' not in _allow_perms(_text(), 'user_home_t', 'file')


def test_the_domain_is_still_permissive_this_change_does_not_enforce_it():
    assert re.search(r'^permissive takwerx_console_t;', _text(), re.M)


# --- 3. The rules match the code that makes the calls ------------------------------------------
def test_the_code_really_makes_these_calls():
    assert "['postqueue', '-p']" in APP_TEXT
    assert "['postqueue', '-f']" in APP_TEXT
    assert "os.path.isdir('/etc/docker')" in APP_TEXT
    assert "proc = '/proc/sys/fs/suid_dumpable'" in APP_TEXT


# --- 4. The label heal for ~/.local/bin/caddy ----------------------------------------------------
def _segment(name):
    for node in TREE.body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return ast.get_source_segment(APP_TEXT, node)
    raise AssertionError(f'{name} not found at module level in app.py')


class _Run:
    """A stand-in for subprocess.run that plays matchpathcon, ls -Zd, getenforce and restorecon."""
    def __init__(self, want_t, cur_t, enforce='Enforcing', restorecon_rc=0):
        self.want_t, self.cur_t, self.enforce, self.rc = want_t, cur_t, enforce, restorecon_rc
        self.calls = []

    def __call__(self, cmd, **kw):
        self.calls.append(list(cmd))
        out = ''
        rc = 0
        if cmd[0] == 'getenforce':
            out = self.enforce + '\n'
        elif cmd[0] == 'matchpathcon':
            out = '%s\tsystem_u:object_r:%s:s0\n' % (cmd[1], self.want_t)
        elif cmd[0] == 'ls':
            out = 'unconfined_u:object_r:%s:s0 %s\n' % (self.cur_t, cmd[-1])
        elif 'restorecon' in cmd:
            rc = self.rc
        return subprocess.CompletedProcess(cmd, rc, out, '' if rc == 0 else 'denied')

    def restorecons(self):
        return [c for c in self.calls if 'restorecon' in c]


@pytest.fixture()
def heal(tmp_path, monkeypatch):
    import os
    f = tmp_path / 'caddy'
    f.write_text('#!/bin/bash\n')
    run = _Run('home_bin_t', 'user_home_t')

    class _Sub:
        run = staticmethod(lambda *a, **k: _Sub.impl(*a, **k))
        CompletedProcess = subprocess.CompletedProcess
    _Sub.impl = run
    ns = {'os': os, 'shutil': shutil, 'subprocess': _Sub,
          '_distro_family': lambda: 'rhel',
          '_sudo_wrap': lambda c: ['sudo', '-n'] + list(c)}
    monkeypatch.setattr(shutil, 'which', lambda n, **k: '/usr/sbin/' + n)
    exec(compile(_segment('_selinux_heal_path_label'), 'app.py:heal', 'exec'), ns)
    ns['_run'], ns['_file'], ns['_Sub'] = run, f, _Sub
    return ns


def test_a_drifted_file_is_relabelled_with_restorecon_on_that_one_path(heal):
    logs = []
    assert heal['_selinux_heal_path_label'](str(heal['_file']), log=logs.append) is True
    assert heal['_run'].restorecons() == [['sudo', '-n', 'restorecon', str(heal['_file'])]]
    assert any('user_home_t -> home_bin_t' in m for m in logs)


def test_a_file_with_the_right_label_is_left_alone(heal):
    heal['_run'].cur_t = 'home_bin_t'
    assert heal['_selinux_heal_path_label'](str(heal['_file'])) is False
    assert heal['_run'].restorecons() == []


def test_selinux_disabled_changes_nothing(heal):
    heal['_run'].enforce = 'Disabled'
    assert heal['_selinux_heal_path_label'](str(heal['_file'])) is False
    assert heal['_run'].restorecons() == []


def test_a_box_that_is_not_rhel_changes_nothing(heal):
    heal['_distro_family'] = lambda: 'debian'
    heal['_selinux_heal_path_label'].__globals__['_distro_family'] = lambda: 'debian'
    assert heal['_selinux_heal_path_label'](str(heal['_file'])) is False
    assert heal['_run'].calls == []


def test_a_link_or_a_missing_path_is_not_followed(heal, tmp_path):
    link = tmp_path / 'link'
    link.symlink_to(heal['_file'])
    assert heal['_selinux_heal_path_label'](str(link)) is False
    assert heal['_selinux_heal_path_label'](str(tmp_path / 'nope')) is False
    assert heal['_run'].restorecons() == []


def test_a_failed_restorecon_is_reported_and_never_raises(heal):
    heal['_run'].rc = 1
    logs = []
    assert heal['_selinux_heal_path_label'](str(heal['_file']), log=logs.append) is False
    assert any('restorecon failed' in m for m in logs)


def test_the_tool_error_path_never_raises(heal):
    def boom(*a, **k):
        raise OSError('no matchpathcon')
    heal['_Sub'].impl = boom
    assert heal['_selinux_heal_path_label'](str(heal['_file'])) is False


def test_the_caddy_helper_install_calls_the_heal_on_both_paths():
    # 'installed' (new file) and 'current' (a box that already has it, at the next console start).
    seg = _segment('_takportal_install_caddy_validate_shim')
    assert seg.count('_selinux_heal_path_label(dest') == 2
    assert seg.index("_selinux_heal_path_label(dest, log=log_fn)    # ops #2115: a box") < seg.index("return 'current'")
    assert seg.index('os.replace(tmp, dest)') < seg.index("_selinux_heal_path_label(dest, log=log_fn)            #")


def test_the_heal_is_not_called_for_a_caddy_that_is_not_ours():
    seg = _segment('_takportal_install_caddy_validate_shim')
    not_ours = seg[seg.index('TAKPORTAL_CADDY_SHIM_MARKER not in have'):seg.index("return 'skipped'", seg.index('TAKPORTAL_CADDY_SHIM_MARKER not in have'))]
    assert '_selinux_heal_path_label' not in not_ours


# --- 5. The module compiles (where checkpolicy is installed: Rocky / RHEL) ------------------------
@pytest.mark.skipif(not (shutil.which('checkmodule') and shutil.which('semodule_package')),
                    reason='checkpolicy is not installed')
def test_module_compiles_and_packages(tmp_path):
    te = tmp_path / 'takwerx_console_confined.te'
    te.write_text(_text())
    r = subprocess.run(['checkmodule', '-M', '-m', '-o', str(tmp_path / 'm.mod'), str(te)],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    r = subprocess.run(['semodule_package', '-o', str(tmp_path / 'm.pp'), '-m', str(tmp_path / 'm.mod')],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
