# SPDX-License-Identifier: AGPL-3.0-or-later
"""ops #2126: the confined console policy covers the TAK Portal SSH probe (module 2.5).

On the Rocky 9 update box of ops #2115 the console domain logged 7 distinct would-deny lines, 9 to
13 hits each over about 4 hours, all from one caller: `_takportal_ssh_probe` runs the ssh client
with the portal's key from gunicorn. In the audit log:

  * krb5_keytab_t dir search            /var/kerberos/krb5
  * krb5_conf_t file getattr open read  /etc/krb5.conf
  * sssd_var_run_t sock_file write      /run/.heim_org.h5l.kcm-socket
  * sssd_t unix_stream_socket connectto the sssd process behind that socket
  * ssh_port_t tcp_socket name_connect  port 22

The domain is still permissive: these tests keep the rules in step with the code and keep the
rules as narrow as the lines that were seen.
"""
import re
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
TE = REPO / 'selinux' / 'takwerx_console_confined.te'
APP_TEXT = (REPO / 'app.py').read_text(encoding='utf-8')

NEW_TYPES = ('krb5_keytab_t', 'krb5_conf_t', 'sssd_var_run_t', 'sssd_t', 'ssh_port_t')


def _text():
    return TE.read_text()


def _allow_perms(text, target, tclass, source='takwerx_console_t'):
    perms = set()
    pat = r'^allow %s %s:%s\s+(\{[^}]*\}|\w+);' % (re.escape(source), re.escape(target), re.escape(tclass))
    for m in re.finditer(pat, text, re.M):
        perms |= set(m.group(1).strip('{} ').split())
    return perms


def _require_block(text):
    return re.search(r'^require \{(.*?)^\}', text, re.M | re.S).group(1)


def _required_types(text):
    return set(re.findall(r'^\s*type (\w+);', _require_block(text), re.M))


def _required_class_perms(text, cls):
    m = re.search(r'^\s*class %s\s+(\{[^}]*\}|\w+);' % re.escape(cls), _require_block(text), re.M)
    return set(m.group(1).strip('{} ').split()) if m else set()


# --- 1. The rules are there ------------------------------------------------------------------
def test_module_version_is_2_5_or_newer_so_existing_boxes_reload_it():
    # The broker reloads the module only when the shipped version differs from the box stamp.
    m = re.match(r'module takwerx_console_confined (\d+)\.(\d+);', _text().splitlines()[0])
    assert m and (int(m.group(1)), int(m.group(2))) >= (2, 5)


@pytest.mark.parametrize('target,tclass,perms', [
    ('krb5_keytab_t', 'dir', {'search'}),
    ('krb5_conf_t', 'file', {'getattr', 'open', 'read'}),
    ('sssd_var_run_t', 'sock_file', {'write'}),
    ('sssd_t', 'unix_stream_socket', {'connectto'}),
    ('ssh_port_t', 'tcp_socket', {'name_connect'}),
])
def test_console_has_the_permission_seen_in_the_audit_log(target, tclass, perms):
    assert perms <= _allow_perms(_text(), target, tclass), (target, tclass)


def test_every_new_type_is_declared_in_the_require_block():
    # A type that is used but not declared makes checkmodule fail, and then the box keeps the
    # old module with only a line in the broker audit log.
    have = _required_types(_text())
    for t in NEW_TYPES:
        assert t in have, t


def test_the_classes_declare_the_permissions_the_new_rules_use():
    t = _text()
    assert {'search'} <= _required_class_perms(t, 'dir')
    assert {'getattr', 'open', 'read'} <= _required_class_perms(t, 'file')
    assert {'write'} <= _required_class_perms(t, 'sock_file')
    assert {'connectto'} <= _required_class_perms(t, 'unix_stream_socket')
    assert {'name_connect'} <= _required_class_perms(t, 'tcp_socket')


def test_every_type_the_rules_name_is_declared():
    """Any `allow takwerx_console_t X:` target type must be in require { } (or be the domain)."""
    text = _text()
    have = _required_types(text) | {'takwerx_console_t', 'self'}
    named = set(re.findall(r'^allow takwerx_console_t (\w+):', text, re.M))
    assert named - have - {'domain', 'exec_type', 'logfile'} == set()


def test_no_type_is_declared_twice_in_the_require_block():
    types = re.findall(r'^\s*type (\w+);', _require_block(_text()), re.M)
    assert sorted(t for t in set(types) if types.count(t) > 1) == []


# --- 2. Nothing is wider than the lines that were seen -----------------------------------------
def test_kerberos_is_search_and_read_only_and_no_keytab_is_opened():
    t = _text()
    assert _allow_perms(t, 'krb5_keytab_t', 'dir') == {'search'}
    assert _allow_perms(t, 'krb5_keytab_t', 'file') == set()
    assert _allow_perms(t, 'krb5_conf_t', 'file') == {'getattr', 'open', 'read'}
    assert _allow_perms(t, 'krb5_conf_t', 'dir') == set()


def test_the_sssd_socket_is_write_and_connect_only():
    t = _text()
    assert _allow_perms(t, 'sssd_var_run_t', 'sock_file') == {'write'}
    assert _allow_perms(t, 'sssd_var_run_t', 'file') == set()
    assert _allow_perms(t, 'sssd_var_run_t', 'dir') == set()
    assert _allow_perms(t, 'sssd_t', 'unix_stream_socket') == {'connectto'}
    for cls in ('file', 'dir', 'process', 'fd'):
        assert _allow_perms(t, 'sssd_t', cls) == set(), cls


def test_port_22_is_connect_only_no_bind():
    t = _text()
    assert _allow_perms(t, 'ssh_port_t', 'tcp_socket') == {'name_connect'}


def test_the_domain_is_still_permissive_this_change_does_not_enforce_it():
    assert re.search(r'^permissive takwerx_console_t;', _text(), re.M)


# --- 3. The rules match the code that makes the calls ------------------------------------------
def _probe_source():
    start = APP_TEXT.index('def _takportal_ssh_probe(')
    return APP_TEXT[start:APP_TEXT.index('\ndef ', start + 10)]


def test_the_code_really_makes_these_calls():
    src = _probe_source()
    assert "subprocess.run(['ssh', '-i', key" in src            # the ssh client, in the console domain
    assert "~/TAK-Portal/data/ssh/tak_ssh_ed25519" in src       # TAK Portal's key
    assert "@127.0.0.1'" in src                                  # port 22 on loopback (no -p)
    assert "'-p'" not in src


def test_the_history_note_names_the_ops_issue_and_the_caller():
    head = _text().split('# Delivery:')[0]
    assert re.search(r'^#   2\.5  ops #2126', head, re.M)
    assert '_takportal_ssh_probe' in head


# --- 4. The module compiles (where checkpolicy is installed: Rocky / RHEL) ------------------------
@pytest.mark.skipif(not (shutil.which('checkmodule') and shutil.which('semodule_package')),
                    reason='checkpolicy is not installed')
def test_module_compiles_and_packages(tmp_path):
    te = tmp_path / 'takwerx_console_confined.te'
    te.write_text(_text())
    r = subprocess.run(['checkmodule', '-M', '-m', '-o', str(tmp_path / 'takwerx_console_confined.mod'), str(te)],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    r = subprocess.run(['semodule_package', '-o', str(tmp_path / 'm.pp'), '-m',
                        str(tmp_path / 'takwerx_console_confined.mod')], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
