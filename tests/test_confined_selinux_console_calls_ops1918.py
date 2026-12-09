# SPDX-License-Identifier: AGPL-3.0-or-later
"""ops #1918: the confined console policy covers the calls the console really makes.

On nuc (Rocky 9.8) the journal showed these would-deny lines from the console (gunicorn)
in one day:

  * connect to tcp 5000 (128 times)      the CloudTAK API on 127.0.0.1:5000
  * connect to tcp 25 (11 times)         smtplib to localhost:25 (Email Relay)
      and the read of /proc/sys/net/ipv6/conf/all/disable_ipv6 (the same 11 times)
  * run / read of ~/.local/bin/caddy     TAK Portal's validate helper (ops #298)
  * getattr of /var/lib/caddy            the stat of Caddy's home directory

The module only had port 5001 (commplex_link_port_t, the console's own port), so none of
them were covered. The domain is still permissive, so nothing was blocked; these tests keep
the rules in step with the code, for the day the domain is enforced.

Port types come from the RHEL 9 base policy: 5000 is commplex_main_port_t, 5001 is
commplex_link_port_t, 25 is smtp_port_t (read from a Rocky 9.8 box with setools).
"""
import re
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
TE = REPO / 'selinux' / 'takwerx_console_confined.te'
APP = REPO / 'app.py'


def _text():
    return TE.read_text()


def _allow_perms(text, target, tclass):
    """Every permission the console domain gets on TARGET:TCLASS, from all its allow lines."""
    perms = set()
    pat = r'^allow takwerx_console_t %s:%s\s+(\{[^}]*\}|\w+);' % (re.escape(target), re.escape(tclass))
    for m in re.finditer(pat, text, re.M):
        perms |= set(m.group(1).strip('{} ').split())
    return perms


def _required_types(text):
    block = re.search(r'^require \{(.*?)^\}', text, re.M | re.S).group(1)
    return set(re.findall(r'^\s*type (\w+);', block, re.M))


# --- 1. The rules are there --------------------------------------------------------------
def test_module_version_is_2_3_or_newer_so_existing_boxes_reload_it():
    # The broker reloads the module only when the shipped version differs from the stamp
    # on the box, so a rule change without a new number reaches nobody.
    m = re.match(r'module takwerx_console_confined (\d+)\.(\d+);', _text().splitlines()[0])
    assert m and (int(m.group(1)), int(m.group(2))) >= (2, 3)


def test_console_may_connect_to_the_cloudtak_api_on_port_5000():
    assert 'name_connect' in _allow_perms(_text(), 'commplex_main_port_t', 'tcp_socket')


def test_console_may_connect_to_the_local_mail_relay_on_port_25():
    assert 'name_connect' in _allow_perms(_text(), 'smtp_port_t', 'tcp_socket')


def test_console_may_read_the_ipv6_sysctl_that_every_connect_reads():
    assert {'getattr', 'open', 'read'} <= _allow_perms(_text(), 'sysctl_net_t', 'file')
    assert 'search' in _allow_perms(_text(), 'sysctl_net_t', 'dir')


def test_console_may_run_the_caddy_validate_helper_in_the_users_bin_folder():
    assert {'execute', 'execute_no_trans', 'getattr', 'ioctl', 'open', 'read'} <= _allow_perms(
        _text(), 'home_bin_t', 'file')
    assert {'search', 'getattr'} <= _allow_perms(_text(), 'home_bin_t', 'dir')


def test_console_may_stat_caddys_home_directory():
    assert 'getattr' in _allow_perms(_text(), 'httpd_var_lib_t', 'dir')


def test_every_new_type_is_declared_in_the_require_block():
    # A type that is used but not declared makes checkmodule fail, and then the box keeps
    # the old module with only a line in the broker audit log.
    have = _required_types(_text())
    for t in ('commplex_main_port_t', 'smtp_port_t', 'sysctl_net_t', 'home_bin_t', 'httpd_var_lib_t'):
        assert t in have, t


# --- 2. Nothing is wider than the call that was seen ----------------------------------------
def test_ports_5000_and_25_are_connect_only_never_bind():
    for t in ('commplex_main_port_t', 'smtp_port_t'):
        assert _allow_perms(_text(), t, 'tcp_socket') == {'name_connect'}, t


def test_caddy_home_directory_is_stat_only():
    # /var/lib/caddy is 0750 caddy:caddy: the console must not get read, search or write.
    assert _allow_perms(_text(), 'httpd_var_lib_t', 'dir') == {'getattr'}
    assert _allow_perms(_text(), 'httpd_var_lib_t', 'file') == set()


def test_users_bin_folder_is_not_writable_by_the_console_domain():
    assert not ({'write', 'create', 'unlink', 'rename', 'add_name', 'remove_name', 'setattr'}
                & (_allow_perms(_text(), 'home_bin_t', 'file') | _allow_perms(_text(), 'home_bin_t', 'dir')))


def test_the_domain_is_still_permissive_this_change_does_not_enforce_it():
    assert re.search(r'^permissive takwerx_console_t;', _text(), re.M)


# --- 3. The rules match the code that makes the calls -----------------------------------------
def test_the_code_really_calls_port_5000_and_port_25():
    app = APP.read_text()
    assert "_CLOUDTAK_API_BASE = 'http://127.0.0.1:5000'" in app
    assert "smtplib.SMTP('localhost', 25" in app


def test_the_caddy_helper_is_installed_in_the_users_bin_folder():
    app = APP.read_text()
    assert "dest_dir = os.path.expanduser('~/.local/bin')" in app
    assert "dest = os.path.join(dest_dir, 'caddy')" in app


# --- 4. The module compiles (where checkpolicy is installed: Rocky / RHEL) ---------------------
@pytest.mark.skipif(not (shutil.which('checkmodule') and shutil.which('semodule_package')),
                    reason='checkpolicy is not installed')
def test_module_compiles_and_packages(tmp_path):
    # checkmodule wants the file name to match the module name.
    te = tmp_path / 'takwerx_console_confined.te'
    te.write_text(_text())
    r = subprocess.run(['checkmodule', '-M', '-m', '-o', str(tmp_path / 'm.mod'), str(te)],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    r = subprocess.run(['semodule_package', '-o', str(tmp_path / 'm.pp'), '-m', str(tmp_path / 'm.mod')],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
