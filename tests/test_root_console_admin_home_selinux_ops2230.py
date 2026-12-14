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
"""A root console starts on Rocky 9.9 under SELinux Enforcing (ops #2230).

A root install keeps the clone and the venv in /root/infra-TAK. Files in /root are
admin_home_t, not user_home_t, and the shipped module takwerx_console (1.1) only knew
user_home_t. On Rocky 9.9 (selinux-policy 38.1.86, AMI Rocky-9-EC2-Base-9.9-20261112.0)
fresh-install/run --root-console failed with the console in a 203/EXEC crash loop:

    avc: denied { execute } comm="(gunicorn)" scontext=init_t tcontext=admin_home_t tclass=file
    avc: denied { entrypoint } scontext=unconfined_service_t tcontext=admin_home_t tclass=file
    (and { read open } on the same file, seen in a permissive pass; audit2allow wrote
     `allow init_t admin_home_t:file { execute open read }` and
     `allow unconfined_service_t admin_home_t:file entrypoint`)

Module 1.2 grants the same read/exec/entrypoint on admin_home_t that it already grants
on user_home_t. Nothing here touches SELinux: the .te is read as text. The real proof
is the box run (checkmodule + semodule -i + a console start under Enforcing).
"""

import pathlib
import re

REPO = pathlib.Path(__file__).resolve().parent.parent
TE = (REPO / 'selinux' / 'takwerx_console.te').read_text(encoding='utf-8')


def _perms(blob):
    return set(re.findall(r'[a-z_0-9]+', blob))


def _rules(source, target, cls):
    """Union of the permissions the .te allows `source` on `target` for class `cls`."""
    out = set()
    pat = re.compile(r'^allow\s+%s\s+%s:%s\s+(\{[^}]*\}|[a-z_0-9]+)\s*;' % (source, target, cls),
                     re.M)
    for m in pat.finditer(TE):
        out |= _perms(m.group(1))
    return out


def _require_block():
    return re.search(r'^require\s*\{(.*?)^\}', TE, re.M | re.S).group(1)


def _required_perms(cls):
    out = set()
    for m in re.finditer(r'class\s+%s\s+(\{[^}]*\}|[a-z_0-9]+)\s*;' % cls, _require_block(), re.S):
        out |= _perms(m.group(1))
    return out


# What the console's start needs, from the box (Rocky 9.9, Enforcing, permissive pass).
DENIED_ON_BASE_INIT = {'execute', 'open', 'read'}
DENIED_ON_BASE_ENTRY = {'entrypoint'}


def test_init_t_may_run_the_venv_entrypoint_in_root():
    """Proof test: on the base branch the .te has no admin_home_t rule at all."""
    got = _rules('init_t', 'admin_home_t', 'file')
    assert got >= DENIED_ON_BASE_INIT, sorted(DENIED_ON_BASE_INIT - got)


def test_the_unconfined_service_domain_may_be_entered_through_the_root_entrypoint():
    got = _rules('unconfined_service_t', 'admin_home_t', 'file')
    assert got >= DENIED_ON_BASE_ENTRY, sorted(DENIED_ON_BASE_ENTRY - got)


def test_root_gets_the_same_read_exec_set_as_a_home_clone():
    """A customer's venv is run through the interpreter symlink and its `.so` files are
    mapped: root must have the whole set a /home clone has, or the next denial is one
    step further in."""
    assert _rules('init_t', 'admin_home_t', 'file') >= _rules('init_t', 'user_home_t', 'file')
    assert _rules('init_t', 'admin_home_t', 'lnk_file') >= _rules('init_t', 'user_home_t', 'lnk_file')
    assert 'search' in _rules('init_t', 'admin_home_t', 'dir')


def test_the_home_clone_rules_are_still_there():
    """The born-non-root and /home installs must not lose their rules."""
    assert _rules('init_t', 'user_home_t', 'file') >= {'execute', 'open', 'read', 'map'}
    assert 'entrypoint' in _rules('unconfined_service_t', 'user_home_t', 'file')
    assert 'search' in _rules('init_t', 'user_home_dir_t', 'dir')


def test_the_caddy_log_rule_from_1_1_is_still_there():
    assert {'rename', 'unlink', 'create'} <= _rules('httpd_t', 'httpd_log_t', 'file')
    assert 'remove_name' in _rules('httpd_t', 'httpd_log_t', 'dir')


def test_admin_home_t_is_declared_in_require():
    """checkmodule refuses a rule that names a type the require block does not declare
    ("unknown type admin_home_t"), and then no rule of the module lands."""
    assert re.search(r'type\s+admin_home_t\s*;', _require_block())


def test_every_permission_used_on_admin_home_t_is_declared_in_require():
    for cls in ('file', 'dir', 'lnk_file'):
        used = _rules('init_t', 'admin_home_t', cls) | _rules('unconfined_service_t', 'admin_home_t', cls)
        assert used <= _required_perms(cls), (cls, sorted(used - _required_perms(cls)))


def test_the_root_grant_is_read_and_exec_only():
    """No write, create, rename, delete, relabel or ownership power on /root, for any
    source type, and only the two source types the console start needs."""
    forbidden = {'write', 'append', 'create', 'setattr', 'rename', 'unlink', 'add_name',
                 'remove_name', 'relabelfrom', 'relabelto', 'link', 'mounton'}
    for line in TE.splitlines():
        if line.lstrip().startswith('#') or 'admin_home_t' not in line or not line.startswith('allow'):
            continue
        m = re.match(r'allow\s+(\w+)\s+admin_home_t:(\w+)\s+(\{[^}]*\}|\w+)\s*;', line)
        assert m, line
        assert m.group(1) in ('init_t', 'unconfined_service_t'), line
        assert not (_perms(m.group(3)) & forbidden), line
    assert not re.search(r'^\s*permissive\b', TE, re.M)


def test_module_version_was_bumped_so_existing_boxes_refresh_it():
    """start.sh, the broker converge and the console-start check all reinstall a module
    only when its stamp differs from the `module takwerx_console X.Y;` line."""
    m = re.match(r'^module\s+takwerx_console\s+([0-9.]+);', TE)
    assert m, TE.splitlines()[0]
    major, minor = (int(x) for x in m.group(1).split('.')[:2])
    assert (major, minor) >= (1, 2)
