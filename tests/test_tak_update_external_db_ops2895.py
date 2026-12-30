# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""ops #2895: the native TAK Server update on a box whose database is the MANAGED one.

Field: Ubuntu, External / Managed Database mode, Update TAK 5.8-R92 -> R116. The package
installed, then the update said "The database is on schema_version 99; this TAK Server needs
>= 100" and TAK stayed stopped until someone pressed Start. The .deb update read the schema from
the LOCAL PostgreSQL (a leftover `cot` from before the move to the managed database). The route
passed the managed database only to the rpm path.

These tests run the real run_takserver_upgrade / run_takserver_upgrade_rhel / takserver_update
from app.py with the box faked: a leftover local `cot` on schema 99 and a managed database on a
current schema. They fail on the code before the fix."""

import datetime
import importlib.util
import os
import pathlib
import re
import shlex
import types

import pytest

from tak59_stubs import merge_tak59

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')

DEB = 'takserver_5.8-RELEASE116_all.deb'
DEB59 = 'takserver_5.9-RELEASE43_all.deb'
RPM = 'takserver-5.8-RELEASE116.noarch.rpm'
EDB = {'host': 'db.example.internal', 'port': 5432, 'user': 'martiuser', 'password': 'x',
       'name': 'cot'}


def _cut(name):
    m = re.search(rf'^def {name}\(.*?(?=^\S)', APP, re.S | re.M)
    return m.group(0) if m else None


class _Box:
    """The faked box: TAK state, the two databases, and every command the update ran."""

    def __init__(self, local_sv=99, managed_sv=(106,), sm_out='SchemaManager complete',
                 apt_rc=0):
        self.tak = 'active'
        self.local_sv = local_sv
        self.managed = list(managed_sv)
        self.sm_out = sm_out
        self.apt_rc = apt_rc
        self.cmds, self.local_reads, self.managed_reads, self.catchups = [], [], [], []

    def run(self, cmd, *a, **kw):
        c = cmd if isinstance(cmd, str) else ' '.join(cmd)
        self.cmds.append(c)
        out, rc = '', 0
        if 'SchemaManager.jar' in c:
            out = self.sm_out
        elif c.startswith('systemctl is-active'):
            out = self.tak + '\n'
        elif c.startswith('systemctl restart'):
            self.tak = 'active'
        elif c.startswith('rpm -qp --qf') or c.startswith('rpm -q --qf'):
            out = '5.8-RELEASE116'
        elif c.startswith('rpm -q takserver'):
            out = 'takserver-5.8-RELEASE116.noarch'
        elif 'dnf install' in c:
            self.tak = 'inactive'          # the package scripts stop TAK
            out = 'Complete!'
        return types.SimpleNamespace(returncode=rc, stdout=out, stderr='')

    def local_schema(self):
        self.local_reads.append(1)
        return self.local_sv

    def managed_schema(self, edb):
        assert edb is EDB or edb == EDB, edb
        self.managed_reads.append(1)
        return self.managed.pop(0) if len(self.managed) > 1 else self.managed[0]

    def catchup(self, pkg, say):
        self.catchups.append(pkg)
        return False

    def apt_install(self, d, name, log, timeout_sec=3600):
        self.tak = 'inactive'              # the .deb preinst stops TAK
        return self.apt_rc


def _ns(box, log, status, names):
    n = {
        'os': types.SimpleNamespace(path=types.SimpleNamespace(
            exists=lambda p: True, isfile=lambda p: False, basename=os.path.basename,
            dirname=os.path.dirname, join=os.path.join)),
        're': re, 'shlex': shlex, 'datetime': datetime.datetime, 'print': lambda *a, **k: None,
        'subprocess': types.SimpleNamespace(run=box.run, TimeoutExpired=TimeoutError),
        'upgrade_log': log, 'upgrade_status': status,
        '_tak_systemctl': lambda a: f'systemctl {a} takserver',
        '_sudo_wrap': list, '_broker_env_for': lambda timeout: {},
        '_tak58_schema_version': box.local_schema,
        '_tak58_external_schema_version': box.managed_schema,
        '_tak_local_schema_catchup': box.catchup,
        '_tak_upgrade_apt_install': box.apt_install,
        '_tak_upgrade_dpkg_configure_a': lambda ulog, log, pkg_path=None: True,
        '_read_priv': lambda p: '',
        '_write_priv': lambda *a, **k: None,
        '_tak_snapshot': lambda label, ulog: (True, {'db_dump': True}),
        '_tak_downgrade_needs_dump': lambda name, snap: '',
        'load_settings': lambda: {}, 'save_settings': lambda s: None,
        'wait_for_unattended_upgrade_worker': lambda *a: None,
        'wait_for_apt_lock': lambda *a: None,
        '_tak_log_if_downgrade': lambda *a: None,
        '_sanitize_coreconfig_name_entries': lambda: (False, ''),
        '_resync_ldap_credential_to_coreconfig': lambda: (False, ''),
        '_get_service_domain': lambda s, k: '', 'install_le_cert_on_8446': lambda *a, **k: True,
        '_carry_cert_metadata': lambda *a, **k: None,
        '_tak_deploy_pin_jvm': lambda *a: None,
        '_get_authentik_env_content': lambda s: '',
        'generate_caddyfile': lambda s: None, '_caddy_reload': lambda: None,
        '_verify_takserver_dpkg_ok': lambda ulog: True,
    }
    merge_tak59(n)
    for fn in names:
        src = _cut(fn)
        if src:
            exec(compile(src, 'app.py:' + fn, 'exec'), n)
    return n


_HELPERS = ['_is_azure_pg_host', '_tak_external_schema_precheck','_tak_external_schema_update', '_tak_update_state_note',
            '_tak_schema_manager_managed']


def _deb(box, external_db=EDB, pkg=DEB):
    log, status = [], {'running': True, 'complete': False, 'error': False}
    n = _ns(box, log, status, _HELPERS + ['run_takserver_upgrade'])
    fn = n['run_takserver_upgrade']
    if external_db is None:
        fn('/tmp/' + pkg)
    else:
        try:
            fn('/tmp/' + pkg, external_db=external_db)
        except TypeError:          # the code before the fix takes no external_db
            fn('/tmp/' + pkg)
    return status, '\n'.join(str(x) for x in log)


def _rpm(box, external_db=EDB, pkg=RPM):
    log, status = [], {'running': True, 'complete': False, 'error': False}
    n = _ns(box, log, status, _HELPERS + ['_tak_rpm_installed_matches', 'run_takserver_upgrade_rhel'])
    n['run_takserver_upgrade_rhel']('/tmp/' + pkg, external_db=external_db)
    return status, '\n'.join(str(x) for x in log)


# ── 1. the field case: leftover local cot on 99, managed database current ────────────────────

def test_deb_update_on_external_db_reads_the_managed_schema_not_the_leftover_local_one():
    box = _Box(local_sv=99, managed_sv=(99, 106))
    status, text = _deb(box)
    assert status['complete'] is True and status['error'] is False, text
    assert 'schema_version 99' not in text.split('Installing upgrade package')[-1], text
    assert not box.local_reads, 'the update read the leftover local cot'
    assert not box.catchups, 'the update ran local database setup on an external_db box'
    assert box.managed_reads


def test_deb_update_on_external_db_runs_schemamanager_before_the_restart():
    box = _Box(managed_sv=(106,))
    status, text = _deb(box)
    sm = [i for i, c in enumerate(box.cmds) if 'SchemaManager.jar upgrade' in c]
    rs = [i for i, c in enumerate(box.cmds) if c.startswith('systemctl restart')]
    assert sm and rs and sm[0] < rs[0], box.cmds
    assert box.tak == 'active'          # TAK runs at the end, no Start press


def test_deb_update_to_5_9_on_external_db_uses_the_managed_floor():
    box = _Box(local_sv=99, managed_sv=(106, 109))
    status, text = _deb(box, pkg=DEB59)
    assert status['complete'] is True, text
    assert not box.local_reads and not box.catchups


# ── 2. an unreadable managed schema says so, never falls back to the local one ────────────────

def test_unreachable_managed_database_refuses_before_anything_is_installed():
    box = _Box(managed_sv=(None,))
    status, text = _deb(box)
    assert status['error'] is True and status['complete'] is False
    assert 'Could not read the schema version of the managed database' in text, text
    assert not any('dpkg' in c or 'apt' in c for c in box.cmds)
    assert 'Nothing was installed' in text and box.tak == 'active'
    assert not box.local_reads


def test_managed_schema_unreadable_after_the_install_fails_and_says_tak_is_stopped():
    box = _Box(managed_sv=(106, None))       # answers before the install, not after
    status, text = _deb(box)
    assert status['error'] is True and status['complete'] is False
    assert 'after SchemaManager ran' in text and 'local PostgreSQL' in text, text
    assert 'TAK Server is STOPPED' in text, text
    assert 'does not restore the managed database' in text
    assert not box.local_reads
    assert not any(c.startswith('systemctl restart') for c in box.cmds)


def test_managed_schema_still_low_after_schemamanager_fails_with_the_managed_numbers():
    box = _Box(managed_sv=(99, 99))
    status, text = _deb(box)
    assert status['error'] is True
    assert 'The managed database is on schema_version 99; this TAK Server needs >= 100' in text, text
    assert 'TAK Server is STOPPED' in text


def test_external_db_with_no_host_refuses_before_install():
    box = _Box()
    status, text = _deb(box, external_db={'host': '', 'port': 5432})
    assert status['error'] is True and 'no database host saved' in text, text
    assert not box.local_reads and box.tak == 'active'


# ── 3. the local-database path is unchanged ──────────────────────────────────────────────────

def test_local_database_box_still_reads_the_local_schema():
    box = _Box(local_sv=106)
    status, text = _deb(box, external_db=None)
    assert status['complete'] is True, text
    assert box.local_reads and not box.managed_reads
    assert not any('SchemaManager.jar' in c for c in box.cmds)


# ── 4. a failed update says plainly that TAK Server is stopped ───────────────────────────────

def test_local_failed_schema_says_tak_is_stopped():
    box = _Box(local_sv=99)
    status, text = _deb(box, external_db=None)
    assert status['error'] is True and 'schema_version 99' in text
    assert 'TAK Server is STOPPED' in text and 'users cannot connect' in text, text


def test_failed_apt_install_says_tak_is_stopped():
    box = _Box(apt_rc=100)
    status, text = _deb(box, external_db=None)
    assert status['error'] is True and 'TAK Server is STOPPED' in text, text


# ── 5. the rpm path: same helper, an unreadable managed schema is a failure now ───────────────

def test_rpm_update_on_external_db_passes_with_a_current_managed_schema():
    box = _Box(managed_sv=(106,))
    status, text = _rpm(box)
    assert status['complete'] is True, text
    assert not box.local_reads and not box.catchups


def test_rpm_update_does_not_pass_an_unreadable_managed_schema():
    # before ops #2895 the rpm path let `None` through and restarted TAK on an unknown schema
    box = _Box(managed_sv=(106, None))
    status, text = _rpm(box)
    assert status['error'] is True and status['complete'] is False, text
    assert not any(c.startswith('systemctl restart') for c in box.cmds)
    assert 'TAK Server is STOPPED' in text


def test_rpm_update_refuses_an_unreachable_managed_database_before_dnf():
    box = _Box(managed_sv=(None,))
    status, text = _rpm(box)
    assert status['error'] is True and not any('dnf install' in c for c in box.cmds), text


# ── 6. the route gives the managed database to the .deb path too ─────────────────────────────

def _route_mod():
    spec = importlib.util.spec_from_file_location(
        '_t309', str(pathlib.Path(__file__).with_name('test_tak_update_already_on_58.py')))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


@pytest.mark.parametrize('family,pkg', [('debian', 'takserver_5.8-RELEASE116_all.deb'),
                                        ('rhel', 'takserver-5.8-RELEASE116.noarch.rpm')])
def test_route_passes_the_managed_database_to_the_update(tmp_path, family, pkg):
    m = _route_mod()
    (tmp_path / pkg).write_bytes(b'x')
    n, _ = m._env('5.8-RELEASE92', {'already_migrated': True, 'pg_running_major': 18}, tmp_path,
                  family=family, deployment={'mode': 'external_db', 'external_db': EDB})
    got = []

    class T:
        def __init__(self, target=None, args=(), kwargs=None, daemon=None):
            got.append((target, args, kwargs or {}))

        def start(self):
            pass
    n['threading'] = types.SimpleNamespace(Thread=T)
    real = os.path.exists
    n['os'] = types.SimpleNamespace(listdir=os.listdir, path=types.SimpleNamespace(
        exists=lambda p: True if p == '/opt/tak' else real(p), join=os.path.join,
        getmtime=os.path.getmtime, basename=os.path.basename, realpath=os.path.realpath,
        dirname=os.path.dirname))
    resp = n['takserver_update']()
    assert resp == {'success': True}, resp
    assert len(got) == 1
    assert got[0][2].get('external_db') == EDB, got


def test_route_gives_none_on_a_local_database_box(tmp_path):
    m = _route_mod()
    (tmp_path / DEB).write_bytes(b'x')
    n, _ = m._env('5.8-RELEASE92', {'already_migrated': True, 'pg_running_major': 18}, tmp_path,
                  deployment={'mode': 'single_server', 'external_db': EDB})
    got = []

    class T:
        def __init__(self, target=None, args=(), kwargs=None, daemon=None):
            got.append(kwargs or {})

        def start(self):
            pass
    n['threading'] = types.SimpleNamespace(Thread=T)
    real = os.path.exists
    n['os'] = types.SimpleNamespace(listdir=os.listdir, path=types.SimpleNamespace(
        exists=lambda p: True if p == '/opt/tak' else real(p), join=os.path.join,
        getmtime=os.path.getmtime, basename=os.path.basename, realpath=os.path.realpath,
        dirname=os.path.dirname))
    n['takserver_update']()
    assert got and not got[0].get('external_db')


# ── 5. Azure: the azure.extensions allow-list is checked before the update, and only WARNS ───
#
# Lead ask: on an Azure host, read `show azure.extensions` before the install and compare it
# with the same 4 names Test Connection needs (one shared list, not a copy). It warns and
# never blocks: UpgradeCommand in 5.8 R116 and 5.9 R43 never calls SchemaManager.purge(), and
# 5.7 R62 calls it only for an empty database (bytecode, 2026-12-28), so a short list cannot
# break an update of an existing schema.

AZ_EDB = dict(EDB, host='tak-db.postgres.database.azure.com')
RDS_EDB = dict(EDB, host='tak.abc123.us-west-2.rds.amazonaws.com')


def _const(name):
    return re.search(rf'^{name} = .*?(?=^\S)', APP, re.S | re.M).group(0)


def _precheck(edb, allow_list):
    """Run the real precheck with a fake psql. allow_list: str (the SHOW output) or None (fails)."""
    psql, said = [], []

    def run(cmd, *a, **kw):
        psql.append(cmd)
        if allow_list is None:
            return types.SimpleNamespace(returncode=2, stdout='', stderr='permission denied')
        return types.SimpleNamespace(returncode=0, stdout=allow_list + '\n', stderr='')
    n = {'os': os, 'subprocess': types.SimpleNamespace(run=run),
         '_tak_min_schema_version': lambda pkg: 100,
         '_tak58_external_schema_version': lambda e: 106}
    exec(_const('_AZURE_EXTENSIONS_RECOMMENDED'), n)
    exec(_const('_AZURE_EXTENSIONS_REQUIRED'), n)
    for fn in ('_azure_extensions_missing', '_azure_extensions_portal_hint',
               '_azure_extensions_probe', '_tak_external_azure_extensions_note',
               '_is_azure_pg_host', '_tak_external_schema_precheck'):
        exec(compile(_cut(fn), 'app.py:' + fn, 'exec'), n)
    res = n['_tak_external_schema_precheck'](edb, DEB, said.append)
    return res, '\n'.join(said), psql


def test_azure_short_allow_list_warns_names_the_missing_ones_and_does_not_block():
    res, text, psql = _precheck(AZ_EDB, 'postgis,pgcrypto')
    assert res is None, 'a short Azure allow-list must not block the update'
    assert 'FUZZYSTRMATCH, POSTGIS_TOPOLOGY' in text, text
    assert 'Azure Portal' in text and 'tak-db' in text and 'azure.extensions' in text, text
    assert 'The update goes on' in text, text
    assert psql and 'show azure.extensions;' in psql[0]


def test_azure_unreadable_allow_list_warns_and_does_not_block():
    res, text, _ = _precheck(AZ_EDB, None)
    assert res is None
    assert 'Could not read azure.extensions' in text and 'The update goes on' in text, text


def test_azure_complete_allow_list_says_so():
    res, text, _ = _precheck(AZ_EDB, 'FUZZYSTRMATCH,POSTGIS,POSTGIS_TOPOLOGY,ADDRESS_STANDARDIZER,PGCRYPTO')
    assert res is None
    assert 'allows all 4 required' in text and '△' not in text, text


@pytest.mark.parametrize('host,want', [
    ('tak-db.postgres.database.azure.com', True),
    ('TAK-DB.Postgres.Database.Azure.com.', True),
    (' tak-db.postgres.database.azure.com ', True),
    ('tak-db.postgres.database.azure.com.example.net', False),
    ('postgres.database.azure.com', False),
    ('evil-postgres.database.azure.com', False),
    ('tak.abc123.us-west-2.rds.amazonaws.com', False),
    ('', False),
    (None, False),
])
def test_azure_host_is_an_exact_suffix_match_not_a_substring(host, want):
    # CodeQL py/incomplete-url-substring-sanitization (Lead, Mon Dec 28): suffix on the host name.
    n = {}
    exec(compile(_cut('_is_azure_pg_host'), 'app.py:_is_azure_pg_host', 'exec'), n)
    assert n['_is_azure_pg_host'](host) is want


def test_update_precheck_has_no_azure_substring_test():
    assert "'.postgres.database.azure.com' in" not in _cut('_tak_external_schema_precheck')


@pytest.mark.parametrize('edb', [RDS_EDB, EDB], ids=['aws-rds', 'self-hosted'])
def test_aws_and_self_hosted_are_not_asked_for_azure_extensions(edb):
    res, text, psql = _precheck(edb, 'postgis')
    assert res is None
    assert not psql and 'azure' not in text.lower(), (psql, text)


def test_one_azure_extension_list_is_shared_not_copied():
    # Provision, Test Connection and the update precheck all read _AZURE_EXTENSIONS_REQUIRED.
    assert APP.count("'POSTGIS', 'PGCRYPTO', 'FUZZYSTRMATCH', 'POSTGIS_TOPOLOGY'") == 0
    assert '_AZ_EXT_REASON' not in APP
    for fn in ('takserver_external_db_provision', 'takserver_external_db_test_connection',
               '_tak_external_azure_extensions_note'):
        src = _cut(fn)
        assert src and ('_azure_extensions_missing' in src or '_azure_extensions_probe' in src), fn
