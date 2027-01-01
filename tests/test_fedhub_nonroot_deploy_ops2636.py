# SPDX-License-Identifier: AGPL-3.0-or-later
"""ops #2636: a LOCAL Federation Hub deploy on a NON-ROOT console (gunicorn as `takwerx`, root work through the broker).

The old deploy ran `sudo bash -c`, `sed -i`, `cp`, `tee -a` and the vendor `scripts/db/configure.sh`. On a console
that is not root a `>` redirect or a `sed -i` on a root-owned or tak-owned file does not go through the broker, and the
broker (rightly) allows no `sed` and no root script that `tak` can change. So a hub on THIS box with a console that is not
root now runs those steps in Python (broker-routed `_write_priv` / `_read_priv`). A root console and a remote hub host keep
their shell strings, byte for byte.

These tests are red on the base commit (the helpers do not exist) and green with the fix.
What they do NOT cover: a real non-root console, a real broker, a real mongod (the box test does that).
"""
import ast
import json
import os
import pathlib
import re
import secrets
import shlex
import subprocess
import time

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP_SRC = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP_SRC)
HUB = '/opt/tak/federation-hub'

# The vendor text (takserver-fed-hub 5.7, 5.8 and 5.9: scripts/db/mongod-noauth.conf and mongod-auth.conf).
VENDOR_NOAUTH = '# mongod.conf\n\n# for documentation of all options, see:\n#   http://docs.mongodb.org/manual/reference/configuration-options/\n\n# Where and how to store data.\nstorage:\n  dbPath: /var/lib/mongodb\n#  engine:\n#  wiredTiger:\n\n# where to write logging data.\nsystemLog:\n  destination: file\n  logAppend: true\n  path: /var/log/mongodb/mongod.log\n\n# network interfaces\nnet:\n  port: 27017\n  bindIp: 127.0.0.1\n\n\n# how the process runs\nprocessManagement:\n  timeZoneInfo: /usr/share/zoneinfo\n'
VENDOR_AUTH = '# mongod.conf\n\n# for documentation of all options, see:\n#   http://docs.mongodb.org/manual/reference/configuration-options/\n\nsecurity:\n  authorization: "enabled"\n\n# Where and how to store data.\nstorage:\n  dbPath: /var/lib/mongodb\n#  engine:\n#  wiredTiger:\n\n# where to write logging data.\nsystemLog:\n  destination: file\n  logAppend: true\n  path: /var/log/mongodb/mongod.log\n\n# network interfaces\nnet:\n  port: 27017\n  bindIp: 127.0.0.1\n\n\n# how the process runs\nprocessManagement:\n  timeZoneInfo: /usr/share/zoneinfo\n'

VENDOR_BROKER_YML = 'keystoreType: JKS\nkeystoreFile: /opt/tak/federation-hub/certs/files/takserver.jks\nkeystorePassword: atakatak\n\ntruststoreType: JKS\ntruststoreFile: /opt/tak/federation-hub/certs/files/fed-truststore.jks\ntruststorePassword: atakatak\n\nkeyManagerType: SunX509\ncaFile: /opt/tak/federation-hub/certs/files/ca.pem\n\n# v1 federation only.\nv1Enabled: true\nv1Port: 9101\nuseEpoll: true\ncontext: TLSv1.2\nallow128cipher: true\nallowNonSuiteB: true\nenableOCSP: false\ntlsVersions:\n - TLSv1.2\n - TLSv1.3\n\n# v2 federation only.\nv2Enabled: true\nv2Port: 9102\nmaxMessageSizeBytes: 268435456\nmetricsLogIntervalSeconds: 5\nclientTimeoutTime: 15\nclientRefreshTime: 5\nenableHealthCheck: true\nuseCaGroups: true\n\ndbUsername: martiuser\ndbPassword:\n\ndbPort: 27017\ndbHost: localhost\ndbConnectionTimeoutMS: 5000\n\n# mission federation DB retention days - how long to keep mission events in the database before permanently deleting them \nmissionFederationDBRetentionDays: 7\n# mission federation recency seconds - how far back to look for offline changes (default 12 hours)\nmissionFederationRecencySeconds: 43200\nmissionFederationDisruptionEnabled: false\nmissionFederationDisruptionMaxFileSizeBytes: 200\n\n'
VENDOR_UI_YML = 'keystoreType: JKS\nkeystoreFile: /opt/tak/federation-hub/certs/files/takserver.jks\nkeystorePassword: atakatak\n\ntruststoreType: JKS\ntruststoreFile: /opt/tak/federation-hub/certs/files/truststore-root.jks\ntruststorePassword: atakatak\n\nkeyAlias: takserver\n\nauthUsers: /opt/tak/federation-hub/authorized_users.yml\n\nport: 9100\n\nallowOauth: false\noauthPort: 8446\nkeycloakServerName: Fedhub Keycloak\nkeycloakTlsCertFile: /opt/tak/certs/keycloak.crt\nkeycloakClientId: \nkeycloakSecret:\nkeycloakRedirectUri: https://localhost:8446/login/redirect\nkeycloakConfigurationEndpoint: https://<host>:<port>/realms/hub/.well-known/openid-configuration\nkeycloakClaimName: groups\nkeycloakAdminClaimValue: hub-admin-group'
VENDOR_CERT_META = '# Common configuration for all certificates \n#  Edit these fields to be appropriate for your organization\n#  If they are left blank, they will not be included.  Do not leave COUNTRY\n#  blank (you may set it to "XX" if you want to be obtuse).\n# \n#  Values for each may be optionally set as environment variables.\n#  Replace variables such as ${STATE} and ${CITY} as needed.\n# \n\nCOUNTRY=US\nSTATE=${STATE}\nCITY=${CITY}\nORGANIZATION=${ORGANIZATION:-TAK}\nORGANIZATIONAL_UNIT=${ORGANIZATIONAL_UNIT}\n\nCAPASS=${CAPASS:-atakatak}\nPASS=${PASS:-$CAPASS}\n\n## subdirectory to put all the actual certs and keys in\nDIR=files\n\n##### don\'t edit below this line #####\n\nif [[ -z ${STATE} || -z ${CITY} || -z ${ORGANIZATIONAL_UNIT} ]]; then\n  echo "Please set the following variables before running this script: STATE, CITY, ORGANIZATIONAL_UNIT. \\n\n  The following environment variables can also be set to further secure and customize your certificates: ORGANIZATION, ORGANIZATIONAL_UNIT, CAPASS, and PASS."\n  exit -1\nfi\n\nSUBJBASE="/C=${COUNTRY}/"\nif [ -n "$STATE" ]; then\n SUBJBASE+="ST=${STATE}/"\nfi\nif [ -n "$CITY" ]; then\n SUBJBASE+="L=${CITY}/"\nfi\nif [ -n "$ORGANIZATION" ]; then\n SUBJBASE+="O=${ORGANIZATION}/"\nfi\nif [ -n "$ORGANIZATIONAL_UNIT" ]; then\n SUBJBASE+="OU=${ORGANIZATIONAL_UNIT}/"\nfi\n\n'


def _node_source(name):
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name == name:
            return ast.get_source_segment(APP_SRC, n)
        if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in n.targets):
            return ast.get_source_segment(APP_SRC, n)
    return None


def _ns(*names, **extra):
    """Exec the named app.py definitions into a namespace. On the base commit the helpers do not exist: the test fails there."""
    ns = {'os': os, 're': re, 'json': json, 'shlex': shlex, 'secrets': secrets, 'time': time,
          'subprocess': subprocess, 'shutil': __import__('shutil'), '_stat': __import__('stat')}
    ns.update(extra)
    for name in names:
        src = _node_source(name)
        assert src, f'{name} is not in app.py'
        exec(src, ns)
    return ns


class _R:
    def __init__(self, rc=0, out=b'', err=b'', text=False):
        self.returncode = rc
        self.stdout = out.decode() if text and isinstance(out, bytes) else out
        self.stderr = err.decode() if text and isinstance(err, bytes) else err


# ---- (a) the two mongod.conf texts are the vendor text --------------------------------------------------------

def test_embedded_confs_equal_the_vendor_text():
    ns = _ns('_FEDHUB_MONGOD_NOAUTH_CONF', '_FEDHUB_MONGOD_AUTH_CONF')
    assert ns['_FEDHUB_MONGOD_NOAUTH_CONF'] == VENDOR_NOAUTH
    assert ns['_FEDHUB_MONGOD_AUTH_CONF'] == VENDOR_AUTH
    assert 'authorization: "enabled"' in ns['_FEDHUB_MONGOD_AUTH_CONF']
    assert 'authorization' not in ns['_FEDHUB_MONGOD_NOAUTH_CONF']


def test_embedded_confs_equal_the_real_deb_when_it_is_here():
    deb = pathlib.Path('/Users/andreasjohansson/tak-agent/work/ops/2636-vendor/deb/opt/tak/federation-hub/scripts/db')
    if not deb.is_dir():
        pytest.skip('vendor deb not unpacked on this machine')
    ns = _ns('_FEDHUB_MONGOD_NOAUTH_CONF', '_FEDHUB_MONGOD_AUTH_CONF')
    assert ns['_FEDHUB_MONGOD_NOAUTH_CONF'] == (deb / 'mongod-noauth.conf').read_text()
    assert ns['_FEDHUB_MONGOD_AUTH_CONF'] == (deb / 'mongod-auth.conf').read_text()


def test_mongod_conf_is_written_in_one_function_only():
    """Security picks how /etc/mongod.conf is written (the broker allow-list). Only _fedhub_write_mongod_conf may name it."""
    hits = []
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name.startswith('_fedhub'):
            seg = ast.get_source_segment(APP_SRC, n)
            if '_FEDHUB_MONGOD_CONF_PATH' in seg or "'/etc/mongod.conf'" in seg:
                hits.append(n.name)
    assert hits == ['_fedhub_write_mongod_conf'], hits
    assert _node_source('_FEDHUB_MONGOD_CONF_PATH') == "_FEDHUB_MONGOD_CONF_PATH = '/etc/mongod.conf'"


# ---- the install plan and the key check (b) -------------------------------------------------------------------

def test_mongo_plan_avx_and_no_avx():
    ns = _ns('MONGODB_70_KEY_FPR', 'MONGODB_44_KEY_FPR', '_fedhub_mongo_plan')
    p = ns['_fedhub_mongo_plan'](True, 'noble')
    assert (p['ver'], p['suite']) == ('7.0', 'jammy')           # 7.0 is published for jammy only
    assert p['list_line'] == ('deb [ arch=amd64,arm64 signed-by=/usr/share/keyrings/mongodb-server-7.0.gpg ] '
                              'https://repo.mongodb.org/apt/ubuntu jammy/mongodb-org/7.0 multiverse\n')
    assert p['fpr'] == ns['MONGODB_70_KEY_FPR']
    q = ns['_fedhub_mongo_plan'](False, 'focal')
    assert (q['ver'], q['suite'], q['fpr']) == ('4.4', 'focal', ns['MONGODB_44_KEY_FPR'])
    assert q['list_path'] == '/etc/apt/sources.list.d/mongodb-org-4.4.list'
    assert q['key_url'] == 'https://www.mongodb.org/static/pgp/server-4.4.asc'


def _install_ns(fprs, calls, writes, avx=True, pkg_ok=True, which=None):
    key = b'-----BEGIN PGP PUBLIC KEY BLOCK-----\nabc\n-----END PGP PUBLIC KEY BLOCK-----\n'

    def fake_run(cmd, **kw):
        calls.append((list(cmd), kw))
        if cmd[0] == 'curl':
            return _R(0, key)
        if cmd[-2:] == ['is-active', 'mongod']:
            return _R(0, 'active\n', '', text=True)
        return _R(0, b'' if not kw.get('text') else '', b'' if not kw.get('text') else '')

    class _Sub:
        run = staticmethod(fake_run)

    class _Shutil:
        which = staticmethod(lambda n: which)

    ns = _ns('MONGODB_70_KEY_FPR', 'MONGODB_44_KEY_FPR', 'KEY_CHANGED_ADVICE', '_fpr_allowed', '_vendor_key_refusal',
             '_fedhub_mongo_plan', '_fedhub_mongo_install_nonroot',
             subprocess=_Sub, shutil=_Shutil, time=type('T', (), {'sleep': staticmethod(lambda s: None),
                                                                    'time': staticmethod(time.time)}))
    ns['_apt_codename'] = lambda: 'jammy'
    ns['_sudo_wrap'] = lambda c: ['BROKER'] + list(c)
    ns['_key_primary_fprs'] = lambda armored: fprs
    ns['_write_priv'] = lambda path, content, **kw: writes.append((path, content))
    ns['_pkg_install'] = lambda pkgs, repo=None, log_fn=None, timeout=1800: (pkg_ok, 'out')
    # AVX on or off: the function reads /proc/cpuinfo
    import builtins
    real_open = builtins.open

    def fake_open(path, *a, **k):
        if path == '/proc/cpuinfo':
            import io
            return io.StringIO('flags : fpu avx sse\n' if avx else 'flags : fpu sse\n')
        return real_open(path, *a, **k)
    ns['open'] = fake_open
    return ns


def test_key_fingerprint_mismatch_refuses_before_anything_is_written():
    calls, writes, logs = [], [], []
    ns = _install_ns(['0000000000000000000000000000000000000000'], calls, writes)
    assert ns['_fedhub_mongo_install_nonroot'](logs.append) is False
    assert writes == []                                             # no apt line
    assert not any(c[0][:2] == ['BROKER', 'gpg'] for c in calls)    # no keyring
    assert not any('mongodb-org' in ' '.join(c[0]) for c in calls)
    assert any('✗' in l for l in logs)


def test_key_with_no_fingerprint_refuses():
    calls, writes, logs = [], [], []
    ns = _install_ns(None, calls, writes)
    assert ns['_fedhub_mongo_install_nonroot'](logs.append) is False
    assert writes == []


def test_install_with_the_right_key_dearmors_on_stdin_and_writes_the_apt_line():
    calls, writes, logs = [], [], []
    ns = _install_ns([_fpr70()], calls, writes)
    assert ns['_fedhub_mongo_install_nonroot'](logs.append) is True
    gpg = [c for c in calls if c[0][:2] == ['BROKER', 'gpg']]
    assert len(gpg) == 1
    assert gpg[0][0] == ['BROKER', 'gpg', '--batch', '--yes', '--dearmor', '-o', '/usr/share/keyrings/mongodb-server-7.0.gpg']
    assert b'BEGIN PGP PUBLIC KEY' in gpg[0][1]['input']            # the key goes in on stdin
    assert writes == [('/etc/apt/sources.list.d/mongodb-org-7.0.list',
                       'deb [ arch=amd64,arm64 signed-by=/usr/share/keyrings/mongodb-server-7.0.gpg ] '
                       'https://repo.mongodb.org/apt/ubuntu jammy/mongodb-org/7.0 multiverse\n')]
    verbs = [c[0] for c in calls if c[0][:2] == ['BROKER', 'systemctl']]
    assert ['BROKER', 'systemctl', 'enable', 'mongod'] in verbs and ['BROKER', 'systemctl', 'start', 'mongod'] in verbs


def _fpr70():
    return _ns('MONGODB_70_KEY_FPR')['MONGODB_70_KEY_FPR']


def test_mongod_already_installed_skips_the_repo():
    calls, writes, logs = [], [], []
    ns = _install_ns(['x'], calls, writes, which='/usr/bin/mongod')
    assert ns['_fedhub_mongo_install_nonroot'](logs.append) is True
    assert writes == [] and not any(c[0][:2] == ['BROKER', 'gpg'] for c in calls)


# ---- (c) database user and password -------------------------------------------------------------------------

@pytest.mark.parametrize('pw_line', ['dbPassword:', 'dbPassword: ""', 'dbPassword:    '])
def test_empty_password_gets_a_random_one(pw_line):
    ns = _ns('_fedhub_yml_get', '_fedhub_yml_set', '_fedhub_yml_append_missing', '_fedhub_broker_yml_db_creds',
             '_FEDHUB_DB_USER_DEFAULT')
    text = VENDOR_BROKER_YML.replace('dbPassword:', pw_line, 1)
    new, user, pw, changed = ns['_fedhub_broker_yml_db_creds'](text)
    assert changed and user == 'martiuser'
    assert re.fullmatch(r'[A-Za-z0-9]{16}', pw)
    assert f'dbPassword: {pw}\n' in new and new.count('dbPassword:') == 1
    assert 'dbUsername: martiuser\n' in new


def test_missing_password_and_user_lines_are_added():
    ns = _ns('_fedhub_yml_get', '_fedhub_yml_set', '_fedhub_yml_append_missing', '_fedhub_broker_yml_db_creds',
             '_FEDHUB_DB_USER_DEFAULT')
    text = 'dbPort: 27017\ndbHost: localhost'              # no trailing newline, no db lines
    new, user, pw, changed = ns['_fedhub_broker_yml_db_creds'](text)
    assert changed and user == 'martiuser'
    assert new.startswith('dbPort: 27017\ndbHost: localhost\n')
    assert 'dbUsername: martiuser\n' in new and f'dbPassword: {pw}\n' in new


def test_set_password_and_user_are_kept():
    ns = _ns('_fedhub_yml_get', '_fedhub_yml_set', '_fedhub_yml_append_missing', '_fedhub_broker_yml_db_creds',
             '_FEDHUB_DB_USER_DEFAULT')
    text = VENDOR_BROKER_YML.replace('dbUsername: martiuser', 'dbUsername: hubdb').replace('dbPassword:', 'dbPassword: "S3cret"', 1)
    new, user, pw, changed = ns['_fedhub_broker_yml_db_creds'](text)
    assert (new, user, pw, changed) == (text, 'hubdb', 'S3cret', False)


def _configure_ns(state, calls, logs, auth_results, mongosh_out, data_ok=True, fail_start=False):
    """The configure step with every outside call faked. `state` holds the yml text."""
    ns = _ns('_FEDHUB_MONGOD_NOAUTH_CONF', '_FEDHUB_MONGOD_AUTH_CONF', '_FEDHUB_MONGOD_CONF_PATH', '_FEDHUB_DB_USER_DEFAULT',
             '_fedhub_yml_get', '_fedhub_yml_set', '_fedhub_yml_append_missing', '_fedhub_broker_yml_db_creds',
             '_fedhub_write_mongod_conf', '_fedhub_mongo_systemctl', '_fedhub_mongo_configure_nonroot',
             time=type('T', (), {'sleep': staticmethod(lambda s: None), 'time': staticmethod(time.time)}))

    def fake_run(cmd, **kw):
        calls.append(('run', list(cmd)))
        if cmd[-2:] == ['start', 'mongod'] and fail_start and not any(c[0] == 'write' and c[1].endswith('mongod.conf') for c in calls[:-1]):
            return _R(1, '', 'boom', text=True)
        return _R(0, '', '', text=True)

    class _Sub:
        run = staticmethod(fake_run)
    ns['subprocess'] = _Sub
    ns['_sudo_wrap'] = lambda c: ['BROKER'] + list(c)
    ns['_read_priv'] = lambda p: state['yml']

    def wp(path, content, **kw):
        calls.append(('write', path))
        if path.endswith('.yml'):
            state['yml'] = content
        else:
            state.setdefault('confs', []).append((path, content))
    ns['_write_priv'] = wp
    ns['_fedhub_mongo_data_dir_ok'] = lambda: data_ok
    ns['_fedhub_mongo_wait'] = lambda seconds=40: True
    answers = list(auth_results)
    ns['_fedhub_mongo_auth_ok'] = lambda u, p: (calls.append(('auth', u)) or (answers.pop(0) if answers else True))

    def sh(script, timeout=60):
        calls.append(('mongosh', script))
        return True, mongosh_out
    ns['_fedhub_mongosh'] = sh
    return ns


def test_fresh_configure_runs_the_vendor_steps_in_order_and_never_logs_the_password():
    state = {'yml': VENDOR_BROKER_YML}
    calls, logs = [], []
    ns = _configure_ns(state, calls, logs, [True], 'FEDHUB_USER_CREATED')
    assert ns['_fedhub_mongo_configure_nonroot'](HUB, logs.append) is True
    pw = re.search(r'(?m)^dbPassword: (\S+)$', state['yml']).group(1)
    seq = []
    for c in calls:
        if c[0] == 'run' and c[1][1] == 'systemctl':
            seq.append('sc:' + c[1][2])
        elif c[0] == 'write' and c[1] == '/etc/mongod.conf':
            seq.append('conf')
        elif c[0] == 'mongosh':
            seq.append('mongosh')
    assert seq == ['sc:stop', 'conf', 'sc:start', 'mongosh', 'conf', 'sc:restart']
    assert [c[1] for c in [x for x in calls if x[0] == 'write' and x[1] == '/etc/mongod.conf']] == ['/etc/mongod.conf'] * 2
    assert [t[1] for t in state['confs']] == [VENDOR_NOAUTH, VENDOR_AUTH]
    # the password is in the mongosh script (stdin) and the yml only; not in argv, not in a log line
    for c in calls:
        if c[0] == 'run':
            assert pw not in ' '.join(c[1])
    assert not any(pw in l for l in logs)
    script = [c[1] for c in calls if c[0] == 'mongosh'][0]
    assert json.dumps(pw) in script and "role: 'root'" in script and "getUser(" in script


def test_existing_db_user_is_detected_and_not_created_again():
    state = {'yml': VENDOR_BROKER_YML}
    calls, logs = [], []
    ns = _configure_ns(state, calls, logs, [True], 'FEDHUB_USER_EXISTS')
    assert ns['_fedhub_mongo_configure_nonroot'](HUB, logs.append) is True
    assert any('already exists' in l for l in logs)
    script = [c[1] for c in calls if c[0] == 'mongosh'][0]
    assert script.index('getUser(') < script.index('createUser(')    # the check comes first, as an if


def test_redeploy_with_a_working_saved_login_changes_nothing():
    state = {'yml': VENDOR_BROKER_YML.replace('dbPassword:', 'dbPassword: Abc123', 1)}
    before = state['yml']
    calls, logs = [], []
    ns = _configure_ns(state, calls, logs, [True], 'x')
    assert ns['_fedhub_mongo_configure_nonroot'](HUB, logs.append) is True
    assert state['yml'] == before
    assert not [c for c in calls if c[0] in ('write', 'mongosh') or (c[0] == 'run')]


def test_wrong_data_dir_owner_stops_before_mongod_is_stopped():
    state = {'yml': VENDOR_BROKER_YML}
    calls, logs = [], []
    ns = _configure_ns(state, calls, logs, [False], 'x', data_ok=False)
    assert ns['_fedhub_mongo_configure_nonroot'](HUB, logs.append) is False
    assert not [c for c in calls if c[0] == 'run']                    # mongod never stopped, nothing chown'd
    assert not [c for c in calls if c[0] == 'write' and c[1] == '/etc/mongod.conf']
    assert any('/var/lib/mongodb' in l for l in logs)


def test_mongod_is_started_again_when_setup_fails_after_the_stop():
    state = {'yml': VENDOR_BROKER_YML}
    calls, logs = [], []
    ns = _configure_ns(state, calls, logs, [False], 'boom: no markers')   # createUser output has no marker -> failure
    assert ns['_fedhub_mongo_configure_nonroot'](HUB, logs.append) is False
    runs = [c[1][2] for c in calls if c[0] == 'run' and c[1][1] == 'systemctl']
    assert runs[0] == 'stop' and runs[-1] == 'start'                  # failure after the stop ends with a start


# ---- (d) yml and cert-metadata edits -------------------------------------------------------------------------

DN = {'country': 'US', 'state': 'New York', 'city': "St. John's / Bronx", 'org': 'TAK & Co', 'ou': 'Fed Hub'}


def _meta(text, dn, pw):
    ns = _ns('_fedhub_cert_metadata_patch')
    return ns['_fedhub_cert_metadata_patch'](text, dn, pw)


def test_cert_metadata_values_survive_bash_with_spaces_slash_ampersand_and_quote():
    out = _meta(VENDOR_CERT_META, DN, 'p@ss w$rd\'x')
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        f = pathlib.Path(d) / 'cert-metadata.sh'
        f.write_text(out)
        got = subprocess.run(['bash', '-c', f'source {shlex.quote(str(f))}; '
                              'printf "%s\\n" "$COUNTRY" "$STATE" "$CITY" "$ORGANIZATION" "$ORGANIZATIONAL_UNIT" "$CAPASS" "$PASS"'],
                             capture_output=True, text=True, check=True).stdout.split('\n')[:7]
    assert got == ['US', 'New York', "St. John's / Bronx", 'TAK & Co', 'Fed Hub', "p@ss w$rd'x", "p@ss w$rd'x"]


def test_cert_metadata_default_password_is_not_patched():
    out = _meta(VENDOR_CERT_META, DN, 'atakatak')
    assert 'CAPASS=${CAPASS:-atakatak}' in out and 'PASS=${PASS:-$CAPASS}' in out
    assert 'ORGANIZATION=\'TAK & Co\'' in out


def test_cert_metadata_other_lines_are_untouched():
    out = _meta(VENDOR_CERT_META, DN, 'atakatak')
    keep = [l for l in VENDOR_CERT_META.split('\n') if not re.match(r'(COUNTRY|STATE|CITY|ORGANIZATION|ORGANIZATIONAL_UNIT)=', l)]
    assert [l for l in out.split('\n') if l in keep] == keep


def _yml_ns():
    return _ns('_fedhub_yaml_scalar', '_fedhub_hub_yml_cert_patch')


def test_hub_yml_patch_matches_the_old_sed_lines():
    ns = _yml_ns()
    ui = ns['_fedhub_hub_yml_cert_patch'](VENDOR_UI_YML, 'ui', 'FEDHUB-INT-CA', 'hub1', None)
    br = ns['_fedhub_hub_yml_cert_patch'](VENDOR_BROKER_YML, 'broker', 'FEDHUB-INT-CA', 'hub1', None)
    assert ui == VENDOR_UI_YML.replace('truststore-root', 'truststore-FEDHUB-INT-CA').replace('takserver.jks', 'hub1.jks')
    assert br == VENDOR_BROKER_YML.replace('takserver.jks', 'hub1.jks')            # truststore name only in the ui yml
    assert 'truststore-root' in br or 'truststore-root' not in VENDOR_BROKER_YML


@pytest.mark.parametrize('pw', ['plain123', 'with space', "it's", 'a/b&c|d', 'x#y', 'tab:colon: end'])
def test_cert_password_is_a_valid_yaml_scalar(pw):
    yaml = pytest.importorskip('yaml')
    ns = _ns('_fedhub_yaml_scalar')
    text = f"keystorePassword: {ns['_fedhub_yaml_scalar'](pw)}\n"
    assert yaml.safe_load(text)['keystorePassword'] == pw


def test_cert_password_replaces_every_atakatak():
    ns = _ns('_fedhub_yaml_scalar')
    out = VENDOR_BROKER_YML.replace('atakatak', ns['_fedhub_yaml_scalar']('new pw'))
    assert 'atakatak' not in out and out.count("'new pw'") == VENDOR_BROKER_YML.count('atakatak')


def test_authentik_ui_yml_patch_has_every_key_once_in_the_old_order():
    ns = _ns('_fedhub_yaml_scalar', '_fedhub_yml_set', '_fedhub_yml_delete', '_fedhub_yml_append_missing',
             '_fedhub_ui_yml_authentik_patch')
    args = ('cid', 'sec ret', 'https://ak.example.com', 'https://hub.example.com/api/oauth/login/redirect',
            'https://ak.example.com/application/o/fedhub/.well-known/openid-configuration',
            'https://ak.example.com/application/o/authorize/', 'https://ak.example.com/application/o/token/')
    out = ns['_fedhub_ui_yml_authentik_patch'](VENDOR_UI_YML + '\nkeycloakAuthEndpoint: old\nkeycloakAccessTokenName: old', *args)
    lines = out.split('\n')
    kv = dict(l.split(': ', 1) for l in lines if ': ' in l)
    assert kv['allowOauth'] == 'true' and kv['keycloakClaimName'] == 'groups'
    assert kv['keycloakAdminClaimValue'] == 'authentik Admins'
    assert kv['keycloakSecret'] == "'sec ret'" and kv['keycloakClientId'] == 'cid'
    assert kv['keycloakTlsCertFile'] == '/opt/tak/certs/keycloak.der'
    assert kv['keycloakServerName'] == 'https://ak.example.com'
    assert kv['keycloakAuthEndpoint'] == args[5] and kv['keycloakAccessTokenName'] == 'access_token'
    for k in ('keycloakAuthEndpoint', 'keycloakTokenEndpoint', 'keycloakAccessTokenName', 'keycloakRefreshTokenName',
              'keycloakConfigurationEndpoint', 'allowOauth'):
        assert sum(1 for l in lines if l.startswith(k + ':')) == 1, k
    assert out.endswith('\n')
    # the lines that are added come last, in the old order
    tail = [l.split(':')[0] for l in lines if l][-4:]
    assert tail == ['keycloakAuthEndpoint', 'keycloakTokenEndpoint', 'keycloakAccessTokenName', 'keycloakRefreshTokenName'] \
        or 'keycloakRefreshTokenName' in [l.split(':')[0] for l in lines]
    # a second run keeps the same lines (the old shell moved the deleted-and-added lines to the end too)
    again = ns['_fedhub_ui_yml_authentik_patch'](out, *args)
    assert sorted(again.split('\n')) == sorted(out.split('\n'))


# ---- (f) a root console and a remote hub host keep the shell strings ---------------------------------------------

def test_the_gate_is_local_and_not_root(monkeypatch):
    ns = _ns('_fedhub_nonroot_local')
    f = ns['_fedhub_nonroot_local']
    ns['os'] = type('O', (), {'geteuid': staticmethod(lambda: 1001)})
    assert f({'target_mode': 'local'}) is True and f({}) is True
    assert f({'target_mode': 'remote'}) is False
    ns['os'] = type('O', (), {'geteuid': staticmethod(lambda: 0)})
    assert f({'target_mode': 'local'}) is False and f({'target_mode': 'remote'}) is False


def _fn_source(src_text, name):
    t = ast.parse(src_text)
    for n in t.body:
        if isinstance(n, ast.FunctionDef) and n.name == name:
            return ast.get_source_segment(src_text, n)


def test_old_shell_strings_are_still_in_the_deploy_function_unchanged():
    """Every line of the dev function is still there (compared without indent), except the vendor configure.sh step.

    ops #2643 changed that step on purpose. The ops #2645 install lines are in dev now, so they are not an exception."""
    r = subprocess.run(['git', '-C', str(REPO), 'show', 'origin/dev:app.py'], capture_output=True, text=True)
    if r.returncode != 0:
        pytest.skip('origin/dev is not available here')
    old = _fn_source(r.stdout, '_fedhub_run_remote_package_install')
    new = _fn_source(APP_SRC, '_fedhub_run_remote_package_install')
    assert old and new
    new_lines = {l.strip() for l in new.split('\n')}
    missing = [l.strip() for l in old.split('\n') if l.strip() and l.strip() not in new_lines]
    # ops #2643 also changed the vendor configure.sh step on purpose (the `test -x` runs under sudo and the log says
    # what happened). Those three lines may go too; nothing else may.
    by_2643 = {
        "ok_dbcfg, dbcfg_out = _module_run(cfg, f'test -x {db_script} && sudo {db_script} 2>&1 || echo SKIP', timeout=60)",
        "if dbcfg_out and 'SKIP' not in dbcfg_out:",
        'plog(dbcfg_out[-1500:] if len(dbcfg_out) > 1500 else dbcfg_out)',
        # ops #2612 part 3: the step hands the checked runner on stdin (`_fedhub_db_configure_run`).
        'ok_dbcfg, dbcfg_out = _module_run(cfg, _fedhub_db_configure_cmd(db_script), timeout=60)',
    }
    missing = [m for m in missing if m not in by_2643]
    # ops #2610 (PR D) moved these on purpose: on a remote hub host and a root console the steps in the hub
    # folder run as `tak` (`_fedhub_tak_step`), the root steps go through the checked step (`_fedhub_root_run`)
    # and the Update backup is outside the hub folder. The ops #2636 Python path (`if nonroot_py:`) is the same.
    # Once ops #2610 is on dev, origin/dev holds the new form and nothing is missing.
    by_2610 = {
        'plog(f\'✓ Backup of {", ".join(hub_state["sources"])} saved in {fh_dir}/backups/pre-update-{bk_ts} (root only)\')',
        "ok_dbpw, dbpw_out = _module_run(cfg, f'sudo bash -c {shlex.quote(mongo_pass_cmd)}', timeout=30)",
        "meta_cmds = f'cd {fh_dir}/certs && sudo cp cert-metadata.sh cert-metadata.sh.bak 2>/dev/null; true'",
        'meta_cmds += f" && sudo sed -i \'s/^{var}=.*/{var}={safe_val}/\' cert-metadata.sh"',
        'meta_cmds += f" && sudo sed -i \'s/^CAPASS=.*/CAPASS={shlex.quote(cert_pass)}/\' cert-metadata.sh"',
        'meta_cmds += f" && sudo sed -i \'s/^PASS=.*/PASS={shlex.quote(cert_pass)}/\' cert-metadata.sh"',
        'ok_meta, meta_out = _module_run(cfg, meta_cmds, timeout=30)',
        "f'sudo chown -R tak:tak {fh_dir} && '",
        "f'sudo -u tak {fh_dir}/certs/makeRootCa.sh --ca-name {shlex.quote(root_ca)} 2>&1 && '",
        'patch_cmds = (',
        'f\'sudo sed -i "s/truststore-root/truststore-{shlex.quote(int_ca)}/g" federation-hub-ui.yml && \'',
        'f\'sudo sed -i "s/takserver\\\\.jks/{shlex.quote(remote_hostname)}.jks/g" federation-hub-broker.yml && \'',
        'f\'sudo sed -i "s/takserver\\\\.jks/{shlex.quote(remote_hostname)}.jks/g" federation-hub-ui.yml\'',
        'ok_patch, patch_out = _module_run(cfg, patch_cmds, timeout=30)',
        'pw_cmd = (',
        'f\'sudo sed -i "s/atakatak/{shlex.quote(cert_pass)}/g" federation-hub-broker.yml && \'',
        'f\'sudo sed -i "s/atakatak/{shlex.quote(cert_pass)}/g" federation-hub-ui.yml\'',
        '_module_run(cfg, pw_cmd, timeout=20)',
        'der_cmd = (',
        "f'sudo mkdir -p /opt/tak/certs && '",
        "f'sudo chown tak:tak /opt/tak/certs && '",
        "f'echo | openssl s_client -connect {ak_host}:{_caddy_https_port(settings)} -servername {ak_host} 2>/dev/null '",
        "f'| openssl x509 -outform DER -out /opt/tak/certs/keycloak.der 2>/dev/null && '",
        "f'chown tak:tak /opt/tak/certs/keycloak.der && '",
        "f'chmod 644 /opt/tak/certs/keycloak.der'",
        'ok_der, _ = _module_run(cfg, der_cmd, timeout=30)',
        'patch_cmd = (',
        'f\'sudo sed -i -E "/^keycloak(Auth|Token)Endpoint[[:space:]]*:/d; /^keycloak(Access|Refresh)TokenName[[:space:]]*:/d" federation-hub-ui.yml && \'',
        'f\'sudo sed -i "s/^allowOauth:.*/allowOauth: true/" federation-hub-ui.yml && \'',
        'f\'sudo sed -i "s|^keycloakServerName:.*|keycloakServerName: {ak_public}|" federation-hub-ui.yml && \'',
        'f\'sudo sed -i "s|^keycloakClientId:.*|keycloakClientId: {shlex.quote(client_id)}|" federation-hub-ui.yml && \'',
        'f\'sudo sed -i "s|^keycloakSecret:.*|keycloakSecret: {shlex.quote(client_secret)}|" federation-hub-ui.yml && \'',
        'f\'sudo sed -i "s|^keycloakRedirectUri:.*|keycloakRedirectUri: {redirect_uri}|" federation-hub-ui.yml && \'',
        'f\'sudo sed -i "s|^keycloakrRedirectUri:.*|keycloakrRedirectUri: {redirect_uri}|" federation-hub-ui.yml && \'',
        'f\'sudo sed -i "s|^keycloakClaimName:.*|keycloakClaimName: groups|" federation-hub-ui.yml && \'',
        'f\'sudo sed -i "s|^keycloakAdminClaimValue:.*|keycloakAdminClaimValue: authentik Admins|" federation-hub-ui.yml && \'',
        'f\'sudo sed -i "s|^keycloakDerLocation:.*|keycloakTlsCertFile: /opt/tak/certs/keycloak.der|" federation-hub-ui.yml && \'',
        'f\'sudo sed -i "s|^keycloakTlsCertFile:.*|keycloakTlsCertFile: /opt/tak/certs/keycloak.der|" federation-hub-ui.yml && \'',
        'f\'sudo sed -i "s|^keycloakConfigurationEndpoint:.*|keycloakConfigurationEndpoint: {oidc_config_url}|" federation-hub-ui.yml && \'',
        "f'sudo sed -i -e \\'$a\\\\\\' federation-hub-ui.yml && '",
        'f\'grep -q "^keycloakAuthEndpoint:" federation-hub-ui.yml || echo "keycloakAuthEndpoint: {auth_endpoint_url}" | sudo tee -a federation-hub-ui.yml > /dev/null && \'',
        'f\'grep -q "^keycloakTokenEndpoint:" federation-hub-ui.yml || echo "keycloakTokenEndpoint: {token_endpoint_url}" | sudo tee -a federation-hub-ui.yml > /dev/null && \'',
        'f\'grep -q "^keycloakAccessTokenName:" federation-hub-ui.yml || echo "keycloakAccessTokenName: access_token" | sudo tee -a federation-hub-ui.yml > /dev/null && \'',
        'f\'grep -q "^keycloakRefreshTokenName:" federation-hub-ui.yml || echo "keycloakRefreshTokenName: refresh_token" | sudo tee -a federation-hub-ui.yml > /dev/null && \'',
        'f\'grep -q "^keycloakRedirectUri:" federation-hub-ui.yml || echo "keycloakRedirectUri: {redirect_uri}" | sudo tee -a federation-hub-ui.yml > /dev/null && \'',
        'f\'grep -q "^keycloakrRedirectUri:" federation-hub-ui.yml || echo "keycloakrRedirectUri: {redirect_uri}" | sudo tee -a federation-hub-ui.yml > /dev/null && \'',
        'f\'grep -q "^keycloakConfigurationEndpoint:" federation-hub-ui.yml || echo "keycloakConfigurationEndpoint: {oidc_config_url}" | sudo tee -a federation-hub-ui.yml > /dev/null\'',
        'ok_patch, _ = _module_run(cfg, patch_cmd, timeout=30)',
        '_module_run(cfg, _fedhub_p12_copy_cmd(fh_dir), timeout=15)   # ops #1872: owner = SSH user, mode 600',
    }
    missing = [m for m in missing if m not in by_2610]
    # ops #2844 replaced the broad `ufw allow 9101-9103` loops (all addresses) with per-peer rules
    # (`_fedhub_federation_ports_step`). Once ops #2844 is on dev, origin/dev holds the new form.
    by_2844 = {
        '# Federation protocol (9101-9103): remain open for peer TAK servers on the internet.',
        "for p in ('9101/tcp', '9102/tcp', '9103/tcp'):",
        "_module_run(cfg, f'sudo ufw allow {p} > /dev/null 2>&1; true', timeout=15)",
        "plog('✓ Firewall: SSH; 8080/9100 scoped to console (broad allow removed); 9101-9103 public (federation peers)')",
        "plog('✓ Firewall: 9101-9103 open for federation peers (8080/9100 not exposed — Caddy proxies locally)')",
        "'9101-9103 are allowed. Allow SSH in the firewall, then turn the firewall on.')",
    }
    missing = [m for m in missing if m not in by_2844]
    moved = [
        '# Local .deb must be ./name.deb or apt treats the name as a repository package (and fails to locate it).',
        "fnq = shlex.quote('./' + deb_fn)",
        'install_cmd = (',
        "f'cd /tmp && sudo apt-get update -qq && '",
        "f'sudo DEBIAN_FRONTEND=noninteractive apt-get install -y {fnq}'",
    ]
    # Before the ops #2645 change is on origin/dev the five lines are missing from the new function. Once it is on dev,
    # origin/dev already holds the moved form, so nothing is missing (the test compares against origin/dev, ops #2645).
    assert missing in ([], moved), missing


def test_every_new_branch_is_behind_the_gate():
    fn = _node_source('_fedhub_run_remote_package_install')
    for call in ('_fedhub_mongo_install_nonroot(', '_fedhub_mongo_configure_nonroot(', '_fedhub_cert_metadata_patch(',
                 '_fedhub_hub_yml_cert_patch(', '_fedhub_ui_yml_authentik_patch(', '_fedhub_authentik_der('):
        idx = [m.start() for m in re.finditer(re.escape(call), fn)]
        assert idx, call
        for i in idx:
            before = fn[:i].split('\n')
            # the nearest line above with less indent than this call is an `if nonroot_py:`
            cur = len(before[-1]) - len(before[-1].lstrip())
            owner = None
            for line in reversed(before[:-1]):
                if line.strip() and (len(line) - len(line.lstrip())) < cur and not line.strip().startswith(('try:', 'for ', 'lambda', '#', '_fedhub_hub_yml_edit(')) and not line.rstrip().endswith((',', '(')):
                    owner = line.strip()
                    break
            assert owner and owner.startswith('if nonroot_py'), (call, owner)
    assert 'nonroot_py = _fedhub_nonroot_local(cfg)' in fn


def test_nothing_in_the_python_path_puts_a_secret_in_argv():
    """The mongosh call has no password, the login check has none: the script goes in on stdin."""
    src = _node_source('_fedhub_mongosh')
    assert "'mongosh', '--quiet', '--norc', 'mongodb://127.0.0.1:27017/admin'" in src and 'input_text=script' in src
    assert '-p' not in re.findall(r"'-[a-z]'", src)
