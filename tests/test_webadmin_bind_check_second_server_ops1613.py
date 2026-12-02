"""ops #1613: the webadmin bind check of Connect TAK Server to LDAP, with Authentik on a second server.

On the box (Authentik 2026.8.7 on a second VM) webadmin signed in on 8446 while the console
said `webadmin-bind=FAIL` and `Final: NOT READY`. Cause: `_test_ldap_bind_dn_verdict` skipped the
live `ldapsearch` when Authentik was remote and judged only from the outpost log, where a good
bind has no success line. The live bind now runs from the console against the second server.

Fails on dev 6e6b1d5 (no ldapsearch call, verdict 'fail'), passes with the fix.
"""
import ast
import pathlib
import types

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = (ROOT / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)
REMOTE = '10.0.0.7'
# What the outpost on Authentik 2026.8.7 logs for a bind that WORKED: no "authenticated" line.
GOOD_BIND_LOG = ('{"bindDN":"cn=webadmin,ou=users,dc=takldap","event":"Bind request","level":"info"}\n'
                 '{"bindDN":"cn=webadmin,ou=users,dc=takldap","event":"Search request","level":"info"}\n')


def _segment(name):
    for node in TREE.body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return ast.get_source_segment(APP, node)
    raise AssertionError(name)


def _load(remote, ldapsearch_rc, ldapsearch_out='', log=GOOD_BIND_LOG):
    calls = {'ldapsearch': [], 'ssh': []}

    def fake_run(cmd, **kw):
        if cmd and cmd[0] == 'ldapsearch':
            calls['ldapsearch'].append(cmd)
            return types.SimpleNamespace(returncode=ldapsearch_rc, stdout=ldapsearch_out, stderr='')
        return types.SimpleNamespace(returncode=0, stdout=log, stderr='')

    def fake_ssh(cfg, cmd, timeout=15):
        calls['ssh'].append(cmd)
        return True, log

    cfg = {'target_mode': 'remote', 'remote': {'host': REMOTE}} if remote else {'target_mode': 'local'}
    ns = {
        'load_settings': lambda: {},
        '_get_module_deployment_config': lambda s, key: cfg,
        'shutil': types.SimpleNamespace(which=lambda n: '/usr/bin/ldapsearch'),
        'subprocess': types.SimpleNamespace(run=fake_run, TimeoutExpired=TimeoutError,
                                            PIPE=-1, STDOUT=-2),
        '_ssh_probe': fake_ssh,
        '_sudo_wrap': lambda c: c,
        '_ensure_ldapsearch': lambda: True,
        'time': types.SimpleNamespace(sleep=lambda s: None),
    }
    exec(compile(_segment('_test_ldap_bind_dn_verdict'), 'app.py', 'exec'), ns)
    return ns['_test_ldap_bind_dn_verdict'], calls


def test_remote_authentik_good_bind_is_ok_from_a_live_ldapsearch():
    verdict, calls = _load(remote=True, ldapsearch_rc=0)
    assert verdict('cn=webadmin,ou=users,dc=takldap', 'right') == 'ok'
    assert len(calls['ldapsearch']) == 1
    assert f'ldap://{REMOTE}:389' in calls['ldapsearch'][0]


def test_remote_authentik_wrong_password_is_fail_not_ok():
    verdict, calls = _load(remote=True, ldapsearch_rc=49,
                           ldapsearch_out='ldap_bind: Invalid credentials (49)',
                           log=GOOD_BIND_LOG)
    assert verdict('cn=webadmin,ou=users,dc=takldap', 'wrong') == 'fail'
    assert calls['ldapsearch']


def test_remote_authentik_spiral_is_inconclusive_not_fail():
    spiral = '{"error":"exceeded stage recursion depth","event":"failed to execute flow"}'
    verdict, _ = _load(remote=True, ldapsearch_rc=49,
                       ldapsearch_out='ldap_bind: Invalid credentials (49)', log=spiral)
    assert verdict('cn=webadmin,ou=users,dc=takldap', 'x') == 'inconclusive'


def test_one_server_path_is_unchanged_and_binds_on_loopback():
    verdict, calls = _load(remote=False, ldapsearch_rc=0)
    assert verdict('cn=webadmin,ou=users,dc=takldap', 'right') == 'ok'
    assert 'ldap://127.0.0.1:389' in calls['ldapsearch'][0]
