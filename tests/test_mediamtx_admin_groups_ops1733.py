# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""ops #1733 (mediamtx-installer #106): the stream site's admin group is a setting.

The stream site (the MediaMTX editor overlay) made "authentik Admins" the only admin group.
An operator whose admins sit in another Authentik group edited the overlay by hand, and the
console copied its own file back over that edit on every deploy, "Patch web editor" and
console start. Now the console saves the names (`mediamtx_admin_groups`) and writes them into
the editor's unit as MEDIAMTX_ADMIN_GROUPS; the overlay reads that variable.

Part 1 runs the real overlay on a bare Flask app against a fake Authentik (same harness as
test_group_names_exact_ops1082.py). Part 2 runs the console's name check and unit writers.
"""
import importlib.util
import json
import pathlib
import re
import shlex
import shutil
import subprocess
import sys

import pytest

flask = pytest.importorskip('flask')

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / 'tests'))
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TEMPLATE = (REPO / 'templates' / 'mediamtx.html').read_text(encoding='utf-8')

from test_group_names_exact_ops1082 import FakeAuthentik, as_outpost, is_admin  # noqa: E402
from test_mediamtx_patch_tvr_ops1341 import _fn  # noqa: E402

DEFAULT = 'authentik Admins'


def _load_overlay(monkeypatch, tmp_path, authentik, env=None):
    cfg = tmp_path / 'mediamtx.yml'
    cfg.write_text('authInternalUsers:\n- user: hlsviewer\n  pass: "pw"\n')
    monkeypatch.setenv('MEDIAMTX_CONFIG', str(cfg))
    if env is None:
        monkeypatch.delenv('MEDIAMTX_ADMIN_GROUPS', raising=False)
    else:
        monkeypatch.setenv('MEDIAMTX_ADMIN_GROUPS', env)
    spec = importlib.util.spec_from_file_location('overlay_ops1733', REPO / 'mediamtx_ldap_overlay.py')
    ov = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ov)
    monkeypatch.setattr(ov, 'AK_URL', authentik.url)
    monkeypatch.setattr(ov, 'AK_TOKEN', 'box-token')
    vis = tmp_path / 'stream_visibility.json'
    vis.write_text('{}')
    monkeypatch.setattr(ov, 'VISIBILITY_FILE', str(vis))
    app = flask.Flask('overlay-ops1733')
    app.secret_key = 'test'

    @app.route('/')
    def editor_home():
        return 'EDITOR role=%s' % flask.session.get('role')
    ov.apply_ldap_overlay(app)
    return ov, app


@pytest.fixture
def authentik():
    fake = FakeAuthentik()
    fake.extra_groups = ['tak-admins', 'ops-admins']
    fake.add('akadmin', [DEFAULT])
    fake.add('tom', ['tak-admins'])
    fake.add('olga', ['ops-admins'])
    fake.add('bob', ['vid_public'])
    yield fake
    fake.stop()


# --- Part 1: the overlay ------------------------------------------------------------------

def test_parse_group_list(monkeypatch, tmp_path, authentik):
    ov, _ = _load_overlay(monkeypatch, tmp_path, authentik)
    p = ov._parse_group_list
    d = (DEFAULT,)
    assert p(None, d) == d
    assert p('', d) == d
    assert p(' , ,', d) == d
    assert p('a,b', d) == ('a', 'b')
    assert p(' tak-admins , authentik Admins ', d) == ('tak-admins', 'authentik Admins')   # order kept, inner space kept
    assert p('a,b,a', d) == ('a', 'b')


def test_no_setting_means_authentik_admins_as_before(monkeypatch, tmp_path, authentik):
    """Old unit (no MEDIAMTX_ADMIN_GROUPS) on the new overlay: nothing changes."""
    ov, app = _load_overlay(monkeypatch, tmp_path, authentik)
    assert ov.ADMIN_GROUP_LIST == (DEFAULT,)
    assert ov.ADMIN_GROUPS == frozenset({DEFAULT})
    b = app.test_client()
    assert is_admin(b, 'akadmin', [DEFAULT])
    assert not is_admin(app.test_client(), 'tom', ['tak-admins'])


def test_a_blank_setting_means_the_default(monkeypatch, tmp_path, authentik):
    ov, app = _load_overlay(monkeypatch, tmp_path, authentik, env='  ')
    assert ov.ADMIN_GROUP_LIST == (DEFAULT,)


def test_custom_group_makes_its_members_admins(monkeypatch, tmp_path, authentik):
    """Proof test for ops #1733. Red on dev: tom (in tak-admins only) is a viewer there."""
    ov, app = _load_overlay(monkeypatch, tmp_path, authentik, env='tak-admins')
    assert is_admin(app.test_client(), 'tom', ['tak-admins'])
    # The setting replaces the default: members of authentik Admins are no longer stream site admins.
    assert not is_admin(app.test_client(), 'akadmin', [DEFAULT])
    # A viewer is still a viewer.
    assert not is_admin(app.test_client(), 'bob', ['vid_public'])


def test_several_groups_all_give_admin(monkeypatch, tmp_path, authentik):
    ov, app = _load_overlay(monkeypatch, tmp_path, authentik, env='authentik Admins,tak-admins,ops-admins')
    for user, groups in (('akadmin', [DEFAULT]), ('tom', ['tak-admins']), ('olga', ['ops-admins'])):
        assert is_admin(app.test_client(), user, groups)
    assert not is_admin(app.test_client(), 'bob', ['vid_public'])


def test_the_header_cannot_name_an_admin_group(monkeypatch, tmp_path, authentik):
    """The role still comes from Authentik's list (ops #1082), never from the header."""
    ov, app = _load_overlay(monkeypatch, tmp_path, authentik, env='tak-admins')
    assert not is_admin(app.test_client(), 'bob', ['tak-admins'])


def _users_api(ov, app, authentik, env_user='tom', env_groups=('tak-admins',)):
    authentik.mode = 'ignore_filter'        # the users list comes back whole, with each person's groups
    r = as_outpost(app.test_client(), '/api/stream-access/users', env_user, list(env_groups))
    assert r.status_code == 200, r.data
    return json.loads(r.data)


def test_stream_access_lists_roles_by_the_configured_groups(monkeypatch, tmp_path, authentik):
    authentik.add('carl', [DEFAULT])        # akadmin is hidden from this list by the overlay
    ov, app = _load_overlay(monkeypatch, tmp_path, authentik, env='tak-admins,ops-admins')
    data = _users_api(ov, app, authentik)
    roles = {u['username']: u['role'] for u in data['users']}
    assert roles['tom'] == 'admin' and roles['olga'] == 'admin'
    assert roles['carl'] == 'viewer' and roles['bob'] == 'viewer'


def test_make_admin_uses_the_first_group(monkeypatch, tmp_path, authentik):
    ov, app = _load_overlay(monkeypatch, tmp_path, authentik, env='ops-admins,tak-admins')
    data = _users_api(ov, app, authentik, 'olga', ('ops-admins',))
    assert data['admin_group_name'] == 'ops-admins'
    assert data['admin_group_names'] == ['ops-admins', 'tak-admins']
    assert data['admin_group_pk'] == data['group_pks']['ops-admins']
    assert data['admin_group_pk'] != data['group_pks']['tak-admins']


def test_default_make_admin_group_is_authentik_admins(monkeypatch, tmp_path, authentik):
    ov, app = _load_overlay(monkeypatch, tmp_path, authentik)
    data = _users_api(ov, app, authentik, 'akadmin', (DEFAULT,))
    assert data['admin_group_name'] == DEFAULT
    assert data['admin_group_pk'] == data['group_pks'][DEFAULT]


def test_stream_access_page_names_no_fixed_group(monkeypatch, tmp_path, authentik):
    """The page's script took the name from the server, not from the template."""
    ov, app = _load_overlay(monkeypatch, tmp_path, authentik, env='tak-admins')
    r = as_outpost(app.test_client(), '/stream-access', 'tom', ['tak-admins'])
    assert r.status_code == 200
    assert b'authentik Admins' not in r.data
    assert b'adminGroupName' in r.data


def test_overlay_has_one_place_for_the_default_name():
    src = (REPO / 'mediamtx_ldap_overlay.py').read_text(encoding='utf-8')
    code = [ln for ln in src.splitlines() if "'authentik Admins'" in ln and not ln.lstrip().startswith('#')]
    assert code == ["DEFAULT_ADMIN_GROUP = 'authentik Admins'"] or \
        all('DEFAULT_ADMIN_GROUP' in ln or '(' in ln for ln in code), code


# --- Part 2: the console ------------------------------------------------------------------

KEY = 'MEDIAMTX_ADMIN_GROUPS'


def _console(*names, **extra):
    ns = {'re': re, 'shlex': shlex, '_MEDIAMTX_TRUSTED_PROXIES_KEY': 'INFRATAK_TRUSTED_PROXIES'}
    ns.update(extra)
    exec(compile(_fn('_unit_text_with_env'), 'app.py', 'exec'), ns)
    for n in ('_mediamtx_admin_groups_clean', '_mediamtx_editor_admin_groups',
              '_mediamtx_admin_groups_unit_line', '_mediamtx_admin_groups_remote_sh'):
        exec(compile(_fn(n), 'app.py', 'exec'), ns)
    # constants sit above the first function; take their source lines
    for const in ('_MEDIAMTX_ADMIN_GROUPS_KEY', '_MEDIAMTX_ADMIN_GROUP_DEFAULT',
                  '_MEDIAMTX_ADMIN_GROUP_RE', '_MEDIAMTX_ADMIN_GROUPS_MAX'):
        m = re.search(r'^%s = .*$' % const, APP, re.M)
        assert m, const
        exec(m.group(0), ns)
    return ns


@pytest.fixture(scope='module')
def con():
    return _console()


@pytest.mark.parametrize('raw,want', [
    (None, DEFAULT), ('', DEFAULT), (' ,, ', DEFAULT),
    ('tak-admins', 'tak-admins'),
    ('authentik Admins, tak-admins', 'authentik Admins,tak-admins'),
    ('a,b,a', 'a,b'),
    ('Fire Dept (Admins)', 'Fire Dept (Admins)'),
])
def test_clean_accepts(con, raw, want):
    assert con['_mediamtx_admin_groups_clean'](raw) == (want, None)


@pytest.mark.parametrize('raw', [
    'a"b', "a'b", 'a\\b', 'a%b', 'a$b', 'a|b', 'a&b', 'a;b', 'a`b', 'a\nb', 'a\x00b',
    '$(reboot)', 'x' * 101, ','.join('g%d' % i for i in range(11)),
])
def test_clean_refuses_what_could_break_the_unit(con, raw):
    val, err = con['_mediamtx_admin_groups_clean'](raw)
    assert val is None and err


def test_unit_line_is_quoted_and_defaults(con):
    assert con['_mediamtx_admin_groups_unit_line']({}) == 'Environment="%s=%s"' % (KEY, DEFAULT)
    assert con['_mediamtx_admin_groups_unit_line']({'mediamtx_admin_groups': 'tak-admins,ops'}) == \
        'Environment="%s=tak-admins,ops"' % KEY
    # a saved value that fails the check (edited by hand in settings) falls back to the default
    assert con['_mediamtx_admin_groups_unit_line']({'mediamtx_admin_groups': 'a"b'}) == \
        'Environment="%s=%s"' % (KEY, DEFAULT)


UNIT = ('[Unit]\nDescription=ed\n\n[Service]\nUser=mediamtx\nEnvironment=LDAP_ENABLED=1\n'
        'Environment=INFRATAK_TRUSTED_PROXIES=127.0.0.1,::1\nEnvironment=MY_OWN=keep me\n'
        'ExecStart=/usr/bin/python3 /opt/mediamtx-webeditor/mediamtx_config_editor.py\n\n'
        '[Install]\nWantedBy=multi-user.target\n')


def test_unit_gets_one_quoted_line_and_keeps_the_rest(con):
    w = con['_unit_text_with_env']
    out = w(UNIT, KEY, 'tak-admins,authentik Admins', quote=True)
    assert out.count('Environment="%s=' % KEY) == 1
    assert 'Environment="%s=tak-admins,authentik Admins"' % KEY in out
    for kept in ('Environment=LDAP_ENABLED=1', 'Environment=MY_OWN=keep me',
                 'Environment=INFRATAK_TRUSTED_PROXIES=127.0.0.1,::1'):
        assert kept in out
    assert w(out, KEY, 'tak-admins,authentik Admins', quote=True) == out          # idempotent: no restart needed


def test_unit_replaces_an_old_line_of_either_form(con):
    w = con['_unit_text_with_env']
    for old in ('Environment=%s=old' % KEY, 'Environment="%s=old one"' % KEY):
        txt = UNIT.replace('Environment=MY_OWN=keep me', old + '\nEnvironment=MY_OWN=keep me')
        out = w(txt, KEY, 'new', quote=True)
        assert out.count(KEY) == 1 and 'Environment="%s=new"' % KEY in out
        assert 'old' not in out
    # two copies collapse to one
    dup = UNIT.replace('Environment=MY_OWN=keep me',
                       'Environment="%s=a"\nEnvironment="%s=b"\nEnvironment=MY_OWN=keep me' % (KEY, KEY))
    assert w(dup, KEY, 'c', quote=True).count(KEY) == 1


def test_unquoted_callers_are_unchanged(con):
    """The existing callers (trusted proxies, API address) pass no `quote` and get the old text."""
    w = con['_unit_text_with_env']
    out = w(UNIT, 'INFRATAK_TRUSTED_PROXIES', '127.0.0.1')
    assert 'Environment=INFRATAK_TRUSTED_PROXIES=127.0.0.1\n' in out and '"' not in out


def test_unit_with_no_service_section_is_left_alone(con):
    assert con['_unit_text_with_env']('not a unit', KEY, 'x', quote=True) == 'not a unit'


def test_remote_plan_carries_the_line():
    ns = {'re': re, 'hashlib': __import__('hashlib'), '_b64': __import__('base64'),
          '_MEDIAMTX_TRUSTED_PROXIES_KEY': 'INFRATAK_TRUSTED_PROXIES',
          '_MEDIAMTX_ADMIN_GROUPS_KEY': KEY,
          '_MEDIAMTX_EDITOR_ENVFILE_LINE': 'EnvironmentFile=-/usr/local/etc/mediamtx-webeditor.env',
          '_MEDIAMTX_EDITOR_AK_URL_RE': re.compile(r'https?://[A-Za-z0-9.:_-]+'),
          '_MEDIAMTX_EDITOR_AK_TOKEN_RE': re.compile(r'[A-Za-z0-9]{20,}'),
          '_MEDIAMTX_REMOTE_EDITOR_AK_DEFAULT': 'http://127.0.0.1:9090'}
    for n in ('_unit_text_with_env', '_mediamtx_editor_authentik_sync', '_mediamtx_remote_overlay_plan'):
        exec(compile(_fn(n), 'app.py', 'exec'), ns)
    import base64
    probe = 'INFRATAK_EDITOR=present\nOVERLAY_SHA=abc\nUNIT_B64=%s\n' % base64.b64encode(UNIT.encode()).decode()
    plan = ns['_mediamtx_remote_overlay_plan'](probe, 'abc', None, '', '127.0.0.1,::1', 'tak-admins')
    assert plan['unit'] and 'Environment="%s=tak-admins"' % KEY in plan['unit']
    # with the line already right, nothing is written (no needless restart of a remote editor)
    done = base64.b64encode(plan['unit'].encode()).decode()
    again = ns['_mediamtx_remote_overlay_plan'](
        'INFRATAK_EDITOR=present\nOVERLAY_SHA=abc\nUNIT_B64=%s\n' % done, 'abc', None, '', '127.0.0.1,::1', 'tak-admins')
    assert again['unit'] is None
    # an old caller with no admin_groups argument leaves the unit as it was
    old = ns['_mediamtx_remote_overlay_plan'](probe, 'abc', None, '', '127.0.0.1,::1')
    assert old['unit'] is None


def _gnu_sed():
    sed = shutil.which('sed')
    try:
        return bool(sed) and 'GNU' in subprocess.run([sed, '--version'], capture_output=True, text=True).stdout
    except Exception:
        return False


@pytest.mark.skipif(not _gnu_sed(), reason='the remote host runs GNU sed (CI does; macOS sed differs)')
def test_remote_shell_edits_a_real_unit_file(con, tmp_path):
    unit = tmp_path / 'ed.service'
    unit.write_text(UNIT.replace('Environment=MY_OWN=keep me',
                                 'Environment=MY_OWN=keep me\nEnvironment="%s=old one"' % KEY))
    sh = con['_mediamtx_admin_groups_remote_sh'](str(unit), {'mediamtx_admin_groups': 'authentik Admins,tak-admins'})
    subprocess.run(['bash', '-c', sh], check=True)
    out = unit.read_text()
    assert out.count(KEY) == 1
    assert 'Environment="%s=authentik Admins,tak-admins"' % KEY in out
    assert 'Environment=MY_OWN=keep me' in out and 'old one' not in out
    subprocess.run(['bash', '-c', sh], check=True)               # again: still one line
    assert unit.read_text().count(KEY) == 1


def test_remote_shell_is_valid_bash(con):
    sh = con['_mediamtx_admin_groups_remote_sh']('/etc/systemd/system/x.service', {'mediamtx_admin_groups': 'a b,c'})
    subprocess.run(['bash', '-n', '-c', sh], check=True)


# --- the save route -----------------------------------------------------------------------

class _Req:
    def __init__(self, body):
        self._b = body

    def get_json(self, silent=False):
        return self._b


class _Proc:
    calls = []

    @classmethod
    def run(cls, cmd, **kw):
        cls.calls.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, '', '')


def _route(tmp_path, body, unit_text, remote=False, run_root=None):
    """Run the real mediamtx_admin_groups_save() against a fake settings store and unit file."""
    store = {}
    unit = tmp_path / 'unit.service'
    if unit_text is not None:
        unit.write_text(unit_text)
    _Proc.calls = []
    ns = _console()
    ns.update({
        'request': _Req(body),
        'jsonify': lambda d: d,
        'load_settings': lambda: dict(store),
        'save_settings': lambda s: store.update(s),
        '_get_module_deployment_config': lambda s, k: ({'target_mode': 'remote', 'remote': {'host': 'h'}} if remote else {}),
        '_MEDIAMTX_EDITOR_UNIT': str(unit),
        '_read_priv': lambda p: pathlib.Path(p).read_text(),
        '_write_priv': lambda p, t, **k: pathlib.Path(p).write_text(t),
        '_sudo_wrap': lambda c: c,
        '_module_run_root': run_root or (lambda cfg, cmd, timeout=0: (True, '')),
        'subprocess': type('S', (), {'run': staticmethod(_Proc.run)}),
        'os': __import__('os'),
    })
    exec(compile(_fn('mediamtx_admin_groups_save'), 'app.py', 'exec'), ns)
    out = ns['mediamtx_admin_groups_save']()
    return out, store, unit


def test_route_saves_writes_the_unit_and_restarts(tmp_path):
    out, store, unit = _route(tmp_path, {'groups': 'tak-admins, authentik Admins'}, UNIT)
    assert out['success'] and out['groups'] == 'tak-admins,authentik Admins'
    assert store['mediamtx_admin_groups'] == 'tak-admins,authentik Admins'
    assert 'Environment="%s=tak-admins,authentik Admins"' % KEY in unit.read_text()
    assert ['systemctl', 'restart', 'mediamtx-webeditor'] in _Proc.calls


def test_route_refuses_a_bad_name_and_saves_nothing(tmp_path):
    out, store, unit = _route(tmp_path, {'groups': 'ok,bad"name'}, UNIT)
    assert isinstance(out, tuple) and out[1] == 400
    assert store == {} and unit.read_text() == UNIT and not _Proc.calls


def test_route_blank_resets_to_the_default(tmp_path):
    out, store, unit = _route(tmp_path, {'groups': ''}, UNIT.replace(
        'Environment=MY_OWN=keep me', 'Environment="%s=tak-admins"\nEnvironment=MY_OWN=keep me' % KEY))
    assert store['mediamtx_admin_groups'] == DEFAULT
    assert 'Environment="%s=%s"' % (KEY, DEFAULT) in unit.read_text()


def test_route_leaves_a_non_authentik_unit_alone(tmp_path):
    plain = UNIT.replace('Environment=LDAP_ENABLED=1\n', '')
    out, store, unit = _route(tmp_path, {'groups': 'tak-admins'}, plain)
    assert out['success'] and unit.read_text() == plain and not _Proc.calls
    assert store['mediamtx_admin_groups'] == 'tak-admins'        # kept for when Authentik sign-in starts


def test_route_remote_host_runs_the_sed_and_restart_as_root(tmp_path):
    seen = {}

    def run_root(cfg, cmd, timeout=0):
        seen['cmd'] = cmd
        return True, ''
    out, store, _ = _route(tmp_path, {'groups': 'tak-admins'}, None, remote=True, run_root=run_root)
    assert out['success']
    assert KEY in seen['cmd'] and 'systemctl restart mediamtx-webeditor' in seen['cmd']
    assert not _Proc.calls                                         # nothing local was touched


def test_route_says_so_when_the_remote_host_cannot_be_reached(tmp_path):
    out, store, _ = _route(tmp_path, {'groups': 'tak-admins'}, None, remote=True,
                           run_root=lambda cfg, cmd, timeout=0: (False, 'no route'))
    assert isinstance(out, tuple) and out[1] == 502 and 'Patch web editor' in out[0]['error']
    assert store['mediamtx_admin_groups'] == 'tak-admins'          # saved; Patch web editor applies it


# --- every path that writes the editor's unit carries the line -----------------------------

def test_every_unit_writing_path_sets_the_admin_groups():
    # deploy, local and remote: the unit text written with the first Authentik lines
    assert APP.count("f'{_mediamtx_admin_groups_unit_line(settings)}\\n'") == 2
    # Patch web editor: local unit text and the remote sed
    assert "_unit_text_with_env(_ut_new, _MEDIAMTX_ADMIN_GROUPS_KEY" in APP
    assert "+ _mediamtx_admin_groups_remote_sh(_tp_unit, settings) + _remote_switch_sh)" in APP    # ops #2214: + the python switch
    # remote converge plan and local console-start converge
    assert "_mediamtx_editor_admin_groups(settings))" in APP
    assert "_unit_text_with_env(txt, _MEDIAMTX_ADMIN_GROUPS_KEY" in APP


def test_the_save_route_needs_a_console_login():
    m = re.search(r"@app\.route\('/api/mediamtx/admin-groups'.*?\n(@login_required\n)?def mediamtx_admin_groups_save", APP, re.S)
    assert m and m.group(1), 'the admin groups route must be @login_required'


def test_the_page_has_the_field_and_it_is_escaped():
    assert 'id="mtx-admin-groups"' in TEMPLATE and 'value="{{ mediamtx_admin_groups }}"' in TEMPLATE
    assert '/api/mediamtx/admin-groups' in TEMPLATE
