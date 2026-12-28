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
"""ops #2868: the rollback preview names the modules whose web address stops.

Found in the 10.5.2 T&E (ops #2727): on a box with TAK UAS Log, a rollback to 10.5.1 worked, but the
10.5.1 console rebuilt the Caddyfile with no UAS Log sites, so both UAS Log addresses stopped serving
the app until Update Now. The preview listed NetBird, Authentik pool and Node-RED, not UAS Log.

The preview must name every installed module the older release does not know (its web address has no
entry in that release's SERVICE_DOMAIN_DEFAULTS), in plain words. The functions run for real, against
real git commits that hold an older and a newer app.py.
"""
import ast
import os
import pathlib
import re
import subprocess

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)

OLD_TABLE = """SERVICE_DOMAIN_DEFAULTS = {
    'infratak': 'infratak',
    'takserver': 'takserver',
    'netbird': 'netbird',
    'atlas': 'atlas',
    'meshrelay': 'meshrelay',
}

def _get_service_domain(settings, service_key):
    return ''
"""
NEW_TABLE = OLD_TABLE.replace("    'meshrelay': 'meshrelay',\n", "    'meshrelay': 'meshrelay',\n    'uaslog': 'uaslog',\n")


def _src(name):
    for node in TREE.body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return ast.get_source_segment(APP, node)
        if (isinstance(node, ast.Assign) and len(node.targets) == 1
                and getattr(node.targets[0], 'id', None) == name):
            return ast.get_source_segment(APP, node)
    raise AssertionError(f'{name} not found in app.py (ops #2868 not applied)')


def _ns(*names, **extra):
    g = {'re': re, 'os': os, 'subprocess': subprocess}
    g.update(extra)
    exec('\n\n'.join(_src(n) for n in names), g)
    return g


_CORE = ('_ROLLBACK_REF_RE', '_rollback_git', '_console_release_service_keys',
         '_rollback_unknown_module_hazard')


def _git(cwd, *args):
    r = subprocess.run(['git', '-c', 'user.name=t', '-c', 'user.email=t@example.com',
                        '-c', 'commit.gpgsign=false'] + list(args),
                       cwd=cwd, capture_output=True, text=True, check=True)
    return r.stdout.strip()


@pytest.fixture(scope='module')
def repo(tmp_path_factory):
    """A box's console checkout with two releases: `old` (like 10.5.1: no UAS Log) and `new`."""
    d = tmp_path_factory.mktemp('console')
    _git(d, 'init', '-q', '-b', 'old')
    (d / 'app.py').write_text('VERSION = "1"\n\n' + OLD_TABLE)
    _git(d, 'add', 'app.py')
    _git(d, 'commit', '-q', '-m', 'old release')
    _git(d, 'checkout', '-q', '-b', 'new')
    (d / 'app.py').write_text('VERSION = "2"\n\n' + NEW_TABLE)
    _git(d, 'commit', '-q', '-am', 'new release')
    _git(d, 'checkout', '-q', '-b', 'notable', 'old')
    (d / 'app.py').write_text('VERSION = "0"\n\ndef nothing():\n    pass\n')
    _git(d, 'commit', '-q', '-am', 'a release with no service table')
    _git(d, 'checkout', '-q', 'new')
    return d


UAS = [('uaslog', 'TAK UAS Log')]
LABEL = 'Version v10.5.1-alpha'


def test_the_older_release_service_keys_are_read_from_git(repo):
    f = _ns(*_CORE)['_console_release_service_keys']
    assert f(str(repo), 'old') == {'infratak', 'takserver', 'netbird', 'atlas', 'meshrelay'}
    assert 'uaslog' in f(str(repo), 'new')


def test_a_rollback_to_a_release_without_uas_log_names_uas_log(repo):
    msg = _ns(*_CORE)['_rollback_unknown_module_hazard'](str(repo), 'old', LABEL, UAS)
    assert 'TAK UAS Log' in msg and LABEL in msg
    assert 'web address' in msg and 'Update Now' in msg
    assert 'data stay' in msg                         # the operator learns nothing is lost


def test_every_unknown_module_is_named(repo):
    installed = UAS + [('netbird', 'NetBird'), ('wazuh_x', 'Wazuh X'), ('zeta', 'Zeta')]
    msg = _ns(*_CORE)['_rollback_unknown_module_hazard'](str(repo), 'old', LABEL, installed)
    assert 'TAK UAS Log, Wazuh X and Zeta' in msg and 'web addresses' in msg
    assert 'NetBird' not in msg                        # the older release knows NetBird


def test_nothing_is_said_when_the_older_release_knows_every_module(repo):
    f = _ns(*_CORE)['_rollback_unknown_module_hazard']
    assert f(str(repo), 'new', LABEL, UAS) == ''
    assert f(str(repo), 'old', LABEL, [('atlas', 'ATLAS'), ('meshrelay', 'MeshRelay')]) == ''


def test_nothing_is_said_when_no_module_is_installed(repo):
    assert _ns(*_CORE)['_rollback_unknown_module_hazard'](str(repo), 'old', LABEL, []) == ''


@pytest.mark.parametrize('ref', ['no-such-ref', 'notable', '--upload-pack=x', '', None])
def test_nothing_is_said_when_git_cannot_say(repo, ref):
    """No answer, no warning (a table that is missing or a ref git does not have)."""
    assert _ns(*_CORE)['_rollback_unknown_module_hazard'](str(repo), ref, LABEL, UAS) == ''


def test_a_table_that_never_closes_is_not_guessed(repo):
    d = repo
    _git(d, 'checkout', '-q', '-b', 'broken', 'old')
    (d / 'app.py').write_text("SERVICE_DOMAIN_DEFAULTS = {\n    'infratak': 'infratak',\n")
    _git(d, 'commit', '-q', '-am', 'table without a closing brace')
    try:
        assert _ns(*_CORE)['_rollback_unknown_module_hazard'](str(d), 'broken', LABEL, UAS) == ''
    finally:
        _git(d, 'checkout', '-q', 'new')


def test_the_box_check_uses_the_installed_modules_that_have_a_web_address():
    g = _ns(*_CORE, '_rollback_unknown_module_hazard_here',
            SERVICE_DOMAIN_DEFAULTS={'uaslog': 'uaslog', 'netbird': 'netbird', 'atlas': 'atlas'},
            detect_modules=lambda: {'uaslog': {'name': 'TAK UAS Log', 'installed': True},
                                    'netbird': {'name': 'NetBird', 'installed': False},
                                    'cloudtak': {'name': 'CloudTAK', 'installed': True}})
    seen = {}
    g['_console_release_service_keys'] = lambda d, r: seen.setdefault('keys', {'netbird', 'atlas'})
    msg = g['_rollback_unknown_module_hazard_here']('/x', 'old', LABEL)
    assert 'TAK UAS Log' in msg and 'NetBird' not in msg and 'CloudTAK' not in msg


def test_the_box_check_never_raises():
    def boom():
        raise RuntimeError('docker is down')
    g = _ns(*_CORE, '_rollback_unknown_module_hazard_here', SERVICE_DOMAIN_DEFAULTS={}, detect_modules=boom)
    assert g['_rollback_unknown_module_hazard_here']('/x', 'old', LABEL) == ''
    g2 = _ns(*_CORE, '_rollback_unknown_module_hazard_here')       # names missing altogether
    assert g2['_rollback_unknown_module_hazard_here']('/x', 'old', LABEL) == ''


def test_the_preview_route_carries_the_words(repo):
    """The preview answers with the new line in `hazards` and in `message`."""
    flask = pytest.importorskip('flask')
    app = flask.Flask('t')
    g = _ns('_ROLLBACK_REF_RE', '_ROLLBACK_SHA_RE', '_ROLLBACK_PIN_WATCH', '_rollback_git',
            '_console_release_const', '_rollback_pin_short', '_rollback_pin_changes',
            '_rollback_pin_message', *_CORE[2:],
            '_rollback_unknown_module_hazard_here', 'console_rollback_preview_api',
            app=app, login_required=lambda f: f, jsonify=flask.jsonify,
            __file__=str(repo / 'app.py'),
            load_settings=lambda: {'console_rollback': {'available': True, 'tag': 'old', 'label': LABEL,
                                                       'sha': ''}, 'update_channel': 'main'},
            SERVICE_DOMAIN_DEFAULTS={'uaslog': 'uaslog'},
            detect_modules=lambda: {'uaslog': {'name': 'TAK UAS Log', 'installed': True}},
            _rollback_redis_hazard_here=lambda *a: '', _rollback_print_hazard_here=lambda *a: '',
            _rollback_relay_slot_hazard_here=lambda *a: '')
    app.add_url_rule('/api/console/rollback/preview', view_func=g['console_rollback_preview_api'])
    out = app.test_client().get('/api/console/rollback/preview').get_json()
    assert out['ok'] and out['available']
    assert len(out['hazards']) == 1 and 'TAK UAS Log' in out['hazards'][0]
    assert out['hazards'][0] in out['message']


def test_the_preview_and_the_rollback_message_both_ask_for_it():
    assert '_rollback_unknown_module_hazard_here(console_dir, ref, label)) if h]' in APP        # the preview
    assert ("module_hazard = _rollback_unknown_module_hazard_here(console_dir, target, "
            "f'Version {label}')") in APP
    assert '[redis_hazard, print_hazard, relay_hazard, module_hazard])' in APP                 # after the rollback
