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
"""Authentik brute-force threshold: the server checks the value (ops #2364, PR 1138).

Authentik blocks a sign-in when the IP score is at or below the threshold, and a new IP
starts at 0. A threshold of 0 or more would block every sign-in, so POST
/api/authentik/reputation/config must refuse it before it calls Authentik.

The contract pinned here:
- a threshold of 0 or more, below -100, text, null, a float, a bool or a body that is not
  an object gets a 400 with a plain message, and nothing is sent to Authentik;
- -1, -5, -10 and -100 (and the same as text) still save, and a missing threshold is -5;
- disabling the policy goes through the same check;
- if the policy saves but Authentik refuses the lower-limit change, the answer says the
  threshold was saved.
"""

import ast
import json
import pathlib
import re

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
_TREE = ast.parse(APP)


def _src(funcs, assigns=()):
    parts, found = [], set()
    for node in _TREE.body:
        if isinstance(node, ast.FunctionDef) and node.name in funcs:
            fn = ast.get_source_segment(APP, node)
            # drop the Flask decorators: the test calls the function directly
            parts.append('\n'.join(l for l in fn.splitlines() if not l.startswith('@')))
            found.add(node.name)
        elif (isinstance(node, ast.Assign) and len(node.targets) == 1
              and getattr(node.targets[0], 'id', None) in assigns):
            parts.append(ast.get_source_segment(APP, node))
            found.add(node.targets[0].id)
    missing = (set(funcs) | set(assigns)) - found
    assert not missing, 'not in app.py: %s' % sorted(missing)
    return '\n\n'.join(parts)


class _Resp:
    def __init__(self, body):
        self._b = body

    def read(self):
        return json.dumps(self._b).encode()


class _Env:
    """Stubs for everything the route reaches outside itself."""

    def __init__(self, body, policy_threshold=-5, lower_limit=-5, settings_patch_fails=False):
        self.body = body
        self.calls = []            # (method, url, payload) sent to Authentik
        self.policy_threshold = policy_threshold
        self.lower_limit = lower_limit
        self.settings_patch_fails = settings_patch_fails
        self.saved = []

    def build(self):
        env = self

        class _Req:
            def get_json(self, force=False, silent=False):
                if isinstance(env.body, Exception):
                    if silent:
                        return None
                    raise env.body
                return env.body

        class _Request:
            def __init__(self, url, data=None, headers=None, method=None):
                self.url, self.data, self.method = url, data, method or 'GET'

        def urlopen(r, timeout=0):
            payload = json.loads(r.data) if r.data else None
            env.calls.append((r.method, r.url, payload))
            if r.method == 'GET' and '/policies/reputation/' in r.url:
                return _Resp({'results': [{'name': 'infratak-brute-force', 'pk': 'PK1',
                                           'threshold': env.policy_threshold,
                                           'check_ip': False, 'check_username': True}]})
            if r.method == 'GET' and r.url.endswith('/admin/settings/'):
                return _Resp({'reputation_lower_limit': env.lower_limit})
            if r.method == 'PATCH' and '/policies/reputation/' in r.url:
                # Real Authentik (seen on test12, ops #2364): a PATCH body that lacks both
                # flags is refused, because it checks the body and not the stored policy.
                if not (payload.get('check_ip') or payload.get('check_username')):
                    raise OSError('HTTP Error 400: Bad Request')
            if r.method == 'PATCH' and r.url.endswith('/admin/settings/') and env.settings_patch_fails:
                raise OSError('HTTP Error 500')
            return _Resp({})

        ns = {
            're': re, 'json': json,
            'request': _Req(),
            'jsonify': lambda d: d,
            'load_settings': lambda: {},
            'save_settings': lambda s: env.saved.append(s),
            '_get_authentik_env_value': lambda s, k: 'tok',
            '_get_authentik_api_url': lambda s: 'http://ak',
            '_authentik_setup_reputation_policy': lambda log: True,
        }
        # The route does `import urllib.request as _req`: swap the two names it uses on the
        # real module for the duration of the call, and put them back in restore().
        import urllib.request as _real
        self._saved = (_real.Request, _real.urlopen)
        _real.Request, _real.urlopen = _Request, urlopen
        code = _src({'_authentik_reputation_parse_threshold', '_authentik_reputation_lower_limit',
                     'authentik_reputation_config_api'},
                    assigns={'_AK_REP_THRESHOLD_MIN', '_AK_REP_THRESHOLD_MAX'})
        exec(compile(code, 'app.py', 'exec'), ns)
        return ns

    def restore(self):
        import urllib.request as _real
        _real.Request, _real.urlopen = self._saved

    def call(self):
        ns = self.build()
        try:
            out = ns['authentik_reputation_config_api']()
        finally:
            self.restore()
        if isinstance(out, tuple):
            return out[0], out[1]
        return out, 200


BAD = [0, 1, 5, 100, -101, -1000, '0', '5', '-101', 'abc', '', None, 3.5, -5.5, True, False,
       [], {}, '-5; drop', '--5', '1e2', ' ']


@pytest.mark.parametrize('bad', BAD, ids=[repr(b) for b in BAD])
def test_bad_threshold_is_refused_and_nothing_reaches_authentik(bad):
    env = _Env({'enabled': True, 'threshold': bad})
    out, code = env.call()
    assert code == 400, out
    assert out['ok'] is False
    assert out['error'] and 'Traceback' not in out['error']
    assert env.calls == [], 'Authentik was called for a refused threshold'
    assert env.saved == [], 'settings were saved for a refused threshold'


@pytest.mark.parametrize('bad', [0, 5, '0'])
def test_zero_or_more_message_says_why(bad):
    out, code = _Env({'enabled': True, 'threshold': bad}).call()
    assert code == 400
    assert 'block every sign-in' in out['error']


@pytest.mark.parametrize('body', [[], [1], 'x', 7])
def test_body_that_is_not_an_object_is_400(body):
    out, code = _Env(body).call()
    assert code == 400 and out['ok'] is False


def test_unreadable_body_is_not_500():
    out, code = _Env(ValueError('bad json')).call()
    # no body at all means defaults (-5), as before; it must never be a 500
    assert code != 500


@pytest.mark.parametrize('good', [-1, -5, -10, -100, '-1', '-10', ' -7 '])
def test_good_threshold_saves(good):
    env = _Env({'enabled': True, 'threshold': good}, policy_threshold=-5, lower_limit=-5)
    out, code = env.call()
    assert code == 200 and out['ok'] is True, out
    want = int(str(good).strip())
    assert out['threshold'] == want
    patches = [c for c in env.calls if c[0] == 'PATCH' and '/policies/reputation/' in c[1]]
    if want != -5:
        assert patches and patches[0][2] == {'threshold': want, 'check_ip': False,
                                             'check_username': True}


def test_missing_threshold_defaults_to_minus_5():
    out, code = _Env({'enabled': True}).call()
    assert code == 200 and out['threshold'] == -5


def test_lower_limit_is_lowered_never_raised():
    env = _Env({'enabled': True, 'threshold': -10}, lower_limit=-5)
    out, code = env.call()
    assert code == 200 and out['lower_limit_changed'] is True and out['lower_limit'] == -10
    env = _Env({'enabled': True, 'threshold': -3}, policy_threshold=-5, lower_limit=-20)
    out, code = env.call()
    assert code == 200 and out['lower_limit_changed'] is False
    assert not [c for c in env.calls if c[0] == 'PATCH' and c[1].endswith('/admin/settings/')]


def test_disable_goes_through_the_same_check():
    out, code = _Env({'enabled': False, 'threshold': 0}).call()
    assert code == 400
    out, code = _Env({'enabled': False, 'threshold': -10}).call()
    assert code == 200 and out['enabled'] is False


def test_limit_change_failure_says_the_threshold_was_saved():
    env = _Env({'enabled': True, 'threshold': -10}, lower_limit=-5, settings_patch_fails=True)
    out, code = env.call()
    assert code != 200 and out['ok'] is False
    assert out['threshold_saved'] is True
    assert 'was saved' in out['error'] and '-10' in out['error']
    # the policy PATCH did go out before the limit PATCH failed
    assert any(c[0] == 'PATCH' and '/policies/reputation/' in c[1] and c[2] == {'threshold': -10, 'check_ip': False, 'check_username': True}
               for c in env.calls)


def test_page_limits_match_the_server_limits():
    html = (REPO / 'templates' / 'authentik.html').read_text(encoding='utf-8')
    m = re.search(r'id="rep-threshold"[^>]*min="(-?\d+)"[^>]*max="(-?\d+)"', html)
    assert m, 'threshold field not found'
    ns = {}
    exec(_src(set(), assigns={'_AK_REP_THRESHOLD_MIN', '_AK_REP_THRESHOLD_MAX'}), ns)
    assert (int(m.group(1)), int(m.group(2))) == (ns['_AK_REP_THRESHOLD_MIN'], ns['_AK_REP_THRESHOLD_MAX'])


def test_policy_patch_carries_the_flags_authentik_wants():
    """Proof for the live finding: a threshold-only PATCH is a 400 on a real Authentik."""
    env = _Env({'enabled': True, 'threshold': -10}, policy_threshold=-5, lower_limit=-5)
    out, code = env.call()
    assert code == 200 and out['ok'] is True, out
    patch = [c for c in env.calls if c[0] == 'PATCH' and '/policies/reputation/' in c[1]][0][2]
    assert patch['threshold'] == -10
    assert patch['check_ip'] is False and patch['check_username'] is True


def test_long_run_of_spaces_is_refused_fast_and_error_text_stays_out():
    """CodeQL py/polynomial-redos and py/stack-trace-exposure on PR 1166."""
    import time
    t = time.time()
    out, code = _Env({'enabled': True, 'threshold': ' ' * 200000 + 'x'}).call()
    assert code == 400 and time.time() - t < 2
    env = _Env({'enabled': True, 'threshold': -10}, lower_limit=-5, settings_patch_fails=True)
    out, code = env.call()
    assert 'HTTP Error' not in out['error'] and out['threshold_saved'] is True
