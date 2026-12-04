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
"""CloudTAK can be built from the operator's own fork and branch (GH #739, ops #1273).

Default: the newest upstream release tag, exactly as before. With `cloudtak_source` set (a public
github.com address + a branch), Deploy and Update take that branch's newest commit.

The pure helpers (modules/cloudtak_source.py) are tested directly. app.py cannot be imported in a
test, so the functions that matter are cut out of it, run with stand-ins, and the places that must
use the setting are read from its source.
"""

import ast
import pathlib
import shlex
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from modules import cloudtak_source as cts  # noqa: E402

APP = (ROOT / 'app.py').read_text()
TREE = ast.parse(APP)
FORK = {'url': 'https://github.com/dfndr13/CloudTAK', 'branch': 'feature/fork-1'}


def _func(name):
    for n in ast.walk(TREE):
        if isinstance(n, ast.FunctionDef) and n.name == name:
            return n
    raise AssertionError(f'{name} not in app.py')


def _src(name):
    return ast.get_source_segment(APP, _func(name))


def _const(name):
    for n in TREE.body:
        if isinstance(n, ast.Assign) and any(getattr(t, 'id', None) == name for t in n.targets):
            return ast.get_source_segment(APP, n)
    raise AssertionError(name)


# ── validation ───────────────────────────────────────────────────────────────

@pytest.mark.parametrize('url,branch', [
    ('https://github.com/dfndr13/CloudTAK', 'main'),
    ('https://github.com/dfndr13/CloudTAK.git', 'feature/fork-1'),
    ('https://github.com/a-b/Cloud.TAK_x', 'v14.0.0-fix'),
])
def test_good_addresses_are_accepted_and_made_canonical(url, branch):
    ok, v = cts.validate(url, branch)
    assert ok and v['url'].startswith('https://github.com/') and v['url'].endswith('.git') and v['branch'] == branch


@pytest.mark.parametrize('url,branch', [
    ('http://github.com/a/b', 'main'),                    # not https
    ('https://evil.com/a/b', 'main'),                     # not github.com
    ('https://github.com.evil.com/a/b', 'main'),
    ('https://user:pw@github.com/a/b', 'main'),           # credentials
    ('https://github.com/a/b;touch /tmp/x', 'main'),      # shell
    ('https://github.com/a/b$(id)', 'main'),
    ('https://github.com/a/b?x=1', 'main'),
    ('https://github.com/a/b/c', 'main'),
    ('https://github.com/a/..', 'main'),
    ('https://github.com/a/b', ''),                       # no branch
    ('https://github.com/a/b', '-x'),                     # an option
    ('https://github.com/a/b', 'a b'),
    ('https://github.com/a/b', 'a..b'),
    ('https://github.com/a/b', '$(id)'),
    ('https://github.com/a/b', 'x;y'),
    ('https://github.com/a/b', 'x.lock'),
    ('https://github.com/a/b', 'a/'),
    ('https://github.com/a/b', 'a@{1}'),
    ('', 'main'),
])
def test_bad_addresses_and_branches_are_refused(url, branch):
    ok, why = cts.validate(url, branch)
    assert not ok and isinstance(why, str) and why


# ── resolve: the default is untouched ────────────────────────────────────────

def test_no_setting_means_upstream_and_nothing_else():
    r = cts.resolve({})
    assert r['custom'] is False and r['url'] == cts.UPSTREAM_URL
    assert cts.resolve(None)['custom'] is False
    assert cts.origin_restore_prefix(r) == ''     # a default box never gets an extra git command


def test_a_saved_fork_resolves_and_a_hand_edited_bad_value_is_not_used():
    assert cts.resolve({'cloudtak_source': FORK})['custom'] is True
    bad = cts.resolve({'cloudtak_source': {'url': 'https://github.com/a/b;rm -rf /', 'branch': 'main'}})
    assert bad['custom'] is False and bad['invalid']
    assert cts.resolve({'cloudtak_source': 'junk'})['custom'] is False


def test_going_back_to_upstream_puts_origin_back_only_after_a_fork_was_applied():
    assert cts.origin_restore_prefix(cts.resolve({'cloudtak_source_applied': True})) == (
        'git remote set-url origin https://github.com/dfpc-coe/CloudTAK.git && ')
    assert cts.origin_restore_prefix(cts.resolve({})) == ''
    assert cts.origin_restore_prefix(cts.resolve({'cloudtak_source': FORK, 'cloudtak_source_applied': True})) == ''


# ── the commands ─────────────────────────────────────────────────────────────

def test_switch_command_repoints_origin_fetches_the_branch_and_checks_out_the_commit():
    src = cts.resolve({'cloudtak_source': FORK})
    cmd = cts.switch_cmd(src, '/home/takwerx/CloudTAK')
    assert 'remote set-url origin https://github.com/dfndr13/CloudTAK.git' in cmd
    assert 'fetch --depth 1 origin refs/heads/feature/fork-1' in cmd
    assert 'checkout -f FETCH_HEAD' in cmd
    assert 'GIT_TERMINAL_PROMPT=0' in cmd                       # a private repo fails, it never asks for a password
    assert ' tag ' not in cmd                                   # no release tag anywhere
    shlex.split(cmd.replace('&&', ';'))                         # quotes balance


def test_clone_command_takes_the_branch():
    cmd = cts.clone_cmd(cts.resolve({'cloudtak_source': FORK}), '/home/takwerx/CloudTAK')
    assert '--branch feature/fork-1' in cmd and 'https://github.com/dfndr13/CloudTAK.git' in cmd


def test_tip_sha_reads_the_branch_head_and_answers_none_when_it_cannot():
    sha = 'a' * 40

    class R:
        def __init__(self, out, rc=0):
            self.stdout, self.returncode = out, rc

    assert cts.tip_sha('u', 'b', run=lambda *a, **k: R(f'{sha}\trefs/heads/b\n')) == sha
    assert cts.tip_sha('u', 'b', run=lambda *a, **k: R(f'{sha}\trefs/heads/other\n')) is None
    assert cts.tip_sha('u', 'b', run=lambda *a, **k: R('', 128)) is None
    assert cts.tip_sha('u', 'b', run=lambda *a, **k: R('')) is None

    def boom(*a, **k):
        raise subprocess.TimeoutExpired('git', 1)
    assert cts.tip_sha('u', 'b', run=boom) is None


# ── app.py: the remote repo-prep shell ───────────────────────────────────────

def _remote_sh():
    ns = {'shlex': shlex}
    code = '\n'.join([_const('_CT_REMOTE_HAS_DATA_SH'), _const('CLOUDTAK_CUSTOM_COMPOSE'), _src('_cloudtak_remote_reclone_sh')])
    exec(compile(code, 'app.py', 'exec'), ns)
    return ns['_cloudtak_remote_reclone_sh']


def test_remote_default_command_is_unchanged_without_a_fork():
    f = _remote_sh()
    with_none = f('v13.127.0')
    assert f('v13.127.0', cts.resolve({})) == with_none
    assert 'git fetch --depth 1 origin tag v13.127.0' in with_none
    assert 'set-url' not in with_none and 'refs/heads' not in with_none


def test_remote_command_uses_the_fork_branch_for_all_three_cases():
    f = _remote_sh()
    sh = f(None, cts.resolve({'cloudtak_source': FORK}))
    assert sh.count('https://github.com/dfndr13/CloudTAK.git') >= 3          # in place, repair, re-clone
    assert 'refs/heads/feature/fork-1' in sh and '--branch feature/fork-1' in sh
    assert 'github.com/dfpc-coe' not in sh and ' tag ' not in sh
    assert '.docker-garage' in sh and 'docker-compose.custom.yml' in sh      # data and the operator's compose file still kept
    assert 'rm -rf ~/CloudTAK &&' in sh and 'rm -rf .git' in sh


def test_remote_command_puts_origin_back_when_a_fork_was_applied_before():
    f = _remote_sh()
    sh = f('v13.127.0', cts.resolve({'cloudtak_source_applied': True}))
    assert 'git remote set-url origin https://github.com/dfpc-coe/CloudTAK.git && git fetch --depth 1 origin tag v13.127.0' in sh


def test_local_switch_runs_three_argument_lists_with_no_shell_and_stops_at_the_first_failure():
    src = cts.resolve({'cloudtak_source': FORK})
    calls = []

    class R:
        def __init__(self, rc):
            self.returncode, self.stdout, self.stderr = rc, '', ''

    def fake(argv, **kw):
        calls.append((argv, kw))
        return R(0)

    r = cts.run_switch(src, '/home/takwerx/CloudTAK', run=fake)
    assert r.returncode == 0 and len(calls) == 3
    for argv, kw in calls:
        assert isinstance(argv, list) and not kw.get('shell')              # never parsed by a shell
        assert kw['cwd'] == '/home/takwerx/CloudTAK' and kw['env']['GIT_TERMINAL_PROMPT'] == '0'
    assert calls[0][0][-4:] == ['remote', 'set-url', 'origin', 'https://github.com/dfndr13/CloudTAK.git']
    assert calls[1][0][-5:] == ['fetch', '--depth', '1', 'origin', 'refs/heads/feature/fork-1']
    assert calls[2][0][-3:] == ['checkout', '-f', 'FETCH_HEAD']
    # the fetch fails (wrong branch name): the checkout never runs and the caller sees the failure
    seen = []

    def failing(argv, **kw):
        seen.append(argv)
        return R(1 if 'fetch' in argv else 0)

    assert cts.run_switch(src, '/x', run=failing).returncode == 1
    assert len(seen) == 2


def test_local_clone_is_an_argument_list_with_the_branch_and_no_shell():
    src = cts.resolve({'cloudtak_source': FORK})
    got = {}
    cts.run_clone(src, '/home/takwerx/CloudTAK', run=lambda argv, **kw: got.update(argv=argv, kw=kw))
    assert got['argv'] == ['git', 'clone', '--depth', '1', '--branch', 'feature/fork-1',
                           'https://github.com/dfndr13/CloudTAK.git', '/home/takwerx/CloudTAK']
    assert not got['kw'].get('shell') and got['kw']['env']['GIT_TERMINAL_PROMPT'] == '0'


def test_deploy_and_update_run_the_fork_git_steps_without_a_shell():
    for fn in ('run_cloudtak_deploy', 'run_cloudtak_update'):
        s = _src(fn)
        assert '_cts.run_switch(_src' in s or '_cts.run_clone(_src' in s
        assert "subprocess.run(f'cd {shlex.quote(cloudtak_dir)} && ' + _cts.switch_cmd" not in s


# ── app.py: Deploy and Update use the setting ────────────────────────────────

@pytest.mark.parametrize('fn', ['run_cloudtak_deploy', 'run_cloudtak_update'])
def test_deploy_and_update_resolve_the_source_and_never_look_up_a_release_for_a_fork(fn):
    s = _src(fn)
    assert '_src = _cts.resolve(settings)' in s
    assert "if _src['custom']" in s or "_src['custom']" in s
    assert '_cts.run_switch(_src' in s or '_cts.switch_cmd(_src' in s   # local: no shell; remote: over SSH
    assert '_cloudtak_note_source_applied(_src' in s


def test_update_skips_the_downgrade_guard_and_the_minio_hop_for_a_fork_and_refuses_a_minio_box():
    s = _src('run_cloudtak_update')
    assert "if not _src['custom'] and _have and _want and _want < _have" in s
    assert "if _store_now and _src['custom']:" in s
    # the refusal comes before the hop decision
    assert s.index("if _store_now and _src['custom']:") < s.index('if _store_now and _cloudtak_needs_minio_hop(release_tag)')


def test_update_reads_the_branch_before_it_changes_anything():
    s = _src('run_cloudtak_update')
    a, b = s.index('_cts.tip_sha('), s.index('_cts.switch_cmd(')
    assert a < b
    assert "Could not read branch" in s


def test_deploy_refuses_a_minio_box_and_an_unreadable_branch_before_any_change():
    s = _src('run_cloudtak_deploy')
    assert s.count("A fork cannot move it into Garage") == 2                  # local and remote
    assert "_fork_sha = _cts.tip_sha(" in s


def test_deploy_and_update_default_path_commands_are_still_the_tag_commands():
    for fn in ('run_cloudtak_deploy', 'run_cloudtak_update'):
        s = _src(fn)
        assert 'fetch --depth 1 origin tag {release_tag}' in s and 'checkout -f {release_tag}' in s


def test_the_marker_is_saved_only_when_it_changes_and_kept_in_the_callers_dict():
    saved = []
    store = {}
    ns = {'_cts': cts, 'load_settings': lambda: dict(store), 'save_settings': lambda d: (saved.append(dict(d)), store.clear(), store.update(d)),
          'print': lambda *a, **k: None}
    exec(compile(_src('_cloudtak_note_source_applied'), 'app.py', 'exec'), ns)
    note = ns['_cloudtak_note_source_applied']
    held = {}
    note({'custom': False}, held)                       # a default box: nothing to say, nothing saved
    assert saved == [] and held == {}
    note({'custom': True}, held)
    assert store == {'cloudtak_source_applied': True} and held == {'cloudtak_source_applied': True}
    n = len(saved)
    note({'custom': True}, held)                        # already recorded: no second save
    assert len(saved) == n
    note({'custom': False}, held)                       # back on upstream: forgotten, in the caller's dict too
    assert store == {} and held == {}


# ── the card, the update mail, the routes ────────────────────────────────────

def test_fork_tip_lookup_is_cached_and_survives_a_failed_answer():
    calls = []
    answers = iter(['b' * 40, None, None])
    ns = {'_cts': type('X', (), {'tip_sha': staticmethod(lambda u, b, timeout=8: (calls.append(1), next(answers))[1])}),
          'time': type('T', (), {'time': staticmethod(lambda: ns['now'])}), 'now': 1000.0,
          '_cloudtak_fork_tip_cache': {}, '_CLOUDTAK_FORK_TIP_TTL': 600}
    exec(compile(_src('_cloudtak_fork_tip_cached'), 'app.py', 'exec'), ns)
    f = ns['_cloudtak_fork_tip_cached']
    assert f('u', 'b') == 'b' * 40 and len(calls) == 1
    ns['now'] = 1100.0
    assert f('u', 'b') == 'b' * 40 and len(calls) == 1          # cached
    ns['now'] = 1700.0
    assert f('u', 'b') == 'b' * 40 and len(calls) == 2          # asked again, GitHub failed: the last good commit stays


def test_version_card_for_a_fork_has_no_release_lookup():
    s = _src('_get_cloudtak_version_info')
    i = s.index("_srcv['custom']")
    block = s[i:s.index('# v10.1.17: version gate removed')]
    assert '_get_cloudtak_latest_release_tag' not in block
    assert "out['update_available'] = bool(_tip and _head and _tip != _head)" in block
    assert 'return out' in block


def test_update_pending_mail_skips_a_fork():
    s = _src('_collect_pending_updates')
    assert "(info.get('source') or {}).get('custom')" in s


def test_release_notes_link_is_not_built_for_a_fork():
    s = _src('_module_release_notes_url')
    assert s.index("key == 'cloudtak' and (info.get('source') or {}).get('custom')") < s.index("if key in ('cloudtak', 'authentik', 'webodm')")


@pytest.mark.parametrize('fn', ['cloudtak_source_get_api', 'cloudtak_source_set_api'])
def test_source_routes_need_a_login(fn):
    names = {getattr(d, 'id', None) for d in _func(fn).decorator_list}
    assert 'login_required' in names


def test_save_route_checks_the_branch_exists_and_refuses_while_a_job_runs():
    s = _src('cloudtak_source_set_api')
    assert "cloudtak_deploy_status.get('running')" in s and '409' in s
    assert '_cts.validate(' in s and '_cts.tip_sha(' in s
    assert s.index('_cts.validate(') < s.index('_cts.tip_sha(') < s.rindex('save_settings(settings)')   # the save after the checks


def test_the_page_card_and_script_are_wired():
    page = (ROOT / 'templates' / 'cloudtak.html').read_text()
    assert page.count("{% include '_cloudtak_source_card.html' %}") == 2        # installed and not installed
    card = (ROOT / 'templates' / '_cloudtak_source_card.html').read_text()
    for needle in ('ct-src-url', 'ct-src-branch', '/api/cloudtak/source', 'ct-src-save', 'ct-src-reset', 'MinIO'):
        assert needle in card
    assert 'onclick=' not in card                       # handlers are attached in the script, not built into attributes
    assert 'cloudtak_source=_cts.resolve(settings)' in _src('cloudtak_page')
