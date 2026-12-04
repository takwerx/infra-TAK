# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""MeshRelay page: Vetted next to Available, and a deliberate way to install Available (ops #1739).

Same idea as TAK Portal (ops #1065). Vetted is the pin in modules/meshrelay.py: the newest version
takwerx tested, the only one Deploy, Update, the badge and Guard Dog use. Available is Ryan's newest
GitHub release, shown as "not tested yet". An admin can install it by hand.

Each risk has a test that fails without the matching code:
  * page data: testing / none / unknown (offline, odd redirect, other repo);
  * only the page and the install route ever ask GitHub for the newest release;
  * the badge and Guard Dog compare with Vetted only, and never tell a newer box to go back;
  * the not-vetted install: password, the one newest tag, newer than Vetted, a real SHA-256 check from
    two agreeing published sources, a release with no ARM64 file, GitHub busy, audit line;
  * Update and Deploy never move a box that is newer than Vetted back to it;
  * TAK Portal's refusal words are unchanged.
"""
import ast
import hashlib
import io
import json
import pathlib
import sys
import types
import urllib.error

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'tests'))

from test_meshrelay_ops973 import GOOD_BIN, M, _run_deploy, _views, box  # noqa: E402,F401

from modules import takportal_verified as _tpv  # noqa: E402

APP = (ROOT / 'app.py').read_text(encoding='utf-8')
MR_SRC = (ROOT / 'modules' / 'meshrelay.py').read_text(encoding='utf-8')
TPL = (ROOT / 'templates' / 'meshrelay.html').read_text(encoding='utf-8')

VETTED = 'v4.6.0'          # what the shared `box` fixture pins
SHA = lambda b: hashlib.sha256(b).hexdigest()  # noqa: E731


@pytest.fixture(autouse=True)
def _fresh_cache():
    cache = getattr(M, '_available_cache', {})
    cache.update({'tag': None, 'ts': 0})
    yield
    cache.update({'tag': None, 'ts': 0})


class _Resp:
    def __init__(self, url):
        self._url = url

    def geturl(self):
        return self._url

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _redirect_to(tag, repo=None):
    url = f'https://github.com/{repo or M.REPO}/releases/tag/{tag}'
    calls = []

    def opener(req, timeout=None):
        calls.append((req.full_url, req.get_method(), timeout))
        return _Resp(url)
    opener.calls = calls
    return opener


def _offline(req, timeout=None):
    raise urllib.error.URLError('no route to host')


# ------------------------------------------------------------------ Available: the redirect

def test_available_is_the_tag_github_redirects_latest_to(box):
    op = _redirect_to('v4.15.0')
    assert M.available_release(opener=op) == 'v4.15.0'
    url, method, timeout = op.calls[0]
    # the web address, a HEAD, never the 60-an-hour API
    assert url == f'https://github.com/{M.REPO}/releases/latest' and method == 'HEAD'
    assert 'api.github.com' not in url and timeout == M.AVAILABLE_TIMEOUT


@pytest.mark.parametrize('final', [
    'https://github.com/other/repo/releases/tag/v9.9.9',                       # a moved or renamed repo
    'https://evil.example/RyanR3/MeshRelayServer/releases/tag/v9.9.9',
    'https://github.com/RyanR3/MeshRelayServer/releases',                      # no tag
    'https://github.com/RyanR3/MeshRelayServer/releases/tag/main',             # not a release tag
    'https://github.com/RyanR3/MeshRelayServer/releases/tag/v4.15.0%3Bid',
])
def test_an_odd_redirect_is_never_available(box, final):
    op = lambda req, timeout=None: _Resp(final)  # noqa: E731
    assert M.available_release(opener=op) is None


def test_an_offline_box_gets_no_available_and_no_error(box):
    assert M.available_release(opener=_offline) is None
    info = M.channel_info('v4.6.0', available=M.available_release(opener=_offline))
    assert info['state'] == 'unknown' and info['newer'] is False and info['available_tag'] == ''
    assert info['vetted_tag'] == VETTED          # Vetted is still known offline


def test_an_offline_box_waits_one_interval_not_one_timeout_per_page(box):
    calls = []

    def op(req, timeout=None):
        calls.append(1)
        raise urllib.error.URLError('down')
    for _ in range(5):
        M.available_release(opener=op)
    assert len(calls) == 1


def test_a_stale_answer_is_served_while_github_is_down_but_a_fresh_ask_never_uses_it(box):
    assert M.available_release(opener=_redirect_to('v4.15.0')) == 'v4.15.0'
    M._available_cache['ts'] = 1                  # old: the next ask goes out
    assert M.available_release(opener=_offline) == 'v4.15.0'
    assert M.available_release(fresh=True, opener=_offline) is None   # the install never trusts a stale tag


def test_a_rate_limited_github_is_not_an_error(box):
    def op(req, timeout=None):
        raise urllib.error.HTTPError(req.full_url, 429, 'Too Many Requests', {}, io.BytesIO(b''))
    assert M.available_release(opener=op) is None


# ------------------------------------------------------------------ page data

@pytest.mark.parametrize('installed,avail,state,newer', [
    ('v4.6.0', 'v4.15.0', 'testing', True),       # Ryan is ahead: "not tested yet"
    ('v4.6.0', 'v4.6.0', 'none', False),          # equal: nothing to say
    ('v4.6.0', 'v4.5.9', 'none', False),          # older: nothing to say
    ('v4.6.0', '', 'unknown', False),             # GitHub unreadable
])
def test_channel_state(box, installed, avail, state, newer):
    info = M.channel_info(installed, available=avail)
    assert (info['state'], info['newer']) == (state, newer)
    assert info['vetted_tag'] == VETTED and info['available_tag'] == avail


def test_a_box_newer_than_vetted_is_flagged(box):
    assert M.channel_info('v4.15.0', available='v4.15.0')['on_unvetted'] is True
    assert M.channel_info('v4.6.0', available='v4.15.0')['on_unvetted'] is False
    assert M.channel_info('', available='v4.15.0')['on_unvetted'] is False


def test_nothing_but_the_page_and_the_install_route_asks_github_for_the_newest_release():
    callers = set()

    class V(ast.NodeVisitor):
        stack = []

        def visit_FunctionDef(self, fn):
            self.stack.append(fn.name)
            self.generic_visit(fn)
            self.stack.pop()

        def visit_Call(self, n):
            if getattr(n.func, 'id', '') == 'available_release':
                callers.add(self.stack[-1])
            self.generic_visit(n)
    V().visit(ast.parse(MR_SRC))
    # channel_info is the page's reader; install_unvetted_view re-reads it fresh
    assert callers == {'channel_info', 'install_unvetted_view'}, callers
    # and in app.py only the page route reads the channel; no badge, sweep or Guard Dog code does
    app_tree = ast.parse(APP)
    users = {fn.name for fn in ast.walk(app_tree) if isinstance(fn, ast.FunctionDef)
             and any(isinstance(n, ast.Attribute) and n.attr in ('channel_info', 'available_release')
                     for n in ast.walk(fn))}
    assert users == {'meshrelay_page'}, users


# ------------------------------------------------------------------ the badge and Guard Dog use Vetted only

def test_version_info_ignores_available_and_names_vetted(box, monkeypatch):
    monkeypatch.setattr(M, 'available_release', lambda **k: pytest.fail('the badge must never ask GitHub'))
    box.settings['meshrelay'] = {'tag': 'v4.5.0'}
    assert M.get_version_info(box.ctx()) == {'version': 'v4.5.0', 'latest': VETTED, 'update_available': True}
    box.settings['meshrelay'] = {'tag': VETTED}
    assert M.get_version_info(box.ctx())['update_available'] is False     # Ryan may be ahead: still quiet


@pytest.mark.parametrize('have', ['v4.15.0', 'v4.6.1', 'v5.0.0'])
def test_a_box_newer_than_vetted_is_never_told_to_update_back(box, have):
    box.settings['meshrelay'] = {'tag': have}
    info = M.get_version_info(box.ctx())
    assert info['update_available'] is False and info['latest'] == VETTED


def test_an_unreadable_installed_tag_keeps_the_old_behaviour(box):
    box.settings['meshrelay'] = {'tag': 'v4.5.0-rc1'}      # not a plain release tag: cannot compare
    assert M.get_version_info(box.ctx())['update_available'] is True
    box.settings.pop('meshrelay')
    assert M.get_version_info(box.ctx())['update_available'] is False


# ------------------------------------------------------------------ Update and Deploy never go back

def test_update_refuses_to_move_a_newer_box_back_and_touches_nothing(box):
    box.settings['meshrelay'] = {'tag': 'v4.15.0'}
    res = M.update(box.ctx(), plog=box.logs.append)
    assert res['success'] is False and 'newer than v4.6.0' in res['error'] and 'Nothing was changed' in res['error']
    assert box.cmds() == [] and box.settings['meshrelay']['tag'] == 'v4.15.0' and box.audits == []


def test_deploy_over_a_newer_box_refuses_before_any_command(box):
    box.settings['meshrelay'] = {'tag': 'v4.15.0'}
    job = _run_deploy(box)
    assert job['error'] is True and not job.get('complete')
    assert box.cmds() == [] and not [e for e in box.events if e[0] == 'WRITE']
    assert box.settings['meshrelay']['tag'] == 'v4.15.0'


def test_deploy_and_update_still_work_for_a_box_on_or_behind_vetted(box, monkeypatch):
    monkeypatch.setattr(M, '_have_backup', lambda: True)
    monkeypatch.setattr(M, '_have_web_backup', lambda: True)
    box.files[M.CONFIG_PATH] = M.seed_config_text()
    box.settings['meshrelay'] = {'tag': 'v4.5.0'}
    assert M.update(box.ctx(), plog=box.logs.append)['success'] is True
    assert box.settings['meshrelay']['tag'] == VETTED
    assert _run_deploy(box)['complete'] is True


# ------------------------------------------------------------------ release_from_github (the SHA-256 check)

BIN = 'ptt-server-linux'
BIN_ARM = 'ptt-server-linux-arm64'
WEB = 'web.tar.gz'
H_BIN, H_ARM, H_WEB = SHA(b'bin'), SHA(b'arm'), SHA(b'web')


def _gh_release(tag='v4.15.0', *, skip=(), digests=None, **extra):
    base = {BIN: H_BIN, BIN_ARM: H_ARM, WEB: H_WEB}
    base.update(digests or {})
    assets = [{'name': n, 'url': f'https://api.github.com/repos/{M.REPO}/releases/assets/{n}',
               'digest': ('sha256:' + h) if h else None}
              for n, h in base.items() if n not in skip]
    assets.append({'name': 'SHA256SUMS', 'url': f'https://api.github.com/repos/{M.REPO}/releases/assets/SHA256SUMS',
                   'digest': 'sha256:' + SHA(b's')})
    if 'SHA256SUMS' in skip:
        assets.pop()
    rel = {'tag_name': tag, 'draft': False, 'prerelease': False, 'assets': assets}
    rel.update(extra)
    return rel


def _sums(**over):
    d = {BIN: H_BIN, BIN_ARM: H_ARM, WEB: H_WEB}
    d.update(over)
    return ''.join(f'{h}  {n}\n' for n, h in d.items() if h)


def _get(rel, sums, arch='amd64', tag='v4.15.0'):
    return M.release_from_github(tag, arch, 'tok', fetch_json=lambda t, tok: rel,
                                 fetch_text=lambda url, tok: sums)


def test_the_release_takes_its_sha256_values_from_two_sources_that_agree(box):
    rel, why = _get(_gh_release(), _sums())
    assert why == '' and rel == {'tag': 'v4.15.0', 'assets': {'amd64': (BIN, H_BIN)}, 'web': (WEB, H_WEB)}
    assert M.pin_problem(rel, arch='amd64') == ''           # same shape and checks as the pin
    rel, why = _get(_gh_release(), _sums(), arch='arm64')
    assert rel['assets'] == {'arm64': (BIN_ARM, H_ARM)}


def test_a_release_with_no_arm64_file_is_refused_on_arm64_only(box):
    rel = _gh_release(skip=(BIN_ARM,))
    got, why = _get(rel, _sums(**{BIN_ARM: ''}), arch='arm64')
    assert got is None and BIN_ARM in why and 'arm64' in why and 'Nothing was changed' in why
    assert _get(rel, _sums(**{BIN_ARM: ''}), arch='amd64')[0] is not None


@pytest.mark.parametrize('rel_kw,sums_kw,word', [
    ({'skip': (WEB,)}, {}, WEB),                                         # no web.tar.gz
    ({'digests': {BIN: ''}}, {}, 'no SHA-256'),                          # GitHub gives no digest
    ({}, {BIN: SHA(b'other')}, 'do not agree'),                          # SHA256SUMS disagrees with GitHub
    ({}, {BIN: ''}, 'do not agree'),                                     # SHA256SUMS lacks the file
    ({}, {WEB: SHA(b'other')}, 'do not agree'),
    ({'skip': ('SHA256SUMS',)}, {}, 'no SHA256SUMS'),
])
def test_a_release_whose_checksums_are_missing_or_disagree_is_refused(box, rel_kw, sums_kw, word):
    got, why = _get(_gh_release(**rel_kw), _sums(**sums_kw))
    assert got is None and word in why


@pytest.mark.parametrize('extra', [{'draft': True}, {'prerelease': True}, {'tag_name': 'v4.14.0'}])
def test_a_draft_a_prerelease_or_another_tag_is_refused(box, extra):
    got, why = _get(_gh_release(**extra), _sums())
    assert got is None and 'normal published release' in why


def test_the_token_is_never_sent_to_an_address_that_is_not_this_repos_api(box):
    rel = _gh_release()
    for a in rel['assets']:
        if a['name'] == 'SHA256SUMS':
            a['url'] = 'https://evil.example/SHA256SUMS'
    asked = []
    got, why = M.release_from_github('v4.15.0', 'amd64', 'tok', fetch_json=lambda t, k: rel,
                                     fetch_text=lambda url, k: asked.append(url) or _sums())
    assert got is None and 'no SHA256SUMS' in why and asked == []


def _raises(exc):
    def f(*a, **k):
        raise exc
    return f


def test_github_busy_and_github_down_get_plain_words_never_exception_text(box):
    busy = urllib.error.HTTPError('u', 403, 'rate limit exceeded SECRET-DETAIL', {}, io.BytesIO(b''))
    got, why = M.release_from_github('v4.15.0', 'amd64', fetch_json=_raises(busy))
    assert got is None and 'GitHub is busy' in why and 'SECRET' not in why
    got, why = M.release_from_github('v4.15.0', 'amd64', fetch_json=_raises(OSError('/etc/secret-path failed')))
    assert got is None and 'Could not read the release' in why and 'secret' not in why


# ------------------------------------------------------------------ the install itself

def _named(box, tag='v4.15.0', arch='amd64'):
    return {'tag': tag, 'assets': {arch: ('ptt-server-linux', SHA(GOOD_BIN))}, 'web': ('web.tar.gz', SHA(box.web))}


def test_the_named_release_installs_with_the_same_steps_and_is_audited_as_not_vetted(box, monkeypatch):
    monkeypatch.setattr(M, '_have_backup', lambda: True)
    monkeypatch.setattr(M, '_have_web_backup', lambda: True)
    box.files[M.CONFIG_PATH] = M.seed_config_text()
    box.settings['meshrelay'] = {'tag': VETTED}
    res = M.update(box.ctx(), plog=box.logs.append, release=_named(box))
    assert res == {'success': True}
    assert box.settings['meshrelay']['tag'] == 'v4.15.0' and box.settings['meshrelay']['previous'] == VETTED
    assert box.settings['meshrelay']['sha256'] == SHA(GOOD_BIN)
    assert ['cp', M.BACKUP_DIR + '/ptt-server', M.BIN_PATH] not in box.cmds()      # no rollback happened
    (event, detail), = box.audits
    assert event == 'meshrelay_install_unvetted'
    assert 'from=v4.6.0' in detail and 'to=v4.15.0' in detail and 'NOT VETTED' in detail and 'vetted v4.6.0' in detail


def test_a_named_release_whose_download_does_not_match_installs_nothing(box):
    box.settings['meshrelay'] = {'tag': VETTED}
    bad = _named(box)
    bad['assets']['amd64'] = ('ptt-server-linux', SHA(b'not what the server sends'))
    res = M.update(box.ctx(), plog=box.logs.append, release=bad)
    assert res['success'] is False
    assert box.settings['meshrelay']['tag'] == VETTED
    assert ['cp', M.BIN_PATH + '.new', M.BIN_PATH] not in box.cmds()
    assert not any(e[:1] == ['cp'] and e[-1] == M.BIN_PATH for e in box.cmds())    # the binary was never replaced


def test_a_failed_health_check_after_the_named_release_puts_the_old_one_back(box, monkeypatch):
    box.settings['meshrelay'] = {'tag': VETTED}
    monkeypatch.setattr(M, 'health', lambda ctx: (False, 'dashboard down'))
    monkeypatch.setattr(M, '_have_backup', lambda: True)
    monkeypatch.setattr(M, '_have_web_backup', lambda: False)
    res = M.update(box.ctx(), plog=box.logs.append, release=_named(box))
    assert res['success'] is False and 'rolled back' in res['error']
    assert ['cp', M.BACKUP_DIR + '/ptt-server', M.BIN_PATH] in box.cmds()
    assert box.settings['meshrelay']['tag'] == VETTED


def test_the_named_release_must_still_pass_the_pin_checks(box):
    box.settings['meshrelay'] = {'tag': VETTED}
    bad = _named(box)
    bad['web'] = ('web.tar.gz', 'not-a-sha')
    res = M.update(box.ctx(), plog=box.logs.append, release=bad)
    assert res['success'] is False and 'not pinned' in res['error'] and box.cmds() == []


# ------------------------------------------------------------------ the route

class _Auth:
    def __init__(self, box):
        from werkzeug.security import generate_password_hash
        self.h = generate_password_hash('right-pw', method='pbkdf2:sha256')
        box.settings['_t'] = 1
        self.ctx_extra = {'load_auth': lambda: {'password_hash': self.h}}


def _route(monkeypatch, box, *, avail='v4.15.0', named='ok', installed=VETTED):
    app, routes = _views(monkeypatch, types.SimpleNamespace(ctx=lambda: {**box.ctx(), **_Auth(box).ctx_extra}))
    box.settings['meshrelay'] = {'tag': installed} if installed else {}
    if not installed:
        box.settings.pop('meshrelay')
    monkeypatch.setattr(M, 'available_release', lambda fresh=False, opener=None: avail)
    got = []
    monkeypatch.setattr(M, 'update', lambda ctx, plog=None, release=None: got.append(release) or {'success': True})
    if named == 'ok':
        monkeypatch.setattr(M, 'release_from_github',
                            lambda tag, arch, token='', **k: ({'tag': tag, 'assets': {arch: ('f', 'a' * 64)},
                                                               'web': ('w', 'b' * 64)}, ''))
    else:
        monkeypatch.setattr(M, 'release_from_github', lambda tag, arch, token='', **k: (None, named))
    return app, routes['meshrelay_install_unvetted'], got


def _post(app, view, body):
    with app.test_request_context(json=body):
        out = view()
    resp, code = out if isinstance(out, tuple) else (out, 200)
    return code, resp.get_json()


def test_the_route_installs_only_the_newest_tag_with_the_password(box, monkeypatch):
    app, view, got = _route(monkeypatch, box)
    code, body = _post(app, view, {'tag': 'v4.15.0', 'password': 'right-pw'})
    assert code == 200 and body['success'] is True
    assert len(got) == 1 and got[0]['tag'] == 'v4.15.0'
    assert not M._BUSY.locked()


def test_the_route_refuses_a_wrong_or_missing_password_and_starts_nothing(box, monkeypatch):
    app, view, got = _route(monkeypatch, box)
    for body in ({'tag': 'v4.15.0', 'password': 'wrong'}, {'tag': 'v4.15.0'}, {}):
        code, out = _post(app, view, body)
        assert code == 403 and out['success'] is False
    assert got == []


@pytest.mark.parametrize('tag', ['', 'main', 'v4.14.0', 'v4.16.0', '4.15.0;id', 'refs/heads/dev', 'v4.6.0'])
def test_the_route_refuses_any_tag_that_is_not_the_newest_release(box, monkeypatch, tag):
    app, view, got = _route(monkeypatch, box)
    code, out = _post(app, view, {'tag': tag, 'password': 'right-pw'})
    assert code == 409 and out['success'] is False and got == []


def test_the_route_refuses_when_available_is_not_newer_than_vetted(box, monkeypatch):
    app, view, got = _route(monkeypatch, box, avail=VETTED)
    code, out = _post(app, view, {'tag': VETTED, 'password': 'right-pw'})
    assert code == 409 and 'not newer' in out['error'] and got == []


def test_the_route_refuses_when_github_cannot_be_read_now(box, monkeypatch):
    app, view, got = _route(monkeypatch, box, avail=None)
    code, out = _post(app, view, {'tag': 'v4.15.0', 'password': 'right-pw'})
    assert code == 409 and got == []


def test_the_route_refuses_a_box_already_on_that_release_or_newer(box, monkeypatch):
    app, view, got = _route(monkeypatch, box, installed='v4.15.0')
    code, out = _post(app, view, {'tag': 'v4.15.0', 'password': 'right-pw'})
    assert code == 409 and 'already runs' in out['error'] and got == []


def test_the_route_refuses_when_meshrelay_is_not_installed(box, monkeypatch):
    app, view, got = _route(monkeypatch, box, installed='')
    code, out = _post(app, view, {'tag': 'v4.15.0', 'password': 'right-pw'})
    assert code == 409 and 'not installed' in out['error'] and got == []


def test_the_route_says_why_a_release_cannot_be_installed_and_changes_nothing(box, monkeypatch):
    why = 'Release v4.15.0 has no ptt-server-linux-arm64 file, so it cannot be installed on this arm64 server. Nothing was changed.'
    app, view, got = _route(monkeypatch, box, named=why)
    code, out = _post(app, view, {'tag': 'v4.15.0', 'password': 'right-pw'})
    assert code == 409 and out['error'] == why and got == []
    assert not M._BUSY.locked()


def test_the_route_will_not_overlap_a_running_deploy_or_update(box, monkeypatch):
    app, view, got = _route(monkeypatch, box)
    assert M._BUSY.acquire(blocking=False)
    try:
        code, out = _post(app, view, {'tag': 'v4.15.0', 'password': 'right-pw'})
    finally:
        M._BUSY.release()
    assert code == 409 and got == []
    monkeypatch.setattr(M, 'job_state', lambda k: {'running': True})
    code, out = _post(app, view, {'tag': 'v4.15.0', 'password': 'right-pw'})
    assert code == 409 and got == []


def test_the_route_is_registered_login_required_by_the_registry_and_gated_by_the_password_first():
    src = MR_SRC[MR_SRC.index('def install_unvetted_view'):MR_SRC.index('def forget_password_view')]
    assert src.index('_check_admin_password') < src.index('_busy()') < src.index('available_release')
    assert "'/api/meshrelay/install-unvetted'" in MR_SRC
    reg = (ROOT / 'modules' / '__init__.py').read_text(encoding='utf-8')
    assert 'view_func=login_required(r[\'view\'])' in reg


# ------------------------------------------------------------------ TAK Portal stays word for word

def test_tak_portal_refusals_keep_their_words():
    assert _tpv.may_install_unvetted('main', '2.0.40', '2.0.39') == (False, 'That is not a TAK Portal release tag.')
    assert _tpv.may_install_unvetted('2.0.41', '2.0.40', '2.0.39') == (
        False, 'That is not the newest TAK Portal release any more. Reload the page.')
    assert _tpv.may_install_unvetted('2.0.40', '2.0.40', '2.0.39', '2.0.40') == (
        False, 'TAK Portal already runs that release or a newer one.')
    assert _tpv.may_install_unvetted('2.0.40', '2.0.40', '2.0.39') == (True, '')
    assert _tpv.may_install_unvetted('main', 'v4.15.0', 'v4.6.0', product='MeshRelay') == (
        False, 'That is not a MeshRelay release tag.')


# ------------------------------------------------------------------ the page

def _render(**ctx):
    jinja2 = pytest.importorskip('jinja2')
    env = jinja2.Environment(loader=jinja2.FileSystemLoader(str(ROOT / 'templates')),
                             undefined=jinja2.ChainableUndefined, autoescape=True)
    env.globals['module_last_result'] = lambda name: ''
    env.globals['module_results_failing'] = lambda prefix: []
    env.globals['str'] = str
    base = dict(settings={}, modules={}, meshrelay={'installed': True, 'running': True}, mr_host='mr.example',
                mr_url='https://mr.example', mr_version='v4.6.0', mr_pinned='v4.6.0', mr_pin_problem='',
                mr_ptt_port=5000, mr_first_password='', mr_notice='n', mr_source='s', deploying=False,
                version='10.5.0', mr_channel=M.channel_info('v4.6.0', available='v4.6.0'),
                mr_can_install_unvetted=False, mr_update_ok=False)
    base.update(ctx)
    return env.get_template('meshrelay.html').render(**base)


def _ch(installed='v4.6.0', avail='v4.15.0'):
    return M.channel_info(installed, available=avail)


def test_page_shows_both_versions_and_the_not_tested_button(box):
    html = _render(mr_channel=_ch(), mr_can_install_unvetted=True)
    assert 'id="mrVetted">v4.6.0<' in html and 'tested by takwerx' in html
    assert 'id="mrAvailable">v4.15.0<' in html and 'not tested yet' in html
    assert 'Install v4.15.0 (not tested yet)' in html and 'id="unvettedBtn"' in html
    assert 'const MR_AVAILABLE = "v4.15.0"' in html
    assert '/api/meshrelay/install-unvetted' in html
    # the Update button stays off: Update goes to Vetted, and the box already has it
    assert 'onclick="act(\'update\')" disabled' in html


def test_page_has_no_second_button_when_available_equals_vetted_or_is_unknown(box):
    for avail in ('v4.6.0', ''):
        html = _render(mr_channel=_ch(avail=avail), mr_can_install_unvetted=False)
        assert 'id="unvettedBtn"' not in html and 'id="mrAvailable"' not in html
        assert 'id="mrVetted"' in html


def test_page_update_button_is_on_only_when_vetted_is_ahead_of_the_box(box):
    html = _render(mr_channel=_ch('v4.5.0'), mr_version='v4.5.0', mr_update_ok=True)
    assert 'Update available: <span class="mono">v4.6.0' in html
    assert 'onclick="act(\'update\')" disabled' not in html


def test_page_on_a_newer_box_says_update_keeps_it(box):
    html = _render(mr_channel=_ch('v4.15.0'), mr_version='v4.15.0')
    assert 'newer than the one takwerx tested' in html and 'will not move it back' in html


def test_page_escapes_a_hostile_tag(box):
    html = _render(mr_channel={'vetted_tag': 'v4.6.0', 'available_tag': '<script>x</script>', 'state': 'testing',
                               'newer': True, 'on_unvetted': False}, mr_can_install_unvetted=True)
    assert '<script>x</script>' not in html


def test_the_page_route_reads_the_channel_and_gates_the_button():
    i = APP.index("def meshrelay_page")
    src = APP[i:APP.index("\ntry:", i)]
    assert 'mr.channel_info(' in src and 'mr_can_install_unvetted' in src and 'mr_update_ok' in src
