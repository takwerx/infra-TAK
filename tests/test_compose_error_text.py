# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""A failed container update names its reason, and a request to remove one ATLAS never removes them all."""
import ast
import pathlib
import re
import sys
import types

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
SRC = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(SRC)


@pytest.fixture(scope='module')
def why():
    want = {'_build_failure_text', '_compose_error', '_mod_result_scrub'}
    ns = {'re': re}
    for n in TREE.body:
        names = {t.id for t in n.targets if isinstance(t, ast.Name)} if isinstance(n, ast.Assign) else set()
        if (isinstance(n, ast.FunctionDef) and n.name in want) or any(x.startswith('_BUILD_') or x == '_ANSI_RE' for x in names):
            exec(ast.get_source_segment(SRC, n), ns)
    return ns['_compose_error']


def done(err='', out='', rc=1):
    return types.SimpleNamespace(returncode=rc, stdout=out, stderr=err)


UP = ' Network node-red_default  Creating\n Network node-red_default  Created\n' + ''.join(
    f' Container x-{i}  {s}\n' for i in range(30) for s in ('Creating', 'Created', 'Starting'))
PULL = ' server Pulling\n' + ''.join(f' {i:012x} Pulling fs layer\n {i:012x} Downloading [==>    ]  {i}.2MB/40MB\n' for i in range(40))


@pytest.mark.parametrize('noise,reason', [
    (UP, 'Error response from daemon: driver failed programming external connectivity on endpoint x: failed to bind host port 0.0.0.0:443/tcp: address already in use'),
    (PULL, 'Error response from daemon: Get "https://registry-1.docker.io/v2/": dial tcp: lookup registry-1.docker.io: no such host'),
    (PULL, 'write /var/lib/docker/tmp/GetImageBlob1: no space left on device'),
    ('', 'yaml: line 7: did not find expected key')])
def test_the_reason_is_there_and_the_progress_is_not(why, noise, reason):
    for r in (done(noise + reason + '\n'), done('', noise + reason), noise + reason):
        got = why(r)
        assert reason in got and 'Pulling fs layer' not in got and 'Creating' not in got and '\n' not in got and len(got) <= 400


def test_never_empty_and_never_a_secret(why):
    assert why(done()) == 'no output, exit code 1' and why('') == 'no output' and why(done(None, None, 137)).endswith('137')
    assert why(done(b'boom')) == 'boom'
    assert why(UP)                                      # only progress: better than nothing
    assert 'hunter22' not in why('Error: POSTGRES_PASSWORD=hunter22 is wrong') and 'pw99' not in why('failed https://u:pw99@h/x')


def test_no_compose_error_is_cut_from_the_front_any_more():
    bad = [ln.strip()[:120] for ln in SRC.splitlines()
           if re.search(r'compose [a-z -]*failed|recreate (warning|returned|after)|[Pp]ull (had|failed)', ln) and re.search(r'\[:\d+\]', ln) and '_lines[-1]' not in ln and 'str(_up_e)' not in ln]      # last line already; an exception
    assert not bad, bad


def test_atlas_uninstall_with_a_name_removes_nothing():
    from modules import atlas

    def never(*a, **k):
        raise AssertionError('touched something')
    ctx = {k: never for k in ('load_settings', 'save_settings', '_fw_remove', 'generate_caddyfile', '_caddy_reload', '_sudo_wrap')}
    r = atlas.uninstall(ctx, {}, {'password': 'x', 'slug': 'testing'})
    assert r['success'] is False and 'Nothing was removed' in r['error']
