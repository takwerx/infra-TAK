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
"""ops #2674: the nightly builds every plugin with the Dispatcher from its dev branch, and loads the built API's routes.

The nightly was red for days because every "all plugins" leg installed the Dispatcher from main (1.8.6), which no
longer compiles on CloudTAK 14.21.1+. The fix lives on Dispatcher dev, but no leg built dev together with the other
plugins, so nobody could tell whether the next Dispatcher release was good. `install-catalog --plugin-ref KEY=REF`
builds one plugin from another ref; the workflow has a leg for it on both CloudTAK versions. A green build also does
not show that the API starts (ops #2668), so `route_load_check.mjs` loads the built route table.
"""

import importlib.util
import json
import pathlib
import re

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
CI = REPO / '.github' / 'ci' / 'cloudtak_plugins'
WORKFLOW = REPO / '.github' / 'workflows' / 'cloudtak-plugins-nightly.yml'

_spec = importlib.util.spec_from_file_location('bundle_check_2674', CI / 'bundle_check.py')
bc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bc)

PLUGINS = bc.load_manifest()


def test_plugin_ref_parses_a_key_and_a_ref():
    assert bc.parse_plugin_refs(['tak-dispatcher=dev'], PLUGINS) == {'tak-dispatcher': 'dev'}
    assert bc.parse_plugin_refs(['tak-dispatcher=8425248c', 'ping=v1.2.0'], PLUGINS) == {
        'tak-dispatcher': '8425248c', 'ping': 'v1.2.0'}
    assert bc.parse_plugin_refs([], PLUGINS) == {}
    assert bc.parse_plugin_refs(None, PLUGINS) == {}


@pytest.mark.parametrize('bad', ['tak-dispatcher', 'tak-dispatcher=', '=dev', 'tak-dispatcher=de v', 'tak-dispatcher=a;b'])
def test_plugin_ref_rejects_a_malformed_value(bad):
    with pytest.raises(SystemExit):
        bc.parse_plugin_refs([bad], PLUGINS)


def test_plugin_ref_rejects_an_unknown_key():
    # A typo would otherwise build the default branch and report green.
    with pytest.raises(SystemExit, match='not a plugin in manifest.json'):
        bc.parse_plugin_refs(['tak-dispatchr=dev'], PLUGINS)


def test_plugin_ref_rejects_a_plugin_that_would_ignore_it():
    private = [p['key'] for p in PLUGINS if p.get('private')]
    local = [p['key'] for p in PLUGINS if p.get('local_path')]
    assert private and local, 'manifest changed: this test needs one private and one local plugin'
    for key in private + local:
        with pytest.raises(SystemExit, match='would not be used'):
            bc.parse_plugin_refs([f'{key}=dev'], PLUGINS)


def test_plugin_ref_rejects_the_same_key_twice():
    with pytest.raises(SystemExit, match='twice'):
        bc.parse_plugin_refs(['tak-dispatcher=dev', 'tak-dispatcher=main'], PLUGINS)


def test_install_catalog_clones_the_given_ref_and_only_for_that_plugin(tmp_path, monkeypatch, capsys):
    """The ref reaches git for the named plugin; every other plugin still gets the default branch."""
    ct = tmp_path / 'CloudTAK'
    (ct / 'app' / 'src').mkdir(parents=True)
    (ct / 'api' / 'stateless' / 'routes').mkdir(parents=True)
    calls = {}

    def fake_fetch(repo, ref, dest):
        calls[repo.rsplit('/', 1)[-1]] = ref
        dest = pathlib.Path(dest)
        for sub in ('plugin', 'server'):
            (dest / sub).mkdir(parents=True, exist_ok=True)
        (dest / 'plugin' / 'index.ts').write_text("menu.add({ key: 'plugin-x', label: 'X' });\n")
        (dest / 'index.ts').write_text("menu.add({ key: 'plugin-x', label: 'X' });\n")
        return 'abcdef123'

    monkeypatch.setattr(bc, 'fetch', fake_fetch)
    rc = bc.main(['install-catalog', '--ct', str(ct), '--work', str(tmp_path / 'work'), '--no-shield',
                  '--plugin-ref', 'tak-dispatcher=dev'])
    assert rc == 0
    assert calls['cloudtak-dispatcher-plugin'] == 'dev'
    others = {k: v for k, v in calls.items() if k != 'cloudtak-dispatcher-plugin'}
    assert others and all(v == '' for v in others.values()), others
    out = capsys.readouterr().out
    assert 'installed Dispatcher' in out or 'tak-dispatcher' in out
    assert 'abcdef123 ref dev' in out, 'the log must show the commit and the ref the plugin was built from'


def _legs():
    text = WORKFLOW.read_text(encoding='utf-8')
    # The build-step canary (expect_red) also uses it; it has its own test below.
    return [ln for ln in text.splitlines() if "pref: 'tak-dispatcher=dev'" in ln and 'expect_red' not in ln]


def test_workflow_builds_all_plugins_with_dispatcher_dev_on_both_cloudtak_versions():
    legs = _legs()
    assert len(legs) == 2, legs
    assert any('ct: release' in ln for ln in legs) and any('ct: main' in ln for ln in legs)
    assert all('scenario: catalog' in ln and 'expect_red' not in ln and 'no_shield' not in ln for ln in legs)
    text = WORKFLOW.read_text(encoding='utf-8')
    assert '--plugin-ref "$PREF"' in text
    assert 'PREF: ${{ matrix.pref }}' in text


def test_workflow_loads_the_built_api_routes_and_has_a_canary_for_it():
    text = WORKFLOW.read_text(encoding='utf-8')
    assert text.count('route_load_check.mjs') >= 2
    assert re.search(r'route_load_check\.mjs\s+--canary', text), 'no canary: the check could go blind unseen'
    script = (CI / 'route_load_check.mjs').read_text(encoding='utf-8')
    assert 'must declare security' in script and 'buildApi' in script


def test_route_load_check_script_has_valid_syntax():
    import shutil
    import subprocess
    node = shutil.which('node')
    if not node:
        pytest.skip('node is not installed here; CI runs the script in the built image')
    r = subprocess.run([node, '--check', str(CI / 'route_load_check.mjs')], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def test_manifest_is_still_valid_json_with_the_dispatcher():
    keys = [p['key'] for p in json.loads((CI / 'manifest.json').read_text(encoding='utf-8'))['plugins']]
    assert 'tak-dispatcher' in keys


def test_build_step_canary_uses_the_dispatcher_from_dev():
    """With the Dispatcher from main (1.8.6) the canary stopped at the docker build (TS2345) and never ran its own check."""
    text = WORKFLOW.read_text(encoding='utf-8')
    row = next(l for l in text.splitlines() if "canary: CloudTAK main without infra-TAK build step" in l)
    assert "pref: 'tak-dispatcher=dev'" in row
    assert 'expect_red: true' in row and 'no_shield: true' in row


# --- The six Dispatcher-from-main legs may be red on a PR, never on the nightly (ops #2674, lead, Dec 27) -------
# The first try put `continue-on-error` on the job. The run (52228821434) showed that keeps the workflow run green but
# the leg's own check still reads "fail", and the merge guard reads the check. So the build step carries it, and
# every step after the build runs only when the build passed (any other failure in those legs stays red).

def _job():
    import yaml
    return yaml.safe_load(WORKFLOW.read_text(encoding='utf-8'))['jobs']['build']


def _build_step(job):
    return next(s for s in job['steps'] if s.get('id') == 'build')


def _build_continues_on_error(job, row, event):
    """Evaluate the build step's `continue-on-error` expression for one matrix row and one trigger.

    The expression is `${{ github.event_name == 'pull_request' && matrix.main_dispatcher == true }}`. Reading it the way
    Actions does, with a small evaluator, catches a dropped guard: without the `event_name` part the nightly would turn
    green on a Dispatcher it cannot build.
    """
    expr = _build_step(job)['continue-on-error']
    assert isinstance(expr, str) and expr.startswith('${{') and expr.endswith('}}'), expr
    parts = [x.strip() for x in expr[3:-2].strip().split('&&')]
    allowed = {"github.event_name == 'pull_request'", 'matrix.main_dispatcher == true'}
    assert set(parts) <= allowed, f'unexpected term in continue-on-error: {parts}'
    ok = True
    for part in parts:
        if part == "github.event_name == 'pull_request'":
            ok = ok and event == 'pull_request'
        else:
            ok = ok and row.get('main_dispatcher') is True
    return ok


def _is_dispatcher_from_main(row):
    """A leg that builds the Dispatcher from main (1.8.6): an all-plugins leg with no plugin ref, or install.sh at main."""
    if row.get('expect_red'):
        return False
    if row['scenario'] == 'catalog':
        return not row.get('pref')
    return row.get('dref') == 'main'


def test_the_six_dispatcher_from_main_legs_are_marked_and_nothing_else():
    rows = _job()['strategy']['matrix']['include']
    marked = [r['name'] for r in rows if r.get('main_dispatcher')]
    expected = [r['name'] for r in rows if _is_dispatcher_from_main(r)]
    assert len(expected) == 6, expected
    assert sorted(marked) == sorted(expected)


@pytest.mark.parametrize('event', ['schedule', 'workflow_dispatch'])
def test_nightly_and_manual_runs_keep_every_leg_red_when_the_build_fails(event):
    """Proof test: red without the `github.event_name == 'pull_request'` guard, green with it."""
    job = _job()
    for row in job['strategy']['matrix']['include']:
        assert _build_continues_on_error(job, row, event) is False, row['name']


def test_pull_request_runs_tolerate_a_failed_build_in_only_the_six_legs():
    job = _job()
    tolerated = [r['name'] for r in job['strategy']['matrix']['include'] if _build_continues_on_error(job, r, 'pull_request')]
    assert len(tolerated) == 6, tolerated
    for row in job['strategy']['matrix']['include']:
        if row.get('pref') or row.get('expect_red') or row.get('dref') == 'dev':
            # The Dispatcher-dev legs, the build canary, the old-installer canary and install.sh (dev) stay required.
            assert row['name'] not in tolerated, row['name']


def test_no_job_level_continue_on_error_because_it_leaves_the_leg_check_red():
    assert 'continue-on-error' not in _job()


def test_every_step_after_the_build_runs_only_when_the_build_passed():
    """With a tolerated build failure the job is still green, so later steps need their own guard or they would fail on a missing image."""
    steps = _job()['steps']
    after = steps[[s.get('id') for s in steps].index('build') + 1:]
    assert after, 'no steps after the build'
    for s in after:
        cond = s.get('if', '')
        if s['name'].startswith('Say why this leg'):
            assert "steps.build.outcome == 'failure'" in cond and "steps.build.conclusion == 'success'" in cond
            continue
        assert "steps.build.outcome == 'success'" in cond, s['name']
