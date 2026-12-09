# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""ops #1953: Federation Hub on a Rocky/RHEL host says so early and plainly.

Before: the deploy on a Rocky 9 host disabled unattended-upgrades there, then ended with
"No Federation Hub .deb in uploads" (the operator had the right file, the .rpm). The page said
"SSH OK" for the host. Rules this file holds:
  * the host is asked (read-only: apt-get and dpkg present?); no apt means a plain refusal
  * Deploy and Update refuse before the 5.9 message, before saving anything, before any thread
  * the worker stops before it touches the host (unattended-upgrades step)
  * Test SSH reports the refusal for the hub only; the other modules' test is unchanged
  * an .rpm upload gets the same plain answer
  * a host that cannot be read is never refused (old behaviour)
"""
import ast
import os
import pathlib
import subprocess
import sys
import tempfile
import types

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

APP = (ROOT / 'app.py').read_text(encoding='utf-8')
_TREE = ast.parse(APP)
_FNS = {n.name: n for n in _TREE.body if isinstance(n, ast.FunctionDef)}


def _fn(name):
    return ast.get_source_segment(APP, _FNS[name])


def _const(name):
    for n in _TREE.body:
        if isinstance(n, ast.Assign) and any(getattr(t, 'id', None) == name for t in n.targets):
            return ast.get_source_segment(APP, n)
    raise KeyError(name)


def _exec(names, ns):
    for n in names:
        exec(compile(_fn(n), 'app.py', 'exec'), ns)
    return ns


ROCKY = 'FEDHUB_HOST apt=no dpkg=no name=Rocky Linux 9.9 (Blue Onyx)'
UBUNTU = 'FEDHUB_HOST apt=yes dpkg=yes name=Ubuntu 22.04.5 LTS'
DEBIAN = 'FEDHUB_HOST apt=yes dpkg=yes name=Debian GNU/Linux 12 (bookworm)'


def _reader():
    ns = {'re': __import__('re')}
    exec(_const('_FEDHUB_HOST_PROBE_CMD'), ns)
    return _exec(['_fedhub_host_refusal_from_probe'], ns)


# ── reading the answer ────────────────────────────────────────────────────────

def test_rocky_answer_is_refused_with_the_system_family_and_the_way_out():
    # ops #1483: the family word is fixed text in the code; the host's own string (here "9.9 (Blue Onyx)")
    # is not copied into the answer, so the answer holds nothing the host sent.
    msg = _reader()['_fedhub_host_refusal_from_probe'](True, ROCKY)
    assert msg and 'This host is Rocky Linux and has no apt' in msg
    assert '9.9' not in msg and 'Blue Onyx' not in msg
    assert 'Ubuntu' in msg and 'Nothing was changed on this host' in msg
    assert '.deb' not in msg.split('Ubuntu')[0]  # the old message told the operator to upload a .deb


@pytest.mark.parametrize('out', [UBUNTU, DEBIAN, 'noise\n' + UBUNTU + '\nmore'])
def test_a_host_with_apt_and_dpkg_is_not_refused(out):
    assert _reader()['_fedhub_host_refusal_from_probe'](True, out) is None


@pytest.mark.parametrize('ok,out', [(False, ROCKY), (True, ''), (True, 'garbage'), (False, ''),
                                    (True, None), (True, 'FEDHUB_HOST apt=maybe dpkg=yes name=x')])
def test_an_unreadable_host_is_never_refused(ok, out):
    assert _reader()['_fedhub_host_refusal_from_probe'](ok, out) is None


def test_apt_without_dpkg_or_the_reverse_is_refused():
    r = _reader()['_fedhub_host_refusal_from_probe']
    assert r(True, 'FEDHUB_HOST apt=yes dpkg=no name=Odd') and r(True, 'FEDHUB_HOST apt=no dpkg=yes name=Odd')


def test_the_host_name_cannot_inject_text_into_the_message():
    msg = _reader()['_fedhub_host_refusal_from_probe'](True, 'FEDHUB_HOST apt=no dpkg=no name=<b>x</b>`id`$(x)')
    assert '<' not in msg and '`' not in msg and '$(' not in msg


def test_no_text_from_the_host_reaches_the_answer_and_the_name_goes_to_the_console_log(capsys):
    # ops #1483 (CodeQL py/stack-trace-exposure): a host string an unknown system sends back is
    # never returned to the page; it is printed for the console journal instead.
    msg = _reader()['_fedhub_host_refusal_from_probe'](True, 'FEDHUB_HOST apt=no dpkg=no name=Zorp9000 OS 12')
    assert 'Zorp9000' not in msg and 'OS 12' not in msg
    assert 'This host has no apt.' in msg      # no family known: no family word
    assert 'Zorp9000 OS 12' in capsys.readouterr().out


@pytest.mark.parametrize('name,word', [('Rocky Linux 9.4 (Blue Onyx)', 'Rocky Linux'),
                                       ('Red Hat Enterprise Linux 9.4', 'Red Hat Enterprise Linux'),
                                       ('AlmaLinux 9.3', 'AlmaLinux'), ('CentOS Stream 9', 'CentOS'),
                                       ('Amazon Linux 2023', 'Amazon Linux')])
def test_each_known_rpm_family_is_named_with_its_fixed_word(name, word):
    msg = _reader()['_fedhub_host_refusal_from_probe'](True, f'FEDHUB_HOST apt=no dpkg=no name={name}')
    assert f'This host is {word} and has no apt.' in msg


# ── the real probe command, run by a shell ────────────────────────────────────

def _run_probe(path_dir, shell='/bin/sh'):
    cmd = _reader()['_FEDHUB_HOST_PROBE_CMD']
    r = subprocess.run([shell, '-c', cmd], capture_output=True, text=True, env={'PATH': path_dir})
    return r.stdout


@pytest.mark.skipif(os.name != 'posix', reason='runs shell')
def test_real_probe_says_no_when_apt_get_and_dpkg_are_missing_and_yes_when_both_exist():
    with tempfile.TemporaryDirectory() as empty, tempfile.TemporaryDirectory() as both:
        for n in ('apt-get', 'dpkg'):
            p = pathlib.Path(both) / n
            p.write_text('#!/bin/sh\nexit 0\n')
            p.chmod(0o755)
        no = _run_probe(empty)
        yes = _run_probe(both)
    assert 'apt=no dpkg=no' in no, no
    assert 'apt=yes dpkg=yes' in yes, yes
    rd = _reader()['_fedhub_host_refusal_from_probe']
    assert rd(True, no) and rd(True, yes) is None


# ── Deploy and Update refuse first ────────────────────────────────────────────

class _Boom(Exception):
    pass


def _api_ns(refusal, body=None):
    def boom(*a, **k):
        raise _Boom('reached past the host check')
    req = types.SimpleNamespace(get_json=lambda silent=False: dict(body or {}))
    started = []
    ns = {
        'jsonify': lambda d: d,
        'request': req,
        'fedhub_deploy_status': {'running': False}, 'fedhub_upgrade_status': {'running': False},
        'fedhub_deploy_log': [], 'fedhub_upgrade_log': [],
        'load_settings': lambda: {}, 'save_settings': boom,
        '_get_fedhub_deployment_config': lambda s: {'target_mode': 'remote', 'remote': {'host': 'h'}},
        '_normalize_module_deployment_config': lambda c: c,
        '_deep_merge_dict': lambda a, b: {**a, **b},
        '_fedhub_host_refusal': lambda cfg: refusal,
        '_tak_staged_unsupported_message': boom,
        '_merge_fedhub_cert_request_into_settings': boom,
        '_caddy_regenerate_if_fqdn': boom,
        'threading': types.SimpleNamespace(Thread=lambda **k: started.append(k) or boom()),
        '_run_tracked': None, 'run_fedhub_remote_deploy': None, 'run_fedhub_remote_update': None,
    }
    return _exec(['fedhub_deploy_api', 'fedhub_update_api'], ns), started


@pytest.mark.parametrize('route', ['fedhub_deploy_api', 'fedhub_update_api'])
def test_deploy_and_update_refuse_a_rocky_host_before_anything_else(route):
    ns, started = _api_ns('REFUSED: no apt', body={'config': {'remote': {'host': 'rocky'}}})
    out = ns[route]()
    assert out == ({'error': 'REFUSED: no apt'}, 400)
    assert started == []
    assert not ns['fedhub_deploy_status'].get('running') and not ns['fedhub_upgrade_status'].get('running')


@pytest.mark.parametrize('route', ['fedhub_deploy_api', 'fedhub_update_api'])
def test_an_ubuntu_host_goes_on_to_the_old_checks(route):
    ns, _ = _api_ns(None)
    with pytest.raises(_Boom):  # the next step after the host check (the 5.9 gate) runs, as before
        ns[route]()


def test_the_host_is_asked_with_the_posted_target_not_only_the_saved_one():
    ns, _ = _api_ns(None, body={'config': {'remote': {'host': 'posted'}}})
    seen = []
    ns['_fedhub_host_refusal'] = lambda cfg: seen.append(cfg) or 'x'
    ns['fedhub_deploy_api']()
    assert seen and seen[0]['remote']['host'] == 'posted'


# ── the worker stops before it touches the host ───────────────────────────────

def test_worker_stops_before_the_unattended_upgrades_step_on_a_rocky_host():
    def boom(*a, **k):
        raise _Boom('touched the host')
    log, status = [], {'running': True}
    ns = {'datetime': __import__('datetime').datetime, 'load_settings': lambda: {},
          '_get_fedhub_deployment_config': lambda s: {'target_mode': 'remote', 'deployed': False,
                                                      'remote': {'host': 'rocky'}},
          '_takserver_installed_local': lambda: False,
          '_fedhub_host_refusal': lambda cfg: 'REFUSED: no apt',
          '_get_unattended_upgrades_status_remote': boom, '_run_unattended_upgrades_remote': boom,
          '_find_fedhub_deb_in_uploads': boom, '_module_run': boom, '_fedhub_copy_file': boom}
    _exec(['_fedhub_run_remote_package_install'], ns)
    ns['_fedhub_run_remote_package_install'](log, status, phase_label='Deploy')
    assert any('REFUSED: no apt' in l and '✗' in l for l in log)
    assert status['error'] is True and status['running'] is False and status['complete'] is True


# ── Test SSH ──────────────────────────────────────────────────────────────────

def _register(host_check_fn):
    routes = {}

    class App:
        def route(self, path, methods=None, endpoint=None):
            def deco(f):
                routes[endpoint or path] = f
                return f
            return deco
    ns = {'app': App(), 'login_required': lambda f: f, 'os': os,
          'jsonify': lambda d, *a: d if not a else (d, *a),
          'request': types.SimpleNamespace(get_json=lambda: {'config': {'remote': {'host': 'h'}}}),
          'load_settings': lambda: {},
          '_normalize_module_deployment_config': lambda c: c,
          '_deep_merge_dict': lambda a, b: {**a, **b},
          '_ssh_probe': lambda r, cmd, timeout=15: (True, 'REMOTE_OK\nLinux'),
          '_get_module_deployment_config': lambda s, k: {'target_mode': 'local', 'remote': {'host': 'h'}}}
    _exec(['_register_module_remote_routes'], ns)
    ns['_register_module_remote_routes']('mod', 'mod_deployment', host_check_fn=host_check_fn)
    return routes['mod_test_ssh']


def test_test_ssh_on_the_hub_reports_the_refusal_not_ssh_ok_and_asks_the_remote_host():
    seen = []
    t = _register(lambda cfg: seen.append(cfg) or 'REFUSED: no apt')
    out = t()
    assert out['success'] is False and out['error'] == 'REFUSED: no apt'
    assert seen[0]['target_mode'] == 'remote'  # the host being tested, even when the saved mode is local


def test_test_ssh_on_the_hub_still_says_ok_for_an_ubuntu_host():
    assert _register(lambda cfg: None)()['success'] is True


def test_test_ssh_for_every_other_module_is_unchanged():
    out = _register(None)()
    assert out == {'success': True, 'output': 'REMOTE_OK\nLinux'}


def test_only_the_hub_is_registered_with_the_host_check():
    src = APP
    assert "_register_module_remote_routes('fedhub', 'fedhub_deployment', get_config_fn=_get_fedhub_deployment_config,\n" \
           "                                host_check_fn=lambda cfg: _fedhub_host_refusal(cfg))" in src
    for m in ('takportal', 'authentik', 'mediamtx', 'nodered', 'webodm'):
        line = [l for l in src.splitlines() if l.startswith(f"_register_module_remote_routes('{m}'")]
        assert line and 'host_check_fn' not in line[0]


# ── upload ────────────────────────────────────────────────────────────────────

def test_an_rpm_upload_gets_the_plain_answer_and_is_not_saved():
    saved = []
    f = types.SimpleNamespace(filename='takserver-fed-hub-5.8-RELEASE105.noarch.rpm',
                              save=lambda p: saved.append(p))
    req = types.SimpleNamespace(files=types.SimpleNamespace(getlist=lambda k: [f], __contains__=None))

    class Files(dict):
        def getlist(self, k):
            return [f]
    req.files = Files(files=[f])
    from werkzeug.utils import secure_filename
    ns = {'request': req, 'jsonify': lambda d: d, 'secure_filename': secure_filename, 'os': os,
          'UPLOAD_DIR': '/nonexistent', '_tak_unsupported_package_message': lambda *a, **k: None,
          '_validate_fedhub_deb_path': lambda p: (True, None)}
    _exec(['upload_fedhub_package'], ns)
    out = ns['upload_fedhub_package']()
    assert out[1] == 400 and 'Ubuntu' in out[0]['error'] and 'not supported yet' in out[0]['error']
    assert saved == []


def test_a_deb_upload_still_goes_on_to_the_old_checks():
    saved = []
    f = types.SimpleNamespace(filename='takserver-fed-hub_5.8-RELEASE105_all.deb', save=lambda p: saved.append(p))

    class Files(dict):
        def getlist(self, k):
            return [f]
    req = types.SimpleNamespace(files=Files(files=[f]))
    from werkzeug.utils import secure_filename
    ns = {'request': req, 'jsonify': lambda d, *a: (d, *a) if a else d, 'secure_filename': secure_filename,
          'os': types.SimpleNamespace(path=os.path, remove=lambda p: None, **{'getsize': os.path.getsize}),
          'UPLOAD_DIR': '/tmp/x', '_tak_unsupported_package_message': lambda *a, **k: None,
          '_validate_fedhub_deb_path': lambda p: (True, None)}
    ns['os'].path = types.SimpleNamespace(join=os.path.join, splitext=os.path.splitext,
                                          getsize=lambda p: 1048576)
    _exec(['upload_fedhub_package'], ns)
    out = ns['upload_fedhub_package']()
    assert saved and out['success'] is True
