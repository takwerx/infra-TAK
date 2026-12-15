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
"""ops #2206 — the Guard Dog feed source watch fetches a feed address as root, so it only
fetches an address it has checked. The tests run the shipped script with a fake `curl` and
its paths moved into a temp folder, and run its address check with the name lookup faked."""

import io
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import time

import pytest

REPO = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = REPO / 'scripts' / 'guarddog' / 'tak-feedsource-watch.sh'

pytestmark = pytest.mark.skipif(shutil.which('bash') is None or shutil.which('python3') is None,
                                reason='needs bash and python3')

GOOD = 'https://93.184.216.34/arcgis/rest/services/Fire/FeatureServer'


def _run(tmp_path, feeds, tak_settings=None, raw_cfgs=None):
    ctx = tmp_path / 'global.json'
    cfgs = raw_cfgs if raw_cfgs is not None else [
        {'configName': n, 'source': {'serviceUrl': u, 'layerId': layer}} for n, u, layer in feeds]
    doc = {'arcgis_configs': cfgs}
    if tak_settings:
        doc['tak_settings'] = tak_settings
    ctx.write_text(json.dumps(doc))
    bindir, state, logs = tmp_path / 'bin', tmp_path / 'state', tmp_path / 'log'
    bindir.mkdir(exist_ok=True)
    calls = tmp_path / 'curl-calls'
    calls.write_text('')
    fake = bindir / 'curl'
    fake.write_text('#!/bin/bash\nprintf "%%s\\n" "$@" >> %s\nprintf "%%s\\n" "--end--" >> %s\n'
                    'echo "{\\"editingInfo\\":{},\\"dataLastEditDate\\": $(( $(date +%%s) * 1000 ))}"\n'
                    % (calls, calls))
    fake.chmod(0o755)
    text = SCRIPT.read_text(encoding='utf-8')
    text = text.replace('/var/lib/docker/volumes/node-red_node_red_data/_data/context/global/global.json',
                        str(ctx))
    text = text.replace('/var/lib/takguard', str(state)).replace('/var/log/takguard', str(logs))
    text = text.replace('/opt/tak-guarddog', str(tmp_path / 'gd'))
    script = tmp_path / 'watch.sh'
    script.write_text(text)
    env = dict(os.environ, PATH='%s:%s' % (bindir, os.environ['PATH']))
    r = subprocess.run(['bash', str(script)], capture_output=True, text=True, timeout=60, env=env)
    log = (logs / 'feedsource.log').read_text() if (logs / 'feedsource.log').exists() else ''
    curl_calls = [c.strip('\n').split('\n') for c in calls.read_text().split('--end--\n') if c.strip()]
    baseline = state / 'feedsource_baseline'
    return r, log, curl_calls, (baseline.read_text() if baseline.exists() else '')


def _fetched(curl_calls):
    return [a for call in curl_calls for a in call if a.startswith('http')]


# ── the proof tests: red on the base script, which fetched all of these ──────

@pytest.mark.parametrize('url', [
    'http://127.0.0.1:8080/arcgis/rest/services/X/FeatureServer',
    'http://localhost/arcgis/rest/services/X/FeatureServer',
    'http://[::1]/arcgis/rest/services/X/FeatureServer',
    'http://[::ffff:127.0.0.1]/arcgis/rest/services/X/FeatureServer',
    'http://169.254.169.254/latest/meta-data',
    'http://10.0.0.5/arcgis/rest/services/X/FeatureServer',
    'http://172.20.1.1/arcgis/rest/services/X/FeatureServer',
    'http://192.168.1.1/arcgis/rest/services/X/FeatureServer',
    'http://100.64.0.1/arcgis/rest/services/X/FeatureServer',
    'http://0.0.0.0/arcgis/rest/services/X/FeatureServer',
])
def test_a_feed_on_a_non_public_address_is_not_fetched_and_the_log_says_so(tmp_path, url):
    r, log, calls, baseline = _run(tmp_path, [('Local feed', url, 0)])
    assert r.returncode == 0, r.stderr
    assert _fetched(calls) == [], 'curl was started for %s' % url
    assert 'Local feed: feed on private address not checked' in log
    assert 'will NOT raise an alert' in log
    assert baseline == ''


@pytest.mark.parametrize('url', ['file:///etc/passwd', 'ftp://93.184.216.34/x', 'gopher://93.184.216.34/',
                                 'https://93.184.216.34/a b', 'https://93.184.216.34/a\\b',
                                 'https:///nohost'])
def test_an_address_that_is_not_plain_http_or_https_is_not_fetched(tmp_path, url):
    r, log, calls, _ = _run(tmp_path, [('Odd', url, 0)])
    assert r.returncode == 0
    assert _fetched(calls) == []
    assert 'Odd:' in log and 'not fetched' in log


@pytest.mark.parametrize('name', ['a|b', 'a\nb', 'a\rb', 'a\tb', 'a\x00b', 'a\x1bb', 'a\u2028b'])
def test_a_feed_name_with_a_pipe_or_control_character_is_not_used(tmp_path, name):
    r, log, calls, baseline = _run(tmp_path, [(name, GOOD, 0)])
    assert r.returncode == 0
    assert _fetched(calls) == []
    assert baseline == ''
    assert 'feed #1' in log and 'rename it in the flow' in log
    # the log must not gain a line the name wrote
    assert all(re.match(r'^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d UTC ', ln) for ln in log.splitlines()), log


@pytest.mark.parametrize('layer', ['1; rm -rf /', '1/../x', '-1', '1.5', 'a', '', '1' * 7])
def test_a_layer_that_is_not_a_number_is_not_used(tmp_path, layer):
    r, log, calls, _ = _run(tmp_path, [('Feed', GOOD, layer)])
    assert _fetched(calls) == []
    assert 'Feed: the layer id is not a number' in log


# ── what must keep working ────────────────────────────────────────────────

def test_a_normal_public_https_feed_is_fetched_with_the_protocol_limits(tmp_path):
    r, log, calls, baseline = _run(tmp_path, [('CA Fire', GOOD, 0)])
    assert r.returncode == 0, r.stderr
    assert len(calls) == 1
    args = calls[0]
    assert args[args.index('--proto') + 1] == '=https,http'
    assert args[args.index('--proto-redir') + 1] == '=https,http'
    assert '--globoff' in args
    assert '--resolve' not in args                # an address literal needs no pin
    url = [a for a in args if a.startswith('http')][0]
    assert url.startswith(GOOD + '/0?f=json&_ts=')
    assert 'CA Fire: ok' in log
    assert baseline.startswith('CA Fire|')          # the cadence is still learned


def test_a_layer_given_as_a_number_or_digits_and_a_name_with_symbols_still_work(tmp_path):
    cfgs = [{'configName': 'NWS (Zones) & Co: #1', 'source': {'serviceUrl': GOOD + '/', 'layerId': '3'}},
            {'configName': 'No layer', 'source': {'serviceUrl': GOOD, 'layers': [{'layerId': 2}]}},
            {'configName': 'Default', 'source': {'serviceUrl': GOOD}}]
    r, log, calls, baseline = _run(tmp_path, None, raw_cfgs=cfgs)
    urls = _fetched(calls)
    assert [u.split('?')[0] for u in urls] == [GOOD + '/3', GOOD + '/2', GOOD + '/0']
    assert 'NWS (Zones) & Co: #1: ok' in log


def test_a_bad_feed_does_not_stop_the_good_ones(tmp_path):
    r, log, calls, _ = _run(tmp_path, [('Local', 'http://10.0.0.5/x', 0), ('a|b', GOOD, 0),
                                       ('Good', GOOD, 1)])
    assert [u.split('?')[0] for u in _fetched(calls)] == [GOOD + '/1']
    assert 'Local: feed on private address not checked' in log and 'Good: ok' in log


def test_the_flows_own_server_may_be_on_a_private_address(tmp_path):
    """The flow's own TAK server (tak_settings.serverUrl) is the one private host a feed
    may use: it is a host the operator already trusts the flow with."""
    feeds = [('Own', 'https://localhost/arcgis/rest/services/X/FeatureServer', 0),
             ('Other', 'https://127.0.0.1/arcgis/rest/services/X/FeatureServer', 0)]
    r, log, calls, _ = _run(tmp_path, feeds, tak_settings={'serverUrl': 'ssl://localhost:8089'})
    assert [u.split('?')[0] for u in _fetched(calls)] == [
        'https://localhost/arcgis/rest/services/X/FeatureServer/0']
    assert 'Own: ok' in log
    assert 'Other: feed on private address not checked' in log


def test_without_a_context_file_or_feeds_the_script_still_exits_quietly(tmp_path):
    r, log, calls, _ = _run(tmp_path, [])
    assert r.returncode == 0 and calls == [] and 'no ArcGIS feeds configured' in log


# ── the address check on its own, with the name lookup faked ─────────────────

def _address_check(monkeypatch, tmp_path, cfgs, answers, tak_settings=None):
    """Run the script's address-check program with socket.getaddrinfo answering from
    `answers` {host: [address, ...] or an exception}."""
    import socket
    text = SCRIPT.read_text(encoding='utf-8')
    prog = text.split("<<'PY' 2>/dev/null\n", 1)[1].split('\nPY\n', 1)[0]
    ctx = tmp_path / 'ctx.json'
    doc = {'arcgis_configs': cfgs}
    if tak_settings:
        doc['tak_settings'] = tak_settings
    ctx.write_text(json.dumps(doc))

    def fake_getaddrinfo(host, port, *a, **kw):
        ans = answers[host]
        if isinstance(ans, Exception):
            raise ans
        return [(socket.AF_INET6 if ':' in x else socket.AF_INET, socket.SOCK_STREAM, 6, '',
                 (x, port)) for x in ans]

    monkeypatch.setattr(socket, 'getaddrinfo', fake_getaddrinfo)
    monkeypatch.setattr(socket, 'gethostname', lambda: 'thisbox')
    monkeypatch.setattr(sys, 'argv', ['-', str(ctx)])
    out = io.StringIO()
    monkeypatch.setattr(sys, 'stdout', out)
    exec(compile(prog, 'feedwatch-check', 'exec'), {'__name__': '__main__'})
    monkeypatch.undo()
    return [ln.split('\t') for ln in out.getvalue().splitlines()]


def _cfg(url, name='F', layer=0):
    return {'configName': name, 'source': {'serviceUrl': url, 'layerId': layer}}


def test_curl_is_told_to_use_the_address_that_was_checked(monkeypatch, tmp_path):
    rows = _address_check(monkeypatch, tmp_path, [_cfg('https://gis.example.org/rest')],
                          {'gis.example.org': ['93.184.216.34', '93.184.216.35']})
    assert rows == [['OK', 'F', 'https://gis.example.org/rest', '0',
                     'gis.example.org:443:93.184.216.34,93.184.216.35']]
    rows = _address_check(monkeypatch, tmp_path, [_cfg('http://gis.example.org:8080/rest')],
                          {'gis.example.org': ['93.184.216.34']})
    assert rows[0][4] == 'gis.example.org:8080:93.184.216.34'


def test_a_name_with_one_public_and_one_private_answer_is_not_fetched(monkeypatch, tmp_path):
    rows = _address_check(monkeypatch, tmp_path, [_cfg('https://gis.example.org/rest')],
                          {'gis.example.org': ['93.184.216.34', '10.0.0.7']})
    assert rows[0][0] == 'SKIP' and 'feed on private address not checked' in rows[0][2]
    rows = _address_check(monkeypatch, tmp_path, [_cfg('https://gis.example.org/rest')],
                          {'gis.example.org': ['2606:2800:220:1:248:1893:25c8:1946', 'fe80::1']})
    assert rows[0][0] == 'SKIP'


def test_a_name_that_does_not_resolve_is_not_fetched(monkeypatch, tmp_path):
    # Red on the first version of this fix, which passed an unresolved name on to curl "as before":
    # nothing was checked, so nothing may be fetched. The log line says why.
    import socket
    rows = _address_check(monkeypatch, tmp_path, [_cfg('https://gone.example.org/rest')],
                          {'gone.example.org': socket.gaierror('no such name')})
    assert rows == [['SKIP', 'F', 'feed host name does not resolve - not fetched', '-', '-']]


@pytest.mark.parametrize('url', [
    'http://{93.184.216.34,169.254.169.254}/arcgis/rest/services/X/FeatureServer',
    'http://93.184.216.34,169.254.169.254/arcgis/rest/services/X/FeatureServer',
    'http://[1-9].example.org/arcgis/rest/services/X/FeatureServer',
    'http://{gis.example.org,metadata.internal}/x',
])
def test_a_curl_list_or_range_in_the_address_is_not_fetched(tmp_path, url):
    """Proof test, red on the first version: curl expands "{a,b}" and "[1-9]" in a URL on its own, so
    one address that passed the check could be several, none of them checked. The host name of such an
    address does not resolve, and an unresolved name is no longer passed on."""
    r, log, calls, baseline = _run(tmp_path, [('Odd', url, 0)])
    assert r.returncode == 0, r.stderr
    assert _fetched(calls) == [], 'curl was started for %s' % url
    assert 'Odd:' in log and 'not fetched' in log
    assert baseline == ''


def test_curl_never_expands_braces_or_ranges_in_the_path_either(tmp_path):
    # The host is checked, the rest of the address is not: --globoff makes curl take it literally.
    r, log, calls, _ = _run(tmp_path, [('Brace path', GOOD + '/{a,b}/[1-3]', 0)])
    assert len(calls) == 1 and '--globoff' in calls[0]


def test_a_public_ipv6_only_feed_is_fetched_without_a_pin(monkeypatch, tmp_path):
    rows = _address_check(monkeypatch, tmp_path, [_cfg('https://v6.example.org/rest')],
                          {'v6.example.org': ['2606:2800:220:1:248:1893:25c8:1946']})
    assert rows[0][0] == 'OK' and rows[0][4] == '-'


def test_this_boxs_own_name_and_the_flows_server_name_are_allowed(monkeypatch, tmp_path):
    rows = _address_check(monkeypatch, tmp_path,
                          [_cfg('https://thisbox/rest', 'A'), _cfg('https://tak.lan.example/rest', 'B'),
                           _cfg('https://other.lan.example/rest', 'C')],
                          {'thisbox': ['10.1.1.1'], 'tak.lan.example': ['10.1.1.2'],
                           'other.lan.example': ['10.1.1.3']},
                          tak_settings={'serverUrl': 'ssl://tak.lan.example:8089'})
    assert [r[0] for r in rows] == ['OK', 'OK', 'SKIP']
    assert rows[0][4] == '-' and rows[1][4] == '-'
