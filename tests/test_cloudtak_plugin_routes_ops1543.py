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
"""ops #1543: the route check must not count a test file, or a call to another service, as a CloudTAK call.

Mon Nov 30, 2026: the nightly went red on Search Containment 1.0.1. It added lib/wisar.ts, the client
for the separate WiSAR service (base address from the Incident Manager `wisarUrl` setting, default
https://wisar.clpdevtak.com), plus lib/wisar.test.ts. Five `/api/v1/...` strings were counted as CloudTAK
calls and CloudTAK has no /api/v1. Test files are never in the built app, and the WiSAR address is not
CloudTAK. The check now reads no `*.test.*` / `*.spec.*` file, and a plugin may list in manifest.json
`other_host` (file + path + why) for calls that go to another service. A call that is NOT listed, and a
CloudTAK call inside the listed file, stay red.
"""

import importlib.util
import json
import pathlib

REPO = pathlib.Path(__file__).resolve().parent.parent
CI = REPO / '.github' / 'ci' / 'cloudtak_plugins'

_spec = importlib.util.spec_from_file_location('bundle_check', CI / 'bundle_check.py')
bc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bc)

# What the plugin's two WiSAR files hold (shortened from clptak/cloudtak-plugin-search-containment 1.0.2).
WISAR_TS = (
    "const API_PREFIX = '/api/v1';\n"
    "export function createWisarClient(opts) {\n"
    "    const base = normalizeBaseUrl(opts.baseUrl);\n"
    "    function url(pathOrHref) {\n"
    "        if (pathOrHref.startsWith(API_PREFIX + '/')) return new URL(pathOrHref, base + '/').toString();\n"
    "        return `${base}${API_PREFIX}${pathOrHref}`;\n"
    "    }\n"
    "}\n")
WISAR_TEST_TS = (
    "const j = { links: { self: '/api/v1/jobs/11111111-2222-3333-4444-555555555555' } };\n"
    "const o = { href: '/api/v1/jobs/j1/outputs/contours.geojson' };\n")
OTHER_HOST = [{'file': 'lib/wisar.ts', 'path': '/api/v1',
               'why': 'the WiSAR service, a separate host set in the Incident Manager settings (test)'}]


def _write(root, rel, text):
    f = pathlib.Path(root, rel)
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(text, encoding='utf-8')


def _plugin(tmp_path, files):
    root = tmp_path / 'plugin'
    for rel, text in files.items():
        _write(root, rel, text)
    return root


def _ct(tmp_path):
    root = tmp_path / 'ct'
    _write(root, 'api/stateless/routes/profile.ts',
           "export default async function router(schema) {\n    await schema.get('/profile', {}, async () => {});\n}\n")
    return root


def _check(plugin_root, ct_root, **extra):
    calls, unread = bc.derive_calls(plugin_root)
    entry = {'name': 'Fake', 'key': 'fake', 'calls': calls, 'unread': unread, **extra}
    return bc.verify_routes({'plugins': [entry]}, bc.cloudtak_routes(ct_root))


def test_test_files_are_not_read_wherever_they_sit(tmp_path):
    plugin = _plugin(tmp_path, {
        'lib/a.ts': "await std('/api/profile');\n",
        'lib/a.test.ts': "await std('/api/only/in/a/test');\n",
        'lib/b.spec.js': "await std('/api/only/in/a/spec');\n",
        'lib/c.test.mjs': "await std('/api/only/in/a/mjs/test');\n"})
    assert [c['path'] for c in bc.derive_calls(plugin)[0]] == ['/api/profile']


def test_a_file_that_only_has_test_in_its_name_is_still_read(tmp_path):
    plugin = _plugin(tmp_path, {'lib/testing.ts': "await std('/api/gone/for/real');\n",
                                'lib/latest.ts': "await std('/api/also/gone');\n"})
    assert sorted(c['path'] for c in bc.derive_calls(plugin)[0]) == ['/api/also/gone', '/api/gone/for/real']


def test_search_containment_wisar_files_are_green_with_the_other_host_entry(tmp_path):
    plugin = _plugin(tmp_path, {'lib/wisar.ts': WISAR_TS, 'lib/wisar.test.ts': WISAR_TEST_TS,
                                'lib/p.ts': "await std('/api/profile');\n"})
    lines, problems = _check(plugin, _ct(tmp_path), other_host=OTHER_HOST)
    assert problems == 0, lines
    other = [ln for ln in lines if ln.startswith('other')]
    assert len(other) == 1 and 'lib/wisar.ts' in other[0] and 'not checked' in other[0]
    assert 'the WiSAR service, a separate host' in other[0]
    assert any(ln.startswith('ok') and 'all 1 CloudTAK API calls' in ln for ln in lines)


def test_the_wisar_call_is_red_without_the_entry(tmp_path):
    plugin = _plugin(tmp_path, {'lib/wisar.ts': WISAR_TS})
    lines, problems = _check(plugin, _ct(tmp_path))
    assert problems == 1 and 'lib/wisar.ts' in [ln for ln in lines if ln.startswith('FAIL')][0]


def test_a_cloudtak_call_in_the_listed_file_or_a_new_path_stays_red(tmp_path):
    plugin = _plugin(tmp_path, {
        'lib/wisar.ts': WISAR_TS + "await std('/api/gone/in/wisar');\n",
        'lib/other.ts': "await std('/api/v1/jobs/x');\n"})
    lines, problems = _check(plugin, _ct(tmp_path), other_host=OTHER_HOST)
    failed = [ln for ln in lines if ln.startswith('FAIL')]
    assert problems == 2
    assert any('/api/gone/in/wisar' in ln and 'lib/wisar.ts' in ln for ln in failed)
    assert any('/api/v1/jobs/x' in ln and 'lib/other.ts' in ln for ln in failed)


def test_an_other_host_entry_for_a_path_that_exists_in_cloudtak_hides_nothing(tmp_path):
    plugin = _plugin(tmp_path, {'lib/wisar.ts': "await std('/api/profile');\n"})
    lines, problems = _check(plugin, _ct(tmp_path), other_host=[
        {'file': 'lib/wisar.ts', 'path': '/api/v1', 'why': 'test'}])
    assert problems == 0 and not [ln for ln in lines if ln.startswith('other')]


def test_the_expectation_carries_other_host(tmp_path):
    plugin = _plugin(tmp_path, {'index.ts': ("export const a = this.api.menu.add({ key: 'k', label: 'L' });\n"
                                             "await std('/api/profile');\n")})
    e = bc.plugin_expectation({'key': 'k', 'name': 'K', 'install_dir': 'k', 'other_host': OTHER_HOST}, plugin)
    assert e['other_host'] == OTHER_HOST


def test_search_containment_in_the_manifest_lists_only_its_wisar_client():
    p = next(x for x in bc.load_manifest() if x['key'] == 'search-containment')
    assert [(o['file'], o['path']) for o in p['other_host']] == [('lib/wisar.ts', '/api/v1')]


def test_every_other_host_entry_in_the_manifest_has_a_reason():
    for p in bc.load_manifest():
        for o in p.get('other_host', []):
            assert o.get('why', '').strip(), f"{p['key']}: an other-host entry needs a reason (why)"
            assert o['file'].endswith(('.ts', '.js', '.mjs', '.vue')) and not o['file'].startswith('/')
            assert o['path'].startswith('/api/')
            assert '.test.' not in o['file'], 'test files are skipped already; list the real source file'


def test_readme_explains_other_host_and_skipped_test_files():
    text = (CI / 'README.md').read_text(encoding='utf-8')
    assert 'other_host' in text and '.test.' in text


def test_manifest_still_parses_as_json():
    json.loads((CI / 'manifest.json').read_text(encoding='utf-8'))
