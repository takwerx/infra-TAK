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
"""ops #2510 — the console password page loads its own fonts and logo through Caddy.

With Authentik installed, the generated Caddyfile lets `/login*` through with no forward_auth.
The page itself loads `/static/fonts/fonts.css` (and its font files) and `/static/takwerx-logo.png`.
Those were not on the bypass, so a signed-out browser got a 302 to the Authentik sign-in for each
of them: broken logo, fallback font. The fix lists exactly the page's own files, not all of /static.

app.py cannot be imported in a test, so the list is read from the shipped text, and the generator
is checked as text.
"""

import ast
import fnmatch
import pathlib
import re

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')


def _public_paths():
    for n in ast.parse(APP).body:
        if isinstance(n, ast.Assign) and any(getattr(t, 'id', None) == '_CONSOLE_LOGIN_PUBLIC_PATHS'
                                             for t in n.targets):
            return ast.literal_eval(n.value)
    raise AssertionError('_CONSOLE_LOGIN_PUBLIC_PATHS not found at module level in app.py')


def _is_public(path):
    return any(fnmatch.fnmatchcase(path, p) for p in _public_paths())


def _login_page_static_paths():
    """Every /static path login.html loads, plus the files fonts.css pulls in, plus the logo."""
    html = (REPO / 'templates' / 'login.html').read_text(encoding='utf-8')
    paths = set(re.findall(r'''(?:href|src)=["'](/static/[^"'?#]+)''', html))
    for css in [p for p in paths if p.endswith('.css')]:
        body = (REPO / css.lstrip('/')).read_text(encoding='utf-8')
        paths.update(re.findall(r'''url\(\s*["']?(/static/[^"')?#]+)''', body))
    logo = re.search(r'^LOGIN_LOGO_FILENAME\s*=\s*"([^"]+)"', APP, re.M).group(1)
    paths.add('/static/' + logo)
    return paths


def test_login_page_loads_the_fonts_and_the_logo():
    paths = _login_page_static_paths()
    assert '/static/fonts/fonts.css' in paths and '/static/takwerx-logo.png' in paths
    assert any(p.endswith('.woff2') for p in paths), 'fonts.css lists no font files'
    missing = sorted(p for p in paths if not _is_public(p))
    assert not missing, f'the login page loads these, Caddy would send them to Authentik: {missing}'


def test_login_page_itself_stays_public():
    assert _is_public('/login') and _is_public('/login/')


def test_the_bypass_is_not_all_of_static():
    for private in ('/static/guarddog.js', '/static/takserver.js', '/static/firewall.js',
                    '/static/logos/anything.png', '/static/authentik-branding/x.css',
                    '/api/metrics', '/console'):
        assert not _is_public(private), private
    assert '/static/*' not in _public_paths()


def test_generator_uses_the_list_for_the_login_route_only_when_not_hardened():
    gen = APP[APP.index('def generate_caddyfile('):]
    i_guard = gen.index('if not _w1_console_locked():')
    i_match = gen.index("@console_login_public path {' '.join(_CONSOLE_LOGIN_PUBLIC_PATHS)}")
    i_route = gen.index('route @console_login_public {')
    i_sso = gen.index('@needs_sso {')
    # Inside the posture guard (Hardened drops the bypass), and before forward_auth.
    assert i_guard < i_match < i_route < i_sso
    assert 'route /login* {' not in gen
    # The bypassed route is a plain proxy to the console: no forward_auth in it.
    block = gen[i_route:gen.index('route {', i_route)]
    assert 'forward_auth' not in block and 'reverse_proxy 127.0.0.1:5001' in block
