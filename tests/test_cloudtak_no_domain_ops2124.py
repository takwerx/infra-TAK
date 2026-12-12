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
"""CloudTAK on a box with no domain tells the truth (ops #2124).

CloudTAK's port 5000 (and tiles 5002) are bound to 127.0.0.1 only by the port policy, so on a box with
no domain the old text "Open http://<ip>:5000" and the Access card link were refused. And CloudTAK
14.6.0 and newer shows the Go Live button, which cannot work without a domain and https (the WHIP route
is on Caddy's video name; a browser gives the camera only to https pages or localhost).

The fix is text only: the deploy log and the Access card say there is no web address yet, what to do,
and (14.6.0 and newer) that Go Live needs a domain. A box with a domain is unchanged.

app.py cannot be imported in a test, so the functions are cut out of it.
"""

import ast
import json
import os
import pathlib
import re

import jinja2

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TEMPLATE = (REPO / 'templates' / 'cloudtak.html').read_text(encoding='utf-8')
TREE = ast.parse(APP)


def _cut(*names):
    src = ''
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name in names:
            src += ast.get_source_segment(APP, n) + '\n\n'
        elif isinstance(n, ast.Assign) and any(getattr(t, 'id', '') in names for t in n.targets):
            src += ast.get_source_segment(APP, n) + '\n\n'
    return src


def _needs_domain(tmp_path, settings, version='14.10.0', remote=False):
    ct = tmp_path / 'CloudTAK'
    if version:
        (ct / 'api').mkdir(parents=True, exist_ok=True)
        (ct / 'api' / 'package.json').write_text(json.dumps({'name': 'cloudtak-api', 'version': version}))
    ns = {'os': os, 're': re, 'json': json,
          '_get_cloudtak_deployment_config': lambda s: {'target_mode': 'remote' if remote else 'local'}}
    exec(compile(_cut('CLOUDTAK_GOLIVE_MIN_VERSION', '_cloudtak_tree_version',
                      '_cloudtak_go_live_needs_domain'), 'app.py', 'exec'), ns)
    return ns['_cloudtak_go_live_needs_domain'](settings, str(ct))


# ---- when the "Go Live needs a domain" text applies ----------------------------------------------

def test_go_live_needs_a_domain_on_a_local_14_6_or_newer_box_with_no_domain(tmp_path):
    for v in ('14.6.0', '14.10.0', '15.0.0'):
        assert _needs_domain(tmp_path / v, {'fqdn': ''}, v) is True
        assert _needs_domain(tmp_path / (v + 'b'), {}, v) is True
        assert _needs_domain(tmp_path / (v + 'c'), {'fqdn': '  '}, v) is True


def test_nothing_to_say_when_there_is_a_domain(tmp_path):
    assert _needs_domain(tmp_path, {'fqdn': 'example.net'}) is False


def test_nothing_to_say_on_a_cloudtak_without_go_live_or_a_checkout_or_a_remote_one(tmp_path):
    assert _needs_domain(tmp_path / 'a', {'fqdn': ''}, '14.5.2') is False      # the old pin: no Go Live
    assert _needs_domain(tmp_path / 'b', {'fqdn': ''}, None) is False          # no checkout to read
    assert _needs_domain(tmp_path / 'c', {'fqdn': ''}, 'not-a-version') is False
    assert _needs_domain(tmp_path / 'd', {'fqdn': ''}, '14.10.0', remote=True) is False


# ---- the console page ----------------------------------------------------------------------------

def _access_card(settings, needs_domain):
    marker = TEMPLATE.index('<!-- Access (only when install/deploy is complete) -->')
    start = TEMPLATE.rindex('{% if cloudtak.running and not deploying %}', 0, marker)   # the card's own if
    end = TEMPLATE.index('<!-- v10.3.4 W9', marker)
    end = TEMPLATE.rindex('{% if cloudtak.running and not deploying %}', 0, end)        # the next card's if
    tpl = jinja2.Environment().from_string(TEMPLATE[start:end])
    return tpl.render(settings=settings, cloudtak={'running': True}, deploying=False,
                      cloudtak_cfg={'target_mode': 'local', 'remote': {}},
                      cloudtak_go_live_needs_domain=needs_domain)


def test_card_with_no_domain_does_not_offer_the_refused_links():
    html = _access_card({'fqdn': '', 'server_ip': '203.0.113.7'}, True)
    assert '<a href="http://203.0.113.7:5000"' not in html          # no link to a refused address
    assert 'href="http://' not in html
    assert 'Tile Server' not in html                                  # 5002 is loopback too
    assert 'No web address yet' in html
    assert 'Set a domain in Settings, then Redeploy CloudTAK' in html


def test_card_says_go_live_needs_a_domain_only_when_it_applies():
    assert 'id="ct-go-live-needs-domain"' in _access_card({'fqdn': '', 'server_ip': '203.0.113.7'}, True)
    assert 'id="ct-go-live-needs-domain"' not in _access_card({'fqdn': '', 'server_ip': '203.0.113.7'}, False)


def test_card_with_a_domain_is_unchanged():
    html = _access_card({'fqdn': 'example.net', 'server_ip': '203.0.113.7'}, False)
    assert 'href="https://map.example.net"' in html
    assert re.search(r'>https://tiles\.map\.example\.net<', html)      # the Tile Server value, whole
    assert 'href="https://video.example.net"' in html
    assert 'No web address' not in html and 'Go Live' not in html
    # even if the flag were wrongly true, a box with a domain never shows the no-domain text
    html2 = _access_card({'fqdn': 'example.net', 'server_ip': '203.0.113.7'}, True)
    assert 'No web address' not in html2 and 'ct-go-live-needs-domain' not in html2


# ---- the deploy log and the wiring ---------------------------------------------------------------

def test_deploy_log_no_longer_points_at_the_refused_address():
    assert 'Open http://{server_ip}:5000' not in APP
    i = APP.index("plog(f\"{ready_emoji} CloudTAK {ready_verb}! It has no web address yet")
    block = APP[i:i + 900]
    assert 'does not open' in block and 'Redeploy CloudTAK' in block
    assert '_cloudtak_go_live_needs_domain(settings, cloudtak_dir)' in block


def test_caddy_skip_line_does_not_say_access_via_port_5000():
    # Found on the box test (ops #2124): Step 7 of the deploy log still said "access via port 5000".
    assert 'skipping Caddy (access via port 5000)' not in APP
    assert 'No domain configured \u2014 skipping Caddy (no web address until a domain is set)' in APP


def test_page_view_passes_the_flag_to_the_template():
    i = APP.index('def cloudtak_page():')
    j = APP.index("@app.route('/cloudtak/page.js')", i)
    assert 'cloudtak_go_live_needs_domain=_cloudtak_go_live_needs_domain(settings)' in APP[i:j]


def test_the_port_policy_the_text_describes_is_real():
    # The text says port 5000 is private. That is only true while the policy rewrites it to loopback.
    assert "r'\\g<1>\"127.0.0.1:5000:5000\"'" in APP
    assert 5000 in ast.literal_eval(re.search(r'^CLOUDTAK_FW_DENY = (\([^)]*\))', APP, re.M).group(1))
