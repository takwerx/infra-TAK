# SPDX-License-Identifier: AGPL-3.0-or-later
"""The public Federation Hub page never goes to the hub's port 9100 (ops #3012).

The hub asks every visitor of port 9100 for a client certificate. Caddy has none, so a saved web port
9100 gave a 502 on the public page. The console reads a saved 9100 as 8080, the hub's plain web port.

app.py cannot be imported in a test, so the config helper and the lines of generate_caddyfile that
write the hub's upstream are run from its text: the code under test is the shipped text.
"""
import pathlib
import textwrap

import app_ns
import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TEMPLATE = (REPO / 'templates' / 'fedhub.html').read_text(encoding='utf-8')
HOST = '203.0.113.7'


def _config(saved):
    ns = app_ns.load('_get_fedhub_deployment_config', _takserver_installed_local=lambda: False)
    deployment = {'target_mode': 'remote', 'deployed': True, 'remote': {'host': HOST}}
    deployment.update(saved)
    return ns['_get_fedhub_deployment_config']({'fedhub_deployment': deployment})


def _reverse_proxy(saved):
    """The Federation Hub `reverse_proxy` block that generate_caddyfile writes for these settings."""
    start = APP.rindex('\n', 0, APP.index("fh_port = int(fhcfg.get('web_ui_port')")) + 1
    end = APP.index('# Fed Hub: Caddy forward_auth', start)
    end = APP.rindex('\n', 0, end) + 1
    ns = app_ns.load(fhcfg=_config(saved), fh_remote=HOST, settings={})
    exec(compile(textwrap.dedent(APP[start:end]), 'app.py', 'exec'), ns)
    return '\n'.join(ns['fh_rp_block'])


@pytest.mark.parametrize('saved', [9100, '9100'])
def test_a_saved_9100_reaches_the_hub_on_8080(saved):
    assert _config({'web_ui_port': saved})['web_ui_port'] == 8080
    block = _reverse_proxy({'web_ui_port': saved})
    assert f'reverse_proxy http://{HOST}:8080 {{' in block
    assert '9100' not in block
    assert 'tls' not in block


@pytest.mark.parametrize('saved', [{}, {'web_ui_port': None}, {'web_ui_port': ''}])
def test_no_saved_port_is_8080(saved):
    assert f'reverse_proxy http://{HOST}:8080 {{' in _reverse_proxy(saved)


@pytest.mark.parametrize('saved,upstream', [
    (8080, f'http://{HOST}:8080'),
    (8000, f'http://{HOST}:8000'),
    (8446, f'https://{HOST}:8446'),
])
def test_other_saved_ports_are_kept(saved, upstream):
    assert f'reverse_proxy {upstream} {{' in _reverse_proxy({'web_ui_port': saved})


def test_the_port_field_says_why_9100_is_not_used():
    field = TEMPLATE.index('id="fedhub-web-ui-port"')
    hint = TEMPLATE[field:TEMPLATE.index('</div>', field)]
    assert '9100' in hint and 'client certificate' in hint
