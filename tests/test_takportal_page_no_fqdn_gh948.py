# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Michael Leckliter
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
"""TAK Portal console page on a box with no domain (public #948, ops #1821).

The Access card builds the TAK Portal button link. With no `fqdn` set it used
`str(portal_port)`. `str` does not exist inside a Jinja template, so the whole
page failed with `jinja2.exceptions.UndefinedError: 'str' is undefined` (HTTP
500) on every box that has no domain. Boxes with a domain never reach that
branch, which is why it went unseen.

These render the real template, because what matters is the page an operator
gets. A second test scans every template for Python-only builtins, so the same
slip cannot hide in another page.
"""

import pathlib

import pytest

jinja2 = pytest.importorskip("jinja2", reason="jinja2 not installed")
from jinja2 import nodes  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[1]
TEMPLATES = ROOT / "templates"


def _env():
    return jinja2.Environment(
        loader=jinja2.FileSystemLoader(str(TEMPLATES)),
        undefined=jinja2.ChainableUndefined,
    )


def _render(settings, portal_port="3000"):
    # The same arguments takportal_page() hands to render_template().
    return _env().get_template("takportal.html").render(
        settings=settings,
        portal={"installed": True, "running": True},
        container_info={},
        portal_port=portal_port,
        portal_version="",
        portal_update_available=False,
        portal_latest="",
        portal_release_notes_url="",
        portal_beta_mode=False,
        portal_channel="release",
        takportal_deploy_cfg={},
        channel_info={"newer": False},
        can_install_unvetted=False,
        authentik_base_url="https://auth.example.test",
        takserver_base_url="https://tak.example.test",
        version="0",
        deploying=False,
        deploy_done=False,
        service_url=lambda name: "https://portal.example.test",
    )


def test_page_renders_with_no_fqdn_and_links_to_ip_and_port():
    html = _render({"fqdn": "", "server_ip": "10.0.0.5"}, portal_port="3000")
    assert 'href="http://10.0.0.5:3000"' in html
    assert "TAK Portal :3000" in html


def test_page_renders_with_no_fqdn_and_a_custom_port():
    html = _render({"fqdn": "", "server_ip": "10.0.0.5"}, portal_port="3456")
    assert 'href="http://10.0.0.5:3456"' in html


def test_page_renders_with_no_fqdn_and_no_server_ip():
    # A box that has not stored its IP yet must still get a page, not a 500.
    html = _render({"fqdn": ""}, portal_port="3000")
    assert "TAK Portal" in html


def test_page_with_fqdn_still_links_to_the_domain():
    html = _render({"fqdn": "tak.example.test", "server_ip": "10.0.0.5"})
    assert 'href="https://portal.example.test"' in html
    assert "TAK Portal :3000" not in html


# Names a Python programmer reaches for, none of which Jinja provides.
# (Jinja's own globals are range, dict, lipsum, cycler, joiner and namespace.)
PYTHON_ONLY = {
    "str", "int", "len", "float", "bool", "list", "set", "tuple", "sorted",
    "max", "min", "sum", "any", "all", "isinstance", "getattr", "hasattr",
    "print", "repr", "abs", "round", "enumerate", "zip", "map", "filter",
    "type", "open",
}


def test_no_template_calls_a_python_only_builtin():
    env = jinja2.Environment(loader=jinja2.FileSystemLoader(str(TEMPLATES)))
    hits = []
    for path in sorted(TEMPLATES.rglob("*.html")):
        tree = env.parse(path.read_text(encoding="utf-8"))
        for call in tree.find_all(nodes.Call):
            if isinstance(call.node, nodes.Name) and call.node.name in PYTHON_ONLY:
                hits.append(f"{path.relative_to(ROOT)}:{call.lineno} {call.node.name}()")
    assert not hits, (
        "Jinja has no Python builtins; use a filter (|string, |int, |length) "
        "or pass the value from the view: " + ", ".join(hits)
    )
