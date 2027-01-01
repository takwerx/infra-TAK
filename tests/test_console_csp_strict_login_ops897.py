# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""ops #897 (4b): the login page runs no inline script, so its CSP allows none.

Every console page had `script-src 'self' 'unsafe-inline'`. The login page has no inline
script, no inline handler and no `javascript:` link, so it now gets `script-src 'self'` only.
Page by page: a response is strict only when every template it rendered is in
`_CSP_STRICT_TEMPLATES`. Every other response keeps today's policy.

This test runs the real code from app.py (the strict set, the render hook, the header hook)
in a small Flask app with the console's own templates folder, and checks:

  1. the login page is strict; another page, a page from a string, JSON, a redirect and a
     response that rendered the login page plus another page keep 'unsafe-inline';
  2. every template in the strict set is fit for it: no inline <script>, no on*= handler,
     no javascript: URL, and no extends/include/import (those templates would render with
     it but would not show in the check);
  3. the other directives are the same on the strict page as on every other page.
"""
import ast
import pathlib
import re

import jinja2
import pytest
from flask import Flask, g, jsonify, redirect, render_template, render_template_string, request, template_rendered

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TEMPLATES = REPO / 'templates'


def _nodes():
    """The `_CSP_STRICT_TEMPLATES = ...` node and the apply_security_headers node of app.py."""
    body = ast.parse(APP).body
    start = [n for n in body if isinstance(n, ast.Assign)
             and any(isinstance(t, ast.Name) and t.id == '_CSP_STRICT_TEMPLATES' for t in n.targets)]
    end = [n for n in body if isinstance(n, ast.FunctionDef) and n.name == 'apply_security_headers']
    assert len(start) == 1 and len(end) == 1, 'ops #897 4b: the strict set or the header hook is gone from app.py'
    return start[0], end[0]


def _block():
    """app.py source from the strict set to the end of apply_security_headers (with the render hook
    between them, decorators and all)."""
    start, end = _nodes()
    return '\n'.join(APP.split('\n')[start.lineno - 1:end.end_lineno])


def _strict_set():
    ns = {}
    exec(compile(ast.get_source_segment(APP, _nodes()[0]), 'app.py', 'exec'), ns)
    return ns['_CSP_STRICT_TEMPLATES']


@pytest.fixture(scope='module')
def client():
    app = Flask(__name__, template_folder=str(TEMPLATES))
    app.jinja_env.loader = jinja2.ChoiceLoader([
        jinja2.FileSystemLoader(str(TEMPLATES)),
        jinja2.DictLoader({'_other_page.html': '<p>another page</p>'}),
    ])
    ns = {'app': app, 'g': g, 'request': request, 'template_rendered': template_rendered}
    exec(compile(_block(), 'app.py', 'exec'), ns)

    ctx = {'error': None, 'login_logo_url': None, 'version': '0', 'source_url': '/'}

    @app.route('/login')
    def login():
        return render_template('login.html', **ctx)

    @app.route('/login-403')
    def login_403():
        return render_template('login.html', **dict(ctx, error='not an admin')), 403

    @app.route('/other')
    def other():
        return render_template('_other_page.html')

    @app.route('/string')
    def string():
        return render_template_string('<p>from a string</p>')

    @app.route('/json')
    def json_():
        return jsonify(ok=True)

    @app.route('/redirect')
    def redirect_():
        return redirect('/login')

    @app.route('/login-and-other')
    def login_and_other():
        return render_template('login.html', **ctx) + render_template('_other_page.html')

    return app.test_client()


def _script_src(resp):
    for part in resp.headers['Content-Security-Policy'].split(';'):
        words = part.split()
        if words and words[0] == 'script-src':
            return sorted(words[1:])
    raise AssertionError('no script-src')


def _csp(resp):
    out = {}
    for part in resp.headers['Content-Security-Policy'].split(';'):
        words = part.split()
        if words:
            out[words[0]] = words[1:]
    return out


def test_login_is_in_the_strict_set():
    assert 'login.html' in _strict_set()


@pytest.mark.parametrize('path', ['/login', '/login-403'])
def test_login_page_gets_script_src_self_only(client, path):
    resp = client.get(path)
    assert b'name="password"' in resp.data
    assert _script_src(resp) == ["'self'"]


@pytest.mark.parametrize('path', ['/other', '/string', '/json', '/redirect', '/login-and-other'])
def test_every_other_response_keeps_unsafe_inline(client, path):
    assert _script_src(client.get(path)) == ["'self'", "'unsafe-inline'"]


def test_the_other_directives_do_not_change_on_the_strict_page(client):
    strict, loose = _csp(client.get('/login')), _csp(client.get('/other'))
    strict.pop('script-src'), loose.pop('script-src')
    assert strict == loose


def test_a_request_after_the_login_page_does_not_inherit_it(client):
    client.get('/login')
    assert _script_src(client.get('/json')) == ["'self'", "'unsafe-inline'"]


# What a strict page must not have. Each would stop working under script-src 'self'
# (or, for a template that pulls in another, would hide one that does).
_UNFIT = [
    ('an inline <script> (no src)', re.compile(r'<script\b(?![^>]*\bsrc\s*=)[^>]*>', re.I)),
    ('an inline on*= handler', re.compile(r'<[a-z][^>]*\son[a-z]+\s*=', re.I)),
    ('a javascript: URL', re.compile(r'javascript\s*:', re.I)),
    ('a template that pulls in another', re.compile(r'\{%-?\s*(extends|include|import|from)\b')),
]


@pytest.mark.parametrize('name', sorted(_strict_set()))
@pytest.mark.parametrize('what,pattern', _UNFIT, ids=[w for w, _ in _UNFIT])
def test_every_strict_template_is_fit_for_it(name, what, pattern):
    text = (TEMPLATES / name).read_text(encoding='utf-8')
    hits = ['%s:%d: %s' % (name, n, line.strip()[:120])
            for n, line in enumerate(text.split('\n'), 1) if pattern.search(line)]
    assert not hits, ('%s in a page with script-src \'self\' only (ops #897 4b). Move it to a file in '
                      '/static and bind it there, or take the page out of _CSP_STRICT_TEMPLATES.\n' % what
                      ) + '\n'.join(hits)
