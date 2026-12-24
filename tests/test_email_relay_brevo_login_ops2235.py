# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""A Brevo 535 is explained in plain words, and the Guard Dog test email does not claim
"handed to Brevo" over a rejected login (ops #2235, GH #1091).

Postfix accepts mail on localhost:25 even when Brevo answers 535, so the test email looked
fine while 8 messages sat in the queue. Functions are cut out of app.py.
"""
import pathlib
import re
import time
import types

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')


def _cut(name):
    return re.search(rf'^def {name}\(.*?(?=^\S)', APP, re.S | re.M).group(0)


CONSTS = APP[APP.index('EMAIL_RELAY_STUCK_MIN ='):APP.index('def _parse_postqueue')]
BREVO_Q = ('-Queue ID-  --Size-- ----Arrival Time---- -Sender/Recipient-------\n'
           'A1B2C3D4E5    1203 Mon Dec 14 17:00:01  nonreply@tak.example.com\n'
           '(SASL authentication failed; server smtp-relay.brevo.com[1.179.118.1] said: '
           '535 5.7.8 Authentication failed)\n'
           '                                         ops@example.com\n\n'
           '-- 1 Kbytes in 1 Request.\n')


def _problem(provider):
    n = {'re': re}
    exec(CONSTS, n)
    exec(_cut('_parse_postqueue'), n)
    exec(_cut('_email_relay_problem'), n)
    count, reasons = n['_parse_postqueue'](BREVO_Q)
    return n['_email_relay_problem'](True, 'active', count, reasons, provider)


def test_brevo_535_names_the_smtp_login_and_key():
    p = _problem('brevo')
    assert p['kind'] == 'login'
    assert re.search(r'usually looks like name@smtp-brevo\.com', p['fix']) and 'SMTP key' in p['fix'] and 'API key' in p['fix']
    assert 'Switch Provider' in p['fix']
    assert '535 5.7.8 Authentication failed' in p['detail']


def test_other_providers_keep_the_general_advice():
    for prov in ('', 'smtp2go', 'custom'):
        p = _problem(prov)
        assert 'app password' in p['fix'] and 'smtp-brevo' not in p['fix']


def _route(health):
    """guarddog_test_email with the relay, settings and health check faked."""
    calls = []
    n = {
        'request': types.SimpleNamespace(json={'to': 'ops@example.com'}),
        'jsonify': lambda d, *a: (d, *a),
        'load_settings': lambda: {'guarddog_alert_email': 'ops@example.com'},
        '_alert_email_rejects': lambda a: [],
        '_alert_email_save_error': lambda v, **k: '',   # ops #2385: the route now checks the address first
        '_gd_delivery_mark_ok': lambda *a, **k: None,
        '_safe_alert_email_list': lambda a: a,
        '_guarddog_send_alert_email_via_relay': lambda *a, **k: calls.append(a),
        '_gd_alerts_pause_state': lambda s=None: (False, ''),
        'mod_registry': types.SimpleNamespace(emailrelay=types.SimpleNamespace(
            accepted_message=lambda s, t: f'Handed to Brevo for delivery to {t}.')),
        'time': types.SimpleNamespace(sleep=lambda s: None),
        '_email_relay_health': health if callable(health) else (lambda s=None, force=False: health),
    }
    src = _cut('guarddog_test_email')
    exec(src, n)
    return n['guarddog_test_email']()


def test_test_email_reports_a_rejected_login_instead_of_handed_over():
    body = _route({'ok': False, 'kind': 'login', 'queued': 1,
                   'headline': "Your mail provider is rejecting this machine's email login",
                   'fix': 'Brevo needs the SMTP login'})
    d = body[0] if isinstance(body, tuple) else body
    assert d['success'] is False and 'rejecting' in d['error'] and 'SMTP login' in d['error']


def test_test_email_with_a_clean_queue_still_says_handed_over():
    d = _route({'ok': True, 'queued': 0, 'configured': True})
    d = d[0] if isinstance(d, tuple) else d
    assert d['success'] is True and 'Handed to Brevo' in d['message']


def test_test_email_ignores_a_failed_look():
    def boom(s=None, force=False):
        raise RuntimeError('postqueue failed')
    d = _route(boom)
    d = d[0] if isinstance(d, tuple) else d
    assert d['success'] is True
