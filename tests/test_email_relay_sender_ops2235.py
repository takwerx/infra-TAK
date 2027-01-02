# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""A rejected From address (Brevo `451 4.0.0 Invalid from`) is explained in plain words, and the
Guard Dog test email does not claim "handed to Brevo" over it (ops #2235, GH #1091).

The login works, so this is not the 535 case. The user typed nonreply@ops1.cmftak.com while only
cmftak.com is authenticated in Brevo. Before this change the banner said only "piling up".
Functions are cut out of app.py.
"""
import pathlib
import re
import types

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
BANNER = (REPO / 'templates' / '_relay_health_banner.html').read_text(encoding='utf-8')


def _cut(name):
    return re.search(rf'^def {name}\(.*?(?=^\S)', APP, re.S | re.M).group(0)


CONSTS = APP[APP.index('EMAIL_RELAY_STUCK_MIN ='):APP.index('def _parse_postqueue')]


def _queue(reason, n=1):
    body = ('-Queue ID-  --Size-- ----Arrival Time---- -Sender/Recipient-------\n')
    for i in range(n):
        body += (f'A1B2C3D4E{i}    1203 Sat Dec 19 19:00:01  nonreply@ops1.cmftak.com\n'
                 f'({reason})\n'
                 '                                         ops@example.com\n\n')
    return body + f'-- {n} Kbytes in {n} Request.\n'


BREVO_INVALID_FROM = _queue('host smtp-relay.brevo.com[1.179.118.1] said: 451 4.0.0 Invalid from '
                            '(in reply to MAIL FROM command)')
BREVO_535 = _queue('SASL authentication failed; server smtp-relay.brevo.com[1.179.118.1] said: '
                   '535 5.7.8 Authentication failed')
OTHER_REJECT = _queue('host mail.example.net[1.2.3.4] said: 553 5.7.1 <x@y.test>: Sender address '
                      'rejected: not owned by user')
TIMEOUT_Q = _queue('connect to smtp-relay.brevo.com[1.2.3.4]:587: Connection timed out', n=6)


def _problem(queue, provider='brevo', from_addr='nonreply@ops1.cmftak.com', state='active'):
    n = {'re': re}
    exec(CONSTS, n)
    exec(_cut('_parse_postqueue'), n)
    exec(_cut('_email_relay_problem'), n)
    count, reasons = n['_parse_postqueue'](queue)
    return n['_email_relay_problem'](True, state, count, reasons, provider, from_addr)


def test_brevo_invalid_from_names_the_address_and_the_fix():
    p = _problem(BREVO_INVALID_FROM)
    assert p and p['kind'] == 'sender'
    assert 'From address' in p['headline']
    assert re.search(r'nonreply@ops1\.cmftak\.com', p['detail']) and '451 4.0.0 Invalid from' in p['detail']
    assert 'authenticated' in p['fix'] and re.search(r'ops1\.cmftak\.com', p['fix']) and 'Switch Provider' in p['fix']


def test_apex_domain_address_gets_no_sub_name_hint():
    p = _problem(BREVO_INVALID_FROM, from_addr='nonreply@cmftak.com')
    assert p['kind'] == 'sender' and 'sub-name' not in p['fix']


def test_missing_from_address_still_gives_advice():
    for fa in ('', None, 'not-an-address'):
        p = _problem(BREVO_INVALID_FROM, from_addr=fa)
        assert p['kind'] == 'sender' and 'Your From address is' not in p['detail']
        assert 'Switch Provider' in p['fix']


def test_other_providers_get_general_advice():
    p = _problem(OTHER_REJECT, provider='custom')
    assert p['kind'] == 'sender'
    assert 'Brevo' not in p['fix'] and 'verified' in p['fix']


def test_a_login_failure_wins_over_a_rejected_sender():
    p = _problem(BREVO_535 + BREVO_INVALID_FROM)
    assert p['kind'] == 'login'


def test_other_stuck_reasons_are_unchanged():
    p = _problem(TIMEOUT_Q)
    assert p['kind'] == 'unreachable'


def test_stopped_postfix_and_no_relay_are_unchanged():
    assert _problem(BREVO_INVALID_FROM, state='inactive')['kind'] == 'stopped'
    n = {'re': re}
    exec(CONSTS, n)
    exec(_cut('_email_relay_problem'), n)
    assert n['_email_relay_problem'](False, 'active', 3, ['Invalid from']) is None


def test_health_check_passes_the_saved_from_address():
    assert re.search(r"_email_relay_problem\(True, state, queued, reasons,.*?from_addr'\)", _cut('_email_relay_health'), re.S)


def test_banner_hides_retry_for_a_sender_problem():
    assert "d.kind==='sender'" in BANNER


def _route(health):
    """guarddog_test_email with the relay, settings and health check faked."""
    n = {
        'request': types.SimpleNamespace(json={'to': 'ops@example.com'}),
        'jsonify': lambda d, *a: (d, *a),
        'load_settings': lambda: {'guarddog_alert_email': 'ops@example.com'},
        '_alert_email_rejects': lambda a: [],
        '_alert_email_save_error': lambda v, **k: '',   # ops #2385: the route now checks the address first
        '_gd_delivery_mark_ok': lambda *a, **k: None,
        '_safe_alert_email_list': lambda a: a,
        '_guarddog_send_alert_email_via_relay': lambda *a, **k: None,
        '_gd_alerts_pause_state': lambda s=None: (False, ''),
        'mod_registry': types.SimpleNamespace(emailrelay=types.SimpleNamespace(
            accepted_message=lambda s, t: f'Handed to Brevo for delivery to {t}.')),
        'time': types.SimpleNamespace(sleep=lambda s: None),
        '_email_relay_health': (lambda s=None, force=False: health),
    }
    exec(_cut('guarddog_test_email'), n)
    d = n['guarddog_test_email']()
    return d[0] if isinstance(d, tuple) else d


def test_test_email_reports_a_rejected_sender_instead_of_handed_over():
    d = _route({'ok': False, 'kind': 'sender', 'queued': 1,
                'headline': 'Your mail provider is refusing the From address',
                'fix': 'In Brevo, the From address must be on a domain you authenticated'})
    assert d['success'] is False and 'refusing the From address' in d['error'] and 'authenticated' in d['error']


def test_test_email_with_a_clean_queue_still_says_handed_over():
    d = _route({'ok': True, 'queued': 0, 'configured': True})
    assert d['success'] is True and 'Handed to Brevo' in d['message']


def _parse(queue, from_addr):
    n = {'re': re}
    exec(CONSTS, n)
    exec(_cut('_parse_postqueue'), n)
    return n['_parse_postqueue'](queue, from_addr)


def _problem_with_from(queue, from_addr):
    n = {'re': re}
    exec(CONSTS, n)
    exec(_cut('_parse_postqueue'), n)
    exec(_cut('_email_relay_problem'), n)
    count, reasons = n['_parse_postqueue'](queue, from_addr)
    return n['_email_relay_problem'](True, 'active', count, reasons, 'brevo', from_addr)


def test_mail_stuck_with_the_old_from_address_is_history_after_the_address_is_fixed():
    # Box proof (ops #2235): Postfix keeps retrying old mail with its old sender, so the red
    # banner and the test email must not blame the NEW (accepted) From address for it.
    count, reasons = _parse(BREVO_INVALID_FROM, 'nonreply@cmftak.com')
    assert count == 0 and reasons == []
    # the reporter had 11 such messages: after the fix the banner must be clear, not "piling up"
    assert _problem_with_from(_queue('host x[1.2.3.4] said: 451 4.0.0 Invalid from', n=11), 'nonreply@cmftak.com') is None


def test_mail_stuck_with_the_current_from_address_still_counts():
    count, reasons = _parse(BREVO_INVALID_FROM, 'NonReply@Ops1.cmftak.com')
    assert count == 1 and len(reasons) == 1 and 'Invalid from' in reasons[0]


def test_old_sender_rule_only_hides_sender_reasons():
    count, reasons = _parse(TIMEOUT_Q, 'nonreply@cmftak.com')
    assert count == 6 and len(reasons) == 6
    count, reasons = _parse(BREVO_535, 'nonreply@cmftak.com')
    assert len(reasons) == 1


def test_without_a_saved_from_address_nothing_is_hidden():
    assert len(_parse(BREVO_INVALID_FROM, '')[1]) == 1


def test_health_check_gives_the_parser_the_saved_from_address():
    assert "_parse_postqueue(r.stdout, (relay.get('from_addr')" in _cut('_email_relay_health')


def test_sender_advice_does_not_promise_that_stuck_mail_is_resent():
    for prov in ('brevo', 'custom'):
        fix = _problem(BREVO_INVALID_FROM, provider=prov)['fix']
        assert 'sent again' not in fix and 'old From address' in fix
