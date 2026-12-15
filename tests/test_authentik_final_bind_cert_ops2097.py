"""ops #2097: Rocky 9 behind a relay, the Authentik deploy ended with
"Final LDAP SA bind FAILED ... flow spiral" and fail2ban then refused to install.

What really happened (4-box relay test, Dec 10-11): Let's Encrypt refused new certificates for
the boxes' shared outside address (HTTP 429 rateLimited, "too many new registrations (10) from
this IP address in the last 3h0m0s, retry after ..."). Caddy had no certificate for the public
name, so the LDAP outpost could not move off the inside route, and the inside route fails every
bind on Authentik 2026.x. Three faults made it worse:
  1. the routing heal ran once at attempt 3, was refused for the missing certificate, and was
     spent, so a certificate that arrived a minute later was never used;
  2. the failure said "Inspect docker logs authentik-ldap-1 (flow spiral)", a log with nothing
     wrong in it, and never named the certificate;
  3. fail2ban's "not yet confirmed" gave no hint that an unfinished Authentik deploy was why.
"""
import pathlib
import re
import types

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')

# The Caddy line from the failed Rocky 9 box (journal, -o cat), shortened only in the URL.
CADDY_429 = (
    '{"level":"error","ts":1796971888.1,"logger":"tls.obtain","msg":"could not get certificate from issuer",'
    '"identifier":"tak.fi-20261211-053517-rocky-9.takwerxlab1.com","issuer":"acme-v02.api.letsencrypt.org-directory",'
    '"error":"HTTP 429 urn:ietf:params:acme:error:rateLimited - too many new registrations (10) from this IP '
    'address in the last 3h0m0s, retry after 2026-12-11 07:44:33 UTC: see https://letsencrypt.org/docs/rate-limits/"}'
)


def _fn(name):
    m = re.search(r'^def %s\(.*?(?=^\S)' % re.escape(name), APP, re.S | re.M)
    assert m, f'{name} not found in app.py (ops #2097 fix missing)'
    return m.group(0)


def _const(name):
    m = re.search(r'^%s = re\.compile\(.*?\)\n(?=\n|\S)' % re.escape(name), APP, re.S | re.M)
    assert m, f'{name} not found in app.py (ops #2097 fix missing)'
    return m.group(0)


def _helpers_ns(**extra):
    ns = {'re': re, 'os': __import__('os'), '_LDAP_INTERNAL_ROUTE_LINE': 'AUTHENTIK_HOST: http://authentik-server-1:9000'}
    ns.update(extra)
    exec(_const('_CADDY_ACME_RATE_LIMIT_RE'), ns)
    exec(_fn('_caddy_acme_rate_limit_note'), ns)
    exec(_fn('_ldap_route_cert_problem'), ns)
    return ns


# ── the log reader ───────────────────────────────────────────────────────────────

def test_rate_limit_note_names_the_refusal_and_the_retry_time():
    note = _helpers_ns()['_caddy_acme_rate_limit_note'](CADDY_429)
    assert "Let's Encrypt" in note
    assert 'too many new registrations (10)' in note
    assert '2026-12-11 07:44:33 UTC' in note


def test_rate_limit_note_uses_the_newest_refusal():
    older = CADDY_429.replace('07:44:33', '06:50:21')
    note = _helpers_ns()['_caddy_acme_rate_limit_note'](older + '\n' + CADDY_429)
    assert '07:44:33' in note and '06:50:21' not in note


@pytest.mark.parametrize('text', [
    '', None,
    '{"level":"info","msg":"obtaining certificate","identifier":"tak.x"}',
    '{"level":"error","msg":"could not get certificate from issuer","error":"dial tcp: i/o timeout"}',
])
def test_rate_limit_note_is_empty_without_a_rate_limit(text):
    assert _helpers_ns()['_caddy_acme_rate_limit_note'](text) == ''


# ── why the outpost cannot move ──────────────────────────────────────────────────

def _ak_home(tmp_path, compose_line='AUTHENTIK_HOST: http://authentik-server-1:9000'):
    ak = tmp_path / 'authentik'
    ak.mkdir()
    (ak / 'docker-compose.yml').write_text(f'services:\n  ldap:\n    environment:\n      {compose_line}\n')
    (ak / '.env').write_text('AUTHENTIK_HOST=https://authentik.example.com\n')
    return tmp_path


def _problem_ns(tmp_path, precheck, journal=CADDY_429, remote=None, compose_line=None):
    home = _ak_home(tmp_path, **({'compose_line': compose_line} if compose_line else {}))
    os_mod = types.SimpleNamespace(
        path=types.SimpleNamespace(
            expanduser=lambda p: str(home / p.replace('~/', '')) if p.startswith('~/') else p,
            join=__import__('os').path.join))
    return _helpers_ns(os=os_mod, _remote_authentik_cfg=lambda: remote,
                       _ldap_outpost_fqdn_precheck=lambda fqdn: precheck,
                       _diag_cmd=lambda argv, timeout=20, priv=True, stdin=None: journal)


NO_CERT = (False, 'Caddy has no working certificate for authentik.example.com ([SSL: TLSV1_ALERT_INTERNAL_ERROR])', '')


def test_problem_names_the_missing_certificate_and_the_lets_encrypt_refusal(tmp_path):
    out = _problem_ns(tmp_path, NO_CERT)['_ldap_route_cert_problem']()
    assert 'no working certificate for authentik.example.com' in out
    assert 'too many new registrations' in out and '2026-12-11 07:44:33 UTC' in out


def test_problem_without_a_rate_limit_still_names_the_certificate(tmp_path):
    out = _problem_ns(tmp_path, NO_CERT, journal='')['_ldap_route_cert_problem']()
    assert 'no working certificate' in out and "Let's Encrypt" not in out


def test_problem_for_a_missing_dns_record_does_not_read_the_caddy_journal(tmp_path):
    calls = []
    ns = _problem_ns(tmp_path, (False, 'authentik.example.com has no DNS A record', ''))
    ns['_diag_cmd'] = lambda *a, **k: calls.append(a) or CADDY_429
    out = ns['_ldap_route_cert_problem']()
    assert 'no DNS A record' in out and not calls


def test_problem_is_empty_when_the_move_can_run(tmp_path):
    assert _problem_ns(tmp_path, (True, '', 'sha'))['_ldap_route_cert_problem']() == ''


def test_problem_is_empty_when_the_outpost_is_already_on_the_public_name(tmp_path):
    ns = _problem_ns(tmp_path, NO_CERT, compose_line='AUTHENTIK_HOST: https://authentik.example.com')
    assert ns['_ldap_route_cert_problem']() == ''


def test_problem_is_empty_for_authentik_on_a_second_server(tmp_path):
    ns = _problem_ns(tmp_path, NO_CERT, remote={'remote': {'host': 'h'}})
    assert ns['_ldap_route_cert_problem']() == ''


def test_problem_never_raises(tmp_path):
    ns = _problem_ns(tmp_path, NO_CERT)

    def boom(fqdn):
        raise RuntimeError('x')
    ns['_ldap_outpost_fqdn_precheck'] = boom
    assert ns['_ldap_route_cert_problem']() == ''


# ── the final check ──────────────────────────────────────────────────────────────

def _gate_ns(problems, binds_after_move):
    """`problems`: answers of _ldap_route_cert_problem, one per call (the last one repeats).
    Binds fail until the routing move has run with the certificate present."""
    state = {'moved': False, 'calls': []}

    def problem():
        return problems.pop(0) if len(problems) > 1 else problems[0]

    def move(plog, require_tak=True, **k):
        state['calls'].append('routing')
        if not problems[0]:          # certificate is there now
            state['moved'] = True

    ns = {'time': types.SimpleNamespace(sleep=lambda n: None),
          '_ensure_ldapsearch': lambda: True,
          '_test_ldap_bind_dn': lambda dn, pw: state['moved'] and binds_after_move,
          '_ldap_outpost_token_rejected': lambda: False,
          '_ldap_route_cert_problem': problem,
          '_ensure_authentik_ldap_outpost_on_fqdn': move,
          '_ensure_authentik_ldap_service_account': lambda: (True, 'ok'),
          '_remote_ldap_route_hint': lambda: ''}
    exec(_fn('_authentik_deploy_final_verify_ldap_sa'), ns)
    return ns, state


CERT_WAIT = "Caddy has no working certificate for authentik.example.com (x). Let's Encrypt refused a new certificate (too many new registrations (10)); it allows the next try after 2026-12-11 07:44:33 UTC"


def test_the_routing_move_is_not_spent_while_there_is_no_certificate():
    """Proof test: the certificate arrives after attempt 5. The move must run then, and pass."""
    ns, state = _gate_ns([CERT_WAIT] * 3 + [''], True)
    lines = []
    assert ns['_authentik_deploy_final_verify_ldap_sa']('pw', lines.append, attempts=12, delay_sec=0)
    assert state['calls'] == ['routing'], 'the move ran once, after the certificate arrived'
    assert any('cannot move to the public name yet' in ln for ln in lines)


def test_the_routing_move_runs_at_attempt_3_when_the_certificate_is_there():
    ns, state = _gate_ns([''], True)
    assert ns['_authentik_deploy_final_verify_ldap_sa']('pw', lambda m: None, attempts=12, delay_sec=0)
    assert state['calls'] == ['routing']


def test_the_failure_names_the_certificate_not_the_outpost_log():
    ns, state = _gate_ns([CERT_WAIT], True)
    lines = []
    assert not ns['_authentik_deploy_final_verify_ldap_sa']('pw', lines.append, attempts=8, delay_sec=0)
    text = '\n'.join(lines)
    assert state['calls'] == []
    assert 'Final LDAP SA bind FAILED' in text
    assert 'Cause: Caddy has no working certificate' in text
    assert '07:44:33 UTC' in text
    assert 'press Deploy for Authentik again' in text
    assert 'Inspect: docker logs authentik-ldap-1' not in text


def test_the_failure_without_a_certificate_problem_keeps_the_old_advice():
    ns, state = _gate_ns([''], False)
    lines = []
    assert not ns['_authentik_deploy_final_verify_ldap_sa']('pw', lines.append, attempts=8, delay_sec=0)
    text = '\n'.join(lines)
    assert 'Inspect: docker logs authentik-ldap-1' in text
    assert 'Cause: Caddy' not in text


def test_a_failing_certificate_check_does_not_stop_the_old_heals():
    """If the new check itself breaks, the gate behaves as before: the move runs at attempt 3."""
    ns, state = _gate_ns([''], True)

    def boom():
        raise RuntimeError('x')
    ns['_ldap_route_cert_problem'] = boom
    assert ns['_authentik_deploy_final_verify_ldap_sa']('pw', lambda m: None, attempts=12, delay_sec=0)
    assert state['calls'] == ['routing']


# ── fail2ban ─────────────────────────────────────────────────────────────────────

def test_fail2ban_skip_says_where_to_look():
    lines = []
    ns = {'load_settings': lambda: {}, 'os': __import__('os'), '_dt2': None}
    src = _fn('_fail2ban_install_and_configure').replace('import datetime as _dt2', 'pass')
    exec(src, ns)
    assert ns['_fail2ban_install_and_configure'](lines.append) is False
    text = '\n'.join(lines)
    assert 'trusted-proxy CIDR fix not yet confirmed' in text
    assert 'Authentik log' in text and 'Deploy for Authentik again' in text
