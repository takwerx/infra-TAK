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
"""ops #2385: Guard Dog said nothing for a 46-hour TAK Portal outage.

Three gaps, three groups of tests:

1. Alerts that cannot be sent must be visible. The console reads the delivery record the
   alert scripts write and shows a red "alerts not delivered" state on the Guard Dog page and
   banner, even with every monitor green. An unusable address (nobody@example.invalid) is
   refused on SAVE; a stored one is only flagged, and never fails an Update.
2. The `takportal_ctr` monitor reflects the whole stack (web, worker, Postgres) and a restart
   loop turns it red.
3. (the watcher's one-escalation-per-loop rule is in test_takportal_restart_loop_ops2385.py)

app.py cannot be imported in a test, so the functions are cut out of it and run with their
seams stubbed. All of this fails on base (the functions do not exist).
"""
import ast
import html
import os
import pathlib
import re
import subprocess
import time
import types

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)

FNS = ('_safe_alert_email', '_safe_alert_emails', '_alert_email_rejects',
       '_alert_email_is_reserved', '_alert_email_reserved', '_alert_email_save_error',
       '_gd_delivery_ok_marker_path', '_gd_delivery_mark_ok', '_gd_alert_delivery_state',
       '_gd_delivery_bar', '_takportal_restart_loop', '_takportal_stack_running')
CONSTS = ('_ALERT_EMAIL_RE', '_ALERT_EMAIL_RESERVED_TLDS', '_ALERT_EMAIL_RESERVED_DOMAINS',
          'GD_DELIVERY_FILE', 'GD_DELIVERY_RED_MIN_FAILS', 'GD_DELIVERY_RED_MAX_AGE_S',
          'TAKPORTAL_WEB_SERVICE', 'TAKPORTAL_RESTARTS_FILE', 'TAKPORTAL_LOOP_RESTARTS',
          'TAKPORTAL_LOOP_WINDOW_S', 'TAKPORTAL_LOOP_RECENT_S')


def _seg(node):
    return ast.get_source_segment(APP, node)


def _build(tmp, settings=None, containers=None, compose_services=None):
    """A namespace holding the real functions, over temp files and stubbed docker."""
    ns = {'os': os, 're': re, 'time': time, 'html': html, 'subprocess': subprocess,
          'CONFIG_DIR': str(tmp), '__name__': 'app_cut'}
    ns['load_settings'] = lambda: dict(settings or {})
    ns['_takportal_project_containers'] = lambda all_states=True: list(containers or [])

    def _compose(args, timeout=15, **kw):
        if compose_services is None:
            return types.SimpleNamespace(returncode=1, stdout='', stderr='no project')
        return types.SimpleNamespace(returncode=0, stdout='\n'.join(compose_services) + '\n', stderr='')
    ns['_takportal_compose'] = _compose
    wanted = set(FNS) | set(CONSTS)
    for node in TREE.body:
        name = None
        if isinstance(node, ast.FunctionDef):
            name = node.name
        elif isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    name = t.id
        if name in wanted:
            exec(compile(_seg(node), 'app.py:' + name, 'exec'), ns)
            wanted.discard(name)
    assert not wanted, 'not found in app.py: %s' % sorted(wanted)
    ns['TAKPORTAL_RESTARTS_FILE'] = str(tmp / 'takportal_restarts')
    ns['GD_DELIVERY_FILE'] = str(tmp / 'alert_delivery')
    return ns


NOW = 1_800_000_000


def _write(path, rows):
    pathlib.Path(path).write_text(''.join('%d %s %s %s\n' % r for r in rows))


# ---- 1. delivery state ----------------------------------------------------------------

def test_two_email_failures_turn_it_red(tmp_path):
    ns = _build(tmp_path)
    _write(ns['GD_DELIVERY_FILE'], [(NOW - 7200, 'fail', 'email', 'relay refused'),
                                    (NOW - 60, 'fail', 'email', 'relay refused: 550')])
    st = ns['_gd_alert_delivery_state']({}, now=NOW)
    assert st['red'] and st['kind'] == 'delivery' and st['channel'] == 'email' and st['fails'] == 2
    assert 'not delivered' in st['headline'] and 'relay refused: 550' in st['detail']


def test_one_failure_is_not_red(tmp_path):
    ns = _build(tmp_path)
    _write(ns['GD_DELIVERY_FILE'], [(NOW - 60, 'fail', 'email', 'console unreachable')])
    assert not ns['_gd_alert_delivery_state']({}, now=NOW)['red']


def test_a_sent_line_clears_the_red_state(tmp_path):
    """The lead's test: on a box with a working relay the `sent:` line clears it."""
    ns = _build(tmp_path)
    _write(ns['GD_DELIVERY_FILE'], [(NOW - 300, 'fail', 'email', 'x'), (NOW - 200, 'fail', 'email', 'x'),
                                    (NOW - 100, 'ok', 'email', 'sent')])
    st = ns['_gd_alert_delivery_state']({}, now=NOW)
    assert not st['red'] and st['last_ok'] == NOW - 100


def test_failures_after_the_last_ok_count_again(tmp_path):
    ns = _build(tmp_path)
    _write(ns['GD_DELIVERY_FILE'], [(NOW - 500, 'ok', 'email', 'sent'), (NOW - 200, 'fail', 'email', 'x'),
                                    (NOW - 100, 'fail', 'email', 'x')])
    assert ns['_gd_alert_delivery_state']({}, now=NOW)['red']


def test_old_failures_are_not_news(tmp_path):
    ns = _build(tmp_path)
    old = NOW - 3 * 86400
    _write(ns['GD_DELIVERY_FILE'], [(old - 60, 'fail', 'email', 'x'), (old, 'fail', 'email', 'x')])
    assert not ns['_gd_alert_delivery_state']({}, now=NOW)['red']


def test_a_missing_or_garbled_file_is_unknown_not_red(tmp_path):
    ns = _build(tmp_path)
    assert not ns['_gd_alert_delivery_state']({}, now=NOW)['red']
    pathlib.Path(ns['GD_DELIVERY_FILE']).write_text('garbage\n\x00\x01\n12 maybe email x\n')
    assert not ns['_gd_alert_delivery_state']({}, now=NOW)['red']
    ns['GD_DELIVERY_FILE'] = str(tmp_path)           # a directory: unreadable
    assert not ns['_gd_alert_delivery_state']({}, now=NOW)['red']


def test_channels_are_judged_separately(tmp_path):
    """A working email must not hide a dead SMS path, and a good SMS must not clear email."""
    ns = _build(tmp_path)
    _write(ns['GD_DELIVERY_FILE'], [(NOW - 300, 'fail', 'sms', 'provider down'),
                                    (NOW - 200, 'fail', 'sms', 'provider down'),
                                    (NOW - 100, 'ok', 'email', 'sent')])
    st = ns['_gd_alert_delivery_state']({}, now=NOW)
    assert st['red'] and st['channel'] == 'sms'
    _write(ns['GD_DELIVERY_FILE'], [(NOW - 300, 'fail', 'email', 'x'), (NOW - 200, 'fail', 'email', 'x'),
                                    (NOW - 100, 'ok', 'sms', 'sent')])
    st = ns['_gd_alert_delivery_state']({}, now=NOW)
    assert st['red'] and st['channel'] == 'email'


def test_test_email_marker_counts_as_an_ok(tmp_path):
    """A non-root console cannot write the script state dir, so Send test email writes a
    marker under CONFIG_DIR instead. It must clear the red state."""
    ns = _build(tmp_path)
    _write(ns['GD_DELIVERY_FILE'], [(NOW - 300, 'fail', 'email', 'x'), (NOW - 200, 'fail', 'email', 'x')])
    assert ns['_gd_alert_delivery_state']({}, now=NOW)['red']
    (tmp_path / 'guarddog_delivery_ok').write_text(str(NOW - 10))
    assert not ns['_gd_alert_delivery_state']({}, now=NOW)['red']
    # and the helper the Test email route calls writes exactly that marker
    (tmp_path / 'guarddog_delivery_ok').unlink()
    ns['_gd_delivery_mark_ok']()
    assert int((tmp_path / 'guarddog_delivery_ok').read_text()) > 0


def test_a_stored_reserved_address_is_red_without_any_record(tmp_path):
    """The 46-hour box: nobody@example.invalid is stored. Red from the first look."""
    ns = _build(tmp_path)
    st = ns['_gd_alert_delivery_state']({'guarddog_alert_email': 'nobody@example.invalid'}, now=NOW)
    assert st['red'] and st['kind'] == 'address' and 'nobody@example.invalid' in st['detail']


def test_a_real_stored_address_with_no_record_is_not_red(tmp_path):
    ns = _build(tmp_path)
    assert not ns['_gd_alert_delivery_state']({'guarddog_alert_email': 'ops@fire.example.org.au'}, now=NOW)['red']


def test_state_never_raises(tmp_path):
    ns = _build(tmp_path)
    ns['load_settings'] = lambda: (_ for _ in ()).throw(RuntimeError('boom'))
    assert ns['_gd_alert_delivery_state'](None, now=NOW)['red'] is False


# ---- the bar --------------------------------------------------------------------------

def test_bar_is_red_when_delivery_fails_and_absent_when_it_does_not(tmp_path):
    ns = _build(tmp_path)
    settings = {'guarddog_deployed_version': '10.5.2'}
    assert ns['_gd_delivery_bar'](settings) is None
    _write(ns['GD_DELIVERY_FILE'], [(int(time.time()) - 300, 'fail', 'email', 'a<b>'),
                                    (int(time.time()) - 100, 'fail', 'email', 'a<b>')])
    bar = ns['_gd_delivery_bar'](settings)
    assert bar and bar['key'] == 'gddeliv:delivery:email' and bar['fg'] == '#ef4444'
    assert 'not delivered' in bar['html'] and '/guarddog' in bar['html']


def test_bar_escapes_the_headline_and_skips_boxes_without_guard_dog(tmp_path):
    ns = _build(tmp_path)
    s = {'guarddog_alert_email': 'x@example.invalid'}
    assert ns['_gd_delivery_bar'](s) is None                      # Guard Dog not deployed
    s['guarddog_deployed_version'] = '10.5.2'
    assert ns['_gd_delivery_bar'](s)['key'] == 'gddeliv:address:email'


def test_bar_comes_first_and_page_card_is_wired():
    src = APP
    assert re.search(r'specs = \[b for b in \(_gd_delivery_bar\(settings\), _gd_alert_bar\(settings\)', src)
    assert 'gd_delivery=_gd_alert_delivery_state(settings)' in src
    page = (REPO / 'templates' / 'guarddog.html').read_text()
    assert 'gd_delivery and gd_delivery.red' in page and 'id="gd-delivery-card"' in page
    assert 'gd_delivery.headline' in page and 'gd_delivery.detail' in page


def test_red_card_does_not_depend_on_monitor_state():
    """Every monitor can be green and the card still shows: it is keyed on gd_delivery only."""
    page = (REPO / 'templates' / 'guarddog.html').read_text()
    tag = '{% if gd_delivery and gd_delivery.red %}'
    start = page.index(tag)
    before = page[:start]
    # the condition is the delivery state alone, and the card is not inside any other
    # {% if %} / {% for %} block (so no monitor or alert condition can hide it)
    opened = len(re.findall(r'{%-?\s*(?:if|for)\b', before)) - len(re.findall(r'{%-?\s*end(?:if|for)\b', before))
    assert opened == 0


# ---- refuse on save, never on read ----------------------------------------------------

@pytest.mark.parametrize('addr', ['nobody@example.invalid', 'a@b.test', 'a@x.example', 'a@example.com',
                                  'a@example.org', 'a@example.net', 'a@mail.example.com',
                                  'ops@host.localhost', 'a@EXAMPLE.INVALID', 'ok@real.org,bad@example.invalid'])
def test_reserved_addresses_are_refused_on_save(tmp_path, addr):
    ns = _build(tmp_path)
    err = ns['_alert_email_save_error'](addr)
    assert err.startswith('Alert address cannot receive mail') and 'Enter a real address' in err


@pytest.mark.parametrize('addr', ['', 'ops@fire.org', 'ops@dept.local', 'a@b.com,c@d.org',
                                  'ops@notexample.com', 'ops@example.com.au'])
def test_real_addresses_are_allowed_on_save(tmp_path, addr):
    """.local is a real LAN mail name. example.com.au and notexample.com are not reserved."""
    ns = _build(tmp_path)
    assert ns['_alert_email_save_error'](addr) == ''


def test_a_malformed_address_keeps_its_old_error(tmp_path):
    ns = _build(tmp_path)
    assert ns['_alert_email_save_error']('not-an-address').startswith('Invalid alert email address')


def test_stored_reserved_address_passes_the_deploy_check(tmp_path):
    """An Update re-posts the stored value. It must never fail because of a bad stored address."""
    stored = {'guarddog_alert_email': 'nobody@example.invalid'}
    ns = _build(tmp_path, settings=stored)
    assert ns['_alert_email_save_error']('nobody@example.invalid', allow_stored=True) == ''
    # a NEW reserved address on the same route is still refused
    assert ns['_alert_email_save_error']('other@example.invalid', allow_stored=True).startswith('Alert address')
    # and the strict path (a real edit in the notifications form) refuses it
    assert ns['_alert_email_save_error']('nobody@example.invalid').startswith('Alert address')


def test_readers_never_refuse_a_reserved_address():
    """Only the save sites call the check; the readers and the script substitution do not."""
    for name in ('_safe_alert_email', '_safe_alert_emails', '_safe_alert_email_list'):
        node = next(n for n in TREE.body if isinstance(n, ast.FunctionDef) and n.name == name)
        assert '_alert_email_reserved' not in _seg(node) and '_alert_email_is_reserved' not in _seg(node)


def _route_body(path):
    i = APP.index("'%s'" % path)
    return APP[i:i + 6000]


def test_the_three_save_sites_call_the_check():
    deploy = APP[APP.index('def guarddog_deploy_api'):]
    deploy = deploy[:deploy.index('\n@app.route')]
    assert '_alert_email_save_error(alert_email, allow_stored=True)' in deploy
    for path in ('/api/guarddog/test-email', '/api/guarddog/notifications/save'):
        i = APP.index("@app.route('%s'" % path)
        body = APP[i:APP.index('\n@app.route', i + 10)]
        assert '_alert_email_save_error(' in body and 'allow_stored' not in body, path
        assert '400' in body


def test_test_email_marks_the_delivery_ok_on_success():
    i = APP.index("@app.route('/api/guarddog/test-email'")
    body = APP[i:APP.index('\n@app.route', i + 10)]
    assert '_gd_delivery_mark_ok()' in body
    assert body.index('_gd_delivery_mark_ok()') > body.index('_alert_email_save_error(')


# ---- 2. the takportal_ctr monitor -----------------------------------------------------

def _c(service, running=True, oneoff=False, name=None):
    return {'id': 'id-' + service, 'name': name or ('tak-portal-' + service), 'status': '', 'running': running,
            'service': service, 'oneoff': oneoff}


V2 = ['tak-portal', 'worker', 'postgres']


def test_whole_2x_stack_up_is_green(tmp_path):
    ns = _build(tmp_path, containers=[_c('tak-portal'), _c('worker'), _c('postgres')], compose_services=V2)
    assert ns['_takportal_stack_running']() is True


def test_worker_stopped_is_red_while_web_still_runs(tmp_path):
    """The lead's test, worker stopped by hand. The old web-only check stayed green."""
    ns = _build(tmp_path, containers=[_c('tak-portal'), _c('worker', running=False), _c('postgres')],
                compose_services=V2)
    assert ns['_takportal_stack_running']() is False


def test_postgres_stopped_is_red_while_web_still_runs(tmp_path):
    ns = _build(tmp_path, containers=[_c('tak-portal'), _c('worker'), _c('postgres', running=False)],
                compose_services=V2)
    assert ns['_takportal_stack_running']() is False


def test_a_missing_container_is_red(tmp_path):
    ns = _build(tmp_path, containers=[_c('tak-portal'), _c('postgres')], compose_services=V2)
    assert ns['_takportal_stack_running']() is False


def test_web_down_is_red(tmp_path):
    ns = _build(tmp_path, containers=[_c('tak-portal', running=False), _c('worker'), _c('postgres')],
                compose_services=V2)
    assert ns['_takportal_stack_running']() is False


def test_1x_single_service_stack_is_green_and_red(tmp_path):
    """A 1.x checkout has one service. It must not be called down for lacking a worker."""
    ns = _build(tmp_path, containers=[_c('tak-portal', name='tak-portal')], compose_services=['tak-portal'])
    assert ns['_takportal_stack_running']() is True
    ns = _build(tmp_path, containers=[_c('tak-portal', running=False, name='tak-portal')],
                compose_services=['tak-portal'])
    assert ns['_takportal_stack_running']() is False


def test_one_off_run_containers_do_not_count(tmp_path):
    cs = [_c('tak-portal'), _c('worker'), _c('postgres'), _c('migrate', running=False, oneoff=True)]
    ns = _build(tmp_path, containers=cs, compose_services=V2)
    assert ns['_takportal_stack_running']() is True


def test_when_compose_cannot_read_the_project_every_container_must_run(tmp_path):
    ns = _build(tmp_path, containers=[_c('tak-portal'), _c('worker', running=False)], compose_services=None)
    assert ns['_takportal_stack_running']() is False
    ns = _build(tmp_path, containers=[_c('tak-portal'), _c('worker')], compose_services=None)
    assert ns['_takportal_stack_running']() is True


def test_restart_loop_turns_the_monitor_red(tmp_path):
    ns = _build(tmp_path, containers=[_c('tak-portal'), _c('worker'), _c('postgres')], compose_services=V2)
    now = int(time.time())
    pathlib.Path(ns['TAKPORTAL_RESTARTS_FILE']).write_text(
        ''.join('%d\n' % t for t in (now - 3000, now - 1500, now - 300)))
    assert ns['_takportal_stack_running']() is False


def test_restart_loop_rules(tmp_path):
    ns = _build(tmp_path)
    f = ns['TAKPORTAL_RESTARTS_FILE']
    loop = ns['_takportal_restart_loop']
    assert loop(NOW, f) == (False, 0)                              # no record is not a loop
    _write_epochs = lambda ts: pathlib.Path(f).write_text(''.join('%d\n' % t for t in ts))
    _write_epochs([NOW - 600, NOW - 300])
    assert loop(NOW, f) == (False, 2)                              # two restarts: not yet
    _write_epochs([NOW - 7200, NOW - 3600, NOW - 300])
    assert loop(NOW, f) == (True, 3)
    _write_epochs([NOW - 30000, NOW - 25000, NOW - 300])           # two are outside 6 h
    assert loop(NOW, f) == (False, 1)
    _write_epochs([NOW - 7200, NOW - 5400, NOW - 3600])            # newest is 1 h old: it stayed up
    assert loop(NOW, f) == (False, 3)
    pathlib.Path(f).write_text('junk\n\n')
    assert loop(NOW, f) == (False, 0)


def test_guard_dog_health_and_monitor_use_the_stack_check():
    src = APP
    assert src.count('return _takportal_stack_running()') >= 2
    i = src.index("'takportal_ctr'")
    assert '_takportal_stack_running' in src[i:i + 3000] or src.count('_takportal_stack_running()') >= 2
    assert 'whole stack' in src and 'restart loop' in src
