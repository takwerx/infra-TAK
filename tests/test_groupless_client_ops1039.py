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
"""A phone TAK named but gave no groups, while LDAP gives its user groups (ops #1039).

test12, Nov 25 (found in the 10.4.4 T&E): the emulator sat on __ANON__ with its name and no groups.
A forced reconnect, a re-authentication and `systemctl restart takserver-api` left it there; LDAP and
TAK's 8443 side gave the user its groups. `systemctl restart takserver-messaging` cleared it. The console
did nothing for one such phone when it had seen no outage.

The 1-minute check drops that one connection after two checks in a row; if it comes back with no groups
again, it restarts TAK Server, at most once per 30 min, and sends one plain Guard Dog mail. The same
restart is used where the outage heal finds a client that came back empty. Same fake box as
test_tak_ldap_recycle.

infra-TAK #1087 (ops #2223, test6 Dec 14, TAK 5.8): that restart used to be takserver-messaging ALONE. The
messaging JVM is the only Ignite server node; the API, plugin-manager and retention JVMs reconnected with
stopped caches (CacheStoppedException for certificate-cache and video-cache, /Marti/api/plugins/info/all
500, no plugin manager) until a full TAK restart. So it is now the clean full restart
(`_tak_restart_and_wait`: stop, end the left-over JVMs, start), never messaging alone.
"""

import re

import pytest

from test_tak_ldap_recycle import (APP, Box, HOUR, T0, _const, _src, healthy_box, sess)
from test_stuck_unnamed_client_ops565 import monitor   # the 10-min check for a client with no user at all

TICK = 60   # the check's period


def stuck_named_box(**kw):
    """test12: the emulator is connected, TAK named it, TAK gave it only __ANON__; LDAP gives its user a group."""
    kw.setdefault('tak_start', T0 - 3 * 24 * HOUR)
    kw.setdefault('messaging_restart', 'fixes')
    kw.setdefault('stuck_cache', {'takdev-emu'})
    box = healthy_box(**kw)
    box.subs.append(sess(16, 'takdev-emu', ('__ANON__',)))
    return box


def stuck_unnamed_box(**kw):
    """test12 Nov 25 (the real state): TAK gave the connection no DN and no username, only the callsign and
    __ANON__; it comes back the same way after a drop. TAK's client history still knows the device's user."""
    kw.setdefault('tak_start', T0 - 3 * 24 * HOUR)
    kw.setdefault('messaging_restart', 'fixes')
    kw.setdefault('stuck_cache', {'takdev-emu'})
    kw.setdefault('stuck_unmapped', True)
    box = healthy_box(**kw)
    box.subs.append(sess(16, 'takdev-emu', (), unmapped=True))
    return box


def checker(box):
    """The console's view: one process, so the check's memory lives across ticks.
    Returns tick(dt) = dt seconds later, run the check once, and the namespace to tweak."""
    ns = box.ns()

    def tick(dt=TICK):
        box.t += dt
        return ns['_tak_groupless_clients_check'](box.log.append)
    tick.ns = ns
    return tick


def run_until(tick, want, most=10):
    out = []
    for _ in range(most):
        out.append(tick())
        if want in out:
            break
    return out


def any_restart(box):
    """Every kind of TAK restart the fake saw: the clean full one, messaging alone, `systemctl restart takserver`."""
    return box.clean_restarts() + box.messaging_restarts() + box.restarts()


# ── the proof: red on dev, green with the fix ───────────────────────────────────────────

def test_a_named_phone_with_no_groups_gets_a_clean_tak_restart_never_messaging_alone():
    """infra-TAK #1087: a messaging-only restart left the API and plugin JVMs with stopped Ignite caches."""
    box = stuck_named_box()
    tick = checker(box)
    assert tick() is None                          # first time seen: not yet
    assert tick() == 'dropped'                     # two checks in a row: that one connection is dropped
    assert box.drops() == ['tls:16'] and any_restart(box) == []
    box.t += 20
    [again] = box.live('takdev-emu')               # it reconnects, and TAK gives it nothing again
    assert again['subscriptionUid'] != 'tls:16' and not [g for g in again['groups'] if g['name'] != '__ANON__']
    assert tick() is None and tick() == 'restart'  # back empty for two checks: restart TAK Server
    assert box.messaging_restarts() == []          # never messaging alone (it broke the Ignite caches)
    assert box.clean_restarts() == [['systemctl', 'start', 'takserver']]   # stop, end left-over JVMs, start
    assert ['systemctl', 'stop', 'takserver'] in box.calls and box.aux_reaped == 1
    assert box.restarts() == [] and box.api_restarts() == []
    assert box.ignite_ok is True                   # every JVM joined a fresh Ignite cluster
    [now] = box.live('takdev-emu')
    assert [g for g in now['groups'] if g['name'] != '__ANON__']  # and it has its groups again
    assert [k for k, _d, _a in box.msg_alerts] == ['restarted']   # one mail for the one action
    assert 'takdev-emu' in box.msg_alerts[0][1]
    assert any('Restarting TAK Server (stop, end left-over JVMs, start)' in l for l in box.log)


def test_right_after_the_restart_the_boot_grace_holds_the_check():
    box = stuck_named_box()
    tick = checker(box)
    assert 'restart' in run_until(tick, 'restart')
    box.stuck_cache.add('takdev-emu')              # stuck again at once: inside the boot grace nothing happens
    box.subs = [s for s in box.subs if s['_cn'] != 'takdev-emu'] + [sess(30, 'takdev-emu', ('__ANON__',))]
    while box.t + TICK < box.tak_start + _const('_TAK_STUCK_MASS_DEADLINE_S'):
        assert tick() is None
    assert len(box.clean_restarts()) == 1 and box.drops() == ['tls:16']


def test_nothing_happens_to_a_healthy_box():
    box = healthy_box(tak_start=T0 - 3 * 24 * HOUR, messaging_restart='fixes')
    tick = checker(box)
    for _ in range(8):
        assert tick() is None
    assert box.drops() == [] and any_restart(box) == [] and box.msg_alerts == []


def test_why_this_is_needed_the_older_checks_do_nothing_for_a_named_phone_with_no_groups():
    """The outage heal needs an outage it can see, the 10-min check needs a connection with no user at all,
    the stuck-phones check needs half of all connections: none of them acts on one named phone."""
    box = stuck_named_box()
    tick = monitor(box)
    for _ in range(6):
        assert tick() == []
    assert box.recycle(final=False) is False
    assert box.drops() == [] and any_restart(box) == []
    [still] = box.live('takdev-emu')
    assert not [g for g in still['groups'] if g['name'] != '__ANON__']


# ── the limits the lead set ─────────────────────────────────────────────────────────────

def test_limit_ldap_down_means_no_action():
    box = stuck_named_box()
    tick = checker(box)
    tick.ns['_ldap_users_tak_group_counts'] = lambda *a, **k: None      # LDAP / Authentik does not answer
    for _ in range(8):
        assert tick() is None
    assert box.drops() == [] and any_restart(box) == [] and box.msg_alerts == []


def test_limit_ldap_down_after_the_drop_does_not_restart_either():
    box = stuck_named_box()
    tick = checker(box)
    assert tick() is None and tick() == 'dropped'
    tick.ns['_ldap_users_tak_group_counts'] = lambda *a, **k: None
    for _ in range(6):
        assert tick() is None
    assert any_restart(box) == []


def test_limit_a_user_ldap_gives_no_groups_is_left_alone():
    box = stuck_named_box(ldap_users={'takdev-emu': 0, 'aj5cacor': 1, 'ADSB_PS': 1})
    tick = checker(box)
    for _ in range(8):
        assert tick() is None
    assert box.drops() == [] and any_restart(box) == []


def test_limit_grace_after_tak_started_no_action():
    box = stuck_named_box(tak_start=T0 - 100)      # TAK started 100 s before: the next two checks are inside the boot grace
    tick = checker(box)
    for _ in range(2):
        assert tick() is None
    assert box.drops() == [] and any_restart(box) == []
    box.t = box.tak_start + _const('_TAK_STUCK_MASS_DEADLINE_S')
    assert tick() is None and tick() == 'dropped'   # after the grace it counts: first check, then the drop


def test_limit_no_action_while_a_console_update_runs():
    box = stuck_named_box(update_in_progress=True)
    tick = checker(box)
    for _ in range(8):
        assert tick() is None
    assert box.drops() == [] and any_restart(box) == []


def test_limit_no_action_in_guard_dog_maintenance_mode_and_it_heals_after_it_ends():
    """ops #2276: until the end time Guard Dog changes nothing and mails nothing."""
    box = stuck_named_box()
    tick = checker(box)
    box.maintenance_until = T0 + 4 * HOUR
    for _ in range(8):
        assert tick() is None
    assert box.drops() == [] and any_restart(box) == [] and box.msg_alerts == []
    box.maintenance_until = None
    assert tick() is None and tick() == 'dropped'   # counted from scratch: first check, then the drop
    assert 'restart' in run_until(tick, 'restart') and len(box.clean_restarts()) == 1


def test_limit_maintenance_that_starts_after_the_drop_stops_the_restart():
    box = stuck_named_box()
    tick = checker(box)
    assert tick() is None and tick() == 'dropped'
    box.maintenance_until = T0 + 4 * HOUR
    for _ in range(6):
        assert tick() is None
    assert any_restart(box) == [] and box.msg_alerts == []


def test_limit_one_restart_per_30_minutes_then_only_the_alert():
    box = stuck_named_box()
    tick = checker(box)
    assert 'restart' in run_until(tick, 'restart')
    assert len(box.clean_restarts()) == 1
    # the same problem again 10 min later (past the boot grace; TAK holds an empty answer once more)
    box.t += 600
    box.stuck_cache.add('takdev-emu')
    box.subs = [s for s in box.subs if s['_cn'] != 'takdev-emu'] + [sess(40, 'takdev-emu', ('__ANON__',))]
    out = run_until(tick, 'alert')
    assert 'alert' in out and len(box.clean_restarts()) == 1         # not a second restart
    assert [k for k, _d, _a in box.msg_alerts] == ['restarted', 'limited']
    assert box.msg_alerts[1][2] is not None and box.msg_alerts[1][2] < 30      # said how long ago
    assert box.restarts() == []
    # after the gap a new episode is allowed one more
    box.t += _const('_TAK_MESSAGING_RESTART_GAP_S')
    box.stuck_cache.add('takdev-emu')
    box.subs = [s for s in box.subs if s['_cn'] != 'takdev-emu'] + [sess(50, 'takdev-emu', ('__ANON__',))]
    assert 'restart' in run_until(tick, 'restart', most=14)
    assert len(box.clean_restarts()) == 2 and box.messaging_restarts() == []


def test_a_phone_that_gets_its_groups_after_the_drop_is_never_restarted_for():
    box = stuck_named_box()
    tick = checker(box)
    assert tick() is None and tick() == 'dropped'
    box.stuck_cache.clear()                         # TAK's own refresh gave the user its groups again
    box.t += 20
    for s in box.live('takdev-emu'):
        s['groups'] = sess(0, 'x', ('OPS',))['groups']
    for _ in range(8):
        assert tick() is None
    assert any_restart(box) == []


def test_a_connection_that_gets_groups_before_the_second_check_starts_over():
    box = stuck_named_box()
    tick = checker(box)
    assert tick() is None
    [s] = box.live('takdev-emu')
    s['groups'] = sess(0, 'x', ('OPS',))['groups']
    assert tick() is None
    s['groups'] = [{'name': '__ANON__', 'direction': 'IN'}]    # lost again: the count starts at one
    assert tick() is None
    assert box.drops() == []


def test_an_empty_connection_newer_than_one_listed_with_groups_is_the_real_one_and_is_healed():
    """nuc Nov 25: the emulator's old socket was still listed with its groups, the new connection sat on __ANON__."""
    box = stuck_named_box()
    box.subs.append(sess(10, 'takdev-emu'))        # the old connection TAK still lists, with its groups
    tick = checker(box)
    assert tick() is None and tick() == 'dropped'
    assert box.drops() == ['tls:16']               # the newer, empty one, not the old one
    box.t += 20
    assert tick() is None and tick() == 'restart'  # it came back empty again
    assert len(box.clean_restarts()) == 1


def test_one_connection_with_groups_makes_the_users_empty_ghosts_harmless():
    box = stuck_named_box()
    box.subs.append(sess(17, 'takdev-emu'))        # the same user's newer connection has its groups
    tick = checker(box)
    for _ in range(8):
        assert tick() is None
    assert box.drops() == [] and any_restart(box) == []


def test_a_connection_tak_refuses_to_drop_is_not_judged_again_and_never_restarts_tak():
    box = stuck_named_box(ghosts={'tls:16'})
    tick = checker(box)
    for _ in range(10):
        assert tick() is None
    assert box.drops() == ['tls:16']                # tried once
    assert any_restart(box) == []


def test_a_phone_tak_gave_no_user_at_all_but_client_history_names_is_healed_the_same_way():
    """test12 Nov 25: the stuck emulator had no DN and no username; its device's history says takdev-emu."""
    box = stuck_unnamed_box()
    tick = checker(box)
    assert tick() is None and tick() == 'dropped'
    box.t += 20
    [again] = box.live('takdev-emu')
    assert again['dn'] is None and not again['groups']          # back the same way
    assert tick() is None and tick() == 'restart'
    assert box.clean_restarts() == [['systemctl', 'start', 'takserver']] and box.messaging_restarts() == []
    assert box.restarts() == [] and box.ignite_ok is True
    [now] = box.live('takdev-emu')
    assert now['username'] == 'takdev-emu' and now['groups']
    assert [k for k, _d, _a in box.msg_alerts] == ['restarted']


def test_a_phone_with_no_user_and_no_history_is_left_to_the_other_checks():
    box = stuck_unnamed_box(history={})                         # nothing says whose it is
    tick = checker(box)
    for _ in range(8):
        assert tick() is None
    assert box.drops() == [] and any_restart(box) == []


def test_a_client_the_restart_did_not_fix_never_restarts_tak_again_for_hours():
    box = stuck_named_box(messaging_restart='no_fix')
    tick = checker(box)
    assert 'restart' in run_until(tick, 'restart')
    assert [k for k, _d, _a in box.msg_alerts] == ['still']
    box.t += _const('_TAK_MESSAGING_RESTART_GAP_S') + 600       # the 30-min limit is over, the client is still stuck
    for _ in range(10):
        tick()
    assert len(box.clean_restarts()) == 1


# ── ops #1571 (infra-TAK #861): a Node-RED feed stayed groupless and was restarted for every 6 hours ──

def test_a_client_that_came_back_groupless_is_never_restarted_for_again_not_even_after_six_hours():
    """infra-TAK #861: restart, 8089 back in ~35 s, the feed is back with no groups, again 6 h later, for ever.
    The restart has shown it does not fix that client: no second one, whatever the time."""
    box = stuck_named_box(messaging_restart='no_fix')
    tick = checker(box)
    assert 'restart' in run_until(tick, 'restart')
    assert [k for k, _d, _a in box.msg_alerts] == ['still']
    assert 'will not restart' in box.msg_alerts[0][1] and 'takdev-emu' in box.msg_alerts[0][1]
    assert any('restarting does not fix it' in l for l in box.log)
    for day in range(1, 8):                                      # a week of one-minute checks, sampled every few hours
        box.t += _const('_TAK_GROUPLESS_FUTILE_S')
        box.subs = [x for x in box.subs if x['_cn'] != 'takdev-emu'] + [sess(70 + day, 'takdev-emu', ('__ANON__',))]
        for _ in range(8):
            assert tick() is None
    assert len(box.clean_restarts()) == 1 and box.restarts() == [] and box.messaging_restarts() == []
    assert [k for k, _d, _a in box.msg_alerts] == ['still']      # and one mail, not one per six hours


def test_the_give_up_survives_a_console_restart_or_update():
    """infra-TAK #861: every console update lost the in-memory record and added a try 30 min later."""
    box = stuck_named_box(messaging_restart='no_fix')
    tick = checker(box)
    assert 'restart' in run_until(tick, 'restart')
    assert box.settings['tak_messaging_heal']['futile']['takdev-emu']['back'] is True
    box.t += _const('_TAK_MESSAGING_RESTART_GAP_S') + 600
    box.subs = [x for x in box.subs if x['_cn'] != 'takdev-emu'] + [sess(71, 'takdev-emu', ('__ANON__',))]
    tick = checker(box)                                          # a new console process: nothing in memory
    for _ in range(10):
        assert tick() in (None,)
    assert len(box.clean_restarts()) == 1 and box.drops() == ['tls:16']


def test_a_client_that_gets_its_groups_is_judged_from_scratch_next_time():
    box = stuck_named_box(messaging_restart='no_fix')
    tick = checker(box)
    assert 'restart' in run_until(tick, 'restart')
    box.subs = [x for x in box.subs if x['_cn'] != 'takdev-emu'] + [sess(72, 'takdev-emu', ('OPS',))]
    box.t = max(box.t, box.tak_start + _const('_TAK_STUCK_MASS_DEADLINE_S'))   # past the boot grace of the restart
    assert tick() is None
    assert 'futile' not in box.settings['tak_messaging_heal']    # it has its groups: the record is gone
    box.t += _const('_TAK_MESSAGING_RESTART_GAP_S') + 600        # later it is stuck again, by a new cause
    box.subs = [x for x in box.subs if x['_cn'] != 'takdev-emu'] + [sess(73, 'takdev-emu', ('__ANON__',))]
    box.messaging_restart = 'fixes'
    assert 'restart' in run_until(tick, 'restart', most=14) and len(box.clean_restarts()) == 2
    [now] = box.live('takdev-emu')
    assert [g for g in now['groups'] if g['name'] != '__ANON__']


def test_a_new_tak_server_start_is_new_evidence_one_more_try():
    box = stuck_named_box(messaging_restart='no_fix')
    tick = checker(box)
    assert 'restart' in run_until(tick, 'restart')
    box.t += _const('_TAK_MESSAGING_RESTART_GAP_S') + 600
    box.tak_start = box.t - 2 * HOUR                             # TAK Server itself was restarted since
    box.subs = [x for x in box.subs if x['_cn'] != 'takdev-emu'] + [sess(74, 'takdev-emu', ('__ANON__',))]
    assert 'restart' in run_until(tick, 'restart', most=16) and len(box.clean_restarts()) == 2


def test_a_client_that_was_offline_after_the_restart_may_be_tried_again_after_six_hours():
    """No proof the restart failed for it (it had not reconnected): the old wait stays."""
    box = stuck_named_box(messaging_restart='offline')
    tick = checker(box)
    assert 'restart' in run_until(tick, 'restart')
    assert box.settings['tak_messaging_heal']['futile']['takdev-emu']['back'] is False
    assert [k for k, _d, _a in box.msg_alerts] == ['still']
    box.t += _const('_TAK_MESSAGING_RESTART_GAP_S') + 600
    box.subs = [sess(75, 'takdev-emu', ('__ANON__',))]           # it is back, groupless: inside the six hours
    for _ in range(10):
        assert tick() is None
    assert len(box.clean_restarts()) == 1
    box.t += _const('_TAK_GROUPLESS_FUTILE_S')
    box.subs = [x for x in box.subs if x['_cn'] != 'takdev-emu'] + [sess(76, 'takdev-emu', ('__ANON__',))]
    assert 'restart' in run_until(tick, 'restart', most=14) and len(box.clean_restarts()) == 2


def test_the_futile_record_helpers_survive_a_damaged_settings_value():
    box = stuck_named_box(settings={'tak_messaging_heal': {'futile': 'garbage'}})
    ns = box.ns()
    assert ns['_tak_futile_get']() == {}
    ns['_tak_futile_update'](add={'x': {'t': 1, 'back': True, 'tak_start': 5}})
    assert box.settings['tak_messaging_heal']['futile'] == {'x': {'t': 1, 'back': True, 'tak_start': 5}}
    assert ns['_tak_futile_skip']({'t': 1, 'back': True, 'tak_start': 5}, 10 ** 9, 5) is True
    assert ns['_tak_futile_skip']({'t': 1, 'back': True, 'tak_start': 5}, 10 ** 9, 500) is False
    assert ns['_tak_futile_skip']({'back': 'x', 'tak_start': 'bad'}, 10 ** 9, 5) is False
    assert ns['_tak_futile_skip'](None, 10 ** 9, 5) is False


def test_a_client_name_with_control_characters_cannot_forge_a_log_line():
    box = stuck_named_box()
    tick = checker(box)
    real = tick.ns['_tak_client_sessions']
    tick.ns['_tak_client_sessions'] = lambda devices=None, errs=None: [
        dict(s, cn=s['cn'] + '\nforged line') if s['uid'].endswith(':16') else s for s in (real(devices, errs) or [])]
    tick.ns['_ldap_users_tak_group_counts'] = lambda p, cns: {c.lower(): 1 for c in cns}
    tick()
    tick()
    assert box.drops() == ['tls:16']
    assert any('dropped 1 connection(s)' in l for l in box.log) and not any('\nforged' in l for l in box.log)


def test_file_users_are_never_touched():
    box = stuck_named_box(stuck_cache=())
    box.subs.append(sess(18, 'admin', ('__ANON__',)))
    tick = checker(box)
    tick.ns['_ldap_users_tak_group_counts'] = lambda p, cns: {c.lower(): 1 for c in cns}
    for _ in range(8):
        tick()
    assert 'tls:18' not in box.drops()


def test_unreadable_client_list_keeps_the_count_and_does_nothing():
    box = stuck_named_box()
    tick = checker(box)
    assert tick() is None
    box.api_ok = False
    assert tick() is None and box.drops() == []
    box.api_ok = True
    assert tick() == 'dropped'                      # the first check still counts


def test_a_restarted_tak_starts_the_count_over():
    box = stuck_named_box()
    tick = checker(box)
    assert tick() is None and tick() == 'dropped'
    box.tak_start = box.t - 10                      # TAK Server restarted
    assert tick() is None
    assert any_restart(box) == []


# ── where a restart is not possible ────────────────────────────────────────────────────

def test_a_docker_tak_gets_the_alert_and_no_restart():
    box = stuck_named_box(container=True)
    tick = checker(box)
    out = run_until(tick, 'alert')
    assert 'alert' in out
    assert any_restart(box) == []
    assert [k for k, _d, _a in box.msg_alerts] == ['docker']


def test_a_restart_that_fails_is_alerted_and_is_no_proof_against_the_client():
    """The start failed: no "restarting does not fix it" record, only the 6-hour wait; the slot stays used."""
    box = stuck_named_box(restart_rc=1)
    tick = checker(box)
    assert 'restart' in run_until(tick, 'restart')
    assert len(box.clean_restarts()) == 1 and box.messaging_restarts() == [] and box.restarts() == []
    assert any('TAK Server restart failed' in l for l in box.log)
    assert [k for k, _d, _a in box.msg_alerts] == ['still'] and 'not fully up' in box.msg_alerts[0][1]
    assert box.settings['tak_messaging_heal']['futile']['takdev-emu']['back'] is False
    assert box.settings['tak_messaging_heal']['restart_epoch'] > 0     # no restart every minute
    for _ in range(10):
        assert tick() is None
    assert len(box.clean_restarts()) == 1


def test_an_rpm_tak_with_no_messaging_unit_gets_the_same_clean_restart():
    """ops #2065 / infra-TAK #1087: an RPM TAK (Rocky, RHEL) has one takserver.service. The clean restart stops
    and starts that unit, so it heals there too (box-tested on Rocky 9.9, Mon Dec 14): no "one service" alert."""
    box = stuck_named_box(rpm=True)
    tick = checker(box)
    assert 'restart' in run_until(tick, 'restart')
    assert box.clean_restarts() == [['systemctl', 'start', 'takserver']] and box.aux_reaped == 1
    assert box.messaging_restarts() == [] and box.restarts() == []
    assert [k for k, _d, _a in box.msg_alerts] == ['restarted']
    assert not any('runs as one service' in l for l in box.log)


def test_a_console_restart_does_not_repeat_the_restart():
    box = stuck_named_box()
    tick = checker(box)
    run_until(tick, 'restart')
    fresh = checker(box)                            # a new console process: no memory in it, only the saved settings
    box.t += 300
    box.stuck_cache.add('takdev-emu')
    box.subs = [s for s in box.subs if s['_cn'] != 'takdev-emu'] + [sess(60, 'takdev-emu', ('__ANON__',))]
    assert 'alert' in run_until(fresh, 'alert')
    assert len(box.clean_restarts()) == 1


def test_the_check_does_not_run_while_the_ldap_outage_heal_holds_tak():
    box = stuck_named_box()
    tick = checker(box)
    assert tick() is None and tick() == 'dropped'
    tick.ns['_tak_ldap_recycle_lock'].acquire()     # the heal is working
    for _ in range(6):
        assert tick() is None
    assert any_restart(box) == []


# ── the outage heal uses the same clean restart ─────────────────────────────────────────

def test_heal_that_finds_a_client_back_empty_restarts_tak_cleanly_never_messaging_alone():
    box = stuck_named_box()
    box.request('PgBouncer image swap')
    assert box.recycle() is True      # TAK Server was restarted
    assert box.clean_restarts() == [['systemctl', 'start', 'takserver']] and box.aux_reaped == 1
    assert box.messaging_restarts() == [] and box.restarts() == []
    assert box.ignite_ok is True
    [now] = box.live('takdev-emu')
    assert [g for g in now['groups'] if g['name'] != '__ANON__']
    assert [k for k, _d, _a in box.msg_alerts] == ['restarted']
    st = box.settings['tak_ldap_recycle']
    assert 'pending' not in st and st['last_outcome'] == 'clients healed by a TAK Server restart'


def test_heal_that_the_restart_does_not_fix_is_alerted_and_restarts_once():
    box = stuck_named_box(messaging_restart='no_fix')
    box.request('PgBouncer image swap')
    assert box.recycle() is True      # TAK Server was restarted
    assert len(box.clean_restarts()) == 1 and box.restarts() == [] and box.messaging_restarts() == []
    assert [k for k, _d, _a in box.msg_alerts] == ['still']
    assert box.settings['tak_ldap_recycle']['last_outcome'] == 'TAK restarted, clients still without groups'


def test_heal_inside_the_30_minute_gap_sends_the_alert_and_restarts_nothing():
    box = stuck_named_box(settings={'tak_messaging_heal': {'restart_epoch': T0 - 600}})
    box.request('PgBouncer image swap')
    assert box.recycle() is False
    assert any_restart(box) == []
    assert [k for k, _d, _a in box.msg_alerts] == ['limited']


def test_heal_with_a_failed_restart_is_alerted_and_uses_the_slot():
    box = stuck_named_box(restart_rc=1)
    box.request('PgBouncer image swap')
    assert box.recycle() is True      # TAK Server was stopped (clients dropped), then its start failed
    assert len(box.clean_restarts()) == 1 and box.restarts() == [] and box.messaging_restarts() == []
    assert any('TAK Server restart failed' in l for l in box.log)
    assert [k for k, _d, _a in box.msg_alerts] == ['still']
    assert box.settings['tak_messaging_heal']['restart_epoch'] > 0
    assert box.settings['tak_ldap_recycle']['pending']     # kept: the next check looks again


def test_heal_on_a_docker_tak_keeps_the_old_full_restart():
    box = stuck_named_box(container=True, tak_ldap_ok=False, stuck_cache=())
    box.subs = [s for s in box.subs if s['_cn'] != 'takdev-emu'] + [sess(16, 'takdev-emu', (), unmapped=True)]
    box.request('PgBouncer image swap')
    assert box.recycle() is True
    assert box.restarts() == [['docker', 'restart', 'takserver']] and box.messaging_restarts() == []
    assert box.clean_restarts() == []


def test_a_changed_ldap_credential_still_restarts_tak_server():
    box = stuck_named_box()
    box.request('LDAP credential changed', restart=True)
    assert box.recycle() is True
    assert box.restarts() == [['systemctl', 'restart', 'takserver']] and box.messaging_restarts() == []
    assert box.clean_restarts() == []


# ── the wiring and the mail ───────────────────────────────────────────────────────────────

def test_the_one_minute_loop_runs_the_new_check_after_the_mass_check():
    loop = _src('_tak_stuck_mass_loop')
    assert loop.index('_tak_stuck_mass_check(log)') < loop.index('_tak_groupless_clients_check(log)')


def test_the_groupless_restart_is_the_clean_full_restart_and_never_a_shell():
    src = _src('_tak_groupless_restart')
    assert '_tak_restart_and_wait(plog, tag)' in src
    assert 'shell=True' not in src and 'os.system' not in src and 'subprocess' not in src
    assert "'takserver-messaging'" not in src


def test_nothing_in_the_console_restarts_takserver_messaging_alone():
    """infra-TAK #1087: a messaging-only restart leaves the other JVMs with stopped Ignite caches."""
    assert not re.search(r"\[\s*'systemctl'\s*,\s*'restart'\s*,\s*'takserver-messaging'\s*\]", APP)
    assert 'def _tak_messaging_only_restart(' not in APP


def _alert_ns(sent, settings):
    import datetime
    import socket
    import time as _time

    class _T:
        now = 1_800_000_000.0
        time = staticmethod(lambda: _T.now)
        sleep = staticmethod(_time.sleep)
    ns = {'datetime': datetime.datetime, 'time': _T, 'socket': socket, 're': re,
          'load_settings': lambda: settings, 'save_settings': lambda s: settings.update(s),
          '_write_priv': lambda *a, **k: None, '_guarddog_server_identifier': lambda s: 'box1',
          '_guarddog_send_alert_email_via_relay': lambda to, subj, body: sent.append((subj, body))}
    for c in ('_TAK_MESSAGING_RESTART_GAP_S', '_TAK_MESSAGING_ALERT_GAP_S'):
        ns[c] = _const(c)
    exec(compile(_src('_tak_messaging_alert'), 'app.py:_tak_messaging_alert', 'exec'), ns)
    return ns, _T


def test_the_mail_is_plain_words_one_per_restart_and_the_repeats_at_most_hourly():
    sent, settings = [], {'guarddog_alert_email': 'ops@example.org'}
    ns, clock = _alert_ns(sent, settings)
    log = []
    ns['_tak_messaging_alert'](log.append, 'restarted', 'one client had no groups')
    ns['_tak_messaging_alert'](log.append, 'restarted', 'one client had no groups')    # a second action = a second mail
    assert len(sent) == 2
    subj, body = sent[0]
    assert 'a phone had no groups' in subj and 'box1' in subj
    assert 'Guard Dog restarted TAK Server' in body and 'Phones reconnect by themselves' in body
    assert 'systemctl' not in body and 'messaging' not in body
    ns['_tak_messaging_alert'](log.append, 'limited', 'x', minutes_ago=10)
    ns['_tak_messaging_alert'](log.append, 'limited', 'x', minutes_ago=11)             # inside the hour: nothing more
    assert len(sent) == 3
    clock.now += _const('_TAK_MESSAGING_ALERT_GAP_S')
    ns['_tak_messaging_alert'](log.append, 'limited', 'x', minutes_ago=70)
    assert len(sent) == 4


def test_the_still_and_docker_mails_say_what_happened():
    sent, settings = [], {'guarddog_alert_email': 'ops@example.org'}
    ns, clock = _alert_ns(sent, settings)
    ns['_tak_messaging_alert'](lambda m: None, 'still', 'x')
    clock.now += _const('_TAK_MESSAGING_ALERT_GAP_S')
    ns['_tak_messaging_alert'](lambda m: None, 'docker', 'x')
    (s_subj, s_body), (d_subj, d_body) = sent
    assert 'after TAK Server restarted' in s_subj and 'LDAP outpost' in s_body
    assert 'Docker' in d_body and 'did not restart anything' in d_body
    assert not [b for _s, b in sent if 'messaging' in b]
