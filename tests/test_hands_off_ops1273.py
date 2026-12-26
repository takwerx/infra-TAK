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
"""A module switched to "hands off" is left alone by infra-TAK itself (GH #739, ops #1273).

Authentik, TAK Portal and CloudTAK each get a switch. While it is on, nothing runs on that module
unasked: no post-update auto-deploy, no start-up heal or converge step for it, and Guard Dog does not
restart it (tests/test_guarddog_hands_off_ops1273.py). A button the operator presses still works.

app.py cannot be imported in a test. The helpers are cut out of it and run with stand-ins; the
"nothing runs unguarded" rule is checked on its syntax tree: every call to a step that changes a
module must sit under a hands-off check.
"""

import ast
import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from modules import hands_off as ho  # noqa: E402

APP = (ROOT / 'app.py').read_text()
TREE = ast.parse(APP)


def _func(name, within=None):
    root = within or TREE
    for n in ast.walk(root):
        if isinstance(n, ast.FunctionDef) and n.name == name:
            return n
    raise AssertionError(f'{name} not found')


def _src(name):
    return ast.get_source_segment(APP, _func(name))


# ── the settings helpers ─────────────────────────────────────────────────────

def test_default_is_nothing_hands_off_and_junk_is_ignored():
    assert ho.current({}) == set() and ho.current(None) == set()
    assert ho.current({'hands_off_modules': 'cloudtak'}) == set()               # wrong type
    assert ho.current({'hands_off_modules': ['cloudtak', 'nope', 3, None]}) == {'cloudtak'}
    assert ho.guarddog_file_text({}) == ''


def test_switching_a_module_on_and_off_keeps_the_others():
    s = {}
    s['hands_off_modules'] = ho.with_state(s, 'cloudtak', True)
    s['hands_off_modules'] = ho.with_state(s, 'authentik', True)
    assert s['hands_off_modules'] == ['authentik', 'cloudtak']
    s['hands_off_modules'] = ho.with_state(s, 'cloudtak', False)
    assert s['hands_off_modules'] == ['authentik']
    assert ho.is_on(s, 'authentik') and not ho.is_on(s, 'cloudtak')
    with pytest.raises(KeyError):
        ho.with_state(s, 'takserver', True)


def test_the_file_guard_dog_reads_is_one_name_per_line():
    assert ho.guarddog_file_text({'hands_off_modules': ['takportal', 'authentik']}) == 'authentik\ntakportal\n'


# ── the app.py helpers ───────────────────────────────────────────────────────

def _helpers(settings):
    out = []
    ns = {'_ho': ho, 'load_settings': lambda: settings, 'print': lambda *a, **k: out.append(' '.join(map(str, a)))}
    for n in ('_module_hands_off', '_hands_off_skip'):
        exec(compile(_src(n), 'app.py', 'exec'), ns)
    return ns, out


def test_skip_is_false_by_default_and_true_with_a_journal_line_when_on():
    ns, out = _helpers({})
    assert ns['_hands_off_skip']('authentik', 'x') is False and out == []
    ns, out = _helpers({'hands_off_modules': ['authentik']})
    assert ns['_hands_off_skip']('authentik', 'the tuning') is True
    assert ns['_hands_off_skip']('cloudtak', 'x') is False
    assert out == ['Hands off: Authentik is set to hands off, skipping the tuning']


def test_an_unreadable_settings_file_reads_as_not_hands_off():
    def boom():
        raise OSError('gone')
    ns = {'_ho': ho, 'load_settings': boom}
    exec(compile(_src('_module_hands_off'), 'app.py', 'exec'), ns)
    assert ns['_module_hands_off']('cloudtak') is False


def _sync(settings, files):
    wrote = []
    ns = {'_ho': ho, 'os': type('O', (), {'path': type('P', (), {
              'isdir': staticmethod(lambda p: True), 'dirname': staticmethod(lambda p: '/var/lib/takguard'),
              'exists': staticmethod(lambda p: p in files)})}),
          'load_settings': lambda: settings,
          '_read_priv': lambda p: files[p] if p in files else (_ for _ in ()).throw(FileNotFoundError(p)),
          '_write_priv': lambda p, c, perm=None: (wrote.append((p, c, perm)), files.__setitem__(p, c)),
          'print': lambda *a, **k: None}
    exec(compile(_src('_hands_off_sync_guarddog'), 'app.py', 'exec'), ns)
    return ns['_hands_off_sync_guarddog'], wrote


def test_guard_dog_file_is_not_created_on_a_box_that_never_used_the_switch():
    sync, wrote = _sync({}, {})
    assert sync() is True and wrote == []


def test_guard_dog_file_follows_the_switch_and_is_cleared_when_all_are_off():
    files = {}
    s = {'hands_off_modules': ['cloudtak']}
    sync, wrote = _sync(s, files)
    sync()
    assert files[ho.GUARDDOG_FILE] == 'cloudtak\n' and wrote[0][2] == 0o644
    n = len(wrote)
    sync()
    assert len(wrote) == n                                   # already in step: no second write
    s['hands_off_modules'] = []
    sync()
    assert files[ho.GUARDDOG_FILE] == ''                     # a stale list must not outlive the switch


def test_no_guard_dog_state_folder_means_nothing_to_write():
    wrote = []
    ns = {'_ho': ho, 'os': type('O', (), {'path': type('P', (), {
              'isdir': staticmethod(lambda p: False), 'dirname': staticmethod(lambda p: '/x'),
              'exists': staticmethod(lambda p: False)})}),
          'load_settings': lambda: {'hands_off_modules': ['cloudtak']}, '_write_priv': lambda *a, **k: wrote.append(a),
          '_read_priv': lambda p: '', 'print': lambda *a, **k: None}
    exec(compile(_src('_hands_off_sync_guarddog'), 'app.py', 'exec'), ns)
    assert ns['_hands_off_sync_guarddog']() is False and wrote == []


# ── the routes ───────────────────────────────────────────────────────────────

@pytest.mark.parametrize('fn', ['hands_off_get_api', 'hands_off_set_api'])
def test_routes_need_a_login(fn):
    assert 'login_required' in {getattr(d, 'id', None) for d in _func(fn).decorator_list}


def test_set_route_takes_only_the_three_modules_and_a_real_boolean():
    s = _src('hands_off_set_api')
    assert 'not in _ho.MODULES' in s and "isinstance(body.get('on'), bool)" in s
    assert set(ho.MODULES) == {'authentik', 'takportal', 'cloudtak'}
    assert s.index('save_settings(settings)') < s.index('_hands_off_sync_guarddog(settings)')


# ── nothing runs unguarded: post-update ──────────────────────────────────────

def _is_hands_off_text(seg, key=None):
    """True when `seg` holds the hands-off check. For CloudTAK the check can also be
    `_cloudtak_standdown(...)`: it is `_hands_off_skip('cloudtak', ...)` or the Guard Dog maintenance
    check (ops #2276). The test below pins that wrapper."""
    if 'hands_off_skip' in seg and (key is None or f"'{key}'" in seg):
        return True
    return '_cloudtak_standdown(' in seg and key in (None, 'cloudtak')


def _first_stmt_is_guard(fn, key):
    body = [n for n in fn.body if not (isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant))]   # skip docstring
    node = body[0]
    return (isinstance(node, ast.If) and _is_hands_off_text(ast.get_source_segment(APP, node.test), key)
            and isinstance(node.body[0], ast.Return))


def test_cloudtak_standdown_is_the_hands_off_check_plus_maintenance():
    s = _src('_cloudtak_standdown')
    assert "_hands_off_skip('cloudtak'" in s and '_maintenance_skip(' in s


@pytest.mark.parametrize('fn,key', [
    ('_auto_authentik', 'authentik'), ('_auto_takportal', 'takportal'), ('_auto_cloudtak', 'cloudtak'),
    ('_auto_harden_cloudtak', 'cloudtak'), ('_auto_authentik_ports', 'authentik'),
    ('_startup_harden_tak_portal_ports', 'takportal'), ('_startup_harden_cloudtak_ports', 'cloudtak'),
    ('_startup_heal_cloudtak_media_hls', 'cloudtak'), ('_startup_heal_cloudtak_etl_layer', 'cloudtak'),
    ('_startup_authentik_idle_load_converge', 'authentik'), ('_startup_app_access_policy_converge', 'authentik'),
    ('_selfheal_cloudtak_corrupt_icons', 'cloudtak'),
])
def test_each_automatic_step_starts_with_the_hands_off_check(fn, key):
    assert _first_stmt_is_guard(_func(fn), key), f'{fn} does not start with a hands-off check for {key}'


def _is_gate_try(node):
    """A `try:` whose first statement is `_hands_off_gate(...)` and whose first handler is
    `except _HandsOffSkipped: pass` (ops #1273: the old code stays where it was, no `if` around it)."""
    if not isinstance(node, ast.Try) or not node.body or not node.handlers:
        return False
    first = node.body[0]
    h = node.handlers[0]
    return (isinstance(first, ast.Expr) and isinstance(first.value, ast.Call)
            and getattr(first.value.func, 'id', '') == '_hands_off_gate'
            and isinstance(h.type, ast.Name) and h.type.id == '_HandsOffSkipped'
            and len(h.body) == 1 and isinstance(h.body[0], ast.Pass))


def _ancestors_with_guard(tree_root, call):
    """True when `call` sits inside a gate `try` (see _is_gate_try), or inside an
    `if ... _hands_off_skip(...)` (either branch) or an `if` that names it. The gate itself must not
    count the gate call's own try body only: the call has to come AFTER the gate line."""
    parents = {}
    for p in ast.walk(tree_root):
        for c in ast.iter_child_nodes(p):
            parents[c] = p
    n = call
    while n in parents:
        child, n = n, parents[n]
        if isinstance(n, ast.If) and _is_hands_off_text(ast.get_source_segment(APP, n.test)):
            return True
        if _is_gate_try(n) and child in n.body[1:]:
            return True
    return False


# Steps in `_startup_migrations` and in the post-update body that change a hands-off-able module.
GATED_STARTUP = {
    'authentik': ['_authentik_apply_official_tunings', '_authentik_fix_pg_idle_timeout', '_ensure_authentik_gunicorn_timeout',
                  '_ensure_authentik_pg_persistent_connections', '_patch_authentik_conn_max_age_60_to_10',
                  '_patch_authentik_web_max_requests_to_1000', '_ensure_authentik_pgbouncer',
                  '_ensure_authentik_worker_direct_pg', '_ensure_authentik_server_direct_listen',
                  '_ensure_authentik_pgbouncer_image', '_ensure_authentik_pgbouncer_pool_size',
                  '_patch_authentik_max_requests_snap_to_baseline_if_pgbouncer', '_authentik_fix_ldap_flow_recursion',
                  '_authentik_fix_trusted_proxy_cidrs', '_authentik_docker_socket_converge',
                  '_ensure_embedded_outpost_authentik_host', '_ensure_authentik_proxy_external_hosts_canonical',
                  '_ensure_authentik_proxy_session_length', '_heal_authentik_proxy_chain_all_services',
                  '_authentik_webadmin_role_check_and_heal', '_authentik_setup_reputation_policy',
                  '_ensure_authentik_login_copy', '_ensure_authentik_event_retention', '_ensure_authentik_local_avatars',
                  '_ensure_authentik_recovery_flow',
                  '_authentik_reap_ghost_channels_conns', '_ensure_authentik_tasklog_purge_script',
                  '_auto_authentik_tasklog_purge', '_auto_authentik_channel_purge',
                  '_heal_takauthentik_tasklog_purge_stale_failed_state', '_auto_remove_stale_docker_service_connections',
                  '_f2b_selfheal_authentik_log_level', '_patch_authentik_compose_network',
                  '_ensure_infratak_network_for_authentik'],
    'takportal': ['_heal_takportal_authentik_token', '_takportal_install_caddy_validate_shim',
                  '_takportal_harden_logout_file', '_heal_takportal_ssh_key', '_takportal_admin_guardrail',
                  '_takportal_sync_map_channels', '_start_takportal_mapsync_watchdog', '_heal_takportal_ssh_firewall',
                  '_patch_takportal_compose_network', '_ensure_infratak_network_for_portal'],
    'cloudtak': ['_selfheal_cloudtak_stream_route'],
}


def test_every_start_up_step_that_changes_a_module_is_under_a_hands_off_check():
    fn = _func('_startup_migrations')
    seen = {}
    for call in ast.walk(fn):
        if isinstance(call, ast.Call) and isinstance(call.func, ast.Name):
            for key, names in GATED_STARTUP.items():
                if call.func.id in names:
                    seen.setdefault(call.func.id, []).append((key, _ancestors_with_guard(fn, call)))
    missing = [n for ns in GATED_STARTUP.values() for n in ns if n not in seen]
    assert not missing, f'start-up no longer calls {missing}: update this list'
    unguarded = [n for n, hits in seen.items() if not all(g for _, g in hits)]
    assert not unguarded, f'start-up calls these with no hands-off check: {unguarded}'
    # and the guard names the right module for each
    for n, hits in seen.items():
        for key, _ in hits:
            assert n in GATED_STARTUP[key]


def test_the_mediamtx_converge_does_not_refresh_a_hands_off_cloudtaks_override():
    fn = _func('_mediamtx_converge_cloudtak_read')
    calls = [c for c in ast.walk(fn) if isinstance(c, ast.Call) and getattr(c.func, 'id', '') == '_cloudtak_refresh_override']
    assert len(calls) == 1
    assert _ancestors_with_guard(fn, calls[0]), 'the CloudTAK override refresh runs for a hands-off CloudTAK'


# The console's own background watchdogs (found by the Guard Dog box test on Dec 1: Guard Dog changed
# nothing for a hands-off Authentik, but the console's pool watchdog restarted authentik-server-1 21 s
# later). A watchdog thread keeps running, so the check is made on EVERY tick, not once at start.
WATCHDOGS = {
    '_authentik_channels_pool_watchdog_loop': 'authentik',   # restarts authentik-server-1, resizes the pool
    '_authentik_ldap_sa_bind_watchdog_loop': 'authentik',    # re-sets the service account, recreates the LDAP outpost
    '_takportal_mapsync_watchdog_loop': 'takportal',         # re-writes the portal's map channels
    '_ak_ldap_cache_watch_tick': 'authentik',                # flips the LDAP outpost's bind mode
}


@pytest.mark.parametrize('fn_name,key', sorted(WATCHDOGS.items()))
def test_each_background_watchdog_checks_hands_off_on_every_tick(fn_name, key):
    fn = _func(fn_name)
    calls = [c for c in ast.walk(fn) if isinstance(c, ast.Call) and getattr(c.func, 'id', '') == '_module_hands_off'
             and c.args and isinstance(c.args[0], ast.Constant) and c.args[0].value == key]
    assert calls, f'{fn_name} never asks whether {key} is hands off'
    loops = [n for n in ast.walk(fn) if isinstance(n, ast.While)]
    if loops:   # a thread loop: the question has to sit inside the loop, so a switch turned on later is seen
        inside = {id(c) for w in loops for c in ast.walk(w)}
        assert any(id(c) in inside for c in calls), f'{fn_name} asks only once, outside its loop'


def test_the_watchdog_that_restarts_authentik_server_does_nothing_for_a_hands_off_authentik():
    # the check comes BEFORE the first restart in the loop body
    fn = _func('_authentik_channels_pool_watchdog_loop')
    src = ast.get_source_segment(APP, fn)
    assert src.index("_module_hands_off('authentik'") < src.index("'docker', 'restart', 'authentik-server-1'")


def _container_ns(hands_off):
    ns, out = _helpers({'hands_off_modules': hands_off})
    exec(compile(_src('_hands_off_container'), 'app.py', 'exec'), ns)
    return ns, out


def test_a_container_belongs_to_its_module_by_name():
    ns, _ = _container_ns(['authentik', 'cloudtak', 'takportal'])
    f = ns['_hands_off_container']
    assert all(f(n) for n in ('authentik-server-1', 'authentik-ldap-1', 'cloudtak-api-1', 'tak-portal', 'tak-portal-postgres'))
    assert not any(f(n) for n in ('nodered', 'mediamtx', 'caddy', '', None))
    ns, _ = _container_ns(['cloudtak'])
    assert ns['_hands_off_container']('cloudtak-api-1') and not ns['_hands_off_container']('authentik-server-1')


def _run_sweep(hands_off):
    """Run _post_update_service_recovery_sweep against a fake Docker with four stopped containers."""
    ns, _ = _container_ns(hands_off)
    started, said = [], []

    class R:
        def __init__(self, out='', rc=0):
            self.stdout, self.stderr, self.returncode = out, '', rc

    class FakeSub:
        TimeoutExpired = type('TimeoutExpired', (Exception,), {})

        @staticmethod
        def run(cmd, **k):
            if cmd[:3] == ['docker', 'ps', '-a']:
                return R('authentik-server-1\texited\ncloudtak-api-1\texited\ntak-portal\texited\nnodered\texited\n')
            if cmd[:2] == ['docker', 'start']:
                started.append(cmd[2])
                return R()
            return R('disabled', 1)    # systemctl: nothing enabled
    ns.update({'subprocess': FakeSub, '_sudo_wrap': lambda c: c})
    exec(compile(_src('_post_update_service_recovery_sweep'), 'app.py', 'exec'), ns)
    ns['_post_update_service_recovery_sweep'](said.append)
    return started, said


def test_the_post_update_sweep_starts_every_stopped_module_when_nothing_is_hands_off():
    started, _ = _run_sweep([])
    assert sorted(started) == ['authentik-server-1', 'cloudtak-api-1', 'nodered', 'tak-portal']


def test_the_post_update_sweep_leaves_a_stopped_hands_off_module_stopped():
    started, said = _run_sweep(['authentik', 'takportal'])
    assert sorted(started) == ['cloudtak-api-1', 'nodered']
    assert sum('Hands off: not starting' in l for l in said) == 2


def test_boot_recovery_reports_a_stopped_hands_off_module_but_does_not_start_it():
    assert "'repair': not _hands_off_container(name)" in _src('_boot_recovery_probe')


def test_the_post_update_authentik_blocks_and_compose_heals_are_guarded():
    s = _src('_post_update_auto_deploy')
    for key, what in (('authentik', 'the post-update Authentik fixes and tunings'),
                      ('authentik', 'the post-update reputation policy'),
                      ('authentik', 'the Authentik container hardening'),
                      ('takportal', 'the TAK Portal override rewrite'),
                      ('cloudtak', 'the CloudTAK certificate heal'),
                      ('authentik', 'the compose YAML self-heal')):
        args = f"('{key}', '{what}')"
        assert f'_hands_off_skip{args}' in s or f'_hands_off_gate{args}' in s, (key, what)
    # the self-heal is skipped by NOT calling it, not by an error
    assert "None if _hands_off_skip('authentik', 'the compose YAML self-heal') else _self_heal_authentik_compose()" in s
    assert "None if _hands_off_skip('authentik', 'the startup compose YAML self-heal') else _self_heal_authentik_compose()" in _src('_startup_migrations')


def test_post_update_tunings_run_for_other_modules_and_for_a_box_with_no_switch():
    # The gate only skips; with the switch off the very same call runs. (The skip helper is the only
    # new branch point, and test_skip_is_false_by_default... proves it answers False.)
    s = _src('_post_update_auto_deploy')
    assert '_hands_off_gate(' in s and s.count('_ensure_authentik_gunicorn_timeout(') == 1


def test_every_gate_is_the_first_line_of_a_try_that_ends_on_the_skip_exception():
    """Proof of the additive form: all gate calls sit first in a try, with `except _HandsOffSkipped:
    pass` ahead of the old handlers, so a skip ends only that block and nothing else."""
    tree = ast.parse(APP)
    gates = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and getattr(n.func, 'id', '') == '_hands_off_gate']
    assert len(gates) >= 40
    tries = [n for n in ast.walk(tree) if isinstance(n, ast.Try) and n.body
             and isinstance(n.body[0], ast.Expr) and isinstance(n.body[0].value, ast.Call)
             and getattr(n.body[0].value.func, 'id', '') == '_hands_off_gate']
    assert len(tries) == len(gates), 'a _hands_off_gate call is not the first line of its try'
    bad = [t.lineno for t in tries if not _is_gate_try(t)]
    assert not bad, f'try at lines {bad} has no `except _HandsOffSkipped: pass` as its first handler'


# Every step of the post-update body that changes one of the three modules, by module (ops #1273,
# found by the box test on Tue Dec 1: four steps still ran for a hands-off module). When someone adds
# a post-update step for one of these modules, this list and the check below make them gate it.
GATED_POST_UPDATE = {
    'authentik': ['_auto_remove_stale_docker_service_connections', '_authentik_tasklog_cleanup',
                  '_authentik_webadmin_role_check_and_heal', '_ensure_authentik_ldap_outpost_on_fqdn',
                  '_ensure_authentik_gunicorn_timeout', '_ensure_authentik_pg_persistent_connections',
                  '_apply_authentik_ldap_routing_repair', '_authentik_apply_official_tunings',
                  '_authentik_fix_pg_idle_timeout', '_authentik_fix_ldap_flow_recursion',
                  '_authentik_fix_trusted_proxy_cidrs', '_authentik_setup_reputation_policy',
                  '_ensure_authentik_proxy_external_hosts_canonical', '_heal_authentik_proxy_chain_all_services',
                  '_ensure_authentik_proxy_session_length', '_ensure_authentik_ldap_service_account',
                  '_dedupe_authentik_capdrop', '_auto_authentik', '_auto_authentik_ports'],
    'takportal': ['_auto_harden_takportal', '_takportal_admin_guardrail', '_auto_takportal', '_takportal_setup_ssh',
                  '_write_takportal_override'],
    'cloudtak': ['_auto_harden_cloudtak', '_auto_cloudtak', '_cloudtak_media_hls_heal'],
}


def _post_update_guarded(fn, call):
    """True when `call` in `fn` is skipped for a hands-off module: under a gate `try`, under an `if`
    or `x or call()` / `a if b else call()` that names _hands_off_skip, or inside a nested function
    whose first statement is the `if _hands_off_skip(...): return` check."""
    parents = {}
    for p in ast.walk(fn):
        for c in ast.iter_child_nodes(p):
            parents[c] = p
    n = call
    while n in parents:
        child, n = n, parents[n]
        if isinstance(n, (ast.If, ast.IfExp, ast.BoolOp)):
            test = n.test if not isinstance(n, ast.BoolOp) else n
            if _is_hands_off_text(ast.get_source_segment(APP, test)):
                return True
        if _is_gate_try(n) and child in n.body[1:]:
            return True
        # a `try` whose first statement is the hands-off skip (it leaves the later steps nothing to
        # act on: the same-version compose self-heal sets `_heal_msg = None` and every step below
        # is under `if _heal_msg`)
        if (isinstance(n, ast.Try) and n.body and child in n.body[1:]
                and _is_hands_off_text(ast.get_source_segment(APP, n.body[0]))):
            return True
        if isinstance(n, ast.FunctionDef) and n is not fn and n.name != call.func.id:
            src = ast.get_source_segment(APP, n)
            if "_hands_off_skip('" in src and _first_stmt_is_guard(n, src.split("_hands_off_skip('", 1)[1].split("'", 1)[0]):
                return True
            if '_cloudtak_standdown(' in src and _first_stmt_is_guard(n, 'cloudtak'):
                return True
    return False


def test_every_post_update_step_for_a_module_sits_under_a_hands_off_check():
    fn = _func('_post_update_auto_deploy')
    seen = {}
    for call in ast.walk(fn):
        if isinstance(call, ast.Call) and isinstance(call.func, ast.Name):
            for key, names in GATED_POST_UPDATE.items():
                if call.func.id in names:
                    seen.setdefault(call.func.id, []).append((key, call))
    # A step that is defined inside the post-update body (def ...) and called there is guarded by its
    # own first line; one defined at module level is guarded at the call.
    nested = {n.name: n for n in ast.walk(fn) if isinstance(n, ast.FunctionDef) and n is not fn}
    unguarded = []
    for name, hits in seen.items():
        for key, call in hits:
            if name in nested:
                if not _first_stmt_is_guard(nested[name], key):
                    unguarded.append(f'{name} (line {call.lineno}): its first line is not the {key} hands-off check')
            elif not _post_update_guarded(fn, call):
                unguarded.append(f'{name} (line {call.lineno}): call is not under a {key} hands-off check')
    assert not unguarded, 'post-update steps that still run for a hands-off module:\n' + '\n'.join(unguarded)
    # The four the box test caught, by name, so a rename cannot hide them from this check.
    for name in ('_auto_remove_stale_docker_service_connections', '_authentik_tasklog_cleanup',
                 '_takportal_admin_guardrail', '_auto_harden_takportal', '_authentik_webadmin_role_check_and_heal'):
        assert name in seen, f'post-update no longer calls {name}: update GATED_POST_UPDATE'


def test_the_database_security_update_leaves_a_hands_off_module_alone():
    fn = _func('_post_update_auto_deploy')
    calls = [c for c in ast.walk(fn) if isinstance(c, ast.Call) and getattr(c.func, 'id', '') == '_postgres_compose_converge']
    assert len(calls) == 2
    for c in calls:
        assert '_hands_off_pg_stacks' in ast.get_source_segment(APP, c), f'line {c.lineno}: converge not filtered'
    # and the filter does what it says: a hands-off module's stack is dropped, the others stay
    ns, out = _helpers({'hands_off_modules': ['authentik', 'cloudtak']})
    ns['POSTGRES_COMPOSE_STACKS'] = (('authentik', 'Authentik', '~/a', 'p'), ('cloudtak', 'CloudTAK', '~/c', 'q'),
                                     ('takportal', 'TAK Portal', '~/t', 'r'), ('remote_assist', 'Remote Assist', '~/e', 's'))
    exec(compile(_src('_hands_off_pg_stacks'), 'app.py', 'exec'), ns)
    assert [st[0] for st in ns['_hands_off_pg_stacks']()] == ['takportal', 'remote_assist']
    assert len(out) == 2 and all('skipping the post-update PostgreSQL security update' in l for l in out)


def test_the_post_update_skip_line_prints_once_for_the_authentik_tunings_group():
    s = _src('_post_update_auto_deploy')
    what = "'the post-update Authentik fixes and tunings'"
    assert s.count(f"_hands_off_gate('authentik', {what})") == 1
    assert s.count(f"_hands_off_gate('authentik', {what}, quiet=True)") == 8
    ns, out = _helpers({'hands_off_modules': ['authentik']})
    cls = next(n for n in ast.walk(TREE) if isinstance(n, ast.ClassDef) and n.name == '_HandsOffSkipped')
    exec(compile(ast.get_source_segment(APP, cls), 'app.py', 'exec'), ns)
    exec(compile(_src('_hands_off_gate'), 'app.py', 'exec'), ns)
    for quiet in (False, True, True, True):
        with pytest.raises(ns['_HandsOffSkipped']):
            ns['_hands_off_gate']('authentik', 'the group', quiet=quiet)
    assert len(out) == 1
    ns['_hands_off_gate']('cloudtak', 'the group', quiet=True)   # another module: no raise, no line
    assert len(out) == 1


def test_the_gate_raises_only_when_the_module_is_hands_off():
    ns, out = _helpers({'hands_off_modules': ['authentik']})
    cls = next(n for n in ast.walk(TREE) if isinstance(n, ast.ClassDef) and n.name == '_HandsOffSkipped')
    exec(compile(ast.get_source_segment(APP, cls), 'app.py', 'exec'), ns)
    exec(compile(_src('_hands_off_gate'), 'app.py', 'exec'), ns)
    ran = []

    def block(key):
        try:
            ns['_hands_off_gate'](key, 'the step')
            ran.append(key)
        except ns['_HandsOffSkipped']:
            pass
        except Exception:
            ran.append('old handler ' + key)
    block('authentik')
    block('cloudtak')
    assert ran == ['cloudtak']
    assert out == ['Hands off: Authentik is set to hands off, skipping the step']


def test_a_hands_off_cloudtak_answers_guard_dogs_repair_request_without_repairing():
    s = _src('_cloudtak_autorepair_request')
    i = s.index("if _module_hands_off('cloudtak'):")
    assert i < s.index('_cloudtak_autorepair_lock')
    assert "'state': 'ok'" in s[i:i + 200]


def test_guard_dog_deploy_writes_the_hands_off_file():
    assert '_hands_off_sync_guarddog()' in _src('run_guarddog_deploy')


# ── the pages ────────────────────────────────────────────────────────────────

@pytest.mark.parametrize('page,route,key,name', [
    ('cloudtak.html', 'cloudtak_page', 'cloudtak', 'CloudTAK'),
    ('takportal.html', 'takportal_page', 'takportal', 'TAK Portal'),
    ('authentik.html', 'authentik_page', 'authentik', 'Authentik'),
])
def test_each_page_has_the_switch_and_its_route_passes_the_state(page, route, key, name):
    t = (ROOT / 'templates' / page).read_text()
    assert "{% include '_hands_off_card.html' %}" in t
    s = _src(route)
    assert f"ho_module='{key}'" in s and f"ho_name='{name}'" in s and f"_ho.is_on(settings, '{key}')" in s


def test_the_card_posts_to_the_route_and_says_what_it_skips():
    card = (ROOT / 'templates' / '_hands_off_card.html').read_text()
    assert '/api/hands-off' in card and 'hands-off-toggle' in card
    assert 'security fixes included' in card.replace('\n', ' ').replace('  ', ' ')
    assert 'Buttons you press' in card
    assert 'onclick=' not in card


def test_the_cloudtak_card_says_docker_may_start_it_at_a_reboot():
    # Real reboot on a box (ops #1273): Authentik and TAK Portal (restart: unless-stopped) stayed stopped,
    # but CloudTAK's own compose says restart: always, so Docker started the stopped container itself.
    card = ' '.join((ROOT / 'templates' / '_hands_off_card.html').read_text().split())
    assert "{% if ho_module == 'cloudtak' %}" in card
    assert 'restart: always' in card and 'reboots' in card
    assert 'does not start it again' in card
