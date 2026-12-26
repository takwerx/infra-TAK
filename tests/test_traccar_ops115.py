# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""Traccar Marketplace module (ops #115, infra-TAK #184 / #186), phase 1.

Proof test: on the base commit `modules/traccar.py` does not exist, so this file fails at
import (red). With the change it passes.
"""
import ast
import os
import pathlib
import re
import stat

import pytest

import modules.traccar as T

REPO = pathlib.Path(__file__).resolve().parent.parent
SRC = (REPO / 'modules' / 'traccar.py').read_text(encoding='utf-8')
APP = (REPO / 'app.py').read_text(encoding='utf-8')
BROKER = (REPO / 'broker' / 'takwerx_broker.py').read_text(encoding='utf-8')
BOOTSTRAP = (REPO / 'scripts' / 'connectivity-anchor-bootstrap.sh').read_text(encoding='utf-8')
PASS = 'Ab3dEf9hJk2mNp5qRs8tUv1w'


# ── the brand catalog ────────────────────────────────────────────────────────────

def test_no_catalog_port_is_reserved():
    for key, b in T.TRACCAR_BRANDS.items():
        assert b['port'] not in T.TRACCAR_RESERVED_PORTS, (key, b['port'])


def test_console_and_cloudtak_ports_are_never_in_the_catalog():
    ports = {b['port'] for b in T.TRACCAR_BRANDS.values()}
    assert 5001 not in ports      # infra-TAK console
    assert 5002 not in ports      # CloudTAK loopback bind
    assert not ports & {T.WEB_PORT, T.OSMAND_PORT, 5144}


def test_every_catalog_port_is_one_port_not_a_range_and_unique():
    ports = [b['port'] for b in T.TRACCAR_BRANDS.values()]
    assert all(isinstance(p, int) and 1024 < p < 65536 for p in ports)
    assert len(ports) == len(set(ports))
    assert not any(re.search(r'"0\.0\.0\.0:\d+-\d+', T.render_compose(PASS, [k])) for k in T.TRACCAR_BRANDS)


def test_teltonika_is_in_the_first_list_on_5027():
    assert T.TRACCAR_BRANDS['teltonika']['port'] == 5027
    assert T.TRACCAR_BRANDS['teltonika']['protocol'] == 'teltonika'


def test_descriptor_ports_are_a_literal_list_equal_to_the_catalog():
    tree = ast.parse(SRC)
    found = None
    for node in ast.walk(tree):
        if isinstance(node, ast.Dict):
            for k, v in zip(node.keys, node.values):
                if isinstance(k, ast.Constant) and k.value == 'ports':
                    found = v
    assert isinstance(found, ast.List), 'descriptor ports must be a literal list (the relay test reads it with ast)'
    listed = sorted(ast.literal_eval(found))
    assert listed == sorted('%d/tcp' % b['port'] for b in T.TRACCAR_BRANDS.values())


def test_bootstrap_forwards_exactly_the_catalog_ports():
    m = re.search(r'TRACCAR_PORTS="\$\{TRACCAR_PORTS:-([0-9 ]+)\}"', BOOTSTRAP)
    assert m
    assert sorted(int(p) for p in m.group(1).split()) == sorted(b['port'] for b in T.TRACCAR_BRANDS.values())
    assert '$TRACCAR_PORTS' in re.search(r'^FWD_PORTS=.*$', BOOTSTRAP, re.M).group(0)


# ── the Teltonika SMS text ───────────────────────────────────────────────────────

def test_teltonika_sms_is_exact():
    assert T.teltonika_sms('traccar.example.org') == '  setparam 2001:APN;2002:;2003:;2004:traccar.example.org;2005:5027;2006:0'


def test_teltonika_sms_keeps_the_two_leading_spaces_and_tcp_flag():
    s = T.teltonika_sms('x.y')
    assert s.startswith('  setparam ')
    assert s.endswith(';2006:0')
    assert '2001:APN;' in s          # the operator fills in the APN


def test_cards_show_server_port_protocol_and_sms_only_for_teltonika():
    cards = T.brand_cards(['teltonika', 'gt06'], 'traccar.example.org')
    by = {c['key']: c for c in cards}
    assert by['teltonika']['server'] == 'traccar.example.org'
    assert by['teltonika']['port'] == 5027 and by['teltonika']['protocol'] == 'TCP'
    assert by['teltonika']['sms'].endswith(';2005:5027;2006:0')
    assert by['gt06']['port'] == 5023 and 'sms' not in by['gt06']


def test_queclink_card_names_the_setup_values():
    # Lead ask (ops #115, Sun Dec 13): Queclink GV500CNA setup on the page, next to the Teltonika SMS.
    cards = T.brand_cards(['gl200'], 'traccar.example.org')
    c = cards[0]
    assert c['port'] == 5004 and c['protocol'] == 'TCP' and 'sms' not in c
    setup = dict(c['setup'])
    assert setup['Main server'] == 'traccar.example.org'
    assert setup['Main port'] == '5004'
    assert setup['Report mode'].startswith('3 ')           # 3 = TCP long connection
    assert setup['Server command'] == 'AT+GTSRI'
    assert 'AT+GTBSI' in setup['APN command']
    assert 'GV500' in T.TRACCAR_BRANDS['gl200']['name']


def test_queclink_setup_port_matches_the_brand_port():
    assert dict(T.queclink_setup('x.y'))['Main port'] == str(T.TRACCAR_BRANDS['gl200']['port'])


# ── brand input ──────────────────────────────────────────────────────────────────

def test_validate_brands_accepts_known_and_orders_them():
    out, err = T.validate_brands(['gt06', 'teltonika', 'gt06'])
    assert err is None and out == ['teltonika', 'gt06']


@pytest.mark.parametrize('bad', ['teltonika', {'teltonika': 1}, ['nope'], ['teltonika', 5], [None],
                                 ['teltonika; rm -rf /'], ['../etc'], ['5027'], ['coban'], ['tk103']])
def test_validate_brands_refuses_anything_else(bad):
    out, err = T.validate_brands(bad)
    assert out is None and err


def test_validate_brands_refuses_a_list_longer_than_the_catalog():
    assert T.validate_brands(['teltonika'] * (len(T.TRACCAR_BRANDS) + 1))[1]


def test_no_brands_is_allowed_phones_only():
    assert T.validate_brands(None) == ([], None)
    assert T.validate_brands([]) == ([], None)


def test_deploy_validate_returns_params():
    assert T.deploy_validate({'brands': ['h02']}) == ({'brands': ['h02']}, None)
    assert T.deploy_validate({'brands': 'h02'})[1]


def test_protocols_enable_lists_phone_apps_and_only_ticked_brands():
    assert T.protocols_enable([]) == 'osmand'
    assert T.protocols_enable(['teltonika', 'meitrack']) == 'osmand,teltonika,meitrack'


# ── compose and config ───────────────────────────────────────────────────────────

def test_images_are_pinned_by_tag_and_digest():
    for img in (T.TRACCAR_IMAGE, T.POSTGRES_IMAGE):
        assert re.fullmatch(r'[\w./-]+:[\w.-]+@sha256:[0-9a-f]{64}', img), img
    assert T.TRACCAR_IMAGE.startswith('traccar/traccar:6.16-alpine@sha256:')
    assert T.POSTGRES_IMAGE.startswith('postgres:16-alpine@sha256:')


def _published(compose):
    return re.findall(r'^\s+- "([^"]+:\d+:\d+)"$', compose, re.M)


def test_compose_publishes_loopback_only_when_nothing_is_ticked():
    pubs = _published(T.render_compose(PASS, []))
    assert sorted(pubs) == sorted(['127.0.0.1:8082:8082', '127.0.0.1:5055:5055'])


def test_compose_opens_exactly_the_ticked_brand_ports():
    pubs = _published(T.render_compose(PASS, ['teltonika', 'h02']))
    public = sorted(p for p in pubs if p.startswith('0.0.0.0:'))
    assert public == ['0.0.0.0:5013:5013', '0.0.0.0:5027:5027']
    assert len(pubs) == 4


def test_database_has_no_host_port_and_sits_on_the_internal_network():
    compose = T.render_compose(PASS, ['teltonika'])
    db = compose.split('  traccar:\n')[0]
    assert 'ports:' not in db and '5432' not in db
    assert re.search(r'networks:\n\s+- internal\n', db)
    assert 'internal:\n    internal: true' in compose


def test_config_mount_is_read_only_and_selinux_labelled():
    assert ':/opt/traccar/conf/traccar.xml:ro,z' in T.render_compose(PASS, [])


def test_compose_refuses_a_password_that_is_not_alphanumeric():
    for bad in ('a"b', 'a b', 'a\nb', "a'b", 'a$b'):
        with pytest.raises(ValueError):
            T.render_compose(bad, [])


def test_config_has_protocols_enable_and_web_url_and_escapes_values():
    xml = T.render_config(PASS, ['teltonika'], 'https://traccar.example.org')
    assert "<entry key='protocols.enable'>osmand,teltonika</entry>" in xml
    assert "<entry key='web.url'>https://traccar.example.org</entry>" in xml
    xml = T.render_config(PASS, [], 'https://a.example/?x=1&y=<2>')
    assert '&amp;' in xml and '&lt;2&gt;' in xml and '<2>' not in xml


def test_config_without_oidc_has_no_openid_keys_and_with_oidc_has_them():
    assert 'openid' not in T.render_config(PASS, [], 'http://127.0.0.1:8082')
    xml = T.render_config(PASS, [], 'https://t.example', ('cid', 'sec', 'https://auth.example/application/o/traccar/'))
    for key in ('openid.clientId', 'openid.clientSecret', 'openid.authUrl', 'openid.tokenUrl',
                'openid.userInfoUrl', 'openid.adminGroup'):
        assert key in xml
    # no backchannel given: every endpoint is on the public origin
    assert "<entry key='openid.tokenUrl'>https://auth.example/application/o/token/</entry>" in xml


def test_config_never_sets_issuer_url_so_a_down_authentik_cannot_break_every_page():
    # ops #115 box find: openid.issuerUrl = discovery call at first /api/server; when it fails
    # (Authentik down, or a cert Java does not trust) every page answers 500.
    oidc = ('cid', 'sec', 'https://authentik.example/application/o/traccar/', 'http://authentik-server-1:9000/')
    xml = T.render_config(PASS, [], 'https://t.example', oidc)
    assert 'openid.issuerUrl' not in xml
    assert "<entry key='openid.authUrl'>https://authentik.example/application/o/authorize/</entry>" in xml
    assert "<entry key='openid.tokenUrl'>http://authentik-server-1:9000/application/o/token/</entry>" in xml
    assert "<entry key='openid.userInfoUrl'>http://authentik-server-1:9000/application/o/userinfo/</entry>" in xml


def test_config_skips_oidc_when_the_issuer_is_not_a_url():
    assert 'openid' not in T.render_config(PASS, [], 'https://t.example', ('cid', 'sec', 'not-a-url'))


def test_compose_joins_the_shared_network_only_when_asked():
    plain = T.render_compose(PASS, [])
    assert 'infratak' not in plain
    shared = T.render_compose(PASS, [], shared_net=True)
    assert '      - infratak\n' in shared and '  infratak:\n    external: true\n' in shared
    # the database stays on the internal network only
    db = shared.split('\n  db:\n')[1].split('\n  traccar:\n')[0]
    assert 'infratak' not in db and 'internal' in db


def _fake_ctx(upstream, calls):
    return {'_get_authentik_upstream': lambda s: upstream,
            '_ensure_infratak_docker_network': lambda: calls.append('net'),
            '_ensure_infratak_network_for_authentik': lambda: calls.append('ak')}


def test_backchannel_is_internal_for_local_authentik_and_public_for_remote():
    calls = []
    assert T._authentik_backchannel(_fake_ctx('127.0.0.1:9090', calls), {}) == (T.AUTHENTIK_INTERNAL, True)
    assert calls == ['net', 'ak']
    calls = []
    assert T._authentik_backchannel(_fake_ctx('10.0.0.5:9090', calls), {}) == ('', False)
    assert calls == []


def test_config_refuses_a_control_character():
    with pytest.raises(ValueError):
        T.render_config(PASS, [], 'https://t.example/\n<entry')


def test_web_ui_is_published_on_loopback_only_and_config_has_no_bind_address():
    assert 'web.address' not in T.render_config(PASS, [], 'http://127.0.0.1:8082')
    assert '"127.0.0.1:{web_port}:{web_port}"' in SRC


# ── files, ports, logs ───────────────────────────────────────────────────────────

def test_write_private_is_mode_600_and_replaces(tmp_path):
    p = tmp_path / 'traccar.xml'
    p.write_text('old')
    os.chmod(p, 0o644)
    T._write_private(str(p), 'secret body')
    assert p.read_text() == 'secret body'
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o600
    assert [f.name for f in tmp_path.iterdir()] == ['traccar.xml']     # no temp file left


def test_parse_ss_ports_reads_listen_lines():
    out = ('LISTEN 0 4096 0.0.0.0:5027 0.0.0.0:*\nLISTEN 0 128 127.0.0.1:5002 0.0.0.0:*\n'
           'LISTEN 0 4096 [::]:8443 [::]:*\n')
    assert T.parse_ss_ports(out) == {5027, 5002, 8443}
    assert T.parse_ss_ports('') == set()


def test_busy_ports_reports_only_a_ticked_port_something_holds():
    class R:
        stdout = 'LISTEN 0 4096 0.0.0.0:5027 0.0.0.0:*\n'
    ctx = {'probe_run': lambda *a, **k: R()}
    assert T._busy_ports(ctx, [5027, 5023]) == [5027]


def test_retry_after_a_failed_deploy_does_not_call_its_own_port_busy():
    # box find: the failed deploy never saved traccar_brand_ports, but its container holds 5027
    class R:
        def __init__(self, out):
            self.stdout = out

    def run(cmd, **k):
        if cmd[:2] == ['docker', 'inspect']:
            return R('true\n')
        if cmd[:2] == ['docker', 'port']:
            return R('5027/tcp -> 0.0.0.0:5027\n5027/tcp -> [::]:5027\n8082/tcp -> 127.0.0.1:8082\n')
        return R('LISTEN 0 4096 0.0.0.0:5027 0.0.0.0:*\nLISTEN 0 4096 0.0.0.0:5013 0.0.0.0:*\n')
    ctx = {'probe_run': run}
    assert T._check_ports(ctx, ['teltonika'], previous=[]) == []
    assert T._own_published_ports(ctx) == {5027, 8082}


def _fake_api(monkeypatch, registration_after_put=False, login_ok=True):
    calls = []

    def api(method, path, body=None, auth=None, timeout=10):
        calls.append((method, path, body, auth))
        if (method, path) == ('POST', '/api/users'):
            return 200, {'id': 1}
        if (method, path) == ('GET', '/api/session'):
            return 404, None    # real Traccar 6.16: reads only the session cookie, never Basic auth (box, ops #115)
        if (method, path) == ('GET', '/api/devices') and auth:
            return (200, []) if login_ok else (401, None)
        if (method, path) == ('GET', '/api/server') and auth:
            return 200, {'registration': True}
        if (method, path) == ('PUT', '/api/server'):
            return 200, body
        if (method, path) == ('GET', '/api/server'):
            return 200, {'registration': registration_after_put}
        return 404, None
    monkeypatch.setattr(T, '_api', api)
    return calls


def test_admin_setup_turns_registration_off_and_logs_no_secret(monkeypatch):
    calls = _fake_api(monkeypatch, registration_after_put=False)
    logged = []
    s = {'traccar_admin_email': 'admin@example.org', 'traccar_admin_password': PASS}
    assert T._admin_setup({}, logged.append, s) is True
    assert any(c[0] == 'PUT' and c[2].get('registration') is False for c in calls)
    assert PASS not in '\n'.join(logged)


def test_admin_setup_reports_failure_when_registration_stays_on(monkeypatch):
    _fake_api(monkeypatch, registration_after_put=True)
    logged = []
    s = {'traccar_admin_email': 'admin@example.org', 'traccar_admin_password': PASS}
    assert T._admin_setup({}, logged.append, s) is False
    assert 'Self-registration is still on' in '\n'.join(logged)
    assert PASS not in '\n'.join(logged)


def test_admin_setup_does_not_claim_success_when_the_stored_login_fails(monkeypatch):
    _fake_api(monkeypatch, login_ok=False)
    logged = []
    s = {'traccar_admin_email': 'admin@example.org', 'traccar_admin_password': PASS}
    assert T._admin_setup({}, logged.append, s) is False
    assert PASS not in '\n'.join(logged)


def test_no_plog_call_formats_a_password_or_secret():
    for m in re.finditer(r"plog\((.*)\)\s*$", SRC, re.M):
        line = m.group(1).lower()
        assert not re.search(r'\{[^}]*(pass|secret|pw)[^}]*\}', line), m.group(0)


# ── lifecycle ────────────────────────────────────────────────────────────────────

class _Ctx(dict):
    pass


def _lifecycle_ctx(settings, running):
    saved = []

    class R:
        def __init__(self, out):
            self.stdout = out
    ctx = _Ctx(load_settings=lambda: settings,
               save_settings=lambda s: saved.append(dict(s)),
               probe_run=lambda *a, **k: R('true\n' if running else 'false\n'))
    ctx.saved = saved
    return ctx


def test_detect_not_installed_and_not_running():
    ctx = _lifecycle_ctx({}, running=False)
    assert T.detect(ctx) == {'installed': False, 'running': False}
    assert ctx.saved == []


def test_detect_self_heals_the_flag_when_the_stack_runs():
    ctx = _lifecycle_ctx({}, running=True)
    assert T.detect(ctx) == {'installed': True, 'running': True}
    assert ctx.saved and ctx.saved[0]['traccar_enabled'] is True


def test_uninstall_keeps_data_unless_delete_data_is_exactly_true():
    body = SRC.split('def uninstall(')[1].split('\ndef _backup')[0]
    assert "params.get('delete_data') is True" in body or "delete_data') is True" in body
    # volumes are only removed on that branch
    assert body.count(' -v') + body.count("'-v'") + body.count('--volumes') <= 2


def test_uninstall_closes_ports_caddy_and_authentik():
    body = SRC.split('def uninstall(')[1].split('\ndef _backup')[0]
    for needle in ('_fw_remove', 'generate_caddyfile', '_caddy_reload', "_deregister_authentik_oauth2_app"):
        assert needle in body, needle


def test_deploy_stores_passwords_before_the_first_start():
    body = SRC.split('def deploy(')[1].split('\ndef uninstall')[0]
    assert body.index('traccar_db_password') < body.index('_converge(')


def test_backup_is_mode_600_and_keeps_three():
    body = SRC.split('def _backup(')[1].split('\ndef _run_update')[0]
    assert '0o600' in body or '600' in body
    assert re.search(r'\[:?-?3\]|\[3:\]|\[-3:\]', body)


class FakeDb:
    """The traccar-db container as `_backup` sees it: pg_dump writes a staged file, `wc -c` gives
    its size, `dd` returns one part, `rm` deletes it. Records every argv after `_sudo_wrap`."""

    def __init__(self, data, fail_on=None, short_part=None):
        self.data, self.fail_on, self.short_part = data, fail_on, short_part
        self.staged = None
        self.calls = []

    def __call__(self, argv, **kw):
        self.calls.append(argv)
        assert kw.get('stdout') == T.subprocess.PIPE, 'stdout is read in parts, never streamed whole'
        assert 'cp' not in argv, 'no docker cp: it creates a root-owned file'
        script = argv[argv.index('-c') + 1] if '-c' in argv else ' '.join(argv)
        out = b''
        if self.fail_on and self.fail_on in script:
            return type('R', (), {'returncode': 1, 'stdout': b'', 'stderr': b'no such container'})()
        if 'pg_dump' in script:
            self.staged = self.data
        elif script.startswith('wc -c'):
            out = str(len(self.staged)).encode()
        elif script.startswith('dd '):
            bs, skip = int(argv[-2]), int(argv[-1])
            out = self.staged[bs * skip: bs * (skip + 1)]
            if self.short_part is not None and skip == self.short_part:
                out = out[:-1]
        elif 'rm' in argv:
            self.staged = None
        return type('R', (), {'returncode': 0, 'stdout': out, 'stderr': b''})()


def test_backup_is_staged_in_the_container_and_read_back_in_parts(tmp_path, monkeypatch):
    """ops #115 CI: pg_dump on docker exec stdout goes through the broker in ONE reply capped at
    32 MiB on a non-root console, so a real Traccar database would block every Update. The dump is
    staged in the db container and read back in BACKUP_CHUNK parts into our own mode-600 file
    (`docker cp` made a root-owned file the non-root console could not chmod)."""
    monkeypatch.setattr(T, 'TRACCAR_DIR', str(tmp_path))
    monkeypatch.setattr(T, 'BACKUP_CHUNK', 4)
    data = b'PGDMP-fake-dump-of-ten+'          # 23 bytes: 5 full parts and one of 3
    db = FakeDb(data)
    monkeypatch.setattr(T.subprocess, 'run', db)
    log = []
    T._backup({'_sudo_wrap': lambda a: ['sudo'] + a}, log.append)
    dumps = list((tmp_path / 'backups').glob('traccar-*.dump'))
    assert len(dumps) == 1 and dumps[0].read_bytes() == data
    assert stat.S_IMODE(dumps[0].stat().st_mode) == 0o600
    dump_call = db.calls[0]
    assert dump_call[:4] == ['sudo', 'docker', 'exec', T.DB_CONTAINER]
    assert '-Fc' in dump_call[dump_call.index('-c') + 1] and T.BACKUP_STAGE in dump_call
    assert sum(1 for c in db.calls if 'dd if="$1"' in ' '.join(c)) == 6
    assert db.calls[-1][-3:] == ['rm', '-f', T.BACKUP_STAGE], 'staged dump is removed from the container'
    assert db.staged is None


def test_backup_failure_leaves_no_empty_dump(tmp_path, monkeypatch):
    monkeypatch.setattr(T, 'TRACCAR_DIR', str(tmp_path))
    db = FakeDb(b'x', fail_on='pg_dump')
    monkeypatch.setattr(T.subprocess, 'run', db)
    with pytest.raises(RuntimeError, match='database backup failed'):
        T._backup({'_sudo_wrap': lambda a: a}, lambda m: None)
    assert not list((tmp_path / 'backups').glob('*.dump'))
    assert db.calls[-1][-3:] == ['rm', '-f', T.BACKUP_STAGE]


def test_backup_short_part_is_an_error_never_a_short_file(tmp_path, monkeypatch):
    monkeypatch.setattr(T, 'TRACCAR_DIR', str(tmp_path))
    monkeypatch.setattr(T, 'BACKUP_CHUNK', 4)
    monkeypatch.setattr(T.subprocess, 'run', FakeDb(b'0123456789', short_part=1))
    with pytest.raises(RuntimeError, match='part 1 of the dump is 3 bytes, expected 4'):
        T._backup({'_sudo_wrap': lambda a: a}, lambda m: None)
    assert not list((tmp_path / 'backups').glob('*.dump'))


def test_backup_empty_dump_is_an_error(tmp_path, monkeypatch):
    monkeypatch.setattr(T, 'TRACCAR_DIR', str(tmp_path))
    monkeypatch.setattr(T.subprocess, 'run', FakeDb(b''))
    with pytest.raises(RuntimeError, match='the dump is empty'):
        T._backup({'_sudo_wrap': lambda a: a}, lambda m: None)
    assert not list((tmp_path / 'backups').glob('*.dump'))


# ── wiring in the rest of the tree ───────────────────────────────────────────────

def test_broker_allowlists_the_traccar_dir():
    assert re.search(r"^\s+'traccar',", BROKER, re.M)


def test_app_hooks_exist():
    for needle in ("'traccar': 'traccar'", "'/traccar'", 'traccar.html', '_ensure_authentik_traccar_oidc',
                   "'traccar'"):
        assert needle in APP, needle


def test_traccar_is_admin_only_in_authentik_default_deny():
    m = re.search(r'admin_only_slugs\s*=\s*[\(\[\{]([^\)\]\}]*)', APP)
    assert m and "'traccar'" in m.group(1)


def test_connectivity_verify_ports_covers_the_catalog():
    m = re.search(r'def _conn_verify_ports\(.*?\n(?=\ndef |\n@)', APP, re.S)
    assert m
    body = m.group(0)
    assert 'traccar' in body.lower()


def test_template_calls_only_routes_the_module_serves():
    html = (REPO / 'templates' / 'traccar.html').read_text(encoding='utf-8')
    served = {'deploy', 'deploy-status', 'control', 'logs', 'credentials', 'brands', 'uninstall',
              'update', 'update-status', 'info'}
    used = set(re.findall(r'/api/traccar/([a-z-]+)', html))
    assert used and used <= served, used - served
    assert 'Run any container' not in html and 'docker run' not in html


def test_no_owntracks_route_or_protocol():
    # OwnTracks Android (HTTP mode) sends the id 'owntracks/http/<tid>'; Traccar 6.16 refuses a
    # device identifier with '/', so an OwnTracks route would only ever answer 400 (box find).
    assert 'owntracks' not in T.protocols_enable(['teltonika'])
    assert '5144' not in T.render_compose(PASS, ['teltonika'])
    assert 'handle_path /owntracks' not in APP and '/owntracks' not in (REPO / 'templates' / 'traccar.html').read_text(encoding='utf-8')


# ── branding and address (AJ on ops #115, Dec 14, 2026) ──────────────────────────
# AJ: "use the traccar icons on the page and in the side bar menu. Use their font for Traccar
# ... can we use traccar.fqdn?" Red on edcb2543: the default was 'track', the sidebar and page
# header showed the pin emoji and JetBrains Mono "TRACCAR".

def test_default_subdomain_is_traccar():
    m = re.search(r'SERVICE_DOMAIN_DEFAULTS\s*=\s*\{(.*?)\n\}', APP, re.S)
    assert m
    assert re.search(r"'traccar':\s*'traccar'", m.group(1))
    assert not re.search(r"'traccar':\s*'track'", m.group(1))


def test_logo_files_exist_and_parse():
    import xml.etree.ElementTree as ET
    for name in ('traccar-icon.svg', 'traccar-wordmark.svg'):
        p = REPO / 'static' / 'logos' / name
        root = ET.fromstring(p.read_text(encoding='utf-8'))
        assert root.tag.endswith('svg'), name
        assert '<script' not in p.read_text(encoding='utf-8').lower()
    attr = (REPO / 'static' / 'logos' / 'ATTRIBUTION.md').read_text(encoding='utf-8')
    assert 'traccar-icon.svg' in attr and 'traccar-wordmark.svg' in attr


def test_sidebar_uses_the_icon_and_wordmark():
    m = re.search(r"link\('/traccar',(.*?)\)\s*$", APP, re.M)
    assert m, 'sidebar Traccar link'
    line = m.group(1)
    assert 'TRACCAR_ICON_URL' in line and 'traccar_wordmark_html(' in line
    assert '\\U0001F4CD' not in line and '&#128205;' not in line


def test_page_header_uses_the_icon_and_wordmark():
    html = (REPO / 'templates' / 'traccar.html').read_text(encoding='utf-8')
    assert '{{ tc_icon_url }}' in html and '{{ tc_wordmark }}' in html
    assert '&#128205;' not in html and '>TRACCAR<' not in html
    m = re.search(r"render_template\('traccar\.html',(.*?)\n\s+resp\.headers", APP, re.S)
    assert m and 'tc_icon_url=TRACCAR_ICON_URL' in m.group(1) and 'tc_wordmark=' in m.group(1)


def test_console_card_has_icon_and_shows_the_name():
    assert re.search(r"'icon_url':\s*TRACCAR_ICON_URL", APP)
    for t in ('console.html', 'marketplace.html'):
        html = (REPO / 'templates' / t).read_text(encoding='utf-8')
        names = re.search(r"\{% if not mod\.get\('icon_url'\) or key in \(([^)]*)\) %\}<div class=\"module-name\">", html)
        assert names and "'traccar'" in names.group(1), t


def test_wordmark_helper_output():
    ns = {}
    src = re.search(r'^TRACCAR_ICON_URL = .*?\n(?=# TAK \(Team Awareness Kit\))', APP, re.S | re.M)
    assert src and 'def traccar_wordmark_html' in src.group(0)
    exec(compile(src.group(0), 'wordmark', 'exec'), ns)
    out = ns['traccar_wordmark_html'](26)
    assert 'aria-label="Traccar"' in out and 'background:currentColor' in out
    assert 'mask:url(/static/logos/traccar-wordmark.svg)' in out
    assert 'height:26px' in out and 'width:120.0px' in out
