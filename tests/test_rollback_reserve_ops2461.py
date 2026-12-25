"""ops #2461 W1-W3 (PLAN-upgrade-rollback-and-offbox-backup).

W3: root never grows into the rollback reserve. start.sh expand_root_lvm(), the
broker's disk_reclaim and app.py _detect_disk_layout() share ONE reserve rule
(VG under 100 GiB -> 0, else 20 % of the VG, at most 40 GiB); this file pins all three.
W1: the rollback profile parser (cloud / hypervisor / VPS / bare metal, LVM room,
separate /boot, removable drives) and the remote-probe hook.
W2: the typed acknowledgment fits the box.

Proof tests (red on dev, green with the change):
  test_broker_grow_free_keeps_reserve, test_start_sh_expand_root_keeps_reserve,
  test_disk_layout_reports_reserve.
"""
import importlib.util
import json
import os
import re
import subprocess
import types
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
START = (REPO / 'start.sh').read_text(encoding='utf-8')
GIB = 1024 ** 3
PE = 4 * 1024 ** 2   # 4 MiB, the LVM default extent


def _slice(start_marker, end_marker):
    a = APP.index(start_marker)
    b = APP.index(end_marker, a)
    return APP[a:b]


def _w1_ns():
    ns = {'re': re, 'os': os, 'json': json, 'subprocess': subprocess,
          '_sudo_wrap': lambda argv: argv}
    src = _slice('_ROLLBACK_RESERVE_MIN_VG = ', "@app.route('/api/guarddog/rollback-profile')")
    exec(compile(src, 'app.py', 'exec'), ns)
    return ns


W1 = _w1_ns()


def _broker():
    spec = importlib.util.spec_from_file_location('takwerx_broker_t2461', REPO / 'broker' / 'takwerx_broker.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _start_sh_funcs():
    a = START.index('_rollback_reserve_bytes() {')
    b = START.index('\n# ====', START.index('expand_root_lvm() {'))
    return START[a:b]


def _bash(script, env=None):
    e = dict(os.environ)
    e.update(env or {})
    r = subprocess.run(['bash', '-c', script], capture_output=True, text=True, timeout=30, env=e)
    assert r.returncode == 0, r.stderr
    return r.stdout


SIZES = [0, 1, 50 * GIB, 100 * GIB - 1, 100 * GIB, 150 * GIB, 200 * GIB, 200 * GIB + 1,
         300 * GIB, 1024 * GIB, 16 * 1024 * GIB]


# ---------------------------------------------------------------- W3 reserve rule

def test_reserve_rule_values():
    f = W1['_rollback_reserve_bytes']
    assert f(0) == 0
    assert f(50 * GIB) == 0
    assert f(100 * GIB - 1) == 0          # W9: small boxes keep every GB for TAK
    assert f(100 * GIB) == 20 * GIB
    assert f(150 * GIB) == 30 * GIB
    assert f(200 * GIB) == 40 * GIB
    assert f(300 * GIB) == 40 * GIB       # capped
    assert f(None) == 0 and f('junk') == 0


def test_reserve_parity_app_broker_start_sh():
    b = _broker()
    funcs = _start_sh_funcs()
    script = funcs + '\n' + '\n'.join(f'_rollback_reserve_bytes {n}' for n in SIZES) + \
        '\n_rollback_reserve_bytes ""\n_rollback_reserve_bytes 12x\n'
    sh = [int(x) for x in _bash(script).split()]
    py_app = [W1['_rollback_reserve_bytes'](n) for n in SIZES] + [0, 0]
    py_broker = [b._rollback_reserve_bytes(n) for n in SIZES] + [0, 0]
    assert sh == py_app == py_broker
    assert W1['_ROLLBACK_RESERVE_MIN_VG'] == b.ROLLBACK_RESERVE_MIN_VG
    assert W1['_ROLLBACK_RESERVE_MAX'] == b.ROLLBACK_RESERVE_MAX


@pytest.mark.parametrize('vg_b,free_pe,pe_b,want', [
    (200 * GIB, 25600, PE, 25600 - 10240),     # 100 GiB free, 40 GiB kept
    (200 * GIB, 10240, PE, 0),                 # exactly the reserve free
    (200 * GIB, 5000, PE, 0),                  # less than the reserve free
    (80 * GIB, 7680, PE, 7680),                # small VG: no reserve
    (150 * GIB, 10000, 32 * 1024 ** 2, 10000 - 960),   # 30 GiB / 32 MiB extents
    (150 * GIB + 5, 10000, PE, 10000 - 7681),  # 30 GiB + 1 byte reserve rounds UP to a whole extent
    (200 * GIB, 100, 0, 0),                    # bad extent size
])
def test_grow_extents_parity(vg_b, free_pe, pe_b, want):
    b = _broker()
    assert b._rollback_grow_extents(vg_b, free_pe, pe_b) == want
    out = _bash(_start_sh_funcs() + f'\n_rollback_grow_extents {vg_b} {free_pe} {pe_b}\n')
    assert int(out.strip()) == want


# ---------------------------------------------------------------- broker disk_reclaim

def _fake_lvm_run(vg_size_b, free_pe, pe_b=PE, calls=None):
    calls = [] if calls is None else calls

    def run(argv, **kw):
        calls.append(list(argv))
        out = ''
        if argv[0] == 'vgs':
            field = argv[argv.index('-o') + 1]
            out = {'vg_size': f'  {vg_size_b}B', 'vg_free_count': f'  {free_pe}',
                   'vg_extent_size': f'  {pe_b}B', 'vg_free': f'  {free_pe * pe_b}B'}.get(field, '')
        elif argv[0] == 'df':
            out = 'Filesystem Size Used Avail Use% Mounted on\n/dev/x 160G 10G 150G 7% /'
        return types.SimpleNamespace(returncode=0, stdout=out, stderr='')
    return run, calls


def _reclaim(monkeypatch, vg_size_b, free_pe):
    b = _broker()
    run, calls = _fake_lvm_run(vg_size_b, free_pe)
    monkeypatch.setattr(b, 'subprocess', types.SimpleNamespace(run=run, TimeoutExpired=subprocess.TimeoutExpired))
    monkeypatch.setattr(b, '_lvm_root_info', lambda: ('/dev/mapper/vg0-root', 'xfs', 'vg0', 'root'))
    monkeypatch.setattr(b, '_grow_root_fs', lambda dev, fs, log: log.append('fs grown'))
    res = b._do_disk_reclaim({'mode': 'grow_free'})
    return res, [c for c in calls if c[0] == 'lvextend']


def test_broker_grow_free_keeps_reserve(monkeypatch):
    # 200 GiB VG with 100 GiB free: root grows by 60 GiB, 40 GiB stays free.
    res, ext = _reclaim(monkeypatch, 200 * GIB, 25600)
    assert res['ok'] is True, res
    assert ext == [['lvextend', '-l', '+15360', 'vg0/root']]
    assert any('40 GB kept free for a rollback point' in l for l in res['log'])


def test_broker_grow_free_small_vg_grows_all(monkeypatch):
    res, ext = _reclaim(monkeypatch, 80 * GIB, 7680)
    assert res['ok'] is True, res
    assert ext == [['lvextend', '-l', '+7680', 'vg0/root']]
    assert not any('kept free' in l for l in res['log'])


def test_broker_grow_free_refuses_inside_reserve(monkeypatch):
    # 40.5 GiB free on a 200 GiB VG: only 0.5 GiB past the reserve → refuse, no lvextend.
    res, ext = _reclaim(monkeypatch, 200 * GIB, 10368)
    assert res['ok'] is False
    assert 'rollback reserve' in res['error']
    assert ext == []


def test_broker_never_grows_by_100pct_free():
    src = (REPO / 'broker' / 'takwerx_broker.py').read_text(encoding='utf-8')
    body = src[src.index('def _do_disk_reclaim('):src.index('\ndef ', src.index('def _do_disk_reclaim(') + 10)]
    assert '+100%FREE' not in body
    assert body.count('_vg_grow_plan(vg)') == 2      # grow_free and fold_home


# ---------------------------------------------------------------- start.sh expand_root_lvm

_SH_STUBS = r'''
BOLD= NC= GREEN= YELLOW=
findmnt(){ case "$2" in SOURCE) echo /dev/mapper/vg0-root;; FSTYPE) echo xfs;; esac; }
lvs(){ case "$3" in vg_name) echo "  vg0";; lv_name) echo "  root";; esac; }
vgs(){ case "$3" in vg_size) echo "  ${T_VG}B";; vg_free_count) echo "  ${T_FREE}";; vg_extent_size) echo "  4194304B";; esac; }
lvextend(){ echo "LVEXTEND $*" >> "$T_LOG"; }
xfs_growfs(){ echo "XFS_GROWFS" >> "$T_LOG"; }
df(){ printf 'Filesystem Size Used Avail Use%% Mounted on\n/dev/x 160G 10G 150G 7%% /\n'; }
'''


def _expand(tmp_path, vg_b, free_pe):
    log = tmp_path / f'calls-{vg_b}-{free_pe}.log'
    log.write_text('')
    out = _bash(_start_sh_funcs() + _SH_STUBS + '\nexpand_root_lvm\n',
                env={'T_VG': str(vg_b), 'T_FREE': str(free_pe), 'T_LOG': str(log)})
    return out, log.read_text()


def test_start_sh_expand_root_keeps_reserve(tmp_path):
    out, calls = _expand(tmp_path, 200 * GIB, 25600)
    assert calls.splitlines() == ['LVEXTEND -l +15360 vg0/root', 'XFS_GROWFS']
    assert 'Growing root by 60 GB' in out
    assert 'keeping 40 GB free for a rollback point' in out


# A real "200 GiB" VG is 4 MiB short (lvm2 metadata): vgs on a 200G loop file said
# 214744170496 B and 48639 free extents (ops #2461 box test, Thu Dec 24, 2026). 20% of it is
# just under 40 GiB, the extents kept round UP to exactly 40 GiB, and the message must say 40.
REAL_200G_VG_B, REAL_200G_FREE_PE = 214744170496, 48639


def test_start_sh_real_vg_size_says_what_stays_free(tmp_path):
    out, calls = _expand(tmp_path, REAL_200G_VG_B, REAL_200G_FREE_PE)
    assert calls.splitlines() == ['LVEXTEND -l +38399 vg0/root', 'XFS_GROWFS']
    assert 'keeping 40 GB free for a rollback point' in out, out


def test_broker_real_vg_size_says_what_stays_free(monkeypatch):
    res, ext = _reclaim(monkeypatch, REAL_200G_VG_B, REAL_200G_FREE_PE)
    assert res['ok'] is True, res
    assert ext == [['lvextend', '-l', '+38399', 'vg0/root']]
    assert any('40 GB kept free for a rollback point' in l for l in res['log']), res['log']


def test_start_sh_expand_root_small_vg_and_inside_reserve(tmp_path):
    out, calls = _expand(tmp_path, 80 * GIB, 7680)
    assert calls.splitlines()[0] == 'LVEXTEND -l +7680 vg0/root'
    out, calls = _expand(tmp_path, 200 * GIB, 10368)   # 0.5 GiB past the reserve → silent no-op
    assert calls == '' and out.strip() == ''


def test_start_sh_has_no_100pct_free_grow():
    body = START[START.index('expand_root_lvm() {'):START.index('\n# ====', START.index('expand_root_lvm() {'))]
    assert '100%FREE' not in body


# ---------------------------------------------------------------- app.py disk-layout card

def _layout(vg_b, vg_free_b, root_b, home_b=0, home_used_b=0):
    def run(argv, **kw):
        out = ''
        if argv[0] == 'findmnt':
            out = {'/': '/dev/mapper/vg0-root', '/home': '/dev/mapper/vg0-home' if home_b else ''}[argv[-1]]
        elif argv[0] == 'lvs':
            field, dev = argv[3], argv[-1]
            lv = 'home' if dev.endswith('home') else 'root'
            out = {'vg_name': '  vg0', 'lv_name': f'  {lv}',
                   'lv_size': f'  {home_b if lv == "home" else root_b}B'}[field]
        elif argv[0] == 'vgs':
            out = {'vg_size': f'  {vg_b}B', 'vg_free': f'  {vg_free_b}B'}[argv[3]]
        elif argv[0] == 'df':
            out = f'Used\n{home_used_b}'
        return types.SimpleNamespace(returncode=0, stdout=out, stderr='')
    ns = dict(W1)
    ns['subprocess'] = types.SimpleNamespace(run=run)
    exec(compile(_slice('def _detect_disk_layout():', "@app.route('/api/guarddog/disk-layout')"),
                 'app.py', 'exec'), ns)
    return ns['_detect_disk_layout']()


def test_disk_layout_reports_reserve():
    d = _layout(200 * GIB, 100 * GIB, 100 * GIB)
    assert d['rollback_reserve_gb'] == 40.0
    assert d['growable_gb'] == 60.0
    assert d['mode'] == 'free_extents'
    assert d['reclaimable_gb'] == 60.0


def test_disk_layout_free_inside_reserve_is_ok():
    d = _layout(200 * GIB, 30 * GIB, 170 * GIB)
    assert d['growable_gb'] == 0 and d['mode'] == 'ok' and d['reclaimable_gb'] == 0


def test_disk_layout_small_vg_no_reserve():
    d = _layout(60 * GIB, 20 * GIB, 40 * GIB)
    assert d['rollback_reserve_gb'] == 0 and d['growable_gb'] == 20.0 and d['mode'] == 'free_extents'


def test_disk_layout_home_fold_fills_reserve_first():
    # 200 GiB VG, 10 GiB free, idle 60 GiB /home: 40 GiB reserve, 30 GiB reaches root.
    d = _layout(200 * GIB, 10 * GIB, 130 * GIB, home_b=60 * GIB, home_used_b=1024 ** 2)
    assert d['mode'] == 'idle_home'
    assert d['reclaimable_gb'] == 30.0
    # /home smaller than the missing reserve → nothing reaches root, no card.
    d = _layout(200 * GIB, 10 * GIB, 170 * GIB, home_b=20 * GIB, home_used_b=1024 ** 2)
    assert d['mode'] == 'ok' and d['reclaimable_gb'] == 0


def test_disk_card_uses_growable():
    html = (REPO / 'templates' / 'console.html').read_text(encoding='utf-8')
    assert 'growable_gb' in html and 'rollback_reserve_gb' in html


# ---------------------------------------------------------------- W1 profile parser

def _lvm_raw(**over):
    raw = {
        'virt': 'none', 'arch': 'x86_64', 'dt_model': '',
        'dmi': {'sys_vendor': 'Intel(R) Client Systems', 'product_name': 'NUC11TNHi5'},
        'lvs': 'vg0|root|/dev/vg0/root|107374182400|linear|',
        'vgs': f'vg0|{200 * GIB}|{50 * GIB}',
        'lsblk': json.dumps({'blockdevices': [
            {'name': 'nvme0n1', 'rm': False, 'hotplug': False, 'tran': 'nvme', 'size': 512 * GIB, 'type': 'disk',
             'fsavail': None}]}),
        'mounts': {'/': {'source': '/dev/mapper/vg0-root', 'target': '/'},
                   '/var/lib/docker': {'source': '/dev/mapper/vg0-root', 'target': '/'},
                   '/opt/tak': {'source': '/dev/mapper/vg0-root', 'target': '/'}},
        'boot': {'/boot': False, '/boot/efi': True},
        'real': {'/dev/vg0/root': '/dev/dm-0', '/dev/mapper/vg0-root': '/dev/dm-0'},
    }
    raw.update(over)
    return raw


P = W1['_rollback_profile_from_raw']


@pytest.mark.parametrize('virt,dmi,dt,kind,label', [
    ('amazon', {'sys_vendor': 'Amazon EC2', 'product_name': 'm6i.large'}, '', 'cloud', 'AWS'),
    ('kvm', {'sys_vendor': 'Amazon EC2', 'product_name': 't4g.small'}, '', 'cloud', 'AWS'),     # Graviton
    ('microsoft', {'sys_vendor': 'Microsoft Corporation',
                   'chassis_asset_tag': '7783-7084-3265-9085-8269-3286-77'}, '', 'cloud', 'Azure'),
    ('microsoft', {'sys_vendor': 'Microsoft Corporation', 'product_name': 'Virtual Machine'}, '',
     'hypervisor', 'Hyper-V'),
    ('kvm', {'sys_vendor': 'Google', 'product_name': 'Google Compute Engine'}, '', 'cloud', 'Google Cloud'),
    ('kvm', {'sys_vendor': 'Hetzner', 'product_name': 'vServer'}, '', 'cloud', 'Hetzner Cloud'),
    ('kvm', {'sys_vendor': 'DigitalOcean', 'product_name': 'Droplet'}, '', 'cloud', 'DigitalOcean'),
    ('kvm', {'sys_vendor': 'QEMU', 'product_name': 'Standard PC (Q35 + ICH9, 2009)'}, '', 'hypervisor', 'KVM/QEMU'),
    ('kvm', {'sys_vendor': 'Red Hat', 'product_name': 'KVM'}, '', 'hypervisor', 'KVM/QEMU'),
    ('vmware', {'sys_vendor': 'VMware, Inc.'}, '', 'hypervisor', 'VMware'),
    ('kvm', {'sys_vendor': 'ACME Hosting'}, '', 'vps', 'provider is unknown'),
    ('lxc', {}, '', 'vps', 'lxc container'),
    ('none', {'sys_vendor': 'Intel(R) Client Systems', 'product_name': 'NUC11TNHi5'}, '', 'bare_metal', 'NUC11TNHi5'),
    ('none', {}, 'Raspberry Pi 5 Model B Rev 1.0', 'bare_metal', 'Raspberry Pi 5'),
    ('', {}, '', 'unknown', 'could not tell'),
])
def test_platform(virt, dmi, dt, kind, label):
    p = P({'virt': virt, 'dmi': dmi, 'dt_model': dt, 'arch': 'aarch64'})
    assert p['platform']['kind'] == kind
    assert label in p['platform']['label']
    assert p['platform']['arch'] == 'aarch64'
    assert p['lines'] and isinstance(p['lines'][0], str)


def test_lvm_with_room_is_rollback_possible():
    p = P(_lvm_raw())
    assert p['lvm']['root_on_lvm'] and p['lvm']['vg'] == 'vg0' and p['lvm']['root_lv'] == 'root'
    assert p['lvm']['vg_free_gb'] == 50.0 and p['lvm']['reserve_gb'] == 40.0
    assert p['lvm']['snapshot_room'] and p['lvm']['data_in_vg']
    assert all(x['on_root'] for x in p['lvm']['paths'])
    assert p['rollback_point_possible'] is True
    assert p['boot'] == {'boot_separate': False, 'efi_separate': True}
    assert any('room for a rollback point' in l for l in p['lines'])


def test_lvm_vfree_zero_no_room():
    p = P(_lvm_raw(vgs=f'vg0|{200 * GIB}|0'))
    assert p['lvm']['root_on_lvm'] and not p['lvm']['snapshot_room']
    assert p['rollback_point_possible'] is False
    assert any('no room for a rollback point' in l for l in p['lines'])


def test_thin_root_needs_no_vfree():
    p = P(_lvm_raw(lvs='vg0|root|/dev/vg0/root|107374182400|thin|pool0', vgs=f'vg0|{200 * GIB}|0'))
    assert p['lvm']['thin'] and p['lvm']['snapshot_room'] and p['rollback_point_possible']


def test_docker_off_the_vg_blocks_rollback_point():
    raw = _lvm_raw()
    raw['mounts']['/var/lib/docker'] = {'source': '/dev/sdb1', 'target': '/var/lib/docker'}
    p = P(raw)
    assert p['lvm']['data_in_vg'] is False and p['rollback_point_possible'] is False
    assert 'Not on the root volume: /var/lib/docker.' in p['lines']


def test_non_lvm_root_and_btrfs_suffix():
    p = P({'virt': 'none', 'mounts': {'/': {'source': '/dev/sda2[/@]', 'target': '/'}},
           'boot': {'/boot': True, '/boot/efi': True}})
    assert p['lvm']['root_on_lvm'] is False
    assert p['lvm']['paths'][0]['source'] == '/dev/sda2'
    assert p['rollback_point_possible'] is False
    assert 'Root is not on LVM: a rollback point is not possible on this box.' in p['lines']
    assert any(l.startswith('/boot is a separate partition (and /boot/efi)') for l in p['lines'])


def test_removable_usb_drive():
    tree = {'blockdevices': [
        {'name': 'nvme0n1', 'rm': False, 'hotplug': False, 'tran': 'nvme', 'size': 512 * GIB, 'type': 'disk'},
        {'name': 'sda', 'rm': '0', 'hotplug': '1', 'tran': 'usb', 'size': 1000 * GIB, 'type': 'disk',
         'fsavail': None, 'children': [{'name': 'sda1', 'type': 'part', 'fsavail': str(800 * GIB)}]},
        {'name': 'sr0', 'rm': True, 'tran': 'sata', 'size': 1024, 'type': 'rom'},
        {'name': 'sdb', 'rm': True, 'tran': '', 'size': 64 * GIB, 'type': 'disk'},   # no FSAVAIL (RHEL 8)
    ]}
    p = P(_lvm_raw(lsblk=json.dumps(tree)))
    names = [r['name'] for r in p['removable']]
    assert names == ['sda', 'sdb']
    assert p['removable'][0] == {'name': 'sda', 'tran': 'usb', 'size_gb': 1000.0, 'free_gb': 800.0}
    assert p['removable'][1]['tran'] == 'removable' and p['removable'][1]['free_gb'] == 0
    assert any(l.startswith('Removable drive sda (usb') for l in p['lines'])


def test_bad_inputs_never_raise():
    for raw in (None, {}, {'lsblk': 'not json', 'lvs': 'garbage', 'vgs': '|||', 'mounts': {}},
                {'lvs': 'vg0|root|/dev/vg0/root|x|linear', 'vgs': 'vg0|y|z',
                 'mounts': {'/': {'source': '/dev/vg0/root', 'target': '/'}}}):
        p = P(raw)
        assert 'platform' in p and 'lines' in p


def test_profile_route_is_login_protected():
    i = APP.index("@app.route('/api/guarddog/rollback-profile')")
    assert APP[i:i + 120].split('\n')[1].strip() == '@login_required'


def test_local_and_remote_collectors_keep_the_same_keys():
    raw_py = W1['_ROLLBACK_RAW_PY']
    local = _slice('def _rollback_raw_local():', 'def _rollback_profile():')
    for key in ("'virt'", "'arch'", "'dt_model'", "'dmi'", "'lvs'", "'vgs'", "'lsblk'", "'mounts'",
                "'boot'", "'real'", 'FSAVAIL', "'NAME,RM,HOTPLUG,TRAN,SIZE,TYPE'"):
        assert key in raw_py and key in local, key
    assert '@@PATHS@@' not in raw_py


# ---------------------------------------------------------------- probe hook

_PROBE = "import json\nMODE = '@@MODE@@'\nout = {'ok': 1}\nprint('INFRATAK-PROBE ' + json.dumps(out))\n"


def _hook():
    ns = dict(W1)
    exec(compile(_slice('def _rollback_probe_hook(text):', 'def _dbserver_routes_available('),
                 'app.py', 'exec'), ns)
    return ns['_rollback_probe_hook']


def _run_probe(mode):
    text = _hook()(_PROBE.replace("'@@MODE@@'", repr(mode)))
    r = subprocess.run(['python3', '-I', '-c', text], capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr
    line = [l for l in r.stdout.splitlines() if l.startswith('INFRATAK-PROBE ')]
    assert len(line) == 1
    return json.loads(line[0][len('INFRATAK-PROBE '):])


def test_probe_hook_status_mode_adds_nothing():
    assert _run_probe('status') == {'ok': 1}


def test_probe_hook_full_mode_returns_raw_the_parser_reads():
    d = _run_probe('full')
    raw = d['rollback_raw']
    assert isinstance(raw, dict) and {'virt', 'arch', 'dmi', 'lvs', 'vgs', 'mounts', 'boot'} <= set(raw)
    prof = W1['_rollback_profile_remote'](d)
    assert prof['platform']['kind'] in ('cloud', 'hypervisor', 'vps', 'bare_metal', 'unknown')


def test_probe_hook_needs_exactly_one_marker():
    with pytest.raises(ValueError):
        _hook()('x = 1\n')
    with pytest.raises(ValueError):
        _hook()(_PROBE + _PROBE)


def test_probe_texts_use_the_hook():
    for name in ('def _dbserver_probe_text(', 'def _rhost_probe_text('):
        i = APP.index(name)
        assert '_rollback_probe_hook(' in APP[i:APP.index('\ndef ', i + 10)], name


# ---------------------------------------------------------------- W2 acknowledgment

SNAP = 'I have a snapshot of this box'


def _kind(k):
    return {'platform': {'kind': k}}


def test_ack_options_fit_the_platform():
    opts = W1['_rollback_ack_options']
    none, image = W1['_ROLLBACK_ACK_NONE'], W1['_ROLLBACK_ACK_IMAGE']
    assert opts(SNAP, _kind('bare_metal')) == [image, none]
    for k in ('cloud', 'hypervisor', 'vps'):
        assert opts(SNAP, _kind(k)) == [SNAP, none]
    assert opts(SNAP, _kind('unknown')) == [SNAP, image, none]
    assert opts(SNAP, None) == [SNAP, image, none]


@pytest.mark.parametrize('kind,ack,ok', [
    ('cloud', SNAP, True),
    ('cloud', 'I have a disk image', False),
    ('bare_metal', SNAP, False),                    # no provider snapshot on bare metal
    ('bare_metal', 'I have a disk image', True),
    ('bare_metal', 'I have no rollback and accept rebuild and restore', True),
    ('unknown', SNAP, True),                        # old scripts keep working
    ('hypervisor', '', False),
    ('vps', SNAP + ' ', False),                     # exact match only (the dialog trims)
])
def test_ack_check(kind, ack, ok):
    got = []
    W1['_rollback_ack_check'](lambda *a: got.append(a), ack, SNAP, _kind(kind), 'this box')
    assert len(got) == 1 and got[0][0] == 'acknowledge' and got[0][1] is ok
    if not ok:
        assert 'type exactly one of' in got[0][2]


def test_remote_profile_without_raw_is_unknown():
    f = W1['_rollback_profile_remote']
    for d in (None, {}, {'rollback_raw': None}, {'rollback_raw': 'x'}):
        assert f(d)['platform']['kind'] == 'unknown'
    assert f({'rollback_raw': _lvm_raw()})['platform']['kind'] == 'bare_metal'


def test_three_preflights_use_the_shared_check():
    assert len(re.findall(r'_rollback_ack_check\(add, ack, _[A-Z_]+_ACK, rollback, ', APP)) == 3
    for phrase in ('_OS_UPGRADE_ACK, rollback', '_DBSERVER_ACK, rollback', '_RHOST_ACK, rollback'):
        assert APP.count(phrase) == 2, phrase   # ack_options + ack_check


def test_guarddog_card_present():
    html = (REPO / 'templates' / 'guarddog.html').read_text(encoding='utf-8')
    assert 'id="rbready-card"' in html and '/api/guarddog/rollback-profile' in html
