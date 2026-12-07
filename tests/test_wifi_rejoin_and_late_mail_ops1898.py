"""ops #1898: nuc lost internet after a reboot (Mon Dec 7 2026, 2:19 to 4:13 AM PT).

Three Guard Dog scripts, three faults seen on that box:

1. tak-setup-ap.sh stop (NetworkManager box): after the setup hotspot was taken down, the
   backup wifi never rejoined. start_ap runs `nmcli device disconnect` and stop ran
   `nmcli connection down`; NetworkManager reads both as the user's wish and leaves the
   radio alone ("Device disconnected by user or client"). Stop must ask NM to connect again.
2. tak-relay-watch.sh and tak-network-watch.sh marked their DOWN alert as sent BEFORE the
   console answered. The console did not answer in 15 s while DNS was dead, so the mail was
   lost and the once-per-hour gate was closed behind it. The gate now closes only when the
   mail was taken (send-alert-email.sh exit 0).
3. Only "Relay RECOVERED" ever reached the operator, with no word on how long the box was
   down, and the network watcher said nothing at all when the internet came back.

Every test below fails on the base commit (dev 1f192fa2) and passes with the fix.
"""
import pathlib
import subprocess
import time

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
GD = ROOT / 'scripts' / 'guarddog'

BASE_PATH = '/usr/bin:/bin'


def _stub(d, name, body):
    p = d / name
    p.write_text('#!/bin/bash\n' + body)
    p.chmod(0o755)


@pytest.fixture
def box(tmp_path):
    """A fake box: state dir, log dir, guarddog dir, wireguard conf, and command stubs."""
    state = tmp_path / 'state'
    logd = tmp_path / 'log'
    opt = tmp_path / 'opt'
    wgd = tmp_path / 'wg'
    stubs = tmp_path / 'bin'
    for d in (state, logd, opt, wgd, stubs):
        d.mkdir()
    uptime = tmp_path / 'uptime'            # a box that has been up for days, unless a test says
    uptime.write_text('999999.00 0.00\n')
    calls = tmp_path / 'calls.txt'          # every stubbed command that matters, one per line
    calls.write_text('')

    def rewrite(name):
        text = (GD / name).read_text()
        text = (text.replace('/var/lib/takguard', str(state))
                    .replace('/var/log/takguard', str(logd))
                    .replace('/opt/tak-guarddog', str(opt))
                    .replace('/etc/wireguard', str(wgd))
                    .replace('/proc/uptime', str(uptime)))
        out = tmp_path / name
        out.write_text(text)
        return out

    # mail and SMS senders: record the call, exit with the code the test sets
    _stub(opt, 'send-alert-email.sh',
          'subj="$1"; body="$(cat)"\n'
          'echo "MAIL $subj" >> "%s"\n'
          'printf "%%s" "$body" > "%s/mail-$(echo "$subj" | cut -d" " -f1-3 | tr -c "A-Za-z0-9\\n" "_").txt"\n'
          'exit "${SEND_RC:-0}"\n' % (calls, tmp_path))
    _stub(opt, 'sms_send.sh', 'echo "SMS $1" >> "%s"\nexit 0\n' % calls)

    # command stubs
    _stub(stubs, 'systemctl',
          'echo "systemctl $*" >> "%s"\n'
          'case "$*" in\n'
          '  *"is-active"*"firewalld"*) exit 1 ;;\n'
          '  *"is-active"*"NetworkManager"*) exit "${NM_ACTIVE_RC:-0}" ;;\n'
          'esac\nexit 0\n' % calls)
    # nmcli: records every call. NM_PROFILES = saved profiles, "UUID:TYPE:AUTOCONNECT:PRIORITY:TIMESTAMP;..."
    # NM_AP_UUIDS = profiles whose wifi mode is ap; NM_UP_FAIL = uuids whose `connection up` fails.
    _stub(stubs, 'nmcli',
          'echo "nmcli $*" >> "%s"\n'
          'case "$*" in\n'
          '  "-t -f UUID,TYPE,AUTOCONNECT,AUTOCONNECT-PRIORITY,TIMESTAMP connection show")\n'
          '      [ -n "${NM_PROFILES:-}" ] && printf "%%s\\n" "${NM_PROFILES//;/$\'\\n\'}" ; exit 0 ;;\n'
          '  "-g 802-11-wireless.mode connection show uuid "*)\n'
          '      case ",${NM_AP_UUIDS:-}," in *",$6,"*) echo ap ;; *) echo infrastructure ;; esac; exit 0 ;;\n'
          '  "-w 20 connection up uuid "*)\n'
          '      case ",${NM_UP_FAIL:-}," in *",$6,"*) exit 4 ;; esac; exit 0 ;;\n'
          'esac\nexit 0\n' % calls)
    for n in ('pkill', 'ip', 'logger', 'sleep'):
        _stub(stubs, n, 'exit 0\n')
    _stub(stubs, 'iptables', 'exit 1\n')               # never loop on `iptables -D`
    _stub(stubs, 'netplan', 'echo "netplan $*" >> "%s"\nexit 0\n' % calls)
    _stub(stubs, 'iw', 'if [ "${WIFI_IFACE:-wlp1s0}" != "none" ] && [ "$1" = "dev" ] && [ -z "$2" ]; then\n'
                       '  printf "phy#0\\n\\tInterface %s\\n" "${WIFI_IFACE:-wlp1s0}"\nfi\nexit 0\n')
    # wg: `wg show wg0 dump` -> interface line, then one peer line whose 5th field is the
    # latest handshake epoch (STUB_HS_AGE seconds ago; STUB_HS_AGE=none means never)
    _stub(stubs, 'wg',
          'if [ "${STUB_HS_AGE:-5}" = "none" ]; then ep=0; else ep=$(( $(date +%s) - ${STUB_HS_AGE:-5} )); fi\n'
          'printf "priv\\tpub\\t51820\\toff\\n"\n'
          'printf "peerkey\\t(none)\\t1.2.3.4:51820\\t172.31.99.1/32\\t%s\\t0\\t0\\t25\\n" "$ep"\n')
    # ping / timeout for the network watcher: NET_UP=1 means the internet answers
    _stub(stubs, 'ping', 'exit "${NET_PING_RC:-1}"\n')
    _stub(stubs, 'timeout', 'exit "${NET_TCP_RC:-1}"\n')
    # engine: `timeout 20 nmcli ...` must still run the command (a separate stub for it)
    return type('Box', (), dict(state=state, log=logd, opt=opt, wg=wgd, stubs=stubs,
                                calls=calls, tmp=tmp_path, rewrite=rewrite, uptime=uptime))


def _run(box, script, *args, env=None, real_timeout=False):
    path = box.rewrite(script)
    stubs = box.stubs
    if real_timeout:
        # the engine's `_limit` runs `timeout N cmd ...`: give it a timeout that runs cmd
        _stub(stubs, 'timeout', 'shift\n"$@"\n')
    e = {'PATH': '%s:%s' % (stubs, BASE_PATH), 'HOME': str(box.tmp)}
    e.update(env or {})
    return subprocess.run(['bash', str(path)] + list(args), capture_output=True, text=True,
                          env=e, timeout=60)


def _calls(box):
    return [ln for ln in box.calls.read_text().splitlines() if ln.strip()]


def _mails(box):
    return [ln[5:] for ln in _calls(box) if ln.startswith('MAIL ')]


def _mail_body(box, startswith):
    for f in sorted(box.tmp.glob('mail-*.txt')):
        if f.name.startswith('mail-' + startswith):
            return f.read_text()
    return None


# --------------------------------------------------------------------------- 1. wifi rejoin

def _nm(calls):
    return [c[len('nmcli '):] for c in calls if c.startswith('nmcli ')]


PROFILES = ('uuid-home:802-11-wireless:yes:0:100;uuid-cafe:wifi:yes:5:50;'
            'uuid-off:802-11-wireless:no:0:900;uuid-ap:802-11-wireless:yes:0:999')


def _ups(calls):
    return [c.split()[5] for c in _nm(calls) if c.startswith('-w 20 connection up uuid ')]


def test_stop_joins_the_best_saved_wifi_after_hotspot_down(box):
    """Base: stop ran `connection down` and `radio wifi on`, then trusted NM. nuc stayed off wifi."""
    r = _run(box, 'tak-setup-ap.sh', 'stop', env={'NM_PROFILES': PROFILES, 'NM_AP_UUIDS': 'uuid-ap'},
             real_timeout=True)
    assert r.returncode == 0 and 'stopped' in r.stdout, r.stdout + r.stderr
    nm = _nm(_calls(box))
    down = nm.index('connection down takwerx-hotspot')
    ups = [i for i, c in enumerate(nm) if c.startswith('-w 20 connection up uuid ')]
    assert ups, 'stop never asked NetworkManager to bring a saved wifi up: %s' % nm
    assert ups[0] > down
    # NM's own order: higher autoconnect priority first; autoconnect-off and AP profiles never
    assert _ups(_calls(box)) == ['uuid-cafe']                       # it joined, so it stopped there
    assert nm[ups[0]].endswith('uuid-cafe ifname wlp1s0')
    assert 'device set wlp1s0 autoconnect yes' in nm
    assert 'connection delete takwerx-hotspot' in nm
    assert not [c for c in nm if 'device connect' in c]             # fails right after an AP (no scan yet)
    assert 'wifi rejoined a saved network (uuid-cafe)' in (box.log / 'setup-ap.log').read_text()


def test_stop_tries_the_next_saved_wifi_when_the_first_is_out_of_range(box):
    r = _run(box, 'tak-setup-ap.sh', 'stop',
             env={'NM_PROFILES': PROFILES, 'NM_AP_UUIDS': 'uuid-ap', 'NM_UP_FAIL': 'uuid-cafe'},
             real_timeout=True)
    assert r.returncode == 0 and 'stopped' in r.stdout
    assert _ups(_calls(box)) == ['uuid-cafe', 'uuid-home']


def test_stop_ends_when_no_saved_wifi_is_in_range(box):
    r = _run(box, 'tak-setup-ap.sh', 'stop',
             env={'NM_PROFILES': PROFILES, 'NM_AP_UUIDS': 'uuid-ap', 'NM_UP_FAIL': 'uuid-cafe,uuid-home'},
             real_timeout=True)
    assert r.returncode == 0 and 'stopped' in r.stdout, r.stdout + r.stderr
    assert _ups(_calls(box)) == ['uuid-cafe', 'uuid-home']          # one pass, bounded
    assert 'no saved wifi in range yet' in (box.log / 'setup-ap.log').read_text()


def test_stop_with_no_saved_wifi_says_so(box):
    r = _run(box, 'tak-setup-ap.sh', 'stop', real_timeout=True)
    assert r.returncode == 0 and 'stopped' in r.stdout
    assert _ups(_calls(box)) == []
    assert 'no saved wifi profile with autoconnect' in (box.log / 'setup-ap.log').read_text()


def test_stop_on_a_box_without_networkmanager_does_not_call_nmcli(box):
    """Ubuntu (netplan, hostapd) keeps its own restore path."""
    r = _run(box, 'tak-setup-ap.sh', 'stop', env={'NM_ACTIVE_RC': '3'}, real_timeout=True)
    assert r.returncode == 0 and 'stopped' in r.stdout
    calls = _calls(box)
    assert _nm(calls) == []
    assert any(c.startswith('netplan apply') for c in calls)


def test_stop_with_no_wifi_radio_skips_the_connect(box):
    r = _run(box, 'tak-setup-ap.sh', 'stop', env={'WIFI_IFACE': 'none'}, real_timeout=True)
    assert r.returncode == 0 and 'stopped' in r.stdout
    assert not [c for c in _nm(_calls(box)) if 'device connect' in c]


# --------------------------------------------------------------------------- 2. relay watch

def _wg_conf(box):
    (box.wg / 'wg0.conf').write_text('[Peer]\nEndpoint = 1.2.3.4:51820\n')


def _set(box, name, value):
    (box.state / name).write_text(str(value))


def test_relay_down_alert_that_was_taken_closes_the_gate(box):
    _wg_conf(box)
    _set(box, 'relay_fail_count', 2)
    r = _run(box, 'tak-relay-watch.sh', env={'STUB_HS_AGE': '900', 'SEND_RC': '0'})
    assert r.returncode == 0, r.stderr
    assert [m.split(' on ')[0] for m in _mails(box)] == ['TAK Relay DOWN']
    assert (box.state / 'relay_alert_sent').exists()
    assert [c for c in _calls(box) if c.startswith('SMS')]


def test_relay_down_alert_the_console_did_not_take_is_retried(box):
    """Base: the gate was touched before the send, so the second check never tried again."""
    _wg_conf(box)
    _set(box, 'relay_fail_count', 2)
    env = {'STUB_HS_AGE': '900', 'SEND_RC': '3'}
    _run(box, 'tak-relay-watch.sh', env=env)
    assert not (box.state / 'relay_alert_sent').exists()
    assert not [c for c in _calls(box) if c.startswith('SMS')]      # no SMS per retry
    _run(box, 'tak-relay-watch.sh', env=env)
    down_mails = [m for m in _mails(box) if m.startswith('TAK Relay DOWN')]
    assert len(down_mails) == 2, _mails(box)
    # the console comes back: the third check delivers and closes the gate
    _run(box, 'tak-relay-watch.sh', env={'STUB_HS_AGE': '900', 'SEND_RC': '0'})
    assert (box.state / 'relay_alert_sent').exists()
    _run(box, 'tak-relay-watch.sh', env={'STUB_HS_AGE': '900', 'SEND_RC': '0'})
    assert len([m for m in _mails(box) if m.startswith('TAK Relay DOWN')]) == 3   # no 4th


def test_relay_records_when_the_outage_began_once(box):
    _wg_conf(box)
    _run(box, 'tak-relay-watch.sh', env={'STUB_HS_AGE': '900'})
    first = (box.state / 'relay_down_since').read_text()
    assert first.strip().isdigit()
    time.sleep(1.1)
    _run(box, 'tak-relay-watch.sh', env={'STUB_HS_AGE': '900'})
    assert (box.state / 'relay_down_since').read_text() == first


def test_relay_recovered_mail_says_how_long_it_was_down(box):
    _wg_conf(box)
    _set(box, 'relay_fail_count', 116)
    _set(box, 'relay_alert_sent', '')
    _set(box, 'relay_down_since', int(time.time()) - 116 * 60)
    _run(box, 'tak-relay-watch.sh', env={'STUB_HS_AGE': '7'})
    assert [m.split(' on ')[0] for m in _mails(box)] == ['TAK Relay RECOVERED']
    body = _mail_body(box, 'TAK_Relay_RECOVERED')
    assert 'The relay tunnel is back.' in body
    assert 'down for about 116 minutes' in body
    assert 'cannot send mail' in body
    assert not (box.state / 'relay_down_since').exists()
    assert not (box.state / 'relay_fail_count').exists()
    assert not (box.state / 'relay_alert_sent').exists()


def test_relay_recovered_mail_is_sent_even_when_the_down_mail_never_left(box):
    """Base: RECOVERED needed relay_alert_sent, which only exists once the DOWN mail was sent."""
    _wg_conf(box)
    _set(box, 'relay_fail_count', 30)
    _set(box, 'relay_down_since', int(time.time()) - 30 * 60)
    assert not (box.state / 'relay_alert_sent').exists()
    _run(box, 'tak-relay-watch.sh', env={'STUB_HS_AGE': '7'})
    assert [m.split(' on ')[0] for m in _mails(box)] == ['TAK Relay RECOVERED']
    assert 'about 30 minutes' in _mail_body(box, 'TAK_Relay_RECOVERED')


def test_relay_recovered_mail_when_the_start_time_was_not_recorded(box):
    """A box that updated in the middle of an outage has no relay_down_since."""
    _wg_conf(box)
    _set(box, 'relay_fail_count', 5)
    _set(box, 'relay_alert_sent', '')
    _run(box, 'tak-relay-watch.sh', env={'STUB_HS_AGE': '7'})
    assert 'at least 5 minutes' in _mail_body(box, 'TAK_Relay_RECOVERED')


def test_relay_a_short_blip_stays_silent(box):
    _wg_conf(box)
    _set(box, 'relay_fail_count', 2)
    _set(box, 'relay_down_since', int(time.time()) - 120)
    _run(box, 'tak-relay-watch.sh', env={'STUB_HS_AGE': '7'})
    assert _mails(box) == []
    assert not (box.state / 'relay_down_since').exists()


def test_relay_healthy_box_and_box_with_no_relay_stay_silent(box):
    r = _run(box, 'tak-relay-watch.sh', env={'STUB_HS_AGE': '7'})          # no wg0.conf
    assert r.returncode == 0 and _mails(box) == []
    _wg_conf(box)
    r = _run(box, 'tak-relay-watch.sh', env={'STUB_HS_AGE': '7'})
    assert r.returncode == 0 and _mails(box) == []
    assert list(box.state.iterdir()) == []


# --------------------------------------------------------------------------- 3. network watch

def test_network_down_alert_the_console_did_not_take_is_retried(box):
    _set(box, 'network_fail_count', 2)
    env = {'NET_PING_RC': '1', 'NET_TCP_RC': '1', 'SEND_RC': '3'}
    _run(box, 'tak-network-watch.sh', env=env)
    assert not (box.state / 'network_alert_sent').exists()
    assert not [c for c in _calls(box) if c.startswith('SMS')]
    _run(box, 'tak-network-watch.sh', env=env)
    assert len([m for m in _mails(box) if m.startswith('TAK Server Network Alert')]) == 2
    _run(box, 'tak-network-watch.sh', env=dict(env, SEND_RC='0'))
    assert (box.state / 'network_alert_sent').exists()
    _run(box, 'tak-network-watch.sh', env=dict(env, SEND_RC='0'))
    assert len([m for m in _mails(box) if m.startswith('TAK Server Network Alert')]) == 3


def test_network_alert_that_was_taken_closes_the_gate(box):
    _set(box, 'network_fail_count', 2)
    _run(box, 'tak-network-watch.sh', env={'NET_PING_RC': '1', 'NET_TCP_RC': '1', 'SEND_RC': '0'})
    assert (box.state / 'network_alert_sent').exists()
    assert (box.state / 'network_down_since').read_text().strip().isdigit()
    assert [c for c in _calls(box) if c.startswith('SMS')]


def test_network_back_mail_says_how_long_the_box_was_offline(box):
    _set(box, 'network_fail_count', 116)
    _set(box, 'network_alert_sent', '')
    _set(box, 'network_down_since', int(time.time()) - 116 * 60)
    _run(box, 'tak-network-watch.sh', env={'NET_PING_RC': '0'})
    assert [m.split(' on ')[0] for m in _mails(box)] == ['TAK Server Network RECOVERED']
    body = _mail_body(box, 'TAK_Server_Network')
    assert 'The server can reach the internet again.' in body
    assert 'no internet for about 116 minutes' in body
    for f in ('network_fail_count', 'network_alert_sent', 'network_down_since'):
        assert not (box.state / f).exists()


def test_network_back_mail_is_sent_when_the_alert_never_left(box):
    _set(box, 'network_fail_count', 40)
    _set(box, 'network_down_since', int(time.time()) - 40 * 60)
    _run(box, 'tak-network-watch.sh', env={'NET_PING_RC': '0'})
    assert [m.split(' on ')[0] for m in _mails(box)] == ['TAK Server Network RECOVERED']


def test_network_a_short_blip_and_a_healthy_box_stay_silent(box):
    _set(box, 'network_fail_count', 1)
    _set(box, 'network_down_since', int(time.time()) - 60)
    _run(box, 'tak-network-watch.sh', env={'NET_PING_RC': '0'})
    assert _mails(box) == []
    _run(box, 'tak-network-watch.sh', env={'NET_PING_RC': '0'})
    assert _mails(box) == []
    assert list(box.state.iterdir()) == []


# --------------------------------------------------------------------------- stale state, reboot

def test_relay_stale_fail_count_with_no_recorded_start_stays_silent(box):
    """State left by an older version (a count, no relay_down_since, no alert marker)."""
    _wg_conf(box)
    _set(box, 'relay_fail_count', 400)
    _run(box, 'tak-relay-watch.sh', env={'STUB_HS_AGE': '7'})
    assert _mails(box) == []
    assert not (box.state / 'relay_fail_count').exists()


def test_relay_counts_the_down_time_from_boot_when_the_box_was_off(box):
    _wg_conf(box)
    _set(box, 'relay_fail_count', 50)
    _set(box, 'relay_alert_sent', '')
    _set(box, 'relay_down_since', int(time.time()) - 3 * 86400)      # began 3 days ago
    box.uptime.write_text('600.00 0.00\n')                             # booted 10 minutes ago
    _run(box, 'tak-relay-watch.sh', env={'STUB_HS_AGE': '7'})
    body = _mail_body(box, 'TAK_Relay_RECOVERED')
    assert 'down for about 10 minutes' in body, body


def test_network_counts_the_down_time_from_boot_when_the_box_was_off(box):
    _set(box, 'network_fail_count', 50)
    _set(box, 'network_alert_sent', '')
    _set(box, 'network_down_since', int(time.time()) - 3 * 86400)
    box.uptime.write_text('600.00 0.00\n')
    _run(box, 'tak-network-watch.sh', env={'NET_PING_RC': '0'})
    body = _mail_body(box, 'TAK_Server_Network')
    assert 'no internet for about 10 minutes' in body, body


def test_back_mails_say_minute_in_the_singular_and_under_a_minute(box):
    _wg_conf(box)
    for secs, want in ((60, 'down for about 1 minute ('), (5, 'down for less than a minute (')):
        for f in ('relay_fail_count', 'relay_alert_sent', 'relay_down_since'):
            (box.state / f).unlink(missing_ok=True)
        _set(box, 'relay_fail_count', 3)
        _set(box, 'relay_alert_sent', '')
        _set(box, 'relay_down_since', int(time.time()) - secs)
        _run(box, 'tak-relay-watch.sh', env={'STUB_HS_AGE': '7'})
        assert want in _mail_body(box, 'TAK_Relay_RECOVERED')
    _set(box, 'network_fail_count', 3)
    _set(box, 'network_alert_sent', '')
    _set(box, 'network_down_since', int(time.time()) - 60)
    _run(box, 'tak-network-watch.sh', env={'NET_PING_RC': '0'})
    assert 'no internet for about 1 minute (' in _mail_body(box, 'TAK_Server_Network')
