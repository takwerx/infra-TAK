"""ops #1898: nuc lost internet after a reboot (Mon Dec 7 2026, 2:19 to 4:13 AM PT).

The Guard Dog mails during and after that outage (the wifi rejoin has its own PR, ops #1897):

1. tak-relay-watch.sh and tak-network-watch.sh marked their DOWN alert as sent BEFORE the
   console answered. The console did not answer in 15 s while DNS was dead, so the mail was
   lost and the once-per-hour gate was closed behind it. The gate now closes only when the
   mail was taken (send-alert-email.sh exit 0).
2. Only "Relay RECOVERED" ever reached the operator, with no word on how long the box was
   down, and the network watcher said nothing at all when the internet came back.

These tests fail on the base commit (dev 1f192fa2) and pass with the fix.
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

    # command stubs (the relay watcher restarts wg-quick; the mail path logs through logger)
    _stub(stubs, 'systemctl', 'echo "systemctl $*" >> "%s"\nexit 0\n' % calls)
    for n in ('logger', 'sleep'):
        _stub(stubs, n, 'exit 0\n')
    # wg: `wg show wg0 dump` -> interface line, then one peer line whose 5th field is the
    # latest handshake epoch (STUB_HS_AGE seconds ago; STUB_HS_AGE=none means never)
    _stub(stubs, 'wg',
          'if [ "${STUB_HS_AGE:-5}" = "none" ]; then ep=0; else ep=$(( $(date +%s) - ${STUB_HS_AGE:-5} )); fi\n'
          'printf "priv\\tpub\\t51820\\toff\\n"\n'
          'printf "peerkey\\t(none)\\t1.2.3.4:51820\\t172.31.99.1/32\\t%s\\t0\\t0\\t25\\n" "$ep"\n')
    # ping / timeout for the network watcher: NET_PING_RC=0 means the internet answers
    _stub(stubs, 'ping', 'exit "${NET_PING_RC:-1}"\n')
    _stub(stubs, 'timeout', 'exit "${NET_TCP_RC:-1}"\n')
    return type('Box', (), dict(state=state, log=logd, opt=opt, wg=wgd, stubs=stubs,
                                calls=calls, tmp=tmp_path, rewrite=rewrite, uptime=uptime))


def _run(box, script, *args, env=None):
    path = box.rewrite(script)
    stubs = box.stubs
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


# --------------------------------------------------------------------------- 1. relay watch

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


# --------------------------------------------------------------------------- 2. network watch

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


def test_a_long_outage_adds_one_line_to_restarts_log_not_one_a_minute(box):
    """The console reads restarts.log: 120 identical lines in a 2-hour outage would push real events out."""
    _wg_conf(box)
    _set(box, 'relay_fail_count', 2)
    _set(box, 'network_fail_count', 2)
    for _ in range(8):
        _run(box, 'tak-relay-watch.sh', env={'STUB_HS_AGE': '900', 'SEND_RC': '3'})
        _run(box, 'tak-network-watch.sh', env={'NET_PING_RC': '1', 'NET_TCP_RC': '1', 'SEND_RC': '3'})
    lines = (box.log / 'restarts.log').read_text().splitlines()
    assert len([ln for ln in lines if 'Relay tunnel down' in ln and 'NOT delivered' in ln]) == 1, lines
    assert len([ln for ln in lines if 'Network connectivity lost' in ln and 'NOT delivered' in ln]) == 1, lines
