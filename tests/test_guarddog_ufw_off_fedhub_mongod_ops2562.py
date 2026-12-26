"""ops #2562: two Guard Dog papercuts.

Fix 1. tak-network-watch.sh said nothing when ufw is the firewall but /etc/ufw/ufw.conf has
ENABLED=no (test12: a failed `ufw reload` left it off and the box was dark until reboot). It now
mails ONCE with the exact fix, and turns ufw on by itself only when the safe path is clear.

Fix 2. tak-fedhub-watch.sh treated mongod as required. On a Federation Hub 5.8 MongoDB is
optional (mission federation disruption tolerance only), so a healthy hub with no MongoDB
alerted. mongod is checked only when `missionFederationDisruptionEnabled: true`.

Both run the real scripts on a fake box (command stubs, paths rewritten into tmp_path). The
Fed Hub test even runs the real probe, because the ssh stub runs the remote command locally.
These tests fail on the base commit and pass with the fix.
"""
import pathlib
import subprocess

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
GD = ROOT / 'scripts' / 'guarddog'
BASE_PATH = '/usr/bin:/bin'

GOOD_RULES = (
    '*filter\n:ufw-user-input - [0:0]\n### RULES ###\n'
    '-A ufw-user-input -p tcp --dport 22 -j ACCEPT\n'
    '-A ufw-user-input -p tcp --dport 5001 -j ACCEPT\n'
    '### END RULES ###\nCOMMIT\n'
)


def _stub(d, name, body):
    p = d / name
    p.write_text('#!/bin/bash\n' + body)
    p.chmod(0o755)


@pytest.fixture
def box(tmp_path):
    state = tmp_path / 'state'
    logd = tmp_path / 'log'
    opt = tmp_path / 'opt'
    ufwd = tmp_path / 'ufw'
    stubs = tmp_path / 'bin'
    fh = tmp_path / 'fedhub'
    for d in (state, logd, opt, ufwd, stubs, fh):
        d.mkdir()
    uptime = tmp_path / 'uptime'
    uptime.write_text('999999.00 0.00\n')
    calls = tmp_path / 'calls.txt'
    calls.write_text('')
    bodies = tmp_path / 'bodies.txt'
    bodies.write_text('')
    hub_cfg = fh / 'federation-hub-broker.yml'

    def rewrite(name):
        text = (GD / name).read_text()
        text = (text.replace('/var/lib/takguard', str(state))
                    .replace('/var/log/takguard', str(logd))
                    .replace('/opt/tak-guarddog', str(opt))
                    .replace('/opt/tak/federation-hub/configs/federation-hub-broker.yml', str(hub_cfg))
                    .replace('/etc/ufw', str(ufwd))
                    .replace('/etc/ssh', str(tmp_path / 'ssh'))
                    .replace('/proc/uptime', str(uptime))
                    .replace('FEDHUB_HOST_PLACEHOLDER', 'hub.test')
                    .replace('SSH_KEY_PLACEHOLDER', '/dev/null')
                    .replace('SSH_USER_PLACEHOLDER', 'tester')
                    .replace('ALERT_EMAIL_PLACEHOLDER', 'ops@example.test'))
        out = tmp_path / name
        out.write_text(text)
        return out

    _stub(opt, 'send-alert-email.sh',
          'subj="$1"; body="$(cat)"\n'
          'echo "MAIL $subj" >> "%s"\n'
          'printf "%%s\\n----\\n" "$body" >> "%s"\n'
          'exit "${SEND_RC:-0}"\n' % (calls, bodies))
    _stub(opt, 'sms_send.sh', 'echo "SMS $1" >> "%s"\nexit 0\n' % calls)

    for n in ('logger', 'sleep'):
        _stub(stubs, n, 'exit 0\n')
    # network watcher: the internet answers (so only the ufw part of the script has work to do)
    _stub(stubs, 'ping', 'exit 0\n')
    # ufw: record the call; `--force enable` flips the conf unless UFW_ENABLE_FAIL is set
    _stub(stubs, 'ufw',
          'echo "ufw $*" >> "%s"\n'
          'if [ "$1 $2" = "--force enable" ]; then\n'
          '  [ -n "$UFW_ENABLE_FAIL" ] && exit 1\n'
          '  printf "# /etc/ufw/ufw.conf\\nENABLED=yes\\nLOGLEVEL=low\\n" > "%s/ufw.conf"\n'
          'fi\nexit 0\n' % (calls, ufwd))
    _stub(stubs, 'iptables-restore', 'exit "${IPT_RC:-0}"\n')
    _stub(stubs, 'sshd', 'echo "port ${SSHD_PORT:-22}"\n')
    # Fed Hub watcher: ssh runs the remote command here, systemctl answers from env,
    # sudo drops its flags and runs the command.
    _stub(stubs, 'ssh', 'for a; do last="$a"; done\nbash -c "$last"\n')
    _stub(stubs, 'sudo', 'while [ "${1#-}" != "$1" ]; do shift; done\nexec "$@"\n')
    _stub(stubs, 'ss', 'echo "LISTEN 0 128 0.0.0.0:9100 0.0.0.0:*"\n')
    _stub(stubs, 'systemctl',
          'echo "systemctl $*" >> "%s"\n'
          'case "$1 $2" in\n'
          '  "is-active federation-hub") echo "${FH_SVC:-active}" ;;\n'
          '  "is-active mongod") echo "${MONGO_STATE:-inactive}" ;;\n'
          '  "list-unit-files mongod.service") [ "${MONGO_UNIT:-1}" = 1 ] && echo "mongod.service enabled" ;;\n'
          'esac\nexit 0\n' % calls)

    ufw_conf = ufwd / 'ufw.conf'
    ufw_conf.write_text('# /etc/ufw/ufw.conf\nENABLED=no\nLOGLEVEL=low\n')
    (ufwd / 'user.rules').write_text(GOOD_RULES)
    (state / 'ufw_seen_on').write_text('')          # an earlier check saw ufw on
    return type('Box', (), dict(state=state, log=logd, opt=opt, ufw=ufwd, stubs=stubs, calls=calls,
                                bodies=bodies, tmp=tmp_path, rewrite=rewrite, hub_cfg=hub_cfg,
                                ufw_conf=ufw_conf))


def _run(box, script, env=None):
    path = box.rewrite(script)
    e = {'PATH': '%s:%s' % (box.stubs, BASE_PATH), 'HOME': str(box.tmp)}
    e.update(env or {})
    return subprocess.run(['bash', str(path)], capture_output=True, text=True, env=e, timeout=60)


def _calls(box):
    return [ln for ln in box.calls.read_text().splitlines() if ln.strip()]


def _mails(box):
    return [ln[5:] for ln in _calls(box) if ln.startswith('MAIL ')]


def _enable_calls(box):
    return [c for c in _calls(box) if c == 'ufw --force enable']


def _net(box, env=None):
    r = _run(box, 'tak-network-watch.sh', env=env)
    assert r.returncode == 0, r.stderr
    return r


# ============================================================ Fix 1: ufw ENABLED=no

def test_ufw_off_first_check_waits(box):
    """One check with ENABLED=no is not enough: a reload can switch ufw off for a moment."""
    _net(box)
    assert _mails(box) == []
    assert _enable_calls(box) == []


def test_ufw_off_second_check_turns_it_on_and_mails_once(box):
    _net(box)
    _net(box)
    assert _enable_calls(box) == ['ufw --force enable']
    assert 'ENABLED=yes' in box.ufw_conf.read_text()
    assert len(_mails(box)) == 1, _mails(box)
    assert 'back ON' in _mails(box)[0]
    # later checks say nothing more, and clear the episode state
    _net(box)
    _net(box)
    assert len(_mails(box)) == 1, _mails(box)
    assert _enable_calls(box) == ['ufw --force enable']
    assert not (box.state / 'ufw_off_count').exists()
    assert not (box.state / 'ufw_off_alert_sent').exists()


def test_ufw_off_since_before_this_check_existed_is_left_off(box):
    """Ubuntu ships ENABLED=no, and an operator may keep ufw off behind a cloud firewall. The first
    Update must not switch it on for them: one mail, no change."""
    (box.state / 'ufw_seen_on').unlink()
    for _ in range(6):
        _net(box)
    assert _enable_calls(box) == [] and 'ENABLED=no' in box.ufw_conf.read_text()
    assert len(_mails(box)) == 1 and 'is OFF' in _mails(box)[0]
    assert 'off on purpose' in box.bodies.read_text()


def test_ufw_seen_on_once_is_healed_later(box):
    (box.state / 'ufw_seen_on').unlink()
    box.ufw_conf.write_text('ENABLED=yes\n')
    _net(box)
    assert (box.state / 'ufw_seen_on').exists() and _calls(box) == []
    for _ in range(2):                                    # two episodes: the mark outlives the first
        box.ufw_conf.write_text('ENABLED=no\n')
        for _ in range(3):
            _net(box)
    assert _enable_calls(box) == ['ufw --force enable'] * 2


def test_ufw_off_rules_without_commit_alerts_with_exact_fix_and_changes_nothing(box):
    """test12: user.rules had no COMMIT. Enabling then would fail, so only tell the operator."""
    (box.ufw / 'user.rules').write_text(GOOD_RULES.replace('COMMIT\n', ''))
    for _ in range(5):
        _net(box)
    assert _enable_calls(box) == []
    assert 'ENABLED=no' in box.ufw_conf.read_text()
    assert len(_mails(box)) == 1, _mails(box)        # once, not once per minute
    assert 'is OFF' in _mails(box)[0]
    body = box.bodies.read_text()
    assert 'does not end with COMMIT' in body
    assert 'sudo ufw --force enable' in body          # the exact fix
    assert 'sudo tail -n 3 %s/user.rules' % box.ufw in body


def test_ufw_off_does_not_enable_when_the_ssh_port_is_not_allowed(box):
    """ops #1621: `ufw --force enable` without the SSH allow shut the console out."""
    for _ in range(3):
        _net(box, env={'SSHD_PORT': '2222'})
    assert _enable_calls(box) == []
    assert len(_mails(box)) == 1
    body = box.bodies.read_text()
    assert 'SSH port 2222/tcp' in body
    assert 'sudo ufw allow 2222/tcp' in body


def test_ufw_off_ssh_allowed_only_from_one_address_is_not_safe(box):
    (box.ufw / 'user.rules').write_text(GOOD_RULES.replace(
        '-A ufw-user-input -p tcp --dport 22 -j ACCEPT',
        '-A ufw-user-input -p tcp -s 203.0.113.9 --dport 22 -j ACCEPT'))
    for _ in range(3):
        _net(box)
    assert _enable_calls(box) == []
    assert len(_mails(box)) == 1


def test_ufw_off_iptables_restore_test_failure_is_not_safe(box):
    for _ in range(3):
        _net(box, env={'IPT_RC': '1'})
    assert _enable_calls(box) == []
    assert 'iptables-restore --test' in box.bodies.read_text()


def test_ufw_off_opt_out_file_stops_the_self_heal(box):
    (box.opt / 'ufw-selfheal-off').write_text('')
    for _ in range(3):
        _net(box)
    assert _enable_calls(box) == []
    assert len(_mails(box)) == 1


def test_ufw_enable_that_fails_is_tried_once_and_mailed_once(box):
    for _ in range(5):
        _net(box, env={'UFW_ENABLE_FAIL': '1'})
    assert _enable_calls(box) == ['ufw --force enable']   # once per episode
    assert len(_mails(box)) == 1
    assert 'still off' in box.bodies.read_text()


def test_ufw_off_mail_the_console_did_not_take_is_retried_until_taken(box):
    (box.ufw / 'user.rules').write_text(GOOD_RULES.replace('COMMIT\n', ''))
    _net(box, env={'SEND_RC': '3'})
    _net(box, env={'SEND_RC': '3'})
    _net(box, env={'SEND_RC': '3'})
    assert len(_mails(box)) == 2                          # tried on runs 2 and 3
    assert not (box.state / 'ufw_off_alert_sent').exists()
    _net(box, env={'SEND_RC': '0'})
    assert len(_mails(box)) == 3
    assert (box.state / 'ufw_off_alert_sent').exists()
    _net(box, env={'SEND_RC': '0'})
    assert len(_mails(box)) == 3                          # no 4th
    assert not [c for c in _calls(box) if c.startswith('SMS')][1:]   # one SMS


def test_ufw_heal_mail_not_taken_is_still_delivered_after_the_heal(box):
    _net(box, env={'SEND_RC': '3'})
    _net(box, env={'SEND_RC': '3'})                       # heals, mail refused
    assert 'ENABLED=yes' in box.ufw_conf.read_text()
    _net(box, env={'SEND_RC': '0'})                       # ufw is on now; the report is still owed
    assert [m for m in _mails(box) if 'back ON' in m]
    assert (box.state / 'ufw_off_alert_sent').exists() or not (box.state / 'ufw_off_report').exists()
    n = len(_mails(box))
    _net(box, env={'SEND_RC': '0'})
    assert len(_mails(box)) == n


def test_ufw_fixed_by_hand_after_the_alert_sends_one_recovered_mail(box):
    (box.ufw / 'user.rules').write_text(GOOD_RULES.replace('COMMIT\n', ''))
    _net(box)
    _net(box)
    assert len(_mails(box)) == 1
    box.ufw_conf.write_text('ENABLED=yes\n')              # the operator ran the fix
    _net(box)
    assert len(_mails(box)) == 2
    assert 'back ON' in _mails(box)[1]
    _net(box)
    assert len(_mails(box)) == 2
    assert not (box.state / 'ufw_off_alert_sent').exists()
    # a new episode alerts again
    box.ufw_conf.write_text('ENABLED=no\n')
    _net(box)
    _net(box)
    assert len(_mails(box)) == 3


def test_ufw_enabled_says_nothing(box):
    box.ufw_conf.write_text('ENABLED=yes\n')
    for _ in range(3):
        _net(box)
    assert _calls(box) == []


def test_ufw_check_skipped_when_firewalld_is_the_backend(box):
    """RHEL family with firewalld: ufw (the shim) is not the firewall."""
    _stub(box.stubs, 'dnf', 'exit 0\n')
    _stub(box.stubs, 'firewall-cmd', 'exit 0\n')
    for _ in range(3):
        _net(box)
    assert _calls(box) == []


def test_ufw_check_skipped_without_ufw_or_conf(box):
    (box.stubs / 'ufw').unlink()
    for _ in range(3):
        _net(box)
    assert _calls(box) == []


def test_ufw_check_stands_down_while_the_console_restores_a_stack(box):
    import time
    (box.state / 'stack-restore').write_text(str(int(time.time()) + 600))
    for _ in range(3):
        _net(box)
    assert _calls(box) == []
    assert not (box.state / 'ufw_off_count').exists()


# ============================================ Fix 2: Fed Hub watcher and mongod

def _fh(box, env=None):
    (box.state / 'fedhub.failcount').write_text('2')       # the third check is the one that alerts
    e = {'MONGO_STATE': 'inactive'}
    e.update(env or {})
    r = _run(box, 'tak-fedhub-watch.sh', env=e)
    assert r.returncode == 0, r.stderr
    return r


def _restarts(box):
    return [c for c in _calls(box) if c.startswith('systemctl restart') or ' restart ' in c]


def test_fedhub_mfdt_off_stopped_mongod_is_healthy(box):
    """Base: mongod 'inactive' made a healthy hub alert and restart."""
    box.hub_cfg.write_text('missionFederationDisruptionEnabled: false\n')
    _fh(box)
    assert _mails(box) == []
    assert not [c for c in _calls(box) if 'restart' in c]
    assert (box.state / 'fedhub.failcount').read_text().strip() == '0'


def test_fedhub_mfdt_key_absent_is_off(box):
    box.hub_cfg.write_text('someOtherKey: true\n')
    _fh(box)
    assert _mails(box) == []


def test_fedhub_commented_out_mfdt_key_is_off(box):
    box.hub_cfg.write_text('# missionFederationDisruptionEnabled: true\n')
    _fh(box)
    assert _mails(box) == []


def test_fedhub_mfdt_on_requires_mongod_as_before(box):
    box.hub_cfg.write_text('federation:\n  missionFederationDisruptionEnabled: true # MFDT\n')
    _fh(box)
    assert len(_mails(box)) == 1
    body = box.bodies.read_text()
    assert 'mongod: inactive' in body
    assert "systemctl status mongod" in body
    assert [c for c in _calls(box) if 'restart mongod' in c]


def test_fedhub_mfdt_on_active_mongod_is_healthy(box):
    box.hub_cfg.write_text('missionFederationDisruptionEnabled: true\n')
    _fh(box, env={'MONGO_STATE': 'active'})
    assert _mails(box) == []


def test_fedhub_mfdt_off_hub_down_alerts_without_touching_mongod(box):
    box.hub_cfg.write_text('missionFederationDisruptionEnabled: false\n')
    _fh(box, env={'FH_SVC': 'failed'})
    assert len(_mails(box)) == 1
    body = box.bodies.read_text()
    assert 'federation-hub service: failed' in body
    assert 'mongod' not in body
    assert not [c for c in _calls(box) if 'restart mongod' in c]
    assert [c for c in _calls(box) if 'restart federation-hub' in c]


def test_fedhub_config_unreadable_and_mongod_installed_keeps_the_old_rule(box):
    """No config to read (cannot tell): a hub with MongoDB installed stays watched."""
    _fh(box, env={'MONGO_UNIT': '1'})
    assert len(_mails(box)) == 1
    assert 'mongod: inactive' in box.bodies.read_text()


def test_fedhub_config_unreadable_and_no_mongod_installed_is_healthy(box):
    _fh(box, env={'MONGO_UNIT': '0'})
    assert _mails(box) == []


def _app_constant(name):
    import ast
    tree = ast.parse((ROOT / 'app.py').read_text())
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(getattr(t, 'id', '') == name for t in node.targets):
            return ast.literal_eval(node.value)
    raise AssertionError('%s is not defined in app.py' % name)


def test_console_probe_matches_the_watcher_probe():
    """The console's MongoDB monitor and the watcher must ask the hub the same question."""
    script = (GD / 'tak-fedhub-watch.sh').read_text()
    assert "MFDT_PROBE='%s'" % _app_constant('_FEDHUB_MFDT_PROBE_SH') in script
    assert _app_constant('_FEDHUB_MONGO_UNIT_SH') in script


def test_console_mongodb_monitor_text_says_it_depends_on_mfdt():
    text = (ROOT / 'app.py').read_text()
    line = [ln for ln in text.splitlines() if "'id': 'fedhub_mongo'" in ln][0]
    assert 'MFDT' in line
