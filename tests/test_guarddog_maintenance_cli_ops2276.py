"""ops #2276 (public #1108): gd-maintenance.sh, the command-line switch for Guard Dog maintenance mode.

The console may be stopped during an incident, so the operator needs a way in that does not use it.
The script writes the same one-number file that the console and every watcher read. These tests run
the real script in a sandbox (paths replaced, `id` stubbed) and read the result back with the same
helper the console uses.
"""
import os
import pathlib
import subprocess
import sys
import time

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
from modules import guarddog_maintenance as gdm  # noqa: E402

GD = pathlib.Path(os.environ.get('GD_SCRIPTS_SRC') or (REPO / 'scripts' / 'guarddog'))
SCRIPT = (GD / 'gd-maintenance.sh').read_text()
LIB = (GD / '_gd-tak-lib.sh').read_text()

pytestmark = pytest.mark.skipif(
    subprocess.run(['bash', '-c', 'date -d @0 >/dev/null 2>&1'], capture_output=True).returncode != 0,
    reason='needs GNU date (Linux); the Studio skips these, CI runs them')


def _cli(tmp_path, *args, uid='0'):
    bin_ = tmp_path / 'bin'
    bin_.mkdir(exist_ok=True)
    (bin_ / 'id').write_text(f'#!/bin/bash\necho {uid}\n')
    (bin_ / 'logger').write_text('#!/bin/bash\nexit 0\n')
    for f in bin_.iterdir():
        f.chmod(0o755)
    marker = tmp_path / 'state' / 'maintenance'
    script = tmp_path / 'gd-maintenance.sh'
    script.write_text(SCRIPT.replace('/var/lib/takguard/maintenance', str(marker))
                      .replace('/var/log/takguard', str(tmp_path / 'log')))
    r = subprocess.run(['bash', str(script), *args], capture_output=True, text=True,
                       env={**os.environ, 'PATH': f'{bin_}:{os.environ["PATH"]}'})
    return r, marker


def _until(marker):
    return gdm.parse_until(marker.read_text())


def test_the_script_and_the_module_agree_on_path_and_cap():
    assert "MARKER=\"%s\"" % gdm.GUARDDOG_FILE in SCRIPT
    assert 'MAX_HOURS=%d' % gdm.MAX_HOURS in SCRIPT


def test_on_hours_writes_the_end_time_the_console_reads(tmp_path):
    r, marker = _cli(tmp_path, 'on', '4')
    assert r.returncode == 0, r.stderr
    assert oct(marker.stat().st_mode & 0o777) == '0o644'
    assert abs(_until(marker) - (time.time() + 4 * 3600)) < 10
    assert gdm.active_until(marker.read_text(), time.time()) == _until(marker)
    assert list(marker.parent.glob('maintenance.*')) == []        # no temp file left over
    assert 'maintenance | on until' in (tmp_path / 'log' / 'restarts.log').read_text()


@pytest.mark.parametrize('arg,seconds', [('30m', 1800), ('2h', 7200), ('72', 72 * 3600), ('1', 3600), ('09', 9 * 3600)])
def test_on_accepts_hours_and_minutes(tmp_path, arg, seconds):
    r, marker = _cli(tmp_path, 'on', arg)
    assert r.returncode == 0, r.stderr
    assert abs(_until(marker) - (time.time() + seconds)) < 10


@pytest.mark.parametrize('arg', ['0', '73', '4321m', '0m', 'abc', '-5', '', '1.5', '99999999', '4;id'])
def test_on_refuses_bad_times_and_writes_nothing(tmp_path, arg):
    r, marker = _cli(tmp_path, 'on', arg)
    assert r.returncode == 2 and not marker.exists()


def test_until_picks_the_next_clock_time(tmp_path):
    soon = time.localtime(time.time() + 3 * 3600)
    hm = time.strftime('%H:%M', soon)
    r, marker = _cli(tmp_path, 'until', hm)
    assert r.returncode == 0, r.stderr
    left = _until(marker) - time.time()
    assert 2.9 * 3600 < left < 3.1 * 3600


def test_until_a_time_that_has_passed_today_means_tomorrow(tmp_path):
    past = time.localtime(time.time() - 3600)
    r, marker = _cli(tmp_path, 'until', time.strftime('%H:%M', past))
    assert r.returncode == 0, r.stderr
    left = _until(marker) - time.time()
    assert 22 * 3600 < left <= 24 * 3600 + 120


@pytest.mark.parametrize('arg', ['25:00', '12:60', 'noon', '1530', '', '12:5', '12:00;id'])
def test_until_refuses_bad_clock_times(tmp_path, arg):
    r, marker = _cli(tmp_path, 'until', arg)
    assert r.returncode == 2 and not marker.exists()


def test_long_option_names_work(tmp_path):
    r, marker = _cli(tmp_path, '--on', '2')
    assert r.returncode == 0 and _until(marker) > time.time()
    r, _ = _cli(tmp_path, '--status')
    assert 'ON until' in r.stdout
    r, _ = _cli(tmp_path, '--off')
    assert r.returncode == 0
    assert gdm.active_until(marker.read_text(), time.time()) is None


def test_status_and_off_round_trip(tmp_path):
    r, marker = _cli(tmp_path, 'status')
    assert r.returncode == 0 and 'is off' in r.stdout
    _cli(tmp_path, 'on', '2')
    r, _ = _cli(tmp_path, 'status')
    assert r.returncode == 0 and 'ON until' in r.stdout and 'min left' in r.stdout
    r, _ = _cli(tmp_path, 'off')
    assert r.returncode == 0 and 'is off' in r.stdout
    assert gdm.active_until(marker.read_text(), time.time()) is None
    r, _ = _cli(tmp_path, 'status')
    assert 'is off' in r.stdout
    assert 'maintenance | off' in (tmp_path / 'log' / 'restarts.log').read_text()


def test_status_ignores_an_end_time_that_guard_dog_ignores(tmp_path):
    r, marker = _cli(tmp_path, 'status')
    marker.parent.mkdir(exist_ok=True)
    marker.write_text('%d\n' % (time.time() + 100 * 3600))      # 100 h ahead: over the cap, ignored
    r, _ = _cli(tmp_path, 'status')
    assert 'is off' in r.stdout
    marker.write_text('garbage\n')
    r, _ = _cli(tmp_path, 'status')
    assert 'is off' in r.stdout


def test_root_only(tmp_path):
    r, marker = _cli(tmp_path, 'on', '2', uid='1000')
    assert r.returncode == 1 and not marker.exists()
    r, marker = _cli(tmp_path, 'off', uid='1000')
    assert r.returncode == 1 and not marker.exists()


def test_no_arguments_and_unknown_words(tmp_path):
    r, marker = _cli(tmp_path)
    assert r.returncode == 0 and 'is off' in r.stdout           # no argument = status, changes nothing
    assert not marker.exists()
    r, marker = _cli(tmp_path, 'pause')
    assert r.returncode == 2 and not marker.exists()


def test_a_watcher_stands_down_after_the_command_and_runs_after_off(tmp_path):
    """The whole point: what the CLI writes is what the inline check in a watcher honours."""
    r, marker = _cli(tmp_path, 'on', '1')
    assert r.returncode == 0
    probe = tmp_path / 'probe.sh'
    # The same three lines the watchers start with, then a marker file if the watcher goes on.
    check = next(l for l in (GD / 'tak-cloudtak-watch.sh').read_text().splitlines()
                 if l.startswith('_gd_mt="$(head'))
    cond = next(l for l in (GD / 'tak-cloudtak-watch.sh').read_text().splitlines()
                if l.startswith('[ -n "$_gd_mt" ]'))
    text = '#!/bin/bash\n%s\n%s\ntouch %s\n' % (check, cond, tmp_path / 'ran')
    probe.write_text(text.replace('/var/lib/takguard/maintenance', str(marker)))
    subprocess.run(['bash', str(probe)], check=True)
    assert not (tmp_path / 'ran').exists()
    _cli(tmp_path, 'off')
    subprocess.run(['bash', str(probe)], check=True)
    assert (tmp_path / 'ran').exists()


def test_the_script_is_deployed_with_the_other_guard_dog_scripts():
    app = (REPO / 'app.py').read_text()
    assert "'gd-maintenance.sh'" in app
    assert "'gd-quiet.sh'" in app
