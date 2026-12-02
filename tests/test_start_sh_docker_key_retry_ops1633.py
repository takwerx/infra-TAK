"""start.sh keeps going when the Docker signing key download fails once (ops #1633).

A fresh install of a born-non-root box stopped inside start.sh at "Installing Docker Engine" with
curl exit 35 (SSL connect error) before the console was up. start.sh runs under `set -e`, and the
key download was a bare `curl`, so one failed download ended the whole install with no message.

The fix: try the download 3 times with a short wait, and when all 3 fail print a warning and carry
on (the console comes up, and the next start.sh run tries Docker again).

These tests run the shipped `ensure_docker_nonroot` function of start.sh under `bash -e` against
fake curl, apt-get, gpg and systemctl, with /etc moved under tmp. No network.
"""
import os
import pathlib
import shutil
import stat
import subprocess

import pytest

REPO = pathlib.Path(__file__).resolve().parents[1]
START_SH = (REPO / 'start.sh').read_text(encoding='utf-8')
BASH = shutil.which('bash')
DOCKER_KEY_FPR = '9DC858229FC7DD38854AE2D88D81803C0EBFCD88'

# The plain tools the function and the fake tools need. They are linked into the test's own bin
# folder, and PATH holds ONLY that folder: a real `docker` anywhere else on the machine (GitHub's
# Ubuntu runners have /usr/bin/docker) would make the function stop at "Docker already present".
# Looked up once, at import (another test may change PATH later).
REAL_TOOLS = {name: shutil.which(name) for name in ('awk', 'install', 'rm', 'chmod', 'cat', 'mkdir')}

pytestmark = pytest.mark.skipif(
    BASH is None or None in REAL_TOOLS.values(), reason='bash or a basic tool not available')


def _function():
    """ensure_docker_nonroot() exactly as shipped, with /etc moved to $FAKE_ETC."""
    start = START_SH.index('ensure_docker_nonroot() {')
    end = START_SH.index('\n}\n', start) + 3
    return START_SH[start:end].replace('/etc/', '$FAKE_ETC/')


def _run(tmp_path, *, curl_fails=0, key_fpr=DOCKER_KEY_FPR):
    """Run the function under `bash -e`. curl exits 35 for its first `curl_fails` calls."""
    etc = tmp_path / 'etc'
    (etc / 'apt' / 'sources.list.d').mkdir(parents=True)
    (etc / 'os-release').write_text('ID=ubuntu\nVERSION_CODENAME=jammy\nUBUNTU_CODENAME=jammy\n')
    bindir = tmp_path / 'bin'
    bindir.mkdir()
    state = tmp_path / 'state'
    state.mkdir()
    fakes = {
        # exit 35 = curl "SSL connect error". Writes a partial file first, like a half-done download.
        'curl': (
            'echo "curl $*" >> "$STATE/calls.log"\n'
            'n=$(cat "$STATE/curl-count" 2>/dev/null || echo 0); n=$((n+1)); echo $n > "$STATE/curl-count"\n'
            'while [ $# -gt 0 ]; do [ "$1" = -o ] && out="$2"; shift; done\n'
            'if [ "$n" -le "$CURL_FAILS" ]; then echo partial > "$out"; exit 35; fi\n'
            'echo KEYDATA > "$out"\n'
        ),
        'gpg': f'echo "pub:-:4096:1:0000:1::::::scESCA::::::23::0:"; echo "fpr:::::::::{key_fpr}:"\n',
        # apt-get install -y docker-ce ... "installs" Docker: a `docker` command appears.
        'apt-get': (
            'echo "apt-get $*" >> "$STATE/calls.log"\n'
            'case "$*" in *docker-ce*) printf "#!/bin/sh\\nexit 0\\n" > "$BINDIR/docker"; chmod +x "$BINDIR/docker";; esac\n'
        ),
        'dpkg': 'echo amd64\n',
        'systemctl': 'echo "systemctl $*" >> "$STATE/calls.log"\nexit 0\n',
        'sleep': 'echo "sleep $*" >> "$STATE/calls.log"\n',
    }
    for name, real in REAL_TOOLS.items():
        (bindir / name).symlink_to(real)
    for name, body in fakes.items():
        f = bindir / name
        f.write_text('#!/bin/sh\n' + body)
        f.chmod(f.stat().st_mode | stat.S_IEXEC)
    script = tmp_path / 'run.sh'
    script.write_text(
        'set -e\n'
        'CYAN=""; GREEN=""; YELLOW=""; NC=""\n'
        'PKG_MGR=apt\nBORN_NONROOT=1\n'
        + _function()
        + '\nensure_docker_nonroot\n'
        'echo "START_SH_CARRIED_ON"\n'
    )
    env = {
        'PATH': str(bindir), 'FAKE_ETC': str(etc), 'STATE': str(state),
        'BINDIR': str(bindir), 'CURL_FAILS': str(curl_fails),
    }
    r = subprocess.run([BASH, str(script)], env=env, capture_output=True, text=True, timeout=60)
    out = r.stdout + r.stderr
    calls = (state / 'calls.log').read_text() if (state / 'calls.log').exists() else ''
    return r, out, calls, etc


def _n(calls, tool):
    """How many times the fake `tool` ran (lines that START with the tool name)."""
    return sum(1 for ln in calls.splitlines() if ln.startswith(tool + ' '))


def test_the_function_under_test_is_the_shipped_one():
    body = _function()
    assert 'Installing Docker Engine' in body and 'docker.asc' in body
    assert body.rstrip().endswith('}')


def test_the_test_path_has_no_real_docker(tmp_path):
    """The proof tests need `docker` absent until the fake apt-get installs it."""
    r, out, calls, etc = _run(tmp_path, curl_fails=0)
    assert 'Docker already present' not in out, out


def test_one_failed_key_download_is_retried_and_docker_installs(tmp_path):
    """curl exit 35 once, then 200: this is the field failure. Docker must still install."""
    r, out, calls, etc = _run(tmp_path, curl_fails=1)
    assert r.returncode == 0, out
    assert 'START_SH_CARRIED_ON' in out
    assert _n(calls, 'curl') == 2, calls
    assert 'sleep ' in calls, 'there must be a short wait between tries'
    assert 'install -y docker-ce' in calls
    assert 'Docker installed + running' in out
    assert (etc / 'apt' / 'sources.list.d' / 'docker.list').exists()
    assert (etc / 'apt' / 'keyrings' / 'docker.asc').read_text() == 'KEYDATA\n', 'no partial key may stay'


def test_two_failed_key_downloads_still_install_on_the_third_try(tmp_path):
    r, out, calls, etc = _run(tmp_path, curl_fails=2)
    assert r.returncode == 0, out
    assert _n(calls, 'curl') == 3, calls
    assert 'install -y docker-ce' in calls
    assert 'Docker installed + running' in out


def test_when_every_try_fails_start_sh_warns_and_carries_on(tmp_path):
    """Three failures: no exit under set -e, a plain warning, no half-trusted key, no Docker."""
    r, out, calls, etc = _run(tmp_path, curl_fails=99)
    assert r.returncode == 0, out
    assert 'START_SH_CARRIED_ON' in out, 'start.sh must continue to the console install'
    assert _n(calls, 'curl') == 3, 'exactly 3 tries'
    assert 'Docker signing key download failed' in out
    assert 'exit 35' in out, 'say what curl reported'
    assert 'Docker install may have failed' in out, 'the existing closing warning still shows'
    assert 'fingerprint did not match' not in out, 'a network failure must not be reported as a bad key'
    assert 'docker-ce' not in calls
    assert not (etc / 'apt' / 'sources.list.d' / 'docker.list').exists()
    assert not (etc / 'apt' / 'keyrings' / 'docker.asc').exists(), 'a partial key file must be removed'


def test_a_downloaded_key_with_the_wrong_fingerprint_is_still_refused(tmp_path):
    """The security check is unchanged: wrong fingerprint is refused at once, with no retry."""
    r, out, calls, etc = _run(tmp_path, curl_fails=0, key_fpr='A' * 40)
    assert r.returncode == 0, out
    assert _n(calls, 'curl') == 1, 'a bad fingerprint is not a network blip: do not retry'
    assert 'fingerprint did not match' in out
    assert 'docker-ce' not in calls
    assert not (etc / 'apt' / 'sources.list.d' / 'docker.list').exists()
    assert not (etc / 'apt' / 'keyrings' / 'docker.asc').exists()


def test_a_clean_first_download_makes_one_curl_call_and_no_wait(tmp_path):
    r, out, calls, etc = _run(tmp_path, curl_fails=0)
    assert r.returncode == 0, out
    assert _n(calls, 'curl') == 1
    assert 'sleep ' not in calls
    assert 'Docker installed + running' in out
