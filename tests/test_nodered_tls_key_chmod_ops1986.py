"""ops #1986: nodered/deploy.sh must make TAK's admin.key readable for the Node-RED container.

On every non-root box (and so on a Docker TAK box on ARM64) the console puts its broker
shims first on PATH. The `chmod` shim reads its caller's stdin to the end
(broker/takwerx_brokerctl.py read_stdin). deploy.sh ran its chmod loop as
`docker exec ... | while read -r CPATH`, so the first chmod (admin.pem) swallowed the rest of
the list and admin.key stayed 0600, owner uid 1001. The Node-RED container runs as uid 1000
and logged `EACCES: permission denied, open '/certs/admin.key'`: no feed reached TAK Server.

The test runs the real block out of deploy.sh in bash with a `chmod` on PATH that behaves
like the shim (reads stdin to the end, then calls the real chmod). Without the fix admin.key
stays 0600; with it the certificate is 0644 and the key is 0640 (group 1000, ops #1872) or, when
the group cannot be set, 0644. `chown` is a shim too, so it gets the same stdin check.
"""
import os
import shutil
import stat
import subprocess
import textwrap

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEPLOY = os.path.join(REPO, 'nodered', 'deploy.sh')

START = '# ops #1872: make a cert file readable by the Node-RED container'
END = '# ── Seed tak_settings.serverUrl when ABSENT'

pytestmark = pytest.mark.skipif(shutil.which('bash') is None, reason='needs bash')


def _block():
    src = open(DEPLOY, encoding='utf-8').read()
    assert START in src and END in src, 'cert permission block moved: update this test'
    return src[src.index(START):src.index(END)]


def _mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


def _make_shims(shims, chown_ok=True):
    """chmod and chown that read the caller's stdin to the end, like the broker shims.
    chown is a no-op that succeeds (chown_ok) or fails (not chown_ok)."""
    shims.mkdir()
    chmod = shims / 'chmod'
    chmod.write_text('#!/bin/sh\ncat >/dev/null\nexec %s "$@"\n' % shutil.which('chmod'))
    chmod.chmod(0o755)
    chown = shims / 'chown'
    chown.write_text('#!/bin/sh\ncat >/dev/null\nexit %d\n' % (0 if chown_ok else 1))
    chown.chmod(0o755)


def _run(tmp_path, listed_paths, files, chown_ok=True):
    """Run the deploy.sh cert block. `listed_paths` is what the flow's TLS node names."""
    certs = tmp_path / 'certs'
    certs.mkdir()
    for name in files:
        f = certs / name
        f.write_text('x')
        f.chmod(0o600)
    shims = tmp_path / 'shims'
    _make_shims(shims, chown_ok)
    script = textwrap.dedent('''\
        set -euo pipefail
        CONTAINER=nodered
        CERT_HOST_DIR="$1"
        docker() { printf '%s\\n' "${@:3}" >/dev/null; printf '%s\\n' __LISTED__; }
        ''').replace('__LISTED__', ' '.join("'%s'" % p for p in listed_paths))
    script += _block()
    env = dict(os.environ, PATH='%s:%s' % (shims, os.environ['PATH']))
    r = subprocess.run(['bash', '-c', script, 'bash', str(certs)], env=env,
                       capture_output=True, text=True, timeout=60)
    return r, certs


def test_tls_cert_and_key_both_made_readable_when_chmod_reads_stdin(tmp_path):
    r, certs = _run(tmp_path, ['/certs/admin.pem', '/certs/admin.key'],
                    ['admin.pem', 'admin.key'])
    assert r.returncode == 0, r.stderr
    assert _mode(certs / 'admin.pem') == 0o644
    assert _mode(certs / 'admin.key') == 0o640, 'admin.key stayed unreadable for uid 1000'
    assert 'group 1000, mode 640 %s' % (certs / 'admin.key') in r.stdout


def test_key_falls_back_to_644_when_group_cannot_be_set(tmp_path):
    r, certs = _run(tmp_path, ['/certs/admin.pem', '/certs/admin.key'],
                    ['admin.pem', 'admin.key'], chown_ok=False)
    assert r.returncode == 0, r.stderr
    assert _mode(certs / 'admin.pem') == 0o644
    assert _mode(certs / 'admin.key') == 0o644


def test_path_with_no_host_file_is_skipped(tmp_path):
    # A path the host does not have (an uploaded cert, a custom mount) is left alone.
    r, certs = _run(tmp_path, ['/certs/other.pem', '/certs/admin.key'], ['admin.key'])
    assert r.returncode == 0, r.stderr
    assert _mode(certs / 'admin.key') == 0o640
    assert not (certs / 'other.pem').exists()


def test_empty_tls_node_changes_nothing(tmp_path):
    # tls_tak with no cert and no key (fresh clone, no TAK Server): no output, no error.
    r, certs = _run(tmp_path, [], ['admin.key'])
    assert r.returncode == 0, r.stderr
    assert _mode(certs / 'admin.key') == 0o600
    assert 'Certs:' not in r.stdout


def test_flat_file_nodered_cert_and_key_made_readable_when_chmod_reads_stdin(tmp_path):
    # The second chmod loop in deploy.sh (nodered.pem and nodered.key) also runs through the
    # shim; it must not swallow the script's own stdin either.
    src = open(DEPLOY, encoding='utf-8').read()
    marker = 'for _NR_CERT in "$CERT_HOST_DIR/nodered.pem" "$CERT_HOST_DIR/nodered.key"; do'
    assert marker in src
    loop = src[src.index(marker):]
    loop = loop[:loop.index('\ndone') + len('\ndone')]
    helper = _block().split('# Fix permissions on any certs referenced')[0]
    certs = tmp_path / 'certs'
    certs.mkdir()
    for name in ('nodered.pem', 'nodered.key'):
        (certs / name).write_text('x')
        (certs / name).chmod(0o600)
    shims = tmp_path / 'shims'
    _make_shims(shims)
    script = 'set -euo pipefail\nCERT_HOST_DIR="$1"\n' + helper + loop + '\nread -r LEFT; echo "stdin-left:$LEFT"\n'
    env = dict(os.environ, PATH='%s:%s' % (shims, os.environ['PATH']))
    r = subprocess.run(['bash', '-c', script, 'bash', str(certs)], env=env, input='kept\n',
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    assert _mode(certs / 'nodered.pem') == 0o644
    assert _mode(certs / 'nodered.key') == 0o640
    assert 'stdin-left:kept' in r.stdout, 'a chmod swallowed the script stdin'
