"""ops #2548 (Security): nodered/deploy.sh must not leave the Node-RED global context readable.

The global context holds the Skydio token id, token and viewer password. deploy.sh copied it to
/tmp/nr_ctx_global.json (default umask, 644), pushed it into the container as
/tmp/ctx_deploy_restore.json (docker cp keeps the 644 mode) and installed the persistent
snapshot /opt/tak/nodered-ctx-backup.json with `install -m 644`. Any local user could read the
token.

The tests run the real context blocks out of deploy.sh in bash with a fake `docker` and a fake
`_priv`. The paths under /tmp and /opt/tak are redirected into tmp_path. The default umask is 022,
like a real console. With a token in the context:
  * every host copy is mode 600 while the deploy runs,
  * the persistent snapshot is installed 600 (an old 644 file is corrected),
  * the fallback reads the root-only snapshot through `_priv cat` and keeps it 600,
  * the in-container restore file is created 600 by an exec pipe (never docker cp),
  * the /tmp copies are gone when the deploy ends.
They are red on the base deploy.sh (644 files, docker cp, no cleanup) and green with the fix.
Set DEPLOY_SH_UNDER_TEST to run the same tests against another copy of deploy.sh.
"""
import json
import os
import re
import shutil
import stat
import subprocess
import textwrap

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEPLOY = os.environ.get('DEPLOY_SH_UNDER_TEST') or os.path.join(REPO, 'nodered', 'deploy.sh')

pytestmark = pytest.mark.skipif(shutil.which('bash') is None or shutil.which('python3') is None,
                                reason='needs bash and python3')

# Test markers only. They are not real credentials.
TOKEN_ID = 'tidSKYDIOTEST01'  # gitleaks:allow
TOKEN = 'tsecSKYDIOMARKERzz9X'  # gitleaks:allow
VIEWER_PW = 'vpassMARKER-zz-77Q'  # gitleaks:allow

CTX = {
    'skydio_configs': [{'configName': 'unit', 'tokenId': TOKEN_ID, 'token': TOKEN,
                        'viewerPassword': VIEWER_PW}],
    'arcgis_configs': [], 'tc_configs': [], 'pp_configs': [],
    'tak_settings': {'serverUrl': 'tak.example.invalid'},
}

CTX_BLOCK_START = 'NR_CTX_GLOBAL="'
WORK_START = '# ── HOST SCRATCH FOLDER'
WORK_END = '# ── END HOST SCRATCH FOLDER'
CTX_BLOCK_END = '# ── END SAFETY GATE'
RESTORE_START = 'echo "==> Pushing context via REST API (/config/deploy-restore)..."'
RESTORE_END = 'docker exec "$CONTAINER" rm -f /tmp/ctx_deploy_restore.json 2>/dev/null || true'
CP_INTO_START = '_cp_into() {'
CP_OUTOF_START = '_cp_outof() {'
CP_OUTOF_END = '_cp_dir_into() {'


def _src():
    return open(DEPLOY, encoding='utf-8').read()


def _slice(src, start, end, include_end=False):
    assert start in src and end in src, 'deploy.sh block moved (%r): update this test' % start
    i = src.index(start)
    j = src.index(end, i)
    return src[i:j + (len(end) if include_end else 0)]


def _work_block(src, tmp):
    """The private scratch folder of the run (ops #3018), made under the test folder."""
    if WORK_START not in src:   # a deploy.sh from before ops #3018
        return ''
    return _slice(src, WORK_START, WORK_END).replace('/tmp/', str(tmp) + '/')


def _redirect(text, tmp, opt):
    """Point the fixed /tmp and /opt/tak names of the context files into the test folder."""
    text = re.sub(r'/tmp/(_?nr_[A-Za-z_]+\.(?:json|log))', lambda m: '%s/%s' % (tmp, m.group(1)), text)
    text = text.replace('/tmp/ctx_deploy_restore.json', '%s/ctr_ctx_deploy_restore.json' % tmp)
    return text.replace('/opt/tak', str(opt))


PRELUDE = textwrap.dedent('''\
    set -e
    umask 022
    CONTAINER=nodered
    _TKX_REALCP="$(command -v cp)"
    FAKE_CT="$FAKE_CT_DIR"
    _priv() { printf '%s\\n' "$*" >> "$FAKE_LOG"; "$@"; }
    docker() {
      printf 'docker %s\\n' "$*" >> "$FAKE_LOG"
      case "$1" in
        cp)
          # container -> host keeps the source mode (like docker cp); host -> container too
          case "$2" in
            "$CONTAINER":*) [ -f "$FAKE_CT${2#"$CONTAINER":}" ] || return 1
                            "$_TKX_REALCP" -p "$FAKE_CT${2#"$CONTAINER":}" "$3" ;;
            *) case "$3" in
                 "$CONTAINER":*) "$_TKX_REALCP" -p "$2" "$FAKE_CT_DIR_RESTORE" ;;
                 *) return 1 ;;
               esac ;;
          esac ;;
        exec)
          shift
          _in=
          _root=
          while :; do
            case "$1" in
              -i) _in=1; shift ;;
              -u|--user) case "$2" in 0|root|0:0) _root=1 ;; esac; shift 2 ;;
              *) break ;;
            esac
          done
          shift   # container name
          case "$1" in
            curl)
              case "$*" in
                *context/global*) [ -n "${FAKE_API:-}" ] || return 1; printf '%s' "$FAKE_API" ;;
                *deploy-restore*)
                  _f="${@: -1}"; _f="${_f#@}"
                  python3 -c 'import os,stat,sys; print("RESTORE_FILE_MODE %o" % stat.S_IMODE(os.stat(sys.argv[1]).st_mode))' "$_f" >> "$FAKE_LOG"
                  printf '{"ok":true,"restored":["skydio_configs"]}' ;;
                *) return 1 ;;
              esac ;;
            cat) [ -f "$FAKE_CT$2" ] || return 1; cat "$FAKE_CT$2" ;;
            rm) shift
                # ops #3013: a file left by docker cp is root-owned; /tmp is sticky and the
                # container drops all caps, so only the file owner (root) can unlink it.
                if [ -e "${FAKE_ROOT_OWNED:-}" ] && [ -z "${_root:-}" ]; then
                  echo "rm: can't remove '/tmp/ctx_deploy_restore.json': Operation not permitted" >&2
                  return 1
                fi
                rm -f "$@"
                [ -z "${_root:-}" ] || rm -f "${FAKE_ROOT_OWNED:-/nonexistent}"
                true ;;
            sh) [ -n "${_in:-}" ] || return 1
                if [ -e "${FAKE_ROOT_OWNED:-}" ] && [ -z "${_root:-}" ]; then
                  echo "rm: can't remove '/tmp/ctx_deploy_restore.json': Operation not permitted" >&2
                  echo "sh: line 0: can't create /tmp/ctx_deploy_restore.json: Permission denied" >&2
                  return 1
                fi
                sh -c "$3" ;;
            python3) printf '1' ;;
            *) return 1 ;;
          esac ;;
        *) return 1 ;;
      esac
    }
    ''')


def _run(tmp_path, api=True, ct_files=None, backup_before=None, script_tail='', root_only_snapshot=False,
         root_owned_restore=False):
    tmp = tmp_path / 'tmp'
    opt = tmp_path / 'opt'
    ct = tmp_path / 'ct'
    for d in (tmp, opt, ct):
        d.mkdir()
    for rel, content in (ct_files or {}).items():
        p = ct / rel.lstrip('/')
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
        p.chmod(0o644)
    backup = opt / 'nodered-ctx-backup.json'
    if backup_before is not None:
        backup.write_text(backup_before)
        backup.chmod(0o000 if root_only_snapshot else 0o644)
    src = _src()
    cp_into = _slice(src, CP_INTO_START, CP_OUTOF_START)
    cp_outof = _slice(src, CP_OUTOF_START, CP_OUTOF_END)
    ctx_block = _slice(src, CTX_BLOCK_START, CTX_BLOCK_END)
    restore = _slice(src, RESTORE_START, RESTORE_END, include_end=True)
    restore_dest = tmp / 'ctr_ctx_deploy_restore.json'
    root_marker = tmp_path / 'root_owned_restore'
    if root_owned_restore:
        # what 10.5.1 left: the old restore file, made by docker cp (root-owned, readable)
        restore_dest.write_text('{"old":"' + TOKEN + '"}')
        restore_dest.chmod(0o644)
        root_marker.write_text('1')
    script = PRELUDE.replace('$FAKE_CT_DIR_RESTORE', str(restore_dest))
    if root_only_snapshot:
        # stand-in for the broker as root: it can read a snapshot the console user cannot
        script += textwrap.dedent('''\
            _priv() { printf '%s\\n' "$*" >> "$FAKE_LOG"
              if [ "$1" = cat ]; then chmod 600 "$2"; command cat "$2"; else "$@"; fi; }
            ''')
    script += cp_into + cp_outof + '\n'
    script += _work_block(src, tmp) + _redirect(ctx_block, tmp, opt) + '\n'
    script += 'NR_READY=true\n'
    script += _redirect(restore, tmp, opt) + '\n'
    script += textwrap.dedent('''\
        for _f in "$NR_CTX_GLOBAL" "$NR_CTX_FLOW_CFG" "$PERSISTENT_CTX_BACKUP"; do
          [ -f "$_f" ] && python3 -c 'import os,stat,sys; print("MODE %s %o" % (os.path.basename(sys.argv[1]), stat.S_IMODE(os.stat(sys.argv[1]).st_mode)))' "$_f"
        done
        ''')
    script += script_tail
    env = dict(os.environ, FAKE_LOG=str(tmp_path / 'log.txt'), FAKE_CT_DIR=str(ct),
               FAKE_API=json.dumps(CTX) if api else '', FAKE_ROOT_OWNED=str(root_marker))
    (tmp_path / 'log.txt').write_text('')
    r = subprocess.run(['bash', '-c', script, 'bash'], env=env, capture_output=True, text=True,
                       timeout=120, cwd=str(tmp_path))
    modes = dict(m.groups() for m in re.finditer(r'^MODE (\S+) (\d+)$', r.stdout, re.M))
    log = (tmp_path / 'log.txt').read_text()
    return r, modes, log, tmp, opt


def _mode(path):
    return '%o' % stat.S_IMODE(os.stat(path).st_mode)


def test_live_context_copies_and_persistent_snapshot_are_600(tmp_path):
    r, modes, log, tmp, opt = _run(tmp_path, api=True,
                                   ct_files={'/data/context/flow/flow_arcgis_cfg.json': '{"x":"' + TOKEN + '"}'})
    assert r.returncode == 0, r.stdout + r.stderr
    assert 'Persistent snapshot updated' in r.stdout, r.stdout
    assert modes.get('nr_ctx_global.json') == '600', modes
    assert modes.get('nodered-ctx-backup.json') == '600', modes
    assert modes.get('nr_ctx_flow_arcgis_cfg.json') == '600', modes
    # the snapshot still holds the config (it is used to recover after a volume wipe)
    assert TOKEN_ID in (opt / 'nodered-ctx-backup.json').read_text()


def test_old_644_persistent_snapshot_is_corrected_to_600(tmp_path):
    r, modes, log, tmp, opt = _run(tmp_path, api=True, backup_before='{"old":true}')
    assert r.returncode == 0, r.stdout + r.stderr
    assert _mode(opt / 'nodered-ctx-backup.json') == '600'


def test_file_copy_backup_path_is_600(tmp_path):
    """No REST API (memory context off): the global.json copy-out must be 600 too."""
    r, modes, log, tmp, opt = _run(
        tmp_path, api=False, ct_files={'/data/context/global/global.json': json.dumps({'default': CTX})})
    assert r.returncode == 0, r.stdout + r.stderr
    assert modes.get('nr_ctx_global.json') == '600', (modes, r.stdout)
    assert modes.get('nodered-ctx-backup.json') == '600', modes


def test_fallback_reads_root_only_snapshot_through_priv_cat_and_stays_600(tmp_path):
    """Live context empty: the snapshot is the source. On a non-root console it is root-only 600,
    so it is read through the broker (`_priv cat`) into a private copy."""
    r, modes, log, tmp, opt = _run(tmp_path, api=False, backup_before=json.dumps(CTX),
                                   root_only_snapshot=True)
    assert r.returncode == 0, r.stdout + r.stderr
    assert 'falling back to persistent snapshot' in r.stdout, r.stdout
    assert modes.get('nr_ctx_global.json') == '600', (modes, r.stdout)
    assert re.search(r'^cat .*nodered-ctx-backup\.json$', log, re.M), log


def test_restore_file_in_container_is_600_and_not_a_docker_cp(tmp_path):
    r, modes, log, tmp, opt = _run(tmp_path, api=True, script_tail='echo "RESP=$_RESTORE_RESP"\n')
    assert r.returncode == 0, r.stdout + r.stderr
    assert '"ok":true' in r.stdout, r.stdout   # the in-container curl could read the file
    assert 'RESTORE_FILE_MODE 600' in log, log
    # docker cp makes a root-owned file in the container (mode kept): never use it for this file
    assert not re.search(r'^docker cp .*ctx_deploy_restore', log, re.M), log


def test_restore_works_when_an_older_update_left_a_root_owned_file(tmp_path):
    """ops #3013: 10.5.1 pushed the restore file with docker cp, so the update from 10.5.1 finds a
    root-owned /tmp/ctx_deploy_restore.json. /tmp is sticky and the container drops all caps, so
    node-red cannot rm or overwrite it: the exec pipe failed, `set -e` stopped deploy.sh and the
    restore and the latest.json snapshot never ran. The file must be removed as root first."""
    r, modes, log, tmp, opt = _run(tmp_path, api=True, root_owned_restore=True,
                                   script_tail='echo "RESP=$_RESTORE_RESP"\n')
    assert r.returncode == 0, r.stdout + r.stderr
    assert "Operation not permitted" not in r.stderr, r.stderr
    assert '"ok":true' in r.stdout, r.stdout   # the in-container curl read the new file
    assert 'RESTORE_FILE_MODE 600' in log, log
    # the root rm comes before the write (docker exec ... --user root ... rm)
    assert re.search(r'^docker exec (?:-u 0|-u root|--user root|--user 0) \S+ rm -f /tmp/ctx_deploy_restore\.json$',
                     log.replace(str(tmp) + '/ctr_ctx_deploy_restore.json', '/tmp/ctx_deploy_restore.json'),
                     re.M), log
    # the old copy (it held the token, mode 644) is gone, not left behind
    assert not (tmp / 'ctr_ctx_deploy_restore.json').exists()
    assert not (tmp_path / 'root_owned_restore').exists()


def test_restore_still_works_when_there_is_no_old_file(tmp_path):
    """A fresh box or an update from a version that cleaned up: the root rm finds nothing."""
    r, modes, log, tmp, opt = _run(tmp_path, api=True, script_tail='echo "RESP=$_RESTORE_RESP"\n')
    assert r.returncode == 0, r.stdout + r.stderr
    assert '"ok":true' in r.stdout, r.stdout
    assert 'RESTORE_FILE_MODE 600' in log, log


def test_tmp_copies_are_removed_when_the_deploy_ends(tmp_path):
    r, modes, log, tmp, opt = _run(tmp_path, api=True)
    assert r.returncode == 0, r.stdout + r.stderr
    left = sorted(p.name for p in tmp.rglob('*') if p.name.startswith(('nr_', '_nr_')))
    assert left == [], left


def test_tmp_copies_are_removed_on_an_early_exit(tmp_path):
    r, modes, log, tmp, opt = _run(tmp_path, api=True, script_tail='exit 3\n')
    assert r.returncode == 3, r.stdout + r.stderr
    left = sorted(p.name for p in tmp.rglob('*') if p.name.startswith(('nr_', '_nr_')))
    assert left == [], left


def test_no_world_readable_mode_for_the_context_in_deploy_sh():
    """Static guard: no `install -m 644/664/666/...` or `chmod 644` of a context file."""
    src = _src()
    bad = re.findall(r'(?:install\s+-m\s*0?[0-7][0-7][4-7]|chmod\s+0?[0-7][0-7][4-7])[^\n]*'
                     r'(?:nr_ctx|CTX_BACKUP|NR_CTX|ctx_deploy_restore)', src)
    assert bad == [], bad


def test_flows_backup_copies_in_tmp_are_600(tmp_path):
    """The flows and flows_cred backups copied out of the container are mode 600 (default umask 022)."""
    src = _src()
    m = re.search(r'^(?:\( umask 077; _cp_outof /data/flows\.json[^\n]*\n(?:#[^\n]*\n)*'
                  r'\( umask 077; _cp_outof /data/flows_cred\.json[^\n]*\n[^\n]*chmod 600[^\n]*\n)',
                  src, re.M)
    assert m, 'flows backup block must use umask 077 and chmod 600'
    block = m.group(0).replace('/tmp/', str(tmp_path) + '/')
    script = 'umask 022\nHAS_EXISTING=true\nNR_WORK="%s"\n' % tmp_path + \
             '_cp_outof() { echo data > "$2"; }\n' + block + \
             'echo "HAS=$HAS_EXISTING"\n'
    out = subprocess.run(['bash', '-c', script], capture_output=True, text=True, check=True).stdout
    assert 'HAS=true' in out
    for name in ('flows_current.json', 'flows_cred_backup.json'):
        mode = stat.S_IMODE(os.stat(tmp_path / name).st_mode)
        assert mode == 0o600, (name, oct(mode))
