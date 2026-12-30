"""ops #3018: a mode-600 file pushed into the Node-RED container must stay readable by Node-RED.

docker cp makes a root-owned file and keeps the mode. deploy.sh made its flows and credential
backups mode 600, so inside the container Node-RED (uid 1000) got EACCES: the merge kept no user
flows, and the passphrase seed wrote a new flows_cred.json without the saved passwords.

The tests run the real copy helpers and the real backup, merge and credential-restore lines of
deploy.sh. The fake docker remembers which container files docker cp made (root-owned), and makes
a root-owned 600 file unreadable for the node-red user. The merge runs in the real node.
Set DEPLOY_SH_UNDER_TEST to run the same tests against another copy of deploy.sh.
"""
import json
import os
import shutil
import subprocess
import textwrap

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEPLOY = os.environ.get('DEPLOY_SH_UNDER_TEST') or os.path.join(REPO, 'nodered', 'deploy.sh')

pytestmark = pytest.mark.skipif(
    shutil.which('bash') is None or shutil.which('node') is None or os.geteuid() == 0,
    reason='needs bash and node, and a non-root user (root ignores file modes)')

CURRENT = [{'id': 'user_tab', 'type': 'tab', 'label': 'my own flow'},
           {'id': 'user_node', 'type': 'comment', 'z': 'user_tab'}]
NEW = [{'id': 'managed_tab', 'type': 'tab', 'label': 'managed'}]

FAKE_DOCKER = textwrap.dedent(r'''
    set -e
    umask 022
    CONTAINER=nodered
    CT="$FAKE_CT"
    mkdir -p "$CT/tmp" "$CT/data"
    _owned_by_root() { grep -qxF "$1" "$ROOT_LIST" 2>/dev/null; }
    _disown() { grep -vxF "$1" "$ROOT_LIST" > "$ROOT_LIST.n" || true; command mv "$ROOT_LIST.n" "$ROOT_LIST"; }
    # what node-red sees: a root-owned file without the "other" read bit cannot be read
    _lock() {
      while IFS= read -r p; do
        [ -f "$CT$p" ] || continue
        [ "$(python3 -c 'import os,sys; print(os.stat(sys.argv[1]).st_mode & 4)' "$CT$p")" = 0 ] && chmod 000 "$CT$p"
      done < "$ROOT_LIST"
      true
    }
    docker() {
      case "$1" in
        cp)
          case "$2" in
            "$CONTAINER":*) f="$CT${2#"$CONTAINER":}"; [ -f "$f" ] || return 1
                            chmod u+r "$f"; command cp "$f" "$3" ;;
            *) d="${3#"$CONTAINER":}"; rm -f "$CT$d"; command cp -p "$2" "$CT$d" || return 1
               echo "$d" >> "$ROOT_LIST" ;;
          esac ;;
        exec)
          shift; _in=; _root=
          while :; do
            case "$1" in
              -i) _in=1; shift ;;
              --user|-u) _root=1; shift 2 ;;
              *) break ;;
            esac
          done
          shift
          case "$1" in
            rm) p="${@: -1}"
                if [ "${p#/tmp/}" != "$p" ] && _owned_by_root "$p" && [ -z "$_root" ]; then return 1; fi
                rm -f "$CT$p"; _disown "$p" ;;
            sh) script="${3//\/data\//$CT/data/}"; script="${script//\/tmp\//$CT/tmp/}"
                if [ $# -gt 3 ]; then
                  dest="$5"
                  sh -c "$script" sh "$CT$dest" || return 1
                  _disown "$dest"
                else
                  sh -c "$script" || return 1
                fi ;;
            node) _lock
                  code="${3//\/tmp\//$CT/tmp/}"
                  command node -e "$code" ;;
            *) return 1 ;;
          esac ;;
        *) return 1 ;;
      esac
    }
    ''')


def _src():
    return open(DEPLOY, encoding='utf-8').read()


def _slice(src, start, end):
    i = src.index(start)
    return src[i:src.index(end, i)]


def _run(tmp_path, body, root_list=()):
    host = tmp_path / 'host'
    host.mkdir()
    (tmp_path / 'root_list').write_text(''.join(p + '\n' for p in root_list))
    env = dict(os.environ, FAKE_CT=str(tmp_path / 'ct'), ROOT_LIST=str(tmp_path / 'root_list'))
    script = FAKE_DOCKER + _slice(_src(), '_cp_into() {', '_cp_dir_into() {') + body.replace('@HOST@', str(host))
    return subprocess.run(['bash', '-c', script], env=env, capture_output=True, text=True, timeout=120)


def _merge(tmp_path, ct_current=CURRENT, root_list=()):
    """The real backup lines, then the real merge up to the end of the preserve loop."""
    src = _src()
    backup = _slice(src, '( umask 077; _cp_outof /data/flows.json', 'chmod 600 /tmp/flows_current.json')
    push = _slice(src, '# Run merge inside the container', 'docker exec "$CONTAINER" node -e "')
    node = _slice(src, 'docker exec "$CONTAINER" node -e "', '  // Build lookup of new node IDs')
    loop = _slice(src, '  // Build lookup of new node IDs', '  var preserved = [];')
    keep = _slice(src, '  var preserved = [];', '  });\n') + '  });\n'
    merge = node + loop + keep + "  console.log('PRESERVED ' + preserved.length);\n\"\n"
    body = 'HAS_EXISTING=true\n'
    body += 'cat > "$CT/data/flows.json" <<\'EOF\'\n%s\nEOF\n' % json.dumps(ct_current)
    body += 'cat > @HOST@/new.json <<\'EOF\'\n%s\nEOF\n' % json.dumps(NEW)
    body += 'NEW_FLOWS=@HOST@/new.json\n'
    steps = backup + push
    for old, new in (('"/tmp/flows_current.json" ', '"@HOST@/flows_current.json" '),
                     ('/data/flows.json /tmp/flows_current.json', '/data/flows.json @HOST@/flows_current.json')):
        assert old in steps, old
        steps = steps.replace(old, new)
    body += steps + merge
    return _run(tmp_path, body, root_list)


def test_user_flows_survive_the_private_copy(tmp_path):
    r = _merge(tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    assert 'PRESERVED 2' in r.stdout, r.stdout + r.stderr


def test_a_root_owned_copy_from_an_earlier_run_is_replaced(tmp_path):
    ct = tmp_path / 'ct' / 'tmp'
    ct.mkdir(parents=True)
    (ct / 'flows_current.json').write_text('[]')
    r = _merge(tmp_path, root_list=['/tmp/flows_current.json'])
    assert r.returncode == 0, r.stdout + r.stderr
    assert 'PRESERVED 2' in r.stdout, r.stdout + r.stderr


def test_credentials_stay_readable_after_the_restore(tmp_path):
    src = _src()
    restore = _slice(src, '# Restore credentials file', '# ── Seed the tls_tak key passphrase')
    restore = restore.replace('/tmp/flows_cred_backup.json', '@HOST@/flows_cred_backup.json')
    body = ('( umask 077; echo \'{"$":"SAVED"}\' > @HOST@/flows_cred_backup.json )\n' + restore
            + '_lock\ndocker exec "$CONTAINER" node -e "'
              "process.stdout.write(require('fs').readFileSync('/tmp/../data/flows_cred.json','utf8'))\"\n")
    body = body.replace('/tmp/../data/', '$CT/data/')
    r = _run(tmp_path, body)
    assert r.returncode == 0, r.stdout + r.stderr
    assert '"SAVED"' in r.stdout, r.stdout + r.stderr


def test_merge_stops_when_the_current_flows_cannot_be_read(tmp_path):
    """Never install a flows file that was merged with nothing because of a permission error."""
    src = _src()
    node = _slice(src, 'docker exec "$CONTAINER" node -e "', '  // Build lookup of new node IDs')
    body = ('( umask 077; echo "[]" > "$CT/tmp/flows_current.json" )\necho "[]" > "$CT/tmp/flows_new.json"\n'
            'echo /tmp/flows_current.json >> "$ROOT_LIST"\n' + node + "  console.log('MERGED');\n\"\n")
    r = _run(tmp_path, body)
    assert r.returncode != 0 and 'MERGED' not in r.stdout, r.stdout + r.stderr
    assert 'EACCES' in r.stderr, r.stderr
