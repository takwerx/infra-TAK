"""ops #3018: a run of nodered/deploy.sh must not break a later run with its files in /tmp.

deploy.sh staged its work under fixed names in /tmp. A run as root left them root-owned. In the
sticky /tmp the console user can then neither remove nor overwrite them, so a later deploy either
stopped, or took no backup of the current flows and went on.

A test user cannot make a root-owned file, so a folder stands at the old name: like a root-owned
file there, `rm -f` fails on it and nothing can write to it. The real blocks of deploy.sh run in
bash with a fake `docker`. Set DEPLOY_SH_UNDER_TEST to run the same tests against another copy.
"""
import os
import re
import shutil
import stat
import subprocess
import textwrap
import time

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEPLOY = os.environ.get('DEPLOY_SH_UNDER_TEST') or os.path.join(REPO, 'nodered', 'deploy.sh')

pytestmark = pytest.mark.skipif(shutil.which('bash') is None, reason='needs bash')

WORK_START = '# ── HOST SCRATCH FOLDER'
WORK_END = '# ── END HOST SCRATCH FOLDER'
BUILD_START = '# Rebuild flows.json using node'
BUILD_END = '# Configurator configs + TAK settings'

FAKE_DOCKER = textwrap.dedent('''\
    set -e
    CONTAINER=nodered
    docker() {
      printf 'docker %s\\n' "$*" >> "$FAKE_LOG"
      case "$1" in
        cp)
          case "$3" in
            "$CONTAINER":*) [ -z "${FAKE_RO:-}" ] || return 1; cp "$2" "$FAKE_CT${3#"$CONTAINER":}" ;;
            *) [ -d "$3" ] && return 1; cp "$FAKE_CT${2#"$CONTAINER":}" "$3" 2>/dev/null ;;
          esac ;;
        exec)
          shift
          _root=
          while :; do
            case "$1" in
              -i) shift ;;
              --user) _root=1; shift 2 ;;
              *) break ;;
            esac
          done
          shift   # container name
          case "$1" in
            node) echo NEW-FLOWS > "$FAKE_CT/tmp/flows.json" ;;
            chmod|mkdir) return 0 ;;
            cp) cp "$FAKE_CT$2" "$FAKE_CT$3" ;;
            cat) cat "$FAKE_CT$2" ;;
            rm)
              [ -n "$_root" ] && [ "$3" = "${FAKE_ROOT_OWNED:-}" ] && : > "$FAKE_CT/root-file-removed"
              rm -f "$FAKE_CT$3" ;;
            sh)
              # node-red cannot unlink or truncate a root-owned file in the sticky /tmp
              case "$3" in
                *"\\"${FAKE_ROOT_OWNED:-none}\\""*)
                  if [ -e "$FAKE_CT$FAKE_ROOT_OWNED" ] && [ ! -e "$FAKE_CT/root-file-removed" ]; then
                    echo "sh: can't create $FAKE_ROOT_OWNED: Permission denied" >&2; return 1
                  fi ;;
              esac
              sh -c "${3//\\"\\//\\"$FAKE_CT/}" ;;
            *) return 1 ;;
          esac ;;
        *) return 1 ;;
      esac
    }
    ''')


def _src():
    return open(DEPLOY, encoding='utf-8').read()


def _slice(src, start, end):
    assert start in src and end in src, 'deploy.sh block moved (%r): update this test' % start
    i = src.index(start)
    return src[i:src.index(end, i)]


def _helpers(src):
    return _slice(src, '_cp_into() {', '_cp_outof() {') + _slice(src, '_cp_outof() {', '_cp_dir_into() {')


def _work_block(src, tmp):
    if WORK_START in src:
        return _slice(src, WORK_START, WORK_END).replace('/tmp/', str(tmp) + '/')
    # before ops #3018 there was one fixed name for the built flows
    line = re.search(r'^NEW_FLOWS="/tmp/[^"]+"$', src, re.M)
    assert line, 'deploy.sh has no scratch folder block'
    return line.group(0).replace('/tmp/', str(tmp) + '/') + '\n'


def _build_block(src, tmp):
    """Build flows.json and back up the current flows. Only the host paths are moved under tmp."""
    block = _slice(src, BUILD_START, BUILD_END)
    block = block.replace('/tmp/template-functions.json /tmp/template-functions.json',
                          '/tmp/template-functions.json %s/template-functions.json' % tmp)
    block = re.sub(r'(_cp_outof /data/\S+ )/tmp/', lambda m: m.group(1) + str(tmp) + '/', block)
    return re.sub(r'^(chmod 600 )(.*)$', lambda m: m.group(1) + m.group(2).replace('/tmp/', str(tmp) + '/'),
                  block, flags=re.M)


def _env(tmp_path, **extra):
    (tmp_path / 'log.txt').write_text('')
    return dict(os.environ, FAKE_LOG=str(tmp_path / 'log.txt'), FAKE_CT=str(tmp_path / 'ct'), **extra)


def _dirs(tmp_path):
    tmp = tmp_path / 'tmp'
    ct = tmp_path / 'ct'
    scripts = tmp_path / 'scripts'
    for d in (tmp, ct / 'tmp', ct / 'data' / 'public', scripts):
        d.mkdir(parents=True, exist_ok=True)
    (ct / 'data' / 'flows.json').write_text('OLD-FLOWS\n')
    (ct / 'data' / 'flows_cred.json').write_text('OLD-CRED\n')
    (scripts / 'build-flows.js').write_text('NEW-BUILDER\n')
    (scripts / 'configurator.html').write_text('<html></html>\n')
    return tmp, ct, scripts


def _deploy(tmp_path, tail=''):
    tmp, ct, scripts = _dirs(tmp_path)
    src = _src()
    script = (FAKE_DOCKER + _helpers(src) + 'SCRIPT_DIR="%s"\n' % scripts + _work_block(src, tmp)
              + _build_block(src, tmp)
              + 'echo "HAS=$HAS_EXISTING"\necho "BUILT=$(cat "$NEW_FLOWS")"\n' + tail)
    return subprocess.run(['bash', '-c', script], env=_env(tmp_path), capture_output=True, text=True,
                          timeout=60, cwd=str(tmp_path))


def test_old_files_that_cannot_be_removed_do_not_stop_the_deploy(tmp_path):
    tmp, ct, scripts = _dirs(tmp_path)
    for name in ('nr_flows_new.json', 'template-functions.json'):
        (tmp / name).mkdir()
    r = _deploy(tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    assert 'BUILT=NEW-FLOWS' in r.stdout, r.stdout


def test_old_backup_files_that_cannot_be_written_do_not_lose_the_flow_backup(tmp_path):
    tmp, ct, scripts = _dirs(tmp_path)
    for name in ('flows_current.json', 'flows_cred_backup.json'):
        (tmp / name).mkdir()
    r = _deploy(tmp_path, tail='echo "BACKUP=$(cat "$NR_WORK/flows_current.json")"\n')
    assert 'HAS=true' in r.stdout, r.stdout + r.stderr
    assert 'BACKUP=OLD-FLOWS' in r.stdout, r.stdout + r.stderr


def test_root_owned_file_in_container_tmp_is_replaced_on_a_read_only_mount(tmp_path):
    tmp, ct, scripts = _dirs(tmp_path)
    (ct / 'tmp' / 'build-flows.js').write_text('LEFT-BY-ROOT\n')
    script = FAKE_DOCKER + _helpers(_src()) + \
        '_cp_into "%s/build-flows.js" /tmp/build-flows.js\n' % scripts + \
        '_cp_into "%s/build-flows.js" /data/build-flows.js\n' % scripts
    r = subprocess.run(['bash', '-c', script], capture_output=True, text=True, timeout=60,
                       env=_env(tmp_path, FAKE_RO='1', FAKE_ROOT_OWNED='/tmp/build-flows.js'))
    assert r.returncode == 0, r.stdout + r.stderr
    assert (ct / 'tmp' / 'build-flows.js').read_text() == 'NEW-BUILDER\n'
    # root is used for /tmp only: in /data node-red owns the folder and unlinks the file itself
    assert not re.search(r'--user root .*/data/', (tmp_path / 'log.txt').read_text())


@pytest.mark.parametrize('tail,code', [('', 0), ('exit 3\n', 3)])
def test_scratch_folder_is_private_and_gone_after_the_run(tmp_path, tail, code):
    show = 'echo "WORK=$NR_WORK"\nls -ld "$NR_WORK"\n'
    r = _deploy(tmp_path, tail=show + tail)
    assert r.returncode == code, r.stdout + r.stderr
    work = re.search(r'^WORK=(.+)$', r.stdout, re.M).group(1)
    assert re.search(r'^drwx------', r.stdout, re.M), r.stdout
    assert not os.path.exists(work)


def test_leftovers_of_older_runs_are_removed(tmp_path):
    tmp, ct, scripts = _dirs(tmp_path)
    killed = tmp / 'nr_deploy.killed'
    running = tmp / 'nr_deploy.running'
    for d in (killed, running):
        d.mkdir()
        (d / 'nr_ctx_global.json').write_text('{}')
    two_hours_ago = time.time() - 7200
    os.utime(killed, (two_hours_ago, two_hours_ago))
    (tmp / 'nr_ctx_global.json').write_text('{}')
    r = _deploy(tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    assert not killed.exists()
    assert running.exists(), 'a run that is less than an hour old may still be active'
    assert not (tmp / 'nr_ctx_global.json').exists()


def test_no_host_file_has_a_fixed_name_in_tmp():
    src = _src()
    bad = (re.findall(r'^[^#\n]*_cp_outof \S+ "?/tmp/[^\n]*', src, re.M)
           + re.findall(r'^[^#\n]*_cp_into "?/tmp/[^\n]*', src, re.M)
           + re.findall(r'^[ \t]*[A-Z_]+="/tmp/(?!nr_deploy\.)[^\n]*', src, re.M))
    assert bad == [], bad
