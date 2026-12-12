# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
"""ops #2114: the boot-time Node-RED cert heal must not undo the tighter admin.key mode.

nodered/deploy.sh (ops #1872) gives admin.key to group 1000 at mode 640. The heal
(`_heal_nodered_cert_read_access`) used to test for group AND other read, so a 640 key failed the
test and was chmod'ed to 644 at every console start. These tests run the real function against a
fake file table (stat, chown and chmod answer from it) and fail on the base code.
"""
import ast
import os
import pathlib
import re
import subprocess
import types

ROOT = pathlib.Path(__file__).resolve().parent.parent
APP = (ROOT / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)

KEY = '/opt/tak/certs/files/admin.key'
PEM = '/opt/tak/certs/files/admin.pem'


def _heal(files, chown_ok=True, nodered=True, kind='regular file'):
    """Run the real heal. `files` maps path -> [mode, gid]. Returns (files, calls, log)."""
    src = next(ast.get_source_segment(APP, n) for n in TREE.body
               if isinstance(n, ast.FunctionDef) and n.name == '_heal_nodered_cert_read_access')
    calls, log = [], []

    def run(cmd, **kw):
        calls.append(list(cmd))
        # a command that reads stdin would swallow the broker shim's input (ops #1986): the heal gives none
        out = types.SimpleNamespace(returncode=0, stdout='', stderr='')
        if cmd[0] == 'stat':
            path = cmd[-1]
            if path not in files:
                out.returncode = 1
                return out
            fmt = cmd[2]
            mode, gid = files[path]
            out.stdout = '|'.join([kind, mode, gid][:len(fmt.split('|'))]) + '\n'
        elif cmd[0] == 'chown':
            if chown_ok:
                files[cmd[-1]][1] = cmd[1].lstrip(':')
            else:
                out.returncode = 1
        elif cmd[0] == 'chmod':
            files[cmd[-1]][0] = cmd[1]
        elif cmd[0] == 'docker':
            out.stdout = 'nodered\n' if nodered else ''
        return out

    fake_os = types.SimpleNamespace(path=types.SimpleNamespace(
        exists=lambda p: False, join=os.path.join, expanduser=os.path.expanduser))
    sub = types.SimpleNamespace(run=run, DEVNULL=subprocess.DEVNULL)
    ns = {'os': fake_os, 'subprocess': sub, '_sudo_wrap': lambda c: list(c),
          '_broker_shim_env': lambda: {}, 're': re}
    exec(compile(src, 'app.py', 'exec'), ns)
    ns['_heal_nodered_cert_read_access'](log.append)
    return files, calls, log


def _changes(calls):
    return [c for c in calls if c[0] in ('chmod', 'chown')]


def test_key_640_group_1000_is_left_alone():
    """The state nodered/deploy.sh sets. Base code chmod'ed it to 644 (the bug)."""
    files, calls, log = _heal({KEY: ['640', '1000'], PEM: ['644', '1491']})
    assert files[KEY] == ['640', '1000']
    assert _changes(calls) == [] and log == []


def test_key_600_gets_group_1000_and_640_not_644():
    files, calls, log = _heal({KEY: ['600', '1491'], PEM: ['644', '1491']})
    assert files[KEY] == ['640', '1000']
    assert ['chown', ':1000', KEY] in calls
    assert any('->640' in m for m in log)


def test_key_640_other_group_is_given_group_1000():
    """640 with another group (for example group tak) is unreadable for uid 1000."""
    files, _, _ = _heal({KEY: ['640', '1491'], PEM: ['644', '1491']})
    assert files[KEY] == ['640', '1000']


def test_key_falls_back_to_644_when_group_cannot_be_set():
    files, calls, log = _heal({KEY: ['600', '1491'], PEM: ['644', '1491']}, chown_ok=False)
    assert files[KEY][0] == '644'
    assert any('->644' in m for m in log)


def test_key_already_world_readable_is_not_tightened_or_changed():
    """The heal only opens, never tightens: a 644 key stays (deploy.sh tightens it on a redeploy)."""
    files, calls, _ = _heal({KEY: ['644', '1491'], PEM: ['644', '1491']})
    assert files[KEY] == ['644', '1491'] and _changes(calls) == []


def test_pem_is_still_restored_to_644():
    for start in ('600', '640', '604'):
        files, _, _ = _heal({KEY: ['640', '1000'], PEM: [start, '1491']})
        assert files[PEM][0] == '644', start
    files, calls, _ = _heal({KEY: ['640', '1000'], PEM: ['644', '1491']})
    assert _changes(calls) == []


def test_pem_group_is_never_changed():
    _, calls, _ = _heal({KEY: ['640', '1000'], PEM: ['600', '1491']})
    assert not [c for c in calls if c[0] == 'chown' and c[-1] == PEM]


def test_no_node_red_means_no_change():
    files, calls, _ = _heal({KEY: ['600', '1491'], PEM: ['600', '1491']}, nodered=False)
    assert _changes(calls) == [] and files[KEY][0] == '600'


def test_a_link_is_left_alone():
    files, calls, log = _heal({KEY: ['600', '1491'], PEM: ['600', '1491']}, kind='symbolic link')
    assert _changes(calls) == [] and any('symbolic link' in m for m in log)


def test_missing_files_are_skipped():
    _, calls, _ = _heal({})
    assert _changes(calls) == []


def test_every_change_gets_empty_stdin():
    """ops #1986: on a non-root console chmod and chown are the broker shim, which reads stdin."""
    src = next(ast.get_source_segment(APP, n) for n in TREE.body
               if isinstance(n, ast.FunctionDef) and n.name == '_heal_nodered_cert_read_access')
    for m in re.finditer(r"subprocess\.run\(_sudo_wrap\(\['(chown|chmod)'.*?\)\s*\n?.*?\)", src, re.S):
        assert 'stdin=subprocess.DEVNULL' in m.group(0), m.group(0)
