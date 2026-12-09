"""ops #1952: the TAK Server plugin list and remove routes read their folders with a plain read.

They ran `ls /opt/tak/lib` and `ls /opt/tak/conf/plugins` through the root broker (`_sudo_wrap(['ls', ...])`).
`ls` is not on the broker's allow-list, so every open of the plugin list left a WOULD-DENY in the broker audit log.
A WOULD-DENY holds broker enforcement off for 72 hours, and an enforcing broker refuses the call, so the list
showed empty. Both folders are readable by the console on every layout (native 755, Docker bundle 775).

The tests run the real route functions out of app.py with the broker and `subprocess` replaced by recorders.
"""

import ast
import json
import pathlib
import re
import types

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)


def _src(name):
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name == name:
            return ast.get_source_segment(APP, n)
    return None


class _Broker:
    """Stands in for `_sudo_wrap` plus `subprocess.run`: records every command and refuses `ls`
    the way the broker's allow-list does. `test`, `rm` and `cat` behave like the real tools."""

    def __init__(self):
        self.calls = []

    def sudo_wrap(self, cmd):
        return list(cmd)

    def run(self, cmd, **kw):
        self.calls.append(list(cmd))
        base = cmd[0]
        if base == 'ls':
            # the broker: `binary not in allow-list: ls`; an enforcing broker returns an error
            return types.SimpleNamespace(returncode=1, stdout='', stderr='binary not in allow-list: ls')
        if base == 'test' and cmd[1] == '-f':
            return types.SimpleNamespace(returncode=0 if pathlib.Path(cmd[2]).is_file() else 1,
                                         stdout='', stderr='')
        if base == 'rm':
            pathlib.Path(cmd[1]).unlink()
            return types.SimpleNamespace(returncode=0, stdout='', stderr='')
        raise AssertionError('unexpected command: %r' % (cmd,))


def _ns(broker, lib, conf, os_module=None):
    import os
    ns = {
        'os': os_module or os,
        'subprocess': types.SimpleNamespace(run=broker.run),
        '_sudo_wrap': broker.sudo_wrap,
        'jsonify': lambda *a, **k: (a[0] if a else k),
        'TAK_LIB_DIR': str(lib),
        'TAK_PLUGINS_CONF_DIR': str(conf),
        'request': types.SimpleNamespace(args={}),
    }
    # `_takserver_plugin_dir_names` is new in the fix: the routes alone must still load, so the tests can
    # run (and fail on what the routes do) against the code before it.
    names = ('_takserver_plugin_dir_names', 'takserver_plugins_list', 'takserver_plugin_remove')
    exec('\n\n'.join(_src(n) for n in names if _src(n)), ns)
    return ns


def _folders(tmp_path):
    lib, conf = tmp_path / 'lib', tmp_path / 'conf-plugins'
    lib.mkdir()
    conf.mkdir()
    return lib, conf


def test_plugin_list_never_runs_ls_through_the_broker(tmp_path):
    lib, conf = _folders(tmp_path)
    (lib / 'b-plugin.jar').write_text('x')
    (lib / 'a_plugin.jar').write_text('x')
    (lib / 'takserver.war').write_text('x')       # not a plugin: left out
    (lib / 'notes.txt').write_text('x')           # not a plugin: left out
    (conf / 'tak.server.plugins.APlugin.yaml').write_text('x')
    (conf / 'tak.server.plugins.Lonely.yaml').write_text('x')   # a config with no jar: still listed
    (conf / 'readme.md').write_text('x')
    broker = _Broker()
    ns = _ns(broker, lib, conf)
    got = ns['takserver_plugins_list']()
    assert broker.calls == [], 'the list must not ask the root broker for anything: %r' % (broker.calls,)
    assert got == {'plugins': [
        {'jar': 'a_plugin.jar', 'classname': 'tak.server.plugins.APlugin', 'has_config': True},
        {'jar': 'b-plugin.jar', 'classname': None, 'has_config': False},
        {'jar': None, 'classname': 'tak.server.plugins.Lonely', 'has_config': True},
    ]}, json.dumps(got)


def test_plugin_list_is_empty_when_the_folders_are_missing_or_unreadable(tmp_path):
    lib, conf = _folders(tmp_path)
    broker = _Broker()
    ns = _ns(broker, tmp_path / 'no-lib', tmp_path / 'no-conf')
    assert ns['takserver_plugins_list']() == {'plugins': []}      # TAK Server not installed
    # the folder is there, but the console may not list it (hand-changed mode): empty, never a 500
    def _denied(path):
        raise PermissionError(13, 'Permission denied', path)
    fake_os = types.SimpleNamespace(path=__import__('os').path, listdir=_denied)
    ns2 = _ns(broker, lib, conf, os_module=fake_os)
    assert ns2['takserver_plugins_list']() == {'plugins': []}
    assert broker.calls == []


def test_plugin_remove_finds_the_matching_yaml_without_ls(tmp_path):
    lib, conf = _folders(tmp_path)
    (lib / 'my-plugin.jar').write_text('x')
    (lib / 'other.jar').write_text('x')
    (conf / 'tak.server.plugins.MyPlugin.yaml').write_text('x')
    (conf / 'tak.server.plugins.Other.yaml').write_text('x')
    broker = _Broker()
    ns = _ns(broker, lib, conf)
    got = ns['takserver_plugin_remove']('my-plugin.jar')
    assert got == {'success': True, 'jar_removed': 'my-plugin.jar',
                   'yaml_removed': ['tak.server.plugins.MyPlugin.yaml']}, got
    assert not (lib / 'my-plugin.jar').exists()
    assert not (conf / 'tak.server.plugins.MyPlugin.yaml').exists()
    assert (lib / 'other.jar').exists() and (conf / 'tak.server.plugins.Other.yaml').exists()
    assert [c[0] for c in broker.calls] == ['test', 'rm', 'rm'], broker.calls     # no `ls`


def test_the_console_never_sends_ls_to_the_broker():
    # `ls` is not on the broker's allow-list in any version: a `_sudo_wrap(['ls', ...])` anywhere in the console
    # is a WOULD-DENY on every call. Read a folder with os.listdir, or go through a path the broker allows.
    hits = [m.group(0) for m in re.finditer(r"""_sudo_wrap\(\s*\[\s*['"]ls['"]""", APP)]
    assert hits == [], 'found %d `_sudo_wrap([\'ls\', ...])` call(s)' % len(hits)
