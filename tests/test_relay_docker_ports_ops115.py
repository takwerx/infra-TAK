"""ops #115 (owner takwerx/infra-TAK#2242): a Docker-published port behind a relay got no reply.

The relay forwards the client's TCP with its real address. The box marks the connection on wg0
(CONNMARK 0x990000) and sends every marked packet to table 5959, whose only route is `default dev
wg0`. Docker's DNAT for a published port (Traccar 5027, CloudTAK media 8189) runs AFTER that mark,
so the marked reply to the container was routed out wg0 too and FORWARD dropped it. Fix: a rule at
priority 5958 sends marked packets to the main table first and suppresses its default route, so
connected routes (Docker bridges, LAN) win and only the default route goes into the tunnel.

The rule is in the script since PR 1131 (ops #2242); the merge with ops #2258 adds it together with the table rule, behind the five-mangle-rule check. These tests run the script with a fake `ip` that
keeps the rule list in a file, the same way the ops #2095 tests run it with a fake iptables: the rule
is added once, ahead of the tunnel table, never stacks, and a box with only the old rule gets the new one.
"""
import ast
import os
import pathlib
import re
import subprocess
import sys
import threading

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
_SRC = (REPO / 'app.py').read_text()
_TREE = ast.parse(_SRC)


def _grab(names):
    out = []
    for n in _TREE.body:
        if isinstance(n, ast.Assign) and any(getattr(t, 'id', None) in names for t in n.targets):
            out.append(ast.get_source_segment(_SRC, n))
        elif isinstance(n, ast.FunctionDef) and n.name in names:
            out.append(ast.get_source_segment(_SRC, n))
    return '\n'.join(out)


def _ns(names, **stubs):
    ns = {'re': re, 'os': os, 'threading': threading}
    ns.update(stubs)
    exec(_grab(names), ns)
    return ns


SCRIPT = _ns({'_CONN_RETURN_ROUTES_SCRIPT'})['_CONN_RETURN_ROUTES_SCRIPT']

# The rule itself shipped in PR 1131 (ops #2242, 10.5.0, on `next`). A tree without it has nothing to
# test yet: skip with the reason, and these tests run by themselves once `next` is merged into it.
if 'suppress_prefixlength 0' not in SCRIPT:
    pytest.skip('the relay return-route script of this tree has no main-table rule yet '
                '(ops #2242, PR 1131 in next)', allow_module_level=True)

# Fake `ip`: `ip -4 rule show|add|del` and `ip -4 route ...` against $FAKE_RULES (one rule per
# line, "PRIO: from all fwmark M lookup T [suppress_prefixlength 0]", like the real `ip rule show`).
FAKE_IP = r'''#!/bin/sh
[ "$1" = "-4" ] && shift
obj="$1"; shift
[ "$obj" = "route" ] && exit 0
act="$1"; shift
case "$act" in
  show) sort -n "$FAKE_RULES" ;;
  add)
    fw=""; tb=""; sup=""; pr=""
    while [ $# -gt 0 ]; do
      case "$1" in
        fwmark) fw="$2"; shift ;;
        lookup) tb="$2"; shift ;;
        suppress_prefixlength) sup=" suppress_prefixlength $2"; shift ;;
        priority) pr="$2"; shift ;;
      esac
      shift
    done
    echo "$pr: from all fwmark $fw lookup $tb$sup" >> "$FAKE_RULES" ;;
  del)
    fw=""; tb=""; sup=""
    while [ $# -gt 0 ]; do
      case "$1" in
        fwmark) fw="$2"; shift ;;
        lookup) tb="$2"; shift ;;
        suppress_prefixlength) sup=" suppress_prefixlength $2"; shift ;;
      esac
      shift
    done
    line=$(grep -F -m1 -- "fwmark $fw lookup $tb$sup" "$FAKE_RULES" | grep -v -- "lookup $tb suppress" || true)
    [ "$sup" = "" ] || line=$(grep -F -m1 -- "fwmark $fw lookup $tb$sup" "$FAKE_RULES")
    [ -n "$line" ] && { grep -vxF -- "$line" "$FAKE_RULES" > "$FAKE_RULES.n"; mv "$FAKE_RULES.n" "$FAKE_RULES"; } ;;
esac
exit 0
'''
# Fake `iptables`: keeps the mangle rules in $FAKE_IPT. The script adds the policy rules only when
# all five mangle rules are in (ops #2258), so this fake must show them back for `-S`. No `exit 0`
# at the end: the status of `-C` must reach the script, or it never adds a rule and `down` never ends.
FAKE_IPTABLES = r"""#!/bin/sh
[ "$1" = "-t" ] && shift 2
act="$1"; shift
case "$act" in
  -C) grep -qxF -- "$*" "$FAKE_IPT" ;;
  -A) echo "$*" >> "$FAKE_IPT" ;;
  -D) grep -vxF -- "$*" "$FAKE_IPT" > "$FAKE_IPT.n"; mv "$FAKE_IPT.n" "$FAKE_IPT" ;;
  -S) cat "$FAKE_IPT" ;;
esac
"""


def _run(tmp_path, verb):
    bindir = tmp_path / 'bin'
    bindir.mkdir(exist_ok=True)
    for name, body in (('ip', FAKE_IP), ('iptables', FAKE_IPTABLES), ('sysctl', '#!/bin/sh\nexit 0\n')):
        (bindir / name).write_text(body)
        (bindir / name).chmod(0o755)
    rules = tmp_path / 'rules'
    rules.touch()
    ipt = tmp_path / 'ipt'
    ipt.touch()
    script = tmp_path / 'rr.sh'
    script.write_text(SCRIPT)
    env = {'PATH': '%s:/usr/bin:/bin' % bindir, 'FAKE_RULES': str(rules), 'FAKE_IPT': str(ipt)}

    def go(v):
        return subprocess.run(['/bin/sh', str(script), v], env=env, capture_output=True, text=True)
    return go, rules


def _lines(rules):
    return [l for l in rules.read_text().splitlines() if l.strip()]


def test_up_adds_the_main_table_rule_ahead_of_the_tunnel_table(tmp_path):
    go, rules = _run(tmp_path, 'up')
    assert go('up').returncode == 0
    got = sorted(_lines(rules), key=lambda l: int(l.split(':')[0]))  # the order `ip rule show` prints
    assert '5958: from all fwmark 0x990000/0xff0000 lookup main suppress_prefixlength 0' in got
    assert '5959: from all fwmark 0x990000/0xff0000 lookup 5959' in got
    # lower priority number is looked at first: the main table (connected routes) comes first
    assert got.index('5958: from all fwmark 0x990000/0xff0000 lookup main suppress_prefixlength 0') \
        < got.index('5959: from all fwmark 0x990000/0xff0000 lookup 5959')


def test_up_twice_does_not_stack_the_rules(tmp_path):
    go, rules = _run(tmp_path, 'up')
    go('up')
    go('up')
    assert len(_lines(rules)) == 2


def test_down_removes_both_rules(tmp_path):
    go, rules = _run(tmp_path, 'up')
    go('up')
    assert go('down').returncode == 0
    assert _lines(rules) == []
    assert go('down').returncode == 0, 'a second down is quiet'


def test_up_adds_the_missing_rule_to_a_box_that_has_only_the_old_one(tmp_path):
    go, rules = _run(tmp_path, 'up')
    rules.write_text('5959: from all fwmark 0x990000/0xff0000 lookup 5959\n')
    assert go('up').returncode == 0
    assert len(_lines(rules)) == 2 and any('suppress_prefixlength 0' in l for l in _lines(rules))


def test_the_tunnel_default_route_is_still_the_only_route_in_table_5959():
    assert 'ip -4 route replace default dev $IF table $TABLE' in SCRIPT
    assert 'priority $((TABLE - 1))' in SCRIPT and 'TABLE=5959' in SCRIPT
    assert 'ip -4 route replace default dev $IF table $TABLE' in SCRIPT.split('down)')[0]
