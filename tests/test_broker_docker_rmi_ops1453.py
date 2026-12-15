# SPDX-License-Identifier: AGPL-3.0-or-later
"""ops #1453: the broker treats `docker rmi X` as the same command as `docker image rm X`.

Why: a Marketplace Uninstall of Print on a non-root box (TAK Portal 2.1.5 and newer) removes
the container, then runs `docker rmi` for the image and hides errors. The broker refused
`rmi` (`DENIED: docker subcommand not allowed: rmi`), so 2 GB stayed on the disk. The
console's TAK Server database refresh calls the same short form. `docker image rm` was
already allowed.

The rule these tests hold: `rmi` gets exactly the verdict `image rm` gets, for every shape.
It is never allowed where `image rm` is refused, and it adds no flag and no target.
Red on the base commit (rmi refused), green with the change.
"""
import importlib.util
import pathlib

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent


def _broker():
    spec = importlib.util.spec_from_file_location('takwerx_broker_ops1453',
                                                  REPO / 'broker' / 'takwerx_broker.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


B = _broker()


def _verdict(argv):
    try:
        B.check_exec(list(argv))
        return 'allowed'
    except B.Denied as e:
        return 'denied: %s' % e


# Everything that can follow `docker image rm` / `docker rmi`: the console's own call shapes,
# flags, odd spellings and refused shapes.
TAILS = [
    ['cloudtak-cloudtak-print:latest'],
    ['takserver_db:pre-refresh-20261207'],
    ['-f', 'img:tag'],
    ['--force', 'img:tag'],
    ['--no-prune', 'img:tag'],
    ['-f', '--no-prune', 'a:1', 'b:2'],
    ['-fv', 'img'],
    ['--forc', 'img'],            # unique long-option prefix
    ['--no-pr=1', 'img'],
    ['--unknown-flag', 'img'],
    ['img', '--', 'img2'],
    ['sha256:' + 'a' * 64],
    ['/etc/shadow'],
    ['-H', 'tcp://10.0.0.1:2375', 'img'],
    [],                           # no image named
]


@pytest.mark.parametrize('tail', TAILS, ids=lambda t: ' '.join(t)[:60] or 'no-args')
def test_rmi_gets_the_same_verdict_as_image_rm(tail):
    long_form = _verdict(['docker', 'image', 'rm'] + tail)
    short_form = _verdict(['docker', 'rmi'] + tail)
    assert short_form == long_form


@pytest.mark.parametrize('tail', [['img:tag'], ['-f', 'img:tag'], ['a:1', 'b:2']],
                         ids=lambda t: ' '.join(t))
def test_rmi_is_allowed_where_image_rm_is(tail):
    """Red on the base commit: `docker subcommand not allowed: rmi`."""
    assert _verdict(['docker', 'image', 'rm'] + tail) == 'allowed'
    assert _verdict(['docker', 'rmi'] + tail) == 'allowed'


def test_global_flag_before_rmi_is_refused_like_before_image_rm():
    """`docker -H tcp://x rmi img` would aim the command at another daemon. Refused, as
    `docker -H tcp://x image rm img` is."""
    for argv in (['docker', '-H', 'tcp://10.0.0.1:2375', 'rmi', 'img'],
                 ['docker', '--host=tcp://10.0.0.1:2375', 'rmi', 'img'],
                 ['docker', '-H', 'tcp://10.0.0.1:2375', 'image', 'rm', 'img']):
        assert _verdict(argv).startswith('denied'), argv


@pytest.mark.parametrize('argv', [
    ['docker', 'rmi:latest'],
    ['docker', 'rmim', 'img'],
    ['docker', 'RMI', 'img'],
    ['docker', 'rm1', 'img'],
    ['docker', 'rmi-', 'img'],
    ['docker', ' rmi', 'img'],
    ['docker', 'rmi\n', 'img'],
    ['docker', 'image', 'rmi', 'img'],        # not a Docker command; the long form has no rmi
    ['docker', 'container', 'rmi', 'img'],
    ['docker', 'image', 'remove', 'img'],     # was refused before, stays refused
], ids=lambda a: repr(' '.join(a)))
def test_only_the_exact_word_rmi_is_added(argv):
    assert _verdict(argv).startswith('denied'), argv


def test_rmi_changes_nothing_else_in_the_rulebook():
    """The change adds one word. Everything refused before stays refused."""
    for argv in (['docker', 'run', '--privileged', 'img'],
                 ['docker', 'swarm', 'init'],
                 ['docker', 'plugin', 'install', 'x']):
        assert _verdict(argv).startswith('denied'), argv


def test_executed_command_is_the_one_the_console_sent():
    """The check only looks at a normalised copy. What the broker runs is the caller's own
    argv, so `docker rmi img:tag` removes only img:tag."""
    argv = ['docker', 'rmi', 'cloudtak-cloudtak-print:latest']
    sent = list(argv)
    out = B.check_exec(argv)
    assert argv == sent
    assert out == sent
