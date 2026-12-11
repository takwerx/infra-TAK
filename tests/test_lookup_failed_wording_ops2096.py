# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published
# by the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.
"""A failed GitHub release lookup is reported as a failed lookup (ops #2096, follow-up of ops #2083).

Two places answered a failed lookup with words that read as "upstream has nothing newer":

  1. CloudTAK Deploy. When the lookup failed, the fallback pin (13.x) became the target, and over a
     CloudTAK 14 box the never-downgrade guard (ops #1334) said "CloudTAK 14.x is newer than the version
     we test (v13.127.0). Nothing to do." Update says the lookup failed. Deploy now says so too.
  2. Authentik Update on the dev channel. When the lookup failed, the target was a remembered tag or
     AUTHENTIK_DEV_RELEASE, and a box that ran something newer got "Refusing to downgrade Authentik ...
     this channel targets v<old>. Promote the vetted release instead of downgrading a live IdP."

Nothing that worked before is refused now: a box that is not newer than the fallback still goes on with it,
and a lookup that answers behaves as before. app.py cannot be imported in a test, so the functions are cut
out of it and run as shipped (through the harnesses of ops #198, #1334, #1322 and #1331).
"""

import pathlib
import re

import pytest

import test_authentik_remote_update_no_downgrade_ops1322 as R
import test_authentik_update_real_version_ops1331 as L
import test_cloudtak_deploy_keeps_secrets_ops198 as D
import test_cloudtak_garage_failure_ops1334 as T

REPO = pathlib.Path(__file__).resolve().parent.parent
PIN = '13.127.0'
LOOKUP_FAILED = 'Could not look up the latest CloudTAK release'


def _target_stub(answer):
    """The real `_get_cloudtak_target_release_tag`: the lookup's answer, or the pin when asked to fall back.
    `answer` None = GitHub could not be asked."""
    def stub(use_cache=True, allow_fallback=True):
        if answer:
            return answer
        return ('v' + PIN) if allow_fallback else None
    return stub


# ── 1. CloudTAK Deploy, local ─────────────────────────────────────────────────

def _local_deploy(tmp_path, monkeypatch, answer, running):
    monkeypatch.setenv('HOME', str(tmp_path))
    (tmp_path / 'CloudTAK').mkdir()
    sub = T._Sub()
    ns, status = D._ns(dict(D.LOCAL), subprocess=sub,
                       CLOUDTAK_VETTED_RELEASE=PIN,
                       _get_cloudtak_target_release_tag=_target_stub(answer),
                       _cloudtak_running_version=lambda *a, **k: running,
                       _cloudtak_version_is_newer=T._load()['_cloudtak_version_is_newer'],
                       _docker_probe=lambda: (0, 'Docker version 27'),
                       _ensure_docker_log_limits=lambda plog: None)
    try:
        ns['run_cloudtak_deploy']()
    except Exception as e:                       # past the guard the fake box runs out of stubs: fine
        ns['cloudtak_deploy_log'].append('STOPPED: %r' % (e,))
    return '\n'.join(ns['cloudtak_deploy_log']), status, sub


def test_local_deploy_says_the_lookup_failed_over_a_newer_box(tmp_path, monkeypatch):
    text, status, sub = _local_deploy(tmp_path, monkeypatch, answer=None, running='14.0.0')
    assert LOOKUP_FAILED in text and 'GitHub did not answer or refused the request' in text
    assert 'Nothing was changed and CloudTAK is still running as before' in text
    assert 'try again in a few minutes' in text
    assert 'is newer than the version we test' not in text, text      # the wrong claim
    assert status['running'] is False and status['error'] is True     # a failure, as in Update
    assert not any('git' in c and ('checkout' in c or 'clone' in c) for c in sub.cmds)


def test_local_deploy_with_an_answer_keeps_the_newer_than_we_test_message(tmp_path, monkeypatch):
    text, status, sub = _local_deploy(tmp_path, monkeypatch, answer='v13.127.0', running='14.0.0')
    assert 'CloudTAK 14.0.0 is newer than the version we test (v13.127.0). Nothing to do.' in text
    assert LOOKUP_FAILED not in text
    assert status['running'] is False and status['error'] is False
    assert not any('git' in c and ('checkout' in c or 'clone' in c) for c in sub.cmds)


@pytest.mark.parametrize('running', ['', '13.100.0', '13.127.0'])
def test_local_deploy_with_the_lookup_down_still_uses_the_pin_when_the_box_is_not_newer(tmp_path, monkeypatch, running):
    # an offline first Deploy and an older box go on with the pin, as before: nothing that worked is refused
    text, status, sub = _local_deploy(tmp_path, monkeypatch, answer=None, running=running)
    assert LOOKUP_FAILED not in text and 'is newer than the version we test' not in text, text
    assert 'updating in place to v' + PIN in text, text          # the pin is the target, as before


def test_local_deploy_a_box_with_the_old_minio_folder_is_not_called_a_failed_lookup(tmp_path, monkeypatch):
    # the 13.x stop for an old MinIO folder is looked up on its own; its tag is not the pin
    monkeypatch.setenv('HOME', str(tmp_path))
    (tmp_path / 'CloudTAK' / '.docker-store').mkdir(parents=True)
    sub = T._Sub()
    ns, status = D._ns(dict(D.LOCAL), subprocess=sub,
                       CLOUDTAK_VETTED_RELEASE=PIN,
                       _get_cloudtak_target_release_tag=_target_stub(None),
                       _cloudtak_tag_for_minio_store=lambda tag, store_present: ('v13.130.0', True),
                       _cloudtak_running_version=lambda *a, **k: '13.131.0',
                       _cloudtak_version_is_newer=T._load()['_cloudtak_version_is_newer'],
                       _docker_probe=lambda: (0, 'Docker version 27'),
                       _ensure_docker_log_limits=lambda plog: None)
    try:
        ns['run_cloudtak_deploy']()
    except Exception:
        pass
    text = '\n'.join(ns['cloudtak_deploy_log'])
    assert LOOKUP_FAILED not in text
    assert 'CloudTAK 13.131.0 is newer than the version we test (v13.130.0). Nothing to do.' in text


# ── 2. CloudTAK Deploy, remote host ───────────────────────────────────────────

def _remote_deploy(answer, running):
    sent = []

    def _ssh_probe(cfg, cmd, timeout=15):
        sent.append(cmd)
        if cmd.startswith('cat ~/CloudTAK/.env'):
            return True, D.EXISTING_ENV
        if cmd == 'echo REMOTE_OK':
            return True, 'REMOTE_OK'
        if 'test -d ~/CloudTAK/.docker-store' in cmd:
            return False, ''
        return True, ''

    class _Stop(Exception):
        pass

    def _stop(*a, **k):
        raise _Stop()

    ns, status = D._ns(
        dict(D.REMOTE),
        CLOUDTAK_VETTED_RELEASE=PIN,
        _get_cloudtak_target_release_tag=_target_stub(answer),
        _cloudtak_running_version=lambda *a, **k: running,
        _cloudtak_version_is_newer=T._load()['_cloudtak_version_is_newer'],
        _ssh_probe=_ssh_probe, _scp_to_host=lambda cfg, local, remote: (True, ''),
        _ensure_docker_log_limits_remote=lambda cfg, log_fn=None: None,
        _cloudtak_remote_media_bufs=lambda cfg, plog: None,
        _remote_ensure_git=lambda cfg, plog=None: (True, ''),
        _cloudtak_remote_reclone_sh=lambda tag, src=None: 'RECLONE',
        _cloudtak_remote_store_endpoint=lambda cfg: 'http://store:3900',
        _cloudtak_build_override_yml=lambda s: 'services: {}\n',
        _cloudtak_remote_custom_compose_sh=_stop)
    try:
        ns['run_cloudtak_deploy']()
    except _Stop:
        pass
    return '\n'.join(ns['cloudtak_deploy_log']), status, sent


def test_remote_deploy_says_the_lookup_failed_over_a_newer_host():
    text, status, sent = _remote_deploy(answer=None, running='14.0.0')
    assert LOOKUP_FAILED in text and 'GitHub did not answer or refused the request' in text
    assert 'Nothing was changed and CloudTAK is still running as before' in text
    assert 'is newer than the version we test' not in text, text
    assert status['running'] is False and status['error'] is True
    assert 'RECLONE' not in sent                     # nothing was cloned or reset on the host


def test_remote_deploy_with_an_answer_keeps_the_newer_than_we_test_message():
    text, status, sent = _remote_deploy(answer='v13.127.0', running='14.0.0')
    assert 'CloudTAK 14.0.0 is newer than the version we test (v13.127.0). Nothing to do.' in text
    assert LOOKUP_FAILED not in text and status['error'] is False


def test_remote_deploy_with_the_lookup_down_still_uses_the_pin_when_the_host_is_not_newer():
    text, status, sent = _remote_deploy(answer=None, running='13.100.0')
    assert LOOKUP_FAILED not in text and 'is newer than the version we test' not in text, text
    assert 'Target: stable release v' + PIN in text


# ── 3. Authentik Update, dev channel ──────────────────────────────────────────

DEV_NEWER = '2026.11.1'          # a dev box that runs something newer than the fallback (AUTHENTIK_DEV_RELEASE)
LOOKUP_WORDS = 'Could not look up the latest Authentik release'


def test_remote_dev_update_says_the_lookup_failed():
    fake = R.FakeRemote(running=DEV_NEWER, compose=DEV_NEWER)
    body, status, _ = R.run_update(fake, channel='dev', dev_latest=None)        # nothing remembered, GitHub down
    assert status == 500, body
    assert LOOKUP_WORDS in body['error'] and 'GitHub did not answer or refused the request' in body['error']
    assert 'Nothing was changed' in body['error'] and 'try again in a few minutes' in body['error'].lower()
    assert 'downgrad' not in body['error'].lower() and 'vetted' not in body['error'].lower(), body
    assert fake.mutations() == []


def test_remote_dev_update_with_a_remembered_tag_but_no_live_answer_says_the_lookup_failed():
    # `_get_authentik_latest_release_tag` returns the last good answer from disk; that is not today's answer
    fake = R.FakeRemote(running=DEV_NEWER, compose=DEV_NEWER)
    body, status, _ = R.run_update(fake, channel='dev', dev_latest='2026.8.7', live=None)
    assert status == 500 and LOOKUP_WORDS in body['error'], body
    assert fake.mutations() == []


def test_remote_dev_update_that_got_an_answer_still_refuses_as_a_downgrade():
    fake = R.FakeRemote(running=DEV_NEWER, compose=DEV_NEWER)
    body, status, _ = R.run_update(fake, channel='dev', dev_latest='2026.8.7')
    assert status == 409 and 'Refusing to downgrade Authentik' in body['error'], body
    assert LOOKUP_WORDS not in body['error'] and fake.mutations() == []


def test_remote_main_update_never_blames_a_lookup():
    # main is pinned and never asks GitHub: a newer box there is a real downgrade refusal
    fake = R.FakeRemote(running=DEV_NEWER, compose=DEV_NEWER)
    body, status, _ = R.run_update(fake, channel='main', dev_latest=None)
    assert status == 409 and 'Refusing to downgrade Authentik' in body['error'], body


def test_remote_dev_update_with_the_lookup_down_still_updates_an_older_host():
    # the fallback still moves a box that is BELOW it: nothing that worked is refused
    fake = R.FakeRemote(running='2026.8.4', compose='2026.8.4')
    body, status, _ = R.run_update(fake, channel='dev', dev_latest=None)
    assert status == 200 and body.get('success'), body
    assert fake.running == R.VETTED


def test_local_dev_update_says_the_lookup_failed(tmp_path, monkeypatch):
    box = L.Box(tmp_path, running=DEV_NEWER, real=DEV_NEWER, env=DEV_NEWER, compose=DEV_NEWER)
    body, status, _ = L.run_update(box, monkeypatch, tmp_path, channel='dev', dev_latest=None)
    assert status == 500, body
    assert LOOKUP_WORDS in body['error'] and 'GitHub did not answer or refused the request' in body['error']
    assert 'Nothing was changed' in body['error']
    assert 'downgrad' not in body['error'].lower() and 'vetted' not in body['error'].lower(), body
    assert box.mutations() == []


def test_local_dev_update_that_got_an_answer_still_refuses_as_a_downgrade(tmp_path, monkeypatch):
    box = L.Box(tmp_path, running=DEV_NEWER, real=DEV_NEWER, env=DEV_NEWER, compose=DEV_NEWER)
    body, status, _ = L.run_update(box, monkeypatch, tmp_path, channel='dev', dev_latest='2026.8.7')
    assert status == 409 and 'Refusing to downgrade Authentik' in body['error'], body
    assert LOOKUP_WORDS not in body['error'] and box.mutations() == []


def test_local_main_update_never_blames_a_lookup(tmp_path, monkeypatch):
    box = L.Box(tmp_path, running=DEV_NEWER, real=DEV_NEWER, env=DEV_NEWER, compose=DEV_NEWER)
    body, status, _ = L.run_update(box, monkeypatch, tmp_path, channel='main', dev_latest=None)
    assert status == 409 and 'Refusing to downgrade Authentik' in body['error'], body


def test_local_dev_update_with_the_lookup_down_still_updates_an_older_box(tmp_path, monkeypatch):
    box = L.Box(tmp_path, running='2026.8.4', real='2026.8.4', env='2026.8.4', compose='2026.8.4')
    body, status, _ = L.run_update(box, monkeypatch, tmp_path, channel='dev', dev_latest=None)
    assert status == 200 and body.get('success'), body


# ── 4. the checks ask live and only on the paths that need it ─────────────────

def test_the_authentik_check_asks_live_and_never_on_main():
    src = (REPO / 'app.py').read_text(encoding='utf-8')
    body = src[src.index('def authentik_control():'):]
    body = body[:body.index('\n@app.route(', 10)] if '\n@app.route(' in body[10:] else body
    m = re.search(r'def _dev_lookup_failed\(\):.*?\n\n', body, re.S)
    assert m, 'the closure is gone'
    code = m.group(0)
    assert "_gh_latest_release_tag('goauthentik/authentik', fresh=True, live_only=True)" in code
    assert "!= 'dev'" in code and 'return False' in code          # main answers before any network call
    # asked only where a refusal is about to be sent, so a normal Update pays nothing
    assert body.count('_dev_lookup_failed()') == 3                # the definition and the two refusal paths
