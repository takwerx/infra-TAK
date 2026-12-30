# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""10.5.0 T4: the Docker hardened build meets TAK Server 5.9's Temurin 25 base.

The 5.8 hardened zip pins `17-ubi10-minimal` (mutable) or an exact 17.0.x tag; the 5.9 zip pins
`25.0.5.1_2-jdk-ubi10-minimal` (read from takserver-docker-hardened-5.9-RELEASE-24.zip, Dec 7, 2026;
Docker Hub lists that exact tag for linux/amd64 and linux/arm64). Our Java-17 pin patcher must leave
a 25 base alone, still move an old 17 base, and the console's "newer Java in the image" notice must
claim nothing about a Java 25 container.
"""

import os
import pathlib
import re
import types

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')

DF = 'docker/Dockerfile.hardened-takserver'
SHIPPED_59 = ('ARG BASE_REGISTRY=docker.io\nARG BASE_DEPLOY_IMAGE=library/eclipse-temurin\n'
              'ARG BASE_DEPLOY_TAG=25.0.5.1_2-jdk-ubi10-minimal\n\nFROM ${BASE_REGISTRY}/${BASE_DEPLOY_IMAGE}'
              ':${BASE_DEPLOY_TAG} AS deploy_container\nUSER root\n')
SHIPPED_58_OLD = SHIPPED_59.replace('25.0.5.1_2', '17.0.19_10')


def _grab(name):
    m = re.search(r'^def %s\(.*?(?=^\S)' % re.escape(name), APP, re.S | re.M)
    assert m, name + ' is not defined in app.py'
    return m.group(0)


def _const(name):
    m = re.search(r'^%s = .*?(?=^\S)' % name, APP, re.S | re.M)
    assert m, name + ' is not defined in app.py'
    return m.group(0)


def _ns():
    ns = {'os': os, 're': re, 'print': lambda *a, **k: None}
    for c in ('_TEMURIN17_FIXED_TAG', '_TEMURIN_JDK_TAG_RE', '_TEMURIN_PIN_LINE_RE', '_JAVA_RUNTIME_RE', '_TEMURIN25_FIXED_TAG'):
        exec(compile(_const(c), 'app.py', 'exec'), ns)
    for f in ('_temurin_tag_key', '_temurin17_fixed_tag', '_patch_tak_hardened_java_pin',
              '_temurin_runtime_build', '_temurin_tag_build', '_temurin_fixed_tag'):
        exec(compile(_grab(f), 'app.py', 'exec'), ns)
    return ns


def _patch(tmp_path, text):
    (tmp_path / 'docker').mkdir(exist_ok=True)
    (tmp_path / DF).write_text(text)
    changed = _ns()['_patch_tak_hardened_java_pin'](str(tmp_path), DF)
    return changed, (tmp_path / DF).read_text()


def test_the_59_temurin_25_pin_is_built_as_shipped(tmp_path):
    changed, after = _patch(tmp_path, SHIPPED_59)
    assert changed is False and after == SHIPPED_59


def test_an_old_temurin_17_pin_still_moves_up(tmp_path):
    changed, after = _patch(tmp_path, SHIPPED_58_OLD)
    assert changed is True
    assert 'ARG BASE_DEPLOY_TAG=17.0.21.1_2-jdk-ubi10-minimal' in after and '25.' not in after


def test_a_future_temurin_25_or_26_is_never_rewritten_down_to_17(tmp_path):
    for tag in ('25.0.9_1-jdk-ubi10-minimal', '26.0.1_4-jdk-ubi10-minimal', '25-ubi10-minimal'):
        text = SHIPPED_59.replace('25.0.5.1_2-jdk-ubi10-minimal', tag)
        assert _patch(tmp_path, text) == (False, text), tag


def _facts(java_version_text, running=True):
    ns = _ns()
    ns.update({
        'TAK_CONTAINER': 'takserver',
        '_tak_is_container': lambda: True,
        '_tak_container_running': lambda n: running,
        '_sudo_wrap': lambda c: list(c),
        'subprocess': types.SimpleNamespace(
            run=lambda argv, **kw: types.SimpleNamespace(returncode=0, stdout='', stderr=java_version_text)),
    })
    exec(compile(_grab('_tak_container_java_facts'), 'app.py', 'exec'), ns)
    return ns['_tak_container_java_facts']()


def test_a_java_25_container_is_never_called_stale_or_older_than_the_17_pin():
    # TAK Server 5.9's image runs Temurin 25. Since ops #2981 a 25 is compared with the 25 pin
    # (the first fixed build, 25.0.5.1), never with the 17 pin: a fixed 25 is not stale, and the
    # update email never offers a Java 17 build for it.
    f = _facts('openjdk version "25.0.5.1" 2026-10-21\nOpenJDK Runtime Environment Temurin-25.0.5.1+2 (build 25.0.5.1+2)\n')
    assert f['stale'] is False and f['sig'] == '' and f['readable'] is True


def test_an_old_java_17_container_is_still_called_stale():
    f = _facts('openjdk version "17.0.19" 2026-04-21\nOpenJDK Runtime Environment Temurin-17.0.19+10 (build 17.0.19+10)\n')
    assert f['applicable'] is True and f['stale'] is True and f['newest'] == '17.0.21.1+2'
