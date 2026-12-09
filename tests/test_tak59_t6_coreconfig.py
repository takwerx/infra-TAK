# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""10.5.0 T6: what TAK Server 5.9 changes in CoreConfig.xml, against what infra-TAK writes.

1. OIDC `hostnameVerification`: the 5.9 CoreConfig.xsd defaults it to true on `<oauth>` and
   `<openIdDiscoveryConfiguration>` (5.8: false; both read from the packages, Dec 7, 2026). Our single
   sign-on block sets neither it nor `trustAllCerts`, so on 5.9 TAK checks that the Authentik name matches
   its certificate. That is safe only because the block is written ONLY for public DNS names (the names
   Caddy gets a certificate for); an IP address or a name with a odd character is refused.
2. LDAP `updateinterval`: 5.7 (source), 5.8-RELEASE105 and 5.9-RELEASE24 (read from the classes:
   AbstractAuthenticator.setUpdateIntervalSeconds, TimeUnit.SECONDS) all use SECONDS. The 5.9 guide says
   so; our healer is the same code for every release (nothing here reads the TAK version), so 5.9 boxes
   get exactly what 5.8 boxes get. The unit question itself is a separate ops issue.
"""

import importlib.util
import pathlib
import re

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')


def _sso():
    spec = importlib.util.spec_from_file_location('takserver_sso_t6', REPO / 'modules' / 'takserver_sso.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_the_sso_block_sets_no_tls_trust_attribute_so_5_9_uses_its_checking_default():
    sso = _sso()
    block = sso.build_block({'discovery': True, 'admin_group': True}, 'tak.example.org', 'login.example.org',
                            'client-id', 'client-secret')
    assert 'hostnameVerification' not in block and 'trustAllCerts' not in block
    assert 'configurationUri="https://login.example.org/application/o/' in block


@pytest.mark.parametrize('bad', ['192.0.2.10', 'localhost', 'login_example.org', 'login.example.org/x', ''])
def test_the_sso_block_is_refused_for_a_name_a_certificate_could_not_match(bad):
    sso = _sso()
    with pytest.raises(sso.SsoConfigError):
        sso.build_block({'discovery': True}, 'tak.example.org', bad, 'client-id', 'client-secret')
    with pytest.raises(sso.SsoConfigError):
        sso.build_block({'discovery': True}, bad, 'login.example.org', 'client-id', 'client-secret')


def test_the_updateinterval_healer_does_not_branch_on_the_tak_version():
    m = re.search(r'^def _heal_coreconfig_updateinterval_ms\(.*?(?=^def )', APP, re.S | re.M)
    assert m, 'the healer was renamed or removed'
    body = m.group(0)
    for name in ('_get_takserver_version_info', '_tak_artifact_version', '_tak_required_java', 'TAK_GATE_BLOCK_FROM'):
        assert name not in body, name
