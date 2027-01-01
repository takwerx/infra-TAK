# SPDX-License-Identifier: AGPL-3.0-or-later
"""ops #1103 (STIG postfix_prevent_unrestricted_relay): the Email Relay block of main.cf says
`smtpd_client_restrictions = permit_mynetworks,reject`, so only this box and its Docker networks
may hand mail to Postfix. An operator's own client rule stays. An old block gets the line once."""
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
from modules import emailrelay as er  # noqa: E402

LINE = 'smtpd_client_restrictions = permit_mynetworks,reject'
STOCK = ('smtpd_banner = $myhostname ESMTP $mail_name (Ubuntu)\nbiff = no\n'
         'myhostname = tak.example.org\nrelayhost =\ninet_interfaces = all\n')


def test_a_new_block_carries_the_client_rule():
    block = er.render_main_cf_block('smtp.example.org', '587', harden=er.harden_lines(STOCK))
    assert LINE + '\n' in block
    assert block.count('smtpd_client_restrictions') == 1


def test_the_rule_is_added_when_main_cf_has_none():
    assert LINE in er.harden_lines(STOCK)
    assert LINE in er.harden_lines('')
    assert LINE in er.harden_lines('#smtpd_client_restrictions = reject\n')   # a comment is not a setting


def test_an_operator_client_rule_is_left_alone():
    cf = 'smtpd_client_restrictions = permit_sasl_authenticated,reject\n'
    assert LINE not in er.harden_lines(cf)
    assert LINE not in er.harden_lines('  smtpd_client_restrictions=reject_unknown_client_hostname\n')


def test_a_block_from_before_gets_the_rule_once_and_a_redeploy_removes_it():
    old = STOCK + er.render_main_cf_block('smtp.example.org', '587', harden=['disable_vrfy_command = yes'])
    assert LINE not in old
    new, changed = er.with_harden_lines(old)
    assert changed and new.count(LINE) == 1
    again, changed2 = er.with_harden_lines(new)
    assert not changed2 and again == new
    stripped = er.strip_main_cf_block(new)
    assert 'smtpd_client_restrictions' not in stripped and 'TAKWERX' not in stripped


def test_an_operator_rule_with_another_value_under_our_block_is_not_stripped():
    cf = STOCK + er.render_main_cf_block('smtp.example.org', '587').rstrip('\n') + \
        '\nsmtpd_client_restrictions = permit_sasl_authenticated,reject\n'
    assert 'smtpd_client_restrictions = permit_sasl_authenticated,reject' in er.strip_main_cf_block(cf)
    new, _ = er.with_harden_lines(cf)
    assert LINE not in new
