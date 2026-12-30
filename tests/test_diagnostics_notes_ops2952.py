# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""Help → Diagnostics: "What is happening?" and a screenshot go with the report (ops #2952).

The real route functions run behind Flask's test client, so form uploads are parsed as on a box;
only Postfix (smtplib) is replaced, and the message it would have been handed is read back.
"""
import email
import io
import pathlib
import smtplib

import pytest

import app_ns

flask = pytest.importorskip('flask')

REPO = pathlib.Path(__file__).resolve().parent.parent
SETTINGS = {'fqdn': 'box.example.test',
            'email_relay': {'relay_host': 'smtp.example.test', 'smtp_user': 'sender',
                            'smtp_password': 'Relay-Pw-9381', 'from_addr': 'tak@example.test'}}  # gitleaks:allow (made up)
REPORT = 'infra-TAK diagnostics — box.example.test\n\n===== 1. Box =====\nok\n'
NAME = 'infratak-diagnostics-box.example.test-20261229170000'
PNG = b'\x89PNG\r\n\x1a\n' + b'\x00' * 64
JPG = b'\xff\xd8\xff\xe0' + b'\x00' * 64
MB5 = 5 * 1024 * 1024
TO = 'support@example.test'
HEAD = '===== What is happening? =====\n'


@pytest.fixture
def console(tmp_path, monkeypatch):
    sent = []

    class SMTP:
        def __init__(self, *a, **k):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def sendmail(self, from_addr, to, text):
            sent.append(email.message_from_string(text))

    monkeypatch.setattr(smtplib, 'SMTP', SMTP)
    ns = app_ns.load('support_diagnostics_email', 'support_diagnostics_download',
                     load_settings=lambda: SETTINGS, _get_authentik_env_content=lambda s: '',
                     CONFIG_DIR=str(tmp_path), VERSION='9.9.9',
                     _DIAG_JOB={'running': False, 'report': REPORT,
                                'generated_at': '2026-12-29 17:00:00', 'error': None})
    web = flask.Flask('diag')
    web.add_url_rule('/email', view_func=ns['support_diagnostics_email'], methods=['POST'])
    web.add_url_rule('/download', view_func=ns['support_diagnostics_download'], methods=['GET', 'POST'])
    return web.test_client(), sent


def _send(client, notes=None, shot=None):
    data = {'to': TO}
    if notes is not None:
        data['notes'] = notes
    if shot is not None:
        data['screenshot'] = (io.BytesIO(shot[0]), shot[1])
    return client.post('/email', data=data, content_type='multipart/form-data')


def _parts(msg):
    return [(p.get_content_type(), p.get_filename(), p.get_payload(decode=True)) for p in msg.get_payload()]


def test_notes_and_screenshot_are_in_the_built_email(console):
    client, sent = console
    r = _send(client, 'The map stays blank.\r\nSince Monday.', (PNG, 'my screen.png'))
    assert r.status_code == 200, r.get_json()
    body, text_file, picture = _parts(sent[0])
    expected = HEAD + 'The map stays blank.\nSince Monday.\n\n' + REPORT
    assert body[2].decode() == expected
    assert text_file[1:] == (NAME + '.txt', expected.encode())
    assert picture == ('image/png', NAME + '-screenshot.png', PNG)


def test_the_type_comes_from_the_file_bytes_not_the_name(console):
    client, sent = console
    assert _send(client, shot=(JPG, '../../evil.png')).status_code == 200
    assert _parts(sent[0])[2] == ('image/jpeg', NAME + '-screenshot.jpg', JPG)


@pytest.mark.parametrize('kwargs', [{}, {'notes': ''}, {'notes': ' \r\n '}, {'shot': (b'', '')}])
def test_empty_or_missing_fields_send_the_report_unchanged(console, kwargs):
    client, sent = console
    assert _send(client, **kwargs).status_code == 200
    parts = _parts(sent[0])
    assert len(parts) == 2 and parts[0][2].decode() == REPORT == parts[1][2].decode()


def test_a_page_left_open_from_the_old_version_still_sends(console):
    client, sent = console
    assert client.post('/email', json={'to': TO}).status_code == 200
    assert _parts(sent[0])[0][2].decode() == REPORT


@pytest.mark.parametrize('data,name', [(b'GIF89a' + b'\x00' * 20, 'a.png'),
                                       (b'<svg onload=alert(1)>', 'a.svg'),
                                       (b'%PDF-1.7', 'a.jpg'),
                                       (b'', 'empty.png')])
def test_a_file_that_is_not_png_or_jpg_is_refused(console, data, name):
    client, sent = console
    r = _send(client, 'x', (data, name))
    assert r.status_code == 400 and r.get_json()['error'] == 'The screenshot must be a PNG or JPG file'
    assert sent == []


def test_screenshot_size_limit(console):
    client, sent = console
    assert _send(client, shot=(PNG + b'\x00' * (MB5 - len(PNG)), 'a.png')).status_code == 200
    for extra, status in ((1, 400), (1024 * 1024, 413)):
        r = _send(client, shot=(PNG + b'\x00' * (MB5 - len(PNG) + extra), 'a.png'))
        assert r.status_code == status and r.get_json()['error'] == 'The screenshot is larger than 5 MB'
    assert len(sent) == 1


def test_notes_length_limit_counts_a_new_line_once(console):
    client, sent = console
    assert _send(client, 'a\r\n' * 2500).status_code == 200
    assert _send(client, 'a' * 5001).status_code == 400
    assert client.post('/download', data={'notes': 'a' * 5001}).status_code == 400
    assert len(sent) == 1


def test_notes_are_redacted_like_the_report(console):
    client, sent = console
    notes = 'login fails with Relay-Pw-9381 and token=abcdef123456'  # gitleaks:allow (made up)
    assert _send(client, notes).status_code == 200
    for text in (_parts(sent[0])[0][2].decode(), client.post('/download', data={'notes': notes}).get_data(as_text=True)):
        assert 'Relay-Pw-9381' not in text and 'abcdef123456' not in text
        assert 'login fails with [REDACTED] and token=[REDACTED]' in text


def test_download_with_and_without_notes(console):
    client, _ = console
    with_notes = client.post('/download', data={'notes': 'Video is black.'})
    assert with_notes.get_data(as_text=True) == HEAD + 'Video is black.\n\n' + REPORT
    assert with_notes.headers['Content-Disposition'] == f'attachment; filename="{NAME}.txt"'
    assert client.post('/download', data={'notes': ''}).get_data(as_text=True) == REPORT
    assert client.get('/download').get_data(as_text=True) == REPORT


def test_the_card_has_both_fields_with_and_without_email_relay():
    app_src = (REPO / 'app.py').read_text(encoding='utf-8')
    assert "@app.route('/api/support/diagnostics/download', methods=['GET', 'POST'])" in app_src
    page = (REPO / 'templates' / 'help.html').read_text(encoding='utf-8')
    card = page[page.index('id="diag-card"'):page.index('id="diag-actions"')]
    assert 'action="/api/support/diagnostics/download"' in card
    assert 'id="diag-notes" name="notes"' in card
    assert 'id="diag-shot" accept="image/png,image/jpeg"' in card
    assert '{% if diag_email_ready %}' not in card
