"""ops #2399: turning Fun channel ON for a channel needs the channel name typed to confirm.

Fun channel drops the EX- prefix, the EXERCISE label and the typed confirmation of a run, so
one click on a real ops channel was enough to make simulated units look real. The server now
asks for `confirm_fun` (the channel name, exactly) for every channel the request ADDS to the
list. Turning a channel off, and saving a list that adds nothing, need no confirmation.
"""
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import flask  # noqa: E402
import modules.simulator as sim  # noqa: E402

REAL = 'tak_OPS-CH'
OTHER = 'tak_XMAS'


@pytest.fixture
def view(monkeypatch, tmp_path):
    """The real fun_channels_view, with settings kept in a dict and the certs dir in tmp."""
    captured = {}
    monkeypatch.setattr(sim, 'register_module', lambda desc: captured.update(desc))
    certs = tmp_path / 'certs'
    certs.mkdir()
    monkeypatch.setattr(sim, '_certs_dir', lambda: str(certs))
    audit = []
    monkeypatch.setattr(sim, '_audit', audit.append)
    store = {'simulator_fun_channels': []}
    ctx = {'load_settings': lambda: dict(store),
           'save_settings': lambda s: store.update(s)}
    sim.register(ctx)
    fn = next(r['view'] for r in captured['extra_routes'] if r['endpoint'] == 'simulator_fun_channels')
    app = flask.Flask(__name__)

    def post(body):
        with app.test_request_context('/api/simulator/fun-channels', method='POST', json=body):
            resp = fn()
        resp, code = resp if isinstance(resp, tuple) else (resp, 200)
        return code, resp.get_json()

    return post, store, certs, audit


def _engine_list(certs):
    return json.loads((certs / 'fun_channels.json').read_text())


def test_turn_on_without_typed_name_is_refused(view):
    post, store, certs, audit = view
    code, body = post({'fun': [REAL]})
    assert code == 400
    assert body['confirm_required'] == REAL
    assert store['simulator_fun_channels'] == []          # nothing saved
    assert not (certs / 'fun_channels.json').exists()     # the engine list is untouched
    assert audit == []


@pytest.mark.parametrize('typed', ['', '   ', 'OPS-CH', 'tak_ops-ch', 'tak_OPS-CH-2', 'yes', None, 5, ['tak_OPS-CH']])
def test_turn_on_with_wrong_typed_name_is_refused(view, typed):
    post, store, certs, _ = view
    code, body = post({'fun': [REAL], 'confirm_fun': typed})
    assert code == 400
    assert store['simulator_fun_channels'] == []
    assert not (certs / 'fun_channels.json').exists()


def test_turn_on_with_exact_name_works_and_reaches_the_engine_file(view):
    post, store, certs, audit = view
    code, body = post({'fun': [REAL], 'confirm_fun': REAL})
    assert code == 200 and body == {'fun': [REAL]}
    assert store['simulator_fun_channels'] == [REAL]
    assert _engine_list(certs) == [REAL]
    assert len(audit) == 1 and 'confirmed by typing' in audit[0] and REAL in audit[0]


def test_typed_name_is_trimmed(view):
    post, store, _, _ = view
    code, _ = post({'fun': [REAL], 'confirm_fun': f'  {REAL} \n'})
    assert code == 200 and store['simulator_fun_channels'] == [REAL]


def test_one_typed_name_does_not_unlock_a_second_channel(view):
    post, store, _, _ = view
    assert post({'fun': [REAL], 'confirm_fun': REAL})[0] == 200
    code, body = post({'fun': [REAL, OTHER], 'confirm_fun': REAL})   # OTHER is new, REAL is old
    assert code == 400
    assert body['confirm_required'] == OTHER
    assert store['simulator_fun_channels'] == [REAL]
    assert post({'fun': [REAL, OTHER], 'confirm_fun': OTHER})[0] == 200
    assert store['simulator_fun_channels'] == sorted([REAL, OTHER])


def test_two_new_channels_in_one_request_need_both_names(view):
    post, _, _, _ = view
    code, body = post({'fun': [REAL, OTHER], 'confirm_fun': REAL})
    assert code == 400 and body['confirm_required'] == f'{REAL}, {OTHER}'
    assert post({'fun': [REAL, OTHER], 'confirm_fun': f'{REAL}, {OTHER}'})[0] == 200


def test_turn_off_needs_no_confirmation(view):
    post, store, certs, audit = view
    store['simulator_fun_channels'] = [REAL, OTHER]
    code, body = post({'fun': [OTHER]})
    assert code == 200 and body == {'fun': [OTHER]}
    assert _engine_list(certs) == [OTHER]
    code, body = post({'fun': []})
    assert code == 200 and body == {'fun': []}
    assert _engine_list(certs) == []


def test_box_that_already_has_fun_channels_keeps_them_without_a_new_confirmation(view):
    """A box updated from 10.5.0 already holds fun channels: saving the same list adds nothing."""
    post, store, _, _ = view
    store['simulator_fun_channels'] = [REAL]
    code, body = post({'fun': [REAL]})
    assert code == 200 and body == {'fun': [REAL]}
    assert store['simulator_fun_channels'] == [REAL]


@pytest.mark.parametrize('bad', [sim.SIM_DEFAULT_CHANNEL, 'tak_ROLE_ADMIN', 'not a channel!'])
def test_existing_refusals_still_hold_even_with_a_typed_name(view, bad):
    post, store, _, _ = view
    code, _ = post({'fun': [bad], 'confirm_fun': bad})
    assert code == 400
    assert store['simulator_fun_channels'] == []


def test_page_asks_for_the_name_before_it_posts():
    """The checkbox handler prompts, sends confirm_fun, and unticks the box on cancel or mismatch."""
    html = open(os.path.join(ROOT, 'templates', 'simulator.html'), encoding='utf-8').read()
    start = html.index('function setFun(box)')
    fn = html[start:html.index('function updateExercise', start)]
    assert 'window.prompt(' in fn
    assert fn.index('window.prompt(') < fn.index("api('/api/simulator/fun-channels'")
    assert 'confirm_fun' in fn
    assert 'box.checked=false' in fn
