# TAKWERX Console - Module Package
"""infra-TAK module registry — SOLID Wave 3 (v10.1.22).

One descriptor per module, one generic deploy-job runner, one generic route
registrar. Module files live one-per-file in this package and receive every
app.py seam through a plain `ctx` dict — they import NOTHING from app.py
(the Dependency Rule boundary; see /pre-merge-check §3).

Deliberately plain dicts + functions: no class hierarchies, no DI framework.
Third-party imports (flask, werkzeug) are lazy so `import modules` stays clean
on a bare interpreter (smoke.py / acceptance checks run without the venv).
"""
import os
import threading
from datetime import datetime

# key -> descriptor dict (see _validate_descriptor for the contract)
MODULES = {}

# per-module job slots — deliberately NOT the cloudtak-plugin single global slot
_JOBS = {}
_LOCKS = {}

_CTX = None

# Modules that are merged but not finished: they stay hidden in every release until every
# phase is done and the whole module has its own T&E (AJ, Thu Dec 10, 2026, ops #1421:
# "we are not releasing wazuh until it complete"). Keyed by module FILE name. A hidden module
# is imported but never registered: no page, no menu entry, no deploy or other route, no
# card on the home page, no entry in the update-pending table, no uninstall step.
# A developer turns one on with the file .config/unreleased_modules (one name per line, "#"
# comments) or the env var INFRATAK_UNRELEASED_MODULES (comma list). Default: all hidden.
UNRELEASED = ('wazuh', 'wazuh_server')
UNRELEASED_FILE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                               '.config', 'unreleased_modules')


def unreleased_enabled(name, path=None, environ=None):
    """True only when `name` is released, or a developer switched it on. Any problem reading
    the switch means hidden (fail closed)."""
    if name not in UNRELEASED:
        return True
    env = os.environ if environ is None else environ
    try:
        if name in [x.strip() for x in str(env.get('INFRATAK_UNRELEASED_MODULES', '')).split(',')]:
            return True
        with open(path or UNRELEASED_FILE, encoding='utf-8') as fh:
            for line in fh:
                if line.split('#', 1)[0].strip() == name:
                    return True
    except (OSError, ValueError):
        pass
    return False


_REQUIRED_FIELDS = ('key', 'name', 'description', 'icon', 'route', 'template',
                    'priority', 'detect', 'deploy', 'uninstall', 'control_map')
_CALLABLE_FIELDS = ('detect', 'deploy', 'uninstall')


def get_ctx():
    """The ctx dict handed to load_all() by app.py (None before load_all runs)."""
    return _CTX


def _validate_descriptor(desc):
    """Fail fast at import with a clear message — a bad descriptor must never
    half-register (smoke.py py_compiles modules/*.py before any box pull)."""
    if not isinstance(desc, dict):
        raise ValueError('module descriptor must be a dict')
    key = desc.get('key')
    missing = [f for f in _REQUIRED_FIELDS if f not in desc]
    if missing:
        raise ValueError(f"module descriptor {key!r}: missing required fields {missing}")
    if not isinstance(key, str) or not key or not all(c.isalnum() or c in '-_' for c in key):
        raise ValueError(f"module descriptor: bad key {key!r} (want [a-z0-9_-]+)")
    for f in _CALLABLE_FIELDS:
        if not callable(desc[f]):
            raise ValueError(f"module descriptor {key!r}: {f} must be callable")
    if not isinstance(desc['control_map'], dict):
        raise ValueError(f"module descriptor {key!r}: control_map must be a dict verb -> argv")
    for verb, argv in desc['control_map'].items():
        # v10.1.24: values may be a static argv list OR a callable (ctx) -> argv,
        # resolved per request — for modules whose commands depend on runtime
        # state (e.g. TVR's compose dir: ~ on fresh installs, /root on flipped boxes).
        if not (callable(argv) or isinstance(argv, (list, tuple))):
            raise ValueError(f"module descriptor {key!r}: control_map[{verb!r}] must be an argv list or a callable (ctx) -> argv")
    if not isinstance(desc['priority'], int):
        raise ValueError(f"module descriptor {key!r}: priority must be an int")
    for f in ('conflicts', 'requires_modules', 'ports', 'service_units', 'settings_keys',
              'deploy_aliases', 'extra_routes'):
        if f in desc and not isinstance(desc[f], list):
            raise ValueError(f"module descriptor {key!r}: {f} must be a list")
    if 'deploy_validate' in desc and not callable(desc['deploy_validate']):
        raise ValueError(f"module descriptor {key!r}: deploy_validate must be callable")
    if key in MODULES:
        raise ValueError(f"module descriptor {key!r}: already registered")


def register_module(desc):
    """Register a module descriptor (called from each module file's register(ctx))."""
    _validate_descriptor(desc)
    MODULES[desc['key']] = desc
    _job(desc['key'])  # allocate the job slot + lock up front
    return desc


# ── Generic deploy-job runner ─────────────────────────────────────────────────

def _job(key):
    job = _JOBS.get(key)
    if job is None:
        job = {'running': False, 'complete': False, 'error': False,
               'log': [], 'action': None}
        _JOBS[key] = job
        _LOCKS[key] = threading.Lock()
    return job


def job_state(key):
    """Live job dict for a module — read-only by convention outside the runner."""
    return _job(key)


def running_jobs():
    """Keys of modules whose job is in flight. app.py's module-status cache treats a
    job starting or finishing as a state change (v10.2.2 W2)."""
    return [k for k, j in list(_JOBS.items()) if j.get('running')]


def job_log(key, msg):
    """The ONE plog: timestamped append to the module's job log (+ journal)."""
    entry = f"[{datetime.now().strftime('%H:%M:%S')}] {msg}"
    _job(key)['log'].append(entry)
    print(f"[{key}] {msg}", flush=True)
    return entry


def job_start(key, action, target, args=()):
    """Start `target(*args)` as the module's background job. Returns False when a
    job is already running (the 409-equivalent guard). The target owns its own
    complete/error updates via the job dict; this wrapper is the safety net."""
    job = _job(key)
    with _LOCKS[key]:
        if job['running']:
            return False
        job['log'].clear()
        job.update({'running': True, 'complete': False, 'error': False,
                    'action': action})

    def _runner():
        try:
            target(*args)
            if job['running']:
                # target returned cleanly without closing out — count it a success
                job.update({'complete': True, 'error': False})
        except Exception as e:
            job_log(key, f"✗ {action} failed: {str(e)[:300]}")
            job.update({'complete': False, 'error': True})
        finally:
            job['running'] = False

    threading.Thread(target=_runner, daemon=True,
                     name=f'module-{key}-{action}').start()
    return True


# ── Auth preamble (the 12-copy pattern, one copy) ─────────────────────────────

def _check_admin_password(ctx, data):
    """Admin-password gate for destructive actions. ALWAYS enforced by the
    generic uninstall view — there is deliberately no opt-out descriptor field.
    (Allowlisted by name in smoke.py AUTH_FUNCS.)

    GH #137: checks through app.py's fail-closed verify_password seam — the raw
    werkzeug call raised (scrypt hash, OpenSSL without scrypt) and 500'd the route.
    Any error here is a deny, and an uncheckable stored hash says so instead of
    "Invalid admin password"."""
    password = (data or {}).get('password', '')
    auth = ctx['load_auth']()
    pwhash = auth.get('password_hash')
    check = ctx.get('verify_password')
    if check is None:
        from werkzeug.security import check_password_hash as check
    try:
        ok = bool(pwhash) and bool(check(pwhash, password))
    except Exception:
        ok = False
    if not ok:
        unusable = ctx.get('stored_hash_unusable')
        return (unusable(pwhash) if unusable and pwhash else None) or 'Invalid admin password'
    return None


# ── Dependency edge (v10.1.63 W2) ─────────────────────────────────────────────

def _missing_requirement(desc, ctx):
    """Display name of the first module this one requires that is not deployed, else None.

    The marketplace greys the card and says the same thing (marketplace_page), but a greyed
    card is presentation: the tile is reachable by direct URL and the deploy route by curl,
    so the route refuses independently. Deploy ONLY — a box that already has this module and
    then removes the dependency must still be able to see, stop and uninstall it.

    Fails OPEN on a detection error: this is a dependency hint, not an authorization gate,
    and a transient probe failure must never brick a deploy."""
    reqs = desc.get('requires_modules') or []
    if not reqs:
        return None
    try:
        all_mods = ctx['detect_modules'](fresh=True) or {}
    except Exception as e:
        print(f"[{desc.get('key')}] requires-check skipped: {str(e)[:200]}", flush=True)
        return None
    for req_key in reqs:
        req = all_mods.get(req_key) or {}
        if not req.get('installed'):
            return req.get('name') or req_key
    return None


def _active_conflict(desc, ctx):
    """Display name of the first INSTALLED module this one conflicts with, else None.

    Same shape and same reasoning as _missing_requirement: the marketplace greys the card
    (marketplace_page) and the module page carries its own banner, but both are
    presentation — the tile is reachable by direct URL and the deploy route by curl, so
    the route refuses independently.

    This edge is not cosmetic. TVR and MediaMTX both default to the `stream` subdomain
    (SERVICE_DOMAIN_DEFAULTS), so a box with both installed makes generate_caddyfile emit
    two identical site blocks and Caddy rejects the WHOLE file — every vhost on the box
    goes down, not just streaming. MediaMTX is not a registry module and carries the
    symmetric guard on its own route (mediamtx_deploy_api in app.py).

    Deploy ONLY — a box that somehow has both must still be able to see, stop and
    uninstall either one. Fails OPEN on a detection error: this is a collision hint, not
    an authorization gate, and a transient probe failure must never brick a deploy."""
    conflicts = desc.get('conflicts') or []
    if not conflicts:
        return None
    try:
        all_mods = ctx['detect_modules'](fresh=True) or {}
    except Exception as e:
        print(f"[{desc.get('key')}] conflict-check skipped: {str(e)[:200]}", flush=True)
        return None
    for conflict_key in conflicts:
        mod = all_mods.get(conflict_key) or {}
        if mod.get('installed'):
            return mod.get('name') or conflict_key
    return None


# ── Generic route registrar ───────────────────────────────────────────────────

def _make_views(desc, ctx):
    """View functions for one module's generic route family. URL contract is
    frozen at the module's pre-registry endpoints; response shapes match the
    migrated handlers verbatim (PLAN v10.1.22 §4-W4)."""
    from flask import request, jsonify
    import subprocess
    key = desc['key']

    def deploy_view():
        job = _job(key)
        if job['running']:
            return jsonify({'success': False, 'error': 'Deployment already in progress'})
        missing = _missing_requirement(desc, ctx)
        if missing:
            return jsonify({'success': False,
                            'error': f'Requires {missing} — deploy {missing} first, then return here.'}), 409
        clash = _active_conflict(desc, ctx)
        if clash:
            return jsonify({'success': False,
                            'error': f'Conflicts with {clash}, which is already installed — '
                                     f'uninstall {clash} first, then return here.'}), 409
        data = request.get_json(silent=True) or {}
        validate = desc.get('deploy_validate')
        params = data
        if validate:
            params, err = validate(data)
            if err:
                return jsonify({'success': False, 'error': err})
        if not job_start(key, 'deploy', desc['deploy'], (ctx, job, params)):
            return jsonify({'success': False, 'error': 'Deployment already in progress'})
        return jsonify({'success': True})

    def log_view():
        job = _job(key)
        return jsonify({'running': job['running'], 'complete': job['complete'],
                        'error': job['error'], 'entries': list(job['log'])})

    def control_view():
        data = request.get_json(silent=True) or {}
        verb = data.get('action', '')
        argv = desc['control_map'].get(verb)
        if argv is None:
            # canonical contract: unknown verb is a client error, not a 200-false
            return jsonify({'success': False, 'error': 'Unknown action'}), 400
        if callable(argv):
            argv = argv(ctx)  # runtime argv (v10.1.24 — see _validate_descriptor)
        r = subprocess.run(ctx['_sudo_wrap'](list(argv)), stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, text=True, timeout=90)
        return jsonify({'success': r.returncode == 0, 'output': (r.stdout or '').strip()})

    def uninstall_view():
        data = request.get_json(silent=True) or {}
        err = _check_admin_password(ctx, data)
        if err:
            return jsonify({'error': err}), 403
        job = _job(key)
        if job['running']:
            return jsonify({'success': False, 'error': 'A deployment is in progress'}), 409
        # GH #137 follow-up: an exception here used to escape to Flask's HTML 500
        # page, and every module page does `await r.json()` on this response — so
        # the operator saw "SyntaxError: JSON.parse: unexpected character" instead
        # of what actually failed. The traceback goes to the journal; the page gets
        # the exception itself, in the same shape a failed uninstall already uses.
        try:
            result = desc['uninstall'](ctx, job, data)
        except Exception as e:
            import traceback
            print(f"[{key}] uninstall crashed:\n{traceback.format_exc()}", flush=True)
            result = {'success': False,
                      'error': f'Uninstall stopped on an unexpected error: '
                               f'{type(e).__name__}: {str(e)[:300]}. The full traceback is '
                               f'in the console log (journalctl -u takwerx-console).'}
        job['log'].clear()
        job.update({'running': False, 'complete': False, 'error': False, 'action': None})
        return jsonify(result)

    return {'deploy': deploy_view, 'log': log_view,
            'control': control_view, 'uninstall': uninstall_view}


def init_registry(app, ctx, login_required):
    """Register every module's generic route family on the Flask app. Every view
    — generic and extra — is wrapped in the SAME login_required decorator app.py
    uses for its own routes (auth parity is a v10.1.22 acceptance check)."""
    global _CTX
    _CTX = ctx
    for key in sorted(MODULES):
        desc = MODULES[key]
        base = desc.get('api_base') or f'/api/{key}'
        views = _make_views(desc, ctx)
        app.add_url_rule(f'{base}/deploy', endpoint=f'registry_{key}_deploy',
                         view_func=login_required(views['deploy']), methods=['POST'])
        for i, alias in enumerate(desc.get('deploy_aliases') or []):
            # e.g. emailrelay /swap — a second URL onto the SAME deploy view
            app.add_url_rule(alias, endpoint=f'registry_{key}_deploy_alias{i}',
                             view_func=login_required(views['deploy']), methods=['POST'])
        app.add_url_rule(f'{base}/log', endpoint=f'registry_{key}_log',
                         view_func=login_required(views['log']), methods=['GET'])
        app.add_url_rule(f'{base}/control', endpoint=f'registry_{key}_control',
                         view_func=login_required(views['control']), methods=['POST'])
        app.add_url_rule(f'{base}/uninstall', endpoint=f'registry_{key}_uninstall',
                         view_func=login_required(views['uninstall']), methods=['POST'])
        for r in desc.get('extra_routes') or []:
            # bespoke stays bespoke, visible, and enumerable
            app.add_url_rule(r['url'], endpoint=r.get('endpoint') or f"registry_{key}_{r['url'].rsplit('/', 1)[-1]}",
                             view_func=login_required(r['view']), methods=r.get('methods') or ['GET'])


def uninstall_module(key, log_fn=None, params=None):
    """Already-authorized internal uninstall path — used by run_full_uninstall()
    so the registry copy is the ONLY copy (first drift-kill, PLAN §4-W4)."""
    desc = MODULES[key]
    job = _job(key)
    result = desc['uninstall'](_CTX, job, params or {})
    job['log'].clear()
    job.update({'running': False, 'complete': False, 'error': False, 'action': None})
    if log_fn:
        for step in (result or {}).get('steps', []):
            log_fn(f"  {step}")
    return result


def load_all(ctx):
    """Import every module file in this package (deterministic, sorted) and call
    its register(ctx). Called once from the bottom of app.py."""
    global _CTX
    _CTX = ctx
    import importlib
    import pkgutil
    loaded = []
    for _finder, name, _ispkg in sorted(pkgutil.iter_modules(__path__), key=lambda t: t[1]):
        mod = importlib.import_module(f'{__name__}.{name}')
        if hasattr(mod, 'register'):
            if not unreleased_enabled(name):
                continue
            mod.register(ctx)
            loaded.append(name)
    return loaded
