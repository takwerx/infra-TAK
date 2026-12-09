#!/usr/bin/env python3
"""Nightly check (ops #1872): does each vendor still serve the signing key infra-TAK trusts?

infra-TAK checks every package-signing key it downloads against a fingerprint kept in app.py
(PGDG_APT_KEY_FPR, CADDY_APT_KEY_FPR, MONGODB_70_KEY_FPR, MONGODB_44_KEY_FPR, VENDOR_RPM_KEYS).
When a vendor rotates a key, every fresh install and module deploy that uses it stops with
"the <vendor> signing key changed". This script downloads each key the way infra-TAK does and fails
when the key's fingerprint is not in the list, so we hear about a rotation BEFORE a customer does.

Exit codes: 0 every key matches, 1 a key changed (or is not exactly one primary key), 2 a download or gpg
problem (network blip: the workflow retries once, then reports it as red too).

Usage: python3 -I tools/check_vendor_keys.py [--app app.py] [--only NAME]
Reads the fingerprints from app.py without importing it. Public repo, no secrets.
"""
import argparse
import ast
import os
import subprocess
import sys
import tempfile
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# name -> (URL infra-TAK downloads, constant in app.py holding the allowed fingerprints). The RPM keys are
# read from VENDOR_RPM_KEYS in app.py itself, so they cannot drift from what the install uses.
APT_KEYS = {
    'PostgreSQL apt (PGDG)': ('https://www.postgresql.org/media/keys/ACCC4CF8.asc', 'PGDG_APT_KEY_FPR'),
    'Caddy apt': ('https://dl.cloudsmith.io/public/caddy/stable/gpg.key', 'CADDY_APT_KEY_FPR'),
    'MongoDB 7.0 apt': ('https://pgp.mongodb.com/server-7.0.asc', 'MONGODB_70_KEY_FPR'),
    'MongoDB 4.4 apt': ('https://www.mongodb.org/static/pgp/server-4.4.asc', 'MONGODB_44_KEY_FPR'),
}
WANTED = ('PGDG_APT_KEY_FPR', 'CADDY_APT_KEY_FPR', 'MONGODB_70_KEY_FPR', 'MONGODB_44_KEY_FPR',
          'EPEL9_RPM_KEY_FPR', 'PGDG_RPM_KEY_FPR', 'PGDG_RPM_AARCH64_KEY_FPR', 'VENDOR_RPM_KEYS')


def load_constants(app_path):
    """The module-level assignments of WANTED names in app.py, evaluated alone (no import of app.py)."""
    src = open(app_path, encoding='utf-8').read()
    tree = ast.parse(src)
    ns = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) \
                and node.targets[0].id in WANTED:
            exec(ast.get_source_segment(src, node), ns)     # our own repo's constants, nothing else
    missing = [n for n in WANTED if n not in ns]
    if missing:
        raise SystemExit(f'check_vendor_keys: app.py has no {", ".join(missing)}')
    return ns


def primary_fprs(armored):
    """Fingerprints of every primary key in an armored key, as a list; None when gpg cannot read it."""
    with tempfile.TemporaryDirectory() as home:
        os.chmod(home, 0o700)
        r = subprocess.run(['gpg', '--batch', '--homedir', home, '--with-colons', '--show-keys'],
                           input=armored, capture_output=True, timeout=60)
    if r.returncode != 0:
        return None
    out, want = [], False
    for line in r.stdout.decode('utf-8', 'replace').splitlines():
        f = line.split(':')
        if f[0] == 'pub':
            want = True
        elif f[0] == 'fpr' and want and len(f) > 9:
            out.append(f[9].strip().upper())
            want = False
    return out


def fetch(url):
    req = urllib.request.Request(url, headers={'User-Agent': 'infra-tak-vendor-key-check'})
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.read(65537)


def key_table(ns):
    """[(label, url, allowed fingerprints as a list)] for every key infra-TAK checks."""
    rows = [(label, url, ns[const].split()) for label, (url, const) in APT_KEYS.items()]
    for name, (url, fpr) in ns['VENDOR_RPM_KEYS'].items():
        rows.append((f'RPM {name}', url, fpr.split()))
    return rows


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument('--app', default=os.path.join(ROOT, 'app.py'))
    ap.add_argument('--only', default='')
    a = ap.parse_args(argv)
    rows = key_table(load_constants(a.app))
    changed, broken = [], []
    for label, url, allowed in rows:
        if a.only and a.only not in label:
            continue
        try:
            data = fetch(url)
        except Exception as e:
            broken.append(label)
            print(f'ERROR   {label}: could not download {url}: {str(e)[:120]}')
            continue
        fprs = primary_fprs(data)
        if fprs is None:
            broken.append(label)
            print(f'ERROR   {label}: gpg could not read the key from {url}')
        elif len(fprs) == 1 and fprs[0] in allowed:
            print(f'ok      {label}: {fprs[0]}')
        else:
            changed.append(label)
            print(f'CHANGED {label}: the vendor now serves {", ".join(fprs) or "nothing readable"}; '
                  f'infra-TAK trusts {", ".join(allowed)}. Ship the new fingerprint in app.py '
                  f'(and broker/takwerx_broker.py for an RPM key) before customers hit it.')
    if changed:
        print(f'\n{len(changed)} vendor key(s) changed: {", ".join(changed)}')
        return 1
    if broken:
        print(f'\n{len(broken)} key(s) could not be checked: {", ".join(broken)}')
        return 2
    return 0


if __name__ == '__main__':
    sys.exit(main())
