# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Michael Leckliter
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
"""TAK UAS Log: the names one deployment uses, and the rules for making one.

Pure on purpose: no disk, container or network, so every name is decided in one
place (`derive`) and is testable without a box. A box holds one main instance,
one per agency, or both.
"""
import re

INSTANCES_KEY = 'uaslog_instances'

MAIN_ID = 'main'
BASE_PORT = 8790
SLUG_MAX = 32
AGENCY_NAME_MAX = 60

# Lowercase letters only: the slug is a DNS label, a Compose project, a container
# name and an Authentik slug at once, and a hyphen would make `uaslog-a-b` ambiguous.
_SLUG_RE = re.compile(r'[a-z]{1,%d}' % SLUG_MAX)
RESERVED_SLUGS = frozenset({MAIN_ID, 'all', 'admin', 'api', 'www', 'uaslog', 'default'})

_HOST_LABEL = r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
_HOST_RE = re.compile(r'%s(?:\.%s)+' % (_HOST_LABEL, _HOST_LABEL))


def instance_id(inst):
    return (inst or {}).get('slug') or MAIN_ID


def by_id(instances, iid):
    return next((i for i in instances or () if instance_id(i) == iid), None)


def make(slug, port, agency_name=''):
    return {'slug': slug or None, 'port': int(port), 'agency_name': agency_name or '',
            'ready': False}


def derive(inst):
    """Every name this instance uses."""
    slug = (inst or {}).get('slug') or None
    iid = slug or MAIN_ID
    project = 'uaslog-' + iid
    return {
        'id': iid,
        'slug': slug,
        'label': 'TAK UAS Log' + (' (%s)' % ((inst or {}).get('agency_name') or slug) if slug else ''),
        'project': project,
        'container': project,
        # An adopted deployment keeps the volume and the Authentik application it had.
        'volume': (inst or {}).get('volume') or project + '-data',
        'app_slug': (inst or {}).get('ak_slug') or ('tak-uas-log' + ('-' + slug if slug else '')),
        'app_name': 'TAK UAS Log' + (' (%s)' % slug if slug else ''),
        'provider': 'TAK UAS Log Proxy' + (' (%s)' % slug if slug else ''),
        'group': group_name(slug),
        'result_key': 'uaslog' + ('-' + slug if slug else ''),
    }


def group_name(slug):
    """The Authentik group whose members may open this instance.

    Built from the slug and not from the agency's display name: that name can be edited,
    and a renamed agency must not silently point at a group nobody is in."""
    return 'Drone Log' + (' - ' + slug.capitalize() if slug else '')


def instance_host(main_host, slug):
    """`uaslog.example.com` + `corona` -> `uaslog.corona.example.com`."""
    if not main_host or not slug:
        return main_host
    head, dot, rest = main_host.partition('.')
    return '%s.%s%s%s' % (head, slug, dot, rest)


def validate_slug(raw):
    """`(slug, error)`. Case is forced; anything else is refused."""
    slug = str(raw or '').strip().lower()
    if not slug:
        return None, 'Enter a short agency name for the address.'
    if len(slug) > SLUG_MAX:
        return None, 'Keep the short agency name to %d letters or fewer.' % SLUG_MAX
    if not _SLUG_RE.fullmatch(slug):
        return None, 'The short agency name may hold letters only: no spaces, digits or symbols.'
    if slug in RESERVED_SLUGS:
        return None, '"%s" is reserved. Pick another short agency name.' % slug
    return slug, None


def validate_agency_name(raw):
    """`(name, error)`. Free text, shown on the console only."""
    name = str(raw or '').strip()
    if any(ord(c) < 32 or ord(c) == 127 for c in name):
        return None, 'An agency name cannot contain line breaks or control characters.'
    if len(name) > AGENCY_NAME_MAX:
        return None, 'Keep the agency name to %d characters or fewer.' % AGENCY_NAME_MAX
    return name, None


def validate_host(raw):
    """`(host, error)` for a full public host name."""
    host = str(raw or '').strip().lower()
    if len(host) > 253 or not _HOST_RE.fullmatch(host):
        return None, 'Enter the full address, such as uaslog.example.com, without https://.'
    return host, None
