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
# infra-TAK module — ATLAS MDM
"""ATLAS: Android device management for ATAK tablets.

A Device Owner MDM. The console is an ordinary admin web UI; the interesting
half is the **device channel**, where enrolled tablets authenticate with client
certificates issued by ATLAS's own CA and receive a desired state to converge
on.

Three things about that shape the whole module:

* **The device channel is mutual TLS and it is not optional.** Caddy terminates
  it on its own port, verifies the client certificate against the device CA this
  deployment generated, and forwards it. Devices cannot do an interactive login,
  so Authentik is not in that path — the same split EUD Remote Assist uses.
* **The console is admin tooling**, so it sits behind Authentik on
  `atlas.<fqdn>` like every other admin surface, and is never published directly.
* **The agent package is fetched by a tablet in out-of-box setup**, before it
  has been told anything. It reaches Caddy on the well-known port, and its
  integrity comes from a signature checksum carried in the provisioning QR.

⚠️ **ATLAS never speaks ACME.** Caddy is the single ACME client on the box and
holds the certificate for `atlas.<fqdn>`; two clients contending for :80 does not
resolve in a config file, it means one of them quietly stops renewing.
"""
import json
import os
import stat
from glob import glob as _glob
# ⚠️ These are paths on the *managed box*, which is always Linux. Building
# them with `os.path.join` uses the separator of whichever machine this code
# runs on, which is invisible only because production happens to match.
import posixpath
import re
import secrets
import shutil
import subprocess
import tempfile
import threading
# ⚠️ Module level. `ensure_authentik_app` sleeps between attempts while it
# waits for Authentik's authorization flow; in app.py that name came from a
# module-level import, and moving the function here left it unbound. It only
# fires when the flow is not ready on the first try — a fresh box — so it
# would have waited for the worst possible moment to surface.
import time

from . import register_module, job_log, job_state, get_ctx
# ⚠️ The sizing modes live in the instance model, not here. Two copies of
# 'fixed'/'dynamic' would drift, and the one that drifted would be the one
# deciding whether an image reserves its blocks.
from . import atlas_access
from . import atlas_backup
from . import atlas_instances
from . import atlas_renewal
from . import atlas_roster
from . import atlas_remote_assist
from . import atlas_signed_identity
from . import atlas_tak_cas
from .atlas_instances import MODE_DYNAMIC, MODE_FIXED

KEY = 'atlas'

# Source, pinned. Rule 8: a tag *and* the commit it resolved to, verified after
# fetch — a moving branch is not a pin, and a tag can be moved by whoever owns
# the repo.
# The repository is public, so there is no credential in this file and none
# needed on the box.
ATLAS_REPO_HTTPS = 'https://github.com/cfd2474/TAK-MDM.git'
# Where the update check asks what the newest release is. Unauthenticated,
# which the public repository allows and which keeps any credential out of a
# world-readable module file.
ATLAS_REPO_API = 'https://api.github.com/repos/cfd2474/TAK-MDM'

# ── Release channels (W228) ──────────────────────────────────────────────────
#
# The mirror carries two branches. A release is published to `dev`; the
# operator promotes it to `main` once tested. A box follows one of them.
#
# ⚠️ **A channel is `VERSION` at that branch tip, not "tags on that branch".**
# Every commit on the mirror is a *root* commit — one orphan per release, no
# ancestry at all — so nothing is reachable from `main` except `main` itself
# and tag reachability would resolve to nothing on either channel.
#
# ⚠️ **Only the resolution is per-channel; the fetch is not.** An update
# still fetches and checks out `v<version>`, and a tag exists whichever branch
# points at it. So the machinery every release so far has exercised is
# untouched: the channel decides which number, and nothing else.
CHANNELS = ('main', 'dev')
DEFAULT_CHANNEL = 'main'
#: Where the box's choice is kept. In `BOX_SETTINGS_KEYS`, so removing one
#: deployment cannot take the whole box's channel with it.
CHANNEL_KEY = 'atlas_channel'

#: What each channel is for, in the operator's words, on the card.
CHANNEL_BLURB = {
    'main': 'Tested releases. What a deployment should normally run.',
    'dev': 'The newest release, before it has been promoted. Expect to find '
           'the problems here.',
}
#: ⚠️ **The pin is the fallback, not what a fresh install normally gets
#: (GH #81).** A fresh install resolves the selected channel's release exactly
#: as an update does, and checks it — see `_resolve_install_target`. The pin is
#: used only when GitHub cannot be asked (offline, rate-limited), so it means
#: "the known-good `main` release, scanned with this console release".
#:
#: Why it stopped being the install target: it went stale between console
#: releases. On 2026-09-29 it said v1.51.0 while `main` offered v1.52.5, so
#: every uninstall-and-reinstall silently reverted a deployment to a release
#: missing the provisioning-timeout and reboot-restart fixes — and a `dev`
#: operator got a `main`-era release whatever the card said.
#:
#: It still follows `main`, never `dev`, and still moves on **promotion**.
#: v1.54.1 was on `main` on 2026-09-30.
ATLAS_TAG = 'v1.54.1'
# ⚠️ The **commit**, not the tag object. `v0.1.0` is an annotated tag, so
# `git rev-parse v0.1.0` returns the tag object's own SHA while a clone's HEAD
# is the commit it points at — two different hashes, and comparing them made
# every deploy refuse itself. `git rev-parse 'v0.1.0^{}'` is the one to record.
#
# ⚠️ **And it is the commit in the repository above, which is now a mirror.**
# As of v1.47.2 `cfd2474/TAK-MDM` is published from a private development
# repository — one orphan commit per release — so every release has *two*
# commits: the private one the work was done in, and the public one that
# `_verify_pin` will actually see in the clone. Recording the private SHA, which
# is exactly what the previous value here was, pins a hash the clone can never
# produce, and the deploy then refuses itself with "refusing to install a tag
# that has moved" — a message pointing at tampering rather than at bookkeeping.
# Take it from the mirror, never from the working copy you are standing in:
#
#     git ls-remote https://github.com/cfd2474/TAK-MDM.git refs/tags/v1.54.1
ATLAS_SHA = 'e580fa6618fc9dbfe2b782f7ca9ff980fd813f2b'

#: The keys an ATLAS release tag must be signed by, in ssh-keygen's
#: ALLOWED SIGNERS format: ``(principal, public key)``.
#:
#: ⚠️ **Why this lives here and not on the mirror.** Anyone who can push to
#: `cfd2474/TAK-MDM` (the account, or a token lifted from the workstation that
#: publishes) can move a tag and its branch together, and every check that
#: compares the two passes. A key that GitHub never sees is what closes that,
#: and the list of trusted keys has to sit outside the repository it vouches
#: for. This file is in a different repository, with a different owner.
#:
#: * ``atlas-release`` signs every release. It is held, passphrase-protected,
#:   in the publishing workstation's ssh-agent.
#: * ``atlas-recovery`` is kept offline and signs nothing day to day. It exists
#:   so that a lost or stolen release key can be replaced by publishing with it,
#:   rather than every box refusing every update until this file changes.
#:
#: Changing this list is a security change: add the new key before removing the
#: old one, so that no release in between is unverifiable.
ATLAS_ALLOWED_SIGNERS = (
    ('atlas-release',
     'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICuwbHw1KwWuJJC51192Fp6599U0PtTAR/6uiv1kAV7K'),
    ('atlas-recovery',
     'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILq692pIw13m8WaBZxOa7W4ExBXXB86qdUrstI14ctVv'),
)

# The device channel. One public port, justified: enrolled tablets cannot reach
# the console's vhost (Authentik would bounce a device that cannot log in), and
# mutual TLS needs a listener of its own.
DEVICE_PORT = 8449

# The application, on loopback. Caddy is the only thing that talks to it.
APP_PORT = 8760

# ⚠️ The container the API runs as. ATLAS's compose file pins its project name
# to `takmdm`, so the containers are `takmdm-*` no matter what directory the
# module installs into — `--project-directory` does not override an explicit
# `name:`. Guessing `atlas-api-1` from the module key made detect() report the
# module as never running, forever.
API_CONTAINER = 'takmdm-api-1'

# ⚠️ The uid the application runs as inside its image, and the host directories
# it must be able to write.
#
# ATLAS's Dockerfile drops to an unprivileged `takmdm` user pinned at uid 1000.
# These three paths are bind-mounted from the install directory, which the
# console creates as root — and Docker creates any that are still missing as
# root too. Either way the container cannot write them, and the first thing it
# tries is to generate the device CA:
#
#     PermissionError: [Errno 13] Permission denied: '/pki/ca.crt'
#
# The one-shot `init` service then exits 1, `api` never starts, and the deploy
# fails at the build step with nothing in the compose output naming a
# permission problem. So: create them, and hand them to uid 1000 first.
#: Spelled out, because an escaped backslash inside a replace() chain is
#: exactly the kind of literal that gets mis-edited later.
BACKSLASH = chr(92)

#: `O_NOFOLLOW`, or 0 where the platform has no such flag.
#:
#: ⚠️ **A box is always Linux; the test runner is not.** Windows has no
#: `O_NOFOLLOW` and no `fchown`, and referring to them directly made the
#: suite fail on the machine this is developed on rather than on any box.
#: Degrading to 0 is correct *here* and nowhere else: it removes a
#: protection, so it is named once, with this comment, instead of being an
#: inline `getattr` a reader would skim past.
O_NOFOLLOW = getattr(os, 'O_NOFOLLOW', 0)


def _running_as_root():
    """Is this console uid 0?

    ⚠️ **The question is the euid, not whether `ctx` carries a seam
    (W242).** `_write_root_key` used to branch on `_write_priv` being
    absent, and the console exports `_write_priv` in `_MODULE_CTX`
    *always* -- on root consoles too. So the hardened branch was
    unreachable in production and a root console still went through the
    seam's root path, which is a plain `open()` plus `chmod` followed by
    `os.chown(path, ...)`: both follow a planted symlink, which is the
    whole thing the hardening was for.

    ⚠️ Windows has no `geteuid`, and the test runner is Windows. Absent
    means "not root", which routes to the brokered path -- the safe answer
    for a platform that is never a box.
    """
    geteuid = getattr(os, 'geteuid', None)
    return geteuid is not None and geteuid() == 0

APP_UID = 1000
APP_GID = 1000

# Writable bind mounts, from ATLAS's docker-compose.yml. `pki` holds the device
# CA, `artifacts` the agent APK and generated packages, `cache` the APK
# inspector's scratch space. The read-only mounts (nginx config, acme) belong
# to ATLAS's own proxy service, which this module never starts — Caddy fronts
# the deployment instead.
WRITABLE_DIRS = ('pki', 'artifacts', 'cache')


#: What we fall back to when the Docker network does not exist yet.
#:
#: ⚠️ On a **fresh install** it always does not exist: `.env` is written before
#: `docker compose up` creates the network, so detection cannot work at that
#: point. This value keeps the install safe — it still refuses a request arriving
#: from a public address — and `_set_trusted_proxies` narrows it to the real subnet
#: once the network is there.
_TRUSTED_FALLBACK = '172.16.0.0/12,10.0.0.0/8,192.168.0.0/16,127.0.0.0/8'


# --------------------------------------------------------------------------- #
# The ATLAS store: a reserved, capped filesystem for everything ATLAS keeps
# (W205)
# --------------------------------------------------------------------------- #
#
# ⚠️ **Two requirements, and only one of them is a quota.** A storage limit
# is a cap; "designate that space as belonging to atlas so other systems don't
# take the space" is a *reservation*. A filesystem quota does the first and
# nothing for the second — it stops ATLAS exceeding N and does nothing to stop
# another module filling the disk first, after which ATLAS is under its quota
# and still out of space.
#
# So: a loopback-backed ext4 image. `fallocate` claims the blocks immediately,
# which is the reservation; the filesystem inside cannot grow past the image,
# which is the cap. One mechanism, both halves, on any filesystem, with no
# `tune2fs -O quota` and no remount of a live root.

#: The image itself. Outside the ATLAS directory on purpose: that directory is
#: a git checkout the updater rewrites, and a 40G file inside it would be one
#: `git clean` away from deletion.
#: ⚠️ Retired with the loop store (W230). Kept as a name only so that a
#: stale reference fails loudly at import rather than silently reading a
#: path nothing writes any more.
STORE_IMAGE = None

#: Where it is mounted. Inside the ATLAS directory, because the compose file's
#: bind mounts are relative to it.
STORE_DIRNAME = 'store'

#: The file ATLAS publishes its complete device-CA trust set to, inside its
#: `pki/` directory (ATLAS W234).
#:
#: ⚠️ **This name is a contract with the other repository**, and the
#: contract exists because of something this console cannot do. Caddy has to
#: verify device certificates against the root *plus every intermediate that
#: has ever signed* -- a device issued by one that has since retired chains
#: through it. That set is only knowable by listing `pki/retired/`, and `pki/`
#: is `drwx------` owned by the application's uid: the glob that used to be
#: here ran as the console, returned nothing, and said nothing. `_read_priv`
#: reads a *named* file and there is no brokered `listdir`, so ATLAS answers
#: the question instead and this reads the answer.
#:
#: If ATLAS ever renames it, this changes in the same release and ATLAS keeps
#: writing the old name until the oldest supported release writes the new one.
BUNDLE_CERT = 'device-ca-bundle.crt'

#: ⚠️ **The operator cannot reserve everything.** 85% of what is free, so a
#: box cannot be configured into having no room for its own logs, its package
#: cache, or the other modules sharing the disk.
STORE_MAX_FRACTION = 0.85

#: Below this there is no point: ATLAS ships ~570M of seed applications and
#: indexes before an operator uploads anything.
STORE_MIN_BYTES = 2 * 1024 ** 3

GIB = float(1024 ** 3)


def _disk_free(path):
    """(total, free) bytes for the filesystem holding `path`, or (0, 0).

    ⚠️ Walks up to the nearest existing directory. `statvfs` on a path that
    does not exist yet raises, and the store image's parent is created by the
    deploy that needs this number — so asking about `/var/lib/atlas` before it
    exists is the normal case, not an error.
    """
    probe = path
    while probe and not os.path.exists(probe):
        parent = os.path.dirname(probe)
        if parent == probe:
            break
        probe = parent
    if not probe:
        # An equivalent mutant lives here, and it is kept deliberately: removing
        # this guard changes nothing observable, because `shutil.disk_usage('')`
        # raises and the handler below returns the same (0, 0). Explicit beats
        # relying on an exception to mean "nothing found", so it stays - but no
        # test can tell the two apart, and pretending otherwise would be worse
        # than saying so.
        #
        # ⚠️ The walk ran out of path without finding anything. Answering about
        # `/` instead would report a filesystem nobody asked about, and the
        # caller would size a reservation against the wrong disk. The real case
        # — `/var/lib/atlas` not existing yet — always finds `/var/lib`.
        return 0, 0
    try:
        usage = shutil.disk_usage(probe)
    except (OSError, ValueError):
        return 0, 0
    # ⚠️ `shutil.disk_usage` rather than `os.statvfs`, for two reasons and the
    # second is the one that matters. It reports `f_bavail` on POSIX — the blocks
    # a *non-root* process may use, not `f_bfree`, which includes the
    # filesystem's root reserve and must never be promised away. And it exists
    # on every platform, so this arithmetic can be tested off the box instead of
    # discovered on one: `os.statvfs` is POSIX-only and every test touching it
    # failed on the development machine with an `AttributeError`.
    return usage.total, usage.free


def store_ceiling_bytes(free_bytes, already_reserved=0):
    """The largest image this box may be asked for.

    `already_reserved` is the size of an image that exists now. Without it, a
    box that has already reserved 40G reports a ceiling computed from the free
    space *left after* that reservation — so an operator could never keep, let
    alone raise, the size they already have.
    """
    return int((max(0, free_bytes) + max(0, already_reserved)) * STORE_MAX_FRACTION)


def validate_store_size(requested_gb, free_bytes, in_use_bytes=0, already_reserved=0):
    """(bytes, error). `error` is a sentence for the operator, or None.

    ⚠️ Refuses rather than clamps. Silently handing back a different number
    than the one typed is how an operator ends up believing they reserved 200G
    on a box that gave them 40.
    """
    try:
        gb = float(requested_gb)
    except (TypeError, ValueError):
        return 0, 'Store size must be a number of gigabytes.'
    if gb != gb or gb in (float('inf'), float('-inf')):
        return 0, 'Store size must be a number of gigabytes.'

    requested = int(gb * GIB)
    if requested < STORE_MIN_BYTES:
        return 0, (f'Store size must be at least {STORE_MIN_BYTES / GIB:.0f} GB — '
                   f'ATLAS ships about 570 MB of applications and indexes before '
                   f'anything is uploaded.')

    # ⚠️ **Checked before anything else, including the short-circuit below.**
    # Shrinking under what is already stored would mean deleting data to fit a
    # number, which no setting should do quietly. The first version of this ran
    # *after* the "keeping what you have" rule, so shrinking to 20 GB with 30 GB
    # stored was allowed — the short-circuit skipped straight past it. Order is
    # the whole fix.
    if in_use_bytes and requested < in_use_bytes:
        return 0, (f'ATLAS is already storing {in_use_bytes / GIB:.1f} GB. Reserve at '
                   f'least that, or remove content first — this will not delete '
                   f'anything to fit a smaller number.')

    reserved = max(0, already_reserved)

    # ⚠️ **Shrinking the image is not supported, so asking for less is
    # refused rather than quietly ignored.** The store is a filesystem inside a
    # file; growing it is `fallocate` plus `resize2fs` online, and shrinking it
    # safely needs the stack down and `resize2fs` on an unmounted image. Until
    # that exists, a request below the current size would have been accepted and
    # then not acted on — the operator asks for 20 GB, keeps 40, and nothing
    # says so. That is the "handed back a different number" failure this module
    # refuses to commit.
    if reserved and requested < reserved:
        return 0, (f'The store is {reserved / GIB:.1f} GB and shrinking it is not '
                   f'supported yet. Ask for {reserved / GIB:.1f} GB or more.')

    # ⚠️ **Keeping exactly what is already reserved is always allowed**, and a
    # test found this the hard way. The 85% rule governs *new* claims on the
    # disk; space already reserved takes nothing further from the box. Without
    # this, a reservation made when the disk was emptier becomes impossible to
    # keep once other modules have grown — 85% of (free + reserved) falls below
    # reserved, and every re-deploy is refused with nothing the operator can do
    # about it.
    if requested == reserved:
        return requested, None

    ceiling = store_ceiling_bytes(free_bytes, already_reserved)
    if requested > ceiling:
        return 0, (f'This box can offer at most {ceiling / GIB:.1f} GB — 85% of the '
                   f'{(free_bytes + already_reserved) / GIB:.1f} GB available. '
                   f'The rest stays free for the operating system and the other '
                   f'modules on this disk.')

    return requested, None


#: How much of the image's apparent size must really be backed by blocks before
#: the reservation counts as honoured. Measured on the box: a 2 GB image built
#: correctly reports 2049 MiB of blocks against 2048 MiB apparent — slightly
#: *over*, because of ext4's own structures — while a sparse one reported 66 MiB.
#: The two cases are three orders of magnitude apart, so this only has to avoid
#: tripping over rounding.
STORE_RESERVED_FRACTION = 0.95


def allocated_bytes(path):
    """Bytes really backing `path`, or **None** when the platform cannot say.

    ⚠️ None and 0 are different answers and callers must keep them apart: 0
    means "measured, and nothing is allocated" — a sparse image — while None
    means "no `st_blocks` here", which is Windows, where these tests run.
    Treating None as 0 would make the repair below declare failure on a machine
    that merely cannot see the answer.
    """
    try:
        st = os.stat(path)
    except (OSError, ValueError):
        return None
    blocks = getattr(st, 'st_blocks', None)
    if blocks is None:
        return None
    return int(blocks) * 512


def _tree_bytes(path):
    """Bytes a directory tree really occupies, or 0.

    ⚠️ **Real blocks, not apparent sizes** — [allocated_bytes] per file, so a
    sparse file counts what it holds rather than what it claims. That was
    W213's lesson about the loop image and it applies just as well to the
    directory that replaced it.

    ⚠️ Pure Python on purpose. `du` is not on the broker's allowlist, and
    reaching for it would put a binary in the ask for a number we can count
    ourselves. A deployment is a few hundred megabytes of mostly large files;
    the walk is not the expensive part of any page that calls it.
    """
    total = 0
    for root, _dirs, files in os.walk(path, onerror=lambda _e: None):
        for name in files:
            measured = allocated_bytes(os.path.join(root, name))
            # None is "this platform cannot say" — Windows, where the tests
            # run. Counting it as 0 is right: it is the only honest floor.
            total += measured or 0
    return total


def deliverable_free(fs_free, host_free, mode):
    """What an agency can *actually* still write — the second gauge (W216).

    ⚠️ **The number a dynamic store reports about itself is not the truth.**
    Its filesystem is a ceiling, so it will happily say "3.3 GB available" while
    the host has no blocks left to hand over. That is precisely the class of
    dishonest figure W213 existed to remove: authoritative-looking and wrong.

    Under `fixed` the two agree by construction — the blocks are already
    allocated, so the filesystem's own answer is the truth and the host's free
    space is irrelevant to it.

    Under `dynamic` the honest answer is **the smaller of the two**, because
    either can run out first: the agency can hit its own ceiling, or the box can
    run out of disk underneath it.
    """
    if mode != MODE_DYNAMIC:
        return max(0, fs_free)
    return max(0, min(fs_free, host_free))


def store_facts(ctx=None, mode=None, inst=None):
    """What the console needs to draw the size field honestly.

    Every number here is measured, never estimated: `mkfs` overhead and ext4's
    root reserve both mean usable space is less than the image, and a predicted
    figure that is wrong is worse than a real one that arrives a moment later.

    ⚠️ **`reserved_gb` is now a commitment, not a measurement (W230).** It
    was the loop image's size on disk; with the image gone it is what the
    registry records this deployment was promised. `used_gb` is still
    measured — by walking the directory — so the pair still answers "how much
    was promised, how much is in use". What it can no longer answer is "is the
    promise actually held on disk", because nothing holds it any more:
    `fully_reserved` is therefore always False and says so rather than
    claiming a guarantee that was withdrawn.
    """
    paths = instance_paths(ctx, inst)
    total, free = _disk_free(install_base(ctx))
    # The promise, from the record. `inst` is None for the plain deployment on
    # a box that predates the registry, and 0 is the honest answer there.
    reserved = int((inst or {}).get('size_gb') or 0) * GIB

    mode = mode or MODE_FIXED
    usable = used = 0
    store = paths['store']
    if os.path.isdir(store):
        used = _tree_bytes(paths['dir'])
        # ⚠️ The filesystem's free space, not a private allocation. Every
        # deployment now shares one filesystem, so "usable" is what the box
        # has left plus what this deployment already holds.
        usable = used + free

    return {
        'disk_total_gb': round(total / GIB, 1),
        'disk_free_gb': round(free / GIB, 1),
        'reserved_gb': round(reserved / GIB, 1) if reserved else 0,
        # ⚠️ Measured usage, which under a shared filesystem is the only
        # number here that is a fact about this deployment alone.
        'allocated_gb': round(used / GIB, 1) if used else 0,
        # ⚠️ **Always False, deliberately.** Nothing reserves blocks any
        # more, and a page that kept saying "fully reserved" would be
        # promising a guarantee that was removed.
        'fully_reserved': False,
        'usable_gb': round(usable / GIB, 1) if usable else 0,
        'used_gb': round(used / GIB, 1) if usable else 0,
        'mode': mode,
        # ⚠️ The second gauge. `usable_gb - used_gb` is what the agency's own
        # filesystem claims; `deliverable_gb` is what the box can actually
        # honour. They differ only under dynamic, and that difference is the
        # whole reason this field exists.
        'deliverable_gb': round(
            deliverable_free(max(0, usable - used), free, mode) / GIB, 1),
        # Named so a caller cannot mistake a ceiling for held space.
        'size_is_reserved': mode == MODE_FIXED,
        'max_gb': round(store_ceiling_bytes(free, reserved) / GIB, 1),
        'min_gb': int(STORE_MIN_BYTES / GIB),
        # ⚠️ **Always False now, and kept rather than dropped.** The page
        # reads this key; removing it would make it `undefined` in the
        # browser, which renders the same as False but for the wrong
        # reason. There is no mount: the store is a directory (W230).
        'mounted': False,
    }


def instance_paths(ctx=None, inst=None):
    """Every path one instance uses, on this box's layout.

    ⚠️ `atlas_instances.derive` decides the *names*; this decides where they
    sit, because only the module can see whether the box keeps deployments under
    `/root` or a home directory. Splitting it that way keeps the naming rules
    pure and testable while the filesystem question stays here.
    """
    d = dict(atlas_instances.derive(inst))
    # ⚠️ **Nested under one directory, not scattered beside it (W233).**
    # They used to sit side by side — `<base>/atlas`, `<base>/atlas-corona` —
    # and the broker's model is *one add-on, one directory*: it allows
    # `<home>/atlas/` and verifies by resolving the **real** path on disk
    # against that directory. `atlas-corona` is a sibling, not a child, so
    # every write, chown and delete in it was refused. 61 refusals, all of
    # them fatal the day enforcement is switched on.
    #
    # A name fragment on the allowlist cannot fix that: the check needs a
    # real directory to resolve against, and `atlas-` is not one. So the
    # directories genuinely nest.
    #
    # ⚠️ **Only the directory moves.** Compose project, volume, image
    # names, the Caddy path and the settings keys are what a *running*
    # deployment is identified by; changing any of them would strand one.
    base = posixpath.join(atlas_root(ctx), d['slug'] or PLAIN_DIRNAME)

    # ⚠️ **Transitional: a deployment already in the old sibling directory
    # keeps it.** Anything else would strand a box deployed before this
    # change — the console would look in the new place, find nothing, and
    # offer to build a second copy over the one still running. Such a
    # deployment goes on producing denials until it is removed and
    # redeployed, which is the state it is already in.
    legacy = posixpath.join(posixpath.dirname(atlas_root(ctx)), d['name'])
    if legacy != base and os.path.isdir(posixpath.join(legacy, '.git')):
        base = legacy

    d['dir'] = base
    d['store'] = posixpath.join(base, STORE_DIRNAME)
    d['artifacts'] = posixpath.join(base, 'artifacts')
    d['cache'] = posixpath.join(base, 'cache')
    return d



# --------------------------------------------------------------------------- #
# The instance list (W216)
# --------------------------------------------------------------------------- #


def load_instances(ctx):
    """Every ATLAS deployment on this box.

    ⚠️ **A deployed box predates the list, and must not read as empty.** Every
    existing installation was made before `atlas_instances` existed, so there is
    no record of it anywhere — only `atlas_enabled` and a store on disk. Returning
    `[]` there would tell the console nothing is installed, offer a *plain*
    deployment that is already deployed, and let a second one be created on top
    of the first.

    So an enabled deployment with no list is synthesised as the plain instance,
    sized from the store that is actually on disk. The synthesised record is not
    written back: it is derived on every read, so it stays true if the store is
    resized, and nothing is persisted about a deployment the operator has not
    touched since upgrading.
    """
    settings = ctx['load_settings']() if ctx else {}
    stored = settings.get(atlas_instances.INSTANCES_KEY)
    # ⚠️ **An empty list is an answer; a missing key is not.** `if stored:` made
    # them the same, so removing the *last* deployment — which leaves `[]` and
    # `atlas_enabled` still true, because the module is still installed — fell
    # through to the migration branch below and synthesised a plain deployment
    # that does not exist. The page would then list a phantom, refuse a new
    # general ATLAS as a duplicate of it, and offer to update a directory that
    # is not there.
    if stored is not None:
        return [dict(i) for i in stored]

    if not settings.get(f'{KEY}_enabled'):
        return []

    # ⚠️ **0, and it is the honest answer.** This adopts a deployment made
    # before the registry existed, and the size it was promised is not
    # recorded anywhere — it used to be read off the loop image's apparent
    # size, and there is no image now. Measuring what the directory *uses*
    # would report a different quantity under the same name.
    size_gb = 0
    return [atlas_instances.make(None, atlas_instances.MODE_FIXED,
                                 size_gb, atlas_instances.BASE_PORT)]


def save_instances(ctx, instances):
    """Persist the list. ⚠️ Replaces rather than merges, because removing an
    instance has to be expressible."""
    settings = ctx['load_settings']()
    settings[atlas_instances.INSTANCES_KEY] = [dict(i) for i in instances]
    ctx['save_settings'](settings)
    return instances


def add_instance(ctx, agency_specific, slug, mode, size_gb,
                 agency_name=''):
    """Validate and record a new deployment. `(instance, error)`.

    ⚠️ Records it **before** anything is built, so the slug is claimed and a
    second request for the same one is refused while the first is still
    deploying. A half-built instance with no record is the shape of leak W212
    was about.
    """
    instances = load_instances(ctx)

    if agency_specific:
        slug, err = atlas_instances.validate_slug(slug, instances)
        if err:
            return None, err
    else:
        if not atlas_instances.may_deploy_plain(instances):
            return None, ('This box already has a non-agency ATLAS. Further '
                          'deployments have to be agency-specific.')
        slug = None

    mode, err = atlas_instances.validate_mode(mode)
    if err:
        return None, err

    agency_name, err = atlas_instances.validate_agency_name(agency_name)
    if err:
        return None, err

    if mode == atlas_instances.MODE_DYNAMIC:
        # ⚠️ Not asked for, by design: a dynamic deployment shares whatever is
        # left rather than claiming a slice of it, so its ceiling *is* the pool.
        # Recording the figure keeps the console honest about what the
        # filesystem will report, which is a ceiling and not a reservation.
        size_gb = round(_pool_gb(ctx, instances), 1)
        if size_gb <= 0:
            return None, ('There is no space left in the ATLAS budget for '
                          'another deployment.')
    else:
        ok, err = fits_here(ctx, size_gb, instances)
        if not ok:
            return None, err

    inst = atlas_instances.make(
        slug, mode, size_gb,
        atlas_instances.next_port(instances, taken=_ports_in_use()),
        agency_name=agency_name,
    )
    save_instances(ctx, instances + [inst])
    return inst, None


def env_keys_written():
    """The `TAKMDM_*` names this module writes into a deployment's `.env`.

    Read out of the template rather than listed, so a setting added there cannot
    be forgotten here.
    """
    return sorted(set(re.findall(r'^(TAKMDM_[A-Z0-9_]+)=', _ENV_TEMPLATE,
                                 re.MULTILINE)))


def env_keys_compose_passes(dirpath):
    """The `TAKMDM_*` names the checkout's compose file actually consumes.

    None when the file cannot be read — "we could not look" is not "nothing is
    declared", and reporting the second would raise a false alarm on every
    deploy that happened to race the clone.

    ⚠️ **Two ways a variable is consumed, and only counting one raised a false
    alarm on the first run.** Most are named as keys under `environment:`, but
    `TAKMDM_DB_PASSWORD` is only ever *interpolated* — into
    `POSTGRES_PASSWORD` for the database service and into
    `TAKMDM_DATABASE_URL` for the application. Reporting it as unread would put
    a warning an operator cannot act on into every deploy log, which is how a
    warning stops being read at all.
    """
    try:
        with open(os.path.join(dirpath, 'docker-compose.yml'),
                  encoding='utf-8') as handle:
            body = handle.read()
    except OSError:
        return None
    named = re.findall(r'^\s+(TAKMDM_[A-Z0-9_]+):', body, re.MULTILINE)
    interpolated = re.findall(r'\$\{(TAKMDM_[A-Z0-9_]+)', body)
    return sorted(set(named) | set(interpolated))


def env_keys_that_reach_nothing(dirpath):
    """Settings this module writes that the release will silently ignore.

    ⚠️ **The fourth occurrence of one failure, so this is a measurement rather
    than another reminder.** ATLAS's compose file has no `env_file`, so a
    `TAKMDM_*` in `.env` reaches the container only where compose names it. It
    has now happened with `TAKMDM_INCLUDE_SERVER_CA` (provisioning went on
    pinning a CA it should not have), `TAKMDM_TRUSTED_PROXIES` (SEC_AUDIT S-1's
    mitigation shipped inert for a release), and `TAKMDM_AGENCY_NAME` — the last
    one *with* a warning comment and a test in the product repository, both of
    which were in place and neither of which could see this repository.

    The two files only exist together on the box, after the clone. That is the
    one moment the question can actually be answered, so it is answered there.
    """
    passed = env_keys_compose_passes(dirpath)
    if passed is None:
        return []
    return [key for key in env_keys_written() if key not in passed]


def _env_quote(value):
    """Make a free-text value safe to put in a compose `.env`.

    ⚠️ **Unquoted is wrong in two ways at once**, and both were measured
    against `docker compose config` on the box rather than recalled:

    - `Corona & Co #1` arrived as `Corona & Co` — compose treats an unquoted
      `#` as a comment and truncates the rest of the line.
    - `${...}` and `$NAME` are **interpolated**, so a name could expand another
      variable out of the environment into the agency's own footer.

    ⚠️ **Single quotes are literal but cannot hold an apostrophe**, and
    `'O'Brien County'` does not merely mangle the value — compose fails to
    parse the entire `.env` (*"line 1: unexpected"*) and the deploy dies. The
    shell's `'`+`"'"`+`'` trick is not honoured either. Apostrophes are
    explicitly legal in an agency name, so single quoting is not an option.

    So: **double quotes, with the three characters they give meaning to
    escaped.** Measured to round-trip apostrophes, `"`, `&`, `#`, backslashes,
    `$NAME` and `${NAME}` unchanged into the container.
    """
    text = '' if value is None else str(value)
    text = (text.replace(BACKSLASH, BACKSLASH * 2)
                .replace('"', BACKSLASH + '"')
                # ⚠️ `$$` is compose's literal-dollar escape. Doubling is what
                # stops `$HOME` in an agency's name reaching into the
                # environment of the process that rendered the file.
                .replace('$', '$$'))
    return '"' + text + '"'


def write_env_value(env_path, key, value):
    """Set one `KEY=value` line in a `.env`, adding it if it is absent.

    Returns True when the file changed.

    ⚠️ **Appends when the key is missing**, because a deployment made before
    the key existed has an `.env` without it — and `deploy` is the only thing
    that rewrites the file wholesale, so without this the only way to add a
    setting to a running deployment would be to deploy it again.

    ⚠️ Rewrites the *line*, not a substring. A value containing the key's own
    name, or a comment mentioning it, must not be what gets replaced.
    """
    # ⚠️ **Raised, not swallowed.** This returned False on any `OSError`,
    # and the route above it reported "Written to the deployment
    # configuration" either way — so a permissions problem or a missing `.env`
    # read as success, and the operator went looking for the name in a footer
    # that was never going to show it. A deployment with no `.env` is not a
    # deployment this can act on, and saying so is the whole point.
    with open(env_path, 'r', encoding='utf-8') as handle:
        body = handle.read()
    line = '%s=%s' % (key, value)
    out, replaced = [], False
    for existing in body.splitlines():
        if existing.startswith(key + '='):
            out.append(line)
            replaced = True
        else:
            out.append(existing)
    if not replaced:
        out.append(line)
    new_body = chr(10).join(out) + chr(10)
    if new_body == body:
        return False
    with open(env_path, 'w', encoding='utf-8') as handle:
        handle.write(new_body)
    return True


def set_renewal(ctx, inst, enabled):
    """Turn certificate renewal on or off for a built deployment. `(steps, error)`.

    Off stops the renewal container and deletes its token and Authentik account
    at once; on re-creates them and starts the container. Recorded in the
    deployment's record, so every later deploy and update keeps the choice.
    """
    paths = instance_paths(ctx, inst)
    dirpath = paths['dir']
    if not os.path.exists(os.path.join(dirpath, '.env')):
        return [], 'That deployment has no configuration on disk yet.'
    if not atlas_renewal.compose_has_renewal(dirpath):
        return [], ('This ATLAS release has no certificate renewal. Update ATLAS '
                    'first.')

    remaining = []
    for other in load_instances(ctx):
        if (other.get('slug') or None) == (inst or {}).get('slug'):
            other = dict(other, renewal_disabled=not enabled)
            inst = other
        remaining.append(other)
    save_instances(ctx, remaining)
    steps = ['Recorded: renewal ' + ('on' if enabled else 'off')]

    def compose(action):
        return _compose(ctx, action, timeout=1800, inst=inst)

    if not enabled:
        atlas_renewal.disable(ctx, inst, dirpath, compose, steps.append)
        return steps, None

    result = atlas_renewal.ensure(ctx, inst, dirpath, write_env_value, steps.append)
    if not result['ready']:
        return steps, (steps[-1].strip() if len(steps) > 1 else
                       'Certificate renewal could not be set up.')
    if result['env_changed']:
        _compose(ctx, 'up -d api', timeout=300, inst=inst)
        steps.append('ATLAS restarted with the renewal settings')
    atlas_renewal.start(compose, steps.append)
    return steps, None


def set_backup(ctx, inst, enabled):
    """Turn the database backup before Update on or off for one deployment. `(steps, error)`.

    ⚠️ **ops #1825 (infra-TAK #950).** Recorded in the deployment's record (`atlas_backup.OFF_KEY`),
    so every later Update, Update all and Deploy keeps the choice. Nothing else changes: no
    container, no `.env`, no Authentik call, so it works on a box with no domain and does not
    need the deployment to be running. Turning it ON leaves the dumps already on disk alone;
    turning it OFF does not delete them either.
    """
    found = load_instances(ctx)
    me = (inst or {}).get('slug') or None
    if not any((other.get('slug') or None) == me for other in found):
        return [], 'No deployment with that name on this box.'
    now = []
    for other in found:
        if (other.get('slug') or None) == me:
            other = dict(other)
            if enabled:
                other.pop(atlas_backup.OFF_KEY, None)
            else:
                other[atlas_backup.OFF_KEY] = True
        now.append(other)
    save_instances(ctx, now)
    if enabled:
        return ['Recorded: database backup on. Every update takes one first.'], None
    return ['Recorded: database backup off. Updates will not take one, so a failed update '
            'cannot be undone from a dump.'], None


def set_agency_name(ctx, inst, raw_name):
    """Name a deployment that is already built. `(steps, error)`.

    ⚠️ **This exists because `deploy` is the only thing that writes `.env`.**
    `config.py` says it out loud — *"the InfraTAK module rewrites `.env` on
    deploy but not on update"* — so without this the name could only be set by
    tearing a deployment down and building it again, and the feature would ship
    unusable on every deployment that already exists.
    """
    name, err = atlas_instances.validate_agency_name(raw_name)
    if err:
        return [], err

    paths = instance_paths(ctx, inst)
    env_path = os.path.join(paths['dir'], '.env')
    if not os.path.exists(env_path):
        return [], 'That deployment has no configuration on disk yet.'

    steps = []
    remaining = []
    for other in load_instances(ctx):
        if (other.get('slug') or None) == (inst or {}).get('slug'):
            other = dict(other, agency_name=name)
        remaining.append(other)
    save_instances(ctx, remaining)
    steps.append('Recorded' if name else 'Name cleared')

    # ⚠️ The failure is reported, not stepped over. `write_env_value` used to
    # swallow `OSError` and this line claimed success regardless, so a
    # permissions problem or a missing `.env` looked exactly like a name that
    # had been applied — and the operator went looking for it in a footer that
    # was never going to show it.
    try:
        write_env_value(env_path, 'TAKMDM_AGENCY_NAME', _env_quote(name))
    except OSError as exc:
        return steps, ('Could not write %s: %s. The name is recorded but this '
                       'deployment has not been told about it.'
                       % (env_path, exc))
    steps.append('Written to the deployment configuration')

    # ⚠️ **`up -d`, not `restart`.** Measured on the box: the name was in
    # `.env`, the record and the log all said it had been applied, and
    # `printenv` inside the container showed nothing. Compose interpolates
    # `${TAKMDM_AGENCY_NAME}` when it *renders* the configuration and bakes the
    # result in at container **create** time; `restart` stops and starts the
    # same container, so a changed `.env` value never reaches it. `up -d`
    # re-renders, sees the difference and recreates.
    #
    # ⚠️ The CA ceremony's `restart api` is correct as it stands — that reloads
    # files from a volume, not an interpolated environment.
    r = _compose(ctx, 'up -d api', timeout=300, inst=inst)
    if r.returncode != 0:
        return steps, compose_error(r, 'docker compose up')
    steps.append('%s recreated — the footer shows it now'
                 % atlas_instances.derive(inst)['name'])
    return steps, None


def drop_instance(ctx, slug):
    """Forget a deployment. Returns the remaining list."""
    remaining = [i for i in load_instances(ctx)
                 if (i.get('slug') or None) != (slug or None)]
    return save_instances(ctx, remaining)


def _ports_in_use():
    """Loopback ports this box is already listening on.

    ⚠️ Best effort, and deliberately additive to the model's own list: a port
    held by something outside ATLAS is invisible to the instance model, and
    handing it out produces a deploy that fails at bind time with nothing on the
    page to explain why.
    """
    rc, out = _run_root(['ss', '-ltn'])
    if rc != 0:
        return ()
    found = set()
    for line in (out or '').splitlines():
        for field in line.split():
            if ':' in field:
                tail = field.rsplit(':', 1)[-1]
                if tail.isdigit():
                    found.add(int(tail))
    return tuple(sorted(found))


def capacity_facts(ctx, size_gb=None):
    """What the deploy screen needs to say how much room is left.

    ⚠️ **Names the binding constraint.** On the box measured, disk allowed four
    or five more instances and memory about twelve; an operator shown only the
    larger figure would plan for twice what fits.
    """
    instances = load_instances(ctx)
    total, free = _disk_free(install_base(ctx))
    floor = int(atlas_instances.DEFAULT_FLOOR_GB * atlas_instances.GIB)
    reserved = atlas_instances.committed_bytes(instances)
    # Everything on the disk that is not an ATLAS reservation.
    non_atlas = max(0, total - free - reserved)
    budget = atlas_instances.budget_bytes(total, non_atlas, floor)
    committed = atlas_instances.committed_bytes(instances)
    pool = atlas_instances.pool_bytes(budget, instances)
    dynamic = sum(1 for i in instances
                  if i.get('mode') == atlas_instances.MODE_DYNAMIC)

    # ⚠️ The real hostname, so the confirmation can name it instead of saying
    # "<your-domain>". The *rule* for where a slug goes stays in `agency_host`:
    # the template is built here and the page only substitutes, so the two
    # cannot drift into disagreeing about the shape of an agency hostname.
    plain_host = ''
    try:
        plain_host = ctx['_get_service_domain'](ctx['load_settings'](), KEY) or ''
    except (KeyError, TypeError):
        plain_host = ''

    ram_total, ram_available = _memory_bytes()
    by_ram = atlas_instances.instances_that_ram_allows(
        ram_available, 4 * atlas_instances.GIB)
    by_disk = atlas_instances.instances_that_fit(
        size_gb or 50, instances, budget) if (size_gb or 50) else 0
    which, how_many = atlas_instances.binding_constraint(by_disk, by_ram)

    gb = atlas_instances.GIB
    return {
        'instances': len(instances),
        'budget_gb': round(budget / gb, 1),
        'committed_gb': round(committed / gb, 1),
        'remaining_gb': round(max(0, budget - committed) / gb, 1),
        # What dynamic deployments share. Equal to `remaining_gb` today, and a
        # separate name because they answer different questions: one is "how
        # much is left to give away", the other "how much can this deployment
        # grow into".
        'pool_gb': round(pool / gb, 1),
        'dynamic_instances': dynamic,
        'reserved_gb': round(reserved / gb, 1),
        'floor_gb': atlas_instances.DEFAULT_FLOOR_GB,
        # ⚠️ The bounds the single-instance card used to enforce, carried
        # across rather than dropped when the two paths merged: a floor
        # because ATLAS ships ~570 MB before anything is uploaded, and the
        # 85% ceiling so a reservation cannot take the whole disk.
        'min_gb': int(STORE_MIN_BYTES / gb),
        'max_gb': round(store_ceiling_bytes(free, 0) / gb, 1),
        'disk_free_gb': round(free / gb, 1),
        'ram_total_gb': round(ram_total / gb, 1),
        'ram_available_gb': round(ram_available / gb, 1),
        'per_instance_peak_gb': round(
            atlas_instances.INSTANCE_RAM_PEAK_BYTES / gb, 2),
        'by_disk': by_disk,
        'by_ram': by_ram,
        'binding': which,
        'room_for': how_many,
        'plain_host': plain_host,
        'host_template': atlas_instances.agency_host(plain_host, '{slug}')
        if plain_host else '',
        # GH #206: ':PORT' when the operator moved Caddy off 443, else ''. Links
        # only; `hostFor` stays the bare host Caddy's site address uses.
        'https_suffix': _pub_host(ctx, '_', None)[1:],
        'may_deploy_plain': atlas_instances.may_deploy_plain(instances),
        # ⚠️ So the page can refuse a duplicate slug before anything is
        # recorded. The server refuses it too — this is the courtesy, not
        # the control.
        'slugs': [i.get('slug') for i in instances if i.get('slug')],
    }


def _pool_gb(ctx, instances):
    """The pool, in GB. One place, so the screen and the validator agree."""
    total, free = _disk_free(install_base(ctx))
    floor = int(atlas_instances.DEFAULT_FLOOR_GB * atlas_instances.GIB)
    committed = atlas_instances.committed_bytes(instances)
    non_atlas = max(0, total - free - committed)
    budget = atlas_instances.budget_bytes(total, non_atlas, floor)
    return atlas_instances.pool_bytes(budget, instances) / atlas_instances.GIB


def fits_here(ctx, size_gb, instances=None):
    """`(ok, error)` for one requested size against this box's budget."""
    instances = load_instances(ctx) if instances is None else instances
    total, free = _disk_free(install_base(ctx))
    floor = int(atlas_instances.DEFAULT_FLOOR_GB * atlas_instances.GIB)
    reserved = atlas_instances.committed_bytes(instances)
    non_atlas = max(0, total - free - reserved)
    budget = atlas_instances.budget_bytes(total, non_atlas, floor)
    return atlas_instances.fits(size_gb, instances, budget)


def _memory_bytes(path='/proc/meminfo'):
    """`(total, available)` from /proc/meminfo, or `(0, 0)`.

    The path is a parameter so this can be checked against a real
    meminfo body on a machine that has none.

    ⚠️ `MemAvailable`, not `MemFree`. Free memory on a box running eight stacks
    is near zero because the page cache holds the rest, and planning against it
    would refuse every instance the box could comfortably run.
    """
    try:
        with open(path) as fh:
            fields = {}
            for line in fh:
                name, _, rest = line.partition(':')
                digits = rest.strip().split(' ')[0]
                if digits.isdigit():
                    fields[name] = int(digits) * 1024
        return fields.get('MemTotal', 0), fields.get('MemAvailable', 0)
    except (OSError, ValueError):
        return 0, 0


# --------------------------------------------------------------------------- #
# Per-instance jobs and version drift (W216)
# --------------------------------------------------------------------------- #


def instance_job_key(inst):
    """The job slot and lock for one deployment.

    ⚠️ `job_start` creates a slot lazily for any key, so instances get their own
    locks without being registered as modules — which they cannot be, because
    `register()` runs only at console import.

    ⚠️ The charset is `[a-z0-9_-]` and nothing more: the descriptor validator
    rejects anything else, so `atlas:agency-a` — the obvious first shape — would
    fail at import.
    """
    return atlas_instances.derive(inst)['job_key']


def version_drift(ctx):
    """What each deployment is running, and whether they agree.

    ⚠️ **Drift is expected here, not a fault.** Updates are deliberately manual
    (§9) and, with several agencies, will not all happen on the same day. Showing
    it is what makes a staged rollout *deliberate* rather than something
    discovered later — and it is the reason an "update all" button needs a
    per-instance result list rather than a single success flag.
    """
    projects = compose_projects_present(ctx)
    rows = [instance_status(ctx, inst, projects, probe_version=True)
            for inst in load_instances(ctx)]
    # ⚠️ Drift is measured on the *built* deployments. An unfinished one has no
    # version to disagree with, and counting its None as a version would report
    # drift on a box where every running deployment is on the same release.
    versions = sorted({r['version'] for r in rows if r['built'] and r['version']})
    return {
        'instances': rows,
        'versions': versions,
        'drifted': len(versions) > 1,
        # ⚠️ Per channel. A box following `main` must not be shown `dev`'s
        # number here, or the drift table would report every deployment as
        # behind a release its channel does not offer.
        'available': _latest_version(use_cache=True, channel=_channel_of(ctx)),
        'channel': _channel_of(ctx),
    }


def instance_status(ctx, inst, projects=None, probe_version=False,
                    settings=None):
    """Everything the console needs to say about one deployment.

    ⚠️ **`probe_version` is off by default, and that is a performance
    contract.** Asking the container its version is an HTTP round-trip with a
    five-second timeout. `detect` runs on every dashboard poll from several
    threads and must answer in under a second, so it asks only the cheap
    questions; the drift table, served by a route an operator opened
    deliberately, asks the expensive one.

    ⚠️ **`built` and `running` are different questions and both are needed.** A
    deployment that never finished has no containers and is not "stopped" — it
    is unfinished, and the action it needs is *finish*, not *start*. Collapsing
    the two is what left the operator with a claimed slug and no button.
    """
    names = atlas_instances.derive(inst)
    built = instance_is_built(ctx, inst, projects)
    # ⚠️ Asked with the same project set, so one docker call answers both.
    stranded = instance_is_stranded(ctx, inst, projects)
    running = False
    # ⚠️ **A stranded deployment is asked too (ops #1266).** Its files are out
    # of reach, its containers are not, and Docker answers the console exactly
    # as it does for a built one. Skipping the probe made `running` False for a
    # deployment that was serving, and the tile read "Stopped" over it.
    if built or stranded:
        try:
            r = ctx['probe_run'](
                ['docker', 'inspect', '--format', '{{.State.Running}}',
                 api_container(ctx, inst)],
                text=True, timeout=3,
            )
            running = (r.stdout or '').strip() == 'true'
        except Exception:
            running = False
    return {
        'slug': names['slug'],
        'name': names['name'],
        'mode': inst.get('mode'),
        'size_gb': inst.get('size_gb'),
        'port': names['port'],
        'built': built,
        'running': running,
        # ⚠️ **Containers up, files unreachable.** Without this the row reads
        # "not deployed" over a deployment that is serving, and the only
        # control offered is the one that would build a second copy of it.
        'stranded': stranded,
        # ⚠️ Both versions, when asked. They agree on a healthy deployment;
        # when they do not, the running one is the truth and the difference is a
        # rebuild that did not take.
        # ⚠️ From the record. The deployment's own `.env` has it too, but the
        # record is what the page edits and what survives a container that is
        # not running.
        'agency_name': inst.get('agency_name') or '',
        # Certificate renewal (W458), on unless the operator turned it off.
        'renewal_enabled': atlas_renewal.enabled(inst),
        # ops #1825: the database backup before Update. On unless the operator turned it off.
        'backup_enabled': atlas_backup.enabled(inst),
        # ops #1416: "Authentik administrators are also ATLAS administrators".
        # On unless the operator turned it off; the problem line is read from
        # the stored guard answer, never probed (like the admin group's).
        'authentik_admins_on': atlas_access.global_admins_wanted(inst),
        'authentik_admins_problem': authentik_admins_problem(settings, inst),
        'version': _installed_version(ctx, inst),
        'running_version': (_running_version(ctx, inst)
                            if running and probe_version else None),
        # ⚠️ From the record, never probed: see `_record_agency_group_state`.
        # `settings` is passed by the page's route; a caller that does not
        # pass it is not asking about the group, and gets None.
        'admin_group_problem': agency_group_problem(settings, inst),
        # ops #1151: a deployment behind Authentik that does not read the signed
        # token yet says so on its row. Asked only by the page's route (it
        # passes `settings`), and only of a built deployment: two file reads.
        'admin_signin_problem': (
            atlas_signed_identity.card_note(instance_paths(ctx, inst)['dir'],
                                            env_keys_compose_passes)
            if built and settings is not None else None),
    }


#: Every field a deployment row carries, declared rather than implied.
#:
#: ⚠️ **A missing one is `undefined` in the browser, not an error.** JavaScript
#: renders it falsy and moves on, so the page said "stopped  version unknown"
#: over a deployment that was up — for as long as it took somebody to notice and
#: say so. A name in this list is a promise the route keeps and the page may
#: rely on; `test_atlas_route_contract.py` holds both halves to it.
INSTANCE_FIELDS = ('slug', 'name', 'mode', 'size_gb', 'port', 'built',
                   'running', 'stranded', 'version', 'running_version',
                   'agency_name', 'renewal_enabled', 'backup_enabled', 'authentik_admins_on',
                   'authentik_admins_problem', 'admin_group_problem',
                   'admin_signin_problem', 'latest',
                   'update_available', 'paths')


def update_available_for(installed, latest):
    """Whether this deployment has a newer release to move to.

    ⚠️ **Computed here, not in the browser.** The comparison is on a tuple of
    integers, never on the string: `0.10.0` sorts before `0.9.0`
    alphabetically, which would stop offering updates at the tenth release of
    any series and do it silently. `_parse_version` already gets that right and
    is tested; a second implementation in JavaScript would be a second chance to
    get it wrong.

    ⚠️ **False when either version is unknown.** An unreachable GitHub leaves
    `latest` empty, and a badge is a claim — "nothing to do here" is not
    something a failed check has earned. Absence of a badge means "no newer
    release established", which is the honest reading of both cases.
    """
    here, there = _parse_version(installed), _parse_version(latest)
    return bool(here and there and there > here)


def instances_payload(ctx, size_gb=None):
    """Exactly what the deployments card needs to draw itself.

    ⚠️ **`instance_status` existed and the route did not use it.** Chunk 8 wired
    it into `detect` and `version_drift` and left `instances_view` returning the
    bare record plus `built` — so every row rendered *"stopped  version
    unknown"* over a deployment that was up, healthy and reachable. Measured on
    the box 2026-09-18: `takmdm-corona-api-1` up 8 minutes, `docker inspect`
    saying `true`, `VERSION` reading 1.47.3, and the page saying stopped.

    ⚠️ **The node harness could not catch it**, and that is the lesson. It feeds
    `renderInstances` a hand-written object carrying `running` and `version` —
    a contract the server did not keep. A harness that invents its input tests
    the page against a server that does not exist, so the guard for this is a
    test that reads the page's own property accesses and checks them against
    *this* function's output.
    """
    projects = compose_projects_present(ctx)
    # ⚠️ Asked once for the whole box, not once per deployment. It is a GitHub
    # call behind a 15-minute cache, and the allowance is 60 an hour per IP — a
    # box with five agencies polling this route would spend it on one page.
    latest = _latest_version(use_cache=True, channel=_channel_of(ctx))
    settings = ctx['load_settings']()
    return {
        'instances': [
            dict(inst,
                 # ⚠️ No `probe_version`: this route is polled while the page is
                 # open, and an HTTP round-trip per deployment with a
                 # five-second timeout would make the card slower the more
                 # agencies a box has. The checkout's version is what the row
                 # shows; the drift table asks the containers.
                 **instance_status(ctx, inst, projects, settings=settings),
                 latest=latest,
                 update_available=update_available_for(
                     _installed_version(ctx, inst), latest),
                 paths={k: instance_paths(ctx, inst)[k]
                        for k in ('dir', 'vhost', 'compose_project')})
            for inst in load_instances(ctx)
        ],
        'capacity': capacity_facts(ctx, size_gb=size_gb),
        # ⚠️ **The one job an operator has, asked at box level.** While a root
        # key is on this server, anyone who reaches the machine can impersonate
        # any of that deployment's devices and the only remedy is setting every
        # tablet up again. A per-deployment banner is easy to scroll past; a
        # list is not.
        'root_keys': root_key_holders(ctx, projects),
    }


def caddy_sites(settings, plain_host):
    """One entry per deployment, for the console's Caddyfile generator (W216).

    ⚠️ **Exactly one entry on a box with a single deployment**, carrying the same
    host, upstream and CA path the generator used before this existed — so the
    emitted Caddyfile is unchanged there. That property is what makes this safe
    to land on a live box: a Caddyfile that differs by one character takes every
    vhost on the machine with it, not just ATLAS's.

    Each agency needs its own device CA path, because `client_auth` verifies
    against exactly one trust pool: pointing two agencies at one file would have
    Caddy accept either agency's devices at either agency's hostname.
    """
    ctx = {'load_settings': lambda: settings}
    sites = []
    for inst in load_instances(ctx):
        slug = (inst or {}).get('slug')
        port = (inst or {}).get('port') or atlas_instances.BASE_PORT
        sites.append({
            'slug': slug,
            'host': atlas_instances.agency_host(plain_host, slug),
            'upstream': f'127.0.0.1:{port}',
            # ⚠️ **Describes, never writes (W230).** This used to call
            # `sync_device_ca_for_caddy` here — a privileged write, from the
            # function whose job is to render a config, with a `ctx` it had
            # built itself out of nothing. When that write failed the path
            # came back None, the `:8449` block was quietly omitted, and the
            # deploy log still said "Devices: https://…:8449 (mutual TLS)".
            # Staging is now `deploy`'s job and failing is fatal there.
            'ca_path': device_ca_path(inst) if _ca_is_staged(inst) else None,
        })
    return sites


def api_container(ctx=None, inst=None):
    """The API container of one deployment.

    ⚠️ `API_CONTAINER` is the *plain* deployment's, and it was the answer
    everywhere: logs, exec, the running-version probe, the tile's liveness
    check. On a box whose only deployment is an agency, every one of those
    reports on a container that does not exist — so the console says ATLAS is
    down, shows no logs, and offers an update for a checkout it is not reading.
    """
    if not (inst or {}).get('slug'):
        return API_CONTAINER
    return '%s-api-1' % instance_paths(ctx, inst)['compose_project']


def compose_projects_present(ctx=None):
    """Compose projects that have containers on this box, running or not.

    ⚠️ **One docker call for every deployment, not one each.** This is read on
    every poll of the instances route, and a subprocess per agency would make
    the page slower the more agencies a box has — exactly backwards.
    """
    rc, out = _run_root(
        ['docker', 'ps', '-a', '--format', '{{.Label "com.docker.compose.project"}}'])
    if rc != 0:
        return set()
    return {line.strip() for line in (out or '').splitlines() if line.strip()}


def instance_is_built(ctx, inst, projects=None):
    """Whether a recorded deployment actually exists, rather than merely being
    recorded.

    ⚠️ **A directory is not a deployment.** The first version asked only whether
    the install directory existed, which is true the moment the clone succeeds —
    so a deploy that cloned and then failed at `docker compose up` reported
    itself as built, and the page offered no way to finish it. The containers are
    the thing that makes it a deployment; the checkout is a step along the way.
    """
    paths = instance_paths(ctx, inst)
    if not os.path.isdir(paths['dir']):
        return False
    known = projects if projects is not None else compose_projects_present(ctx)
    return paths['compose_project'] in known


def _store_mount(ctx, inst=None):
    return instance_paths(ctx, inst)['store']


#: The Postgres image runs as uid/gid 70 and refuses to start unless its data
#: directory is owned by that user with mode 0700. Measured on the box, not
#: assumed: `postgres:16-alpine` → `70:70`, `drwx------`.
STORE_PG_UID = 70
STORE_PG_GID = 70

#: What the compose project calls its Postgres volume. ⚠️ A Compose project
#: name prefix: the directory is `atlas` on the box but the project is `takmdm`,
#: because compose takes the name from the repository directory inside it.
STORE_PG_VOLUME = 'takmdm_pgdata'


def _broker_script():
    """The privileged broker, found the way `CONFIG_DIR` is: relative to here.

    `modules/atlas.py` sits one directory below the console, so the broker is
    `../broker/takwerx_broker.py`. Returns None on a box that has none, which
    is every root-era install.
    """
    console = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    path = os.path.join(console, 'broker', 'takwerx_broker.py')
    return path if os.path.isfile(path) else None


def _chown_priv(path, uid, gid):
    """Give `path` to `uid:gid`. Returns an error string, or None.

    ⚠️ **The PATH shim is not enough, and assuming it was cost two failed
    deploys.** `/opt/infratak/.shims/chown` only routes arguments under
    `/etc /opt /usr /var /run /boot /swapfile`; a path in the console's own
    home falls straight through to `/usr/bin/chown`, which cannot give a
    directory away. The broker itself *does* allow it — verified by calling
    it directly — so the fix is to stop going through the shim for this.

    ⚠️ **`os.chown` first, for a root-era console**, where there is no
    broker at all and the direct call is correct.

    ⚠️ There is no `ctx` seam for this yet. Upstream is already exporting
    `ctx['_proxy_auth_secret']` after the same kind of gap; this belongs on
    the same list, and the PR body asks for it.
    """
    try:
        if hasattr(os, 'geteuid') and os.geteuid() == 0:
            os.chown(path, uid, gid)
            return None
    except OSError as exc:
        return 'could not set ownership on %s: %s' % (path, exc)

    broker = _broker_script()
    if broker is None:
        return ('%s must be owned by uid %d and this console is neither root '
                'nor has a broker to ask.' % (path, uid))
    rc, out = _run_root(
        ['python3', broker, 'exec', '--', 'chown', '-R',
         '%d:%d' % (uid, gid), path], timeout=120)
    if rc != 0:
        return 'could not set ownership on %s: %s' % (path, out.strip()[:200])
    return None


def _rm_priv(path, inside):
    """Delete a tree the console may not own. Returns an error string, or None.

    ⚠️ **The containers own most of what a deployment writes.** `pgdata` is
    uid 70 and `0700`; `artifacts/` and `cache/` are the application's uid.
    The console can descend into them and cannot unlink their contents, so
    `shutil.rmtree` fails and — measured on the box — so does `rm -rf`
    through the PATH shim, which only routes `/etc /opt /usr /var /run /boot
    /swapfile` and lets a home path through to `/usr/bin/rm`.

    ⚠️ **`inside` is not decoration.** This ends in `rm -rf` as root, so
    the caller states the directory the target must live under and anything
    else is refused before the broker is asked. The paths come from
    `instance_paths` and the slug is `^[a-z]{1,32}$`, so this should be
    unreachable — which is exactly when a guard is worth having.
    """
    root = inside.rstrip('/') + '/'
    if not path.startswith(root) or '..' in path.split('/'):
        return 'refusing to delete %s: it is not inside %s' % (path, inside)
    if not os.path.isdir(path) and not os.path.isfile(path):
        return None

    try:
        shutil.rmtree(path)
        return None
    except OSError:
        pass

    broker = _broker_script()
    if broker is None:
        return ('could not remove %s and this console is neither root nor has '
                'a broker to ask.' % path)
    rc, out = _run_root(['python3', broker, 'exec', '--', 'rm', '-rf', path],
                        timeout=300)
    # ⚠️ Checked, not trusted. W205's uninstall reported success over a
    # device CA and a database it had left on disk.
    if rc != 0 or os.path.exists(path):
        return 'could not remove %s: %s' % (path, out.strip()[:200])
    return None


def _run_root(argv, timeout=120):
    """(rc, output). Runs as the console already does — root, no shell."""
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout or '') + (p.stderr or '')
    except Exception as exc:
        return 1, str(exc)


def ensure_store(ctx, size_bytes, plog, mode=None, inst=None):
    """Create the directories a deployment keeps its data in. Error, or None.

    ⚠️ **This was a loop-mounted ext4 image and is now four directories
    (W230).** The old version wrote `/var/lib/<name>/store.img`, ran
    `fallocate`/`truncate`, `mkfs.ext4`, `resize2fs`, `e2fsck` and `losetup`,
    and installed three systemd `.mount` units. None of that is available to
    an unprivileged console, and upstream's review named the design itself
    rather than the permissions: *"a root-mounted filesystem image whose file
    the unprivileged console can write is exactly the kind of thing the broker
    exists to prevent."* They are right — a console that can write the image
    and have root mount it can hand root a filesystem of its choosing.

    ⚠️ **So capacity is no longer enforced at runtime, and that is a real
    loss taken deliberately.** `size_gb` remains a commitment the box plans
    against — `fits_here` still refuses an over-commitment at deploy — but
    nothing now stops a deployment growing past it and crowding its
    neighbours. The alternative was asking upstream to broker the whole loop
    lifecycle, which is more privilege for a property we can get back later.

    `size_bytes` and `mode` are kept in the signature: the size is recorded
    and planned against, and callers should not have to change shape for a
    storage decision.
    """
    paths = instance_paths(ctx, inst)
    store = paths['store']

    # ⚠️ Created as the console, not as root. Everything here lives under
    # the console's own install directory, so ordinary `makedirs` is the whole
    # of it — no broker, no allowlist, no privileged path.
    wanted = [store, paths['artifacts'], paths['cache'],
              posixpath.join(store, 'pgdata')]
    for path in wanted:
        try:
            os.makedirs(path, exist_ok=True)
        except OSError as exc:
            return 'could not create %s: %s' % (path, exc)

    plog('  ✓ Store directories ready under %s' % paths['dir'])
    if mode == MODE_FIXED:
        # ⚠️ Said out loud rather than quietly dropped. An operator who chose
        # "fixed" asked for a reservation and is no longer getting one; the
        # number still governs what the box will let them commit.
        plog('  ⚠ %0.1f GB is a commitment this box plans against, not a '
             'reservation on disk.' % (size_bytes / GIB))
        plog('    Nothing stops this deployment growing past it.')

    pgdir = posixpath.join(store, 'pgdata')
    # ⚠️ **No chown at all, and the first attempt to keep one was wrong.**
    #
    # `postgres:16-alpine` runs as uid 70 and refuses to start unless it owns
    # its data directory, so this chowned `pgdata` to 70 through the shimmed
    # `chown`. That failed on the box: the shim only routes paths under
    # `/etc /opt /usr /var /run /boot /swapfile`, so a path in the console's
    # own home falls straight through to `/usr/bin/chown` and the console
    # cannot give a directory away. *"Operation not permitted"*, measured.
    #
    # Widening the shim to broker chowns anywhere under `/home` is a large
    # grant for a small need. Running the database as the console's own uid
    # instead — the same thing the api container already does — needs no
    # privilege and no broker change: the directory is owned by the only user
    # that touches it. See `_COMPOSE_OVERRIDE`.
    # ⚠️ **Not chmod'd either, and that would have failed on the *second*
    # deploy.** Postgres runs as root, chowns its data directory to uid 70 and
    # sets 0700 itself — measured: after one start the directory is
    # `drwx------ 70 70`. A `chmod` here works on a fresh deployment, where
    # the console still owns the directory, and is `EPERM` on every re-deploy
    # and every update afterwards. Creating it is the whole job.

    err = _bind_pg_volume(pgdir, plog, volume=paths['pg_volume'])
    if err:
        return err
    return None


def remove_store(ctx, plog, inst=None):
    """Undo `ensure_store`. Returns what it did, and any errors.

    ⚠️ **Most of this function was unmounting, and there is nothing left to
    unmount (W230).** It used to disable three systemd units, `umount` three
    paths (falling back to `umount -l`), delete the unit files, `losetup -d`
    the loop device and remove the image. The store is now a directory tree
    the console owns, so deleting it is deleting it.

    ⚠️ **The named volume still goes first.** It is only a pointer at
    `pgdata`, but leaving it behind makes the next deploy refuse —
    `_bind_pg_volume` rejects a volume that already exists pointing somewhere
    unexpected, which is exactly the right behaviour and exactly what a
    half-finished teardown would trigger.

    ⚠️ **Still best-effort and still idempotent.** An uninstall has to be
    re-runnable after a partial failure, and a clean box must produce no
    errors. That was W205's lesson — uninstall reported success while leaving
    the device CA and the Postgres directory behind — and it survives the
    simplification.
    """
    did, errs = [], []
    paths = instance_paths(ctx, inst)
    volume = paths['pg_volume']

    rc, out = _run_root(['docker', 'volume', 'rm', '-f', volume])
    if rc == 0:
        did.append('Docker volume %s removed' % volume)

    # ⚠️ Every one of these is owned by a container, not by the console:
    # `pgdata` by uid 70, `artifacts` and `cache` by the application's uid.
    # All three go through the same privileged removal.
    for path in (paths['store'], paths['artifacts'], paths['cache']):
        if not os.path.exists(path):
            continue
        err = _rm_priv(path, paths['dir'])
        if err:
            errs.append(err)
        else:
            did.append('%s removed' % path)

    return did, errs


def _bind_pg_volume(pgdir, plog, volume=None):
    """Back the Postgres named volume with a bind into the store.

    ⚠️ **Proven against a real Docker before it was written here.** Compose
    warns — *"volume already exists but was not created by Docker Compose"* — and
    then uses it anyway, and Postgres initialises into the bind target correctly.
    That warning appears in the deploy log and is expected; the alternative was
    editing `docker-compose.yml`, which belongs to the repository the operator
    releases rather than the one this module lives in.

    Left alone if it already points where it should: recreating a volume Postgres
    has data in would be the one genuinely destructive thing in this feature.
    """
    volume = volume or STORE_PG_VOLUME
    rc, out = _run_root(
        ['docker', 'volume', 'inspect', volume, '--format', '{{.Options.device}}'])
    if rc == 0:
        if out.strip() == pgdir:
            plog(f'  ✓ {volume} already backed by the store')
            return None
        where = out.strip() or "Docker's own directory"
        return (
            f'{volume} already exists and points at {where}. '
            f'Remove it before reserving a store — otherwise the database '
            f'would sit outside the reservation while the console reported it '
            f'inside.'
        )

    rc, out = _run_root([
        'docker', 'volume', 'create', '--driver', 'local',
        '-o', 'type=none', '-o', f'device={pgdir}', '-o', 'o=bind',
        volume,
    ])
    if rc != 0:
        return f'could not create {volume}: {out.strip()[:300]}'
    plog(f'  ✓ {volume} backed by {pgdir}')
    return None


def _bridge_gateway(project='takmdm'):
    """The address Caddy appears as from inside this deployment's container.

    Caddy runs on the host and reaches the application through Docker's bridge,
    so the peer the application sees is the network's gateway — 172.24.0.1 on the
    reference box, but the subnet is assigned by Docker and differs per host.

    ⚠️ **Falls back to the whole RFC1918 space rather than to nothing.** A wrong
    guess here locks an operator out of their own console; a broad value still
    refuses a request arriving from a public address, which is the case worth
    closing. The narrow value is an optimisation, not the control.

    ⚠️ Asked of the *network*, not of a running container: on a first install
    the network exists before the application does, and on a redeploy the
    container may be down.

    ⚠️ **Per deployment.** `takmdm_default` was hardcoded, so an agency always
    took the fallback and never narrowed — the S-1 mitigation quietly not
    applying to exactly the deployments a box gains from here on. Not a lockout,
    which is why nothing would have reported it.
    """
    network = '%s_default' % project
    try:
        r = subprocess.run(
            ['docker', 'network', 'inspect', '-f',
             '{{range .IPAM.Config}}{{.Subnet}}{{end}}', network],
            capture_output=True, text=True, timeout=30,
        )
        subnet = (r.stdout or '').strip()
        if r.returncode == 0 and '/' in subnet:
            return subnet
    except Exception:
        pass
    return _TRUSTED_FALLBACK


#: The group Authentik creates for itself, and the one the module binds the
#: ATLAS application to. ⚠️ Deliberately not an invented name: the documented
#: objection to ATLAS checking a group at all was that a required group is "a
#: bootstrap nobody could complete". That is true of `takmdm-admins`, which no
#: Authentik has, and false of this one — Authentik creates it and whoever
#: installed ATLAS is necessarily in it.
ADMIN_GROUP = 'authentik Admins'


#: What the container calls this host. Mapped to the bridge gateway by ATLAS's
#: own docker-compose; named here because this is the end that writes it.
MAIL_HOST_FROM_CONTAINER = 'host.docker.internal'

#: Prefix on every comment line this writes, so the next run takes its own
#: block out again before writing a fresh one.
MAIL_MARKER = '# W194.'


def _push_email_relay(ctx, dirpath, plog):
    """Tell ATLAS where InfraTAK's Email Relay is, and who it sends as (W194).

    ⚠️ **No credential crosses this line, and none ever should.** The relay
    is Postfix on this host with `mynetworks` covering the Docker bridge, so a
    container hands it a message and Postfix authenticates onward using the
    provider password in `/etc/postfix/sasl_passwd`. Copying that password into
    ATLAS's `.env` would put a live SMTP credential in plaintext on disk for no
    gain at all — the relay does not want it — and would undo the ATLAS audit
    finding (M-5) that sealed outbound credentials in the first place.

    ⚠️ **Cleared when the relay is gone**, not merely left behind. A stale
    from-address is what ATLAS uses to decide the relay looks configured, so
    leaving it would make the console promise a relay that has been uninstalled.
    """
    env_path = os.path.join(dirpath, '.env')
    # ⚠️ **Let it raise (W240).** This swallowed the PermissionError from
    # a root-owned `.env` and returned the same False it returns for
    # "nothing needed changing" -- so a deploy that had wired up neither the
    # admin group nor the proxy-auth secret still printed a tick. Every
    # caller reaches this *after* the deploy wrote the file, so an
    # unreadable or missing `.env` here is a fault, not a state to live with.
    with open(env_path, 'r') as f:
        body = f.read()

    relay = (ctx['load_settings']() or {}).get('email_relay') or {}
    from_addr = (relay.get('from_addr') or '').strip()

    wanted = {
        'TAKMDM_INFRATAK_MAIL_HOST': MAIL_HOST_FROM_CONTAINER if from_addr else '',
        'TAKMDM_INFRATAK_MAIL_PORT': '25' if from_addr else '',
        'TAKMDM_INFRATAK_MAIL_FROM': from_addr,
    }

    # ⚠️ The comment lines carry the marker too, so they come out with the
    # values. Without that they survived the filter and a fresh block was
    # appended beside them on every deploy and every update — an .env growing
    # four comment lines a release, and a function that never reported
    # 'nothing changed' and so restarted the api container every time. Found
    # by running it twice against a temporary file rather than by reading it.
    lines = [l for l in body.splitlines()
             if not any(l.startswith(k + '=') for k in wanted)
             and not l.startswith(MAIL_MARKER)]
    if from_addr:
        # ⚠️ Trailing blanks trimmed before the separator goes back on.
        # Filtering the block out leaves the blank line that preceded it, so
        # each run added another one — the file never settled, the function
        # reported a change every time, and the api container was restarted
        # on every update for a value that had not moved.
        while lines and not lines[-1].strip():
            lines.pop()
        lines.append('')
        lines.append(MAIL_MARKER + ' InfraTAK\'s Email Relay, for ATLAS to inherit.')
        lines.append(MAIL_MARKER + ' Postfix on this host accepts mail from the')
        lines.append(MAIL_MARKER + ' Docker bridge unauthenticated, so there is')
        lines.append(MAIL_MARKER + ' deliberately no username or password here:')
        lines.append(MAIL_MARKER + ' the provider credential stays in')
        lines.append(MAIL_MARKER + ' /etc/postfix/sasl_passwd where Postfix uses it.')
        for key, value in wanted.items():
            lines.append(key + '=' + value)

    updated = '\n'.join(lines).rstrip('\n') + '\n'
    if updated == body:
        return False
    with open(env_path, 'w') as f:
        f.write(updated)
    if from_addr:
        plog('✓ ATLAS can inherit the Email Relay (sending as %s)' % from_addr)
    else:
        plog('ℹ No Email Relay configured, so ATLAS has nothing to inherit')
    return True


#: ATLAS's own setting for "Use InfraTAK's email configuration".
RELAY_CHOICE_KEY = 'smtp.use_infratak_relay'

#: Runs inside the api container, through ATLAS's own session and model.
#: Prints one `relay-choice:` line saying what it found or did.
_SEED_RELAY_CHOICE = '''
from app.db.base import SessionLocal
from app.db.models import AppSetting
KEY = %r
with SessionLocal() as s:
    host = s.get(AppSetting, 'smtp.host')
    if s.get(AppSetting, KEY) is not None:
        print('relay-choice: kept')
    elif host is not None and (host.value or '').strip():
        print('relay-choice: own-smtp')
    else:
        s.add(AppSetting(key=KEY, value='true', updated_by='infra-TAK'))
        s.commit()
        print('relay-choice: ticked')
''' % RELAY_CHOICE_KEY


def _seed_relay_choice(ctx, plog, inst=None):
    """Tick ATLAS's "Use InfraTAK's email configuration", once (#155).

    ⚠️ **Seeded, never written.** The box is the operator's (CLAUDE.md,
    "Third-party app config is operator-owned"). It is ticked only while no
    row exists for it at all, and ATLAS writes that row, ticked or not, the
    first time anyone saves its Email page. So a deliberate untick is a
    stored `""`, and this leaves it alone on every update after.

    ⚠️ An ATLAS that already holds its own SMTP host is left alone too. That
    is an operator who saved the Email page on a release older than the box,
    and switching them onto the relay would reroute mail they set up by hand.

    Only while the relay is configured, and after `_push_email_relay` has
    handed ATLAS the address: ticking it with nothing to inherit would make
    ATLAS send through a relay that is not there.
    """
    relay = (ctx['load_settings']() or {}).get('email_relay') or {}
    if not (relay.get('from_addr') or '').strip():
        return
    out = _compose_exec(ctx, ['python', '-c', _SEED_RELAY_CHOICE],
                        timeout=60, inst=inst) or ''
    if 'relay-choice: ticked' in out:
        plog('✓ ATLAS set to use InfraTAK\'s Email Relay (Admin → Email)')
    elif 'relay-choice:' not in out:
        # Not fatal: the relay is still offered, it just starts unticked.
        plog('⚠ Could not set ATLAS to use the Email Relay; tick "Use '
             'InfraTAK\'s email configuration" in Admin → Email')


def admin_groups_for(inst=None, global_group=None, include_global=True):
    """The groups that may administer one deployment, most specific first.

    ⚠️ **`include_global=False` (ops #1416) leaves the global group out.** The
    operator switched "Authentik administrators are also ATLAS administrators"
    off and the lockout guard passed, so only the agency's own group (none, for
    the plain deployment) is managed. The groups the operator added stay on the
    line through `merged_admin_groups`.

    ⚠️ **Both, and in that order.** The agency's own administrators and the
    global administrators are alternatives — never the same person — so
    requiring both would mean nobody, and requiring only the global one would
    turn every agency administrator away from the console Authentik had just
    let them into.

    ⚠️ The plain deployment gets only the global group, exactly as it has. Its
    "agency" is the box, and inventing `atlas-admins` for it would be a group
    nobody is in and a silent lockout on every deployed box.
    """
    names = []
    slug = atlas_instances.derive(inst)['slug']
    if slug:
        names.append(atlas_instances.derive(inst)['admin_group'])
    if include_global:
        names.append(global_group or ADMIN_GROUP)
    return names


def global_admin_group(ak_url, ak_headers, plog=None):
    """Authentik's superuser group, by what it *is* rather than what it is called.

    ⚠️ **Resolved, not assumed.** `authentik Admins` is the default name and an
    operator may rename it; every deployment on the box would then require a
    group that does not exist, and the first one to notice would be an
    administrator locked out of the console they would use to fix it. Falls back
    to the name only when the question cannot be asked.

    ⚠️ **Never the certificate-renewal group.** It is a superuser group too
    (only a superuser can make a token for another user), and it sorts before
    `authentik Admins`. Picked first, it became every deployment's admin group
    on the next update, and ATLAS turned away every administrator: only the
    renewal service account is in it (ops #510).
    """
    import urllib.request as _urlreq

    try:
        req = _urlreq.Request(f'{ak_url}/api/v3/core/groups/?page_size=200',
                              headers=ak_headers)
        body = json.loads(_urlreq.urlopen(req, timeout=10).read().decode())
    except Exception:
        return ADMIN_GROUP
    # ⚠️ **Not just the first superuser group.** ATLAS certificate renewal adds
    # a second one for its service account, and on the first box that had it,
    # it came back first: ATLAS then required "atlas-sample-admins or ATLAS
    # certificate renewal" and every administrator was refused. A service
    # account's group is never the people's group, and the default name wins
    # whenever it is still there.
    people = [g.get('name') for g in body.get('results', [])
              if g.get('is_superuser') and g.get('name')
              and g.get('name') != atlas_renewal.GROUP_NAME]
    if ADMIN_GROUP in people:
        return ADMIN_GROUP
    return people[0] if people else ADMIN_GROUP


def _global_admin_group(ctx):
    """Authentik's superuser group name, or the default when it cannot be asked.

    ⚠️ Wrapped so `deploy` and `_run_update` do not each have to assemble an
    Authentik client to ask one question — and so a box with no Authentik at all
    still gets a sensible value rather than an exception on a path that has
    nothing to do with identity.
    """
    try:
        settings = ctx['load_settings']()
        token = (ctx['_get_authentik_env_value'](settings, 'AUTHENTIK_TOKEN') or
                 ctx['_get_authentik_env_value'](settings, 'AUTHENTIK_BOOTSTRAP_TOKEN'))
        if not token:
            return ADMIN_GROUP
        return global_admin_group(
            ctx['_get_authentik_api_url'](settings),
            {'Authorization': 'Bearer %s' % token,
             'Content-Type': 'application/json'})
    except Exception:
        return ADMIN_GROUP


def remove_agency_admin_group(ctx, inst, plog=None):
    """Delete this deployment's admin group. Returns a note, or None.

    ⚠️ **The counterpart `ensure_agency_admin_group` never had.** Removing a
    deployment deregistered its application and provider and left
    `atlas-<slug>-admins` behind — found on the box with `atlas-testing-admins`
    still present long after that deployment was gone. An orphaned group
    grants nothing, which is precisely why nobody notices it: it accumulates
    one per teardown, and the next deployment that reuses the slug silently
    inherits whatever members the old one had.

    ⚠️ **Matched by exact name, and only for an agency.** The plain
    deployment has no group of its own — it uses the global administrators —
    so a slug-less instance returns immediately. Without that, a teardown of
    the plain deployment could delete the group every agency relies on.

    ⚠️ **Members are reported, not preserved.** The group is this
    deployment's and goes with it; saying how many people were in it is what
    lets an operator put them back somewhere if that was a mistake.
    """
    import urllib.request as _urlreq
    from urllib.parse import quote as _q

    names = atlas_instances.derive(inst)
    if not names['slug']:
        return None
    group_name = names['admin_group']

    try:
        settings = ctx['load_settings']()
        token = (ctx['_get_authentik_env_value'](settings, 'AUTHENTIK_TOKEN') or
                 ctx['_get_authentik_env_value'](settings, 'AUTHENTIK_BOOTSTRAP_TOKEN'))
        if not token:
            return None
        ak_url = ctx['_get_authentik_api_url'](settings)
        headers = {'Authorization': 'Bearer %s' % token,
                   'Content-Type': 'application/json'}

        def api(path, method=None):
            req = _urlreq.Request('%s/api/v3/%s' % (ak_url, path),
                                  headers=headers, method=method)
            body = _urlreq.urlopen(req, timeout=10).read().decode()
            return json.loads(body or '{}')

        # ⚠️ The access policy goes first, with the deployment. A later
        # deployment on the same slug then starts from the administrators
        # alone, not from whatever groups this one's policy held (ops #979).
        try:
            if atlas_access.remove(atlas_access.Api(ak_url, headers),
                                   names['authentik_slug']) and plog:
                plog('Authentik access policy "%s" removed'
                     % atlas_access.policy_name(names['authentik_slug']))
        except Exception as exc:
            if plog:
                plog('⚠ Authentik access policy could not be removed: %s'
                     % str(exc)[:80])

        found = api('core/groups/?name=%s' % _q(group_name))
        for group in found.get('results', []):
            # ⚠️ Exact match. Authentik's `?name=` is a filter, not an
            # identity, and `atlas-test-admins` must never resolve a teardown
            # of `atlas-testing-admins` — one is a prefix of the other, which
            # is the shape that has bitten this module repeatedly.
            if group.get('name') != group_name:
                continue
            members = len(group.get('users') or [])
            api('core/groups/%s/' % group.get('pk'), method='DELETE')
            note = 'Authentik group "%s" removed' % group_name
            if members:
                note += ' (it had %d member%s)' % (
                    members, '' if members == 1 else 's')
            if plog:
                plog(note)
            return note
        return None
    except Exception as exc:
        if plog:
            plog('⚠ Authentik group "%s" could not be removed: %s'
                 % (group_name, exc))
        return None


def ensure_agency_admin_group(ctx, inst, ak_url, ak_headers, plog=None):
    """Create this deployment's admin group and let it into this deployment.

    Returns the group's name, or None when there is nothing to do (the plain
    deployment) or the work failed. `agency_admin_group_outcome` says which.
    """
    outcome = agency_admin_group_outcome(ctx, inst, ak_url, ak_headers,
                                         plog=plog)
    if outcome and outcome['status'] in GROUP_OK:
        return outcome['group']
    return None


#: The outcomes that leave the agency's administrators able to sign in.
GROUP_OK = ('present', 'created')


def agency_admin_group_outcome(ctx, inst, ak_url, ak_headers, plog=None):
    """Create this deployment's admin group and admit it, saying what happened.

    Returns None for the plain deployment, which has no group of its own.
    Otherwise ``{'status', 'group', 'detail'}``, where status is ``present``
    (group and binding were already there), ``created`` (either was added
    now) or ``failed`` (``detail`` says which step and why).

    ⚠️ **A result, not just a log line.** A failure here used to be one `⚠`
    line in a deploy or update log that otherwise read as success, and the
    tile said nothing. An agency deployment could then run with no admin
    group, and the only symptom was its administrators being turned away.

    ⚠️ **One access policy, not a binding per group (ops #979).** Authentik
    treats separate bindings as alternatives only under `policy_engine_mode:
    any`. The Hardened posture sets `all` on every login application (its MFA
    step), and there a second group binding is a second requirement: an agency
    administrator who was not also an Authentik administrator got "Permission
    denied". `atlas_access.ensure` makes one expression policy (global admins OR
    this agency's group), binds it, and only then removes the separate "Allow
    authentik Admins" binding and any direct group binding it replaces. It means
    the same under `any` and `all`, and the global administrators keep their
    access.

    ⚠️ **Empty on purpose.** Nobody is put in the group here; that is the
    operator's decision and the only part of this that should be manual.
    """
    import urllib.request as _urlreq

    def log(msg):
        if plog:
            plog(msg)

    names = atlas_instances.derive(inst)
    if not names['slug']:
        return None
    group_name = names['admin_group']

    def outcome(status, detail=''):
        return {'status': status, 'group': group_name, 'detail': detail}

    def failed(step, exc):
        detail = '%s: %s' % (step, str(exc)[:80])
        log('  ⚠ ' + detail)
        return outcome('failed', detail)

    def api(path, data=None, method=None):
        req = _urlreq.Request(
            f'{ak_url}/api/v3/{path}',
            data=json.dumps(data).encode() if data is not None else None,
            headers=ak_headers, method=method)
        return json.loads(_urlreq.urlopen(req, timeout=10).read().decode() or '{}')

    # --- the group ---------------------------------------------------------- #
    group_pk = None
    created = False
    try:
        from urllib.parse import quote as _q
        found = api('core/groups/?name=%s' % _q(group_name))
        for group in found.get('results', []):
            if group.get('name') == group_name:
                group_pk = group.get('pk')
                break
    except Exception as exc:
        return failed('Could not look up the agency admin group', exc)

    if group_pk:
        log('  ✓ Admin group "%s" already exists' % group_name)
    else:
        try:
            # ⚠️ `is_superuser` stays false. This group administers one ATLAS,
            # not Authentik — a superuser group would hand every one of its
            # members the identity provider itself.
            group_pk = api('core/groups/', {'name': group_name,
                                            'is_superuser': False},
                           method='POST').get('pk')
            created = True
            log('  ✓ Admin group "%s" created — add this agency\'s '
                'administrators to it' % group_name)
        except Exception as exc:
            return failed('Could not create the agency admin group', exc)

    # --- and its way in ----------------------------------------------------- #
    # ⚠️ Only what is in force (ops #1416): this rewrites the same policy the
    # switch edits, and must not put back a group the operator took out.
    in_force = True
    if ctx:
        try:
            in_force = atlas_access.global_admins_in_force(ctx['load_settings'](), inst)
        except Exception:
            in_force = True
    result = atlas_access.ensure(atlas_access.Api(ak_url, ak_headers),
                                 names['authentik_slug'], add=[group_name],
                                 plog=log,
                                 admin_group=global_admin_group(ak_url, ak_headers),
                                 include_global=in_force)
    if result['status'] == 'failed':
        return outcome('failed', 'Could not admit the agency admin group: %s'
                       % result['detail'])
    return outcome('created' if created or result['status'] == 'created'
                   else 'present')


def agency_group_key(inst=None):
    """Where one deployment's admin-group answer is recorded.

    Per deployment, for the reason `access_keys` gives: one agency's group
    being fine says nothing about another's.
    """
    return atlas_instances.derive(inst)['settings_prefix'] + 'admin_group_state'


def _record_agency_group_state(ctx, inst, outcome, plog=None):
    """Remember what the last admin-group check found, for the tile.

    ⚠️ **Stored, not probed on demand,** for the reason `_record_access_state`
    gives: the tile is polled and must not wait on Authentik.
    """
    import time as _time
    if not outcome:
        return outcome
    try:
        s = ctx['load_settings']()
        s[agency_group_key(inst)] = dict(outcome, checked_at=int(_time.time()))
        ctx['save_settings'](s)
    except Exception as exc:
        if plog:
            plog('  ⚠ Could not record the admin-group state: %s' % str(exc)[:80])
    return outcome


def authentik_admins_problem(settings, inst):
    """What the row should say when the switch is off but not in force, or None.

    ⚠️ **Off that did not take is a problem to show** (ops #1416). The operator
    asked for the Authentik administrators to be out; the guard found their own
    group empty or missing, so they are still in. Silence would read as done.
    """
    if settings is None or atlas_access.global_admins_wanted(inst):
        return None
    state = settings.get(atlas_access.state_key(atlas_instances.derive(inst)['settings_prefix']))
    if isinstance(state, dict) and state.get('global_in') is True:
        return ('Authentik administrators are switched off for ATLAS, but they are '
                'still in for now: %s.' % (state.get('detail') or 'not checked'))
    return None


def agency_group_problem(settings, inst):
    """What the tile should say about this deployment's admin group, or None.

    None for the plain deployment, for an agency not checked since this
    record existed, and for one whose group is in place. ⚠️ **Skipped is a
    problem, not a pass:** a check that could not run has not shown the group
    is there.
    """
    if not atlas_instances.derive(inst)['slug']:
        return None
    state = (settings or {}).get(agency_group_key(inst))
    if not isinstance(state, dict) or state.get('status') in GROUP_OK:
        return None
    group = state.get('group') or atlas_instances.derive(inst)['admin_group']
    why = state.get('detail') or 'not checked'
    return ('Admin group "%s" could not be confirmed (%s). Press Update to '
            'check again, or create it in Authentik and bind it to this '
            'deployment\'s application.' % (group, why))


#: Written above `TAKMDM_ADMIN_GROUP`: the groups infra-TAK put there itself, so
#: the next update can tell them from groups the operator added (issue #14).
_MANAGED_ADMIN_MARK = '# infra-TAK manages these admin groups: '


def merged_admin_groups(current, managed, previously_managed=(), never=()):
    """The admin groups to write: the managed ones first, then the operator's.

    `current` is what the line holds now. A name from it stays unless infra-TAK
    put it there before (`previously_managed`) or it may never be an admin
    group (`never`). Pure, so the rule is tested without a `.env`.

    ⚠️ **`previously_managed` is what makes a rename safe.** When Authentik's
    superuser group is renamed, the old name is still on the line. Kept as if
    the operator had added it, a name that no longer means "administrator"
    would admit whoever is later put in a group of that name.
    """
    out = list(managed)
    drop = set(previously_managed) | set(never)
    for name in current:
        if name and name not in out and name not in drop:
            out.append(name)
    return out


def _last_env_value(body, key):
    """The value of the last `KEY=` line (the one docker compose uses), or ''."""
    value = ''
    for line in body.splitlines():
        if line.startswith(key + '='):
            value = line[len(key) + 1:]
    return value.strip().strip('"').strip("'")


def _last_marked(body, mark):
    value = ''
    for line in body.splitlines():
        if line.startswith(mark):
            value = line[len(mark):]
    return value


def _admin_group_names(value):
    return [n.strip() for n in (value or '').split(',') if n.strip()]


def _previously_managed_admin_groups(body, inst):
    """The names infra-TAK wrote before: the recorded ones, plus the defaults.

    A `.env` from before the record existed holds only what infra-TAK wrote or
    what the operator wrote, and the default names are the former.
    """
    names = set(_admin_group_names(_last_marked(body, _MANAGED_ADMIN_MARK)))
    names.add(ADMIN_GROUP)
    derived = atlas_instances.derive(inst)
    if derived['slug']:
        names.add(derived['admin_group'])
    return names


def _never_admin_groups(body, inst):
    """Groups that must not be on the admin line, whoever put them there.

    ⚠️ The renewal group locked every administrator out once (ops #510): only
    its service account is in it. A standard-admin group on the admin line
    makes its members full administrators, which ATLAS warns about.
    """
    names = {atlas_renewal.GROUP_NAME, atlas_roster.names(inst)['standard_group']}
    standard = _last_env_value(body, atlas_roster.ENV_GROUP)
    if standard:
        names.add(standard)
    return names


def _global_in_force(ctx, inst):
    """Whether the global administrators are in the gates now (ops #1416).

    True whenever it cannot be told: a missing answer must never read as "taken
    out", because taking a group out is the direction that can lock people out.
    """
    if ctx is None:
        return True
    try:
        return atlas_access.global_admins_in_force(ctx['load_settings'](), inst)
    except Exception:
        return True


def _read_admin_line(dirpath):
    """The names on the deployment's `TAKMDM_ADMIN_GROUP` line, or None if unreadable."""
    try:
        with open(os.path.join(dirpath, '.env'), 'r', encoding='utf-8') as fh:
            return _admin_group_names(_last_env_value(fh.read(), 'TAKMDM_ADMIN_GROUP'))
    except OSError:
        return None


def _record_global_admins_state(ctx, inst, global_in, detail):
    """Remember what the guard found, for the next writer and for the row."""
    try:
        s = ctx['load_settings']()
        s[atlas_access.state_key(atlas_instances.derive(inst)['settings_prefix'])] = {
            'global_in': bool(global_in), 'detail': detail,
            'checked_at': int(time.time())}
        ctx['save_settings'](s)
    except Exception:
        pass


def _clear_global_admins_state(ctx, inst):
    try:
        s = ctx['load_settings']()
        s.pop(atlas_access.state_key(atlas_instances.derive(inst)['settings_prefix']), None)
        ctx['save_settings'](s)
    except Exception:
        pass


def _guard_inputs(ctx, inst, dirpath, settings):
    """``(api, policy_groups, env_groups, global_group)``, or None when it cannot be asked."""
    token = _authentik_token(ctx, settings)
    if not token:
        return None
    ak_url = ctx['_get_authentik_api_url'](settings)
    headers = {'Authorization': 'Bearer %s' % token,
               'Content-Type': 'application/json'}
    env_groups = _read_admin_line(dirpath)
    if env_groups is None:
        return None
    api = atlas_access.Api(ak_url, headers)
    pol = atlas_access._find(
        api, 'policies/expression/', 'name',
        atlas_access.policy_name(atlas_instances.derive(inst)['authentik_slug']))
    policy_groups = atlas_access.parse_groups(pol.get('expression')) if pol else []
    return api, policy_groups, env_groups, global_admin_group(ak_url, headers)


def refresh_global_admins(ctx, inst, plog, dirpath=None):
    """Run the lockout guard for a deployment whose switch is off. True = global admins stay in.

    ⚠️ **Re-asked on every update (ops #1416), not only when the switch is
    pressed.** The operator's group can lose its last member, or be deleted,
    long after the switch was turned off. An update that kept the global
    administrators out then would leave ATLAS with nobody who can administer
    it, and the console is not the thing to find that out with. So the guard
    runs again, and when it fails the global administrators come back for this
    update, with a line that says why. The switch itself stays off.

    ⚠️ A question that cannot be asked (no token, Authentik down, `.env` not
    readable) keeps the last answer instead of flipping a gate on a guess.
    Nothing is asked, and nothing is recorded, while the switch is on.
    """
    if ctx is None or atlas_access.global_admins_wanted(inst):
        return True
    stored = _global_in_force(ctx, inst)
    try:
        settings = ctx['load_settings']()
        dirpath = dirpath or instance_paths(ctx, inst)['dir']
        inputs = _guard_inputs(ctx, inst, dirpath, settings)
        if inputs is None:
            plog('  ⚠ Could not check your ATLAS admin group; leaving the Authentik '
                 'administrators setting as it was')
            return stored
        api, policy_groups, env_groups, global_group = inputs
        ok, why = atlas_access.guard(api, policy_groups, env_groups,
                                     admin_group=global_group)
    except Exception as exc:
        plog('  ⚠ Could not check your ATLAS admin group (%s); leaving the Authentik '
             'administrators setting as it was' % str(exc)[:80])
        return stored
    _record_global_admins_state(ctx, inst, not ok, why)
    if ok:
        plog('  ✓ Authentik administrators are not ATLAS administrators here (%s)' % why)
    else:
        plog('  ⚠ The Authentik administrators stay ATLAS administrators for now: %s. '
             'The setting is still off and applies again once your own group is '
             'in place.' % why)
    return not ok


def set_authentik_admins(ctx, inst, enabled):
    """Turn "Authentik administrators are also ATLAS administrators" on or off. `(steps, error)`.

    ⚠️ **ops #1416 (TAK-MDM issue 14).** Off removes Authentik's superuser group
    from both gates: the access policy in Authentik and `TAKMDM_ADMIN_GROUP` in
    the deployment's `.env`. On puts it back. Per deployment, recorded in its
    record (`atlas_access.OFF_KEY`), so every later deploy and update keeps it.

    ⚠️ **Off is refused unless somebody else can still get in** (`atlas_access.guard`):
    one group in both gates that exists and holds an enabled user. Nothing is
    changed on a refusal.

    ⚠️ **Order.** The Authentik policy first, the `.env` after: a half-done change
    then turns superusers away at the proxy, never the operator's group. If the
    policy cannot be written, the record is put back and `.env` is not touched.
    """
    paths = instance_paths(ctx, inst)
    dirpath = paths['dir']
    if not os.path.exists(os.path.join(dirpath, '.env')):
        return [], 'That deployment has no configuration on disk yet.'
    steps = []
    settings = ctx['load_settings']()
    token = _authentik_token(ctx, settings)
    if not token:
        return steps, 'Authentik is not available, so the ATLAS access cannot be changed.'
    names = atlas_instances.derive(inst)
    ak_url = ctx['_get_authentik_api_url'](settings)
    headers = {'Authorization': 'Bearer %s' % token, 'Content-Type': 'application/json'}
    api = atlas_access.Api(ak_url, headers)
    try:
        global_group = global_admin_group(ak_url, headers)
        if not enabled:
            inputs = _guard_inputs(ctx, inst, dirpath, settings)
            if inputs is None:
                return steps, ('Could not read ATLAS\'s admin line or ask Authentik, '
                               'so nothing was changed.')
            _api, policy_groups, env_groups, _gg = inputs
            ok, why = atlas_access.guard(api, policy_groups, env_groups,
                                         admin_group=global_group)
            if not ok:
                return steps, ('Not turned off, so nobody is locked out: %s. Put your '
                               'own ATLAS admin group (with at least one member) on '
                               'both ATLAS\'s admin line and Authentik\'s access policy '
                               'for ATLAS first.' % why)
            steps.append('Checked: ' + why)
    except Exception as exc:
        return steps, 'Could not check the access: %s' % str(exc)[:100]

    # Record first, so every writer below reads the new answer; put back on failure.
    before = [dict(i) for i in load_instances(ctx)]
    now = []
    for other in before:
        if (other.get('slug') or None) == (inst or {}).get('slug'):
            other = dict(other)
            if enabled:
                other.pop(atlas_access.OFF_KEY, None)
            else:
                other[atlas_access.OFF_KEY] = True
            inst = other
        now.append(other)
    save_instances(ctx, now)
    if enabled:
        _clear_global_admins_state(ctx, inst)
    else:
        _record_global_admins_state(ctx, inst, False, steps[-1] if steps else '')

    def undo():
        save_instances(ctx, before)
        if enabled:
            _record_global_admins_state(ctx, inst, False, 'put back after a failure')
        else:
            _clear_global_admins_state(ctx, inst)

    add = [names['admin_group']] if names['slug'] else []
    result = atlas_access.ensure(api, names['authentik_slug'], add=add,
                                 plog=steps.append, admin_group=global_group,
                                 include_global=enabled)
    if result['status'] == 'failed':
        undo()
        return steps, 'Authentik\'s access policy was not changed: %s' % result['detail']
    steps.append('Authentik access policy: Authentik administrators '
                 + ('in' if enabled else 'out'))
    try:
        changed = _arm_admin_gates(ctx, dirpath, steps.append, inst=inst,
                                   global_group=global_group)
    except Exception as exc:
        undo()
        # Put the policy back as it was, so the two gates agree.
        atlas_access.ensure(api, names['authentik_slug'], add=add, plog=steps.append,
                            admin_group=global_group, include_global=not enabled)
        return steps, 'Could not change ATLAS\'s admin line: %s' % str(exc)[:100]
    if changed:
        _compose(ctx, 'up -d api', timeout=300, inst=inst)
        steps.append('ATLAS restarted with the new admin line')
    return steps, None


def _arm_admin_gates(ctx, dirpath, plog, inst=None, global_group=None):
    """Turn on ATLAS's own two admin checks, once it is safe to.

    Both are fail-open in ATLAS while unset, so writing them is what arms them.

    ⚠️ **The proxy-auth secret is written only after confirming the generated
    Caddyfile actually injects the header.** Version skew — this module newer
    than the fork's app.py, or a Caddyfile not regenerated — would otherwise
    hand ATLAS a secret nothing sends, and ATLAS would refuse every admin
    request. The console is the thing an operator would use to fix that, so the
    failure locks them out of its own remedy. Core does the same verification
    for its own gate (`caddy_proxy_auth_gate_v1`); this is that pattern, reused.
    """
    env_path = os.path.join(dirpath, '.env')
    # ⚠️ **Let it raise (W240).** This swallowed the PermissionError from
    # a root-owned `.env` and returned the same False it returns for
    # "nothing needed changing" -- so a deploy that had wired up neither the
    # admin group nor the proxy-auth secret still printed a tick. Every
    # caller reaches this *after* the deploy wrote the file, so an
    # unreadable or missing `.env` here is a fault, not a state to live with.
    with open(env_path, 'r') as f:
        body = f.read()

    changed = False

    # --- H-1: ATLAS checks the group itself, not only Authentik's binding ---
    #
    # ⚠️ A *list* since W221, because an agency deployment has two ways in: its
    # own administrators and the global ones. With a single name ATLAS rejected
    # the agency's administrators with a 403 *after* Authentik had let them
    # through — the confusing half of a lockout, where the proxy says yes and
    # the application says no.
    #
    # ⚠️ **Merged, not replaced (ATLAS issue #14).** This used to write exactly
    # the managed groups, so a group the operator had added (`ATLAS-Admins`)
    # was dropped on every update — while `atlas_access` kept that group in
    # the Authentik policy. Authentik let those administrators in and ATLAS
    # refused them: the same lockout as above, made by an update.
    # ⚠️ **Whether the global administrators are managed at all (ops #1416).**
    # Off, and the guard passing, leaves `authentik Admins` out: the operator
    # asked for ATLAS administrators to be a list they own. The guard runs on
    # every update, so a group that lost its members brings them back.
    include_global = refresh_global_admins(ctx, inst, plog, dirpath)
    managed = admin_groups_for(inst, global_group, include_global=include_global)
    current = _admin_group_names(_last_env_value(body, 'TAKMDM_ADMIN_GROUP'))
    wanted_names = merged_admin_groups(
        current, managed,
        previously_managed=_previously_managed_admin_groups(body, inst),
        never=_never_admin_groups(body, inst))
    if not wanted_names:
        # ⚠️ **Never a blank admin line.** ATLAS treats an empty
        # `TAKMDM_ADMIN_GROUP` as "not armed" (fail-open to whoever Authentik
        # lets in), and a line with nobody on it is the lockout. Reached only
        # when every name on the line was one that may never be an admin group.
        plog('  ⚠ No ATLAS admin group would be left; keeping the Authentik '
             'administrators on the admin line')
        managed = admin_groups_for(inst, global_group)
        wanted_names = merged_admin_groups(
            current, managed,
            previously_managed=_previously_managed_admin_groups(body, inst),
            never=_never_admin_groups(body, inst))
    wanted = ','.join(wanted_names)
    lines_now = [l for l in body.splitlines() if l.startswith('TAKMDM_ADMIN_GROUP=')]
    if current != wanted_names or len(lines_now) != 1:
        lines = [l for l in body.splitlines()
                 if not l.startswith('TAKMDM_ADMIN_GROUP=')
                 and not l.startswith(_MANAGED_ADMIN_MARK)]
        if not any(l.startswith('# SEC_AUDIT (ATLAS) H-1.') for l in lines):
            lines.append('')
            lines.append('# SEC_AUDIT (ATLAS) H-1. The Authentik application binding is the')
            lines.append('# first gate; this makes ATLAS check as well, so the binding being')
            lines.append('# removed is a lockout rather than a silent promotion of everyone.')
            lines.append('#')
            lines.append('# Any one of these is sufficient (ATLAS >= 1.49.0). The agency\'s own')
            lines.append('# administrators and the global ones are alternatives, never the')
            lines.append('# same person. Groups you add to this line are kept on update.')
        lines.append(_MANAGED_ADMIN_MARK + ','.join(managed))
        lines.append('TAKMDM_ADMIN_GROUP=' + wanted)
        body = '\n'.join(lines) + '\n'
        changed = True
        kept = [n for n in wanted_names if n not in managed]
        plog('✓ ATLAS will require membership of %s%s'
             % (' or '.join('"%s"' % n for n in wanted_names),
                (' (kept your %s)' % ', '.join('"%s"' % n for n in kept)) if kept else ''))

    # --- S-1: prove the identity headers came through Caddy -----------------
    if 'TAKMDM_PROXY_AUTH_SECRET=' not in body:
        secret = _proxy_auth_secret(ctx)
        injects = _caddyfile_injects_proxy_auth()
        if secret and injects:
            body = body.rstrip('\n') + '\n\n'
            body += '# SEC_AUDIT (ATLAS) S-1. Caddy attaches this only after forward_auth\n'
            body += '# passes, so a forged X-Authentik-Username from any process on this\n'
            body += '# host is refused. The peer check cannot do this: Caddy reaches the\n'
            body += '# container through the same bridge gateway everything else does.\n'
            body += 'TAKMDM_PROXY_AUTH_SECRET=' + secret + '\n'
            changed = True
            plog('✓ Admin requests must now carry the proxy-auth header')
        elif not injects:
            # ⚠️ Reported, never armed. Arming here is the lockout.
            plog('⚠ The Caddy vhost does not inject X-Infratak-Proxy-Auth, so the')
            plog('  header check stays off. ATLAS is no worse off than before; it')
            plog('  simply cannot tell a forged identity header from a real one.')
        else:
            # ⚠️ **Caddy injects and we could not read the secret. Stop.**
            #
            # This branch did not exist, and its absence was a live hole rather
            # than an oversight: nothing was logged, `TAKMDM_PROXY_AUTH_SECRET`
            # was never written, and the vhost attached the header regardless —
            # so the deploy read as armed while ATLAS had no way to tell a
            # forged `X-Authentik-Username` from a real one. Any local process
            # could reach the container through the bridge gateway, which
            # `TAKMDM_TRUSTED_PROXIES` admits, and be an administrator.
            #
            # ⚠️ **Fatal, not a warning, and only in this exact case.** A
            # console with no proxy-auth feature at all does not inject, and is
            # handled above — so this cannot fire on a legitimately
            # secret-less install. Reaching here means the console has the
            # feature, Caddy is using it, and the module cannot find the file:
            # a misconfiguration whose only symptom would otherwise be a
            # security property silently absent.
            searched = ', '.join(_proxy_auth_secret_path(ctx))
            raise RuntimeError(
                'The Caddy vhost injects X-Infratak-Proxy-Auth but this module '
                'could not read the console\'s shared secret, so ATLAS would '
                'accept forged identity headers from any process on this host. '
                'Looked in: ' + searched + '. Refusing to continue.')

    if changed:
        with open(env_path, 'w') as f:
            f.write(body)
    return changed


def rotate_proxy_auth_secret(ctx, secret, plog=None):
    """Hand every built deployment the console's new proxy-auth secret.

    Returns `(touched, errors)`: how many deployments were switched and one
    message per deployment that could not be.

    ⚠️ **ATLAS keeps its own copy** (`TAKMDM_PROXY_AUTH_SECRET` in its `.env`,
    written once by `_arm_admin_gates`). When the console rotates the secret and
    Caddy starts sending the new one, an ATLAS still holding the old one refuses
    every admin request. So the console calls this as part of the same rotation,
    and calls it again with the OLD secret to put things back if anything fails.

    ⚠️ **Only a deployment that already has the line is touched.** No line
    means the header check was never armed there, and arming it is
    `_arm_admin_gates`' call (it verifies the vhost injects first), not a
    rotation's.

    ⚠️ `up -d api`, not `restart`: a restart reuses the container and its old
    environment (see the note at the first `up -d` in `_run_deploy`).
    """
    touched, errors = 0, []
    for inst in load_instances(ctx):
        label = (inst or {}).get('name') or (inst or {}).get('slug') or 'ATLAS'
        try:
            if not instance_is_built(ctx, inst):
                continue
            env_path = os.path.join(instance_paths(ctx, inst)['dir'], '.env')
            _repair_env_ownership(env_path, ctx, plog)
            with open(env_path, 'r', encoding='utf-8') as handle:
                has_line = any(l.startswith('TAKMDM_PROXY_AUTH_SECRET=')
                               for l in handle.read().splitlines())
            if not has_line:
                continue
            with open(env_path, 'r', encoding='utf-8') as handle:
                before = [l.split('=', 1)[1] for l in handle.read().splitlines()
                          if l.startswith('TAKMDM_PROXY_AUTH_SECRET=')][-1]
            changed = write_env_value(env_path, 'TAKMDM_PROXY_AUTH_SECRET', secret)
            if changed:
                r = _compose(ctx, 'up -d api', timeout=300, inst=inst)
                if r.returncode != 0:
                    # ⚠️ Put the file back, so `.env` keeps matching the container
                    # that is still running, and try once more to settle it. A
                    # second failure means compose cannot run at all, so the
                    # container was never recreated and still has the old value.
                    write_env_value(env_path, 'TAKMDM_PROXY_AUTH_SECRET', before)
                    try:
                        _compose(ctx, 'up -d api', timeout=300, inst=inst)
                    except Exception:
                        pass
                    raise RuntimeError(compose_error(r, 'docker compose up'))
            touched += 1
            if plog:
                plog('  \u2713 ' + label + ' switched to the new proxy-auth secret')
        except Exception as exc:
            errors.append('%s: %s' % (label, str(exc)[:200]))
    return touched, errors


def built_instances(ctx):
    """The ATLAS deployments that really exist (containers and all), plain first.

    ⚠️ **Raises when docker does not answer.** `compose_projects_present` answers an
    empty set then, which reads as "no ATLAS here". The Remote Assist link takes its
    keys out when ATLAS is gone, so a docker that is down at console start must not look
    like a removed ATLAS.
    """
    rc, out = _run_root(
        ['docker', 'ps', '-a', '--format', '{{.Label "com.docker.compose.project"}}'])
    if rc != 0:
        raise RuntimeError('docker did not answer, so the ATLAS deployments cannot be listed')
    projects = {line.strip() for line in (out or '').splitlines() if line.strip()}
    found = [i for i in load_instances(ctx) if instance_is_built(ctx, i, projects)]
    found.sort(key=lambda i: (bool((i or {}).get('slug')), (i or {}).get('slug') or ''))
    return found


def remote_assist_link_state(ctx, inst):
    """What one deployment says about the Remote Assist link.

    `{'supported', 'url', 'secret'}`. `supported` is whether this release's
    compose file passes both keys on to the container (ATLAS 2.34.0 and later):
    an older release ignores them, so writing them would only look like a link.
    A compose file that cannot be read counts as not supported.
    """
    paths = instance_paths(ctx, inst)
    passed = env_keys_compose_passes(paths['dir']) or []
    supported = (atlas_remote_assist.ATLAS_URL_KEY in passed
                 and atlas_remote_assist.ATLAS_SECRET_KEY in passed)
    try:
        with open(os.path.join(paths['dir'], '.env'), 'r', encoding='utf-8') as fh:
            body = fh.read()
    except OSError:
        body = ''
    return {'supported': supported, 'dir': paths['dir'],
            'url': atlas_remote_assist.env_get(body, atlas_remote_assist.ATLAS_URL_KEY),
            'secret': atlas_remote_assist.env_get(body, atlas_remote_assist.ATLAS_SECRET_KEY)}


def _set_remote_assist_env(ctx, inst, url, secret, plog=None):
    """Put `url` and `secret` in the deployment's `.env` and recreate it.

    Returns True when the file changed. An empty `url` and `secret` clears both.
    ⚠️ The old file is put back when compose cannot start the deployment, so
    `.env` keeps matching the container that is still running; a failed start
    is raised for the caller to report.
    """
    env_path = os.path.join(instance_paths(ctx, inst)['dir'], '.env')
    _repair_env_ownership(env_path, ctx, plog)
    with open(env_path, 'r', encoding='utf-8') as fh:
        before = fh.read()
    body = atlas_remote_assist.env_set(before, atlas_remote_assist.ATLAS_URL_KEY, url)
    body = atlas_remote_assist.env_set(body, atlas_remote_assist.ATLAS_SECRET_KEY, secret)
    if body == before:
        return False
    _write_own(env_path, body, 0o600)
    # ⚠️ `up -d api`, never a bare `up -d`: ATLAS's compose also defines its own nginx
    # (`proxy`) that publishes ports 80 and 443. Caddy owns those, so a bare `up -d`
    # fails to bind (measured on test12, ATLAS 2.46.1, ops #2036) and leaves a Created
    # container behind. See `_running_services` (ops #1266).
    r = _compose(ctx, 'up -d api', timeout=300, inst=inst)
    if r.returncode != 0:
        _write_own(env_path, before, 0o600)
        try:
            _compose(ctx, 'up -d api', timeout=300, inst=inst)
        except Exception:
            pass
        raise RuntimeError(compose_error(r, 'docker compose up'))
    return True


def set_remote_assist_link(ctx, inst, url, secret, plog=None):
    """Link one deployment to Remote Assist. Returns `'linked'`, `'unchanged'`
    or `'unsupported'` (this ATLAS release does not read the keys)."""
    if not remote_assist_link_state(ctx, inst)['supported']:
        return 'unsupported'
    return 'linked' if _set_remote_assist_env(ctx, inst, url, secret, plog) else 'unchanged'


def clear_remote_assist_link(ctx, inst, only_secret=None, plog=None):
    """Take the link off one deployment. Returns True when something changed.

    ⚠️ **Only what we wrote.** With `only_secret` set, the keys are cleared only
    while the secret in the file is that one. A secret the operator put there
    for some other Remote Assist is theirs and stays.
    ⚠️ Only a deployment that already has a value is touched: a blank line is
    never added to a file that had none.
    """
    state = remote_assist_link_state(ctx, inst)
    if not state['url'] and not state['secret']:
        return False
    if only_secret is not None and state['secret'] != only_secret:
        return False
    return _set_remote_assist_env(ctx, inst, '', '', plog)


def _notify_remote_assist(ctx, plog=None):
    """Tell the console an ATLAS deployment changed, so the Remote Assist link is
    made or removed. Never raises: a link problem must not fail a deploy, an
    update or a removal that has already finished."""
    try:
        hook = ctx.get('remote_assist_converge')
        if hook:
            hook(plog)
    except Exception as exc:
        if plog:
            plog('  \u26a0 Remote Assist link: ' + str(exc)[:160])


def _proxy_auth_secret_path(ctx=None):
    """Where the console keeps the shared secret.

    ⚠️ **From `ctx['CONFIG_DIR']` first, because guessing got it wrong.**
    This asked `/root/infra-TAK/.config/proxy_auth.json` and the console's file
    is under `CONFIG_DIR`, which is `$CONFIG_DIR` or `<console>/.config`. On a
    standard install the guess missed, the helper returned `''`, and the gate
    it arms was never armed — see [_arm_admin_gates] for what that cost.

    The fallback is derived from **this file's own location** rather than from
    a hardcoded home. `modules/atlas.py` sits one directory below the console,
    so `../.config` is the same place `CONFIG_DIR` defaults to, whichever user
    the console runs as and wherever it is installed. `ctx` carries the key
    from v10.1.80; ours at v10.1.76 does not, so both paths are tried.
    """
    from_ctx = (ctx or {}).get('CONFIG_DIR')
    if from_ctx:
        yield os.path.join(from_ctx, 'proxy_auth.json')
    console = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    yield os.path.join(console, '.config', 'proxy_auth.json')


def _proxy_auth_secret(ctx=None):
    """The shared secret the console generates, or '' when it has none.

    ⚠️ `''` means *could not read it*, which is not the same as *this console
    has no such feature*. The caller tells them apart by asking whether the
    Caddyfile injects the header, and refuses to continue when it does.
    """
    read_priv = (ctx or {}).get('_read_priv')
    for candidate in _proxy_auth_secret_path(ctx):
        for reader in (lambda pth: open(pth).read(), read_priv):
            if reader is None:
                continue
            try:
                # ⚠️ Plain read first, brokered second. The console owns this
                # file, so the direct read is the normal path; `_read_priv`
                # covers a console whose config directory it cannot traverse
                # as itself, and costs a broker round trip only when it must.
                # ops #814: ATLAS has its own value (`atlas_secret`) once the
                # console has moved Caddy to the private layout. Before that
                # there is only the console's.
                state = json.loads(reader(candidate))
                own = state.get('atlas_secret') if state.get('private') else ''
                return (own or state.get('secret') or '').strip()
            except Exception:
                continue
    return ''


def _caddyfile_injects_proxy_auth():
    """Does the generated vhost actually attach the header to ATLAS traffic?

    ⚠️ Checked against the **ATLAS** block, not the file as a whole. The
    console's own injection has been there for releases; matching on that would
    report success for a fork whose ATLAS vhost has no such line, which is
    exactly the version skew this exists to catch.
    """
    try:
        with open('/etc/caddy/Caddyfile') as f:
            body = f.read()
    except OSError:
        return False
    marker = 'request_header X-Infratak-Proxy-Auth'
    for block in body.split('# ATLAS MDM'):
        if 'reverse_proxy 127.0.0.1:%d' % APP_PORT in block and marker in block:
            return True
    return False


# --------------------------------------------------------------------------- #
# ops #2007 (infra-TAK #1019): prove to ATLAS that the device certificate
# header came from Caddy
# --------------------------------------------------------------------------- #
#
# ATLAS identifies a device by `X-SSL-Client-Cert`. Caddy's :8449 site sets it from
# the verified client certificate. ATLAS 2.33.0 and newer can also require
# `X-Infratak-Device-Proxy-Auth` to match `TAKMDM_DEVICE_PROXY_SECRET`, so a header set
# by another local process (through the Docker bridge) or by a later Caddy change that
# forgets to overwrite it is refused with 401. Unset, ATLAS behaves as before, and an
# ATLAS older than 2.33.0 ignores the line.
#
# ⚠️ **The secret is its own, not the sign-in one (S-1).** "forward_auth passed" and
# "came through the device listener" are different claims.
#
# ⚠️ **ATLAS holding a secret that Caddy does not send is a silent lockout.** Every
# device gets 401 and nothing on the console says why. So the order is always: Caddy
# sends first, ATLAS is armed after, and armed only on proof. The proof is four checks
# (`_device_header_verified`): the generated Caddyfile sends the header on THIS
# deployment's :8449 site (not the 443 site, whose S-1 line would pass wrongly), the
# value file Caddy reads holds the console's value, Caddy's running config has the
# header (or a checked reload just made it so), and the box is on the private layout (the
# value is read from a file, never written into the Caddyfile). After the restart a probe
# (`_probe_device_gate`) confirms ATLAS holds the same value; a mismatch or an API that is
# not running takes the line back out and restarts again, on its own.
#
# ⚠️ **Boot, not only deploy and update.** `converge_device_gate` runs at every console
# start, so a box that updates the console without pressing ATLAS Update gets it, and a
# box whose Caddy stops sending it (hand edit, restored Caddyfile, value file gone) is
# disarmed within one start. A rollback to a release without this feature cannot run
# that, so `disarm_device_gate` runs first in the console's Rollback.

DEVICE_SECRET_ENV = 'TAKMDM_DEVICE_PROXY_SECRET'
DEVICE_HEADER = 'X-Infratak-Device-Proxy-Auth'
_DEVICE_REJECT = 'not forwarded by the trusted proxy'
_DEVICE_VALUE_RE = re.compile(r'^[0-9a-f]{64}$')
_DEVICE_FILE_RE = re.compile(
    r'header_up\s+' + re.escape(DEVICE_HEADER) + r'\s+\{file\.([^}\s]+)\}')
_device_gate_lock = threading.Lock()


def _read_proxy_auth_state(ctx=None):
    """The console's proxy-auth state dict, or {} when it cannot be read."""
    read_priv = (ctx or {}).get('_read_priv')
    for candidate in _proxy_auth_secret_path(ctx):
        for reader in (lambda pth: open(pth).read(), read_priv):
            if reader is None:
                continue
            try:
                state = json.loads(reader(candidate))
                if isinstance(state, dict):
                    return state
            except Exception:
                continue
    return {}


def _device_secret(ctx=None):
    """The console's ATLAS device value, or '' when this box has none to give.

    ⚠️ Only on the private layout: there the Caddyfile holds a `{file.…}` placeholder
    and the value never sits in the Caddyfile. A box not moved yet gets nothing.
    """
    state = _read_proxy_auth_state(ctx)
    value = (state.get('atlas_device_secret') or '').strip() if state.get('private') else ''
    return value if _DEVICE_VALUE_RE.match(value) else ''


def _read_caddyfile(ctx=None):
    try:
        with open('/etc/caddy/Caddyfile') as f:
            return f.read()
    except OSError:
        pass
    reader = (ctx or {}).get('_read_priv')
    if reader:
        try:
            return reader('/etc/caddy/Caddyfile') or ''
        except Exception:
            return ''
    return ''


def _device_blocks(body):
    """The generated :8449 blocks of the Caddyfile, each as text."""
    out = []
    for block in (body or '').split('# ATLAS MDM'):
        if re.search(r':%d\s*\{' % DEVICE_PORT, block) and 'reverse_proxy' in block:
            out.append(block)
    return out


def _device_block_for(body, port):
    """The :8449 block that proxies to 127.0.0.1:<port>, or ''."""
    pat = re.compile(r'reverse_proxy\s+127\.0\.0\.1:%d\b' % int(port))
    for block in _device_blocks(body):
        if pat.search(block):
            return block
    return ''


def _remove_env_value(env_path, key):
    """Take every `KEY=` line out of a `.env`. True when the file changed."""
    with open(env_path, 'r', encoding='utf-8') as handle:
        body = handle.read()
    kept = [l for l in body.splitlines() if not l.startswith(key + '=')]
    new_body = '\n'.join(kept) + '\n'
    if new_body == body:
        return False
    with open(env_path, 'w', encoding='utf-8') as handle:
        handle.write(new_body)
    return True


def _device_env_value(env_path):
    """The device secret in a deployment's `.env`, or ''. Raises when unreadable."""
    with open(env_path, 'r', encoding='utf-8') as handle:
        return _last_env_value(handle.read(), DEVICE_SECRET_ENV) or ''


def _running_has_device_header(ctx, expected, say):
    """True when Caddy is running with the device header on `expected` sites.

    ⚠️ **Asked, and when it cannot be asked, made true.** On the private layout the admin
    socket is mode 0200, so a non-root console cannot read the running config (lesson
    ops #1149: that answer was silently None). Then a reload from disk is what makes the
    running config equal the file, and a reload that is not confirmed means not proven.
    """
    getter = (ctx or {}).get('_caddy_admin_config_text')
    if getter:
        try:
            text = getter()
            return text.count(DEVICE_HEADER) >= expected
        except Exception:
            pass
    reload_ = (ctx or {}).get('_caddy_reload')
    if not reload_:
        return False
    try:
        return bool(reload_(say))
    except Exception:
        return False


def _device_header_verified(ctx, inst, secret, say, running=None):
    """`(True, '')` only when Caddy provably sends `secret` to this deployment's device
    site; else `(False, why)`. `running` caches the answer for the Caddy-wide check."""
    if not secret:
        return False, ('this box has no ATLAS device value yet (Caddy is not on the '
                       'private layout, or the console could not set it up)')
    body = _read_caddyfile(ctx)
    block = _device_block_for(body, instance_paths(ctx, inst)['port'])
    if not block:
        return False, 'the Caddyfile has no device site (:%d) for this deployment' % DEVICE_PORT
    match = _DEVICE_FILE_RE.search(block)
    if not match:
        return False, 'the device site in the Caddyfile does not send %s' % DEVICE_HEADER
    reader = (ctx or {}).get('_read_priv')
    path = match.group(1)
    try:
        held = (reader(path) if reader else open(path).read()) or ''
    except Exception:
        held = ''
    if held.strip() != secret:
        return False, 'the value file Caddy reads for the device site does not hold the console\'s value'
    if running is None:
        running = {}
    if 'ok' not in running:
        running['ok'] = _running_has_device_header(ctx, len(_device_blocks(body)), say)
    if not running['ok']:
        return False, 'Caddy is not running with the device header yet'
    return True, ''


def _api_running(ctx, inst, wait=90, sleep=time.sleep):
    """True once the deployment's API container is running (and healthy when it has a
    health check). Polls up to `wait` seconds."""
    name = api_container(ctx, inst)
    deadline = time.time() + wait
    while True:
        rc, out = _run_root(['docker', 'inspect', '--format',
                             '{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{end}}',
                             name], timeout=20)
        parts = (out or '').split()
        if rc == 0 and parts and parts[0] == 'running' and \
                (len(parts) < 2 or parts[1] in ('healthy', '')):
            return True
        if time.time() >= deadline:
            return False
        sleep(3)


def _probe_device_gate(ctx, inst, secret):
    """Ask this deployment's ATLAS (straight to its loopback port) whether it holds
    `secret`. `'match'` (right value accepted, wrong one refused), `'inert'` (ATLAS
    does not check: older than 2.33.0), `'mismatch'` (ATLAS refuses the right value, so
    it holds a different one) or `'unknown'`.

    Sends a made-up certificate header: ATLAS answers it with a different 401 when the
    proxy secret matched, and with `client certificate not forwarded by the trusted
    proxy` when it did not. Nothing is enrolled or changed by it.
    """
    import urllib.request as _urlreq
    import urllib.error as _urlerr
    port = instance_paths(ctx, inst)['port']
    url = 'http://127.0.0.1:%d/api/v1/device/checkin' % port

    def ask(value):
        req = _urlreq.Request(url, data=b'{}', method='POST', headers={
            'Content-Type': 'application/json',
            'X-SSL-Client-Cert': 'AAAA',
            DEVICE_HEADER: value})
        try:
            with _urlreq.urlopen(req, timeout=8) as resp:
                return (resp.read() or b'').decode('utf-8', 'replace')
        except _urlerr.HTTPError as err:
            return (err.read() or b'').decode('utf-8', 'replace')
        except Exception:
            return None

    right = ask(secret)
    if right is None:
        return 'unknown'
    if _DEVICE_REJECT in right.lower():
        return 'mismatch'
    wrong = ask('0' * 64)
    if wrong is None:
        return 'unknown'
    return 'match' if _DEVICE_REJECT in wrong.lower() else 'inert'


#: Seconds the arm step waits for ATLAS to answer the probe after it recreated the container.
#: ⚠️ A container that Docker calls running is not yet listening: on a Rocky 9 box (ops #2007)
#: the first probe came before ATLAS bound its port, got no answer, and the arm step logged
#: "now requires" without having looked at ATLAS at all.
_PROBE_WAIT = 90


def _probe_pause(seconds):
    time.sleep(seconds)


def _app_answers(port, wait=None):
    """True once ATLAS answers HTTP on its loopback port, False after `wait` seconds. The log said
    "deployed" about 15 seconds before that, so an operator who opened the page at once got a
    502 (ops 1279). A login page or a 404 is an answer; only no answer, or a 5xx, is not."""
    import urllib.request as _urlreq
    import urllib.error as _urlerr
    deadline = time.monotonic() + (_PROBE_WAIT if wait is None else wait)
    while True:
        try:
            with _urlreq.urlopen('http://127.0.0.1:%d/' % int(port), timeout=5):
                return True
        except _urlerr.HTTPError as err:
            if err.code < 500:
                return True
        except Exception:
            pass
        if time.monotonic() >= deadline:
            return False
        _probe_pause(2)


def _probe_until_answered(ctx, inst, secret, wait=None):
    """`_probe_device_gate`, repeated until ATLAS answers or `wait` seconds pass.
    Returns `'unknown'` only when ATLAS never answered."""
    deadline = time.time() + (_PROBE_WAIT if wait is None else wait)
    while True:
        result = _probe_device_gate(ctx, inst, secret)
        if result != 'unknown' or time.time() >= deadline:
            return result
        _probe_pause(3)


def _restart_api(ctx, inst, failed=None):
    """`up -d api` (not `restart`: a restart keeps the old environment). True on rc 0.
    When it fails and `failed` is a list, the readable reason is appended to it."""
    result = _compose(ctx, 'up -d api', timeout=300, inst=inst)
    ok = getattr(result, 'returncode', 1) == 0
    if not ok and failed is not None:
        failed.append(compose_error(result, 'recreating the ATLAS API container'))
    return ok


def _device_gate_one(ctx, inst, say, running=None):
    """Arm, re-sync or disarm one deployment's device gate.

    Returns 'armed', 'synced', 'disarmed', 'ok' (nothing to do), 'skipped' (cannot be
    armed: say why) or 'failed'. Never arms without proof, and takes the line back out
    when the proof fails after the restart. Caller holds `_device_gate_lock`."""
    env_path = os.path.join(instance_paths(ctx, inst)['dir'], '.env')
    _repair_env_ownership(env_path, ctx, say)
    current = _device_env_value(env_path)
    secret = _device_secret(ctx)
    ok, why = _device_header_verified(ctx, inst, secret, say, running)

    if current:
        if ok and current == secret:
            return 'ok'
        if ok:
            # A rotated or hand-edited value: put ATLAS on the value Caddy sends.
            write_env_value(env_path, DEVICE_SECRET_ENV, secret)
            say('ATLAS device value brought back in line with Caddy')
            action = 'synced'
        else:
            _remove_env_value(env_path, DEVICE_SECRET_ENV)
            say('⚠ ATLAS stops requiring the device secret: %s. Devices keep checking in '
                'as before.' % why)
            action = 'disarmed'
    else:
        if not ok:
            say('device secret not armed: %s' % why)
            return 'skipped'
        write_env_value(env_path, DEVICE_SECRET_ENV, secret)
        action = 'armed'

    if not _restart_api(ctx, inst):
        if action != 'disarmed':
            _remove_env_value(env_path, DEVICE_SECRET_ENV)
            _restart_api(ctx, inst)
            say('⚠ ATLAS did not restart with the device secret, so it was taken back out')
        return 'failed'
    if action == 'disarmed':
        return action
    # The proof, after the restart. A container that is not running, or that holds a
    # different value than Caddy sends, is the lockout: take the line out again.
    problem = ''
    probe = ''
    if not _api_running(ctx, inst):
        problem = 'the ATLAS API container did not come back up'
    else:
        probe = _probe_until_answered(ctx, inst, secret)
        if probe == 'mismatch':
            problem = 'ATLAS holds a different device value than the console'
        elif probe == 'unknown':
            # Never judged, so never claimed: without an answer there is no proof that
            # ATLAS and Caddy hold the same value, and an unproven line can lock devices out.
            problem = 'ATLAS did not answer the check after its restart'
    if problem:
        _remove_env_value(env_path, DEVICE_SECRET_ENV)
        _restart_api(ctx, inst)
        say('⚠ device secret taken back out: %s' % problem)
        return 'failed'
    if probe == 'inert':
        # ATLAS older than 2.33.0 ignores the line: say so, the line only starts to count
        # when ATLAS is updated (Caddy already sends the value).
        say('ATLAS device secret set; this ATLAS version does not check it yet (it needs 2.33.0 or newer)')
    else:
        say('✓ ATLAS now requires the device secret from Caddy on :%d' % DEVICE_PORT)
    return action


def converge_device_gate(ctx, log):
    """Console start: send the secret, then arm every deployment that can be armed and
    disarm every one that cannot. `{deployment name: result}` for the ones that changed or
    could not be settled. Never raises."""
    with _device_gate_lock:
        return _converge_device_gate_locked(ctx, log)


def _converge_device_gate_locked(ctx, log):
    out = {}
    try:
        instances = load_instances(ctx)
        if not instances:
            return out
        projects = compose_projects_present(ctx)
        built = [i for i in instances if instance_is_built(ctx, i, projects)]
    except Exception as exc:
        log('could not read the deployments: %s' % str(exc)[:80])
        return out
    if not built:
        return out
    # Caddy first. A box that updated the console has the code but not yet the header.
    try:
        body = _read_caddyfile(ctx)
        lacking = [i for i in built
                   if _device_block_for(body, instance_paths(ctx, i)['port'])
                   and DEVICE_HEADER not in _device_block_for(body, instance_paths(ctx, i)['port'])]
        if lacking and _read_proxy_auth_state(ctx).get('private'):
            ctx['generate_caddyfile'](ctx['load_settings']())
            ctx['_caddy_reload'](log)
    except Exception as exc:
        log('could not regenerate the Caddyfile: %s' % str(exc)[:100])
    running = {}
    for inst in built:
        name = atlas_instances.derive(inst)['name']

        def say(msg, n=name):
            log('%s: %s' % (n, msg.strip()))
        try:
            result = _device_gate_one(ctx, inst, say, running)
        except Exception as exc:
            say('⚠ device secret not checked: %s' % str(exc)[:100])
            result = 'failed'
        if result not in ('ok', 'skipped'):
            out[name] = result
    return out


def converge_device_gate_one(ctx, inst, plog):
    """After a deploy or an update of one deployment: its device gate, once its Caddy
    vhost has been written. Never raises, and never fails the deploy or update: the worst
    it does is leave ATLAS as it was before this feature."""
    try:
        with _device_gate_lock:
            _device_gate_one(ctx, inst, plog, {})
    except Exception as exc:
        try:
            plog('⚠ ATLAS device secret not checked: %s' % str(exc)[:100])
        except Exception:
            pass


def disarm_device_gate(ctx, log):
    """The console's Rollback calls this first. `{deployment name: 'disarmed' | 'failed'}`.

    ⚠️ An older release does not send the secret, and an ATLAS that still requires it
    answers 401 to every device with nothing on the console to say why. The next start
    of a release that has this feature arms it again, after checking Caddy. Never raises.
    """
    out = {}
    with _device_gate_lock:
        try:
            instances = load_instances(ctx)
            projects = compose_projects_present(ctx) if instances else set()
        except Exception as exc:
            log('device secret: could not read the deployments: %s' % str(exc)[:80])
            return {'ATLAS': 'failed'}
        for inst in instances:
            name = atlas_instances.derive(inst)['name']
            try:
                if not instance_is_built(ctx, inst, projects):
                    continue
                env_path = os.path.join(instance_paths(ctx, inst)['dir'], '.env')
                _repair_env_ownership(env_path, ctx, log)
                if not _device_env_value(env_path):
                    continue
                _remove_env_value(env_path, DEVICE_SECRET_ENV)
                if not _restart_api(ctx, inst):
                    out[name] = 'failed'
                    log('%s: ⚠ ATLAS did not restart without the device secret' % name)
                    continue
                out[name] = 'disarmed'
                log('%s: device secret taken off for the older release' % name)
            except Exception as exc:
                out[name] = 'failed'
                log('%s: ⚠ device secret not taken off: %s' % (name, str(exc)[:80]))
    return out


def rotate_device_proxy_secret(ctx, secret, plog=None):
    """Hand every ARMED deployment the console's new device value. `(touched, errors)`.

    ⚠️ Only a deployment that already holds the line: arming is `converge_device_gate`'s
    call, which checks what Caddy sends first. Put back and re-restarted on failure, like
    `rotate_proxy_auth_secret`. Devices see 401 until the API container is recreated, and
    retry."""
    touched, errors = 0, []
    with _device_gate_lock:
        for inst in load_instances(ctx):
            label = (inst or {}).get('name') or (inst or {}).get('slug') or 'ATLAS'
            try:
                if not instance_is_built(ctx, inst):
                    continue
                env_path = os.path.join(instance_paths(ctx, inst)['dir'], '.env')
                _repair_env_ownership(env_path, ctx, plog)
                before = _device_env_value(env_path)
                if not before:
                    continue
                if write_env_value(env_path, DEVICE_SECRET_ENV, secret):
                    why = []
                    if not _restart_api(ctx, inst, why):
                        write_env_value(env_path, DEVICE_SECRET_ENV, before)
                        try:
                            _restart_api(ctx, inst)
                        except Exception:
                            pass
                        raise RuntimeError(why[0] if why else 'the API container did not restart')
                touched += 1
                if plog:
                    plog('  ✓ ' + label + ' switched to the new device secret')
            except Exception as exc:
                errors.append('%s: %s' % (label, str(exc)[:200]))
    return touched, errors


def _set_trusted_proxies(dirpath, plog, project='takmdm'):
    """Make `.env` name the addresses the admin interface answers. Returns True
    when it changed, so the caller knows the container needs recreating.

    Handles three states, and the third is the one a fresh install lands in:

    * **Absent** — a box installed before this existed. Appended. ⚠️ The update
      path does not rewrite `.env`, so without this such a box would keep
      accepting an identity header from anywhere for ever.
    * **The fallback** — written at install time, when the Docker network did not
      exist yet and the subnet could not be read. Narrowed to the real one now
      that it can.
    * **Anything else** — left alone. That is either an operator's own value or a
      subnet we already detected, and neither is ours to overwrite.
    """
    env_path = os.path.join(dirpath, '.env')
    # ⚠️ **Let it raise (W240).** This swallowed the PermissionError from
    # a root-owned `.env` and returned the same False it returns for
    # "nothing needed changing" -- so a deploy that had wired up neither the
    # admin group nor the proxy-auth secret still printed a tick. Every
    # caller reaches this *after* the deploy wrote the file, so an
    # unreadable or missing `.env` here is a fault, not a state to live with.
    with open(env_path, 'r') as f:
        body = f.read()

    detected = _bridge_gateway(project)

    if 'TAKMDM_TRUSTED_PROXIES' not in body:
        with open(env_path, 'a') as f:
            f.write('\n# Added by the ATLAS module (SEC_AUDIT.md S-1).\n')
            f.write('TAKMDM_TRUSTED_PROXIES=%s\n' % detected)
        plog('✓ Restricted the admin interface to %s' % detected)
        return True

    # ⚠️ Only ever the exact fallback string is replaced. Matching loosely — on
    # the key alone, say — would overwrite a value an operator had narrowed or
    # widened deliberately, through a deploy they ran for an unrelated reason.
    stale = 'TAKMDM_TRUSTED_PROXIES=%s' % _TRUSTED_FALLBACK
    if stale in body and detected != _TRUSTED_FALLBACK:
        body = body.replace(stale, 'TAKMDM_TRUSTED_PROXIES=%s' % detected, 1)
        with open(env_path, 'w') as f:
            f.write(body)
        plog('✓ Narrowed the admin interface to %s' % detected)
        return True

    return False


#: Settings keys recording whether Authentik still restricts the ATLAS app.
#: ⚠️ These stay the *plain* deployment's keys, unchanged, because they are what
#: every deployed box already has on disk. `access_keys` derives the rest.
ACCESS_KEY = KEY + '_access_restricted'
ACCESS_CHECKED_KEY = KEY + '_access_checked_at'


def access_keys(inst=None):
    """Where one deployment's access-control answer is recorded.

    ⚠️ **One key for N deployments would be a lie that reads as reassurance.**
    Each deployment has its own Authentik application and its own policy
    binding, so "restricted" is a per-deployment fact. Sharing the key would let
    a correctly restricted agency overwrite a *false* written moments earlier
    for another one — and the tile would go green while an MDM console stayed
    open to every authenticated user, which is exactly the failure H-1 exists
    for.
    """
    prefix = atlas_instances.derive(inst)['settings_prefix']
    return prefix + 'access_restricted', prefix + 'access_checked_at'


def access_state(ctx, settings=None):
    """The box-level answer across every deployment: True, False, or None.

    ⚠️ **Any deployment being unrestricted makes the box unrestricted.** The
    warning is about an MDM console reachable by anyone authenticated; a second,
    correctly restricted deployment does not make the first one safe.

    ⚠️ **Unknown is not restricted.** A deployment nobody has checked reports
    None, and None must not average into True — that would report an access
    control that has never been verified as verified.
    """
    s = settings if settings is not None else ctx['load_settings']()
    found = load_instances(ctx)
    if not found:
        # A box from before the instance list: the plain keys are all there is.
        return s.get(ACCESS_KEY)
    values = [s.get(access_keys(i)[0]) for i in found]
    if any(v is False for v in values):
        return False
    if values and all(v is True for v in values):
        return True
    return None


def unrestricted_deployments(ctx, settings=None):
    """The deployments known to be unrestricted, by name, for the warning.

    Named rather than counted: on a box with five agencies, "one of them is
    open" is not something an operator can act on.
    """
    s = settings if settings is not None else ctx['load_settings']()
    return [atlas_instances.derive(i)['name'] for i in load_instances(ctx)
            if s.get(access_keys(i)[0]) is False]


def _record_access_state(ctx, restricted, plog=None, inst=None):
    """Remember whether the ATLAS application is bound to an access policy.

    ⚠️ **Stored rather than probed on demand.** `detect()` runs on every dashboard
    poll, from several threads, and must answer in under a second — an Authentik
    API call there would make the whole console's tile refresh depend on
    Authentik's latency, and a slow identity provider would read as ATLAS being
    down. So the expensive check happens where there is already a job and a log:
    deploy and update.
    """
    import time as _time
    try:
        s = ctx['load_settings']()
        restricted_key, checked_key = access_keys(inst)
        s[restricted_key] = bool(restricted)
        s[checked_key] = int(_time.time())
        ctx['save_settings'](s)
    except Exception as exc:
        if plog:
            plog('  ⚠ Could not record the access-control state: %s' % str(exc)[:80])
        return restricted

    if plog:
        if restricted:
            plog('  ✓ Verified: the ATLAS application is restricted to Authentik admins')
        else:
            plog('  ✗ ATLAS IS NOT ACCESS-RESTRICTED. Every authenticated Authentik')
            plog('    user can reach the console — remote wipe, factory reset, policy')
            plog('    push. Fix: Authentik → Reconfigure, then redeploy ATLAS.')
    return restricted


def _verify_access_control(ctx, plog=None, inst=None):
    """Re-run the binding check outside a deploy. Returns True/False/None.

    None means the question could not be asked — no Authentik, no token, no
    network. ⚠️ That is deliberately not the same as False: reporting "not
    restricted" because Authentik was briefly unreachable would train an operator
    to ignore the one message that matters.
    """
    try:
        s = ctx['load_settings']()
        # ⚠️ Gated on the token alone. This used to also require
        # `AUTHENTIK_FQDN` in Authentik's `.env`, which infra-TAK never writes, so
        # the check returned None on every box and an update never re-bound the
        # admin-only policy. The name is not used below: only the API URL and the
        # token are.
        token = _authentik_token(ctx, s)
        if not token:
            return None
        ak_url = ctx['_get_authentik_api_url'](s)
        headers = {'Authorization': 'Bearer %s' % token,
                   'Content-Type': 'application/json'}
        app_slug = atlas_instances.authentik_names(inst)['app_slug']
        return _record_access_state(
            ctx, _restrict_to_admins(ak_url, headers, plog=plog,
                                     app_slug=app_slug),
            plog=plog, inst=inst)
    except Exception as exc:
        if plog:
            plog('  ⚠ Could not verify access control: %s' % str(exc)[:80])
        return None


def _pki_dir(ctx=None, inst=None):
    """Where one deployment keeps its PKI, or None if it is not here.

    ⚠️ **Per deployment, because the CAs are.** Every deployment issues its own
    device certificates from its own root — that is the separation the whole
    agency model rests on — and this probed `/root/atlas/pki` whatever it was
    asked about. On a box whose only deployment is an agency it answered None,
    so the console reported *"ATLAS is not installed here"* over a healthy,
    split certificate authority.

    ⚠️ The two legacy locations are still probed for the *plain* deployment: a
    checkout that predates `install_base` lives at one of them, and dropping the
    probe would strand its CA.
    """
    candidates = [posixpath.join(instance_paths(ctx, inst)['dir'], 'pki')]
    if not atlas_instances.derive(inst)['slug']:
        # ⚠️ `posixpath`, not `os.path`. These are paths on the box, and on a
        # development machine `os.path.join` produces a separator no box uses —
        # which has bitten this module before.
        candidates += [posixpath.join('/root/atlas', 'pki'),
                       posixpath.join(os.path.expanduser('~/atlas'), 'pki')]
    for candidate in candidates:
        if os.path.isdir(candidate):
            return candidate
    return None


def recovery_filename(settings, inst=None):
    """What the saved root key is called on the operator's disk.

    ⚠️ **It names the deployment, and that is the whole point.** Every
    deployment on a box produced `atlas-recovery-<fqdn>.key` — the same name —
    so three agencies meant three files distinguished only by the browser's
    `(1)` and `(2)`. A mislabelled recovery file is indistinguishable from the
    right one until the day it is needed, which is five years out, during an
    outage, when `ca-verify-root` rejects it and nothing says which of the three
    it should have been.
    """
    host = (settings or {}).get('fqdn') or 'server'
    return '%s-%s.key' % (atlas_instances.derive(inst)['name'], host)


#: `ca-status` answers, by deployment name, with the time they were read.
#: ⚠️ **A `docker compose exec` per deployment on every poll is far dearer
#: than the `stat` this replaced**, and the deployments route reads it each
#: time. The TTL is short because the answer only changes when somebody runs
#: the ceremony or deletes the root key, and both of those go through this
#: console and clear the entry explicitly.
_ca_status_cache = {}
CA_STATUS_TTL = 30.0


def _forget_ca_status(inst=None):
    """Drop a cached answer, or all of them. Call after changing a CA."""
    if inst is None:
        _ca_status_cache.clear()
    else:
        _ca_status_cache.pop(atlas_instances.derive(inst)['name'], None)


def _ca_status(ctx, inst=None, use_cache=True):
    """What the deployment says about its own certificate authority, or None.

    ⚠️ **Asked of the container, because the console cannot answer it.**
    `pki/` is `drwx------` owned by the container's uid, so every
    `os.path.exists()` inside it returns False for the console while the file
    is sitting there. Three call sites believed that answer, and the worst of
    them told the operator no root key was on the server while three were.

    The container runs as the user that owns those files, so it can simply
    look. None means it could not be asked -- not running, or not answering
    -- which is a different thing from "no", and callers must keep it
    different.
    """
    name = atlas_instances.derive(inst)['name']
    now = time.time()
    if use_cache:
        hit = _ca_status_cache.get(name)
        if hit and now - hit[0] < CA_STATUS_TTL:
            return hit[1]
    raw = _compose_exec(ctx, ['python', '-m', 'app.cli', 'ca-status'], inst=inst)
    if raw is None:
        return None
    try:
        body = json.loads(raw)
    except Exception:
        return None
    _ca_status_cache[name] = (now, body)
    return body


def root_key_holders(ctx, projects=None):
    """Deployments whose CA root key is still on this server, by name.

    ⚠️ **The one job an operator has, and the one the console has to keep
    asking.** While that key is here, anyone who reaches this machine can
    impersonate any of that deployment's devices, and the only remedy is setting
    every tablet up again. With several deployments the prompt has to be a list:
    a per-deployment banner is easy to scroll past, and the box-level question —
    "is there a root key on this server at all" — is the one that matters.

    Best effort: a deployment that is not running cannot be asked, and is
    reported as unknown rather than as safe.
    """
    holders, unknown = [], []
    # ⚠️ Reuses the caller's `docker ps` when it has one. This is read on every
    # poll of the deployments route, and a second process listing per poll would
    # make the page slower the more agencies a box has.
    if projects is None:
        projects = compose_projects_present(ctx)
    for inst in load_instances(ctx):
        name = atlas_instances.derive(inst)['name']
        if not instance_is_built(ctx, inst, projects):
            continue
        # ⚠️ **Asked of the deployment, never stat'd (W235).** This read
        # `os.path.exists(pki/ca.key)` as the console, and `pki/` is
        # `drwx------` owned by the container's uid: the answer was False for
        # every deployment on a non-root box, whatever was actually there.
        # Measured on 2026-09-19 with three root keys on disk, this returned
        # `{'holders': [], 'unknown': []}` -- the console asserting the safe
        # state while the dangerous one was true, which is the one direction
        # this function must never be wrong in.
        status = _ca_status(ctx, inst=inst)
        if status is None:
            unknown.append(name)
            continue
        # ⚠️ The key file, not `is_split`. Those two come apart in exactly the
        # state this is for: an intermediate exists *and* the root is still
        # here (SEC_AUDIT S-2 / W185).
        if status.get('root_key_on_server'):
            holders.append(name)
    return {'holders': holders, 'unknown': unknown}


def _write_own(path, body, perm=0o644):
    """Write a file in the console's **own** directory. Raises on failure.

    ⚠️ **Not `_write_priv` (W240).** That seam writes as root and does not
    chown, so a file it creates under `<home>/atlas/<slug>/` comes out
    `root:root` and the console cannot read its own deployment's `.env`
    afterwards. Everything downstream then failed silently. `_write_priv`
    is for paths the console does not own -- `/etc`, `/var/lib/caddy`.

    ⚠️ The mode is set on the descriptor, not after the write, so there is
    no window where `.env` -- which carries the database password and the
    proxy-auth secret -- is readable by anyone who happens to look.
    """
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, perm)
    except PermissionError:
        # ⚠️ **Every deployment built before this fix has a root-owned
        # `.env`, and the fix alone cannot rewrite one.** Without this, the
        # change turns a silent failure into a hard one: the next update of
        # an existing deployment stops with `PermissionError` and the
        # operator has a stranded install and no obvious remedy.
        #
        # The console owns the *directory*, and unlink needs write on the
        # directory rather than on the file -- measured on the box -- so it
        # can clear the old one and create a fresh one it owns. No broker
        # needed, and nothing else in the tree is touched.
        os.unlink(path)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, perm)
    try:
        os.write(fd, body.encode('utf-8'))
    finally:
        os.close(fd)
    # An existing file keeps its old mode through O_CREAT, so say it again.
    os.chmod(path, perm)


def _repair_env_ownership(env_path, ctx, plog=None):
    """Give a root-owned `.env` back to the console. True if it repaired one.

    ⚠️ **Without this, W240 turned a silent failure into a stranded
    deployment.** Every deployment built before that fix has a `root:root`
    `.env`; the fix made the three readers raise instead of returning False,
    and `_run_update` calls all three. So an update of an existing
    deployment stopped dead with a `PermissionError` and the only way out
    was a full re-deploy — on the exact population that has the bug.

    `deploy` repairs it as a side effect, because `_write_own` rewrites the
    file wholesale. An update never rewrites it -- `write_env_value` edits
    single lines -- so the repair has to be explicit here.

    ⚠️ **The content is preserved exactly, through the broker.** It carries
    the database password: regenerating it from the template would need
    every value deploy had, and getting one wrong silently is worse than the
    bug. The broker can read what the console cannot, and the console owns
    the *directory*, so it can unlink and recreate.
    """
    if os.access(env_path, os.R_OK):
        return False

    reader = (ctx or {}).get('_read_priv')
    if reader is None:
        return False
    try:
        body = reader(env_path)
    except Exception:
        return False
    if not body:
        # ⚠️ Not repairable, and not ours to guess at. Let the reader that
        # follows raise, which says plainly which file and why.
        return False

    os.unlink(env_path)
    _write_own(env_path, body, 0o600)
    if plog:
        plog('  ✓ .env handed back to the console (it was root-owned by an '
             'earlier release)')
    return True


def _write_root_key(path, pem, ctx=None, inst=None):
    """Put the root key on disk for the length of one command. Error, or None.

    ⚠️ Created 0600, never world-readable for an instant — the same
    reasoning as ATLAS's own key writer. A window on *this* key is the worst
    one in the system.

    ⚠️ **It goes into `pki/`, which the console can neither write nor
    read (W235).** That directory is `drwx------` owned by the container's
    uid, so the plain `os.open` this used raised `PermissionError` and
    supplying a root key by hand could not work at all on a non-root box.

    ⚠️ **The uid claim this carried was false.** It said "the container
    now runs as this console's uid, so a file the console creates is already
    readable by the only process that needs it" — and the code rested on it.
    Measured on the box 2026-09-19: the container is uid 1000 (`APP_UID`),
    the console is 997. The ceremony reads this file *inside* the container,
    so it has to be handed over, which is why the chown is back. It is the
    brokered one, so the `EPERM` that made W230 remove it does not return.
    """
    body = pem if pem.endswith(chr(10)) else pem + chr(10)
    if _running_as_root():
        # ⚠️ **`O_NOFOLLOW`, and the chown on the fd, not the path (W240).**
        # A root-era console writes here as uid 0 into `pki/`, which the
        # *container* owns. A compromised container that plants
        # `pki/ca.key -> /etc/<target>` gets root to truncate and overwrite
        # that target on the next "renew with a supplied key". `O_EXCL`
        # alone does not close it: the symlink is the final component, and
        # without `O_NOFOLLOW` the open resolves through it.
        #
        # Broker boxes were already covered -- `_do_write` opens console-owned
        # prefixes `O_NOFOLLOW` and checks realpath containment. This is the
        # same protection for the console that has no broker.
        fd = os.open(path,
                     os.O_WRONLY | os.O_CREAT | os.O_EXCL | O_NOFOLLOW,
                     0o600)
        try:
            os.write(fd, body.encode())
            # On the descriptor, so nothing can be swapped underneath between
            # the write and the handover.
            os.fchown(fd, APP_UID, APP_GID)
        finally:
            os.close(fd)
        return None

    writer = (ctx or {}).get('_write_priv')
    if writer is None:
        return ('no privileged writer available to stage the root key; this '
                'console is neither root nor has a broker.')
    try:
        # ⚠️ **`perm`, not `mode`.** The seam is
        # `_write_priv(path, content, mode='w', perm=None)`: `mode` is the
        # *open* mode and `perm` is the permission bits. W235 passed
        # `mode=0o600`, which corrupted the open mode and left `perm` unset,
        # so the broker wrote the root key at its default 0644 --
        # world-readable, and this is the one file in the system where that
        # matters most. Found on the box, on a real ceremony.
        #
        # ⚠️ The broker opens console-owned prefixes `O_NOFOLLOW` and checks
        # realpath containment, so the symlink hardening the root branch does
        # by hand is already done for us here.
        writer(path, body, perm=0o600)
    except Exception as exc:
        return 'could not stage the key: %s' % exc

    err = _chown_priv(path, APP_UID, APP_GID)
    if err:
        # ⚠️ Staged but unreadable by the process that needs it. Leaving it
        # there would be the exposure with none of the benefit.
        _shred(path, ctx, inst)
        return 'could not hand the staged key to the container: %s' % err
    return None


def _shred(path, ctx=None, inst=None):
    """Remove the root key. True only when it is really gone.

    ⚠️ **This used to end in `return not os.path.exists(path)`, and that is
    `True` for a file the console cannot see (W237).** `pki/` is `drwx------`
    owned by the container's uid, so the stat is False whatever is there, the
    negation is True, and the operator was told *"Root key removed from the
    server"* over a key still sitting on disk. Found on the box, on a real
    ceremony. It is W185 through a different door: the console asserting the
    root is gone when it is not, which is the single claim this subsystem
    exists to get right.

    So the answer comes from the deployment itself. `ca-status` reports
    `root_key_on_server`, the container can see its own files, and that is
    the only reading of "gone" worth returning.

    ⚠️ **Overwriting is not secure erasure** and is not claimed to be: on a
    journaling or copy-on-write filesystem the original blocks survive. It is
    done where it is free -- a root-era console owns the file -- and skipped
    through the broker, where it would be an extra privileged write buying
    nothing the removal does not already buy. The honest position is
    unchanged: the root key touched this machine, and the ceremony can only
    shorten that, never undo it.
    """
    broker = _broker_script()
    try:
        if broker is None:
            # Root-era: the console owns it, so overwrite and unlink directly.
            if os.path.exists(path):
                size = os.path.getsize(path)
                with open(path, 'r+b') as fh:
                    fh.write(b'\0' * size)
                    fh.flush()
                    os.fsync(fh.fileno())
                os.unlink(path)
            return not os.path.exists(path)

        # ⚠️ `rm -f`, so there is no existence check to get wrong: it
        # succeeds on a file that was never there.
        rc, out = _run_root(['python3', broker, 'exec', '--', 'rm', '-f', path],
                            timeout=60)
        if rc != 0:
            print('[' + KEY + '] could not remove the root key: '
                  + (out or '').strip()[:200], flush=True)
            return False
    except Exception as exc:
        print('[' + KEY + '] could not remove the root key: ' + str(exc), flush=True)
        return False

    # ⚠️ **Verified by asking, never by statting.** A removal that returns 0
    # and a key that is gone are not the same claim, and this function's whole
    # job is the second one.
    status = _ca_status(ctx, inst=inst, use_cache=False)
    if status is None:
        print('[' + KEY + '] removed the root key but could not confirm it: '
              + 'the deployment did not answer', flush=True)
        return False
    return not status.get('root_key_on_server')


def _compose_exec(ctx, argv, timeout=60, stdin=None, inst=None):
    """Run a command inside the API container. Returns its output, or None.

    ⚠️ `stdin` exists so the recovery file can be checked **without ever being
    written to this host's disk**. `docker exec -i` pipes it straight into the
    process; the alternative — a temp file plus a shred afterwards — puts the
    root key on the filesystem for the length of a command, which is the exposure
    this whole feature exists to remove.
    """
    argv = list(argv)
    flags = ['-i'] if stdin is not None else []
    # ⚠️ Each deployment has its own container, named from its compose project.
    # `API_CONTAINER` is the plain one, so an agency exec would land in another
    # deployment's database — or, more often, in nothing at all.
    container = api_container(ctx, inst)
    try:
        r = subprocess.run(
            ['docker', 'exec'] + flags + [container] + argv,
            capture_output=True, text=True, timeout=timeout,
            input=stdin if stdin is not None else None,
        )
    except Exception:
        return None
    if r.returncode != 0 and not (r.stdout or '').strip():
        return None
    return (r.stdout or '') + (r.stderr or '')


def _compose_exec_rc(ctx, argv, timeout=60, stdin=None, inst=None):
    """Same, but the caller needs the exit status rather than the text.

    `_compose_exec` collapses failure into None, which suits a status read and
    not a yes/no question: `ca-verify-root` answers by exit code, and "did not
    run" must not look like "the key does not match".
    """
    argv = list(argv)
    flags = ['-i'] if stdin is not None else []
    try:
        r = subprocess.run(
            ['docker', 'exec'] + flags + [api_container(ctx, inst)] + argv,
            capture_output=True, text=True, timeout=timeout,
            input=stdin if stdin is not None else None,
        )
    except Exception as exc:
        return None, str(exc)
    return r.returncode, ((r.stdout or '') + (r.stderr or '')).strip()


# ⚠️ Imported rather than re-implemented. `modules/__init__.py` calls this "the
# 12-copy pattern, one copy" — adding a thirteenth is how a security check drifts.
# It is the module package this file lives in, not `app.py`, so rule 10 holds.
from modules import _check_admin_password  # noqa: E402


def _plog(msg):
    job_log(KEY, msg)


def install_base(ctx=None):
    """The directory ATLAS deployments live under: `/root` or the console's home.

    ⚠️ Two layouts, and the difference is not cosmetic. A console born
    unprivileged keeps modules under its own home; a box flipped from root keeps
    them at `/root`. Guessing wrong means a deploy that "succeeds" against an
    empty directory while the real install sits elsewhere.

    ⚠️ **One box, one layout — the probe is not per instance.** A new agency
    has no checkout yet, so it cannot be asked where it lives; it goes wherever
    the deployments that already exist do. Any `atlas*` checkout under `/root`
    settles it, which is why the glob is wider than the plain instance: a box
    holding only agency deployments must still resolve to `/root`.

    ⚠️ **On a converted box the probe cannot tell "empty" from "not allowed
    to look", and it must not have to.** `/root` is `drwx------`; measured as
    `takwerx`, the glob returns `[]` and `os.path.isdir('/root/atlas-corona')`
    is `False` while both deployments are up and serving. So this answers the
    home — which is right for anything *new* — and the question "is something
    already running somewhere I cannot reach" is answered separately by
    [stranded_deployments], which asks Docker instead of the filesystem.
    Without that split, a box converted from root reads as having no ATLAS at
    all and the next deploy builds a second one on top of the first.

    ⚠️ **`expanduser` reads `HOME`, not passwd, and that is what makes this
    work.** The console user's passwd home is `/nonexistent`; its *environment*
    carries `HOME=/home/takwerx`, which is also the convention every other
    module follows on disk and the one the broker allowlists.
    """
    if _glob(posixpath.join('/root', KEY + '*', '.git')):
        return '/root'
    # ⚠️ **Both layouts, because the probe outlives the move (W233).**
    # Nested checkouts are `/root/atlas/<slug>/.git`, which `atlas*/.git`
    # does not match -- it only sees the pre-nesting siblings. A box whose
    # deployments had all been redeployed into the new layout would read as
    # having no ATLAS at all and answer the home directory, and the next
    # deploy would build a second copy there.
    if _glob(posixpath.join('/root', KEY, '*', '.git')):
        return '/root'
    return os.path.expanduser('~')


def instance_is_stranded(ctx, inst, projects=None):
    """Containers running, and the console cannot reach their directory.

    ⚠️ **The signature of a box converted from root to non-root.** The
    deployment keeps serving — Docker does not care who the console is — while
    `/root/atlas-*` becomes unreadable to it. Every filesystem question then
    answers as though nothing is installed, which is the dangerous reading:
    `instance_is_built` says False, the page offers to deploy, and the deploy
    would build a second copy under the home with the same compose project,
    the same ports and the same database volume name as the one still running.

    Docker is the authority here precisely because it is the one thing the
    unprivileged console can still ask.
    """
    paths = instance_paths(ctx, inst)
    known = projects if projects is not None else compose_projects_present(ctx)
    return paths['compose_project'] in known and not os.path.isdir(paths['dir'])


def stranded_deployments(ctx):
    """Every recorded deployment whose containers we can see and files we cannot."""
    projects = compose_projects_present(ctx)
    return [inst for inst in load_instances(ctx)
            if instance_is_stranded(ctx, inst, projects)]


# --------------------------------------------------------------------------- #
# Re-homing a root-era deployment (ops #1266)
# --------------------------------------------------------------------------- #

#: Where a box that was flipped from a root console to a non-root one still has
#: its deployments. `/root` is `drwx------`, so the console cannot enter it.
ROOT_ERA_DIR = posixpath.join('/root', KEY)

#: One nested deployment: `/root/atlas/<slug>` (the plain one is `default`).
#: ⚠️ The older sibling layout (`/root/atlas-corona`) is not matched on purpose.
#: The broker allowlists `/root/atlas/` and nothing beside it, so it could not
#: move those directories, and it says so in the log rather than guessing.
_ROOT_ERA_UNIT = re.compile(r'^/root/%s/([a-z]{1,32})$' % KEY)

_COMPOSE_FILE_NAMES = ('docker-compose.yml', 'compose.yaml')


def root_era_units():
    """`[(compose_project, directory)]` for every deployment still under /root.

    ⚠️ **Asked of Docker, not of the filesystem.** The console cannot list
    `/root`, which is the whole problem. Docker records the directory each
    compose project was started from, and answers the console exactly as it
    answers root. A deployment with no containers at all has no record here;
    it has no stack to manage either.
    """
    rc, out = _run_root([
        'docker', 'ps', '-a', '--format',
        '{{.Label "com.docker.compose.project"}}\t'
        '{{.Label "com.docker.compose.project.working_dir"}}'])
    if rc != 0:
        return []
    seen, units = set(), []
    for line in (out or '').splitlines():
        project, _, workdir = line.partition('\t')
        project, workdir = project.strip(), workdir.strip()
        if (project and workdir and (project, workdir) not in seen
                and re.fullmatch(r'[a-z0-9][a-z0-9_-]*', project)):
            seen.add((project, workdir))
            if _ROOT_ERA_UNIT.match(workdir):
                units.append((project, workdir))
    return sorted(units)


def _running_containers(project):
    rc, out = _run_root(['docker', 'ps', '--filter',
                         'label=com.docker.compose.project=%s' % project,
                         '--format', '{{.Names}}'])
    return {n.strip() for n in (out or '').splitlines() if n.strip()} if rc == 0 else set()


def _running_services(project):
    """Compose service names of the containers that are up.

    ⚠️ **Why the move starts these by name and never a bare `up -d`.** ATLAS's
    compose file also defines its own nginx (`proxy`), which publishes port 80.
    The module has always started `up -d api` and left it out, because Caddy
    owns 80 and 443. A bare `up -d` after a move would start it: it fails to
    bind where Caddy holds the port, and where the port is free it opens a
    second public listener that nobody asked for. Measured on nuc, ops #1266.
    """
    rc, out = _run_root(['docker', 'ps', '--filter',
                         'label=com.docker.compose.project=%s' % project,
                         '--format',
                         '{{.Label "com.docker.compose.service"}}'])
    names = {n.strip() for n in (out or '').splitlines() if n.strip()} if rc == 0 else set()
    return sorted(n for n in names if re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', n))


def _anonymous_volumes(project):
    """Anonymous volumes held by a project's containers (a 64-hex name).

    ⚠️ **They are why this never runs `compose down`, and why a project that has
    one is not moved at all.** Removing the container orphans an anonymous
    volume and the next `up` makes a fresh empty one. ops #346 lost CloudTAK's
    profiles that way. ATLAS puts its database in a *named* volume, so there
    should be none; if there is one, something else changed and a person looks.
    """
    rc, ids = _run_root(['docker', 'ps', '-a', '--filter',
                         'label=com.docker.compose.project=%s' % project,
                         '--format', '{{.ID}}'])
    if rc != 0:
        return ['could not list the containers']
    found = []
    for cid in ids.split():
        rc, out = _run_root(['docker', 'inspect', '--format',
                             '{{range .Mounts}}{{.Type}} {{.Name}}\n{{end}}', cid])
        for line in (out or '').splitlines():
            kind, _, name = line.partition(' ')
            if kind == 'volume' and re.fullmatch(r'[0-9a-f]{64}', name.strip()):
                found.append(name.strip()[:12])
    return found


def _mounted_under(path, mounts_file='/proc/mounts'):
    """Whether anything is mounted at or below `path`.

    ⚠️ A deployment from before W230 keeps its store on a loop-mounted image.
    Moving the directory out from under a mount would break it, so such a
    deployment is left where it is.
    """
    try:
        with open(mounts_file, encoding='utf-8') as fh:
            points = [ln.split()[1] for ln in fh if len(ln.split()) > 1]
    except OSError:
        return False
    return any(pt == path or pt.startswith(path + '/') for pt in points)


def _volume_device(volume):
    """`None` = no such volume, `''` = Docker keeps the data itself, else the
    host directory it is bound to."""
    rc, out = _run_root(['docker', 'volume', 'inspect', volume,
                         '--format', '{{.Options.device}}'])
    if rc != 0:
        return None
    dev = (out or '').strip()
    return '' if dev in ('', '<no value>') else dev


_rehome_running = False


def rehome_root_era(ctx, log=None, wait_healthy=90, sleep=time.sleep):
    """Move every deployment left under /root into the console's home.

    ⚠️ **The startup re-home list in `app.py` did not include ATLAS (ops #1266).**
    A box flipped to non-root moved TAK Portal, CloudTAK, NetBird, Node-RED,
    Remote Assist and Authentik, and left ATLAS under `/root/atlas` serving
    but unmanageable: no update, restart or logs, a tile that said Stopped, and
    a Deploy button one wrong click from building a second copy.

    ⚠️ **It cannot reuse `_startup_rehome_module`, for two reasons.** That
    function moves one directory with a compose file in its top level; ATLAS
    nests one stack per deployment (`/root/atlas/<slug>`), each with its own
    project and its own key container. And ATLAS's database volume is a
    *bind* volume whose `device` is `<deployment>/store/pgdata`: a moved
    directory leaves the volume pointing at the old path, and the next `up`
    would start Postgres on an empty directory. So the volume is removed
    (its data is the directory, and `docker volume rm` does not touch it) and
    made again at the new path, between `stop` and `up`.

    Safety, in the order it matters:
      * Stop, never `down`, so nothing a container owns is dropped.
      * Verify before moving, and again after: every container that was up
        must be up again within `wait_healthy` seconds, or the move is undone.
      * One deployment at a time, each with its own undo.
      * Nothing is touched where it cannot be proved safe (a mount inside,
        an anonymous volume, a volume pointing somewhere unexpected).

    Idempotent: a deployment already under the home is not asked about again.
    Returns `[(directory, outcome)]`; it never raises.
    """
    def _log(msg):
        if log:
            log(msg)
        else:
            print('[rehome:atlas] %s' % msg, flush=True)

    global _rehome_running
    try:
        _rehome_running = True
        if os.getuid() == 0:
            return []
        units = root_era_units()
        if not units:
            return []
        dst_root = posixpath.join(os.path.expanduser('~').rstrip('/'),
                                  ATLAS_ROOT_DIRNAME)
        os.makedirs(dst_root, exist_ok=True)
        results = []
        for project, src in units:
            dst = posixpath.join(dst_root, posixpath.basename(src))
            try:
                outcome = _rehome_unit(ctx, project, src, dst, _log,
                                       wait_healthy, sleep)
            except Exception as exc:  # one deployment must not stop the rest
                outcome = 'error: %s' % str(exc)[:160]
            _log('%s: %s' % (src, outcome))
            results.append((src, outcome))
        # An empty /root/atlas is only clutter; anything else in it is not ours.
        if any(o.startswith('moved') for _, o in results):
            subprocess.run(ctx['_sudo_wrap'](['rmdir', ROOT_ERA_DIR]),
                           capture_output=True, text=True, timeout=30)
        return results
    except Exception as exc:
        print('[rehome:atlas] skipped (non-fatal): %s' % str(exc)[:160],
              flush=True)
        return []
    finally:
        _rehome_running = False


def _rehome_unit(ctx, project, src, dst, log, wait_healthy, sleep):
    sudo = ctx['_sudo_wrap']

    def compose(where, action, timeout=300):
        # ⚠️ **`-p <project>` on every call (found on test6, ops #1266).** ATLAS's
        # compose file names its project `takmdm`, so a bare `--project-directory`
        # addresses the plain deployment whatever directory it is given. An
        # agency (`takmdm-corona`) was "stopped" in the wrong project, still
        # running, and the move refused. `_compose` passes `-p` the same way.
        return ctx['_broker_compose'](where, '-p %s %s' % (project, action),
                                      timeout=timeout)

    def priv(argv, timeout=300):
        return subprocess.run(sudo(argv), capture_output=True, text=True,
                              timeout=timeout)

    if os.path.exists(dst):
        return 'left alone: %s already exists' % dst
    if not any(priv(['test', '-f', posixpath.join(src, cf)], 30).returncode == 0
               for cf in _COMPOSE_FILE_NAMES):
        return 'left alone: no compose file in it'
    if _mounted_under(src):
        return 'left alone: a filesystem is mounted inside it'
    anon = _anonymous_volumes(project)
    if anon:
        return 'left alone: anonymous volume(s) %s would be orphaned' % ', '.join(anon)

    volume = '%s_pgdata' % project
    old_pg = posixpath.join(src, STORE_DIRNAME, 'pgdata')
    new_pg = posixpath.join(dst, STORE_DIRNAME, 'pgdata')
    device = _volume_device(volume)
    if device and device != old_pg:
        return 'left alone: %s is bound to %s, not to this deployment' % (volume, device)
    rebind = bool(device)

    was_up = _running_containers(project)
    services = _running_services(project)
    # Only the services that were up, so `proxy` (nginx on port 80) stays off;
    # `init` is pulled in by `depends_on` as it is for a deploy.
    up_cmd = 'up -d ' + (' '.join(services) if services else 'api')
    log('%s: re-homing %s -> %s (%s)' % (
        project, src, dst,
        'database volume is re-pointed' if rebind else 'database volume is Docker-managed'))

    def restore(where, bind_dir):
        """Put the stack back the way it was found, at `where`."""
        if rebind:
            _bind_pg_volume(bind_dir, log, volume=volume)
        if was_up:
            compose(where, up_cmd)

    # 1) Stop (keeps containers and volumes).
    compose(src, 'stop')
    if _running_containers(project):
        compose(src, up_cmd)
        return 'left alone: the stack would not stop (nothing was moved)'

    # 2) A bind volume cannot be re-pointed while a container still names it.
    if rebind:
        compose(src, 'rm -f')
        rc, out = _run_root(['docker', 'volume', 'rm', volume])
        if rc != 0:
            compose(src, up_cmd)
            return 'left alone: could not release %s (%s)' % (volume, out.strip()[:100])

    # 3) Move, hand over what root made, relabel.
    mv = priv(['mv', src, dst], 180)
    if mv.returncode != 0 or not os.path.isdir(dst):
        restore(src, old_pg)
        return 'left alone: move failed (%s)' % (mv.stderr or '')[:100]
    priv(['chown', '-R', '-h', '--from=root:root', 'takwerx:takwerx', dst])
    if (ctx.get('os_type') and ctx['os_type']() == 'rhel'):
        priv(['restorecon', '-R', dst])
    fixed = ctx['_rehome_rewrite_paths'](dst, src, dst)
    if fixed:
        log('rewrote %s -> %s in %s' % (src, dst, ', '.join(fixed)))

    def undo(why):
        log('%s: ROLLING BACK (%s)' % (project, why))
        compose(dst, 'stop')
        if rebind:
            compose(dst, 'rm -f')
            _run_root(['docker', 'volume', 'rm', volume])
        ctx['_rehome_rewrite_paths'](dst, dst, src)
        back = priv(['mv', dst, src], 180)
        if back.returncode == 0:
            priv(['chown', '-R', '-h', '--from=takwerx:takwerx', 'root:root', src])
            if (ctx.get('os_type') and ctx['os_type']() == 'rhel'):
                priv(['restorecon', '-R', src])
            restore(src, old_pg)
            return 'rolled back: %s' % why
        return 'CRITICAL: %s and the move back failed; check %s and %s by hand' % (
            why, src, dst)

    # 4) Point the database volume at its new directory.
    if rebind:
        err = _bind_pg_volume(new_pg, log, volume=volume)
        if err:
            return undo(err[:120])

    # 5) Up from the new home, and prove it: everything that was up is up.
    if was_up:
        compose(dst, up_cmd)
        for _ in range(max(1, int(wait_healthy // 3))):
            if was_up <= _running_containers(project):
                break
            sleep(3)
        missing = was_up - _running_containers(project)
        if missing:
            return undo('%s did not come back within %ss' % (
                ', '.join(sorted(missing)), wait_healthy))
    return 'moved (non-root manageable)'


#: The one directory every deployment lives inside.
#:
#: ⚠️ The name matters: it is what the broker allowlists, and what its
#: real-path containment check measures against.
ATLAS_ROOT_DIRNAME = KEY

#: The plain deployment's folder inside it. A slug can never be this —
#: `validate_slug` refuses the reserved list, and a collision here would put
#: an agency on top of the plain deployment.
PLAIN_DIRNAME = 'default'


def atlas_root(ctx=None):
    """The directory holding every deployment on this box."""
    return posixpath.join(install_base(ctx), ATLAS_ROOT_DIRNAME)


def atlas_dir(ctx=None):
    """Where the **plain** ATLAS deployment is installed.

    ⚠️ **One argument, deliberately.** Every existing call site and every test
    double passes exactly one, and widening the signature broke 33 of them at a
    stroke — which was the right signal: agency paths belong in
    `instance_paths`, not here. This answers one question and keeps answering
    it the way it always has.

    ⚠️ **It is no longer `<base>/atlas` (W233).** That path is now the
    *root* holding every deployment; the plain one sits inside it like any
    other. Asking `atlas_root` for the plain deployment's files would hand
    back the directory that contains all of them — and `remove_store` would
    then delete the lot.
    """
    return posixpath.join(atlas_root(ctx), PLAIN_DIRNAME)


def _compose_argv(ctx, *action, inst=None):
    paths = instance_paths(ctx, inst)
    argv = ['docker', 'compose', '--project-directory', paths['dir']]
    if paths['slug']:
        # ⚠️ Only for agencies. The plain deployment takes its project name from
        # the compose file exactly as before, so its argv is unchanged — and an
        # unchanged argv is what keeps a running deployment running.
        argv += ['-p', paths['compose_project']]
    return argv + list(action)


def compose_error(result, what='docker compose'):
    """What a failed compose run actually said, or an honest admission.

    ⚠️ **`stderr` alone loses the error.** Measured on the box 2026-09-18: a
    deploy failed at step 4 and logged `docker compose up failed:` with nothing
    after the colon, because compose had written the reason to **stdout** and
    the message only read `stderr`. An operator was left with a failure that
    explained nothing, and so was the next person to look at the journal.

    ⚠️ The exit code is always included. When both streams are empty — compose
    killed from outside, for instance — the code is the only fact there is, and
    "said nothing" is worth saying out loud rather than rendering as a blank.
    """
    rc = getattr(result, 'returncode', None)
    # stderr first: compose puts progress on stdout and diagnostics on stderr
    # when it has both, so the diagnostic is the more useful tail.
    for stream in ((result.stderr or ''), (result.stdout or '')):
        text = stream.strip()
        if text:
            return '%s failed (exit %s):\n%s' % (what, rc, text[-1500:])
    return ('%s failed (exit %s) and wrote nothing to either stream. That '
            'usually means it was stopped from outside — check whether the '
            'deployment was removed or the console restarted while it ran.'
            % (what, rc))


def _compose(ctx, action, timeout=180, inst=None):
    """Run `docker compose <action>` in the install directory, via the broker.

    ⚠️ **`action` is a string, not argv.** `_broker_compose` does
    `shlex.split(action)` on it, so a list arrives as a file-like object and
    dies with `'list' object has no attribute 'read'` — an error that names
    neither compose nor the argument that was wrong. `control_map` is the
    opposite: the registry sudo-wraps and runs that one itself, so it takes a
    real argv list. Two neighbouring seams, two conventions.
    """
    paths = instance_paths(ctx, inst)
    if paths['slug']:
        # `-p` is a global flag, so it goes before the subcommand. The broker
        # shlex-splits `action` and appends it after `--project-directory`,
        # which is exactly where this needs to land.
        action = f"-p {paths['compose_project']} " + action
    return ctx['_broker_compose'](paths['dir'], action, timeout=timeout)


# --------------------------------------------------------------------------- #
# State
# --------------------------------------------------------------------------- #


def detect(ctx):
    """Whether ATLAS is installed here, and whether it is up.

    ⚠️ **Installed is a settings flag, not a directory.** The console may be
    running unprivileged and cannot read a root-owned install dir; a filesystem
    probe would report a working deployment as absent.

    ⚠️ **Running probes the API container only.** There was once a loopback port
    to curl; it is gone on purpose (it bypassed mutual TLS), and a probe against
    it would make this module report itself down forever.
    """
    s = ctx['load_settings']()
    enabled = bool(s.get(f'{KEY}_enabled'))
    # ⚠️ Every *built* deployment, not `takmdm-api-1`. A box running only an
    # agency reported ATLAS down while its console was serving, and one agency
    # stopped out of five would have reported ATLAS up.
    #
    # ⚠️ Unfinished deployments are excluded rather than counted as down. They
    # have no containers by definition, so including them would pin the tile to
    # "not running" until the operator either finished or forgot them — which is
    # a different message, and one the page already shows.
    # ⚠️ No `probe_version` here. See `instance_status`: this must answer in
    # under a second, and an HTTP round-trip per deployment would make ATLAS's
    # tile report its own containers' latency.
    projects = compose_projects_present(ctx)
    statuses = [instance_status(ctx, i, projects) for i in load_instances(ctx)]
    # ⚠️ **Built, or stranded (ops #1266).** A box flipped from root to non-root
    # whose ATLAS was not re-homed has containers the console cannot see files
    # for: `built` is False (it asks the filesystem) and `stranded` is True (it
    # asks Docker). Counting only `built` left `live` empty, so `running` was
    # False and the tile said Stopped over a deployment that was serving. A
    # stranded deployment that is really down still holds the tile down, which
    # is the honest reading; one that is up no longer does.
    live = [st for st in statuses if st['built'] or st['stranded']]
    running = bool(live) and all(st['running'] for st in live)

    # Self-heal: the container is up but the flag was lost (a settings file
    # restored from before the install, most often). Trust the container.
    if running and not enabled:
        s = ctx['load_settings']()
        s[f'{KEY}_enabled'] = True
        ctx['save_settings'](s)
        enabled = True

    # The version comes from the checkout, so the tile cannot disagree with the
    # footer of the console it is describing.
    # ⚠️ Read from settings, never probed here. This function runs on every
    # dashboard poll from several threads and must answer in under a second; an
    # Authentik round-trip would make ATLAS's tile report Authentik's health.
    # False is only ever written by a check that actually ran (H-1).
    # ⚠️ Across every deployment, not just the plain one. A box running only
    # an agency deployment wrote its answer under `atlas_<slug>_*`, so reading
    # the plain key alone reported None — "never checked" — for a deployment
    # that had just been checked.
    restricted = access_state(ctx, s)
    open_names = unrestricted_deployments(ctx, s) if restricted is False else []

    return {'installed': enabled, 'running': running,
            'version': _installed_version(ctx) if enabled else None,
            'access_restricted': restricted,
            'warning': (None if restricted is not False else
                        'Not access-restricted: every Authentik user can reach '
                        + (', '.join(open_names) or 'this console') +
                        '. Re-run Authentik → Reconfigure, then '
                        'redeploy ATLAS.')}


# --------------------------------------------------------------------------- #
# Deploy
# --------------------------------------------------------------------------- #


def _pub_host(ctx, host, settings, http=False):
    """GH #206: `host` as a browser must type it, with Caddy's port when the operator
    moved it off 443/80. The bare host when the console has no such seam."""
    fn = (ctx or {}).get('_pub_http_hostport' if http else '_pub_hostport')
    return fn(host, settings) if (fn and host) else host


def deployment_identity(ctx, inst, settings):
    """Every name and number a deploy configures itself with.

    ⚠️ **One function, because the failure mode is a deploy that half-knows
    which deployment it is.** `deploy` already resolved the instance for the
    install directory, the store and the compose project — and then wrote the
    *plain* deployment's hostname into `.env`, bound the plain deployment's
    port, recorded the plain deployment's database password, and registered the
    plain deployment's Authentik application. Each of those was a separate
    constant, so each had to be found separately; here there is one place to be
    wrong and one place to test.

    ⚠️ **The host comes from `agency_host`, the same function `caddy_sites`
    uses.** If these two ever disagreed, `.env` would carry a hostname Caddy has
    no site for — and the provisioning QR minted from it would send every
    enrolled tablet to a name that does not answer.
    """
    paths = instance_paths(ctx, inst)
    plain_host = ctx['_get_service_domain'](settings, KEY) if ctx else None
    host = atlas_instances.agency_host(plain_host, paths['slug'])
    return {
        'slug': paths['slug'],
        # ⚠️ **`_run_update` logs with this, and it was not here.** Every update
        # of every deployment raised `KeyError: 'name'` on its second log line —
        # and then again inside the `except` handler's own `plog`, so the job
        # died without even recording the failure. It had never once run since
        # chunk 8 introduced the reference.
        #
        # ⚠️ Nothing caught it. `_run_update` has no behavioural test; the
        # chunk 7 guards check that it *passes* `inst=` everywhere, which a
        # missing dict key is invisible to. `test_atlas_identity_keys` now
        # checks every `_me[...]` read against what this actually returns.
        'name': paths['name'],
        'dir': paths['dir'],
        'host': host,
        'app_port': paths['port'],
        'settings_prefix': paths['settings_prefix'],
        'compose_project': paths['compose_project'],
        # ⚠️ From the *record*, not from `derive`: this is operator text the
        # console stores, not a name the module can compute. `derive` knows
        # `atlas-corona`; only the record knows "Corona Fire Department".
        'agency_name': (inst or {}).get('agency_name') or '',
        # Empty rather than a half-formed URL: a box with no domain resolved
        # cannot enrol devices, and `https://:8449` in a QR would fail on the
        # tablet with nothing to point at.
        'console_url': f'https://{_pub_host(ctx, host, settings)}' if host else '',
        'device_url': f'https://{host}:{DEVICE_PORT}' if host else '',
        'apk_url': (f'http://{_pub_host(ctx, host, settings, http=True)}/api/v1/provisioning/agent.apk'
                    if host else ''),
        'authentik': atlas_instances.authentik_names(inst),
    }


def deploy_validate(data):
    """The repository is public and takes no credential; the store size is the
    one thing an operator can get wrong here (W205).

    ⚠️ Validated **before** the deploy starts, not inside it. A refusal
    halfway through a deploy leaves a half-built box, and the number is knowable
    from the form alone.
    """
    data = data or {}
    slug = data.get('slug') or None
    raw = data.get('store_gb')
    if raw in (None, ''):
        # Not supplied: an existing box keeps whatever it has, and a new one
        # gets no reservation at all rather than a size nobody chose.
        #
        # ⚠️ **The slug still travels (#88).** What this returns *replaces* the
        # request, so dropping it here turned "redeploy corona" into a deploy of
        # the plain deployment. `deploy()` already refuses a slug nobody
        # registered, so carrying it is safe.
        return ({'slug': slug} if slug else {}), None

    # ⚠️ The sizing mode and the agency travel with the deploy, because the
    # store is built during it and cannot be changed afterwards: `resize2fs`
    # will not shrink a mounted filesystem, and a fixed store cannot become
    # sparse once its blocks are allocated. Choosing wrong here is not a setting
    # an operator can correct later.
    #
    # ⚠️ Read **before** the size is judged, because the mode decides which
    # question to ask of it.
    mode, error = atlas_instances.validate_mode(
        data.get('mode') or atlas_instances.MODE_FIXED)
    if error:
        return {}, error

    # ⚠️ No `ctx` here — the registry calls this with the form data alone —
    # so `install_base()` answers from the box's own layout.
    _, free = _disk_free(install_base())
    # ⚠️ **0, and it is the honest figure now (W230).** This was the loop
    # image's size, meaning "space ATLAS already holds, which a resize may
    # count as available". There is no image, and without `ctx` there is no
    # registry to total either. Nothing is lost: `add_instance` has already
    # bounded the request against the pool with full knowledge, which the
    # dynamic branch above says in as many words.
    reserved = 0

    if mode == atlas_instances.MODE_DYNAMIC:
        # ⚠️ **The 85% ceiling is a limit on *reservations*, and a dynamic
        # deployment reserves nothing.** Applying it here refused a dynamic
        # deployment whose ceiling was the pool — 354.6 GB against a 322.7 GB
        # reservation cap — so the deploy never started while the instance had
        # already been recorded. The ceiling asks "may ATLAS take this much disk
        # now?", which is not the question a ceiling answers.
        #
        # The pool already bounded this figure in `add_instance`; all that is
        # left is that it be a real, positive size.
        try:
            size = int(float(raw) * GIB)
        except (TypeError, ValueError):
            return {}, 'Store size must be a number of gigabytes.'
        if size <= 0:
            return {}, 'There is no space left in the ATLAS budget.'
    else:
        # ⚠️ `in_use` is not consulted here. The "already storing N GB" refusal
        # needs the store mounted to measure, and this runs before the deploy
        # that mounts it; `ensure_store` refuses a shrink against the real image
        # anyway. Asking here with a zero would have looked like a check and
        # been none.
        size, error = validate_store_size(raw, free, 0, reserved)
        if error:
            return {}, error

    return {'store_bytes': size, 'mode': mode, 'slug': slug}, None


def _stale_deploy_key(dirpath):
    """Paths of the key a private-repo install left behind, if still present.

    The repository is public now, so this key opens nothing. It is removed on
    deploy rather than left to rot: a credential kept past its purpose is only
    ever a liability, and nobody audits a file they have forgotten exists.
    """
    base = os.path.dirname(dirpath)
    return [p for p in (os.path.join(base, f'.{KEY}_deploy_key'),
                        os.path.join(base, f'.{KEY}_deploy_key.pub'))
            if os.path.exists(p)]



def _module_head(ctx, dirpath):
    """The commit a checkout is on, or None.

    ⚠️ Through `ctx['_module_git']`, the same seam `deploy` uses, rather
    than a bare `subprocess.run` — a checkout under the console's home is
    readable either way today, but the seam is what keeps that true.
    """
    try:
        r = ctx['_module_git'](dirpath, 'rev-parse', 'HEAD', timeout=10)
        head = (getattr(r, 'stdout', '') or '').strip()
        return head or None
    except Exception:
        return None


def _write_build_file(dirpath, plog=None):
    """Record the checked-out revision where the container can still read it.

    ⚠️ `.dockerignore` excludes `.git`, and it should — but that leaves the
    running console unable to answer "is this exactly the code I think it is".
    It reported `revision unknown` on every InfraTAK deployment while the footer
    happily showed a version, which is the worse half of both worlds: a number
    to trust and no way to check it.

    ATLAS reads this file at `app/version.py:_from_file`, which exists for
    precisely this case. Written before the image is built, so it is copied in.
    """
    try:
        r = subprocess.run(
            ['git', '-C', dirpath, '-c', 'safe.directory=' + dirpath,
             'log', '-1', '--format=%h %cs'],
            capture_output=True, text=True, timeout=30,
        )
        if r.returncode != 0 or not r.stdout.strip():
            return None
        revision, _, committed = r.stdout.strip().partition(' ')
        with open(os.path.join(dirpath, 'BUILD'), 'w', encoding='utf-8') as handle:
            handle.write('revision=%s\ncommitted=%s\ndirty=false\n'
                         % (revision, committed))
        if plog:
            plog('  \u2713 Build stamp written (revision %s)' % revision)
        return revision
    except (OSError, subprocess.SubprocessError):
        return None


def _ls_remote(refs):
    """`git ls-remote` against the mirror, as ``{ref: sha}``. Raises on failure.

    ⚠️ An annotated tag lists as the tag *object*; its commit only appears on
    a separate ``<ref>^{}`` line, and only when that pattern is asked for
    explicitly. Callers that want the commit ask for both.
    """
    r = subprocess.run(['git', 'ls-remote', ATLAS_REPO_HTTPS] + list(refs),
                       capture_output=True, text=True, timeout=60, env=None)
    if r.returncode != 0:
        raise RuntimeError('git ls-remote failed: ' + (r.stderr or '')[-300:])
    found = {}
    for line in (r.stdout or '').splitlines():
        sha, _, ref = line.partition('\t')
        if sha.strip() and ref.strip():
            found[ref.strip()] = sha.strip()
    return found


def _resolve_install_target(ctx, plog):
    """The release a fresh install fetches, and the commit it must turn out to be.

    Returns ``(tag, commit)``. The same resolution `_run_update` uses — the
    selected channel's `VERSION` — so install and update agree on what a
    channel means (GH #81).

    ⚠️ **Checked, as the update path now is too (W415).** The channel's tag
    must dereference to the *same commit* as the channel's branch tip
    (`_channel_commit`), `deploy` then checks its signature
    (`_verify_release`), and `_verify_checkout` requires the clone's HEAD to be
    that commit.

    ⚠️ **The tip check alone is weak, and said so.** A repository owner, or a
    stolen token, can move the tag and the branch together and pass it. The
    signature is what catches that: the trusted keys are in this file
    (`ATLAS_ALLOWED_SIGNERS`), not on the mirror.

    ⚠️ **GitHub unreachable falls back to the pin, not to a refusal.** The pin
    is a scanned `main` release, which is the right thing for a box that
    cannot ask. It is logged, so a `dev` operator is not surprised.
    """
    channel = _channel_of(ctx)
    version = _latest_version(use_cache=False, channel=channel)
    if not version:
        plog(f'  ⚠ Could not read the {channel} channel (GitHub unreachable '
             f'or rate-limited) — installing the pinned {ATLAS_TAG}')
        return ATLAS_TAG, ATLAS_SHA
    tag = 'v' + version
    try:
        refs = _ls_remote(_channel_refs(channel, tag))
    except Exception as e:
        plog(f'  ⚠ Could not list the mirror ({str(e)[:120]}) — installing '
             f'the pinned {ATLAS_TAG}')
        return ATLAS_TAG, ATLAS_SHA
    try:
        commit = _channel_commit(refs, channel, tag)
    except RuntimeError as refused:
        tag, commit = _tip_release_instead(channel, tag, refused, plog)
    plog(f'  {channel} channel offers {tag} = {commit[:12]} (tag and branch agree)')
    return tag, commit


def _verify_checkout(ctx, dirpath, plog, tag, expected):
    """Check the checkout is the commit we meant to install.

    ⚠️ A tag is a pointer and whoever owns the repository can move it. Rule 8
    wants the SHA checked *after* the fetch, which is the only moment the
    difference is observable — between `_resolve_install_target` asking and
    the clone landing, the tag could have moved.

    ⚠️ `expected` must be the **commit** the tag dereferences to. An annotated
    tag is itself an object with its own hash, so `git rev-parse <tag>` and the
    HEAD of a clone made from it are different strings — and comparing them
    fails every time, which reads exactly like a tag that has been tampered
    with. Record `git rev-parse '<tag>^{}'`.
    """
    r = ctx['_module_git'](dirpath, 'rev-parse', 'HEAD', timeout=10)
    head = (r.stdout or '').strip()
    if not expected:
        plog(f'  ⚠ No commit recorded for {tag} — installed {head[:12]}')
        return head
    if not head or (not head.startswith(expected) and not expected.startswith(head)):
        raise RuntimeError(
            f'{tag} resolved to {head[:12] or "nothing"}, expected {expected[:12]} — '
            'refusing to install a tag that has moved'
        )
    plog(f'  ✓ Commit verified: {tag} = {head[:12]}')
    return head


_SSH_SIGNATURE = b'-----BEGIN SSH SIGNATURE-----'


def _check_release_signature(raw, tag, commit, signers=None):
    """Refuse a tag object unless it is `tag`, on `commit`, signed by a trusted key.

    `raw` is the tag object exactly as `git cat-file tag` prints it: headers,
    a blank line, the message, then the SSH signature over everything before it.
    Raises RuntimeError naming what is wrong; returns the principal that signed.

    ⚠️ **The `tag` header is checked, not just the signature.** A signature
    proves who made the object, not which release it is. Without the header
    check, an old signed tag object pushed under a newer ref name (with the
    channel branch moved onto its commit) verifies perfectly, and turns the
    update button into a downgrade.

    ⚠️ **Verified with `ssh-keygen -Y verify`, not `git verify-tag`.** The git
    route needs `gpg.ssh.*` config, and a config key naming a program is
    exactly what the broker's git gate refuses (`-c safe.directory` only)
    because it executes. This needs neither git config nor the broker.
    """
    signers = ATLAS_ALLOWED_SIGNERS if signers is None else signers
    cut = raw.find(_SSH_SIGNATURE)
    if cut < 0:
        raise RuntimeError(
            f'{tag} is not signed. Every ATLAS release is; refusing to install '
            'one that is not')
    payload, signature = raw[:cut], raw[cut:]
    header = payload.split(b'\n\n', 1)[0].decode('utf-8', 'replace').splitlines()
    if f'tag {tag}' not in header or f'object {commit}' not in header:
        raise RuntimeError(
            f'the signed tag fetched as {tag} does not describe {tag} at '
            f'{commit[:12]}: refusing what may be an older release replayed '
            'under a newer name')
    with tempfile.TemporaryDirectory() as tmp:
        allowed = os.path.join(tmp, 'allowed_signers')
        with open(allowed, 'w', encoding='utf-8') as handle:
            for principal, key in signers:
                handle.write(f'{principal} namespaces="git" {key}\n')
        sig = os.path.join(tmp, 'tag.sig')
        with open(sig, 'wb') as handle:
            handle.write(signature)
        for principal, _key in signers:
            r = subprocess.run(
                ['ssh-keygen', '-Y', 'verify', '-f', allowed, '-I', principal,
                 '-n', 'git', '-s', sig],
                input=payload, capture_output=True, timeout=30,
            )
            if r.returncode == 0:
                return principal
    raise RuntimeError(
        f'{tag} is signed, but not by a trusted ATLAS release key: refusing '
        'to install it')


def _verify_release(dirpath, plog, tag, commit):
    """Check the fetched tag in `dirpath` before its code is checked out.

    The tag object is read with plain git as the console user, the same way
    the fetch before it runs. See `_check_release_signature` for why not the
    broker.
    """
    r = subprocess.run(
        ['git', '-C', dirpath, '-c', 'safe.directory=' + dirpath,
         'cat-file', 'tag', 'refs/tags/' + tag],
        capture_output=True, timeout=30,
    )
    if r.returncode != 0:
        raise RuntimeError(
            f'{tag} is not an annotated, signed tag on this checkout: '
            + (r.stderr or b'').decode('utf-8', 'replace')[-200:])
    signer = _check_release_signature(r.stdout, tag, commit)
    plog(f'  ✓ Signature verified: {tag} signed by {signer}')


def _fetch_tag_argv(dirpath, tag):
    """The one fetch install and update use: this release's tag and nothing else.

    ⚠️ **Not `--tags`.** That pulls every tag on the mirror, and without
    `--force` git refuses to replace a tag the box already holds ("would
    clobber existing tag") and exits 1. So one old tag changed upstream, for
    example re-signed in place, made *every* later Update on a box holding it
    fail with "git fetch failed", whatever version it was updating to.

    The forced single-tag refspec fetches only what is about to be installed,
    and lets it replace a stale local copy. That is safe, because a moved tag
    is no longer trusted for being unchanged: `_verify_release` checks its
    signature and names, and `_verify_checkout` checks its commit.
    `--no-tags` stops git following other tags in along with it.
    """
    ref = 'refs/tags/' + tag
    # ⚠️ **`-c safe.directory` for this one folder (infra-TAK #934).** An ATLAS
    # folder often has mixed owners (work tree made as root, `.git` by the
    # console user). Git 2.35.2+ then refuses it with "dubious ownership" and
    # Update stopped here, after the backup, on every press. The sibling calls
    # (`_verify_release`, `_module_git`) already pass it. Never `*`: it names
    # only the folder being updated.
    return ['git', '-C', dirpath, '-c', 'safe.directory=' + dirpath,
            'fetch', '--no-tags', '--depth=1', 'origin',
            '+%s:%s' % (ref, ref)]


def _is_pin_fallback(tag, expected):
    """True for the offline fallback, the one install not checked by signature.

    The pin predates signing, and the commit recorded in this file is the
    stronger proof anyway: `_verify_checkout` holds the clone to it. Every
    release resolved from a channel is checked.
    """
    return (tag, expected) == (ATLAS_TAG, ATLAS_SHA)


def _channel_refs(channel, tag):
    """The refs `_channel_commit` needs, for one `_ls_remote` call."""
    tag_ref = 'refs/tags/' + tag
    return ['refs/heads/' + channel, tag_ref, tag_ref + '^{}']


def _channel_commit(refs, channel, tag):
    """The commit `tag` is, provided it is the `channel` branch tip. Raises otherwise.

    `refs` is `_ls_remote(_channel_refs(channel, tag))`. Install and update
    share this, so they agree on what "the channel's release" means.

    The mirror guarantees that by construction (one orphan commit per release,
    and the branch is moved onto it), so a disagreement means a tag moved away
    from its channel, or a `VERSION` naming a tag the branch does not hold.
    """
    branch_ref, tag_ref = 'refs/heads/' + channel, 'refs/tags/' + tag
    tip = refs.get(branch_ref)
    commit = refs.get(tag_ref + '^{}') or refs.get(tag_ref)
    if not commit:
        raise RuntimeError(
            f'The {channel} channel names {tag}, but the mirror has no such '
            'tag — refusing to install')
    if commit != tip:
        raise RuntimeError(
            f'{tag} is {commit[:12]} but the {channel} branch is at '
            f'{(tip or "nothing")[:12]} — refusing to install a tag that is '
            f'not the {channel} release')
    return commit


def _tip_release(channel):
    """``(tag, commit)`` of the release the `channel` branch tip is, from git alone.

    None when no version tag sits on the tip. Raises when the mirror cannot be
    listed. The highest version wins when two tags point at the tip.
    """
    branch_ref = 'refs/heads/' + channel
    refs = _ls_remote([branch_ref, 'refs/tags/v*', 'refs/tags/v*^{}'])
    tip = refs.get(branch_ref)
    best = None
    for ref, sha in refs.items():
        if not tip or not ref.startswith('refs/tags/v') or ref.endswith('^{}'):
            continue
        number = _parse_version(ref[len('refs/tags/'):])
        if number and (refs.get(ref + '^{}') or sha) == tip \
                and (best is None or number > best[0]):
            best = (number, ref[len('refs/tags/'):])
    return (best[1], tip) if best else None


def _tip_release_instead(channel, asked, refused, plog):
    """``(tag, commit)`` to use when the tag `asked` for is not the channel's tip.

    ⚠️ **The version number comes from a lookup that can be old (ops #2407).**
    `VERSION` is read through the GitHub API, and a saved or cached answer can
    name the release before the one now on the branch: fresh installs refused
    with "v2.44.0 is not the main release" while `main` was at v2.45.1. The
    branch tip is read with git, which has no saved copy, so when the two
    disagree the tag that sits on the tip is the answer.

    This only picks a tag. It must still be signed by a trusted key
    (`_verify_release`) and the clone must be its commit (`_verify_checkout`),
    so a moved tag is no easier to install than before: when the tip carries no
    version tag, or only `asked` itself, the original refusal is raised.
    """
    try:
        found = _tip_release(channel)
    except Exception:
        found = None
    if not found or found[0] == asked:
        raise refused
    plog(f'  ⚠ The version lookup said {asked}, but the {channel} branch is at '
         f'{found[0]} ({found[1][:12]}): the lookup was out of date. Using {found[0]}.')
    return found


def deploy(ctx, job, params):
    plog = _plog
    params = params or {}
    # ⚠️ The deployment being built, which is the plain one unless a slug was
    # chosen. Resolved from the recorded list rather than from the request, so a
    # deploy cannot build a deployment nobody registered.
    #
    # ⚠️ **An unknown slug is refused, not treated as the plain deployment.**
    # `by_slug` answers None for both "no slug given" and "no such slug", and
    # every other route already tells them apart through `_requested_instance`
    # / `_addressed`. Here the second reading is the dangerous one: a deploy
    # naming a slug nobody registered would build *over the plain deployment*
    # — its directory, its port, its compose project, its database volume.
    _requested_slug = (params.get('slug') or '').strip() or None
    _known = load_instances(ctx)
    _inst = atlas_instances.by_slug(_known, _requested_slug)
    if _requested_slug and _inst is None:
        raise RuntimeError(
            'No deployment is registered with the slug "%s". Refusing to '
            'deploy: an unrecognised slug would otherwise build over the '
            'plain deployment.' % _requested_slug)

    # ⚠️ **Refusing to build a second copy of something already running.**
    # On a box converted from root to non-root the console loses access to
    # `/root/atlas-*` while those containers keep serving. Every filesystem
    # question then answers "nothing installed", so without this the deploy
    # proceeds and builds under the home with the *same* compose project, the
    # same ports and the same database volume name as the deployment still
    # running — two ATLAS instances fighting over one identity, and the
    # operator's first sign of it is whichever one loses.
    if instance_is_stranded(ctx, _inst):
        _me_name = atlas_instances.derive(_inst)['name']
        raise RuntimeError(
            '%s is already running on this box, but the console cannot reach '
            'its files — which is what a conversion from a root install to a '
            'non-root one looks like. Refusing to deploy: it would build a '
            'second copy with the same compose project, ports and database '
            'volume as the one still serving. Move the deployment under the '
            "console's home first." % _me_name)
    # ⚠️ Resolved once, before anything is written. Every value below was a
    # module constant that quietly meant "the plain deployment". A deploy that
    # builds in the right directory and then configures itself with another
    # deployment's hostname, port and settings keys is not a deployment of
    # anything — it is two half-deployments overwriting each other.
    _me = deployment_identity(ctx, _inst, ctx['load_settings']())
    dirpath = _me['dir']
    _prefix = _me['settings_prefix']
    _app_port = _me['app_port']
    try:
        settings = ctx['load_settings']()

        # ⚠️ **Before anything is built (GH #137).** The device site uses
        # `client_auth { trust_pool … }`, which Caddy 2.7 does not have. On a
        # 2.7 box the render was rejected, the previous Caddyfile was put back,
        # and the deploy stopped at step 6 saying the listener "was rendered
        # without" — after building everything, and naming the wrong cause.
        _tp = ctx.get('_caddy_supports_trust_pool')
        if _tp is not None and not _tp():
            _cv = '.'.join(map(str, ctx['_caddy_version_tuple']()))
            raise RuntimeError(
                "ATLAS's device channel needs Caddy 2.8 or newer (it verifies "
                'tablets with client_auth trust_pool, which Caddy %s does not '
                'have). Open the Caddy page, click Update, then deploy ATLAS '
                'again.' % _cv)

        # ── 1/7 Docker ────────────────────────────────────────────────────────
        plog('━━━ Step 1/7: Checking Docker ━━━')
        rc, version = ctx['_docker_probe']()
        if rc != 0:
            plog('  Docker not found — installing...')
            if not ctx['_install_docker_engine'](plog):
                raise RuntimeError('Docker install failed — see log above')
            plog('✓ Docker installed')
        else:
            plog(f'✓ Docker present: {version}')

        # ── 2/7 Source ────────────────────────────────────────────────────────
        plog('')
        plog('━━━ Step 2/7: Fetching ATLAS ━━━')
        # Three ways to have a key, in order of how deliberate they are:
        # pasted into the deploy form, kept from a previous deploy, or already
        # placed on the box by an operator who would rather not paste a private
        # key into a web form at all. The last one is the reason this checks the
        # filesystem — the key never has to travel.
        # A key left over from when this repository was private opens nothing
        # now. Removed here rather than left to rot.
        for stale in _stale_deploy_key(dirpath):
            try:
                os.remove(stale)
                plog(f'  Removed the obsolete deploy key ({stale})')
            except OSError:
                pass
        repo = ATLAS_REPO_HTTPS
        # ⚠️ The selected channel's release, not a constant (GH #81) — and
        # resolved before anything is fetched, so a refusal leaves the box as
        # it was.
        tag, expected = _resolve_install_target(ctx, plog)
        signed = not _is_pin_fallback(tag, expected)

        # ⚠️ **Not backwards (ops #982).** Update refuses to move a built
        # deployment to an older release; Deploy on the same deployment did
        # not, and took ATLAS down (2.3.0 rebuilt on 2.2.2, database already
        # migrated). Asked before git touches the checkout, so a refusal leaves
        # the box as it was. The pin fallback is checked too: it is the older
        # release most likely to be offered.
        _built = _installed_version(ctx, _inst)
        refusal = _downgrade_lines(_built, tag.lstrip('vV'), _channel_of(ctx))
        if refusal:
            for line in refusal:
                plog(line)
            if _is_pin_fallback(tag, expected):
                # ⚠️ The cause is GitHub, not the channel. "Switch the channel
                # back" would send an operator the wrong way, and GitHub's
                # unauthenticated limit (60 an hour per address) is easy to hit.
                raise RuntimeError(
                    'ATLAS could not read the release list from GitHub (it '
                    'may be rate-limited), and the only release left was the '
                    'old built-in ' + tag + ', which is older than the ' +
                    (_built or '?') + ' this deployment runs. Nothing was '
                    'changed. Try again in a few minutes.')
            raise RuntimeError(
                refusal[1].strip() + ' Nothing was changed. Switch the ATLAS '
                'channel back to the one this deployment came from, then press '
                'Update.')

        # ⚠️ **A dump before the checkout moves, as Update takes one (ops #1340).** Deploy on a
        # built deployment checks out the release and rebuilds `api`, which migrates the database
        # forward, and until now it took no dump: the one button that rebuilds on top of data had
        # no way back. Only for a deployment that finished a deploy before (its commit is
        # recorded after the containers are up) and whose containers exist: a first deploy that
        # failed halfway holds no data worth keeping, and refusing its repair would trap it.
        if (_built and settings.get(f'{_prefix}commit_sha') and
                os.path.isdir(os.path.join(dirpath, '.git')) and
                instance_is_built(ctx, _inst)):
            plog('')
            backup_before_change(ctx, _inst, _built, plog,
                                 header='━━━ Backing up the database first ━━━')

        if os.path.isdir(os.path.join(dirpath, '.git')):
            plog(f'  Already cloned at {dirpath} — fetching {tag}')
            ctx['_module_git'](dirpath, 'checkout', '--', '.', timeout=60)
            r = subprocess.run(
                _fetch_tag_argv(dirpath, tag),
                capture_output=True, text=True, timeout=300, env=None,
            )
            if r.returncode != 0:
                raise RuntimeError(f'git fetch failed: {r.stderr[-300:]}')
            if signed:
                _verify_release(dirpath, plog, tag, expected)
            ctx['_module_git'](dirpath, 'checkout', '-f', tag, timeout=60)
        else:
            os.makedirs(dirpath, exist_ok=True)
            plog(f'  Cloning {repo} @ {tag}')
            r = subprocess.run(
                ['git', 'clone', '--depth=1', '--branch', tag, repo, dirpath],
                capture_output=True, text=True, timeout=600, env=None,
            )
            if r.returncode != 0:
                hint = ''
                if 'Permission denied' in r.stderr or 'not read from remote' in r.stderr:
                    hint = ' — the repository is private; supply a read-only deploy key'
                raise RuntimeError(f'git clone failed{hint}: {r.stderr[-300:]}')
            if signed:
                # After the clone (there is nothing to check before it), and
                # before anything in it is built or run.
                try:
                    _verify_release(dirpath, plog, tag, expected)
                except RuntimeError:
                    # ⚠️ Nothing would run it, but an unverified tree should not
                    # sit in the install directory. `git clone` only accepts an
                    # empty directory, so everything in it is the clone.
                    # Through `_rm_priv`, the module's one way to delete.
                    err = _rm_priv(dirpath, os.path.dirname(dirpath.rstrip('/')))
                    plog('  ⚠ ' + err if err else
                         '  Removed the refused clone from ' + dirpath)
                    raise
        commit = _verify_checkout(ctx, dirpath, plog, tag, expected)
        _write_build_file(dirpath, plog)
        plog('✓ Source in place')

        # ── 3/7 Configuration ─────────────────────────────────────────────────
        plog('')
        # ── Reserved store ───────────────────────────────────────────
        # ⚠️ **Before configuration and long before compose.** The mounts have
        # to exist before Docker creates a volume or a container writes a byte;
        # otherwise ATLAS populates the root filesystem and the reservation
        # stays an empty file that nobody notices until the disk is full.
        store_bytes = params.get('store_bytes')
        if store_bytes:
            plog('')
            # ⚠️ The prose follows the mode. It said "allocated up front so
            # nothing else on this box can claim it" for a *dynamic* deployment,
            # which claims nothing up front — an operator reading that would
            # expect `df` to move and be right to call it a bug when it did not.
            if params.get('mode') == atlas_instances.MODE_DYNAMIC:
                plog('━━━ Preparing the ATLAS store ━━━')
                plog(f'  Up to {store_bytes / GIB:.1f} GB, shared with the rest of')
                plog('  this box and taken only as it is used.')
                plog('  ⚠ `df` will not move now. It moves as this deployment')
                plog('  stores things, and moves back when they are deleted.')
            else:
                plog('━━━ Reserving the ATLAS store ━━━')
                plog(f'  {store_bytes / GIB:.1f} GB, allocated up front so nothing else')
                plog('  on this box can claim it.')
                plog('  ⚠ `df` will show this space as used from now on — that is the')
                plog('  reservation working, not a leak.')
            err = ensure_store(ctx, store_bytes, plog,
                               mode=params.get('mode'), inst=_inst)
            if err:
                raise RuntimeError(f'Reserved store: {err}')
            # ⚠️ Asked about *this* deployment. Without the instance it read
            # the plain store, which on this box does not exist — hence
            # "0 GB usable inside a 0 GB reservation" after a store had just
            # been built successfully.
            facts = store_facts(ctx, mode=params.get('mode'), inst=_inst)
            if params.get('mode') == atlas_instances.MODE_DYNAMIC:
                plog(f'  ✓ {facts["usable_gb"]} GB usable, sharing this box\'s disk')
            else:
                plog(f'  ✓ {facts["usable_gb"]} GB usable inside a '
                     f'{facts["reserved_gb"]} GB reservation')
            plog('  ⚠ Compose will warn that the Postgres volume "was not created')
            plog('  by Docker Compose". Expected: it is backed by the store.')

        plog('')
        plog('━━━ Step 3/7: Writing configuration ━━━')
        # Generated once and kept. Regenerating on a re-deploy would leave the
        # existing database unopenable by the application that owns it.
        #
        # ⚠️ Persisted *here*, before anything uses it — not with the rest of the
        # settings in step 6. Postgres applies POSTGRES_PASSWORD only when it
        # initialises an empty volume and ignores it ever after, so the moment
        # step 4 starts the database this value is baked in. A deploy that then
        # failed anywhere before step 6 left no record of it, and the next
        # attempt generated a fresh password against a volume that still held
        # the old one:
        #
        #     FATAL: password authentication failed for user "takmdm"
        #
        # — with the API sitting on "waiting for database..." forever and the
        # database permanently unopenable. Writing it first costs nothing: an
        # abandoned deploy leaves a password for a database that may not exist,
        # which is harmless, and a resumed one reuses it, which is the point.
        # ⚠️ Keyed to this deployment. Under the shared `atlas_pg_password` an
        # agency deploy overwrote the plain deployment's record, and the next
        # time anything needed it the database it belonged to was permanently
        # unopenable — the exact failure the comment above describes, caused by
        # a second deployment rather than a second attempt.
        pg_password = settings.get(f'{_prefix}pg_password')
        if not pg_password:
            pg_password = secrets.token_urlsafe(24)
            s_early = ctx['load_settings']()
            s_early[f'{_prefix}pg_password'] = pg_password
            ctx['save_settings'](s_early)
        fqdn = _me['host']

        if not fqdn:
            plog('  ⚠ No domain resolved for this box.')
            plog('    The console will still work through Caddy, but devices')
            plog('    cannot be enrolled without a hostname to put in the QR.')

        # ⚠️ **Written as the console, not through `_write_priv` (W240).**
        # The install directory is the console's own, and `_write_priv` on a
        # broker box is `_do_write`: `os.open` as uid 0, `fchmod`, **no
        # chown**. That left `<home>/atlas/<slug>/.env` `root:root 0600` on
        # every non-root install, and everything that reads it back --
        # `_arm_admin_gates`, `_set_trusted_proxies`, `_push_email_relay` --
        # took `except OSError: return False` while the deploy printed
        # "✓ ATLAS deployed".
        #
        # ⚠️ The effect was not cosmetic: `TAKMDM_ADMIN_GROUP` stayed blank,
        # `TAKMDM_PROXY_AUTH_SECRET` was never written, `TAKMDM_TRUSTED_PROXIES`
        # kept its wide fallback and the relay was never wired. The refuse
        # branch W229 added for exactly this was unreachable, because the
        # `OSError` return came first.
        #
        # Guide §8: files under the module's own directory are the console's
        # to read and write directly; `_write_priv` is for root-owned paths.
        # Compose still reads this file as root, through the broker.
        _write_own(os.path.join(dirpath, '.env'), _ENV_TEMPLATE.format(
            trusted_proxies=_bridge_gateway(_me['compose_project']),
            pg_password=pg_password,
            device_url=_me['device_url'],
            apk_url=_me['apk_url'],
            console_url=_me['console_url'],
            # ⚠️ Quoted here and nowhere else. The instance record holds
            # the plain name — it is what the console renders — and the
            # escaping belongs only where compose parses it.
            agency_name=_env_quote(_me['agency_name']),
        ), 0o600)
        # ⚠️ The allocated port, not `APP_PORT`. Two deployments both binding
        # 127.0.0.1:8760 would leave the second failing to start with a port
        # conflict that says nothing about which deployment claimed it — and
        # Caddy's upstream for the second one points at the first.
        _write_own(
            os.path.join(dirpath, 'docker-compose.override.yml'),
            _COMPOSE_OVERRIDE.format(app_port=_app_port),
        )
        plog(f'✓ .env and docker-compose.override.yml written (app on 127.0.0.1:{_app_port})')
        # ⚠️ Checked against the release that was just checked out, because a
        # setting compose does not name reaches nothing and says nothing. Not
        # fatal: the deployment works, minus whatever that setting did, and
        # failing the deploy over it would be worse than naming it.
        _inert = env_keys_that_reach_nothing(dirpath)
        if _inert:
            plog('  ⚠ This release does not read: ' + ', '.join(_inert))
            plog('    They are in .env and its docker-compose.yml does not name')
            plog('    them, so the application will never see them. Whatever')
            plog('    they configure is not configured.')

        # ⚠️ **Chowned through the broker, because the image's uid is not
        # negotiable.** Running the container as the console's uid instead was
        # tried and failed on the box: ATLAS's image is `USER takmdm` (1000)
        # and cannot fix `/pki` itself, so the init step died with
        # `PermissionError: /pki/ca.crt`. The ownership has to be right on the
        # host before the container starts.
        #
        # ⚠️ Recursive, and that matters on a re-deploy: files the previous
        # run left behind need the same owner, or the application can read its
        # own CA and not renew it.
        for name in WRITABLE_DIRS:
            path = os.path.join(dirpath, name)
            os.makedirs(path, exist_ok=True)
            err = _chown_priv(path, APP_UID, APP_GID)
            if err:
                raise RuntimeError(err)
        plog('✓ %s owned by uid %d (the container is not root)'
             % (', '.join(WRITABLE_DIRS), APP_UID))

        # ⚠️ Before the containers start, so the renewal container's uid and
        # ATLAS's client key are in `.env` when compose reads it.
        _renewal = atlas_renewal.ensure(ctx, _inst, dirpath, write_env_value, plog)
        # ATLAS W460: before the containers start, so `api` mounts the folder
        # this console made rather than one Docker makes as root.
        atlas_tak_cas.refresh(dirpath, plog)

        # ── 4/7 Start ─────────────────────────────────────────────────────────
        plog('')
        plog('━━━ Step 4/7: Starting containers ━━━')
        # `api` alone: it depends_on db and the one-shot migration step, and
        # naming it keeps ATLAS's own nginx out of a deployment where Caddy is
        # the only thing that should be terminating TLS.
        r = _compose(ctx, 'up -d --build api', timeout=1800, inst=_inst)
        if r.returncode != 0:
            raise RuntimeError(compose_error(r, 'docker compose up'))
        plog('✓ Containers built and started')

        # ⚠️ Only now can the bridge subnet be read — `docker compose up` is what
        # creates the network, and `.env` was written before it existed. So a fresh
        # install starts on the broad fallback and is narrowed here, on the same
        # deploy, rather than staying wide until somebody happens to update
        # (SEC_AUDIT.md S-1).
        if _set_trusted_proxies(dirpath, plog, _me['compose_project']):
            r2 = _compose(ctx, 'up -d api', timeout=600, inst=_inst)
            if r2.returncode != 0:
                plog('  ⚠ Could not restart with the narrowed range; it applies on '
                     'the next update')
        if _renewal['ready']:
            atlas_renewal.start(
                lambda action: _compose(ctx, action, timeout=1800, inst=_inst), plog)

        # ── 5/7 Firewall ──────────────────────────────────────────────────────
        plog('')
        plog('━━━ Step 5/7: Opening the device port ━━━')
        ok, detail = ctx['_fw_allow'](DEVICE_PORT, 'tcp')
        plog(f'  {"✓" if ok else "⚠"} allow {DEVICE_PORT}/tcp — {detail}')
        if not ok:
            # Not fatal: a box with no firewall installed answers "no firewall
            # present", and the port is reachable anyway. A box that *has* one
            # and refused is a problem the operator needs to see, not a reason
            # to unwind a working deployment.
            plog('    The device port may be unreachable until this is resolved.')

        # ── 6/7 Register ──────────────────────────────────────────────────────
        plog('')
        plog('━━━ Step 6/7: Registering the module ━━━')
        s = ctx['load_settings']()
        # ⚠️ `atlas_enabled` stays unprefixed on purpose: it means "the ATLAS
        # module is installed on this box", which is what `detect`, the tile and
        # `caddy_sites` ask. *Which* deployments exist is `atlas_instances`.
        # Prefixing it would have made an agency-only box report ATLAS absent
        # and emit no vhost at all.
        s[f'{KEY}_enabled'] = True
        s[f'{_prefix}pg_password'] = pg_password
        s[f'{_prefix}commit_sha'] = commit
        ctx['save_settings'](s)

        # ⚠️ **Staged before the Caddyfile is rendered, and fatal if it
        # fails (upstream review, item 1).** `caddy_sites` only emits the
        # `:8449` device listener when a trust pool is actually on disk. This
        # write used to happen *inside* that renderer, so when it failed the
        # block was silently omitted — and the deploy went on to print
        # "Devices: https://…:8449 (mutual TLS)" over a device channel that
        # did not exist. A device channel that is absent must stop the deploy,
        # not decorate it.
        staged = sync_device_ca_for_caddy(_inst, ctx)
        if not staged:
            raise RuntimeError(
                'Could not stage the device CA for Caddy at %s. The device '
                'channel on :8449 would be silently missing while the rest of '
                'the deployment looked healthy, so this stops here.'
                % device_ca_path(_inst))
        plog('✓ Device CA staged for Caddy at %s' % staged)

        _rendered_at = time.time()
        ctx['generate_caddyfile'](s)
        # ⚠️ Read back. Staging the CA and rendering the listener are two
        # different questions, and on the first Rocky non-root deploy the first
        # was true while the second was false (see `_ca_is_staged`).
        if not _caddyfile_has_device_listener(_me['host'], ctx):
            raise RuntimeError(
                _device_listener_missing(ctx, _me['host'], staged, _rendered_at))
        plog('✓ Device listener :%d rendered for %s' % (DEVICE_PORT, _me['host']))
        if ctx['_caddy_reload'](plog):
            plog('✓ Caddy reloaded')

        # ⚠️ After generate_caddyfile above, because arming the header check
        # depends on reading the vhost it just wrote.
        # ⚠️ `inst`, or the agency's own administrators are rejected by ATLAS
        # with a 403 *after* Authentik has let them in — the confusing half of a
        # lockout, where the proxy says yes and the application says no.
        restart_api = _arm_admin_gates(ctx, dirpath, plog, inst=_inst,
                                       global_group=_global_admin_group(ctx))
        restart_api = _push_email_relay(ctx, dirpath, plog) or restart_api
        if restart_api:
            _compose(ctx, 'up -d api', timeout=300, inst=_inst)
        # ops #2007: after the vhost and the restart above, which it depends on.
        converge_device_gate_one(ctx, _inst, plog)
        _seed_relay_choice(ctx, plog, inst=_inst)

        # ── The certificate authority is split before anyone can use it ──────
        #
        # ⚠️ Automatic, because a manual ceremony is not a control. The previous
        # design asked the operator to run five commands over SSH; SEC_AUDIT S-2
        # stayed Severe for months because nobody did, and W185 found the console
        # telling the ones who half-finished that they were done.
        #
        # This leaves the root key **on the box** — the card is what gets it off.
        # Issuing here is what makes that possible: once an intermediate signs,
        # removing the root costs nothing and breaks nothing.
        plog('')
        plog('━━━ Securing the certificate authority ━━━')
        out = _compose_exec(
            ctx, ['python', '-m', 'app.cli', 'ca-issue-intermediate'], timeout=120,
            inst=_inst,
        )
        if out and 'issuing CA' in out:
            plog('✓ Issuing certificate created — the root key is now only needed')
            plog('  to renew it, about twice a decade.')
            # ⚠️ **Re-staged, because the intermediate did not exist when the
            # bundle was written.** Step 6 stages the trust pool and this runs
            # after it, so a fresh deployment ended up with a pool holding the
            # root alone — measured on the box: one certificate,
            # `CN = TAK-MDM Device CA`, while `pki/issuing.crt` sat beside it.
            #
            # That matters exactly as the staging function's own comment says:
            # once the root is offline the devices are issued by the
            # intermediate, and Caddy cannot verify them from the root alone.
            # The failure arrives later, at a tablet, as a TLS handshake that
            # refuses — nothing in the deploy log would ever have mentioned it.
            restaged = sync_device_ca_for_caddy(_inst, ctx)
            if restaged:
                ctx['_caddy_reload']()
                plog('✓ Trust bundle re-staged with the issuing certificate')
            else:
                plog('⚠ Could not re-stage the trust bundle. Devices issued by')
                plog('  the intermediate will not be trusted until it is staged.')
            plog('⚠ The root key is still on this server. Open the ATLAS module')
            plog('  page and save your recovery file — it takes one click.')
        else:
            # Not fatal. A deployment with an unsplit CA works exactly as it
            # always did; it is simply still carrying the risk.
            plog('⚠ Could not create the issuing certificate. ATLAS works, but the')
            plog('  root key cannot be moved off this server until it exists.')

        # ── 7/7 Authentik ─────────────────────────────────────────────────────
        plog('')
        plog('━━━ Step 7/7: Administrator sign-in ━━━')
        token = (ctx['_get_authentik_env_value'](s, 'AUTHENTIK_TOKEN') or
                 ctx['_get_authentik_env_value'](s, 'AUTHENTIK_BOOTSTRAP_TOKEN'))
        if fqdn and token:
            plog('  Registering the console with Authentik...')
            # ⚠️ This is what makes the console reachable *and* restricted.
            # Without an application the outpost has nothing to authorise, so
            # Caddy's forward_auth never sets the identity headers ATLAS reads
            # and the console answers 401 to everyone, permanently.
            ensure_authentik_app(ctx, fqdn, token, plog=plog, settings=s,
                                 inst=_inst)
            # ⚠️ Again, outside the app registration. That step returns early
            # (no flow yet, a provider it could not resolve) without reaching
            # the group, and said nothing when it did. Idempotent: on the
            # ordinary path this only confirms what was just made.
            _reconcile_agency_group(ctx, _inst, plog)
            # ATLAS W495: after the agency group, which its role is scoped to.
            _reconcile_roster(ctx, _inst, plog)
            # ⚠️ Last of the Authentik steps, after the access policy is bound
            # (ops #985): on a Hardened box a new application must carry the
            # require-MFA binding like every other login app.
            _reassert_mfa(ctx, plog)
            # Re-emit now that the application exists: the console vhost only
            # grows its forward_auth block once Authentik is in the picture.
            ctx['generate_caddyfile'](ctx['load_settings']())
            ctx['_caddy_reload'](plog)
            # ATLAS W504: after the vhost is re-emitted, which it checks.
            if _reconcile_signed_identity(ctx, _inst, plog):
                _compose(ctx, 'up -d api', timeout=300, inst=_inst)
            plog('  ✓ Sign in with an Authentik administrator account.')
        else:
            # ⚠️ Degrading here does NOT mean an open console. ATLAS has two auth
            # modes and no middle one; without Authentik the honest answer is
            # that the console is not published, and is reached over an SSH
            # tunnel exactly as the console-by-IP row was resolved.
            plog('  ⚠ Authentik not configured — the console vhost is NOT published.')
            plog('    Reach it over an SSH tunnel:')
            plog(f'      ssh -L {_app_port}:127.0.0.1:{_app_port} <this host>')

        plog('')
        plog('  Waiting for ATLAS to answer...')
        if _app_answers(_app_port):
            plog('✓ ATLAS deployed.')
        else:
            plog('✓ ATLAS deployed, but it is still starting. The page shows an error until it is up;')
            plog('  if that lasts more than a few minutes, look at Logs on this page.')
        if fqdn:
            plog(f'  Console:  https://{_pub_host(ctx, fqdn, None)}/')
            plog(f'  Devices:  https://{fqdn}:{DEVICE_PORT}/  (mutual TLS)')
        plog('')
        # The agent and the launcher ship with the source and load into the
        # library on first start, so enrolment works with no upload at all.
        # Said out loud because an operator has no other way to know the
        # library is not empty.
        plog('  Bundled and ready: ATLAS Agent (device policy controller)')
        plog('  and ATLAS Launcher. Enrollment tokens can be minted now.')
        # GH #1025: with Remote Assist installed, link the two (after the deploy
        # has finished, so a link problem never fails it).
        _notify_remote_assist(ctx, plog)
        job.update({'running': False, 'complete': True, 'error': False})
    except Exception as exc:
        plog(f'ERROR: {exc}')
        job.update({'running': False, 'complete': False, 'error': True})


# --------------------------------------------------------------------------- #
# Authentik, and the CA Caddy needs
#
# ⚠️ These live here rather than in app.py. They are ATLAS's own logic — how
# ATLAS registers itself with Authentik, how it is restricted to
# administrators, and where its device CA has to be copied for Caddy to read.
# Nothing else in infra-TAK calls them, so nothing else should carry them: the
# module adapts to the console, not the other way round.
#
# What they *do* need from the console arrives through ctx, which is the
# sanctioned direction (rule 10: a module imports nothing from app.py).
# --------------------------------------------------------------------------- #

def caddy_base():
    """Where Caddy keeps its data, as one overridable answer.

    ⚠️ **A function, so tests can redirect it.** Hardcoding `/var/lib/caddy`
    is what made three store tests create real directories under the drive
    root on Windows (upstream review, item 9) — the same trap, one directory
    over. Anything a test needs to *write* has to be reachable from a
    fixture.

    ⚠️ `pwd` is imported here, not at module scope: it is Unix-only and
    these tests run on Windows, where the import itself fails.
    """
    try:
        import pwd as _pwd
        home = _pwd.getpwnam('caddy').pw_dir
        if home and os.path.isdir(home):
            return home
    except (ImportError, KeyError, AttributeError):
        pass
    return '/var/lib/caddy'


def _read_maybe_priv(path, ctx=None):
    """Text at `path`, or None. Tries as the console, then asks the broker.

    ⚠️ **Any filesystem question about a container-owned path is
    unanswerable by the console**, and that includes `os.path.exists`. `pki/`
    is `drwx------` under the application's uid, so the console cannot even
    traverse it: `exists()` answers False about a file that is plainly there.
    Four separate failures tonight were this same shape — read, chown,
    delete, and then an existence probe standing in front of a read that had
    already been fixed.
    """
    try:
        # ⚠️ **`O_NOFOLLOW` and `S_ISREG` (W240).** A root-era console reads
        # here as uid 0, and the paths are inside `pki/`, which the container
        # owns. A planted `pki/issuing.crt -> /etc/shadow` would otherwise be
        # read by root and concatenated into the device-CA bundle, which is
        # staged `0644` where Caddy -- and anything else on the box -- can
        # read it. The `S_ISREG` check closes the same trick through a fifo,
        # which would hang the deploy instead.
        fd = os.open(path, os.O_RDONLY | O_NOFOLLOW)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                return None
            with os.fdopen(fd, 'r') as handle:
                fd = None
                return handle.read().strip()
        finally:
            if fd is not None:
                os.close(fd)
    except OSError:
        pass
    reader = (ctx or {}).get('_read_priv')
    if reader is None:
        return None
    try:
        return (reader(path) or '').strip()
    except Exception:
        return None


def device_ca_path(inst=None):
    """Where Caddy reads this deployment's device CA. Pure — touches nothing.

    ⚠️ One directory per deployment. A shared `atlas/device-ca.crt` would
    have the last instance to deploy overwrite every other agency's trust
    pool, and Caddy would then verify one agency's devices against another
    agency's CA.
    """
    return posixpath.join(caddy_base(), atlas_instances.derive(inst)['name'],
                          'device-ca.crt')


def _ca_is_staged(inst=None, ctx=None):
    """Is there actually a trust pool at that path?

    ⚠️ Asked rather than assumed, because the answer decides whether the
    device listener is emitted at all. `caddy_sites` runs on every Caddyfile
    render, long after the deploy that staged it.

    ⚠️ **The direct probe is not enough (v10.1.80 T&E, Rocky non-root).**
    `/var/lib/caddy` is `drwxr-x--- caddy:caddy`. The console can traverse it
    only where something once added it to the `caddy` group (the MediaMTX
    editor setup does, on Ubuntu boxes that ran it); on a born-non-root Rocky
    box it is `takwerx wheel` and `getsize()` raised EACCES about a file the
    deploy had just staged through the broker. The listener was then left out
    of the Caddyfile while the deploy log read staged + reloaded. Same shape
    as the `pki/` lesson: a stat the console cannot make is not "absent".
    So on OSError, ask the broker, which can read that path.
    """
    path = device_ca_path(inst)
    try:
        return os.path.getsize(path) > 0
    except OSError:
        pass
    reader = ((ctx or get_ctx()) or {}).get('_read_priv')
    if reader is None:
        return False
    try:
        return bool((reader(path) or '').strip())
    except Exception:
        return False


def _caddyfile_has_device_listener(host, ctx=None):
    """Did the render actually emit `<host>:8449 {`? Read back, never assumed.

    ⚠️ A read the console cannot make is not "absent" — same lesson as
    `_ca_is_staged`. On OSError ask the broker before concluding the listener
    is missing (GH #137).
    """
    if not host:
        return True
    body = _read_maybe_priv('/etc/caddy/Caddyfile', ctx)
    return ('%s:%d {' % (host, DEVICE_PORT)) in (body or '')


def _device_listener_missing(ctx, host, staged, since):
    """Why the device listener is not in the Caddyfile on disk, for the deploy log.

    ⚠️ **Name the real cause when there is one (GH #137).** When `caddy
    validate` rejects the new file, the console puts the old one back — so the
    listener *was* rendered and the file on disk simply is not it. Blaming the
    render sent the reporter nowhere. `since` is when this deploy rendered, so
    a rejection left over from an earlier write is not blamed.
    """
    rej = (ctx or {}).get('_caddy_last_validate_error') or {}
    if rej.get('err') and rej.get('ts', 0) >= since:
        return ('Caddy rejected the new Caddyfile, so the previous one was kept '
                'and the :%d device listener for %s is not live. Caddy said: %s'
                % (DEVICE_PORT, host, rej['err']))
    return ('The Caddyfile was rendered without the :%d device listener for %s '
            'although the device CA is staged at %s. Stopping here rather than '
            'leaving the device channel silently missing.'
            % (DEVICE_PORT, host, staged))


def sync_device_ca_for_caddy(inst=None, ctx=None):
    """Deploy a Caddy-readable copy of ATLAS's device CA; return its path or None.

    ATLAS issues its own client certificates to enrolled tablets, and Caddy has
    to verify them at the device listener. The CA lives in the module's install
    directory, which is root-owned — and Caddy runs as the unprivileged `caddy`
    user, so pointing `client_auth` there makes Caddy fail to start. Same
    problem, same answer, as the custom-certificate copy below.

    ⚠️ Only the *certificate* is copied. The CA private key stays where it is:
    Caddy needs to verify signatures, which takes the public half alone, and a
    copy of the key readable by a web server is a fleet's device identity one
    file-read away.
    """
    # ⚠️ The instance's own directory first, then the two historical locations
    # for the plain deployment. Dropping the legacy probe would break a box whose
    # checkout predates `install_base`, and keeping it costs two `os.path.exists`
    # calls.
    candidates = [instance_paths(None, inst)['dir']]
    if not atlas_instances.derive(inst)['slug']:
        candidates += ['/root/atlas', os.path.expanduser('~/atlas')]
    for base_dir in candidates:
        # ⚠️ Asked by *reading*, not by `os.path.exists` — see
        # [_read_maybe_priv]. The probe used to be an `exists()` that the
        # console cannot answer for a directory the application owns, so this
        # returned None about a certificate sitting right there.
        if _read_maybe_priv(os.path.join(base_dir, 'pki', 'ca.crt'), ctx):
            break
    else:
        print('[' + KEY + '] no device CA found in: '
              + ', '.join(candidates), flush=True)
        return None

    # ⚠️ Root **plus every intermediate**, not just `ca.crt` (ATLAS W172).
    #
    # Once the root is taken offline, devices are issued by an intermediate and
    # present a certificate Caddy cannot verify from the root alone. Caddy's
    # `trust_pool file` reads a bundle, so they concatenate — and retired
    # intermediates stay in it, because the certificates they signed are valid
    # until they expire and those devices chain through them.
    #
    # Only certificates. The private halves never leave the install directory:
    # verification takes the public half, and a key readable by a web server is a
    # fleet's identity one file-read away.
    pki_dir = os.path.join(base_dir, 'pki')
    bundle_parts = []
    # ⚠️ **Read through the broker when the console cannot read it itself.**
    # `pki/` is owned by the application's uid and created `drwx------`, so
    # after the host-side chown the console is locked out of the very
    # certificate it has to stage — a plain `open()` raises `PermissionError`,
    # the loop swallowed it, the bundle came back empty and the device
    # listener silently vanished. Measured: `drwx------ 1000 1000`.
    #
    # ⚠️ Certificates only, and that does not change. The private halves
    # never leave the install directory: verification takes the public half,
    # and a key readable by a web server is a fleet's identity one file-read
    # away.
    # ⚠️ **One named file, because the console cannot list a directory it
    # cannot traverse.** This used to glob `pki/retired/*.crt`. That glob runs
    # as the console; `pki/` is `drwx------` owned by the application's uid,
    # so it returned nothing -- silently -- and after the first CA renewal the
    # pool staged here would have been missing every retired intermediate.
    # A device issued by one chains through it, so all of them would have
    # stopped being trusted at the edge, with no error anywhere.
    #
    # `_read_priv` reads a *named* path and there is no brokered `listdir`, so
    # the module could not close this from its side. ATLAS closes it instead:
    # it knows the set, and since W234 it publishes it as one file.
    bundle = _read_maybe_priv(os.path.join(pki_dir, BUNDLE_CERT), ctx)
    if bundle:
        bundle_parts.append(bundle)
    else:
        # ⚠️ **The fallback is not decoration and is not safe either.** A
        # deployment on a release older than W234 publishes no bundle, and
        # this has to go on working for it -- but what it assembles is
        # `ca.crt` + `issuing.crt` and *nothing retired*, for the reason
        # above. That is correct until the deployment's first CA renewal and
        # wrong, invisibly, ever after.
        #
        # So it says so. The alternative -- failing the deploy -- would
        # strand every existing deployment on an upgrade, and the condition
        # clears itself the moment ATLAS is updated.
        print('[' + KEY + '] ' + pki_dir + ' has no ' + BUNDLE_CERT
              + ': this ATLAS predates W234, so the trust pool is being '
              + 'assembled here and CANNOT include retired intermediates. '
              + 'Update ATLAS before renewing this CA.', flush=True)
        for candidate in (os.path.join(pki_dir, 'ca.crt'),
                          os.path.join(pki_dir, 'issuing.crt')):
            text = _read_maybe_priv(candidate, ctx)
            if text and text not in bundle_parts:
                bundle_parts.append(text)
    if not bundle_parts:
        # ⚠️ Never silent. This function feeds a *fatal* check in `deploy`,
        # and it had three separate `return None` paths that said nothing —
        # so the deploy stopped with a message naming the destination and no
        # hint of which step had actually failed.
        print('[' + KEY + '] device CA at ' + pki_dir + ' could not be read',
              flush=True)
        return None
    try:
        # ⚠️ One directory per deployment. A shared `atlas/device-ca.crt`
        # would have the last instance to deploy overwrite every other
        # agency's trust pool — and Caddy would then verify one agency's
        # devices against another agency's CA.
        dest = device_ca_path(inst)
        body = chr(10).join(bundle_parts) + chr(10)
        # ⚠️ **The broker's `write` does not create parent directories, and
        # assuming it did cost a deploy.** The comment here used to say "and
        # it creates the parent" — that was never checked. Measured against
        # the live broker: a write to a missing parent returns
        # `FileNotFoundError`, and a write into an existing directory
        # succeeds. The `os.makedirs` this replaced was removed at the same
        # time as the switch to `_write_priv`, so nothing created it at all.
        #
        # `mkdir` is shimmed *and* `/var/lib/...` is one of the prefixes the
        # shim routes, so this one genuinely does reach the broker through
        # PATH — unlike a path in the console's own home.
        rc, out = _run_root(['mkdir', '-p', os.path.dirname(dest)])
        if rc != 0:
            print('[' + KEY + '] could not create ' + os.path.dirname(dest)
                  + ': ' + out.strip()[:200], flush=True)
            return None
        # ⚠️ **Through the broker (W230).** `/var/lib/caddy` is not the
        # console's to write, and the chowns to the `caddy` user were
        # `EPERM` besides. `_write_priv` is the seam the console already
        # exposes for exactly this, and it creates the parent. 0644
        # because Caddy only reads it, and it is a certificate, not a key.
        writer = (ctx or {}).get('_write_priv')
        if writer is None:
            return None
        writer(dest, body, perm=0o644)
        return dest
    except Exception as exc:
        print('[' + KEY + '] could not stage device CA for Caddy: ' + str(exc), flush=True)
        return None


def _restrict_to_admins(ak_url, ak_headers, plog=None, app_slug='atlas'):
    """Bind "Allow authentik Admins" to the ATLAS application. Returns True when
    the application is restricted, False when it is NOT.

    ⚠️ This cannot wait for the startup access-policy converge. That converge
    is default-deny and would catch ATLAS eventually — but it runs when the
    console *boots*, and a module deploy does not reboot the console. In between,
    the application exists with no binding at all, and ATLAS is configured with an
    empty admin group precisely because it trusts Authentik to decide. That
    combination is an MDM console — remote wipe, factory reset, policy push —
    reachable by every authenticated user on the box, for however long it takes
    somebody to restart the console. Observed live before this existed.

    A failure here is reported as a failure. An access control that quietly did
    not apply is worse than one never attempted, because the deploy log would
    say the console is admin-only.
    """
    import urllib.request as _urlreq
    import urllib.error

    def log(msg):
        if plog:
            plog(msg)

    def _get(path):
        req = _urlreq.Request(f'{ak_url}/api/v3/{path}', headers=ak_headers)
        return json.loads(_urlreq.urlopen(req, timeout=10).read().decode())

    policy_name = 'Allow authentik Admins'
    try:
        # ⚠️ The deployment's own application. Hardcoding `atlas` bound the
        # policy to the *plain* application and then reported success, leaving
        # the agency console — remote wipe, factory reset, policy push — bound
        # to nothing at all while the log said it was restricted.
        app_pk = _get('core/applications/%s/' % app_slug)['pk']

        bindings = _get(f'policies/bindings/?target={app_pk}&page_size=100')['results']
        # ⚠️ An ATLAS access policy (global admins OR this deployment's group,
        # `atlas_access`) is the restriction too, and it must stand alone: a
        # second "Allow authentik Admins" binding beside it is one more
        # requirement under `policy_engine_mode: all` and turns the agency's
        # administrators away (ops #979). Checked first, so this never re-adds
        # the binding the agency reconcile just replaced.
        if any(atlas_access.is_access_binding(b) for b in bindings):
            log("  ✓ Console restricted to Authentik administrators and this "
                "deployment's admin group (access policy already bound)")
            return True
        policy_pk = None
        for p in _get('policies/all/?page_size=200').get('results', []):
            if p.get('name') == policy_name:
                policy_pk = p.get('pk')
                break
        if not policy_pk:
            log(f"  ✗ ATLAS is NOT restricted: no {policy_name!r} policy exists. "
                f"Run Authentik → Reconfigure, then bind it to the ATLAS MDM "
                f"application by hand.")
            return False

        if any(str(b.get('policy')) == str(policy_pk) or
               (b.get('policy_obj', {}) or {}).get('name') == policy_name
               for b in bindings):
            log("  ✓ Console restricted to Authentik administrators (already bound)")
            return True

        req = _urlreq.Request(f'{ak_url}/api/v3/policies/bindings/',
            data=json.dumps({'target': app_pk, 'policy': policy_pk,
                             'order': 0, 'negate': False, 'enabled': True,
                             'timeout': 30}).encode(),
            headers=ak_headers, method='POST')
        _urlreq.urlopen(req, timeout=10)
        log("  ✓ Console restricted to Authentik administrators")
        return True
    except Exception as e:
        log(f"  ✗ ATLAS is NOT restricted — every authenticated user can reach "
            f"the console ({str(e)[:80]}). Bind {policy_name!r} to the ATLAS MDM "
            f"application in Authentik before using this deployment.")
        return False


def ensure_authentik_app(ctx, fqdn, ak_token, plog=None, flow_pk=None, inv_flow_pk=None, settings=None, inst=None):
    """Create the ATLAS MDM proxy provider + application in Authentik.

    Same pattern as the TAK Video Restreamer: Caddy's forward_auth protects
    atlas.FQDN and the embedded outpost decides who gets in.

    ⚠️ Creating the application is what makes ATLAS admin-only. The startup
    access-policy converge is default-deny — anything not on the user-visible
    allowlist gets bound to "Allow authentik Admins" — so an MDM console that
    can factory-reset a fleet is restricted without a policy written here. A
    deployment that skipped this step would not be "open": ATLAS would answer
    401 to everyone forever, because nothing would ever set the identity
    headers it reads.
    """
    if not fqdn or not ak_token:
        return False
    def log(msg):
        if plog:
            plog(msg)
    import urllib.request as _urlreq
    import urllib.error
    import urllib.parse as _urlparse
    _ak_headers = {'Authorization': f'Bearer {ak_token}', 'Content-Type': 'application/json'}
    _ak_url = ctx['_get_authentik_api_url'](settings) if settings else 'http://127.0.0.1:9090'

    try:
        if not flow_pk or not inv_flow_pk:
            for attempt in range(36):
                try:
                    req = _urlreq.Request(f'{_ak_url}/api/v3/flows/instances/?designation=authorization&ordering=slug', headers=_ak_headers)
                    resp = _urlreq.urlopen(req, timeout=10)
                    flows = json.loads(resp.read().decode())['results']
                    flow_pk = next((f['pk'] for f in flows if 'implicit' in f.get('slug', '')), flows[0]['pk'] if flows else None)
                    if flow_pk:
                        req = _urlreq.Request(f'{_ak_url}/api/v3/flows/instances/?designation=invalidation', headers=_ak_headers)
                        resp = _urlreq.urlopen(req, timeout=10)
                        inv_flows = json.loads(resp.read().decode())['results']
                        inv_flow_pk = next((f['pk'] for f in inv_flows if 'provider' not in f.get('slug', '')), inv_flows[0]['pk'] if inv_flows else None)
                        if inv_flow_pk:
                            break
                except Exception:
                    pass
                if attempt % 6 == 0:
                    log(f"  ⏳ Waiting for authorization flow... ({attempt * 5}s)")
                time.sleep(5)
            if not flow_pk or not inv_flow_pk:
                log("  ⚠ No authorization/invalidation flow — skipping ATLAS proxy provider")
                return False

        provider_pk = None
        # ⚠️ Built in statements, not inside an f-string. Nesting the same quote
        # character inside an f-string is Python 3.12 syntax (PEP 701) and a
        # SyntaxError on the 3.10 that Ubuntu 22.04 ships — which would stop this
        # module importing at all, taking the tile with it.
        if settings:
            _host_name = ctx['_get_service_domain'](settings, KEY)
        else:
            _host_name = 'atlas.' + fqdn
        # ⚠️ Qualified for the deployment being registered. Without this an
        # agency's provider carried the plain deployment's external_host, so
        # Authentik issued its cookie for a hostname the agency console is not
        # served at and the sign-in loop never terminated.
        _host_name = atlas_instances.agency_host(
            _host_name, (inst or {}).get('slug'))
        _atlas_host = 'https://' + _pub_host(ctx, _host_name, settings)
        _names = atlas_instances.authentik_names(inst)
        _cookie = f'.{fqdn.split(":")[0]}'
        try:
            req = _urlreq.Request(f'{_ak_url}/api/v3/providers/proxy/',
                data=json.dumps({'name': _names['provider'], 'authorization_flow': flow_pk,
                    'invalidation_flow': inv_flow_pk,
                    'external_host': _atlas_host, 'mode': 'forward_single',
                    'access_token_validity': 'hours=24', 'cookie_domain': _cookie}).encode(),
                headers=_ak_headers, method='POST')
            resp = _urlreq.urlopen(req, timeout=10)
            provider_pk = json.loads(resp.read().decode())['pk']
            log("  ✓ Proxy provider created")
        except Exception as e:
            if hasattr(e, 'code') and e.code == 400:
                # ⚠️ Matched by exact name, not `results[0]`. `search` is a
                # substring match, so once an agency exists a search for
                # "ATLAS MDM" returns every deployment's provider in whatever
                # order Authentik chose — and taking the first would hand one
                # deployment another's provider, then PATCH its external_host to
                # the wrong hostname.
                _q = _urlparse.quote(_names['provider'])
                req = _urlreq.Request(f'{_ak_url}/api/v3/providers/proxy/?search={_q}', headers=_ak_headers)
                resp = _urlreq.urlopen(req, timeout=10)
                results = [r for r in json.loads(resp.read().decode())['results']
                           if r.get('name') == _names['provider']]
                if results:
                    provider_pk = results[0]['pk']
                    try:
                        req = _urlreq.Request(f'{_ak_url}/api/v3/providers/proxy/{provider_pk}/',
                            data=json.dumps({'external_host': _atlas_host, 'cookie_domain': _cookie}).encode(),
                            headers=_ak_headers, method='PATCH')
                        _urlreq.urlopen(req, timeout=10)
                    except Exception:
                        pass
                log("  ✓ Proxy provider already exists (external_host updated)")
            else:
                log(f"  ⚠ Proxy provider error: {str(e)[:100]}")

        if provider_pk:
            try:
                req = _urlreq.Request(f'{_ak_url}/api/v3/core/applications/',
                    data=json.dumps({'name': _names['app_name'],
                        'slug': _names['app_slug'],
                        'provider': provider_pk, 'open_in_new_tab': True}).encode(),
                    headers=_ak_headers, method='POST')
                _urlreq.urlopen(req, timeout=10)
                log("  \u2713 Application '%s' created" % _names['app_name'])
            except Exception as e:
                if hasattr(e, 'code') and e.code == 400:
                    try:
                        req = _urlreq.Request(
                            '%s/api/v3/core/applications/%s/' % (_ak_url, _names['app_slug']),
                            data=json.dumps({'provider': provider_pk}).encode(),
                            headers=_ak_headers, method='PATCH')
                        _urlreq.urlopen(req, timeout=10)
                    except Exception:
                        pass
                    log("  \u2713 Application '%s' updated" % _names['app_name'])
                else:
                    log(f"  ⚠ Application error: {str(e)[:80]}")

            # ⚠️ **Before the outpost and the policy binding**, so the
            # group exists by the time anything is bound to it — and so an
            # operator reading the deploy log finds the name they have to add
            # people to, beside everything else that deployment created.
            _record_agency_group_state(
                ctx, inst,
                agency_admin_group_outcome(ctx, inst, _ak_url, _ak_headers,
                                           plog=log),
                plog=log)
            ctx['_outpost_add_providers_safe'](_ak_url, _ak_headers, [provider_pk], plog=log)
            # ⚠️ The answer is recorded, not discarded (SEC_AUDIT.md H-1). ATLAS
            # runs with an empty admin group — it trusts Authentik to decide who is
            # an administrator — so this binding *is* the access control. It was
            # once found absent on a live box, and nothing noticed. Now the result
            # is stored where the tile and the next update can see it.
            _record_access_state(
                ctx,
                _restrict_to_admins(_ak_url, _ak_headers, plog=log,
                                    app_slug=_names['app_slug']),
                plog=log, inst=inst)
        else:
            log("  ⚠ Could not create or find the ATLAS proxy provider")
    except Exception as e:
        log(f"  ⚠ Forward auth setup error: {str(e)[:100]}")
    return True


# --------------------------------------------------------------------------- #
# Versions, and updating to a newer one
# --------------------------------------------------------------------------- #

#: ⚠️ Slot-local, deliberately NOT the registry's deploy job slot. An update
#: and a deploy must never share a lock or a log: they can be started from
#: different pages seconds apart, and interleaving their output would make both
#: unreadable at exactly the moment somebody needs to read one.
#:
#: ⚠️ **And one slot per deployment, for the same reason one layer up.** A
#: module-global slot meant updating an agency wrote into the same log as the
#: plain deployment's, and the second update of a pair was refused as "already
#: running" against the first. Keyed by the job key `derive` already owns, so
#: the slot, the lock and the directory all agree on which deployment this is.
_update_slots = {}

#: The same, for removals. ⚠️ **Not the update slot.** A removal log rendered in
#: a card labelled "update" is how an operator comes to believe a deployment was
#: updated when it was destroyed; and the two must be able to refuse each other,
#: which they cannot do through one shared `running` flag.
_removal_slots = {}


def _new_slot():
    return {'running': False, 'complete': False, 'error': False, 'log': []}

#: The sequential run over every deployment. Separate from the per-deployment
#: slots because it outlives each of them and carries a result per deployment.
_update_all_status = {'running': False, 'complete': False, 'error': False,
                      'log': [], 'results': []}


def _update_slot(inst=None):
    """This deployment's update slot, created on first use."""
    return _update_slots.setdefault(
        atlas_instances.derive(inst)['job_key'], _new_slot())


def _removal_slot(inst=None):
    """This deployment's removal slot, created on first use."""
    return _removal_slots.setdefault(
        atlas_instances.derive(inst)['job_key'], _new_slot())


def removal_refusal(inst, deploy_running=False):
    """Why this deployment must not be torn down right now, or None.

    ⚠️ **Every one of these is a job that would be fighting over the same
    containers and the same checkout.** The deploy case is not hypothetical:
    measured on the box 2026-09-18, a removal started while a deploy was at
    step 4, ran `docker compose down -v` over the containers the deploy had just
    created, and the deploy failed three seconds later — with an empty message,
    because it read only `stderr`. Two jobs each reporting honestly about a box
    they were destroying for each other.

    A function rather than four `if`s in the route, because the route needs
    Flask to exist and this needs to be provable without it.
    """
    if _removal_slot(inst)['running']:
        return 'That deployment is already being removed'
    if _update_slot(inst)['running'] or _update_all_status['running']:
        return 'An update is running — wait for it to finish'
    if deploy_running:
        # ⚠️ Any deploy, not this deployment's: the registry runs deploy under
        # the module's own job key whatever is being built, so one slot covers
        # the box. Refusing too widely here costs a wait; refusing too narrowly
        # costs a deployment.
        return ('A deployment is being built right now. Wait for it to finish '
                'or fail before removing anything.')
    return None


def _run_removal(ctx, inst):
    """Tear one deployment down, in a thread, with a log the page can read.

    ⚠️ **A job rather than a synchronous request.** `docker compose down -v`,
    three unmounts and an `rmtree` over a store take minutes; a POST that blocks
    for them times out in the browser, and the operator is left not knowing
    whether a teardown that destroys a device CA ran or not.
    """
    from datetime import datetime

    slot = _removal_slot(inst)
    label = atlas_instances.derive(inst)['name']
    log = []

    def plog(msg):
        log.append('[' + datetime.now().strftime('%H:%M:%S') + '] ' + msg)
        slot['log'] = list(log)
        print('[' + label + '] remove: ' + msg, flush=True)

    slot.update({'running': True, 'complete': False, 'error': False, 'log': []})
    try:
        plog('Removing ' + label + ' — its device CA, database and store.')
        steps, errs = remove_instance(ctx, inst, plog)
        if errs:
            for line in errs:
                plog('ERROR: ' + line)
            slot.update({'running': False, 'complete': False, 'error': True})
            return
        plog('✓ ' + label + ' removed.')
        slot.update({'running': False, 'complete': True, 'error': False})
    except Exception as exc:
        plog('ERROR: ' + str(exc))
        slot.update({'running': False, 'complete': False, 'error': True})

#: Cheap cache for the upstream version check. GitHub allows 60 unauthenticated
#: requests an hour per IP and the console polls this for a badge; without a
#: cache a busy box spends its whole allowance and the badge silently blanks.
#:
#: ⚠️ **Keyed by channel.** One shared slot would serve `dev`'s number to a
#: box that had just switched to `main` for up to the TTL — fifteen minutes of
#: an update badge offering a release that channel does not carry, which is
#: exactly the confusion the switch exists to remove.
_latest_cache = {}
_LATEST_TTL = 900


def _parse_version(text):
    """``v1.2.3`` -> ``(1, 2, 3)``. None for anything that is not three numbers.

    ⚠️ Comparison is on the tuple, never the string: ``0.10.0`` sorts before
    ``0.9.0`` alphabetically, which would quietly stop offering updates at the
    tenth release of any series.
    """
    if not text:
        return None
    parts = str(text).strip().lstrip('vV').split('.')
    if len(parts) != 3:
        return None
    try:
        return tuple(int(p) for p in parts)
    except ValueError:
        return None


def _downgrade_lines(current, target, channel):
    """The refusal Update and Deploy both give, or None when `target` is not older.

    ⚠️ **One check, two buttons (ops #982).** Update refused a downgrade and
    Deploy did not: pressing Deploy on a built 2.3.0 deployment with the channel
    on `main` (offering 2.2.2) checked out 2.2.2 and rebuilt it against a
    database 2.3.0 had migrated, and the api stopped answering. ATLAS 2.x is
    forward-only, so every path that can move a checkout backwards asks here.
    An unreadable version on either side is no evidence of a downgrade (a
    first deploy has no VERSION yet), so it is not refused.
    """
    here, there = _parse_version(current), _parse_version(target)
    if not (here and there and there < here):
        return None
    return [
        '✗ This deployment is on ' + (current or '?') + ', which is '
        'newer than what the ' + channel + ' channel offers (' + target + ').',
        '  Refusing to downgrade: ' + target + ' would run against a '
        'database ' + (current or 'a newer release') + ' has migrated.',
        '  Switch back to the channel it came from, or publish a '
        'forward fix.',
    ]


def _channel_of(ctx=None, settings=None):
    """The release channel this box follows. `main` unless told otherwise.

    ⚠️ **An unrecognised value reads as the default, not as itself.** The
    setting is a plain string in the box's settings file; a typo, or a channel
    a newer module knew about and this one does not, must not become a branch
    name that gets pasted into a URL. Stable is the safe reading.
    """
    if settings is None:
        if ctx is None:
            return DEFAULT_CHANNEL
        try:
            settings = ctx['load_settings']()
        except Exception:
            return DEFAULT_CHANNEL
    value = ((settings or {}).get(CHANNEL_KEY) or '').strip().lower()
    return value if value in CHANNELS else DEFAULT_CHANNEL


def _latest_version(use_cache=True, channel=None):
    """What `channel` currently offers, or None when it cannot be established.

    ⚠️ None means *unknown*, not *up to date*. A rate-limited or offline box
    must never be told it is current; it is told nothing, and the page says so.

    ⚠️ **Read from `VERSION` at the branch tip, not from the tag list.** The
    tag list is what this used to do, and it is branch-blind — every box would
    be offered the newest tag in the repository whichever channel it followed,
    so `main` would have meant nothing at all. Tag *reachability* is not an
    alternative here: the mirror publishes one orphan commit per release, so no
    tag is reachable from any branch but its own.

    ⚠️ **`use_cache=False` never answers from the cache, not even when GitHub
    fails (ops #2407).** An install or an update asks for the number it will
    fetch. On a failed lookup this used to hand back the last number it had
    seen, up to a whole cache life old. A release made in between then made the
    install refuse ("v2.44.0 is not the main release") while `main` was at
    v2.45.1. A forced lookup that fails is *unknown* (None), which the callers
    already handle; only the page's badge (`use_cache=True`) may show the last
    number it saw.
    """
    import urllib.request

    channel = channel if channel in CHANNELS else DEFAULT_CHANNEL
    now = time.time()
    slot = _latest_cache.setdefault(channel, {'value': None, 'at': 0.0})
    if use_cache and slot['value'] and now - slot['at'] < _LATEST_TTL:
        return slot['value']
    try:
        request = urllib.request.Request(
            ATLAS_REPO_API + '/contents/VERSION?ref=' + channel,
            headers={'Accept': 'application/vnd.github.raw+json',
                     'User-Agent': 'infra-TAK-atlas-module'},
        )
        with urllib.request.urlopen(request, timeout=15) as response:
            body = response.read().decode('utf-8', 'replace')
    except Exception:
        # Including a 404, which is what a mirror with no `dev` branch yet
        # answers. Unknown, and the page says so — never "up to date".
        return slot['value'] if use_cache else None

    text = body.strip()
    if text.startswith('{'):
        # ⚠️ The raw media type is a request, not a guarantee. A proxy that
        # rewrites Accept, or an older GitHub Enterprise, answers with the JSON
        # envelope instead; decoding it here costs three lines and saves a
        # version string of "{"name":"VERSION"..." being parsed as garbage.
        try:
            import base64
            payload = json.loads(text)
            text = base64.b64decode(payload.get('content') or '').decode(
                'utf-8', 'replace').strip()
        except Exception:
            return slot['value'] if use_cache else None

    if not _parse_version(text):
        return slot['value'] if use_cache else None
    slot.update({'value': text, 'at': now})
    return text


def _running_version(ctx=None, inst=None):
    """The version this deployment's container reports, or None.

    ⚠️ This is the one that matters for "did the update work". The checkout and
    the process can disagree: `docker compose up -d` without `--build` keeps the
    old image, so `VERSION` can read 1.3.0 while the running app still serves
    1.0.0. Reading the repo alone reports a successful deploy that never
    happened.

    Loopback and unauthenticated by design — the console runs beside the
    container, not through Authentik.
    """
    import urllib.request

    # ⚠️ This deployment's port. `APP_PORT` is the plain one, so with two
    # deployments the second would report the first's version — and an update
    # that did nothing would look like it had worked.
    port = instance_paths(ctx, inst)['port'] if (inst or ctx) else APP_PORT
    try:
        with urllib.request.urlopen(
            'http://127.0.0.1:%d/version' % port, timeout=5
        ) as response:
            body = json.loads(response.read().decode())
    except Exception:
        return None
    if body.get('service') != 'atlas-mdm':
        # Something else is answering on that port; its version means nothing here.
        return None
    return (body.get('version') or '').strip().lstrip('vV') or None


def _installed_version(ctx, inst=None):
    """The version on disk, read from the checkout rather than from settings.

    ⚠️ This is the same VERSION file the running console shows in its footer,
    so the two cannot disagree. A settings value could, if a deploy half-finished
    — and an update badge that contradicts the footer is worse than no badge.

    ⚠️ Extended for instances rather than copied (W216). A second function
    reading the same file is how two readings come to disagree; the default is
    the plain instance, so every existing call site is unchanged.
    """
    try:
        path = posixpath.join(instance_paths(ctx, inst)['dir'], 'VERSION')
        with open(path, encoding='utf-8') as handle:
            return handle.read().strip().lstrip('vV') or None
    except (OSError, ValueError):
        return None


def get_version_info(ctx):
    """`{version, update_available, latest}` — the shape the console cards read.

    ⚠️ The dashboard is where an operator actually notices an update; the
    module's own page is somewhere they go only once they already suspect one.
    `get_all_module_versions()` is what fills those cards, and a module absent
    from it simply shows no badge — silently, because nothing is broken.

    ⚠️ `update_available` is true only when *both* versions parsed and upstream
    is genuinely higher. An unreachable GitHub leaves `latest` null and the flag
    false, so a rate-limited box is never told it is current — it is told
    nothing, which the card renders as no badge rather than a reassuring one.
    """
    # ⚠️ **The deployment furthest behind, not the plain one.** This badge is
    # the only place an operator passively learns an update exists, and on a box
    # with several agencies the question "is there an update" is answered by
    # whichever is oldest — reporting the newest would hide the one that needs
    # doing. On a box with a single deployment this resolves to exactly what it
    # resolved to before.
    #
    # ⚠️ Versions read from checkouts, which is a file read each; the container
    # is asked only for the one deployment being reported, so this stays at the
    # single HTTP round-trip it always cost.
    _projects = compose_projects_present(ctx)
    _built = [i for i in load_instances(ctx)
              if instance_is_built(ctx, i, _projects)]
    # ⚠️ An unreadable VERSION sorts *oldest*, not newest. The file arrived in
    # 1.0.0, so a deployment without one predates every release we can see — and
    # is precisely the deployment that most needs telling.
    _built.sort(key=lambda i: _parse_version(_installed_version(ctx, i))
                or (0, 0, 0))
    _oldest = _built[0] if _built else None

    # ⚠️ The running container first, the checkout second. They agree on a
    # healthy deployment; when they do not, the running one is the truth and the
    # difference is a rebuild that did not take.
    checked_out = _installed_version(ctx, _oldest)
    running = _running_version(ctx, _oldest)
    installed = running or checked_out
    latest = _latest_version(channel=_channel_of(ctx))
    here, there = _parse_version(installed), _parse_version(latest)

    if there and not here:
        # ⚠️ An install with no readable VERSION predates the file itself, which
        # arrived in 1.0.0 — so it is older than any release we can see, and it
        # is precisely the deployment that most needs telling. Reporting "no
        # update" here would leave the oldest boxes the quietest.
        update = bool(installed is None or not installed)
    else:
        update = bool(here and there and there > here)

    info = {'version': installed or '', 'latest': latest, 'update_available': update}
    # Surfaced rather than hidden: a checkout ahead of the process means the last
    # rebuild did not take, and an operator reading only the version would see a
    # number that is not what is serving their fleet.
    if running and checked_out and running != checked_out:
        info['stale_image'] = True
        info['checked_out'] = checked_out
    return info


def _authentik_token(ctx, settings):
    """The Authentik API token, wherever this box keeps it, or None.

    ⚠️ **One lookup for every caller.** The access-control check read
    `AUTHENTIK_TOKEN` then the `authentik_api_token` setting; the group
    reconcile read `AUTHENTIK_TOKEN` then `AUTHENTIK_BOOTSTRAP_TOKEN`. A box
    holding only one of the fallbacks had one check run and the other skip.
    """
    return (ctx['_get_authentik_env_value'](settings, 'AUTHENTIK_TOKEN') or
            ctx['_get_authentik_env_value'](settings, 'AUTHENTIK_BOOTSTRAP_TOKEN') or
            settings.get('authentik_api_token') or None)


def _reconcile_agency_group(ctx, inst, plog):
    """Make sure this deployment's admin group exists and is admitted.

    Returns the outcome (see `agency_admin_group_outcome`), or None for the
    plain deployment. Never raises: an update must not fail over it.

    ⚠️ **Said and recorded, whatever happens.** This used to return in
    silence when no token was found, so an update could finish "successfully"
    with no group and no line in its log saying the group was never checked.
    """
    if not atlas_instances.derive(inst)['slug']:
        return None
    group = atlas_instances.derive(inst)['admin_group']
    try:
        settings = ctx['load_settings']()
        token = _authentik_token(ctx, settings)
        if not token:
            plog('  ⚠ No Authentik API token found — admin group "%s" was not '
                 'checked' % group)
            outcome = {'status': 'skipped', 'group': group,
                       'detail': 'no Authentik API token on this box'}
        else:
            outcome = agency_admin_group_outcome(
                ctx, inst, ctx['_get_authentik_api_url'](settings),
                {'Authorization': 'Bearer %s' % token,
                 'Content-Type': 'application/json'}, plog=plog)
    except Exception as exc:
        plog('  ⚠ Could not reconcile the agency admin group: %s' % str(exc)[:80])
        outcome = {'status': 'failed', 'group': group,
                   'detail': 'Could not reconcile: %s' % str(exc)[:80]}
    return _record_agency_group_state(ctx, inst, outcome, plog=plog)


def _reconcile_roster(ctx, inst, plog):
    """The standard-admin group and the read-only roster account (ATLAS W495).

    ⚠️ **After `_reconcile_agency_group`**, because the roster role is scoped
    to the agency admin group and must never be scoped to one that is missing.
    Restarts `api` when `.env` changed, so ATLAS starts with the current token.
    Never raises; see `atlas_roster`.

    ⚠️ **`admit` runs even when the set-up or the restart failed** (Security
    read, ops #978). It is also the step that takes the group *out*: a
    `_compose` timeout that skipped it would leave a group admitted on an ATLAS
    that may no longer know its name. A failure before it counts as "not
    restarted", and unknown versions keep the group out.
    """
    restarted = True
    dirpath = None
    try:
        dirpath = instance_paths(ctx, inst)['dir']
        if atlas_roster.ensure(ctx, inst, dirpath, write_env_value, plog)['env_changed']:
            r = _compose(ctx, 'up -d api', timeout=300, inst=inst)
            restarted = getattr(r, 'returncode', 1) == 0
    except Exception as exc:
        restarted = False
        plog('  ⚠ Could not reconcile the standard admins: %s' % str(exc)[:80])
    try:
        if dirpath is None:
            dirpath = instance_paths(ctx, inst)['dir']
        # ⚠️ **After the restart** (Security read, ops #978), so ATLAS knows
        # the group's name before its first member is let in, and on **both**
        # versions: the file says what was checked out, the container what
        # serves. A failed rebuild or Deploy run again on an older tag makes
        # them differ, and then the group stays out.
        installed = running = container_group = None
        try:
            installed = _installed_version(ctx, inst)
            # Waited for only when the checkout could admit the group at all.
            if atlas_roster.admits_role(installed):
                running = _settled_running_version(ctx, inst)
                # ⚠️ The name as the running container has it, not as `.env`
                # has it: a restart that failed on an earlier update is not
                # in `restarted` (Security read, ops #978).
                container_group = _compose_exec(
                    ctx, ['printenv', atlas_roster.ENV_GROUP], inst=inst)
            else:
                running = _running_version(ctx, inst)
        except Exception as exc:
            plog('  ⚠ ATLAS version not read: %s' % str(exc)[:80])
        atlas_roster.admit(ctx, inst, dirpath, installed, running, plog,
                           restarted=restarted, container_group=container_group,
                           admin_group=_global_admin_group(ctx))
    except Exception as exc:
        plog('  ⚠ Could not check the standard admins\' access: %s' % str(exc)[:80])


def _settled_running_version(ctx, inst, tries=24, delay=5):
    """`_running_version`, waiting up to two minutes for `api` to answer.

    ⚠️ Right after a rebuild or a restart the container is still starting, and
    None then would keep the standard group out until the next update.
    """
    for attempt in range(tries):
        version = _running_version(ctx, inst)
        if version:
            return version
        if attempt + 1 < tries:
            time.sleep(delay)
    return None


def _reconcile_access(ctx, inst, plog):
    """Every Authentik check an update owes a deployment, in one place.

    ⚠️ **Called on every update, including one with nothing to install.** These
    used to sit after the rebuild, so an Update press on a deployment already
    on the newest release returned at "nothing to do" and checked nothing —
    the one press an operator makes to repair a missing group did nothing.
    """
    # ⚠️ First (ops #1416): every writer below reads the answer it records, so
    # they all agree on whether the global administrators are in.
    refresh_global_admins(ctx, inst, plog)
    # ⚠️ Re-asked on every update, because the binding can disappear long
    # after the deploy that made it — an Authentik restore, or somebody
    # unbinding the policy. A check that only runs at install answers a
    # question about the past (H-1).
    _verify_access_control(ctx, plog=plog, inst=inst)
    # ⚠️ Idempotent, and the only route by which a deployment made before
    # W221 gets its group and its binding at all.
    _reconcile_agency_group(ctx, inst, plog)
    # ⚠️ Idempotent, and after the agency group (its role is scoped to it).
    _reconcile_roster(ctx, inst, plog)
    # ⚠️ Idempotent, and the only route by which a provider created with the
    # wrong hostname is ever corrected — see the function.
    #
    # ⚠️ **And the route by which a missing one is made (ops #2076).** ATLAS
    # deployed before Authentik was installed has no application or provider in
    # Authentik, and Authentik's install does not know about ATLAS. The console
    # then answered 404 after sign-in until the operator pressed Deploy again.
    if _reconcile_provider_host(ctx, inst, plog) == 'missing':
        _register_missing_console(ctx, inst, plog)


def _reassert_mfa(ctx, plog):
    """On a Hardened box, put the require-MFA binding on every login app.

    ⚠️ **Reported from a real box (ops #985):** a new agency deployment on a
    Hardened box came up with policy mode `any` and only its own access
    binding, so the agency's administrators signed in without the MFA step
    every other app asks for. Hardening binds MFA to the apps that exist when
    it runs; an app made afterwards is covered only by the console's boot-time
    sweep, and a module deploy does not restart the console. Remote Assist and
    NetBird call the same sweep at the end of their deploy; ATLAS did not.

    The sweep is the console's own (`_w1_reassert_app_mfa`), so the policy,
    the engine mode and the record that Hardening reverts from stay in one
    place. It does nothing when Hardening is not applied. Never raises: a
    deploy or an update must not fail over it.
    """
    sweep = (ctx or {}).get('_w1_reassert_app_mfa')
    if not sweep:
        return False
    try:
        return bool(sweep(plog))
    except Exception as exc:
        plog('  ⚠ Could not check the MFA requirement: %s' % str(exc)[:80])
        return False


def _reconcile_provider_host(ctx, inst, plog):
    """Make sure Authentik's proxy provider names the host Caddy serves.

    Returns 'ok', 'fixed', 'missing', 'skipped' or 'failed'. Never raises: an
    update must not fail over it.

    ⚠️ **Reported from a real box (2026-11-12): the console answered 404.**
    An agency deployment's Caddy site was `atlas.<slug>.<domain>`, but its
    provider still carried the plain `atlas.<domain>` — created before
    `ensure_authentik_app` qualified the host for the agency. Only deploy
    calls that function, so no update ever corrected it. Caddy's forward_auth
    asks the outpost about a host it has no provider for, the outpost answers
    404, and Caddy hands that 404 to the browser before ATLAS sees the request.

    ⚠️ **Latent until Authentik 2026.8.** The same provider had worked for
    weeks; the 404 appeared on that box after the outpost was upgraded, which
    is why "the update broke it" was the first report. It is checked on every
    update, not only after a deploy, so a provider that drifts for any reason
    (a restore, a hand edit) is repaired by the press an operator already
    makes.

    ⚠️ Only the host is changed. The cookie domain decides which sessions a
    signed-in administrator keeps, and changing it on a running box would sign
    everyone out of every app that shares it.

    ⚠️ **The PATCH carries `mode` as well (ops #708, verified on Authentik
    2026.8.5).** Authentik validates a partial update as if `mode` were its
    default, `proxy`, and refuses it with HTTP 400 "Internal host cannot be
    empty when forward auth is disabled". A body of `external_host` alone is
    therefore refused on the very version this repair exists for, and the repair
    reports 'failed' without changing anything. Sending the provider's own
    `mode` (and its `internal_host`, if it has one) passes the check and changes
    nothing else.
    """
    import urllib.parse as _urlparse
    import urllib.request as _urlreq
    try:
        settings = ctx['load_settings']()
        want = deployment_identity(ctx, inst, settings)['console_url']
        if not want:
            return 'skipped'
        token = _authentik_token(ctx, settings)
        if not token:
            plog('  ⚠ No Authentik API token found — the provider hostname was '
                 'not checked')
            return 'skipped'
        ak_url = ctx['_get_authentik_api_url'](settings)
        headers = {'Authorization': 'Bearer %s' % token,
                   'Content-Type': 'application/json'}
        name = atlas_instances.authentik_names(inst)['provider']
        # ⚠️ Matched by exact name: `search` is a substring match, and every
        # agency's provider contains the plain deployment's name.
        req = _urlreq.Request('%s/api/v3/providers/proxy/?search=%s'
                              % (ak_url, _urlparse.quote(name)), headers=headers)
        results = json.loads(_urlreq.urlopen(req, timeout=10).read().decode())
        found = [r for r in results.get('results', []) if r.get('name') == name]
        if not found:
            plog('  ⚠ Authentik has no provider "%s"' % name)
            return 'missing'
        provider = found[0]
        have = (provider.get('external_host') or '').rstrip('/')
        if have == want.rstrip('/'):
            plog('  ✓ Authentik provider serves %s' % want)
            return 'ok'
        patch = {'external_host': want,
                 'mode': provider.get('mode') or 'forward_single'}
        if provider.get('internal_host'):
            patch['internal_host'] = provider['internal_host']
        req = _urlreq.Request(
            '%s/api/v3/providers/proxy/%s/' % (ak_url, provider['pk']),
            data=json.dumps(patch).encode(),
            headers=headers, method='PATCH')
        _urlreq.urlopen(req, timeout=10)
        plog('  ✓ Authentik provider hostname corrected: %s → %s'
             % (have or '(none)', want))
        return 'fixed'
    except Exception as exc:
        plog('  ⚠ Could not check the Authentik provider hostname: %s'
             % str(exc)[:80])
        return 'failed'


def _register_missing_console(ctx, inst, plog):
    """Register this deployment's console with Authentik when Authentik has none.

    Returns True when the provider is there afterwards. Never raises: an update
    must not fail over it.

    ⚠️ **ops #2076, found on a box test.** ATLAS was deployed first, Authentik
    second. Deploy's last step registers the console only when Authentik is
    there, and Authentik's install does not go back to ATLAS, so the console
    vhost grew its forward_auth block with nothing behind it: the outpost had no
    provider for the host and answered 404 after every sign-in. Pressing Deploy
    again was the only way out, which an operator will not guess. Update is the
    press they already make, and it is the one that repairs the rest of the
    Authentik side (`_reconcile_access`).

    ⚠️ **Same call, same arguments as deploy's last step**, so what this makes
    is what a deploy would have made, group and MFA binding included. It is
    reached only when the provider is *missing*: a provider that is there, even
    one a hand edit changed, is `_reconcile_provider_host`'s and is never
    rewritten here. A box with no Authentik, no token or no host never gets here
    (`skipped` / `failed`, not `missing`).
    """
    try:
        settings = ctx['load_settings']()
        host = deployment_identity(ctx, inst, settings)['host']
        token = _authentik_token(ctx, settings)
        if not host or not token:
            return False
        plog('  Registering the console with Authentik...')
        ensure_authentik_app(ctx, host, token, plog=plog, settings=settings,
                             inst=inst)
        # Same order as deploy: the group, then what is scoped to it, then MFA
        # on the new application, then the vhost that now has something behind it.
        _reconcile_agency_group(ctx, inst, plog)
        _reconcile_roster(ctx, inst, plog)
        _reassert_mfa(ctx, plog)
        ctx['generate_caddyfile'](ctx['load_settings']())
        ctx['_caddy_reload'](plog)
        # Asked again rather than assumed: `ensure_authentik_app` reports its
        # own failures as lines and still returns True.
        if _reconcile_provider_host(ctx, inst, lambda _m: None) in ('ok', 'fixed'):
            plog('  ✓ The console is registered. Sign in with an Authentik '
                 'administrator account.')
            return True
        plog('  ⚠ The console could not be registered with Authentik. Press '
             'Deploy on this page to try again.')
    except Exception as exc:
        plog('  ⚠ Could not register the console with Authentik: %s'
             % str(exc)[:80])
    return False


def _reconcile_signed_identity(ctx, inst, plog, regenerate=False):
    """Switch ATLAS to Authentik's signed token, or keep it on headers (ATLAS W504).

    Returns True when `.env` changed, so the caller recreates `api`. Never
    raises. See `atlas_signed_identity` for the order and why each check
    comes before the switch.

    ⚠️ **After the vhost is generated**, because the switch is allowed only
    once the Caddyfile on disk copies the token into this deployment's vhost.
    `regenerate` does that first, for the one path that does not already
    (an update with nothing to install).
    """
    try:
        if regenerate:
            ctx['generate_caddyfile'](ctx['load_settings']())
            ctx['_caddy_reload'](plog)
        me = deployment_identity(ctx, inst, ctx['load_settings']())
        result = atlas_signed_identity.ensure(
            ctx, inst, me['dir'], write_env_value, plog, host=me['host'],
            compose_passes=env_keys_compose_passes)
        return bool(result.get('env_changed'))
    except Exception as exc:
        plog('  ⚠ Could not check administrator sign-in: %s' % str(exc)[:120])
        return False


#: ops #1186: how often the console looks for a lost signing key.
#: ✅ Seen on a box (Rocky 9, Authentik 2026.8.5): a restart of Authentik's
#: worker takes the key off 15 seconds later, and ATLAS refused administrators
#: until the five-minute check (276 s, 291 s, 4 min 35 s). The check is three
#: small reads of the local Authentik per deployment on `jwt`, and nothing
#: when no deployment is on `jwt`, so one minute costs almost nothing.
SIGNING_KEY_CHECK_INTERVAL_S = 60

_converge_lock = threading.Lock()


def converge_signed_identity(ctx, log):
    """ops #1151: put a lost signing key back on every deployment that reads the
    signed token. {deployment name: 'healed' | 'headers' | 'failed'}; a
    deployment that needs nothing is not in the answer. Never raises.

    📖 Authentik takes the signing key off a proxy provider on every save
    through its proxy provider API (`atlas_signed_identity.key_lost` has the
    source lines). The console does such a save after each of its own updates
    (`_ensure_proxy_providers_cookie_domain`, a domain change), and an operator
    does one with Save in Authentik's admin page. ATLAS on `jwt` then answers
    401 to every administrator, and it has no other sign-in.

    Called through the module spec by the console (boot converge, and after it
    writes the proxy providers) and every five minutes by this module's own
    loop, so a save nobody told us about is repaired within that time.
    (ops #1186: the loop is now `_start_signing_key_loop`, every 60 seconds.)

    ⚠️ **Only a deployment already on `jwt`, and only when the key is gone.**
    The move from headers to the signed token stays with Deploy and Update,
    which regenerate the vhost first. Here the usual answer is two Authentik
    reads and no write.

    ⚠️ **One run at a time (ops #1186).** The 60-second loop, the console's
    own calls and a slow repair can meet; two runs would restart `api` twice
    and write `.env` at the same time. The second waits for the first, then
    reads the key again, so it sees what the first one did.
    """
    with _converge_lock:
        return _converge_signed_identity_locked(ctx, log)


def _converge_signed_identity_locked(ctx, log):
    out = {}
    try:
        instances = load_instances(ctx)
        if not instances:
            return out
        wanted = [inst for inst in instances
                  if atlas_signed_identity.env_source(
                      instance_paths(ctx, inst)['dir']) == 'jwt']
        if not wanted:
            return out
        projects = compose_projects_present(ctx)
    except Exception as exc:
        log('ATLAS signed sign-in: could not read the deployments: %s' % str(exc)[:80])
        return out
    for inst in wanted:
        name = atlas_instances.derive(inst)['name']

        def say(msg, n=name):
            log('ATLAS %s: %s' % (n, msg.strip()))
        try:
            if not instance_is_built(ctx, inst, projects):
                continue
            if not atlas_signed_identity.key_lost(ctx, inst):
                continue
            say('the signing key is no longer on the Authentik provider, putting it back')
            if _reconcile_signed_identity(ctx, inst, say):
                _compose(ctx, 'up -d api', timeout=300, inst=inst)
            dirpath = instance_paths(ctx, inst)['dir']
            if atlas_signed_identity.env_source(dirpath) != 'jwt':
                out[name] = 'headers'
            elif atlas_signed_identity.key_lost(ctx, inst):
                out[name] = 'failed'
            else:
                out[name] = 'healed'
        except Exception as exc:
            say('⚠ signed sign-in not checked: %s' % str(exc)[:80])
            out[name] = 'failed'
    return out


def before_console_rollback(ctx, log, target_reads_signed_token):
    """ops #1151: called by the console's Rollback, before it checks out the
    older release. {deployment name: 'headers' | 'failed'}. Never raises.

    ⚠️ **A release without `atlas_signed_identity` cannot keep `jwt` working.**
    Its Caddyfile does not pass `X-Authentik-Jwt`, and its Authentik
    reconfigure takes the signing key off the provider with nothing to put it
    back. A deployment left on `jwt` would refuse every administrator until
    someone edited `.env` by hand. So each one goes back to the identity
    headers first, which is what that release expects. The next ATLAS Update
    on a release that has the module switches it again.

    Nothing is done when the older release has the module.
    """
    out = {}
    if target_reads_signed_token:
        return out
    try:
        instances = load_instances(ctx)
        projects = compose_projects_present(ctx) if instances else set()
    except Exception as exc:
        log('signed sign-in: could not read the deployments: %s' % str(exc)[:80])
        return out
    for inst in instances:
        name = atlas_instances.derive(inst)['name']
        try:
            dirpath = instance_paths(ctx, inst)['dir']
            if atlas_signed_identity.env_source(dirpath) != 'jwt':
                continue
            if not instance_is_built(ctx, inst, projects):
                continue
            write_env_value(os.path.join(dirpath, '.env'),
                            atlas_signed_identity.ENV_SOURCE, 'headers')
            _compose(ctx, 'up -d api', timeout=300, inst=inst)
            log('%s: administrator sign-in set back to the identity headers for '
                'the older release' % name)
            out[name] = 'headers'
        except Exception as exc:
            log('%s: ⚠ administrator sign-in not set back: %s' % (name, str(exc)[:80]))
            out[name] = 'failed'
    return out


def _run_update_recorded(ctx, inst=None):
    """v10.2.8 W10: _run_update, with its outcome recorded through the console's seam (card +
    Diagnostics). One record per deployment: `atlas` for the plain one, `atlas-<slug>` for an
    agency. The slot is read at the END, never captured up front."""
    start, finish = ctx.get('mod_result_start'), ctx.get('tracked_finish')
    name = 'atlas' + (('-' + inst['slug']) if inst and inst.get('slug') else '')
    if callable(start):
        try:
            frm = _installed_version(ctx, inst) or ''
        except Exception:
            frm = ''
        start(name, 'update', frm, '')
    exc = None
    try:
        return _run_update(ctx, inst)
    except Exception as e:
        exc = e
        raise
    finally:
        if callable(finish):
            slot = _update_slot(inst)
            finish(name, slot, slot.get('log'), exc=exc)


def _unfinished_update(ctx, inst, dirpath, prefix, target):
    """Why a checkout already at `target` is not a finished update, or None.

    ⚠️ **The checkout moves first and proves nothing.** Step 1 checks out the
    new tag before Step 2 rebuilds, so an update killed mid-rebuild left a
    VERSION file that read as installed, and every retry answered "nothing to
    install" over containers still on the old release — or none at all (#114).

    Two witnesses, either one enough to retry:
      * the recorded commit, which deploy and Step 3 write only after the
        containers are up. A checkout that moved past it never got there.
      * the running container, when it answers. A different version is a
        rebuild that did not take.

    ⚠️ A container that does not answer is not on its own a reason. A
    deployment an operator stopped on purpose would be started by an update
    with nothing to install — and by Update All, on every stopped agency.
    """
    recorded = (ctx['load_settings']().get(f'{prefix}commit_sha') or '').strip()
    head = _module_head(ctx, dirpath)
    if recorded and head and not (head.startswith(recorded)
                                  or recorded.startswith(head)):
        return ('the last update did not finish (recorded commit %s, '
                'checkout %s).' % (recorded[:12], head[:12]))
    running = _running_version(ctx, inst)
    if running and running != target:
        return 'the running container still reports v%s.' % running
    return None


def _run_update(ctx, inst=None):
    """Fetch the newest release and rebuild in place. Data is never touched.

    ⚠️ This is `deploy` minus everything that would destroy state: no volume
    is removed and the install directory survives, so the database, the device CA
    and every enrolled tablet come through it intact. That is the whole
    difference between updating and reinstalling.

    The applications shipped with the new release load on start, and the agent
    among them is offered to the fleet — an update that left every device on
    the previous agent would be a fleet running a build this server no longer is.
    """
    from datetime import datetime

    slot = _update_slot(inst)
    # ⚠️ The same seam `deploy` uses, spelled the same way, so the guard that
    # catches half-threading in one catches it in the other.
    _me = deployment_identity(ctx, inst, ctx['load_settings']())
    _prefix = _me['settings_prefix']
    log = []

    def plog(msg):
        log.append('[' + datetime.now().strftime('%H:%M:%S') + '] ' + msg)
        slot['log'] = list(log)
        print('[' + _me['name'] + '] update: ' + msg, flush=True)

    slot.update({'running': True, 'complete': False, 'error': False, 'log': [],
                 'refused': False})
    try:
        dirpath = _me['dir']
        if not os.path.isdir(os.path.join(dirpath, '.git')):
            raise RuntimeError('ATLAS is not installed from a git checkout')

        channel = _channel_of(ctx)
        target = _latest_version(use_cache=False, channel=channel)
        if not target:
            raise RuntimeError(
                'Could not read VERSION on the ' + channel + ' branch — GitHub '
                'is unreachable, rate-limited, or that branch does not exist')
        current = _installed_version(ctx, inst)
        plog(_me['name'] + ': installed ' + (current or 'unknown') +
             ' → ' + channel + ' offers ' + target)

        here, there = _parse_version(current), _parse_version(target)
        refusal = _downgrade_lines(current, target, channel)
        if refusal:
            # ⚠️ **Behind, not equal — and this is a refusal, not a no-op.**
            # It happens when a box switches from `dev` to `main`, or when a
            # release is withdrawn by moving `main` back. Running older code
            # against a database a newer release has already migrated is data
            # loss, so the way back is a forward fix on the channel, never this
            # button. Said plainly, because a button that looks like it did
            # nothing is a button an operator presses again.
            for line in refusal:
                plog(line)
            _reconcile_access(ctx, inst, plog)
            # ops #1340: complete, but NOT updated. Update All reads this flag.
            slot.update({'running': False, 'complete': True, 'error': False, 'refused': True})
            return
        if here and there and there == here:
            unfinished = _unfinished_update(ctx, inst, dirpath, _prefix, target)
            if not unfinished:
                plog('✓ Already on the newest release for the ' + channel +
                     ' channel — nothing to install')
                _reconcile_access(ctx, inst, plog)
                # ⚠️ Before anything below reads or writes `.env` (W243): a
                # deployment built before W240 has a root-owned one.
                _repair_env_ownership(os.path.join(dirpath, '.env'), ctx, plog)
                # ops #1221: here too, so a deployment whose release already
                # carries the newest code still gets containers that come back
                # after Docker restarts. Recreated below with the `api` restart.
                _policy_changed = ensure_restart_policy(dirpath, plog)
                # ⚠️ Reconciled here too, or a deployment already on the newest
                # release (installed before this module could set renewal up,
                # or by an update that failed to) could never get it: this
                # path returns before the rebuild below.
                _renewal = atlas_renewal.ensure(ctx, inst, dirpath, write_env_value, plog)
                # ATLAS W460: here too, or a deployment already on the newest
                # release would never get its TAK Server CAs.
                _cas = atlas_tak_cas.refresh(dirpath, plog)
                # ⚠️ The admin gate too. A wrong `TAKMDM_ADMIN_GROUP` locks
                # every administrator out of the console, and before this the
                # only repair was waiting for a newer release: this path
                # returned before the rebuild that re-arms it (found on the
                # box when the renewal group was picked as the admin group).
                try:
                    restart_api = _arm_admin_gates(ctx, dirpath, plog, inst=inst,
                                                   global_group=_global_admin_group(ctx))
                except Exception as exc:
                    restart_api = False
                    plog('⚠ Could not check the admin gate: ' + str(exc)[:120])
                # ATLAS W504: here too, or a deployment already on the newest
                # release would never move to the signed token.
                restart_api = _reconcile_signed_identity(
                    ctx, inst, plog, regenerate=True) or restart_api
                if _renewal['env_changed'] or restart_api or _policy_changed:
                    _compose(ctx, 'up -d api', timeout=300, inst=inst)
                if _cas['recreated']:
                    # The running `api` still mounts the folder Docker made.
                    _compose(ctx, 'restart api', timeout=300, inst=inst)
                # ops #2007: also here, or a deployment already on the newest release
                # would never get the device secret.
                converge_device_gate_one(ctx, inst, plog)
                if _renewal['ready']:
                    atlas_renewal.start(
                        lambda action: _compose(ctx, action, timeout=1800, inst=inst), plog)
                # ops #755: a deployment already on the newest ATLAS still gets the database refresh.
                refresh_database(ctx, inst, plog)
                slot.update({'running': False, 'complete': True, 'error': False})
                return
            # ⚠️ The checkout says done and the box says otherwise. Run the
            # whole update again: every step is idempotent, and anything less
            # leaves a deployment the Update button can no longer repair (#114).
            plog('⚠ The source is already at v' + target + ', but ' + unfinished)
            plog('  Finishing the update that was interrupted.')

        # ops #864: a database backup BEFORE anything changes. ATLAS 2.x migrates forward only, so
        # without a dump an update that goes wrong has no way back. No backup, no update.
        backup_before_change(ctx, inst, current, plog, header='━━━ Backing up the database first ━━━')

        tag = 'v' + target
        plog('━━━ Step 1/3: Fetching ' + tag + ' ━━━')
        # ⚠️ **Checked as an install is (W415, ATLAS audit H3).** This path
        # used to fetch the tag and check it out with no check at all, so the
        # stronger checks on a fresh install guarded the one deploy and not
        # the many updates after it. Now: the tag must be the channel's tip,
        # signed by a trusted key, and the checkout must be its commit. All of
        # it before the working tree is touched, so a refusal leaves the
        # running deployment exactly as it was.
        try:
            commit = _channel_commit(_ls_remote(_channel_refs(channel, tag)), channel, tag)
        except RuntimeError as refused:
            # ops #2407: the number came from a lookup that was out of date. Take the
            # release on the branch tip, unless it is not newer than what is installed.
            tag, commit = _tip_release_instead(channel, tag, refused, plog)
            if here and _parse_version(tag) <= here:
                raise refused
            target = tag.lstrip('v')
            plog('━━━ Step 1/3: Fetching ' + tag + ' ━━━')
        r = subprocess.run(
            _fetch_tag_argv(dirpath, tag),
            capture_output=True, text=True, timeout=600,
        )
        if r.returncode != 0:
            raise RuntimeError('git fetch failed: ' + (r.stderr or '')[-300:])
        _verify_release(dirpath, plog, tag, commit)
        # The module rewrites .env and the compose override on every deploy, so
        # the working tree is dirty on tracked files and a plain pull aborts with
        # "local changes would be overwritten".
        ctx['_module_git'](dirpath, 'checkout', '--', '.', timeout=60)
        ctx['_module_git'](dirpath, 'checkout', '-f', tag, timeout=60)
        _verify_checkout(ctx, dirpath, plog, tag, commit)
        _write_build_file(dirpath, plog)
        # ⚠️ **Before anything reads it (W243).** A deployment built
        # before W240 has a root-owned `.env`; the readers below now raise
        # rather than swallow, so without this an update of exactly the
        # population that has the bug would stop dead.
        _repair_env_ownership(os.path.join(dirpath, '.env'), ctx, plog)
        plog('✓ Source now at ' + tag)

        # ⚠️ Before the rebuild, or the new image starts without the setting and
        # spends a release accepting identity headers from anywhere.
        _set_trusted_proxies(dirpath, plog, _me['compose_project'])
        # ops #1221: before the rebuild, so the containers it recreates carry
        # the restart policy. An older release (1.51.0 has none) has none of its own.
        ensure_restart_policy(dirpath, plog)
        # ⚠️ On every update, not only at deploy: this is how a deployment
        # made before renewal existed gets its account, and how the token is
        # rotated. Before the rebuild, so compose reads the new `.env`.
        _renewal = atlas_renewal.ensure(ctx, inst, dirpath, write_env_value, plog)
        # ATLAS W460: before the rebuild, so a new `api` mounts this folder.
        _cas = atlas_tak_cas.refresh(dirpath, plog)

        plog('━━━ Step 2/3: Rebuilding ━━━')
        # ⚠️ No `-v` anywhere here. `down -v` would take the database and the
        # device CA with it, and every enrolled tablet would need a factory reset.
        r = _compose(ctx, 'up -d --build api', timeout=1800, inst=inst)
        if r.returncode != 0:
            raise RuntimeError(compose_error(r, 'docker compose up'))
        if _cas['recreated']:
            # ⚠️ An unchanged image is not recreated, and its mount would still
            # point at the folder Docker made as root.
            _compose(ctx, 'restart api', timeout=300, inst=inst)
        plog('✓ Containers rebuilt — database and device CA untouched')
        # ops #755: the rebuild above is `api` only. Bring the PostgreSQL container onto the newest
        # security minor when one is out (its data store is not touched).
        refresh_database(ctx, inst, plog)
        plog('  The agent and launcher from this release load on start, and the')
        plog('  new agent is offered to the fleet on each device\'s next check-in.')
        if _renewal['ready']:
            atlas_renewal.start(
                lambda action: _compose(ctx, action, timeout=1800, inst=inst), plog)

        _reconcile_access(ctx, inst, plog)

        # ⚠️ Re-emit the vhost. `deploy` does this and `update` did not, so a
        # change to what ATLAS's Caddy block contains reached the box and then
        # sat there: the operator updates, nothing regenerates, and the new
        # directive only appears if somebody happens to redeploy. That is how
        # the upload body limit (SEC_AUDIT M-1) would have shipped inert.
        #
        # Regenerating is what deploy already does and is idempotent — the file
        # is built from current settings either way.
        try:
            ctx['generate_caddyfile'](ctx['load_settings']())
            ctx['_caddy_reload'](plog)
            plog('✓ Caddy vhost re-emitted')
            # ⚠️ Only now, with the freshly generated vhost on disk to check.
            # An install that predates these gates picks them up here.
            # ⚠️ Reconciled on every update, which is the only way a
            # deployment made before W221 gains its agency group — `deploy` is
            # the one thing that rewrites `.env` wholesale, and an operator is
            # not going to tear a working deployment down for a setting.
            changed = _arm_admin_gates(ctx, dirpath, plog, inst=inst,
                                       global_group=_global_admin_group(ctx))
            changed = _push_email_relay(ctx, dirpath, plog) or changed
            # ATLAS W504: after the vhost above, which it checks.
            changed = _reconcile_signed_identity(ctx, inst, plog) or changed
            if changed:
                _compose(ctx, 'up -d api', timeout=300, inst=inst)
            # ops #2007: after the vhost above and the restart.
            converge_device_gate_one(ctx, inst, plog)
            _seed_relay_choice(ctx, plog, inst=inst)
        except Exception as exc:
            # Not fatal. The containers are already rebuilt and serving; a stale
            # vhost is worse reported than turned into a failed update.
            plog('⚠ Could not re-emit the Caddy vhost: ' + str(exc))

        plog('━━━ Step 3/3: Recording ━━━')
        s = ctx['load_settings']()
        s[f'{_prefix}version'] = target
        # ⚠️ **The commit too, not just the version.** This was written only
        # at deploy, so after an update the record said 1.50.0 beside the
        # commit of v1.49.0 — found on the box. Nothing reads it today, which
        # is exactly why it could drift: a provenance record that quietly
        # describes a different build is worth less than none, because it
        # will be believed. `tvr` already refreshes its own here.
        head = _module_head(ctx, dirpath)
        if head:
            s[f'{_prefix}commit_sha'] = head
        ctx['save_settings'](s)
        plog('✓ ' + _me['name'] + ' updated to v' + target)
        # GH #1025: an update to a release that reads the link keys makes the link.
        _notify_remote_assist(ctx, plog)
        slot.update({'running': False, 'complete': True, 'error': False})
    except Exception as exc:
        plog('ERROR: ' + str(exc))
        slot.update({'running': False, 'complete': False, 'error': True})


def tak_ca_changed(ctx, log):
    """ATLAS W460: after InfraTAK rotates the TAK Server CA, give every built
    deployment the new CA list. The console calls this through the module spec.

    ATLAS reads the file at each page load, so nothing restarts unless the
    folder had to be made again (`atlas_tak_cas.write`).
    """
    projects = compose_projects_present(ctx)
    for inst in load_instances(ctx):
        if not instance_is_built(ctx, inst, projects):
            continue
        name = atlas_instances.derive(inst)['name']
        result = atlas_tak_cas.refresh(instance_paths(ctx, inst)['dir'],
                                       lambda m, n=name: log(n + ':' + m))
        if result['recreated']:
            _compose(ctx, 'restart api', timeout=300, inst=inst)


#: The compose service of an ATLAS deployment's PostgreSQL (container `takmdm-db-1`,
#: `takmdm-<slug>-db-1` for an agency). ops #755.
PG_DB_SERVICE = 'db'


def _db_container(project):
    """Id of the running database container of one compose project, or ''."""
    rc, out = _run_root(['docker', 'ps', '-q',
                         '--filter', 'label=com.docker.compose.project=' + project,
                         '--filter', 'label=com.docker.compose.service=' + PG_DB_SERVICE])
    ids = (out or '').split() if rc == 0 else []
    return ids[0] if ids else ''


def _run_docker_bytes(argv, timeout):
    """(returncode, stdout bytes, stderr text) of one command; never raises."""
    try:
        p = subprocess.run(argv, capture_output=True, timeout=timeout)
    except Exception as exc:
        return 1, b'', str(exc)
    return p.returncode, p.stdout or b'', (p.stderr or b'').decode('utf-8', 'replace')


def _run_pg_dump(cid):
    """(returncode, dump bytes, error text) of `pg_dump` inside the database container.

    ⚠️ **Staged and read back in parts, never one stdout.** On a non-root console the broker
    returns a command's whole stdout in one reply capped at 32 MiB, so a real deployment's dump
    failed with "response exceeds MAX_MSG" (CORAZ, Dec 5 2026). See `atlas_backup.CHUNK`.
    """
    return atlas_backup.read_staged_dump(cid, _run_docker_bytes)


def _dump_version(ctx, inst, installed, plog=None):
    """The release the database was last written by, for naming a dump (ops #1340).

    ⚠️ **The checkout moves first and proves nothing about the data.** After an update died
    mid-rebuild the VERSION file already reads the NEW release, so a retry named its dump (and
    its "go back to" commands) for the new release while the data was still the old one's.
    The running container is the witness: ATLAS migrates its database when the new api starts,
    so a container still answering with an OLDER release has not migrated anything. Anything
    else (no answer, or the same release) keeps the on-disk version: restoring a dump onto the
    newer release is the safe direction, onto an older one it is not.
    """
    here = _parse_version(installed)
    running = _running_version(ctx, inst)
    there = _parse_version(running)
    if here and there and there < here:
        if plog:
            plog('  The running container is still on v%s (the source on disk is v%s), so this '
                 'backup is named for v%s.' % (running, installed, running))
        return running
    return installed


def backup_paths(ctx, inst):
    """(folder holding this deployment's dumps, compose `-p` flag or '')."""
    paths = instance_paths(ctx, inst)
    folder = atlas_backup.backup_dir(install_base(ctx), paths['name'])
    flag = ('-p ' + paths['compose_project']) if paths['slug'] else ''
    return folder, flag


def backup_before_change(ctx, inst, installed, plog, header=''):
    """The backup step of Update and of Deploy over a built deployment (ops #1825).

    ⚠️ **One place decides, so no path can disagree.** The deployment's own switch
    (`atlas_backup.enabled`, on unless the operator turned it off) is read here, from the record
    the caller already holds. On: the dump, as ever, and a failed dump still stops the update.
    Off: no dump, no start of the database container, and a line in the log that says it was a
    choice, so a later "why is there no restore point" has an answer. Returns the dump's path, or
    None when the backup was skipped by choice.
    """
    if not atlas_backup.enabled(inst):
        if header:
            plog('━━━ Database backup skipped ━━━')
        plog('⚠ Backup skipped by choice: "Backup" is turned off for this deployment. If this '
             'update goes wrong there is no restore point to go back to. Turn "Backup" on in the '
             'deployment row to take one before the next update.')
        return None
    if header:
        plog(header)
    return backup_database(ctx, inst, _dump_version(ctx, inst, installed, plog), plog)


def backup_database(ctx, inst, version, plog):
    """ops #864: dump this deployment's database to a file before ATLAS Update changes anything.

    Raises RuntimeError when no verified backup was made: the update then stops with the
    deployment exactly as it was. ⚠️ **Refusing is the point.** ATLAS 2.x opens a database 1.x
    cannot read, so an update with no backup has no way back. Keeps the newest 3 per deployment.
    """
    paths = instance_paths(ctx, inst)
    folder, flag = backup_paths(ctx, inst)
    project = paths['compose_project']
    try:
        cid = _db_container(project)
        if not cid:
            # An operator stopped it, or it crashed. The update would start it anyway; start only
            # the database so there is something to dump.
            plog('  the database container is not running: starting it for the backup')
            r = _compose(ctx, 'up -d --no-deps ' + PG_DB_SERVICE, timeout=240, inst=inst)
            if r.returncode != 0:
                raise atlas_backup.BackupError(compose_error(r, 'starting the database'))
            end = time.time() + 90
            while time.time() < end:
                cid = _db_container(project)
                if cid and _run_root(['docker', 'exec', cid, 'pg_isready', '-q'], timeout=10)[0] == 0:
                    break
                cid = ''
                time.sleep(3)
            if not cid:
                raise atlas_backup.BackupError('the database did not accept connections in 90 s')

        path = atlas_backup.take(folder, version or 'unknown', lambda: _run_pg_dump(cid), plog)
    except atlas_backup.BackupError as exc:
        raise RuntimeError(
            'The database backup failed, so nothing was changed: %s. ATLAS 2.x cannot go back '
            'to 1.x without a backup.' % exc)
    size = os.path.getsize(path)
    plog('✓ Database backed up (%.1f MB) before the update' % (size / 1048576.0))
    # ops #1340: on a retry, say the dump from before the interrupted attempt is still there.
    _mine = atlas_backup._clean_version(version or 'unknown')
    _earlier = [b for b in atlas_backup.list_backups(folder) if b['version'] != _mine]
    if _earlier:
        plog('  The backup from the earlier release v%s is kept too: %s'
             % (_earlier[0]['version'], _earlier[0]['path']))
    for line in atlas_backup.describe(paths['dir'], flag, path, version or ''):
        plog(line)
    return path


def backups_payload(ctx):
    """For the page: every deployment's backups and the commands that restore the newest.
    {deployment name: {'folder', 'backups': [...], 'restore': [commands] or []}}"""
    out = {}
    projects = compose_projects_present(ctx)
    for inst in load_instances(ctx):
        if not instance_is_built(ctx, inst, projects):
            continue
        paths = instance_paths(ctx, inst)
        folder, flag = backup_paths(ctx, inst)
        found = atlas_backup.list_backups(folder)
        restore = []
        if found:
            ver = found[0]['version']
            restore = atlas_backup.restore_steps(paths['dir'], flag, 'v' + ver if ver != 'unknown' else '',
                                                 found[0]['path'])
        out[paths['name']] = {'folder': folder, 'backups': found, 'restore': restore}
    return out


def _pg_ver(text):
    """'major.minor' from `postgres --version` output, '' when it has none."""
    m = re.search(r'(?<![\d.])(\d{2})\.(\d+)(?!\d)', text or '')
    return '%s.%s' % (m.group(1), m.group(2)) if m else ''


def refresh_database(ctx, inst, plog):
    """ops #755: bring one deployment's PostgreSQL container onto the newest security minor.

    ATLAS Update rebuilds only `api` (`up -d --build api`), so `db` (postgres:16-alpine, a tag the
    image maker rebuilds at every PostgreSQL minor) kept the build it was created from, for ever.
    Returns 'ok' | 'fixed' | 'waiting' | 'failed' | 'skipped'. Never raises.

    ⚠️ **Only the `db` service, through this deployment's own compose helper.** An agency is its own
    compose project (`-p takmdm-<slug>`), so the console's generic converge, which runs `docker
    compose` from a stack directory, would pull the plain deployment's database for an agency. Here the
    pull and the recreate both go through `_compose`, which adds `-p` and uses the broker.
    ⚠️ **Touched only when it has to be:** the running PostgreSQL must be below the newest security fix
    AND the pulled image must itself carry the fix. A tag that was not rebuilt, or was rebuilt without
    the fix, changes nothing and the next update tries again. `--no-deps`: never recreates `api`; once
    the database is replaced the api is only restarted (fresh connections), never rebuilt. The data
    lives in the bind-mounted `pgdata` store, which a recreate does not touch.
    """
    missing = ctx.get('_pg_releases_missing')
    if not callable(missing):
        return 'skipped'
    try:
        project = instance_paths(ctx, inst)['compose_project']
        rc, out = _run_root(['docker', 'ps', '-q',
                             '--filter', 'label=com.docker.compose.project=' + project,
                             '--filter', 'label=com.docker.compose.service=' + PG_DB_SERVICE])
        cid = (out or '').split()[0] if rc == 0 and (out or '').split() else ''
        if not cid:
            return 'skipped'
        rc, out = _run_root(['docker', 'exec', cid, 'postgres', '--version'], timeout=20)
        ver = _pg_ver(out) if rc == 0 else ''
        if not ver:
            return 'skipped'
        if not missing(ver):
            return 'ok'
        plog('database runs PostgreSQL ' + ver + ', below the security fix: pulling the current image')
        r = _compose(ctx, 'pull ' + PG_DB_SERVICE, timeout=900, inst=inst)
        if r.returncode != 0:
            plog('⚠ could not pull the database image: ' + (r.stderr or r.stdout or '')[-160:].strip())
            return 'failed'
        rc, out = _run_root(['docker', 'inspect', '--format', '{{.Image}} {{.Config.Image}}', cid], timeout=20)
        bits = (out or '').split()
        if rc != 0 or len(bits) != 2:
            return 'failed'
        rc, now = _run_root(['docker', 'image', 'inspect', '--format', '{{.Id}}', bits[1]], timeout=20)
        if rc != 0 or not now.strip() or now.strip() == bits[0]:
            plog('no newer database image is published yet: the next update tries again')
            return 'waiting'
        rc, out = _run_root(['docker', 'run', '--rm', '--network', 'none', '--entrypoint', 'postgres',
                             bits[1], '--version'], timeout=90)
        new_img = _pg_ver(out) if rc == 0 else ''
        if not new_img or missing(new_img):
            plog('the newest published database image has PostgreSQL ' + (new_img or 'unknown') +
                 ', not the security fix yet: leaving the running database alone')
            return 'waiting'
        r = _compose(ctx, 'up -d --no-deps ' + PG_DB_SERVICE, timeout=240, inst=inst)
        if r.returncode != 0:
            plog('✗ recreating the database failed: ' + (r.stderr or r.stdout or '')[-160:].strip())
            return 'failed'
        # The database must accept connections again, on the fixed build, before this says done.
        end, after = time.time() + 90, ''
        while time.time() < end:
            rc, out = _run_root(['docker', 'ps', '-q',
                                 '--filter', 'label=com.docker.compose.project=' + project,
                                 '--filter', 'label=com.docker.compose.service=' + PG_DB_SERVICE])
            cid2 = (out or '').split()[0] if rc == 0 and (out or '').split() else ''
            if cid2 and _run_root(['docker', 'exec', cid2, 'pg_isready', '-q'], timeout=10)[0] == 0:
                rc, out = _run_root(['docker', 'exec', cid2, 'postgres', '--version'], timeout=20)
                after = _pg_ver(out) if rc == 0 else ''
                break
            time.sleep(3)
        if after and not missing(after):
            plog('✓ database now runs PostgreSQL ' + after)
            # ⚠️ The api keeps its pooled connections to the OLD database process (the engine has no
            # pool_pre_ping), so after the swap each one fails once with "terminating connection due to
            # administrator command" (Verified on a test box, Nov 14: the api's 2-minute background check
            # failed once after every database recreate). A restart of the same container gives it fresh
            # connections; it takes a few seconds, and the container, its image and the store are untouched.
            r = _compose(ctx, 'restart api', timeout=300, inst=inst)
            if r.returncode != 0:
                plog('⚠ the database is fixed, but restarting the api failed: ' +
                     (r.stderr or r.stdout or '')[-160:].strip())
            else:
                plog('✓ api restarted so it reconnects to the new database')
            return 'fixed'
        plog('✗ after the recreate the database reports PostgreSQL ' + (after or 'nothing') + ': check it')
        return 'failed'
    except Exception as exc:
        plog('⚠ PostgreSQL security check failed (non-fatal): ' + str(exc)[:160])
        return 'failed'


def refresh_databases(ctx, log):
    """ops #755: refresh_database for every built deployment, plain and agency. The console calls
    this after its own update, through the module spec; ATLAS Update calls refresh_database for the
    one deployment it just rebuilt. {deployment name: outcome}."""
    out = {}
    projects = compose_projects_present(ctx)
    for inst in load_instances(ctx):
        if not instance_is_built(ctx, inst, projects):
            continue
        name = atlas_instances.derive(inst)['name']
        out[name] = refresh_database(ctx, inst, lambda m, n=name: log(n + ': ' + m))
    return out


def converge_access(ctx, ak_url, ak_headers, log):
    """ops #919: the one access policy for every deployment, after a console update.

    The console's boot converge calls this, through the module spec, right after
    `_ensure_app_access_policies`. {deployment name: ensure status, or 'skipped'
    when its application is not in Authentik}. Never raises.

    ⚠️ **Update Now has to be enough** (10.4.3 T&E, ops #984). A box on 10.4.2
    has "Allow authentik Admins" (and, for an agency, its group bound directly)
    on each ATLAS application. Under the Hardened posture's `all` that is the
    agency-admin lockout of ops #979. Both the boot converge and `_restrict_to_admins`
    read that binding as "already restricted", so before this only a press of
    Update on the ATLAS page swapped it for the access policy.

    ⚠️ **Nothing new is let in.** The agency's own group (the one 10.4.2 already
    bound) is added; the standard group is not: only an ATLAS Update admits it,
    after it has checked the running container (`_reconcile_roster`). A policy
    changed by hand is reported and left; a failure leaves the old bindings
    (`atlas_access.ensure`). The group itself is never created here.
    """
    import urllib.error
    out = {}
    try:
        instances = load_instances(ctx)
    except Exception as exc:
        log('ATLAS access: could not read the deployments: %s' % str(exc)[:80])
        return out
    api = atlas_access.Api(ak_url, ak_headers)
    # ⚠️ The superuser group as Authentik has it (ops #1289), asked once and
    # only when a deployment's application is there: a box with no ATLAS makes
    # no Authentik call here at all.
    admin_group = None
    for inst in instances:
        names = atlas_instances.derive(inst)
        name = names['name']
        app_slug = atlas_instances.authentik_names(inst)['app_slug']

        def say(msg, n=name):
            log('ATLAS %s: %s' % (n, msg.strip()))
        try:
            try:
                api.call('core/applications/%s/' % app_slug)
            except urllib.error.HTTPError as exc:
                if exc.code != 404:
                    raise
                # Not registered (yet): Deploy makes the policy with the app.
                out[name] = 'skipped'
                continue
            add = [names['admin_group']] if names['slug'] else []
            if admin_group is None:
                admin_group = global_admin_group(ak_url, ak_headers)
            # ⚠️ What is in force (ops #1416), read from the stored answer and
            # never re-asked at boot: Authentik may still be starting, and a
            # boot must not flip a gate on a guess.
            out[name] = atlas_access.ensure(
                api, app_slug, add=add, plog=say, admin_group=admin_group,
                include_global=atlas_access.global_admins_in_force(
                    ctx['load_settings'](), inst))['status']
        except Exception as exc:
            say('⚠ access policy not checked: %s' % str(exc)[:80])
            out[name] = 'failed'
    return out


def revocation_tick(ctx, log):
    """ATLAS W461: copy TAK Server's revoked certificates to every built
    deployment's renewal container. The container refuses renewal on a copy
    an hour old, so this must keep running.

    ⚠️ The deployments first, and docker only when one has renewal on: this
    runs every five minutes on every box, most of which have no ATLAS at all.
    """
    wanted = [inst for inst in load_instances(ctx) if atlas_renewal.enabled(inst)]
    if not wanted:
        return
    projects = compose_projects_present(ctx)
    for inst in wanted:
        if instance_is_built(ctx, inst, projects):
            dirpath = instance_paths(ctx, inst)['dir']
            # First, so a box that moved off root heals at console start (the
            # first tick is 30 seconds in). Not while an update, deploy,
            # removal or root-era move owns the containers.
            if not (_rehome_running
                    or removal_refusal(inst, job_state(KEY).get('running'))):
                atlas_renewal.converge(
                    ctx, inst, dirpath, write_env_value,
                    lambda action, inst=inst: _compose(ctx, action, timeout=300, inst=inst), log)
            atlas_renewal.refresh_revocations(ctx, inst, dirpath, log)


_revocation_loop_started = False


def _start_revocation_loop(ctx):
    """Once per console process. A failed tick is logged and the next one runs."""
    import threading

    global _revocation_loop_started
    if _revocation_loop_started:
        return
    _revocation_loop_started = True

    def loop():
        # A short wait first, as the console's other loops do: the module
        # registry is still loading, and deploy and update write it at once.
        time.sleep(30)
        while True:
            try:
                revocation_tick(ctx, lambda m: print('[' + KEY + '] revocations:' + m, flush=True))
            except Exception as exc:
                print('[' + KEY + '] revocations: tick failed: ' + str(exc)[:160], flush=True)
            time.sleep(atlas_renewal.REVOCATION_INTERVAL_S)

    threading.Thread(target=loop, daemon=True, name='atlas-revocations').start()


_signing_key_loop_started = False


def _start_signing_key_loop(ctx):
    """ops #1186: look for a lost signing key every minute, not every five.

    Once per console process. A failed tick is logged and the next one runs.
    A box with no deployment on `jwt` reads its settings and stops there.
    """
    global _signing_key_loop_started
    if _signing_key_loop_started:
        return
    _signing_key_loop_started = True

    def loop():
        # Later than the revocation loop's 30 seconds: the console's own
        # converge at start has the first word.
        time.sleep(45)
        while True:
            try:
                converge_signed_identity(ctx, lambda m: print('[' + KEY + '] ' + m, flush=True))
            except Exception as exc:
                print('[' + KEY + '] signed sign-in: tick failed: ' + str(exc)[:160], flush=True)
            time.sleep(SIGNING_KEY_CHECK_INTERVAL_S)

    threading.Thread(target=loop, daemon=True, name='atlas-signing-key').start()


def _run_update_all(ctx):
    """Update every finished deployment, in order, without stopping at a failure.

    ⚠️ **Continue on failure, with a result per deployment.** A single success
    flag would report a run where three of five agencies failed as a failure
    with no way to tell which — or, worse, as a success because the last one
    worked. Stopping at the first failure is no better: it leaves the remaining
    agencies on an old release for a reason that has nothing to do with them.

    ⚠️ **Unfinished deployments are skipped, not attempted.** They have no
    containers and no configuration; `update` would fail on the missing checkout
    and report that as an update failure, when what they need is a deploy.
    """
    from datetime import datetime

    log = []

    def plog(msg):
        log.append('[' + datetime.now().strftime('%H:%M:%S') + '] ' + msg)
        _update_all_status['log'] = list(log)
        print('[' + KEY + '] update-all: ' + msg, flush=True)

    _update_all_status.update({'running': True, 'complete': False,
                               'error': False, 'log': [], 'results': []})
    results = []
    refused = []
    try:
        found = load_instances(ctx)
        projects = compose_projects_present(ctx)
        plog('%d deployment(s) on this box' % len(found))
        for inst in found:
            name = atlas_instances.derive(inst)['name']
            if not instance_is_built(ctx, inst, projects):
                plog('— ' + name + ': skipped, not finished deploying')
                results.append({'name': name, 'slug': inst.get('slug'),
                                'ok': None, 'detail': 'not finished deploying'})
                _update_all_status['results'] = list(results)
                continue
            plog('━━━ ' + name + ' ━━━')
            _run_update_recorded(ctx, inst)     # v10.2.8 W10: per-deployment record
            slot = _update_slot(inst)
            for line in slot['log']:
                log.append('    ' + line)
            _update_all_status['log'] = list(log)
            ok = bool(slot['complete']) and not slot['error']
            if ok and slot.get('refused'):
                # ops #1340: a refused downgrade is not an update. It was reported "updated
                # to <the newer version it already had>", which read as a success.
                refused.append(name)
                results.append({
                    'name': name, 'slug': inst.get('slug'), 'ok': None,
                    'detail': 'not updated: it is newer than the channel offers (see the log above)',
                })
                _update_all_status['results'] = list(results)
                continue
            results.append({
                'name': name, 'slug': inst.get('slug'), 'ok': ok,
                'detail': ('updated to ' + (_installed_version(ctx, inst) or '?')
                           if ok else 'failed — see the log above'),
            })
            _update_all_status['results'] = list(results)
        failed = [r for r in results if r['ok'] is False]
        if failed:
            plog('✗ %d of %d deployment(s) failed: %s'
                 % (len(failed), len(results),
                    ', '.join(r['name'] for r in failed)))
        elif refused:
            plog('— %d deployment(s) not updated, newer than the channel offers: %s'
                 % (len(refused), ', '.join(refused)))
        else:
            plog('✓ Every finished deployment is on the newest release')
        # ⚠️ `complete` is true either way: the run finished. `error` says
        # whether any deployment failed. Conflating them would make a partial
        # success look like a run that never ended.
        _update_all_status.update({'running': False, 'complete': True,
                                   'error': bool(failed)})
    except Exception as exc:
        plog('ERROR: ' + str(exc))
        _update_all_status.update({'running': False, 'complete': False,
                                   'error': True})


# --------------------------------------------------------------------------- #
# Uninstall
# --------------------------------------------------------------------------- #


def remove_instance(ctx, inst, plog=None):
    """Remove one deployment and everything that belongs to it.

    Returns `(steps, errors)`. Best-effort and re-runnable: every step is
    idempotent, so a teardown that failed halfway can be repeated.

    ⚠️ **This destroys that deployment's device CA and database.** Every tablet
    enrolled against it is signed by that CA; once it is gone they cannot be
    re-adopted, only factory reset in person. Deployments do not share a CA —
    that is the whole point of the per-agency trust pool — so this is precisely
    one agency's fleet, and never another's.

    ⚠️ **Order is the reverse of deploy, and `remove_store` comes before the
    `rmtree`.** Three mount points live *inside* the install directory and
    `shutil.rmtree` cannot delete through a mount. W212 was exactly this, and it
    reported success.

    ⚠️ **What it must not touch:** the 8449 firewall rule and `atlas_enabled`
    are box-wide. Caddy selects the device site by SNI, so every deployment
    shares that listener; removing the rule with the first agency would take the
    device port away from every remaining one. `uninstall` handles those, once.
    """
    log = plog or (lambda _msg: None)
    steps, errs = [], []

    def note(msg):
        # ⚠️ Recorded *and* logged, together. Appending to `steps` and logging
        # separately meant `remove_store`'s own progress lines appeared twice —
        # once raw from its plog, once labelled from the returned list — and a
        # teardown log that repeats itself reads like a teardown that ran twice.
        steps.append(msg)
        log(msg)

    paths = instance_paths(ctx, inst)
    names = atlas_instances.authentik_names(inst)
    label = paths['name']
    dirpath = paths['dir']

    # Volumes go with the containers: `down -v` is the only step that removes
    # the database, and it needs the compose file, so it runs before the
    # directory does.
    if os.path.isdir(dirpath):
        # ⚠️ A compose that hangs past its timeout raises, and that escaped the
        # whole uninstall as an HTML 500 (GH #137 follow-up). It is a failure of
        # this deployment like any other: stop here, keep its record, re-runnable.
        try:
            _compose(ctx, 'down -v --remove-orphans', timeout=300, inst=inst)
        except Exception as exc:
            errs.append(f'{label}: docker compose down did not finish: {exc}')
            note(f'{label}: STOPPED before removing anything else, so this '
                 f'can be re-run once its containers have stopped.')
            return steps, errs
        note(f'{label}: containers, network and database volume removed')
    else:
        note(f'{label}: no install directory — nothing to stop')

    # ⚠️ This deployment's images, named from its compose project. `takmdm-api`
    # was hardcoded, so an agency's images survived every teardown.
    if _run(ctx, ['docker', 'image', 'rm', '-f'] + list(paths['images'])):
        note(f'{label}: images removed')

    # ⚠️ A silent plog: its lines come back in `store_did` and are noted
    # below, so letting it log as well printed each of them twice.
    store_did, store_errs = remove_store(ctx, lambda *_a: None, inst)
    for line in store_did:
        note(f'{label}: {line}')
    if store_errs:
        # ⚠️ Stop here rather than attempting the rmtree. The mounts are what
        # blocks it, and deleting *around* them is how W212 came to report a
        # clean uninstall over a directory still holding the device CA.
        errs.extend(f'{label}: the reserved store could not be removed: '
                    f'{line}' for line in store_errs)
        note(f'{label}: STOPPED before deleting the install directory, '
             f'so the device CA and database are still on disk. Re-run '
             f'once the mounts are clear.')
        return steps, errs

    for stale in _stale_deploy_key(dirpath):
        try:
            os.remove(stale)
            note(f'{label}: obsolete deploy key removed')
        except OSError:
            pass

    # ⚠️ **Neither of these is the console's to delete, and both looked like
    # they were.** The install directory holds `pki/`, which the application
    # creates `drwx------` under its own uid — `shutil.rmtree` stops there
    # with `Permission denied: 'pki'`, measured on the box. Caddy's copy lives
    # under `/var/lib/caddy`, which the console cannot write at all. Both go
    # through `_rm_priv`, which falls back to the broker.
    #
    # ⚠️ Each names the directory it must be inside, because this ends in
    # `rm -rf` as root.
    for path, inside, what in (
            (dirpath, install_base(ctx),
             'install directory (device CA, artifacts, .env)'),
            (_caddy_ca_dir(inst), caddy_base(),
             "Caddy's copy of the device CA")):
        if not path or not os.path.isdir(path):
            continue
        err = _rm_priv(path, inside)
        if err:
            errs.append(f'{label}: {what} could not be removed: {err}')
        else:
            note(f'{label}: {what} removed')

    if errs:
        # ⚠️ **Nothing below this line may run.** Clearing
        # `atlas_<slug>_pg_password` while that database is still on disk is what
        # arms the *next* deploy to fail forever: it generates a fresh password,
        # Postgres keeps the old one because the data directory is not empty, and
        # the API sits on "password authentication failed" with no way back.
        # Dropping the record would be worse still — the store, the CA and the
        # database would all be on the box with nothing left that knows about
        # them.
        note(f'{label}: STOPPED — its record, settings and Authentik '
             f'application are left in place, so this can be re-run '
             f'once whatever is holding those files lets go.')
        return steps, errs

    # ⚠️ This deployment's own Authentik objects. The helper matches the
    # provider by *exact* name, so `ATLAS MDM Proxy` never resolves to
    # `ATLAS MDM Proxy (corona)` and an agency teardown cannot sign every
    # administrator out of the plain console.
    try:
        ctx['_deregister_authentik_proxy_app'](
            ctx['load_settings'](), names['app_slug'], names['provider'])
        note(f"{label}: Authentik application '{names['app_slug']}' removed")
    except Exception:
        note(f'{label}: Authentik application not present (not configured)')

    # ⚠️ **And its admin group.** Deregistering the application leaves the
    # group behind; an orphan grants nothing, so nobody notices until a slug
    # is reused and the new deployment inherits the old members.
    group_note = remove_agency_admin_group(ctx, inst)
    if group_note:
        note(f'{label}: {group_note}')

    # ⚠️ And its renewal account: a superuser token left behind for a
    # deployment that no longer exists is the worst thing to orphan.
    renewal_note = atlas_renewal.remove(ctx, inst)
    if renewal_note:
        note(f'{label}: {renewal_note}')

    # ⚠️ And the standard-admin group and its roster account (ATLAS W495), or
    # a reused slug inherits the old deployment's standard admins.
    roster_note = atlas_roster.remove(ctx, inst)
    if roster_note:
        note(f'{label}: {roster_note}')
    # ATLAS W504: the provider's own signing key, or a reused slug's provider
    # would find the old one by name and sign with it.
    key_note = atlas_signed_identity.remove(ctx, inst)
    if key_note:
        note(f'{label}: {key_note}')

    # ⚠️ Only the keys this deployment owns. `atlas_` is a prefix of
    # `atlas_corona_`, so a `startswith` sweep while removing the *plain*
    # deployment would take every agency's database password with it.
    settings = ctx['load_settings']()
    owned = atlas_instances.owned_settings_keys(
        inst, list(settings), load_instances(ctx))
    for key in owned:
        settings.pop(key, None)
    ctx['save_settings'](settings)
    if owned:
        note(f'{label}: {len(owned)} generated setting(s) cleared')

    drop_instance(ctx, (inst or {}).get('slug'))
    note(f'{label}: removed from the deployment list')

    # ⚠️ Regenerated from the settings that are left, so this deployment's vhost
    # goes and every remaining one stays. Emitting nothing, or skipping this,
    # leaves Caddy asking for a certificate for a host with no upstream.
    try:
        ctx['generate_caddyfile'](ctx['load_settings']())
        ctx['_caddy_reload']()
        note(f'{label}: Caddy vhost removed')
    except Exception as exc:
        errs.append(f'{label}: Caddy could not be reloaded: {exc}')

    # GH #1025: this deployment's Remote Assist tenant goes with it.
    _notify_remote_assist(ctx, note)

    return steps, errs


def uninstall(ctx, job, params):
    """Remove ATLAS completely — every deployment on this box.

    ⚠️ **This destroys every device CA and every database, and that is
    deliberate.** Each enrolled tablet's identity is signed by its deployment's
    CA; once that is gone they cannot be re-adopted, only factory reset in
    person. The console asks for a password and says so before calling this.

    The alternative — keeping the data "just in case" — was worse in practice:
    an operator who uninstalls expects the box to be as it was, and a leftover
    database silently decided the *next* install's fate, because Postgres only
    honours POSTGRES_PASSWORD on an empty volume. Install regenerates all of it.

    ⚠️ **It used to remove only the plain deployment** — `atlas_dir(ctx)` and
    `remove_store(ctx, …, inst=None)` — so on a box running one agency and no
    plain ATLAS it reported success having removed nothing at all. That is W212
    again, multiplied by the number of agencies, and it is the reason this
    iterates.

    ⚠️ **Continue on failure, and report the failure.** One agency whose mounts
    are busy must not leave four others installed, and an uninstall that
    half-worked is not a thing to report as done.
    """
    # ⚠️ This removes every deployment. A caller that names one meant only that
    # one, and answering by destroying the others is not recoverable (ops #1033
    # item 8): a device CA that is gone means a factory reset in person.
    if (params or {}).get('slug'):
        return {'success': False,
                'error': 'Nothing was removed. This removes every ATLAS on this box, and the request named one '
                         'deployment. Use Remove on that deployment (/api/atlas/instances/<name>/remove).'}
    steps, errs = [], []

    found = load_instances(ctx)
    if not found:
        steps.append('No ATLAS deployment recorded on this box')
    for inst in found:
        did, failed = remove_instance(ctx, inst)
        steps.extend(did)
        errs.extend(failed)

    if errs:
        # ⚠️ **The box-wide clear-out does not run.** A deployment whose files
        # survived is still a deployment: it needs its device port, its
        # settings and `atlas_enabled` so the console can still see it and the
        # operator can try again. Wiping those would leave a running ATLAS that
        # the console reports as absent, with a database nothing holds the
        # password for.
        #
        # Caddy *is* regenerated: the deployments that succeeded are out of the
        # list now, so this removes their vhosts and keeps the rest.
        try:
            ctx['generate_caddyfile'](ctx['load_settings']())
            ctx['_caddy_reload']()
        except Exception:
            pass
        return {
            'success': False,
            'error': '; '.join(errs),
            'steps': steps + [
                'STOPPED SHORT: the deployments above that failed still have '
                'files on disk, and their settings and records are untouched so '
                'this can be re-run. The log above names what would not go.'
            ],
        }

    # ⚠️ Only now, once every deployment is gone. Caddy selects the device site
    # by SNI so all of them share 8449, and removing the rule earlier would take
    # the device listener away from the deployments still running.
    ctx['_fw_remove'](DEVICE_PORT, 'tcp')
    steps.append(f'Firewall rule for {DEVICE_PORT}/tcp removed')

    # ⚠️ **Nesting created this directory, so nesting cleans it up (W233).**
    # Before deployments nested, every one of them *was* a top-level directory
    # and removing them left nothing behind; now they share `<base>/atlas`,
    # which would survive as an empty husk.
    #
    # ⚠️ `rmdir`, never a recursive remove. It refuses a directory that
    # still holds something -- a stranded deployment the console could not
    # reach, or anything an operator put there -- which makes "only when
    # empty" true by construction instead of by a check that could be wrong.
    # Failing is fine and is not reported: an uninstall is not incomplete
    # because a directory somebody else is using stayed.
    try:
        os.rmdir(atlas_root(ctx))
        steps.append('Empty ATLAS directory removed')
    except OSError:
        pass

    # ⚠️ Every generated value goes, agencies included. `startswith` is right
    # *here* — the point is to leave nothing — where in `remove_instance` it
    # would have taken a running agency's database password.
    s_now = ctx['load_settings']()
    # ⚠️ Except the Remote Assist link record (GH #1025 / ops #2036): its name starts with
    # `atlas_` too. The console's link run, below, reads it to learn which Remote Assist
    # tenants are ours to take out, then drops it. Cleared here first, the tenant and its
    # shared secret stayed in Remote Assist for good (found on a Rocky 9 box).
    for key in [k for k in list(s_now) if k.startswith(f'{KEY}_')
                and k != atlas_remote_assist.SECRETS_KEY]:
        s_now.pop(key, None)
    s_now[f'{KEY}_enabled'] = False
    ctx['save_settings'](s_now)
    # ⚠️ Everything is already gone by this point, so a Caddy problem here is
    # reported, not raised: raising turned a finished uninstall into an HTML 500
    # the page could not read (GH #137 follow-up).
    try:
        ctx['generate_caddyfile'](s_now)
        ctx['_caddy_reload']()
        steps.append('Generated settings cleared and Caddy vhosts removed')
    except Exception as exc:
        steps.append('Generated settings cleared; Caddy could not be '
                     f'regenerated ({exc}) — on the Caddy page, click Save & Reload Caddy')

    # GH #1025: with no ATLAS left, its Remote Assist tenants go too.
    _notify_remote_assist(ctx, steps.append)

    return {'success': True, 'steps': steps}


def _caddy_ca_dir(inst=None):
    """Where a deployment's Caddy-readable device CA is staged, or None.

    Mirrors sync_device_ca_for_caddy above: Caddy runs unprivileged and cannot
    read the install directory, so the certificate is copied into its own home.
    A stale copy left behind would have Caddy verifying client certificates
    against a CA that no longer exists.

    ⚠️ **Per deployment**, matching where `sync_device_ca_for_caddy` puts it.
    Hardcoded to `atlas`, tearing down an agency would have deleted the *plain*
    deployment's trust pool — and Caddy then refuses to start, taking every
    vhost on the box with it, not only ATLAS's.
    """
    name = atlas_instances.derive(inst)['name']
    for base in ('/var/lib/caddy', os.path.expanduser('~caddy')):
        candidate = os.path.join(base, name)
        if os.path.isdir(candidate):
            return candidate
    return None


def _run(ctx, argv):
    """Best-effort root command; True when it succeeded."""
    try:
        p = subprocess.run(ctx['_sudo_wrap'](list(argv)), stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, timeout=120)
        return p.returncode == 0
    except Exception:
        return False


# --------------------------------------------------------------------------- #
# Templates written into the install directory
# --------------------------------------------------------------------------- #

_ENV_TEMPLATE = """# Written by the infra-TAK ATLAS module. Edited by hand at your own risk:
# a re-deploy rewrites this file.
#
# ⚠️ Every name here must appear as ${{...}} in ATLAS's docker-compose.yml.
# There is no `env_file`, so a variable written here and not referenced there
# reaches nothing and fails silently.

# Generated once and kept. Regenerating on a re-deploy would leave the existing
# database unopenable by the application that owns it.
TAKMDM_DB_PASSWORD={pg_password}

# Caddy terminates TLS with a publicly-issued certificate, so provisioning must
# NOT tell devices to pin this deployment's own CA — they would fail the
# handshake at enrolment with nothing on the tablet to explain it.
TAKMDM_INCLUDE_SERVER_CA=0

# What a device is told to talk to: Caddy's device vhost, not the app.
TAKMDM_SERVER_URL={device_url}

# Where a tablet in out-of-box setup fetches the agent. Plain HTTP on the
# well-known port, through Caddy — an Android setup wizard follows no redirect
# and its integrity check is the signature checksum in the QR.
TAKMDM_AGENT_APK_URL={apk_url}

# The console's public origin, for the cross-origin check.
TAKMDM_CONSOLE_ORIGIN={console_url}

# Who this deployment serves, shown in the footer of every page of its console.
#
# One box can run several ATLAS deployments side by side, one per agency, and
# once you are signed in they are identical — the hostname is not on screen.
# An administrator supporting two of them needs to know which console is in
# front of them before they push a policy or wipe a tablet.
#
# Blank is the ordinary case for a single-agency box and renders nothing.
TAKMDM_AGENCY_NAME={agency_name}

# Authentik terminates administrator sign-in and forwards the identity.
TAKMDM_ADMIN_AUTH_MODE=forward_auth

# ⚠️ Deliberately empty: Authentik decides, not ATLAS.
#
# ATLAS can require a group of its own, but on infra-TAK that would mean a
# second place to manage access and a group the operator has never heard of —
# and until somebody created it and added themselves, nobody could sign in at
# all. infra-TAK's access-policy converge is default-deny: the ATLAS
# application it registers is bound to "Allow authentik Admins" because it is
# not on the user-visible allowlist. So the console is admin-only, enforced at
# the identity provider, and blank here means "whoever Authentik let through".
TAKMDM_ADMIN_GROUP=

# Where the administrative interface may be reached from (SEC_AUDIT.md S-1).
#
# ATLAS reads the administrator's identity out of the headers Caddy sets after
# forward_auth. Nothing in those headers proves they came from Caddy, so anything
# able to open a socket to this application's port is an administrator by sending
# two headers. This bounds who that can be.
#
# The value is the Docker bridge gateway: Caddy runs on the host and reaches the
# container through it, so that is the address the application actually observes.
#
# ⚠️ **This cannot tell Caddy from anything else on this host** — every host
# process arrives from the same gateway. It closes the case where the port is
# republished on 0.0.0.0 and reached from somewhere else. Host-local forgery needs
# the proxy to prove it is the proxy, which is what infra-TAK's own
# X-Infratak-Proxy-Auth secret does for the console and does not yet offer to
# module vhosts.
#
# Set it to `any` to switch the check off. ATLAS logs the address it refused and
# the ranges it allows, so a wrong value here is one log line from a fix.
TAKMDM_TRUSTED_PROXIES={trusted_proxies}
"""

_COMPOSE_OVERRIDE = """# Written by the infra-TAK ATLAS module.
#
# Caddy is the only thing that talks to this application, so it binds loopback
# and publishes nothing else. ATLAS's own nginx is simply not started — `up -d
# api` brings the database and the migration step with it and stops there.
services:
  api:
    # ⚠️ **Named here, not left to the release (ops #1221).** ATLAS 1.51.0's own
    # compose file gave `api` and `db` no restart policy at all, which means
    # `no`. Docker came back after an OS update and every other container with
    # it, but these two stayed `Exited (0)` until somebody pressed Start, and
    # no device could check in meanwhile. Later releases set it themselves;
    # saying it again here means a deployment that has not updated yet, or a
    # release that loses the line, is still brought back. `init` is one-shot
    # and keeps `restart: "no"` -- restarting it would loop.
    restart: unless-stopped
    ports:
      - "127.0.0.1:{app_port}:8000"

  db:
    restart: unless-stopped

  # ⚠️ **No `user:` here, and that was tried.** Running the containers as
  # the console's own uid would have removed the host-side chown entirely,
  # which is why it was attempted — and both images refused. Postgres could
  # not chmod its data directory (*"initdb: could not change permissions"*)
  # and ATLAS's image is `USER takmdm`, so its init step died with
  # `PermissionError: /pki/ca.crt`. Each image expects to own what it writes.
  # The ownership is therefore fixed on the host, through the broker, before
  # anything starts.

  # No self-signed server certificate. Caddy holds a publicly-issued one, and a
  # local CA here would end up pinned in provisioning QRs that then fail.
  init:
    command: ["python", "-m", "app.cli", "init-pki"]
"""

#: The services whose containers must come back by themselves when Docker does.
RESTART_SERVICES = ('api', 'db')
_OVERRIDE_PORT_RE = re.compile(r'"127\.0\.0\.1:(\d+):8000"')


def _service_block(body, name):
    """The lines of one service in a compose file, comments left out.

    A service starts at a two-space key and runs to the next two-space key.
    """
    lines, found = [], False
    for line in body.split(chr(10)):
        if re.match(r'^  [A-Za-z0-9_.-]+:\s*$', line):
            found = line.strip() == name + ':'
            continue
        if found and not line.lstrip().startswith('#'):
            lines.append(line)
    return chr(10).join(lines)


def override_restart_policy_missing(body):
    """The services in a compose override that have no `restart: unless-stopped`."""
    return [name for name in RESTART_SERVICES
            if not re.search(r'^\s+restart:\s*["\']?unless-stopped["\']?\s*$',
                             _service_block(body, name), re.MULTILINE)]


def ensure_restart_policy(dirpath, plog):
    """Give an existing deployment the restart policy a new one is written with (ops #1221).

    Returns True when it rewrote the override, so the caller recreates the
    containers (`up -d api`) and they pick the policy up. False when there was
    nothing to do or nothing safe to do.

    ⚠️ **Only the override file is touched, and only when a policy is missing.**
    The port is read back out of the file being replaced: it was allocated per
    deployment at deploy time and is not recorded anywhere else. A file this
    cannot read the port from is left alone and said so, because guessing a
    port would point Caddy's upstream at nothing. A box with no override file
    was never deployed by this module, so one is not created.

    ⚠️ **Why not `docker update --restart` on the live containers.** It would
    heal them until the next `up -d`, which recreates them from the compose
    files; the file is what has to change.
    """
    path = os.path.join(dirpath, 'docker-compose.override.yml')
    try:
        with open(path, encoding='utf-8') as handle:
            body = handle.read()
    except OSError:
        return False
    missing = override_restart_policy_missing(body)
    if not missing:
        return False
    found = _OVERRIDE_PORT_RE.search(body)
    if not found:
        plog('⚠ ' + ' and '.join(missing) + ' have no restart policy, but the port in '
             'docker-compose.override.yml could not be read, so it was left alone')
        return False
    try:
        _write_own(path, _COMPOSE_OVERRIDE.format(app_port=found.group(1)))
    except OSError as exc:
        plog('⚠ Could not give ' + ' and '.join(missing) + ' a restart policy: ' + str(exc)[:120])
        return False
    plog('✓ ' + ' and '.join(missing) + ' now restart by themselves when Docker does')
    return True


# --------------------------------------------------------------------------- #
# Registration
# --------------------------------------------------------------------------- #


def register(ctx):
    from flask import jsonify, request

    # ATLAS W461: renewal refuses a revoked-certificate list an hour old.
    _start_revocation_loop(ctx)
    # ops #1186: and the signing key, every minute.
    _start_signing_key_loop(ctx)

    def _requested_instance(default_first=False):
        """The deployment a request is about, from `?slug=` or a JSON body.

        ⚠️ **An unknown slug is refused, never silently treated as the plain
        deployment.** `by_slug` answers None for both "no slug given" and "no
        such slug", and letting the second fall through would point a restart,
        an update or a log read at whichever deployment happens to be plain.

        ⚠️ `default_first` exists for the page's single-deployment views: a box
        with only an agency has no plain deployment, and answering about nothing
        would show an empty console for a deployment that is running.
        """
        from flask import request as _rq
        raw = _rq.args.get('slug')
        if raw is None and _rq.method != 'GET':
            raw = (_rq.get_json(silent=True) or {}).get('slug')
        found = load_instances(ctx)
        if raw:
            inst = atlas_instances.by_slug(found, raw)
            if inst is None:
                return None, 'no deployment with that slug'
            return inst, None
        plain = atlas_instances.plain(found)
        if plain is not None or not default_first:
            return plain, None
        return (found[0] if found else None), None

    def logs_view():
        inst, err = _requested_instance(default_first=True)
        if err:
            return jsonify({'lines': [err]})
        try:
            r = ctx['probe_run'](
                ['docker', 'logs', '--tail', '200', api_container(ctx, inst)],
                text=True, timeout=10)
            lines = ((r.stdout or '') + (r.stderr or '')).splitlines()
        except Exception as exc:
            lines = [f'could not read logs: {exc}']
        return jsonify({'lines': lines[-200:]})

    def ca_view():
        """What one deployment's certificate authority looks like.

        ⚠️ Every deployment has its own root, its own issuing certificate and
        its own expiry. Answering for the plain one whatever was asked reported
        *"ATLAS is not running"* over a healthy, split CA on a box whose only
        deployment was an agency.
        """
        inst, err = _requested_instance(default_first=True)
        if err:
            return jsonify({'ok': False, 'error': err}), 200
        # ⚠️ Uncached: this is the panel an operator is *looking at*, and
        # they open it to see the effect of something they just did. The
        # cache exists for the box-wide banner, which is polled.
        body = _ca_status(ctx, inst=inst, use_cache=False)
        if body is None:
            return jsonify({'ok': False, 'error': 'ATLAS is not running'}), 200
        # ⚠️ Carried back so the page can label the block and the modals know
        # which deployment they are about. Without it a page showing three CAs
        # has three identical-looking panels.
        names = atlas_instances.derive(inst)
        body['slug'] = names['slug']
        body['name'] = names['name']
        return jsonify(body)

    def ca_renew_view():
        """Run the intermediate ceremony: take the root key, use it, destroy it.

        ⚠️ **This handles the most dangerous secret in the system.** The root key
        arrives in a request body, is written to disk for the length of one
        command, and is removed in a `finally`. That is a real moment of exposure
        and it is inherent to the ceremony — the alternative is an operator doing
        the same thing by hand over SSH, which exposes it just as much and has no
        guarantee the cleanup happens at all.
        """
        data = request.get_json(silent=True) or {}
        err = _check_admin_password(ctx, data)
        if err:
            return jsonify({'success': False, 'error': err}), 403

        inst, bad = _requested_instance(default_first=True)
        if bad:
            return jsonify({'success': False, 'error': bad}), 404

        key_pem = (data.get('root_key') or '').strip()
        days = data.get('days') or 1825
        try:
            days = int(days)
        except (TypeError, ValueError):
            return jsonify({'success': False, 'error': 'days must be a number'}), 400
        if days < 1 or days > 7300:
            return jsonify({'success': False, 'error': 'days must be 1-7300'}), 400

        pki = _pki_dir(ctx, inst)
        if pki is None:
            return jsonify({'success': False,
                            'error': 'That deployment is not installed here'}), 404
        key_path = os.path.join(pki, 'ca.key')

        # ⚠️ A root key already present is the legacy state, not an error — the
        # ceremony is exactly how it stops being present. But it must not be
        # silently replaced by whatever was pasted: that would be a way to swap the
        # CA of a running fleet through a web form.
        # ⚠️ **Ask the deployment, do not stat (W235).** This probed
        # `os.path.exists(key_path)` as the console. `pki/` is `drwx------`
        # owned by the container's uid, so the answer was False whatever was
        # on disk: with the root key sitting right there, the empty-field
        # path refused with "no root key on the server and none supplied"
        # and the supplied-key path tried to write into a directory the
        # console cannot write. Renewal was impossible on a non-root box by
        # either route. Found by the operator, on the box.
        status = _ca_status(ctx, inst=inst, use_cache=False)
        if status is None:
            return jsonify({'success': False,
                            'error': 'ATLAS is not running'}), 409
        on_server = bool(status.get('root_key_on_server'))

        supplied = False
        if key_pem:
            if on_server:
                return jsonify({
                    'success': False,
                    'error': 'a root key is already on the server; leave the field '
                             'empty to use it, or remove it first',
                }), 409
            if 'PRIVATE KEY' not in key_pem:
                return jsonify({'success': False, 'error': 'that is not a PEM private key'}), 400
            try:
                staging_err = _write_root_key(key_path, key_pem, ctx, inst)
            except Exception as exc:
                staging_err = 'could not stage the key: %s' % exc
            if staging_err:
                return jsonify({'success': False, 'error': staging_err}), 500
            supplied = True
        elif not on_server:
            return jsonify({
                'success': False,
                'error': 'no root key on the server and none supplied',
            }), 400

        steps = []
        try:
            out = _compose_exec(
                ctx,
                ['python', '-m', 'app.cli', 'ca-issue-intermediate', '--days', str(days)],
                timeout=120, inst=inst,
            )
            if out is None:
                return jsonify({'success': False, 'error': 'ATLAS is not running'}), 409
            # ⚠️ Never echo the command's whole output back without looking: it is
            # written for a terminal and names file paths, which is fine, but the
            # key must never appear. It does not — the CLI prints paths, not
            # contents — and this is the line that has to stay true.
            steps.append(out.strip())
            issued = 'issuing CA' in out
        finally:
            # ⚠️ Always, on every path, including the failure ones. An operator who
            # supplied a root key and got an error must not be left with it sitting
            # on the server — that is precisely the state the whole exercise exists
            # to avoid, reached by trying to fix it.
            if supplied:
                removed = _shred(key_path, ctx, inst)
                steps.append('Root key removed from the server' if removed
                             else '⚠ COULD NOT REMOVE %s — delete it by hand NOW' % key_path)

        if not issued:
            return jsonify({'success': False, 'error': 'the command did not issue a '
                                                       'certificate', 'steps': steps}), 500

        # The new trust bundle has to reach Caddy or devices fail at the edge.
        # ⚠️ *This* deployment's bundle, into *this* deployment's Caddy
        # directory. Staging the plain one would leave the renewed agency
        # verifying devices against the certificate it just replaced.
        # ⚠️ The CA just changed, so the cached `ca-status` is stale and the
        # banner would go on reporting the pre-ceremony answer for up to the
        # TTL -- including "the root key is still here" after a delete.
        _forget_ca_status(inst)

        staged = sync_device_ca_for_caddy(inst, ctx)
        steps.append('Trust bundle staged for Caddy' if staged
                     else '⚠ Could not stage the trust bundle for Caddy')
        ctx['_caddy_reload']()

        r = _compose(ctx, 'restart api', timeout=180, inst=inst)
        steps.append('%s restarted' % atlas_instances.derive(inst)['name']
                     if r.returncode == 0 else '⚠ Restart failed')
        return jsonify({'success': True, 'steps': steps})

    def ca_recovery_view():
        """Hand the root key to the operator, once, to save.

        ⚠️ **POST with the console password, not a GET.** `login_required`
        already gates it, but the most dangerous secret in the system should not
        be one URL away from an open tab — and a GET would land in browser
        history, in the access log, and in anything that prefetches links. The
        key goes in a JSON body the page turns into a download client-side.
        """
        data = request.get_json(silent=True) or {}
        err = _check_admin_password(ctx, data)
        if err:
            return jsonify({'success': False, 'error': err}), 403

        inst, bad = _requested_instance(default_first=True)
        if bad:
            return jsonify({'success': False, 'error': bad}), 404

        rc, out = _compose_exec_rc(
            ctx, ['python', '-m', 'app.cli', 'ca-export-root'], inst=inst)
        if rc is None:
            return jsonify({'success': False, 'error': 'ATLAS is not running'}), 409
        if rc != 0:
            return jsonify({'success': False, 'error': out or 'no root key on this server'}), 409
        if 'PRIVATE KEY' not in out:
            return jsonify({'success': False, 'error': 'that did not look like a key'}), 500

        return jsonify({
            'success': True,
            'key_pem': out,
            'filename': recovery_filename(ctx['load_settings'](), inst),
        })

    def ca_recovery_confirm_view():
        """Check the operator really has the file, then remove it from the box.

        ⚠️ **Verify and delete are one call on purpose.** Two endpoints would
        allow a verified-but-not-deleted state, which is exactly the half-finished
        ceremony W185 found the console misreporting. Either the customer proves
        they hold the recovery file and the root goes, or nothing changes.
        """
        data = request.get_json(silent=True) or {}
        err = _check_admin_password(ctx, data)
        if err:
            return jsonify({'success': False, 'error': err}), 403

        inst, bad = _requested_instance(default_first=True)
        if bad:
            return jsonify({'success': False, 'error': bad}), 404

        key_pem = (data.get('root_key') or '').strip()
        if not key_pem:
            return jsonify({'success': False, 'error': 'upload your recovery file first'}), 400

        steps = []
        rc, out = _compose_exec_rc(
            ctx, ['python', '-m', 'app.cli', 'ca-verify-root'],
            stdin=key_pem if key_pem.endswith('\n') else key_pem + '\n',
            inst=inst,
        )
        if rc is None:
            return jsonify({'success': False, 'error': 'ATLAS is not running'}), 409
        if rc != 0:
            # ⚠️ The root is untouched on this path, and that is the point. A
            # customer who uploads the wrong file must end up exactly where they
            # started, with a message that says which mistake they made.
            return jsonify({'success': False, 'error': out or 'that file does not match'}), 400
        # ⚠️ Names the deployment. An operator holding three recovery
        # files needs to be told which one this matched, not that 'a'
        # file matched.
        steps.append('✓ Recovery file checked against %s\'s certificate authority'
                     % atlas_instances.derive(inst)['name'])

        # "Check my recovery file", years later, when the root is long gone.
        # ⚠️ Stops here deliberately. Running the delete would be a no-op and
        # would report a removal that did not happen in this call.
        if data.get('verify_only'):
            steps.append('This file can still renew your certificate authority.')
            steps.append('Nothing was changed.')
            return jsonify({'success': True, 'steps': steps})

        rc, out = _compose_exec_rc(
            ctx, ['python', '-m', 'app.cli', 'ca-delete-root'], timeout=60,
            inst=inst,
        )
        if rc is None:
            return jsonify({'success': False, 'error': 'ATLAS stopped responding',
                            'steps': steps}), 409
        if rc != 0:
            return jsonify({'success': False, 'error': out or 'could not remove the key',
                            'steps': steps}), 500
        _forget_ca_status(inst)
        steps.append('✓ Root key removed from this server')
        steps.append('Nothing on any device changes. Keep the file somewhere safe —')
        steps.append('you will need it to renew, in about five years.')
        return jsonify({'success': True, 'steps': steps})

    def instances_view():
        """The deployments on this box, and how much room is left for more.

        ⚠️ A live route, not a value baked into the page, for the same reason
        `store_view` is: free space and memory move as the other modules grow,
        and a figure rendered once at load would offer room that has since gone.
        """
        try:
            from flask import request as _rq
            return jsonify(instances_payload(
                ctx, size_gb=_rq.args.get('size_gb', type=float)))
        except Exception as exc:
            return jsonify({'error': str(exc)}), 500

    def instance_create_view():
        """Record a new deployment. Does not build it — that is the deploy job.

        ⚠️ **`agency_specific` is sent explicitly rather than inferred from the
        slug.** "No slug" and "the operator left the slug blank" are different
        answers, and guessing between them would let an empty box silently
        receive a plain deployment when an agency one was intended.
        """
        from flask import request as _rq
        data = _rq.get_json(silent=True) or {}
        inst, err = add_instance(
            ctx,
            bool(data.get('agency_specific')),
            data.get('slug'),
            data.get('mode'),
            data.get('size_gb'),
            data.get('agency_name'),
        )
        if err:
            return jsonify({'success': False, 'error': err}), 400
        return jsonify({'success': True, 'instance': inst})

    def instance_forget_view(slug):
        """Forget a deployment that was recorded but never built.

        ⚠️ **Only when nothing was built.** The record is written before the
        deploy so the slug and port are claimed while it runs; if the deploy is
        then refused, that record is the only trace and it would block a retry
        with the same name. This removes it — and refuses if the deployment has
        a directory on disk, because then it is not a stray record, it is an
        installed deployment and forgetting it would orphan a store.
        """
        found = atlas_instances.by_slug(load_instances(ctx), slug)
        if found is None:
            return jsonify({'success': True})
        if os.path.isdir(instance_paths(ctx, found)['dir']):
            return jsonify({
                'success': False,
                'error': ('That deployment exists on disk. Uninstall it rather '
                          'than forgetting it, or its store would be orphaned.'),
            }), 409
        drop_instance(ctx, slug)
        return jsonify({'success': True})

    def store_view():
        """What the box can offer, and what the reservation is doing (W205).

        ⚠️ A live route rather than a value baked into the page. Free space
        changes as other modules grow, and a ceiling rendered once at page load
        would tell an operator they can reserve space that has since gone — they
        would then be refused by a validator quoting a different number than the
        page beside it.
        """
        try:
            return jsonify(store_facts(ctx))
        except Exception as exc:
            return jsonify({'error': str(exc)}), 500

    def version_view():
        """What is installed, what is available, and whether that is a newer one.

        ⚠️ `update_available` is only ever True when *both* versions parsed and
        the upstream one is genuinely higher. An unknown latest (offline, or
        GitHub's 60/hour spent) leaves it False and `latest` null, so the page
        can say "could not check" instead of claiming the box is current.
        """
        info = get_version_info(ctx)
        # The page distinguishes "no version" from an empty string; the cards
        # want a string. One source of truth, one conversion.
        return jsonify({
            'version': info['version'] or None,
            'latest': info['latest'],
            'update_available': info['update_available'],
        })

    def update_view():
        import threading
        inst, err = _requested_instance(default_first=True)
        if err:
            return jsonify({'success': False, 'error': err}), 404
        slot = _update_slot(inst)
        if slot['running']:
            return jsonify({'success': False,
                            'error': 'An update is already running for '
                                     + atlas_instances.derive(inst)['name']})
        # ⚠️ Refused while an update-all is in flight. The two would fight over
        # the same checkout and the same containers, and the sequential run's
        # result list would record whichever finished last.
        if _update_all_status['running']:
            return jsonify({'success': False,
                            'error': 'An update of every deployment is already '
                                     'running'})
        threading.Thread(target=_run_update_recorded, args=(ctx, inst),
                         daemon=True).start()
        return jsonify({'success': True})

    def update_status_view():
        inst, err = _requested_instance(default_first=True)
        if err:
            return jsonify({'error': err}), 404
        slot = _update_slot(inst)
        return jsonify({
            'running': slot['running'],
            'complete': slot['complete'],
            'error': slot['error'],
            'entries': list(slot['log']),
        })

    def update_all_view():
        import threading
        if _update_all_status['running']:
            return jsonify({'success': False,
                            'error': 'An update of every deployment is already '
                                     'running'})
        busy = [k for k, v in _update_slots.items() if v['running']]
        if busy:
            return jsonify({'success': False,
                            'error': 'An update is already running for '
                                     + ', '.join(sorted(busy))})
        threading.Thread(target=_run_update_all, args=(ctx,),
                         daemon=True).start()
        return jsonify({'success': True})

    def update_all_status_view():
        return jsonify({
            'running': _update_all_status['running'],
            'complete': _update_all_status['complete'],
            'error': _update_all_status['error'],
            'entries': list(_update_all_status['log']),
            'results': list(_update_all_status['results']),
        })

    def _addressed(slug):
        """The deployment a `<slug>` path segment names, or None.

        ⚠️ The plain deployment is addressed as `atlas`, which is in
        RESERVED_SLUGS — so no agency can ever claim that URL, and there is no
        empty path segment to special-case.
        """
        found = load_instances(ctx)
        return (atlas_instances.plain(found) if slug == 'atlas'
                else atlas_instances.by_slug(found, slug))

    def instance_remove_view(slug):
        """Destroy one deployment.

        ⚠️ **The confirmation is the page's job and this route's too.** The body
        must repeat the deployment's own name back; a bare POST to a URL is one
        mis-click or one stale tab away from destroying an agency's fleet, and
        the device CA cannot be recovered — every tablet enrolled against it
        needs a factory reset in person.
        """
        import threading
        from flask import request as _rq

        # ⚠️ **The password, as well as the typed slug (W240).** This
        # destroys one agency's device CA and its database, which is the same
        # class of act as the whole-module uninstall and the three CA routes
        # -- and all four of those ask. `login_required` proves a session;
        # it does not prove the person at the keyboard meant to destroy a
        # fleet's identity. Every tablet enrolled against that CA needs a
        # factory reset in person.
        _data = _rq.get_json(silent=True) or {}
        _pw_err = _check_admin_password(ctx, _data)
        if _pw_err:
            return jsonify({'success': False, 'error': _pw_err}), 403

        inst = _addressed(slug)
        if inst is None:
            return jsonify({'success': False,
                            'error': 'no deployment with that slug'}), 404
        confirm = _data.get('confirm')
        expected = inst.get('slug') or 'general'
        if (confirm or '').strip() != expected:
            return jsonify({
                'success': False,
                'error': 'Type %r to confirm removing this deployment.'
                         % expected,
            }), 400
        refusal = removal_refusal(inst, job_state(KEY).get('running'))
        if refusal:
            return jsonify({'success': False, 'error': refusal}), 409
        threading.Thread(target=_run_removal, args=(ctx, inst),
                         daemon=True).start()
        return jsonify({'success': True})

    def instance_remove_status_view(slug):
        """The removal log, keyed by the slug rather than by the record.

        ⚠️ **`remove_instance` drops the record as its last step**, so a status
        read that resolved the deployment first would lose the whole log on the
        very poll that reports success — and the operator would be left with
        "that deployment is gone" where the list of what was destroyed had been.

        ⚠️ Looked up, never created. `setdefault` here would let any slug
        typed into the URL add an entry to a module-level dict, and would answer
        "not running, not complete" forever — leaving the page polling.
        """
        key = atlas_instances.derive(
            {'slug': None if slug == 'atlas' else slug})['job_key']
        slot = _removal_slots.get(key)
        if slot is None:
            gone = _addressed(slug) is None
            return jsonify({
                'running': False, 'complete': gone, 'error': False,
                'entries': ['That deployment is gone.'] if gone else [],
            })
        return jsonify({
            'running': slot['running'],
            'complete': slot['complete'],
            'error': slot['error'],
            'entries': list(slot['log']),
        })

    def instance_name_view(slug):
        """Name a deployment that already exists, or clear its name."""
        from flask import request as _rq

        inst = _addressed(slug)
        if inst is None:
            return jsonify({'success': False,
                            'error': 'no deployment with that slug'}), 404
        data = _rq.get_json(silent=True) or {}
        steps, err = set_agency_name(ctx, inst, data.get('agency_name'))
        if err:
            return jsonify({'success': False, 'error': err,
                            'steps': steps}), 400
        return jsonify({'success': True, 'steps': steps})

    def instance_renewal_view(slug):
        """Turn certificate renewal on or off for one deployment."""
        from flask import request as _rq

        inst = _addressed(slug)
        if inst is None:
            return jsonify({'success': False,
                            'error': 'no deployment with that slug'}), 404
        data = _rq.get_json(silent=True) or {}
        if not isinstance(data.get('enabled'), bool):
            return jsonify({'success': False,
                            'error': 'enabled must be true or false'}), 400
        steps, err = set_renewal(ctx, inst, data['enabled'])
        if err:
            return jsonify({'success': False, 'error': err, 'steps': steps}), 400
        return jsonify({'success': True, 'steps': steps})

    def instance_backup_view(slug):
        """Turn the database backup before Update on or off for one deployment (ops #1825)."""
        from flask import request as _rq

        inst = _addressed(slug)
        if inst is None:
            return jsonify({'success': False,
                            'error': 'no deployment with that slug'}), 404
        data = _rq.get_json(silent=True) or {}
        if not isinstance(data.get('enabled'), bool):
            return jsonify({'success': False,
                            'error': 'enabled must be true or false'}), 400
        steps, err = set_backup(ctx, inst, data['enabled'])
        if err:
            return jsonify({'success': False, 'error': err, 'steps': steps}), 400
        return jsonify({'success': True, 'steps': steps})

    def instance_authentik_admins_view(slug):
        """Turn "Authentik administrators are also ATLAS administrators" on or off."""
        from flask import request as _rq

        inst = _addressed(slug)
        if inst is None:
            return jsonify({'success': False,
                            'error': 'no deployment with that slug'}), 404
        data = _rq.get_json(silent=True) or {}
        if not isinstance(data.get('enabled'), bool):
            return jsonify({'success': False,
                            'error': 'enabled must be true or false'}), 400
        steps, err = set_authentik_admins(ctx, inst, data['enabled'])
        if err:
            return jsonify({'success': False, 'error': err, 'steps': steps}), 400
        return jsonify({'success': True, 'steps': steps})

    def instance_control_view(slug):
        """Start, stop or restart one deployment.

        ⚠️ The registry's `control_map` takes only `ctx`, so it can only ever
        act on the plain deployment. This is the same actions, addressed.
        """
        from flask import request as _rq
        action = (_rq.get_json(silent=True) or {}).get('action')
        argv = {'start': 'up -d api', 'stop': 'stop',
                'restart': 'restart'}.get(action)
        if not argv:
            return jsonify({'success': False, 'error': 'unknown action'}), 400
        inst = _addressed(slug)
        if inst is None:
            return jsonify({'success': False,
                            'error': 'no deployment with that slug'}), 404
        r = _compose(ctx, argv, timeout=300, inst=inst)
        if r.returncode != 0:
            return jsonify({'success': False,
                            'error': (r.stderr or '')[-300:]}), 500
        return jsonify({'success': True})

    def _channel_payload():
        """What the channel card renders. Both channels, and the risk.

        ⚠️ **Both channels are resolved, not just the selected one.** An
        operator deciding whether to switch needs to see what the other one
        offers *before* switching; a card that showed only the current channel
        would make them flip the switch to find out, which on a box mid-rollout
        is a question they cannot un-ask.
        """
        settings = ctx['load_settings']()
        current = _channel_of(ctx, settings)
        offers = {c: _latest_version(use_cache=True, channel=c) for c in CHANNELS}

        # Deployments already newer than what a channel offers. Switching to it
        # will not move them: `_run_update` refuses to go backwards, because
        # older code against a migrated database is data loss.
        deployed = []
        for inst in load_instances(ctx):
            version = _installed_version(ctx, inst)
            if version:
                deployed.append(
                    {'name': deployment_identity(ctx, inst, settings)['name'],
                     'version': version})

        def _ahead_of(channel):
            there = _parse_version(offers.get(channel))
            if not there:
                return []
            return [d for d in deployed
                    if (_parse_version(d['version']) or (0, 0, 0)) > there]

        return {
            'success': True,
            'channel': current,
            # ⚠️ What a fresh install fetches right now: the selected
            # channel's release (GH #81), or the pin when GitHub cannot be
            # asked. Both said on the card, because the fallback is the one
            # case where a `dev` operator gets a `main` release.
            'install_tag': ('v' + offers[current]) if offers.get(current) else ATLAS_TAG,
            'install_fallback_tag': ATLAS_TAG,
            'channels': [
                {'key': c,
                 'label': c.capitalize(),
                 'blurb': CHANNEL_BLURB.get(c, ''),
                 'version': offers.get(c),
                 'ahead': [d['name'] for d in _ahead_of(c)]}
                for c in CHANNELS
            ],
            'deployed': deployed,
        }

    def channel_view():
        """Which release channel this box follows, and what each one offers."""
        return jsonify(_channel_payload())

    def channel_set_view():
        """Follow a different release channel.

        ⚠️ **Changes nothing on disk and starts nothing.** It decides which
        version the *next* update targets. An operator still presses Update,
        and still watches the log — a switch that silently began rebuilding
        every deployment on the box would be a very surprising toggle.
        """
        from flask import request as _rq

        wanted = ((_rq.get_json(silent=True) or {}).get('channel') or '').strip().lower()
        if wanted not in CHANNELS:
            return jsonify({
                'success': False,
                'error': 'unknown channel; expected one of ' + ', '.join(CHANNELS),
            }), 400

        settings = ctx['load_settings']()
        settings[CHANNEL_KEY] = wanted
        ctx['save_settings'](settings)
        # ⚠️ Dropped, not left to expire. The cache is per channel so the new
        # one is correct already, but a 15-minute-stale entry for the channel
        # just switched *to* would show a number from before the switch and
        # read as the switch not having worked.
        _latest_cache.pop(wanted, None)
        return jsonify(_channel_payload())

    register_module({
        'key': KEY,
        'name': 'ATLAS MDM',
        'description': 'Android device management for ATAK tablets — policies, apps, enrolment',
        'icon': '\U0001F4F1',  # 📱 as an escape: a literal surrogate pair corrupts on edit
        # ATLAS's own banner, the one its web UI wears. The console and
        # marketplace tiles hide the module name when a logo is present, so
        # this is the wordmark artwork rather than the bare mark.
        'icon_url': '/static/logos/atlas-banner.png',
        'route': '/atlas',
        'template': 'atlas.html',
        'priority': 16,
        'detect': detect,
        'deploy': deploy,
        'deploy_validate': deploy_validate,
        # ATLAS W460: called by the console after a TAK Server CA rotation.
        'tak_ca_changed': tak_ca_changed,
        # ops #755: called by the console after its own update (PostgreSQL security minors).
        'refresh_databases': refresh_databases,
        # ops #919: called by the console's boot converge (so after its own
        # update), to swap every ATLAS application to its one access policy.
        'converge_access': converge_access,
        # ops #1151: called by the console after it saves the Authentik proxy
        # providers (that save takes the signing key off), and at boot.
        'converge_signed_identity': converge_signed_identity,
        # GH #1025: called by the console's Remote Assist link (app.py,
        # _atlas_remote_assist_converge) to read and write the deployments' link keys.
        'built_instances': built_instances,
        'remote_assist_link_state': remote_assist_link_state,
        'set_remote_assist_link': set_remote_assist_link,
        'clear_remote_assist_link': clear_remote_assist_link,
        # ops #1151: called by the console's Rollback before the checkout.
        'before_console_rollback': before_console_rollback,
        # ops #2007: console start arms or disarms the device-listener secret; Rollback
        # takes it off first (an older release does not send it).
        'converge_device_gate': converge_device_gate,
        'disarm_device_gate': disarm_device_gate,
        'uninstall': uninstall,
        'control_map': {
            'start':   lambda c: _compose_argv(c, 'up', '-d', 'api'),
            'stop':    lambda c: _compose_argv(c, 'stop'),
            'restart': lambda c: _compose_argv(c, 'restart'),
        },
        'extra_routes': [
            {'url': f'/api/{KEY}/logs', 'methods': ['GET'],
             'endpoint': f'{KEY}_logs', 'view': logs_view},
            {'url': f'/api/{KEY}/version', 'methods': ['GET'],
             'endpoint': f'{KEY}_version', 'view': version_view},
            {'url': f'/api/{KEY}/instances', 'methods': ['GET'],
             'endpoint': f'{KEY}_instances', 'view': instances_view},
            {'url': f'/api/{KEY}/instances', 'methods': ['POST'],
             'endpoint': f'{KEY}_instance_create', 'view': instance_create_view},
            {'url': f'/api/{KEY}/instances/<slug>/forget', 'methods': ['POST'],
             'endpoint': f'{KEY}_instance_forget', 'view': instance_forget_view},
            {'url': f'/api/{KEY}/store', 'methods': ['GET'],
             'endpoint': f'{KEY}_store', 'view': store_view},
            {'url': f'/api/{KEY}/channel', 'methods': ['GET'],
             'endpoint': f'{KEY}_channel', 'view': channel_view},
            {'url': f'/api/{KEY}/channel', 'methods': ['POST'],
             'endpoint': f'{KEY}_channel_set', 'view': channel_set_view},
            {'url': f'/api/{KEY}/update', 'methods': ['POST'],
             'endpoint': f'{KEY}_update', 'view': update_view},
            {'url': f'/api/{KEY}/update-all', 'methods': ['POST'],
             'endpoint': f'{KEY}_update_all', 'view': update_all_view},
            {'url': f'/api/{KEY}/update-all-status', 'methods': ['GET'],
             'endpoint': f'{KEY}_update_all_status', 'view': update_all_status_view},
            {'url': f'/api/{KEY}/instances/<slug>/control', 'methods': ['POST'],
             'endpoint': f'{KEY}_instance_control', 'view': instance_control_view},
            {'url': f'/api/{KEY}/instances/<slug>/name', 'methods': ['POST'],
             'endpoint': f'{KEY}_instance_name', 'view': instance_name_view},
            {'url': f'/api/{KEY}/instances/<slug>/renewal', 'methods': ['POST'],
             'endpoint': f'{KEY}_instance_renewal', 'view': instance_renewal_view},
            {'url': f'/api/{KEY}/instances/<slug>/backup', 'methods': ['POST'],
             'endpoint': f'{KEY}_instance_backup', 'view': instance_backup_view},
            {'url': f'/api/{KEY}/instances/<slug>/authentik-admins', 'methods': ['POST'],
             'endpoint': f'{KEY}_instance_authentik_admins',
             'view': instance_authentik_admins_view},
            {'url': f'/api/{KEY}/instances/<slug>/remove', 'methods': ['POST'],
             'endpoint': f'{KEY}_instance_remove', 'view': instance_remove_view},
            {'url': f'/api/{KEY}/instances/<slug>/remove-status', 'methods': ['GET'],
             'endpoint': f'{KEY}_instance_remove_status',
             'view': instance_remove_status_view},
            {'url': f'/api/{KEY}/backups', 'methods': ['GET'],
             'endpoint': f'{KEY}_backups', 'view': lambda: jsonify(backups_payload(ctx))},
            {'url': f'/api/{KEY}/drift', 'methods': ['GET'],
             'endpoint': f'{KEY}_drift', 'view': lambda: jsonify(version_drift(ctx))},
            {'url': f'/api/{KEY}/update-status', 'methods': ['GET'],
             'endpoint': f'{KEY}_update_status', 'view': update_status_view},
            {'url': f'/api/{KEY}/ca', 'methods': ['GET'],
             'endpoint': f'{KEY}_ca', 'view': ca_view},
            {'url': f'/api/{KEY}/ca/renew', 'methods': ['POST'],
             'endpoint': f'{KEY}_ca_renew', 'view': ca_renew_view},
            # ⚠️ POST, both of them. See ca_recovery_view for why the download
            # is not a GET.
            {'url': f'/api/{KEY}/ca/recovery', 'methods': ['POST'],
             'endpoint': f'{KEY}_ca_recovery', 'view': ca_recovery_view},
            {'url': f'/api/{KEY}/ca/recovery/confirm', 'methods': ['POST'],
             'endpoint': f'{KEY}_ca_recovery_confirm', 'view': ca_recovery_confirm_view},
        ],
        # One public port. The console is Caddy-only on 443, the agent package is
        # a Caddy path route on the well-known port, and the database never
        # leaves the container bridge.
        'ports': [f'{DEVICE_PORT}/tcp'],
        'service_units': [],
        'settings_keys': [
            ACCESS_KEY, ACCESS_CHECKED_KEY,
            f'{KEY}_enabled', f'{KEY}_pg_password', f'{KEY}_commit_sha',
            f'{KEY}_version', f'{KEY}_domain',
        ],
    })
