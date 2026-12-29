# Patch-now list

The patch-now list names security fixes that cannot wait. A box that still has an affected
version installed emails its Guard Dog alert address right away ("🔒 Security update pending …
patch now") and again every 24 hours until the fixed version is installed. A change to the list
reaches the whole fleet within the hour; no release is needed.

## Where consoles read it

Consoles from this release on read the signed list from
[`takwerx/infratak-etl-catalog`](https://github.com/takwerx/infratak-etl-catalog) once an hour:
`patch-now.json` and `patch-now.json.sig`, signed with the same Ed25519 key as the ETL catalog
(`modules/etlrunner/catalog_signing.pub`). The ops tool `pipeline/patch-now` writes and signs the
pair (`sign --from FILE`, `--renew`, `verify`). A console uses a fetched list only when:

- the signature verifies against the pinned key, also on every read of its cached copy;
- `"kind"` is `"patch-now"` and `"schema"` is `1`;
- `"serial"` is not lower than the highest serial the box has already accepted;
- `"expires"` (UTC, `YYYY-MM-DD`) has not passed. The tool sets it 90 days ahead; `--renew`
  signs the same advisories again with a new serial and date.

When no list was accepted for 7 days, the console shows the list as unknown and mails nothing
from it.

`security/patch-now.json` in this repo is the copy that consoles from earlier releases read from
`main`. Keep it the same as the advisories in the signed list until those boxes have updated.

## Entry format

The signed file wraps the advisory entries:

```json
{
  "schema": 1,
  "kind": "patch-now",
  "serial": 202612281400,
  "expires": "2027-03-28",
  "advisories": [
    {
      "id": "CVE-2026-12345",
      "what": "A bug in Docker that lets a container take over the whole server.",
      "why": "It is being actively attacked.",
      "packages": {
        "docker-ce": "28.5.2",
        "openssl": {"ubuntu-22.04": "3.0.2-0ubuntu1.20", "ubuntu-24.04": "3.0.13-0ubuntu3.6",
                    "rocky-9": "3.2.2-6.el9_5.1"},
        "kernel": {"ubuntu-22.04": "5.15.0-198", "ubuntu-22.04/aws": "6.8.0-1030",
                   "rocky-9": "5.14.0-570.12.1"}
      }
    }
  ]
}
```

Add an entry only when a fix is out in the package repositories and is urgent (actively
exploited or critical). Remove it once the fleet has moved on; boxes that are already fixed
ignore it either way. "Nothing listed" is a signed file with `"advisories": []`.

- `what` and `why` are shown to customers as written: plain words, no jargon.
- A package's version is the first version with the fix. A plain string applies to every OS;
  otherwise key it by OS: `ubuntu-22.04`, `ubuntu-24.04`, `rocky-9` (the whole RHEL 9 family).
- Leave out the epoch (`28.5.2`, not `5:28.5.2`) unless it changes. Leave out the
  `-revision` to accept any build of that version.
- `kernel` is compared with the kernel the box is running, so a box that installed the fix
  but has not restarted is told to reboot. Cloud kernels (`-aws`, `-azure`, `-gcp`) number
  their releases differently: give them their own key (`ubuntu-22.04/aws`), or they are skipped.
  A kernel stream that numbers apart from the rest gets `@<series>`: `ubuntu-22.04@6.8` (22.04 on
  the 6.8 HWE kernel), `rocky-9@9.9` (RHEL-family 9.9, kernel 741.x, while 9.8 is 687.x). A box
  uses its `@` row when there is one, else the plain OS row.
- An entry that does not match this shape is ignored whole.

# Release tags

Release tags (`vX.Y.Z-alpha`) are signed SSH tags (`git tag -s`). Update Now installs a release
only when its tag is signed by the takwerx release key and the release is not older than the
installed version. The release key:

```
SHA256:fgTJBk0O1knbfxfxN+YZA3oX1fw7+vjX0IPxVmwZ7fM
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAID4ajNizf8rP169Bw5GSI2KN03BgnX6rsk2aZpYEhtzG
```

The same key is in `modules/release_signing.pub` (the console's copy) and
`security/allowed_signers` (for `git verify-tag`). Check a tag either way:

```bash
python3 tools/verify_release_tag.py v10.5.3-alpha      # the console's own check; exit 0 = GOOD
git -c gpg.format=ssh -c gpg.ssh.allowedSignersFile=security/allowed_signers verify-tag v10.5.3-alpha
```

`.github/workflows/release-tag-verify.yml` runs both on every pushed `v*` tag.
