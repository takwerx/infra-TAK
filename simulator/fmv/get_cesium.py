# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""Image build step: CesiumJS (Apache-2.0) from the npm registry into /opt/cesium (ops #2463).

Pinned by the sha512 that the registry publishes for this version. A file and not a heredoc in the
Dockerfile: Docker without buildx ignores the body of a heredoc, and the build "passes" without CesiumJS.
"""
import base64
import hashlib
import io
import os
import sys
import tarfile
import urllib.request

VERSION = '1.148.1'
URL = f'https://registry.npmjs.org/cesium/-/cesium-{VERSION}.tgz'
SHA512 = 'Lvx3l9KRI6QiPf8E/lkL869a/JzfjOVNeTEtmaqPsOo2Z2jXKets8LrsASCP5D9NgiFa0MCKKOQYGSgbRzWN3g=='
PRE = 'package/Build/Cesium/'


def unpack(data, dest, sha512=SHA512):
    if base64.b64encode(hashlib.sha512(data).digest()).decode() != sha512:
        raise ValueError('this is not the CesiumJS file we expect (checksum mismatch)')
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        for m in tar:
            if not m.isfile() or '..' in m.name:
                continue
            if m.name.startswith(PRE):
                out = os.path.join(dest, m.name[len(PRE):])
            elif m.name in ('package/LICENSE.md', 'package/ThirdParty.json'):
                out = os.path.join(dest, os.path.basename(m.name))
            else:
                continue
            os.makedirs(os.path.dirname(out), exist_ok=True)
            with open(out, 'wb') as f:
                f.write(tar.extractfile(m).read())
    if not os.path.isfile(os.path.join(dest, 'Cesium.js')):
        raise ValueError('Cesium.js is not in the package')


if __name__ == '__main__':
    unpack(urllib.request.urlopen(URL, timeout=300).read(), sys.argv[1])
