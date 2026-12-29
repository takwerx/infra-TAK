# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
#
# Synthetic FMV renderer (ops #2463). Optional batch job: it runs, writes files and ends. No port, no
# Docker socket, no internet at run time. Build context: the simulator/ folder. The console does not
# build or start it yet.
#   docker build -f fmv/Dockerfile -t infratak/tak-simulator-fmv:dev .
#   docker run --rm --network none --read-only --tmpfs /tmp:size=1g --shm-size 512m --cap-drop ALL \
#     --security-opt no-new-privileges --memory 3g --cpus 2 --user "$(id -u):$(id -g)" \
#     -v ~/tak-simulator/scenarios:/scenarios infratak/tak-simulator-fmv:dev \
#     --scenario /scenarios/drone-patrol.json --unit uas1 --pack /scenarios/fmv/PACK --out /scenarios/fmv
# Base: the same digest as the engine (simulator/Dockerfile). Re-pin both together.
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

# chromium and ffmpeg: the base image's own Debian release, signed apt sources, amd64 and arm64
RUN apt-get update \
 && apt-get install -y --no-install-recommends chromium ffmpeg fonts-dejavu-core \
 && rm -rf /var/lib/apt/lists/* \
 && ffmpeg -hide_banner -encoders 2>/dev/null | grep -q libx264

# CesiumJS (Apache-2.0), pinned by the sha512 that the npm registry publishes for 1.148.1
RUN python3 - <<'EOF'
import base64, hashlib, io, os, tarfile, urllib.request
want = 'Lvx3l9KRI6QiPf8E/lkL869a/JzfjOVNeTEtmaqPsOo2Z2jXKets8LrsASCP5D9NgiFa0MCKKOQYGSgbRzWN3g=='
data = urllib.request.urlopen('https://registry.npmjs.org/cesium/-/cesium-1.148.1.tgz', timeout=300).read()
assert base64.b64encode(hashlib.sha512(data).digest()).decode() == want, 'cesium: checksum mismatch'
pre = 'package/Build/Cesium/'
with tarfile.open(fileobj=io.BytesIO(data)) as tar:
    for m in tar:
        if m.isfile() and m.name.startswith(pre) and '..' not in m.name:
            out = '/opt/cesium/' + m.name[len(pre):]
            os.makedirs(os.path.dirname(out), exist_ok=True)
            open(out, 'wb').write(tar.extractfile(m).read())
        elif m.name in ('package/LICENSE.md', 'package/ThirdParty.json'):
            os.makedirs('/opt/cesium', exist_ok=True)
            open('/opt/cesium/' + os.path.basename(m.name), 'wb').write(tar.extractfile(m).read())
EOF

ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 HOME=/tmp
WORKDIR /app
COPY engine /app/engine
COPY fmv /app/fmv
USER 10001:10001
ENTRYPOINT ["python3", "-m", "fmv.make"]
