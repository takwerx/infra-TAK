# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
#
# TAK Simulator engine container (PLAN v10.1.61 §4.2).
# - base pinned BY DIGEST to the multi-arch python:3.12-slim index (amd64 + arm64 resolve
#   from the same digest; re-pin deliberately, never float)
# - standard library only: no pip, no lockfile, no supply chain beyond the base image and the
#   one Debian package `ffmpeg` (ops #2287)
# - runs as an unprivileged user; no host networking, no Docker socket, no capabilities
# - no EXPOSE'd public port: compose publishes the control API on 127.0.0.1 only
# python:3.12-slim = Python 3.12.16 (ops #824); new OS layer 2026-12-31 (ops #3105)
FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76

ARG SIM_VERSION=dev
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    SIM_VERSION=${SIM_VERSION}

# ops #2287: the engine makes its own test video with ffmpeg (one fixed-argument publisher per
# stream the scenario names; see engine/video.py). ffmpeg comes from the Debian release of the
# base image above, over the base's own signed apt sources (signature checks stay on; nothing is
# downloaded by hand and no repo is added). Same package for amd64 and arm64. No recommended
# packages, apt lists removed after, so the layer keeps only ffmpeg and its libraries.
RUN apt-get update \
 && apt-get install -y --no-install-recommends ffmpeg \
 && rm -rf /var/lib/apt/lists/* \
 && ffmpeg -hide_banner -encoders 2>/dev/null | grep -q libx264

RUN groupadd --gid 10001 sim \
 && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin sim

WORKDIR /app
COPY engine /app/engine

USER 10001:10001

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["python3", "-m", "engine", "--healthcheck"]

ENTRYPOINT ["python3", "-m", "engine"]
