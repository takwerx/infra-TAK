# SPDX-License-Identifier: AGPL-3.0-or-later
# etl-shim image (ETL Runner, v10.4.0 W1). Built on the box from this directory; never pulled.
# Base pinned by INDEX digest (multi-arch: amd64 + arm64 resolve from the same pin).
# node:22-alpine index of 2026-12-09 (ops #1998): amd64 is Node 22.24.0 (2026-12-09 security release).
# Its arm64 image was still 22.23.5 that day (Docker Hub had not rebuilt it); the shim serves no HTTP/2
# or TLS, so move this pin again once node:22-alpine's arm64 image is on 22.24.0. Bump deliberately, with a /module-scan note.
FROM node:22-alpine@sha256:9b3daf9d7e9859e656fbee474011092d9235b866b0f845f6da7134b799d05518
WORKDIR /app
COPY lib.mjs shim.mjs /app/
# Runs as the host's takwerx-etl uid (compose `user:`); `node` is only the fallback.
USER node
EXPOSE 4000 4001
CMD ["node", "shim.mjs"]
