# SPDX-License-Identifier: AGPL-3.0-or-later
# etl-shim image (ETL Runner, v10.4.0 W1). Built on the box from this directory; never pulled.
# Base pinned by INDEX digest (multi-arch: amd64 + arm64 resolve from the same pin).
# node:22-alpine index of 2026-12-09 (ops #1998) = Node 22.24.0 on amd64 and arm64 (2026-12-09 security release).
# Bump deliberately, with a /module-scan note.
FROM node:22-alpine@sha256:2dcba0c1231f6aeb65339ab6c76a46f4c1e5f697de5a48243abdcbf50edbc498
WORKDIR /app
COPY lib.mjs shim.mjs /app/
# Runs as the host's takwerx-etl uid (compose `user:`); `node` is only the fallback.
USER node
EXPOSE 4000 4001
CMD ["node", "shim.mjs"]
