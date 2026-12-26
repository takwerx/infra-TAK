# Ports

Back to the [README](../README.md).

> **v0.9.12 hardening:** Every host port is classified by exposure tier. **Tier 1 (Public)** is reachable from the internet, **Tier 3 (Caddy-loopback)** binds to `127.0.0.1` and is reached only via Caddy on 443, **Tier 4 (Docker-internal)** has no host port at all, **Tier 5 (Source-scoped)** is allowed only from a specific peer IP.

## Tier 1 — Public (open in UFW)

| Service | Port | Protocol | Description |
|---------|------|----------|-------------|
| infra-TAK Console | 5001 | HTTPS | Management web UI (backdoor: direct IP access). **Closed to the internet once Hardening W1 is applied** — reach it via SSH tunnel, see [Recovery](RECOVERY.md#recovery--backdoor-when-authentik-or-caddy-is-broken). |
| Caddy | 80 | HTTP | Redirect to HTTPS |
| Caddy | 443 | HTTPS | Reverse proxy for all services (Let's Encrypt) |
| TAK Server | 8089 | TLS | TAK client connections (ATAK, iTAK, WinTAK) |
| TAK Server | 8443 | HTTPS | Admin WebGUI (client certificate auth) |
| TAK Server | 8446 | HTTPS | Admin WebGUI (Let's Encrypt, password/LDAP auth) |
| MediaMTX / TAK Video Restreamer | 8554 | RTSP | Video streaming clients (publish + play) |
| MediaMTX | 8322 | RTSPS | TLS-wrapped RTSP |
| MediaMTX | 8890 | SRT | SRT streaming clients |
| MediaMTX / CloudTAK Go Live | 8189 | TCP+UDP | WebRTC media (ICE). MediaMTX "WebRTC over TCP" listens here, and CloudTAK Go Live uses it for browser video |
| CloudTAK Go Live | 8190 | TCP+UDP | WebRTC media, alternate port — used when a stand-alone MediaMTX already holds 8189 |
| MediaMTX | 8000/8001 | UDP | RTP/RTCP companion ports for RTSP |
| CloudTAK Media | 18554 | RTSP | CloudTAK video tab — RTSP clients |
| CloudTAK Media | 11935 | RTMP | CloudTAK video tab — RTMP publishers |
| CloudTAK Media | 18890 | SRT | CloudTAK video tab — SRT clients |
| CloudTAK Media | 9997 | HTTPS | Video control — CloudTAK puts this port on every media URL; Caddy terminates TLS and forwards it to CloudTAK's media service with no login of its own. The media service checks the auth: control calls need a token signed with CloudTAK's SigningSecret, and stream URLs use a random ID per video lease. Blocked, videos opened from a map marker fail with "Failed to generate proxy stream" |
| TAK Video Restreamer *(when deployed)* | 8555 | RTSPS | TLS-wrapped RTSP (its RTSP and SRT use MediaMTX's 8554 and 8890) |
| TAK Video Restreamer *(when deployed)* | 1935 | RTMP | RTMP publishers |
| MeshRelay *(when deployed)* | 5000 | UDP | Push-to-talk phones (the dashboard is Caddy-only, behind Authentik; its own web port 8187 listens on 127.0.0.1 only and stays closed in the firewall) |
| ATLAS MDM *(when deployed)* | 8449 | TLS | Enrolled tablets' device channel (mutual TLS) — the provisioning QR points here |
| Traccar *(when deployed)* | 5027 | TCP | Teltonika tracker protocol — open only if you tick this brand in the module (the phone apps use HTTPS 443, no extra port) |
| Traccar *(when deployed)* | 5023 | TCP | GT06 tracker protocol — open only if you tick this brand in the module (the phone apps use HTTPS 443, no extra port) |
| Traccar *(when deployed)* | 5013 | TCP | H02 tracker protocol — open only if you tick this brand in the module (the phone apps use HTTPS 443, no extra port) |
| Traccar *(when deployed)* | 5004 | TCP | Queclink GL200 tracker protocol — open only if you tick this brand in the module (the phone apps use HTTPS 443, no extra port) |
| Traccar *(when deployed)* | 5020 | TCP | Meitrack tracker protocol — open only if you tick this brand in the module (the phone apps use HTTPS 443, no extra port) |
| Traccar *(when deployed)* | 5011 | TCP | Suntech tracker protocol — open only if you tick this brand in the module (the phone apps use HTTPS 443, no extra port) |
| Traccar *(when deployed)* | 5093 | TCP | Watch tracker protocol — open only if you tick this brand in the module (the phone apps use HTTPS 443, no extra port) |
| EUD Remote Assist *(when deployed)* | 8448 | HTTPS | Device API — the enrolment QR points here |
| CoTURN — EUD Remote Assist *(when deployed)* | 3479 / 50000–50050 | TCP+UDP / UDP | TURN control / relayed media |

> **Cloud servers and relays:** infra-TAK opens these ports in the server's own firewall, but it can't reach your cloud provider's firewall (AWS security group, Oracle security list, Azure NSG). Allow the ones you use there yourself, module ports included: a tablet that can't reach 8449 installs the ATLAS agent and then times out. On an Oracle relay, the paste-in rule block in [RELAY-SETUP.md](RELAY-SETUP.md#the-fast-way--cloud-shell-recommended) covers all of them.

### Traccar tracker ports: where to open them

Open only the ports of the brands you tick in the Traccar module. infra-TAK opens them in the box's own firewall (ufw or firewalld) when you deploy. The phone apps (Traccar Client, OwnTracks) use HTTPS 443 and need nothing here.

| Brand | Port (TCP) | Cloud server (AWS security group, Oracle security list, Azure NSG) | Home server (router port forward to the box) | Behind a relay (relay's cloud firewall; the relay forwards it already) |
|-------|------------|-------------------------------------------------------------------|----------------------------------------------|-------------------------------------------------------------------------|
| Teltonika | 5027 | Allow 5027/tcp from anywhere | Forward 5027/tcp, see [DDNS-SETUP.md](DDNS-SETUP.md) | Allow 5027/tcp, see [RELAY-SETUP.md](RELAY-SETUP.md) |
| GT06 | 5023 | Allow 5023/tcp from anywhere | Forward 5023/tcp | Allow 5023/tcp |
| H02 | 5013 | Allow 5013/tcp from anywhere | Forward 5013/tcp | Allow 5013/tcp |
| Queclink GL200 | 5004 | Allow 5004/tcp from anywhere | Forward 5004/tcp | Allow 5004/tcp |
| Meitrack | 5020 | Allow 5020/tcp from anywhere | Forward 5020/tcp | Allow 5020/tcp |
| Suntech | 5011 | Allow 5011/tcp from anywhere | Forward 5011/tcp | Allow 5011/tcp |
| Watch | 5093 | Allow 5093/tcp from anywhere | Forward 5093/tcp | Allow 5093/tcp |

A relay set up before Traccar came out gets the new forward rules when the console starts after the update. If a tracker connects to the relay and gets no answer, press **Update Relay** on the Connectivity page.

> **Go Live (8189/8190) behind a relay:** a container-published port such as 8189 only answers from outside when the relay has the current script (press **Update Relay**) and the cloud firewall allows it. Firewall: open tcp and udp 8189 and 8190 in your cloud firewall (Oracle security list, AWS security group, Azure NSG). A relay set up before this release also needs **Update Relay** once, so forwarded container ports are not sent back into the tunnel (ops #2242).

## Tier 3 — Caddy-loopback (bound to `127.0.0.1`, **deny in UFW**)

Reached only through Caddy on 443 via the public FQDN. Raw ports are NOT reachable from the internet. v0.9.12 enforces this via `!reset` Docker port overrides plus UFW deny rules.

| Service | Port | Description |
|---------|------|-------------|
| Authentik | 9090/9443 | Identity provider HTTP/HTTPS (Caddy proxies `https://authentik.example.com`) |
| TAK Portal | 3000 | User/cert management portal (Caddy proxies `https://portal.example.com`) |
| Node-RED | 1880 | Flow editor (Caddy proxies `https://nodered.example.com` with forward_auth) |
| MediaMTX | 8888 | HLS playback (Caddy proxies `/hls-proxy/` on the MediaMTX FQDN) |
| MediaMTX | 5080 | MediaMTX webedit (Caddy proxies the MediaMTX FQDN) |
| MediaMTX | 9898 | MediaMTX admin API (consumed by webedit on loopback) |
| CloudTAK | 5000 | CloudTAK API (Caddy proxies `https://cloudtak.example.com`) |
| CloudTAK | 5002 | CloudTAK tiles |
| CloudTAK | 18888 | CloudTAK media HLS |
| CloudTAK | 9997 | CloudTAK media admin API (the container's own publish; the public side is Caddy's listener in Tier 1) |
| CloudTAK | 9002 | MinIO web console (operator SSH-tunnels for bucket management) |

## Tier 4 — Docker-internal (no host port, **service reachable only on the Docker network**)

| Service | Internal endpoint | Description |
|---------|-------------------|-------------|
| Authentik PostgreSQL | `postgresql:5432` | Authentik DB |
| Authentik Redis | `redis:6379` | Authentik task queue |
| CloudTAK PostGIS | `postgis:5432` | CloudTAK DB (was Tier 1 + default creds pre-v0.9.11 — root cause of the PG_MEM incident) |
| CloudTAK MinIO S3 | `store:9000` | CloudTAK S3 storage |
| CloudTAK events | `events:5003` | CloudTAK background worker |

## Tier 5 — Source-scoped (UFW allow from specific peer IP only)

| Service | Port | Source | Description |
|---------|------|--------|-------------|
| Server One PostgreSQL | 5432 (default) | Server Two IP | Two-server TAK Server DB (was unconditional `allow 5432/tcp` pre-v0.9.12) |
| Guard Dog health agent | 8080 | Console IP (`settings.server_ip`) | Two-server DB health endpoint on Server One |
| LDAP Outpost | 389/636 | Console IP | Reachable only when Authentik is deployed remotely; consumed by TAK Server's LDAP auth block. Plain LDAP on 389: not encrypted, use a private network between the two servers |
| Authentik (remote host) | 9090 | Console IP | Caddy's upstream and the console's API calls when Authentik is deployed remotely. Plain HTTP: not encrypted, use a private network between the two servers |
| Email Relay | 25 | localhost | Local Postfix relay (apps send here) |
