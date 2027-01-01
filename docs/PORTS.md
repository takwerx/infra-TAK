# Ports

Back to the [README](../README.md). Jump to [Firewall rules by setup](#firewall-rules-by-setup): relay, home router, enterprise or cloud firewall, and outbound.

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

> **Cloud servers and relays:** infra-TAK opens these ports in the server's own firewall, but it can't reach your cloud provider's firewall (AWS security group, Oracle security list, Azure NSG). Allow the ones you use there yourself, module ports included: a tablet that can't reach 8449 installs the ATLAS agent and then times out. On an Oracle relay, the paste-in block in [RELAY-SETUP.md](RELAY-SETUP.md#the-fast-way--cloud-shell-recommended) adds the ones that are missing: run it again after every infra-TAK update. The per-setup tables are in [Firewall rules by setup](#firewall-rules-by-setup).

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
| TAK UAS Log *(when deployed)* | 8790 and up | One port per deployment (Caddy proxies `https://uaslog.example.com` with forward_auth; only the three device calls (send a log, status, pilot list), which carry an upload key, skip it) |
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
| Guard Dog health agent | 8080 | Console IP (`settings.server_ip`) | Two-server DB health endpoint on Server One. A caller from the network must send the console's token (`X-Guarddog-Token`); plain HTTP, use a private network between the two servers |
| LDAP Outpost | 389/636 | Console IP | Reachable only when Authentik is deployed remotely; consumed by TAK Server's LDAP auth block. Plain LDAP on 389: not encrypted, use a private network between the two servers |
| Authentik (remote host) | 9090 | Console IP | Caddy's upstream and the console's API calls when Authentik is deployed remotely. Plain HTTP: not encrypted, use a private network between the two servers |
| Email Relay | 25 | localhost | Local Postfix relay (apps send here) |

## Firewall rules by setup

Pick the one table that matches how your box reaches the internet. Each row lists what uses the port, the protocol, when you need it, and how we proved it. Open a row only when you deploy that module. Opening a row for a module you do not run is harmless, but it is not needed.

How we proved it:

- **Connectivity check probes it:** the console's Connectivity check connects to this TCP port from outside and shows red when it is blocked. A unit test keeps the probe list right. It is a live check on your box, not a test run on each setup.
- **Relay lab, 8 of 8 (ops #2242):** a relay lab forwarded this port end to end.
- **not proven yet:** no test run or relay row has sent traffic on this port. The row is still correct: it comes from the code that opens the port.

Do not trust a row more than its last column. When a T&E relay row covers a port, this column changes.

### Behind a connectivity relay (Oracle security list)

A relayed box opens nothing at home. Two places carry the ports:

1. **The Oracle security list** (the cloud firewall of the relay). Run the paste in [RELAY-SETUP.md](RELAY-SETUP.md#the-fast-way--cloud-shell-recommended). It adds every missing row below and keeps the rules you added yourself. We ran it on a real Oracle relay on Dec 15, 2026 (ops #2296): it added the missing rules, a second run added nothing, and an extra rule survived.
2. **The relay's own forwards.** **Update Relay** passes every port in this table to your box. The list lives in `scripts/connectivity-anchor-bootstrap.sh`. Nothing else gets through, even if you open it in Oracle.

**After every infra-TAK update, run the paste again, then press Update Relay.**

| What uses it | Port | Protocol | Only when deployed | How we proved it |
|---|---|---|---|---|
| WireGuard tunnel, default port | 51820 | UDP | A relay is used | Relay lab: every relay run needs the tunnel (ops #2242) |
| WireGuard tunnel, alternate port (restrictive venue Wi-Fi) | 443 | UDP | A relay is used | not proven yet |
| Caddy: Let's Encrypt validation and HTTP redirect | 80 | TCP | Always | Connectivity check probes it |
| Caddy: every web UI | 443 | TCP | Always | Connectivity check probes it |
| TAK Server: ATAK, iTAK, WinTAK clients | 8089 | TCP | TAK Server deployed | Connectivity check probes it |
| TAK Server: admin WebGUI (client certificate) | 8443 | TCP | TAK Server deployed | Connectivity check probes it |
| TAK Server: admin WebGUI (Let's Encrypt, password or LDAP) | 8446 | TCP | TAK Server deployed | Connectivity check probes it |
| MediaMTX: RTSP video | 8554 | TCP | MediaMTX or TAK Video Restreamer deployed | Connectivity check probes it |
| MediaMTX: RTSPS video | 8322 | TCP | MediaMTX deployed | Connectivity check probes it |
| MediaMTX: SRT video | 8890 | UDP | MediaMTX deployed | not proven yet |
| WebRTC media: MediaMTX "WebRTC over TCP", CloudTAK Go Live | 8189 | TCP + UDP | MediaMTX WebRTC over TCP, or CloudTAK Go Live | Relay lab, 8 of 8 (ops #2242) |
| WebRTC media, alternate: CloudTAK Go Live when a stand-alone MediaMTX holds 8189 | 8190 | TCP + UDP | CloudTAK Go Live with a stand-alone MediaMTX | Relay lab, 8 of 8 (ops #2242) |
| TAK Video Restreamer: RTSPS video | 8555 | TCP | TAK Video Restreamer deployed | Connectivity check probes it |
| TAK Video Restreamer: RTMP video | 1935 | TCP | TAK Video Restreamer deployed | Connectivity check probes it |
| CloudTAK video: RTSP | 18554 | TCP | CloudTAK deployed | Connectivity check probes it |
| CloudTAK video: RTMP | 11935 | TCP | CloudTAK deployed | Connectivity check probes it |
| CloudTAK video: SRT | 18890 | UDP | CloudTAK deployed | not proven yet |
| MeshRelay: push-to-talk phones | 5000 | UDP | MeshRelay deployed | not proven yet |
| CloudTAK video control (every video opened from a map marker) | 9997 | TCP | CloudTAK deployed | Connectivity check probes it |
| EUD Remote Assist: device API (the enrolment QR points here) | 8448 | TCP | EUD Remote Assist deployed | Connectivity check probes it |
| ATLAS MDM: device channel (enrolled tablets) | 8449 | TCP | ATLAS MDM deployed | Connectivity check probes it |
| CoTURN, EUD Remote Assist: control | 3479 | TCP + UDP | EUD Remote Assist deployed | not proven yet |
| CoTURN, EUD Remote Assist: relayed media | 50000–50050 | UDP | EUD Remote Assist deployed | not proven yet |
| Traccar: Teltonika trackers | 5027 | TCP | Traccar deployed and the Teltonika brand ticked | not proven yet |
| Traccar: GT06 trackers | 5023 | TCP | Traccar deployed and the GT06 brand ticked | not proven yet |
| Traccar: H02 trackers | 5013 | TCP | Traccar deployed and the H02 brand ticked | not proven yet |
| Traccar: Queclink GL200 trackers | 5004 | TCP | Traccar deployed and the Queclink GL200 brand ticked | not proven yet |
| Traccar: Meitrack trackers | 5020 | TCP | Traccar deployed and the Meitrack brand ticked | not proven yet |
| Traccar: Suntech trackers | 5011 | TCP | Traccar deployed and the Suntech brand ticked | not proven yet |
| Traccar: Watch trackers | 5093 | TCP | Traccar deployed and the Watch brand ticked | not proven yet |
| infra-TAK console: direct-IP backdoor. Optional. Hardening W1 closes it; an SSH tunnel also reaches it | 5001 | TCP | Always (open it only if you want the backdoor) | not proven yet |

### Home router (port forwards)

Give the box a fixed LAN address, or a DHCP reservation. Then add one port forward per row on the router: external port and internal port the same, to the box's LAN address. The router guide has the walk-through: [DDNS-SETUP.md](DDNS-SETUP.md).

| What uses it | Port | Protocol | Only when deployed | How we proved it |
|---|---|---|---|---|
| Caddy: Let's Encrypt validation and HTTP redirect | 80 | TCP | Always | Connectivity check probes it |
| Caddy: every web UI | 443 | TCP | Always | Connectivity check probes it |
| TAK Server: ATAK, iTAK, WinTAK clients | 8089 | TCP | TAK Server deployed | Connectivity check probes it |
| TAK Server: admin WebGUI (client certificate) | 8443 | TCP | TAK Server deployed | Connectivity check probes it |
| TAK Server: admin WebGUI (Let's Encrypt, password or LDAP) | 8446 | TCP | TAK Server deployed | Connectivity check probes it |
| MediaMTX: RTSP video | 8554 | TCP | MediaMTX or TAK Video Restreamer deployed | Connectivity check probes it |
| MediaMTX: RTSPS video | 8322 | TCP | MediaMTX deployed | Connectivity check probes it |
| MediaMTX: SRT video | 8890 | UDP | MediaMTX deployed | not proven yet |
| WebRTC media: MediaMTX "WebRTC over TCP", CloudTAK Go Live | 8189 | TCP + UDP | MediaMTX WebRTC over TCP, or CloudTAK Go Live | not proven yet |
| WebRTC media, alternate: CloudTAK Go Live when a stand-alone MediaMTX holds 8189 | 8190 | TCP + UDP | CloudTAK Go Live with a stand-alone MediaMTX | not proven yet |
| TAK Video Restreamer: RTSPS video | 8555 | TCP | TAK Video Restreamer deployed | Connectivity check probes it |
| TAK Video Restreamer: RTMP video | 1935 | TCP | TAK Video Restreamer deployed | Connectivity check probes it |
| CloudTAK video: RTSP | 18554 | TCP | CloudTAK deployed | Connectivity check probes it |
| CloudTAK video: RTMP | 11935 | TCP | CloudTAK deployed | Connectivity check probes it |
| CloudTAK video: SRT | 18890 | UDP | CloudTAK deployed | not proven yet |
| MeshRelay: push-to-talk phones | 5000 | UDP | MeshRelay deployed | not proven yet |
| CloudTAK video control (every video opened from a map marker) | 9997 | TCP | CloudTAK deployed | Connectivity check probes it |
| EUD Remote Assist: device API (the enrolment QR points here) | 8448 | TCP | EUD Remote Assist deployed | Connectivity check probes it |
| ATLAS MDM: device channel (enrolled tablets) | 8449 | TCP | ATLAS MDM deployed | Connectivity check probes it |
| CoTURN, EUD Remote Assist: control | 3479 | TCP + UDP | EUD Remote Assist deployed | not proven yet |
| CoTURN, EUD Remote Assist: relayed media | 50000–50050 | UDP | EUD Remote Assist deployed | not proven yet |
| Traccar: Teltonika trackers | 5027 | TCP | Traccar deployed and the Teltonika brand ticked | not proven yet |
| Traccar: GT06 trackers | 5023 | TCP | Traccar deployed and the GT06 brand ticked | not proven yet |
| Traccar: H02 trackers | 5013 | TCP | Traccar deployed and the H02 brand ticked | not proven yet |
| Traccar: Queclink GL200 trackers | 5004 | TCP | Traccar deployed and the Queclink GL200 brand ticked | not proven yet |
| Traccar: Meitrack trackers | 5020 | TCP | Traccar deployed and the Meitrack brand ticked | not proven yet |
| Traccar: Suntech trackers | 5011 | TCP | Traccar deployed and the Suntech brand ticked | not proven yet |
| Traccar: Watch trackers | 5093 | TCP | Traccar deployed and the Watch brand ticked | not proven yet |
| infra-TAK console: direct-IP backdoor. Optional. Hardening W1 closes it; an SSH tunnel also reaches it | 5001 | TCP | Always (open it only if you want the backdoor) | not proven yet |

### Enterprise or cloud firewall (security group, NSG, firewall team)

Add one inbound rule per row on the box's firewall layer: an AWS security group, an Azure network security group (NSG), or a GCP VPC firewall rule. Use the box's address as the destination. Use `0.0.0.0/0` as the source when your clients can be anywhere, or your clients' address ranges when they are not. If a firewall team owns the rules, send them the table with this line: "Allow inbound `<protocol>` `<port>` to `<box address>`."

| What uses it | Port | Protocol | Only when deployed | How we proved it |
|---|---|---|---|---|
| Caddy: Let's Encrypt validation and HTTP redirect | 80 | TCP | Always | Connectivity check probes it |
| Caddy: every web UI | 443 | TCP | Always | Connectivity check probes it |
| TAK Server: ATAK, iTAK, WinTAK clients | 8089 | TCP | TAK Server deployed | Connectivity check probes it |
| TAK Server: admin WebGUI (client certificate) | 8443 | TCP | TAK Server deployed | Connectivity check probes it |
| TAK Server: admin WebGUI (Let's Encrypt, password or LDAP) | 8446 | TCP | TAK Server deployed | Connectivity check probes it |
| MediaMTX: RTSP video | 8554 | TCP | MediaMTX or TAK Video Restreamer deployed | Connectivity check probes it |
| MediaMTX: RTSPS video | 8322 | TCP | MediaMTX deployed | Connectivity check probes it |
| MediaMTX: SRT video | 8890 | UDP | MediaMTX deployed | not proven yet |
| WebRTC media: MediaMTX "WebRTC over TCP", CloudTAK Go Live | 8189 | TCP + UDP | MediaMTX WebRTC over TCP, or CloudTAK Go Live | not proven yet |
| WebRTC media, alternate: CloudTAK Go Live when a stand-alone MediaMTX holds 8189 | 8190 | TCP + UDP | CloudTAK Go Live with a stand-alone MediaMTX | not proven yet |
| TAK Video Restreamer: RTSPS video | 8555 | TCP | TAK Video Restreamer deployed | Connectivity check probes it |
| TAK Video Restreamer: RTMP video | 1935 | TCP | TAK Video Restreamer deployed | Connectivity check probes it |
| CloudTAK video: RTSP | 18554 | TCP | CloudTAK deployed | Connectivity check probes it |
| CloudTAK video: RTMP | 11935 | TCP | CloudTAK deployed | Connectivity check probes it |
| CloudTAK video: SRT | 18890 | UDP | CloudTAK deployed | not proven yet |
| MeshRelay: push-to-talk phones | 5000 | UDP | MeshRelay deployed | not proven yet |
| CloudTAK video control (every video opened from a map marker) | 9997 | TCP | CloudTAK deployed | Connectivity check probes it |
| EUD Remote Assist: device API (the enrolment QR points here) | 8448 | TCP | EUD Remote Assist deployed | Connectivity check probes it |
| ATLAS MDM: device channel (enrolled tablets) | 8449 | TCP | ATLAS MDM deployed | Connectivity check probes it |
| CoTURN, EUD Remote Assist: control | 3479 | TCP + UDP | EUD Remote Assist deployed | not proven yet |
| CoTURN, EUD Remote Assist: relayed media | 50000–50050 | UDP | EUD Remote Assist deployed | not proven yet |
| Traccar: Teltonika trackers | 5027 | TCP | Traccar deployed and the Teltonika brand ticked | not proven yet |
| Traccar: GT06 trackers | 5023 | TCP | Traccar deployed and the GT06 brand ticked | not proven yet |
| Traccar: H02 trackers | 5013 | TCP | Traccar deployed and the H02 brand ticked | not proven yet |
| Traccar: Queclink GL200 trackers | 5004 | TCP | Traccar deployed and the Queclink GL200 brand ticked | not proven yet |
| Traccar: Meitrack trackers | 5020 | TCP | Traccar deployed and the Meitrack brand ticked | not proven yet |
| Traccar: Suntech trackers | 5011 | TCP | Traccar deployed and the Suntech brand ticked | not proven yet |
| Traccar: Watch trackers | 5093 | TCP | Traccar deployed and the Watch brand ticked | not proven yet |
| infra-TAK console: direct-IP backdoor. Optional. Hardening W1 closes it; an SSH tunnel also reaches it | 5001 | TCP | Always (open it only if you want the backdoor) | not proven yet |

### Outbound ports the box needs

Most firewalls allow all outbound traffic. If yours does not, allow these. Names change over time: allow by domain where your firewall can, not by address.

| What uses it | Port | Protocol | Goes to | Only when deployed | How we proved it |
|---|---|---|---|---|---|
| Let's Encrypt certificates (Caddy, TAK Server) | 443 | TCP | `acme-v02.api.letsencrypt.org` (Let's Encrypt also needs inbound 80 above) | A domain name is set | not proven yet |
| infra-TAK updates, module and plugin downloads | 443 | TCP | `github.com`, `api.github.com`, `raw.githubusercontent.com` | Always | not proven yet |
| Docker images | 443 | TCP | Docker Hub, `ghcr.io`, `quay.io` | A Docker module is deployed | not proven yet |
| OS package updates | 80 / 443 | TCP | Your distribution's mirrors (Ubuntu archive; Rocky and EPEL: `dl.fedoraproject.org`) | Always | not proven yet |
| Public address check | 443 | TCP | `ifconfig.me`, `api.ipify.org` | Always | not proven yet |
| DNS | 53 | TCP + UDP | Your resolver | Always | not proven yet |
| Time sync | 123 | UDP | Your NTP servers | Always | not proven yet |
| Guard Dog alert email, sent through Email Relay | 587 (the port you set for a custom provider) | TCP | Your mail provider's SMTP host, for example `smtp-relay.brevo.com` | Email Relay deployed | not proven yet |
| Tunnel to the relay | 51820 (or 443) | UDP | Your relay's public address | The box is behind a relay | Relay lab: every relay run needs the tunnel (ops #2242) |
| SSH from the console to a remote module host or to the relay | 22 (or your SSH port) | TCP | The remote host or the relay | Remote deploy or relay setup | not proven yet |

## Keeping this page current

Every PR that adds or changes a port updates this page in the same PR: the Tier 1 table above, the three setup tables, [RELAY-SETUP.md](RELAY-SETUP.md) (the step 3 table and the paste), and the router table in [DDNS-SETUP.md](DDNS-SETUP.md). The release notes for that release get a `Firewall:` line. It names the port, what uses it, and who must open it: the relay (Update Relay and the Oracle paste), the home router, or the cloud firewall. `tests/test_relay_forwards_module_ports.py` fails when the paste, the step 3 table and the relay table here list different ports.
