# Platform reference: what infra-TAK depends on outside its own code

Each entry says where the fact comes from. `✅ verified <date> on <box>` means we saw it happen on a real box. Where the official docs and what we saw disagree, both are kept. Observations are never deleted, only added to.

## TAK Server: LDAP username lookup

**Source (official):** TAK Server open source, `src/takserver-core/src/main/java/com/bbn/marti/groups/LdapAuthenticator.java` (https://github.com/TAK-Product-Center/Server). Public source ends at 5.7-RELEASE-14; the code below is identical on `main`.

- TAK Server builds the user's LDAP name with a plain string replace: `userString.replace("{username}", username)`. Nothing is escaped (no RFC 4514 escaping).
- It binds with that name (as a connection property, so any character survives), then reads the user's groups with JNDI `ctx.lookup(userBindDn)` and a base-object search.
- `Context.lookup(String)` parses its argument as a **composite name**, where `/` separates components (https://docs.oracle.com/en/java/javase/21/docs/api/java.naming/javax/naming/CompositeName.html). So `cn=a/b,ou=users,dc=takldap` is read as `cn=a` plus `b,ou=users,dc=takldap`, and the lookup goes to `cn=a`.
- The `userstring` is configurable (`<ldap userstring="cn={username},ou=users,dc=takldap">`) but there is no setting to escape or encode the username.

**What happens per character** (✅ verified 2026-10-30 on test12, TAK Server 5.8-RELEASE92, Authentik 2026.8.5; users created in Authentik, logged in through the 8446 basic-auth enrollment API, watched in the `authentik-ldap-1` log):

| Character in the username | Result |
|---|---|
| `/` | Bind works, login works. TAK Server then searches `cn=<text before the slash>` only, which does not exist, so the user gets **no groups** and no channels. Silent. |
| `\` `,` `+` `"` `<` `>` `;` | Authentik's LDAP outpost cannot read the name TAK Server sends ("No provider found for request" or "failed to execute flow"). **Login fails** (HTTP 401). |
| `=` `#` `*` `(` `)` `.` `@`, space, accented letters | Work. TAK Server asks for the full name and the groups come back. |

**Newer TAK Server versions:** not checked past 5.8 (no public source for 5.8 or later).

**What infra-TAK does:** nothing. A warning on the TAK Server page was added and then removed (AJ, Fri Oct 30, 2026): these names come from TAK Portal, so the fix belongs there. Reported upstream as ValleyTacticalSolutions/TAK-Portal#82.

## TAK Portal: usernames

- TAK Portal creates the user in Authentik as typed. It does not reject or warn about `/ \ , + " < > ;` (reported in TAK Portal#82). The name TAK Portal accepts is the name TAK Server later puts into an LDAP lookup, so see the table above.

## Authentik LDAP outpost: new users appear late

**Source (official):** https://docs.goauthentik.io/add-secure-apps/providers/ldap/. Search mode "Cached" keeps users and groups in the outpost's memory and refreshes them periodically, so it "can return stale data". The docs do not say how often.

- infra-TAK's blueprint sets `search_mode: cached` and `bind_mode: cached` (fleet constant).
- ✅ verified 2026-10-30 on test12 (Authentik 2026.8.5): a user created in Authentik can bind straight away, but the outpost's search returns no entry or no groups for it, with the log line `User with pk is not in local cache`. In two clean runs the user and groups showed up on their own after about 2 minutes and about 4 minutes 20 seconds. No restart was needed.
- A restart of `authentik-ldap-1` forces the refresh but drops LDAP for 10-30 seconds, so infra-TAK does not do it for this.

## Authentik: updates across release families (the upgrade step)

**Source (official):** upstream `lifecycle/migrate.py` (`ensure_allowed_version`, `VERSION_FAMILY_PREVIOUS`): 2026.8 starts only on a database from 2026.8 or 2026.5. Release notes per patch: https://docs.goauthentik.io/releases/2026.5#fixed-in-202659 (the 2026.5.9 release is a same-minor patch). A box on 2026.2.x or older therefore stops at `AUTHENTIK_UPGRADE_STEPS` first and takes the pin on its second Update press.

- The step must be at or above the security floor of its own family (`AUTHENTIK_SECURITY_FLOOR` in `tests/test_authentik_2026_8_promotion.py`): the box waits there until the customer presses Update again. Raise the step in the same PR that raises the floor.
- ✅ verified 2026-11-26: upstream compare `version/2026.5.7...version/2026.5.9` touches no migrations file (only `blueprints/schema.json` among schema files), so the step moves inside the 2026.5 family without a database change.
- ✅ verified 2026-11-26 on fresh-install boxes (ubuntu-22.04, rocky-9, ubuntu-22.04-arm64): a console on this code with Authentik 2026.2.7 (and 2026.2.1 on ARM) takes the Authentik page's Update to 2026.5.9 in about 75 seconds, and a second press to 2026.8.7 in about 100 to 120 seconds. After each press: sign-in, LDAP groups on TAK Server clients and QR enrollment (HTTP 200, wrong password 401) work. A hand re-pin 2026.5.9 to 2026.5.7 inside the family works and the next Update goes straight to 2026.8.7.
- ✅ verified 2026-11-26: on Authentik 2026.2.x the embedded outpost loads a new proxy application only at its 5 minute refresh (log line `Loaded application` at 5 minute steps). A TAK Portal deployed on such a box answers Authentik's 404 page for up to 5 minutes, then redirects to sign-in. Authentik 2026.8.7 was not measured the same way.

## Authentik: no going back after a newer release has migrated the database

**Source (official):** upstream `lifecycle/migrate.py` `ensure_allowed_version` (the same check that stops a family skip, see above); upgrade guide https://docs.goauthentik.io/install-config/upgrade/ . Authentik migrations only go forward. infra-TAK's Update never moves a host to an older version than the one it runs: the local branch since v10.1.39, the remote-host branch since ops #1322 (it reads the running image, else the `.env` pin, else the compose default, and answers 409 or 500 before it changes anything).

- ✅ verified 2026-11-26 on a fresh-install two-VM cell (console on ubuntu-22.04, Authentik on a second ubuntu-22.04 host, SSH user not root, in the docker group): with the host on 2026.11.0-rc2 (the newest upstream, image `ghcr.io/goauthentik/server:2026.11.0-rc2`, database migrated by it, a user written to it), the unfixed Update pinned the host to 2026.8.7. The 2026.8.7 server restarted in a loop with `RuntimeError: Major version skips are not allowed. See: https://docs.goauthentik.io/install-config/upgrade/?from=2026.11.0rc2&to=2026.8.7` from `ensure_allowed_version`. Authentik was down.
- ✅ verified 2026-11-26 on the same cell: that refusal left the database alone. Pinning 2026.11.0-rc2 again in `.env` and `docker-compose.yml` and running `docker compose up -d` brought server, worker and LDAP outpost back healthy on rc2, and the user written before was still there.
- ✅ verified 2026-11-26 on the same cell: image tags on ghcr. `ghcr.io/goauthentik/server:latest` does not exist (a `latest` pin fails to pull and the old container keeps running). `2026.8` (a floating family tag) does exist; a host running it reports its image tag as `2026.8`, which does not say which patch runs. The real version is `version_current` from `GET /api/v3/admin/version/`.

### Authentik: the way back is a dump restored into a NEW database (ops #1751)

**Source (official):** PostgreSQL docs: `pg_restore --clean` "drops database objects before recreating them" (only objects that are in the archive); `DROP DATABASE ... WITH (FORCE)` since PostgreSQL 13; `ALTER DATABASE ... RENAME TO`. The Authentik image is `postgres:16-alpine`.

- ✅ verified 2026-12-03 on a fresh-install ubuntu-22.04 box (console on infra-TAK 10.4.13-alpha, branch `claude/issue-1751`, non-root console, broker): the Update button took 2026.8.7 to 2026.11.0 in about 2 minutes and dumped the database first (`/var/lib/infratak-backups/authentik-family-move-<time>/authentik.pgdump`, root-only, plus `premove.json`). With the tag put back to 2026.8.7 the server restarts in a loop with `RuntimeError: Major version skips are not allowed ... from=2026.11.0&to=2026.8.7`. That is the state of a failed move.
- ✅ verified 2026-12-03 on the same box: `scripts/authentik-restore-dump.sh` (stop server, worker, LDAP outpost and pgbouncer; copy the current database; `pg_restore --no-owner` of the FIRST dump into a new database `authentik_restore`; `DROP DATABASE authentik WITH (FORCE)`; `ALTER DATABASE authentik_restore RENAME TO authentik`; tag back; `docker compose up -d`) brought 2026.8.7 back healthy in about 2 minutes. The table `authentik_admin_systemsettings` (only in 2026.11) was gone, a table made before the move was still there, a table made after the move was gone, `.env` and the compose file kept their owner and mode, and the Authentik module check passed (login page, akadmin sign-in, API token, LDAP outpost up). A second Update press then moved it to 2026.11.0 again.
- ✅ verified 2026-12-03 on the same box: the console's full-stack Restore of a backup taken before the move (broker `stack_pg_restore`, same swap) replaced the migrated database: the table made after the move was gone, the one made before was there, no `authentik_restore` database was left. A plain `pg_restore --clean --if-exists` leaves every table that is not in the dump (the table made after the move would have stayed).
- ⚠ observation, same box: the full-stack Restore restarts the EXISTING Authentik containers (`docker start`) and does not recreate them on the restored tag. The restored compose file said 2026.8.7 while the container kept running 2026.11.0, which migrated the restored data forward again at start. Not fixed here (follow-up).
- The new `scripts/authentik-restore-dump.sh` was run through its tests on Ubuntu 22.04 and Rocky Linux 9.9 (GNU tools, bash 5) against a fake Docker; the real Postgres run is Ubuntu 22.04 x86_64 only. Rocky 9 and ARM64 real runs: not tested.

## MeshRelay (R3 Systems, RyanR3/MeshRelayServer): v4.9.1 to v4.15.0, what an update and a rollback meet (ops #1737)

**Source (official):** the project's own release notes and source at the tags https://github.com/RyanR3/MeshRelayServer/releases (v4.14.0 and v4.15.0 say "no downgrade"); `credentials.go` `migrateCredentials`, `secure.go`, `preauth_log.go`, `server.go` (initial password), at tag v4.15.0.

- ✅ verified 2026-12-03 on fresh-install boxes (ubuntu-22.04, rocky-9 with SELinux Enforcing, ubuntu-22.04-arm64; console non-root): v4.15.0 converts `users.json` at its first start. The `password_hash` field is replaced by `password` (a sign-in verifier), and `users.json.before-verifiers-<time>` is written beside it (mode 600, owner `ptt`, holds values that sign in as each account). Its log line says an older server cannot use the converted file. A v4.9.1 binary put back over it starts and lists the accounts, but the file no longer has the `password_hash` field v4.9.1 reads for phone sign-in. Assumed, not run: a phone sign-in against that state (no UDP client was used). So a rollback needs `users.json` and `web_admins.json` from before the update.
- ✅ verified 2026-12-03 on the same boxes: accounts made by v4.9.1 are still listed by v4.15.0 after the conversion, and the dashboard sign-in through Caddy and Authentik works (login 200, user list 200, wrong password 401, no refusal for the proxy's Host and Origin).
- ✅ verified 2026-12-03 on ubuntu-22.04: v4.15.0 no longer prints the first admin password. It writes `initial_admin_password.txt` (`admin`, newline, password, newline) in the data folder (mode 600, owner `ptt`) and logs `Initial dashboard login: admin, with the one-time password in initial_admin_password.txt`. The app deletes the file at the first sign-in of `admin`. infra-TAK reads it only when this start's journal has that line.
- ✅ verified 2026-12-03 on ubuntu-22.04 (fail2ban-regex with the filter the console wrote): v4.15.0 writes only the secure forms of the failed sign-in lines, `Auth failed: unknown user "NAME" from ADDR (secure)` and `... wrong password for user ...`. The plain forms and `JOIN rejected ... (not authenticated)` are gone (source, not seen from a phone). A filter that ends at `from <HOST>:\d+` sees none of them. `Auth lockout:` lines are written too and are not counted by the filter. Past a per-address and a whole-server budget the lines are only counted, with one summary a minute.
- ✅ verified 2026-12-03 on all three boxes: the release asset digests GitHub shows equal `SHA256SUMS` and equal the SHA-256 of the downloaded files; `mrtranscribe-linux-*` are byte-identical in v4.9.1 and v4.15.0; the tag is a lightweight, unsigned tag and the updater's signing key is empty (`updater.go`), so our pin of tag plus SHA-256 is the only integrity check.
- Not verified: old phone apps. The v4.15.0 notes list the minimum versions that still sign in (Android 3.16.4, ATAK plugin 1.2, iOS 1.0.1, Gateway app 1.5); older apps cannot sign in after the update.

## Redis (Authentik's legacy `redis` service): no downgrade over a newer dump

**Source (official):** https://redis.io/docs/latest/operate/oss_and_stack/management/persistence/ (RDB snapshots; with save points set, Redis also saves on shutdown). Authentik stopped using Redis in 2025.10: https://docs.goauthentik.io/releases/2025.10/. The official image sets `REDIS_VERSION` in its environment, so `docker inspect` tells which Redis a floating tag really is.

- ✅ verified 2026-11-26 on nuc (Rocky 9, non-root console, Authentik compose `--save 60 1`): Redis 8.12.0 saves an 89-byte RDB v17 `dump.rdb` on stop even with no keys. Redis 8.10.3 started on that volume exits at once with `Can't handle RDB format version 17` and restarts in a loop. Moving `dump.rdb` aside starts 8.10.3 empty and healthy. Authentik server, worker and LDAP stay healthy the whole time.
- ✅ verified 2026-11-26 on nuc: with a file other than `dump.rdb` in `/data`, the image's entrypoint logs `Unknown file ... found in data dir. Permissions will not be modified.` Redis starts normally.
- So infra-TAK never pins a floating Redis tag to a version older than the one the box ran (ops #1306, infra-TAK #759).
- ✅ verified 2026-11-30 on nuc (Rocky 9.9, SELinux Enforcing, non-root console): a box on the exact old pin `redis:8.10.3-alpine` holding an RDB v15 dump (REDIS0015) moves to `redis:8.12.0-alpine` when the console starts on the 8.12.0 pin (ops #1525). Redis recreates in about a minute, is healthy, and the key written by 8.10.3 is still there.
- ✅ verified 2026-11-30 on test6 (Ubuntu 24.04), nuc and aws-arm (aarch64): a floating `redis:alpine` that already runs 8.12.0 (RDB v17) is set to `redis:8.12.0-alpine` with its keys kept. `redis:8.12.0-alpine` has linux/arm64 and runs on aws-arm.
- ✅ verified 2026-11-30 on test6 and aws-arm: the WebODM broker (`wo_broker`) has no volume. Its `/data` is in the container's own layer, so a recreate on a new image starts with no dump. Rolling the console back to a release that pins 8.10.3 recreates `wo_broker` on 8.10.3 and it starts clean; the worker reconnects (`celery inspect ping` answers). `docker restart` keeps the same container and its dump.
- ✅ verified 2026-11-30 on test6: rolling the console back to 10.4.10 leaves Authentik's redis on the exact `8.12.0-alpine` tag (that release leaves a newer exact tag alone) and keeps its data.

## Docker: bridge interface names, and what the DOCKER-USER chain sees (ops #1628)

**Source (official):** https://docs.docker.com/engine/network/packet-filtering-firewalls/ (the DOCKER-USER chain), https://docs.docker.com/engine/network/drivers/bridge/#options (`com.docker.network.bridge.name`), https://docs.docker.com/reference/cli/docker/network/inspect/.

- The bridge of the default network is `docker0`. The bridge of any other bridge network is `br-` plus the first 12 characters of the network id, unless the network sets `com.docker.network.bridge.name` (infra-TAK's ETL runner does: `br-cloudtak-etl`).
- ✅ verified 2026-12-01 on fresh-install remote hosts, Ubuntu 22.04 and Rocky 9.9, Docker 29.10.1: `docker network inspect -f '{{.Id}} {{index .Options "com.docker.network.bridge.name"}}' <ids>` prints the id and the name for the default network and for a network made with `-o com.docker.network.bridge.name=...`, and the id alone for the others. Each `br-<12>` built from an id was a real interface.
- An iptables rule `-i br-+` takes every interface whose name starts with `br-`. A bridge an operator made has such a name too. Only Docker can say which bridges are its own, so the port guard asks it (`_docker_port_guard_files`).
- ✅ verified 2026-12-01, same hosts: Docker 29.10.1 does not turn bridge netfilter on (`/proc/sys/net/bridge/bridge-nf-call-iptables` does not exist), so traffic between two containers of one network does not pass DOCKER-USER there. Not checked on an older Docker; treat it as passing DOCKER-USER there until someone looks.
- ✅ verified 2026-12-01 on the Rocky 9.9 host with firewalld running: `firewall-cmd --reload` leaves a chain that DOCKER-USER jumps to, and the jumps, in place.
- ✅ verified 2026-12-01 on both: iptables rules are gone after a reboot, and Docker has published its ports before a unit ordered `After=docker.service` runs. The port guard unit ran 3 to 4 s after Docker became active.
- ✅ verified 2026-12-01 on the Ubuntu 22.04 host: Docker published the Authentik LDAP ports 389 and 636 on IPv4 and on `[::]`, and 9090, 1880 and 8765 on IPv4 only.

## Docker: `log-opts` in daemon.json reach only containers made after the change (ops #1747)

**Source (official):** https://docs.docker.com/engine/logging/configure/ ("the default logging driver for all containers" and its options are set in `daemon.json`; "restart Docker for the changes to take effect for newly created containers. Existing containers don't use the new logging configuration"), https://docs.docker.com/engine/daemon/live-restore/.

- infra-TAK sets `log-opts` 50m x 3 in `/etc/docker/daemon.json` (`_ensure_docker_log_limits`, and on a remote module host `_ensure_docker_log_limits_remote`). A Docker restart is needed for the file to count, and it stops every container on that host (live-restore is off by default and a remote host does not turn it on); containers with restart policy `unless-stopped` or `always` come back, one with `no` stays down.
- ✅ verified 2026-12-03 on a Rocky 9.9 and an Ubuntu 22.04 remote host, Docker 29.10.1: after the file was written and Docker restarted, a container made afterwards shows `LogConfig` `json-file` with `max-file:3 max-size:50m`, and the Node-RED container that was running before shows an empty `Config` (`map[]`): it keeps unlimited logs. Only a new container made from the same module (Update with a new image, Deploy) gets the cap.
- Since ops #1747 the console start sets the file on a remote module host that lacks it (`_startup_remote_docker_log_limits`). It does not recreate containers; it logs the names of the ones still without a cap.

## ufw: rules that go by interface, and Docker with its `iptables` setting off (ops #1638)

**Source (official):** https://manpages.ubuntu.com/manpages/jammy/en/man8/ufw.8.html (rule syntax, `ufw show`, `ufw delete`), https://docs.docker.com/engine/network/packet-filtering-firewalls/ (what Docker does to iptables, and what changes with `"iptables": false`).

- ✅ verified 2026-12-01 on a fresh-install remote host, Ubuntu 22.04, ufw 0.36.1, Docker 29.10.1: ufw checks its rules in the order they were added, and a new rule goes to the END of the list. A rule that is already there is skipped (`Skipping adding existing rule`), so it keeps its old place. To move a rule below another one, delete it and add it again.
- ✅ verified, same host: `ufw delete deny in on NAME to 0.0.0.0/0 port 389,636,9090 proto tcp` takes the rule out. `ufw show added` prints that rule as `ufw deny in on NAME to any port 389,636,9090 proto tcp` (`to any`, not `to 0.0.0.0/0`), so a reader of `ufw show added` must match `to any`. `ufw status` lists it once, with no `(v6)` twin.
- ✅ verified, same host: `ufw allow in on br-+ ...` becomes `-A ufw-user-input -i br-+ -p tcp -m multiport --dports ... -j ACCEPT`, and `ufw deny in on br-test ...` becomes the same line with `-j DROP`. The DROP line sits above the ACCEPT lines when the deny was added after the allow rules were deleted and added again.
- ✅ verified, same host, with `"iptables": false` in `/etc/docker/daemon.json` and `systemctl restart docker`: Docker's published ports (9090, 389, 636) are still bound on `0.0.0.0`. A host on a Linux bridge `br-test` that has an address on the box reached them, and only the ufw rules decided it: open with `allow in on br-+`, refused with `deny in on br-test` above it. The port lock (DOCKER-USER) did not take part. With Docker's normal setting the same packet is NATed to the container and the port lock decides (it refused the stranger, after its unit had run once more so it knew the bridge). Not checked: whether Docker removes the rules it wrote before the restart (the DOCKER-USER chain and its jumps from the earlier run were still there).
- ✅ verified, same host, with `"iptables": false`: the Authentik containers start and a container calling the box's own address on 9090 reaches it through `-i br-+` (HTTP 200).
- The port lock lists the bridges when its script runs (boot, `systemctl restart infratak-port-guard-NAME`, Update config). A bridge an operator makes later is not refused by the lock until the script runs again. The ufw rules have the same limit: they are written by Deploy and Update config.

## TAK Server Docker bundle: database volume layout and the update order (ops #1326)

**Source (official):** the TAK Server docker bundle itself: `docker/Dockerfile.hardened-takserver-db` (5.8: `postgresql18-server`, `VOLUME /var/lib/postgresql/data`, `ENV PGDATA=/var/lib/postgresql/data`) and the older `docker/Dockerfile.takserver-db` (`FROM postgres:15.1`, cluster under `/var/lib/postgresql/<N>/data`).

- ✅ verified 2026-11-26 on fresh-install ubuntu-22.04-arm64 (TAK Server 5.8 R104 and R105 hardened bundles, non-root console): the `takserver_pgsql` volume holds `PG_VERSION` (value 18) at the volume ROOT, read with `docker run --rm --user 0 -v takserver_pgsql:/from --entrypoint sh takserver -c 'cat /from/PG_VERSION'` through the console's broker. A 5.7-era image mounts the volume one level higher and looks for `<volume>/15/data`, so it finds nothing in that volume and starts an EMPTY cluster. The update reads the volume in the layout of the NEW zip and refuses when the data is not there.
- ✅ verified 2026-11-26 on the same box: the new images build while the old containers keep running; `docker tag` of the old image under a spare tag and a retag back put the old version in place again after a failed start (failed on purpose by holding host port 8446).
- ✅ verified 2026-11-26: `pg_dump` of the `cot` database as `martiuser` refuses (`permission denied for table`) when a table in it belongs to `postgres`; the update treats a failed dump as a stop before any change.
- ✅ verified 2026-11-27 on fresh-install ubuntu-22.04-arm64 (TAK Server 5.8 R104 hardened, Docker 29.10.1): the hardened database image builds TAK's schema on its FIRST start. A brand-new EMPTY `takserver_pgsql` volume answers `max(schema_version)` = 106, and TAK starts healthy on it with no data. So the schema cannot tell the box's own database from a new empty one (ops #1367). The update tells them apart by age instead: after the old failed update (it only removed containers) the volume is older than the half-built bundle folder; the 5.8 migration makes the volume after it unpacks the folder. `docker volume inspect -f '{{.CreatedAt}}'` prints `2026-11-27T16:21:09Z`.
- ✅ verified 2026-11-27 on the same box: `docker inspect takserver` answers for the IMAGE of that name when no container exists, so a "no container" test uses `docker container inspect`.
- Not verified on a box: the 5.7 layout (`<volume>/15/data`): no 5.7 Docker bundle is in our files folder. It is read from the Dockerfile only.

## CloudTAK: a video link on a CoT is pulled by CloudTAK's media server, by the name in the link (ops #1424)

**Source (official):** CloudTAK `api/stateless/routes/video-lease.ts` (`GET /api/video/active`: a link whose host differs from CloudTAK's own media host answers `leasable: true`, "CloudTAK has a media server provisioned and can attempt to serve the stream") and `app/src/components/util/VideoPlayer.vue` (`requestUrlStream` turns a raw `url` into an ephemeral proxy lease). The media server then pulls that RTSP address itself, from inside its Docker network.

- ✅ verified 2026-11-27 on fresh-install ubuntu-22.04 (fi-20261127-212026, MediaMTX on the box, CloudTAK local, real wildcard names): the same test stream played through CloudTAK (video wall and marker lease, decoded frames) with the link `rtsp://stream.<fqdn>:8554/<path>` and failed with `Stream cannot play: source of path '<uuid>' has timed out` (HTTP 500 on the playlist) with the link `rtsp://<fqdn>:8554/<path>`. Only the host name in the link differed.
- Why: infra-TAK pins `stream.<fqdn>` to the box in the media container (`_cloudtak_stream_host_pin`, ops #560) and the standalone MediaMTX lets only the CloudTAK Docker network read without a password. The bare `<fqdn>` leaves the box and comes back from another address (401) or not at all.
- Rule for our code: any video link infra-TAK writes for CloudTAK or ATAK uses the media server's name from `_get_service_domain(settings, 'mediamtx')` (or `tak_video_restreamer`), never `settings['fqdn']`. The TAK Simulator wrote the bare name until ops #1424.
- Not verified: a link that uses the box's IP address instead of a name (no-domain boxes), pulled by CloudTAK. The exact reason the bare name fails (401 or no return) was not separated; the symptom and the cure were.

## CloudTAK 14.6.0: "Go Live" (personal stream) and why infra-TAK stops at 14.5.2 (ops #1523)

**Source (official):** CloudTAK 14.6.0 release notes (Nov 30, 2026) and `api/stateless/routes/video-lease.ts` (`POST /api/video/lease`, personal stream leases with a read login and a publish login).

- ✅ verified 2026-12-01 on fresh-install ubuntu-22.04 with real headless Chrome and a fake camera: the lease answer gives the browser `https://video.<domain>:8889/<path>` as the WHIP address. Nothing listens on 8889 on an infra-TAK box (the media container publishes 8888, 9997, 11935, 18554 and UDP 18890; Caddy has no 8889 host; upstream's compose file does not publish it either). The green "Go Live" button shows "Retrying: media server did not answer in time". A phone can still publish over RTSP, RTMP or SRT.
- ✅ verified 2026-12-01 (4 runs, also after a page reload): after "Stop Streaming" the lease is deleted, but the user's position report keeps `<__video url="rtsp://USER:PASS@host:18554/PATH"/>` every 5 s (read in TAK Server's database). Other users keep seeing a dead camera link on that marker. A phone that dies without Stop leaves its lease for 12 hours. Cause read in the code, not proven: the saved self position keeps its old `video` field.
- ✅ verified 2026-12-01: the read login of a personal lease is the only login that reads (no login, a wrong password and the publish login all get nothing), and an infra-TAK camera still plays in CloudTAK after the `video/lease` change.
- Our code: `CLOUDTAK_MAX_VERSION` (`app.py`) keeps Deploy and the Update button on 14.5.2. A box that already runs 14.6.0 is not moved back (it holds migration 0234): the console shows no update, and Update and Deploy end with "newer than the version we test". Raise the ceiling only after upstream fixes the Stop bug and the Go Live port is decided.
- Not verified: a phone on the Android or iOS CloudTAK app (only Chrome was used).

## TAK Server 5.8 two-server database move: what TAK's scripts do to PostgreSQL's config (ops #1645, infra-TAK #886)

**Source (official):** the 5.8 `takserver-database` package itself: `/opt/tak/db-utils/upgrade-db.sh` and `/opt/tak/db-utils/takserver-setup-db.sh` (TAK Server 5.8 Configuration Guide, database upgrade). https://www.postgresql.org/docs/current/app-pgupgrade.html

- On Debian `upgrade-db.sh` runs `pg_upgradecluster -m upgrade 15 main`. That alone KEEPS non-default settings, including infra-TAK's `# infra-TAK-dbtls` lines. Then `takserver-setup-db.sh` moves the new cluster's `postgresql.conf` and `pg_hba.conf` aside (`*.backup-<time>`), copies TAK's own two files over them, and sets both to `postgres:postgres` mode 0600. That is what removes the TLS lines and puts TAK's `host all martiuser 0.0.0.0/0 md5` rule back. ✅ verified 2026-12-01 on an Azure Ubuntu 22.04 box (PostgreSQL 15.x to 18.7, TAK 5.8-RELEASE105 package files).
- The old cluster's files (`/etc/postgresql/15/main/postgresql.conf`, data directory 0700) stay readable by `postgres` and root only. A console that reaches Server One as a sudo user (not root) must read them with `sudo`; a plain `grep -l ... 2>/dev/null` prints nothing and looks like "no TLS to carry". ✅ verified 2026-12-01 (same box, user with `NOPASSWD: ALL`).
- `psql "sslmode=require"` against the new cluster before the TLS lines return answers `server does not support SSL, but SSL was required`, which is what TAK logs. ✅ verified 2026-12-01.
- ✅ verified 2026-12-02 on a fresh-install two-VM pair (AWS Ubuntu 22.04, TAK 5.7-RELEASE43 core and database; Server One's SSH user a non-root user with `NOPASSWD: ALL`): the console's Update TAK Server with the 5.8-RELEASE105 core and database packages took the guided two-server migration; the new PostgreSQL 18 cluster ended with `ssl = on` and TAK Server held 4 TLS connections to it.
- Not tested: the RHEL layout (`/var/lib/pgsql/N/data`), which uses `pg_upgrade` directly and the same file modes.

## TAK Server 5.9: needs Java 25 (ops #1816)

**Source (official):** the TAK Server 5.9-RELEASE24 packages (`takserver-core_5.9-RELEASE24_all.deb`, `takserver-5.9-RELEASE24.noarch.rpm`, the hardened Docker zip) and `TAK_Server_Configuration_Guide_5.9.pdf` (pp. 7-11, 21-23), from tak.gov.
- The package depends on `openjdk-25-jdk` (deb) or `java-25-openjdk-devel` (rpm); 5.8 depended on Java 17. `SchemaManager.jar` is Java class version 69 (Java 25). No maintainer script sets `JAVA_HOME` or calls `alternatives`: the database script runs the first `java` on PATH, so the default `java` must be 25 before the package installs. The guide says the same (`java -version`, then `alternatives --config java`).
- ✅ verified Dec 5, 2026 on a fresh Rocky 9 box (fresh-install run fi-20261205-150715): with Java 17 as the default the schema step fails with `UnsupportedClassVersionError ... class file version 69.0, only recognizes up to 61.0`, and the installer still prints "Database updated".
- Read from the package, not yet run on a box: PostgreSQL stays 18 (db scripts identical to 5.8), schema goes V106 to V109, `makeCert.sh` makes 4096-bit RSA keys, `enable_admin.sh` and `start.sh` are gone from `/opt/tak`, CoreConfig `updateinterval` is documented in seconds (the 5.8 guide said milliseconds), the hardened Docker bundle moves to Temurin 25.
- What infra-TAK does about it: refuses 5.9 packages until the upgrade path is built (plan: `docs/TAK-SERVER-5.9-UPGRADE-PATH.md` in the private takwerx/infra-TAK-notes repo).

## MediaMTX 1.22.1: the WebRTC audio panic (ops #1743)

**Source (official):** the v1.22.1 release notes (https://github.com/bluenviron/mediamtx/releases/tag/v1.22.1) and `git compare v1.22.0...v1.22.1` (3 commits; the only code change is `internal/protocols/webrtc/inbound_track.go`, the audio RTP reorder buffer size 5 -> 4, a power of two; upstream #6607, #6329).

- ✅ verified 2026-12-03 on a fresh-install ubuntu-22.04 box and on aws-arm (aarch64): a throwaway MediaMTX with `webrtc: yes` and an aiortc Opus audio publisher (WHIP) over a lossy, reordering UDP link (`tc netem` on `lo`, UDP only: delay 20ms +-15ms, loss 5%, reorder 30%) PANICS on v1.22.0 (nil pointer in `rtpreceiver.(*Receiver).ProcessPacket2`, called from `webrtc.(*InboundTrack).start`, `inbound_track.go:425`; process exit code 2) in 3 of 3 runs on x86 and 1 of 1 on ARM64, and v1.22.1 stays up for the whole run in 3 of 3 x86 and 2 of 2 ARM64 runs. Recipe: `work/ops/infra-TAK-1743-scripts/lossy.sh` and `whip_audio.py` (ops workspace).
- ✅ verified 2026-12-03: infra-TAK's MediaMTX config (both deploy templates in `app.py`), the TVR image's `mediaMTX.yml` and the standalone mediamtx-installer Ubuntu script all ship `webrtc: no`. A stock box does not listen on the WebRTC port, so the crash is reachable only on a box where the operator turned WebRTC on.
- ✅ verified 2026-12-03 (fresh-install ubuntu-22.04 and rocky-9 with SELinux Enforcing, real upstream binaries, infra-TAK config, stream running): the editor's Upgrade installs v1.22.1 and Rollback restores the earlier binary from v1.22.0 (both platforms), v1.21.4 and v1.19.3 (Ubuntu); the config file is byte-identical after each; recordings made before an Upgrade stay and recording goes on after it.
- ✅ verified 2026-12-03: a TVR box built on v1.22.0 shows `security_update` once the console is on the commit that pins v1.22.1, and the console's TVR Update rebuilds the image on v1.22.1 and clears the flag.

## MediaMTX 1.22.0: what a customer's config and our readers meet (ops #1643)

**Source (official):** the v1.22.0 release notes (https://github.com/bluenviron/mediamtx/releases/tag/v1.22.0) and the source at the v1.21.4 and v1.22.0 tags (`internal/conf/conf.go`, `internal/conf/path.go`, `internal/core/path.go`, `api/openapi.yaml`).

- ✅ verified 2026-12-01 on fresh-install ubuntu-22.04, rocky-9 (SELinux Enforcing) and ubuntu-22.04-arm64 (editor v2.1.22, infra-TAK config): the editor's Upgrade button installs upstream's newest release, not our pin (`upgrade_mediamtx` reads `releases/latest`). A box on 1.21.4, 1.21.1, 1.20.0 or 1.19.3 went to 1.22.0 with a stream running; RTSP, HLS and SRT viewers got frames and the config file was byte for byte unchanged. Our pin (`MEDIAMTX_VETTED_RELEASE`) only decides what a FRESH install and the TVR image get.
- ✅ verified 2026-12-01: `apiAllowOrigins`, `metricsAllowOrigins` and `pprofAllowOrigins` are deprecated but still read; 1.22.0 logs a warning only when the list is NOT empty (`conf.go`: `len(*conf.APIAllowOrigins) != 0`). Our `apiAllowOrigins: []` is silent. `hlsAllowOrigins` and `webrtcAllowOrigins` are not deprecated.
- ✅ verified 2026-12-01: `readers` in `/v3/paths/list` and `/v3/paths/get` is deprecated in the OpenAPI file but still returned in 1.22.0, next to the new `readerCount`. The MediaMTX web editor (viewer counts) and TAK Video Restreamer (`app/api/streams.py`) read `readers`; both still work. They must move to `readerCount` (or `/v3/paths/readers/list`) before upstream removes the field. The Authentik overlay (`mediamtx_ldap_overlay.py`) reads only `items`, `name`, `ready`, `available`.
- ✅ verified 2026-12-01 (23 config variants, each started in its own network namespace with both binaries): 1.22.0 REJECTS three configs that 1.21.4 accepted: a `sourceRedirect` with `user:password@`, a `sourceRedirect` with an UPPERCASE scheme, and a `fallback` with `user:password@`. Everything else tried behaved the same (our generated configs, `apiAllowOrigin` (singular), `["*"]` origins, recordPath variants, an empty `srtReadPassphrase`). Neither the console nor the editor writes a redirect or a fallback, so only a hand edit is affected.
- ✅ verified 2026-12-01: when 1.22.0 rejects the config, the editor's Upgrade rolls back by itself ("did not stay running ... Rolled back to v1.21.4, which is running again"), the config file is as it was, and the old version runs.
- The `recordPath without '%z'` warning also appears in 1.21.4 (same lines in `internal/conf/path.go`); the editor's recordPath has no `%z`. It is a log line, not an error.
- On a box with Guard Dog's boot sequencer, MediaMTX is stopped about 35 seconds after boot on purpose (`tak-boot-sequencer.sh`) and is back about 5 minutes later; a check right after a reboot sees it inactive.

## CloudTAK: documentation site

**Source (official):** https://docs.cloudtak.io/ ("Get started with CloudTAK | CloudTAK Documentation"). The same site holds the integrations (ETL) pages at https://docs.cloudtak.io/integrations/, which the CloudTAK page already links.

- infra-TAK links the docs home page from the header of the CloudTAK page (`templates/cloudtak.html`, `id="ct-docs-link"`), opening in a new tab.
- ✅ verified 2026-11-20 from the Studio: both URLs return HTTP 200 with the titles above. Not checked: whether every page of the site stays at the same path in later CloudTAK releases.

## CloudTAK database (PostGIS image): never start an older PostgreSQL on newer data

**Source (official):** https://github.com/docker-library/postgres (PostgreSQL 18 images moved the data directory to `/var/lib/postgresql/18/docker` and the image volume to `/var/lib/postgresql`; 17 and older use `/var/lib/postgresql/data`; the image sets `PG_MAJOR` in its environment). https://www.postgresql.org/docs/current/app-pg-upgrade.html (a server cannot start on a data directory from a newer major).

- CloudTAK's own compose pins `postgis/postgis:17-3.4-alpine` with no named volume (an anonymous volume). ✅ verified 2026-11-27 for CloudTAK v14.4.0 (GitHub contents API).
- `docker cp CONTAINER:/var/lib/postgresql/data/PG_VERSION -` (or `.../18/docker/PG_VERSION`) reads the data's major from a running, stopped or restarting container; it needs no running server. ✅ verified 2026-11-27 on a Studio colima VM with real `postgres:17-alpine` and `postgres:18-alpine` containers, including a `postgres:17-alpine` container restarting on PostgreSQL 18 data.
- So infra-TAK's postgis pin (`POSTGIS_IMAGE`) is forced only when the data is on the pin's major or older, or cannot be read; newer data keeps the image the container already runs, else no image line (ops #1335).

## PostgreSQL: restoring a TAK `cot` dump (PostGIS needs a superuser) (ops #1664)

**Source (official):** https://www.postgresql.org/docs/current/sql-createextension.html (an extension that is not marked trusted can only be created by a superuser). https://www.postgresql.org/docs/current/app-pgrestore.html (`--no-owner`, `--role`, `--single-transaction`; pg_restore can only set each object's owner when it connects as a superuser). https://www.postgresql.org/docs/current/app-pgdump.html (restore into a database made from `template0`).

- TAK Server's `cot` holds PostGIS, and `cot_router` (each stored position) and other tables need it. A dump of `cot` starts with `CREATE EXTENSION IF NOT EXISTS postgis`.
- `pg_restore --no-owner --role=martiuser` (martiuser is not a superuser) is refused at `CREATE EXTENSION postgis` (`permission denied to create extension`), and every table that needs PostGIS fails with it. Without `--single-transaction` pg_restore goes on, so a check that only logs in afterwards sees a working database. ✅ verified 2026-12-02 on a split pair, Ubuntu 22.04, TAK 5.8 RELEASE105, PostgreSQL 18, PostGIS 3.7.0: 66 tables before, 61 after, no `cot_router`.
- `pg_restore --no-privileges --single-transaction` run as `postgres` (owners kept from the dump) into a `cot` made `OWNER martiuser TEMPLATE template0` brings back all 66 tables, PostGIS and every row, with `cot_router` owned by martiuser. With the PostGIS package missing on the target it fails at once (`extension "postgis" is not available`), exits 1 and leaves no tables. ✅ verified 2026-12-02 on the same pair, and through the console's full move to a third Ubuntu 22.04 VM.

## ETL shim state file (`/data/stacks.json`)

- Our own file, not an outside contract. It holds `"__format": 1` (a key no CloudFormation stack name can have; `CreateStack` names start with a letter). The shim refuses to serve on a higher or unreadable format, keeps entries it cannot run instead of dropping them, and copies the file aside (`.bak-pre-format`, `.bak-<time>` at most 5, `.corrupt-<time>`). Shims before this change drop an entry they cannot run and rewrite the file without it (ops #1335).
- ✅ verified 2026-11-27: the previous shim code loads a file that holds `__format` and drops only that key, keeping every layer.

## Authentik Google source: sign-in for deputies with the agency Google account (ops #1640)

What the Connect card on the Authentik page relies on. Read from the Authentik 2026.8.7 source (`authentik/core/sources/matcher.py`, `flow_manager.py`, `flows/planner.py`) and run on test6 (Hardened, three agencies) with a real Google Workspace account on Dec 1, 2026.

- ✅ verified Dec 1, 2026 on test6: a Google source with `user_matching_mode = email_link` and NO enrollment flow links a Google account to the existing Authentik user whose email matches, keeps its username and groups, and makes no second user. Any other Google account is refused ("Source is not configured for enrollment"). The default mode (`identifier`) makes a NEW user at every sign-in.
- ✅ The email match is exact and case-sensitive (`email__exact`). `Jane@x.gov` on the user and `jane@x.gov` from Google is refused. The matcher takes the first user when two users share an email, with no count check: the gate refuses that case.
- ✅ A policy bound to the source's own authentication flow sees `request.user` (the matched user) and `request.context['oauth_userinfo']` (keys `email`, `family_name`, `given_name`, `hd`, `id`, `name`, `picture`, `verified_email`). The flag is `verified_email`, not `email_verified`. `hd` is the Workspace domain. The flow runs on EVERY sign-in of a linked user, so the gate re-checks every time. A policy that raises refuses the sign-in (binding `failure_result` False).
- ✅ `User.ak_groups` is deprecated on 2026.8.7 in favour of `User.groups`. The gate reads both and refuses when neither can be read.
- ✅ The Hardened rule (an authenticator for every non-LDAP app) denies a Google-only user with no authenticator at the app. Binding `default-authentication-mfa-validation` before the login stage of the Google flow offers TOTP to a user with none, and asks for the code on later sign-ins.
- ✅ The consent screen of an app and the Google callback must be on the SAME host: `authentik_csrf` is host-only, `authentik_session` covers the base domain. Otherwise HTTP 500 "CSRF cookie not set". The redirect address given to the agency is built from the host Authentik serves (`<base>/source/oauth/callback/<source slug>/`). Google needs https and a name, not an IP.
- ✅ Disabling a user ends their browser session at once. The LDAP outpost (`bind_mode: cached`) keeps a good bind: TAK 8446 still answered 200 at 2 s, 30 s, 60 s and 120 s after the switch-off. The console flush (`_ak_flush_ldap_bind_cache`) now also runs after a switch-off.
- Authentik API: POST `sources/oauth/` with null URLs answers 400 (leave the URL keys out); PUT, not PATCH, on `policies/bindings` and `flows/bindings`; the source slug must equal the slug in the redirect address.
- Security advisory GHSA-jw8g-8f5p-9pwm (critical, Nov 25, 2026): on an older Authentik a policy that errors can let a flow stage be skipped. Fixed in 2026.8.7 and 2026.5.9. Connect refuses older versions.
- Not verified: Google 2-Step Verification applied to "Sign in with Google" in another app (Google's docs say nothing); Authentik cannot see it, so it is never counted as our second step. Authentik older than 2026.8.7. Two Google accounts on one user (upstream goauthentik#25331: a redirect, not a clear error).

## keytool: a password on stdin instead of `-storepass` (ops #1530)

Official: keytool takes `-storepass:env NAME` and `-storepass:file FILE` besides a plain value, and prompts when no password option is given (JDK 17 keytool documentation). A plain `-storepass VALUE` is readable by every local account in `ps`. What the prompt does on a pipe, ✅ verified Sun Dec 6, 2026 with the JDK 17 keytool on the Studio (`work/ops/1530-notes/kt-stdin/probe.sh`; to be seen again on a TAK Server box):
- With no console (a pipe), keytool reads each prompt's answer as one line of stdin. Quotes, spaces, `$`, `|` and backticks in the line are taken as they are.
- An existing store: one line. A NEW store: the same line twice ("Re-enter new password"). `-importkeystore`: the destination first (twice when it is new), then the source. Extra lines are never read.
- A short input for a NEW store does not fail: keytool prints "Too many failures - try later", makes no file, and exits 0. Check that the file exists afterwards.
- A wrong password for an existing store exits 1. An EMPTY stdin for `-list` lists the store with no integrity check and exits 0.
- A password under 6 characters is refused for a new store either way.
- The prompts go to stderr, so `keytool -list` output on stdout parses as before.
- `docker exec` and `docker run` pass stdin only with `-i`. `runuser` and `sudo` pass it as is. `-storepass:file /dev/stdin` was not used: after `runuser` drops to `tak`, re-opening a pipe through /dev/stdin can be refused (assumed, not tested).

## Customer states: what Update does to a box that is not "the last release, built by us"

Written for the stack audit (ops #1311, after the 10.4.8 redis crash loop, infra-TAK #759). The rule (maintainer rule, Thu Nov 26, 2026): before a change ships, list the customer states it can meet and prove each on a box that really has that state, with data written by the NEWEST upstream version. This table is the list. The T&E and the update-path matrix (ops #1309, ops #1308) copy rows from it.

**Rule for every Update, heal and startup step.** A step that finds data it cannot read, or a version newer than ours, stops and says in plain words what to do. It never half-breaks the box. A floating tag (`latest`, `alpine`, a bare major) is judged by the version Docker really ran, never by the tag text (model: `_authentik_redis_target_image`, PR 762).

**Proof status, Thu Nov 26, 2026, 8:40 PM PT: read only, except the cells that name a box.** Every cell below comes from reading the code (app.py at dev `26d8328`, 10.4.9-alpha) and from the unit tests named, except the cells that name a fresh-install box (Authentik core local, TAK Server Docker Update, WebODM): those were run on a real box, with the data written by the newest version that exists (Authentik 2026.11.0-rc2, WebODM 3.3.1 on PostgreSQL 9.5, TAK Server 5.8-105). Box proof follows, one state per run, on cheap boxes first (test12, nuc, aws-arm) and throwaway cloud boxes when a state needs a fresh install. Cells with "read only" are the list of what is still unproven. Use `fix #N` for "the code breaks this state, bug open", `safe` for "the code handles it, with the evidence in the row note", `unclear` for "the code does not settle it, a box test must", `n/a` for a state that cannot occur.

States (columns): **Old** = box several releases or a whole family behind. **1 behind** = one release behind. **Floating** = floating tag from before the pins. **Newer** = box runs a newer version or format than our pin. **Interrupted** = update cut off half-way (console restart, pull cut off, disk full). **Old plugins** = CloudTAK Marketplace plugins older than the newest (CloudTAK rows only).

| Service (saved data) | Old | 1 behind | Floating | Newer | Interrupted | Old plugins |
|---|---|---|---|---|---|---|
| Authentik core, local (Postgres, secret key) | safe, box: fresh-install ubuntu-22.04, rocky-9, arm64, 2026.2.x to 2026.8.7 in two presses, 2026-11-26 (above); 2025.x unclear | safe | family tag `2026.8` on the same build: safe, box fi-20261127-031943 (data written by 2026.8.7), 2026-11-26. Floating label on a NEWER build: fix ops #1331, box fi-20261127-031943 (data written by 2026.11.0-rc2): no refusal, Update pulls the vetted tag, server will not start, rollback recovers in about 3 minutes | explicit newer tag: safe (409 "Refusing to downgrade"), box fi-20261127-031943 (rc2 data), 2026-11-26. Floating label and stopped stack: fix ops #1331 (remote: ops #1322) | stopped stack with a newer pin in `.env`: fix ops #1331, box fi-20261127-031943 (rc2 data): no refusal, pin overwritten, rollback refused for a pre-release tag, box left down until the pin is put back by hand | n/a |
| Authentik redis (RDB file) | safe | safe | fix PR 762 | fix PR 762 | unclear (rollback restore when the tag text did not change; check PR 762) | n/a |
| Authentik Postgres 16 (database) | safe | safe | safe (minor only) | safe (never lowers) | safe (failed pull changes nothing) | n/a |
| Authentik pgbouncer (none) | safe | safe | safe | safe | safe (pull first, rollback) | n/a |
| Authentik `.env` (secrets) | safe | safe | n/a | n/a | fix ops #1332 (disk full leaves it truncated) | n/a |
| Authentik LDAP outpost, blueprints, app policies (none, API objects) | safe | safe | safe | safe | safe | n/a |
| TAK Portal (Postgres, settings.json) | safe | safe | fix ops #1333 (box on `main`) | fix ops #1333 | fix ops #1333 | n/a |
| CloudTAK app update (CloudTAK Postgres) | safe (hop rule MinIO to Garage; tests) | safe | safe (judged by the running container) | safe (guard ~62758) | fix ops #1325 | safe (stops and tells; tests) |
| CloudTAK object store, MinIO to Garage (files) | fix ops #1334 | fix ops #1334 | unclear (Garage image is upstream's, not pinned) | safe (`copy --update`, never overwrites newer) | fix ops #1334 | n/a |
| CloudTAK PostGIS pin (CloudTAK Postgres) | safe (extension upgrade is check-first) | safe | safe (minor floats, major 17) | fix ops #1335 | unclear (remote `up -d` 120 s limit) | n/a |
| CloudTAK media-infra (none) | safe | safe | safe | safe (pin replaces newer, no data) | safe | n/a |
| CloudTAK ETL Runner (`stacks.json`) | safe | safe | safe (digest and SHA pins) | fix ops #1335 | safe (visible, plain words) | n/a |
| CloudTAK Deploy button (whole tree) | fix ops #1334 | fix ops #1334 | n/a | fix ops #1334 | fix ops #1334 | n/a |
| TAK Server native .deb, Ubuntu (database, CoreConfig, certs) | safe (5.7 to 5.8 migration, verified backup) | safe | n/a (packages pinned) | partly safe (cross-minor refused; same-minor downgrade unclear, ops #1337) | unclear (half-configured heal, ops #1337) | n/a |
| TAK Server RHEL and two-server (database on Server One) | fix ops #1336 | fix ops #1336 | n/a | fix ops #1336 | fix ops #1336 | n/a |
| TAK Server Docker, Update button (database volume, certs, snapshots) | fix ops #1326 (read only) | fix ops #1326 (read only) | n/a | fix ops #1326, box fi-20261127-041640 (ARM, 5.8-105 data), 2026-11-26: an older zip (104) is accepted with no version check | fix ops #1326, same box: a failed build leaves TAK down, old folder deleted, snapshots and `setenv.sh` lost, and pressing Update again cannot retry (routes to the 5.8 migration, which stops) | n/a |
| TAK Server Docker database image refresh (database) | unclear (5.7 refresh then Update goes back to the bundle image) | safe | n/a | safe (major compared) | unclear | n/a |
| TAK Server rollback (certs, database) | fix ops #1337 | fix ops #1337 | n/a | fix ops #1337 | fix ops #1337 | n/a |
| TAK Server Java pin, Temurin 17 (none) | safe | safe | safe | safe (edits only an older tag) | safe | n/a |
| TAK Server database package pins, PGDG gis (none) | safe | safe | safe (priority 600, never downgrades) | safe | safe | n/a |
| Remote DB restart, Guard Dog watcher (database) | fix ops #1338 | fix ops #1338 | n/a | fix ops #1338 | n/a | n/a |
| Federation Hub (CA, keystores, Mongo) | fix ops #1339 | fix ops #1339 | n/a | safe (apt refuses downgrade) | safe (idempotent) except the CA case, fix ops #1339 | n/a |
| NetBird server and dashboard (`store.db`, `idp.db`) | safe forward (0.80 to 0.82 had T&E evidence); no backup, fix ops #1327 | safe forward | fix ops #1327 | fix ops #1307, ops #1327 | fix ops #1327 | n/a |
| CoTURN (none) | safe | safe | safe (pinned) | safe | safe (old file restored on failure) | n/a |
| MediaMTX binary (editor owns it) | safe (console never moves it) | safe | safe | safe | safe | n/a |
| MediaMTX web editor, Patch button (users.json, share links) | safe | safe | safe | fix ops #1341 | fix ops #1341 | n/a |
| TVR (data/) | safe | safe | safe | unclear (ops #1341) | fix ops #1341 | n/a |
| WebODM (Postgres 9.5 to 18) | Reapply on a 3.3.1 box: data safe (upstream keeps `db/backup-9.5` and retries), fix ops #1328 for the missing room check; box fi-20261127-031943 (data written by 3.3.1), 2026-11-26; remote host read only | fix ops #1328 (read only) | fix ops #1307 (PR 763) | fix ops #1307 (PR 763), ops #1328 | Reapply with 110 MB free disk: fix ops #1328, same box: upgrade fails, WebODM down, console says "deployed successfully"; recovers by itself after the disk is freed, data intact | n/a |
| Node-RED image (saved configs) | safe (configs are unioned, never shrunk) | safe | fix ops #1307 (PR 763) | fix ops #1307 (PR 763) | safe | n/a |
| Node-RED saved configs (global context, `latest.json`) | safe | safe | safe | safe | safe (deploy aborts if no source has configs) | n/a |
| ATLAS (Postgres, signed identity) | safe | safe | safe (signed tags) | safe (refuses newer, test) | fix ops #1340 | n/a |
| Remote Assist (Postgres) | safe | safe | safe | safe (refuses newer) | safe (a re-run works) | n/a |
| Caddy (certs, ACME account) | safe | safe | safe | safe (never lowers) | safe (validates before reload) | n/a |
| Caddyfile regenerate (operator edits above the marker) | low, ops #1343 | low, ops #1343 | n/a | n/a | safe | n/a |
| Email Relay and Postfix (mail queue) | low, ops #1343 | safe | n/a | n/a | safe | n/a |
| Guard Dog scripts and state (`metrics.db`, takguard files) | safe (additive schema) | safe | n/a | low, ops #1343 (older console overwrites newer scripts) | safe | n/a |
| fail2ban and ufw (ban database) | safe | safe | n/a | n/a | fix ops #1342 | n/a |
| Console Update Now (code tree, venv) | fix ops #1329 (no version floor, libraries) | fix ops #1329 | n/a | fix ops #1329, ops #1330 | fix ops #1329 | n/a |
| Console Rollback and post-update (settings.json) | unclear (settings key shape changes) | safe | n/a | fix ops #1330 | fix ops #1330 | n/a |
| Full-stack backup and restore (`.config`, dumps) | low, ops #1343 | low, ops #1343 | n/a | low, ops #1343 | safe (verifies first) | n/a |
| Broker and non-root migration (root-owned code) | safe | safe | n/a | unclear (rollback across a security level) | safe (rollback in the script) | n/a |

**Not box-tested yet:** every cell with `fix`, `unclear` or `low` that does not name a box, and every `safe` cell except the Authentik core Old cell and the Authentik rows above. CloudTAK Update (ops #1325) is being box-tested by its own worker. The cells where the code alone cannot decide are the `unclear` ones: Authentik 2025.x family hop, redis rollback restore, CloudTAK object-store image drift, CloudTAK PostGIS major in 14.x, TAK Server half-configured heal, TAK Docker database refresh then Update on 5.7, NetBird 0.82 on a 0.83 store, TVR after a console rollback, broker rollback across a security level.

**Marketplace plugins.** CloudTAK Update runs `_cloudtak_shield_foreign_plugins`, `_cloudtak_api_plugin_preflight` and a 2-minute API watch; an old plugin that fails lint, type check or an API import stops the Update with the old build still running (tests: `test_cloudtak_marketplace_plugins_ops216.py`, `test_cloudtak_update_plugin_api_ops1262.py`, `test_marketplace_plugin_updates_ops1253.py`). A plugin that only fails in the browser at run time is seen by no check. A watch failure rolls back, and that rollback is the ops #1325 case.

## Inventory: every place infra-TAK changes an existing box

Line numbers are `app.py` at dev `26d8328` unless a file is named. "Runs" is when: **boot** = every console start (`_startup_migrations` ~123701 and the other start-up threads), **post-update** = once after the version changed (`_post_update_auto_deploy` ~125899), **button** = a console button. `security/inventory.json` named in the audit request does not exist in the repo; this list is built from the code.

**Console itself.** `update_apply` ~12382 (button: fetch, `checkout --force`, restart), `update_check` ~12058, `set_update_channel` ~11890, `_fetch_latest_tag_name` ~12242, `_ensure_gunicorn_upgrade` ~1528, `_detached_console_restart` ~772, `console_rollback_api` ~13130, `_post_update_auto_deploy` ~125899, `_startup_migrations` ~123701 (about 100 converge steps, state based, no per-release order), `load_settings` ~2360 and `save_settings` ~2387, `_repo_ownership_selfheal` ~12270, `_startup_repo_ownership_heal` ~117227, `console_migrate_nonroot_api` ~13027, broker converge `_startup_broker_converge` ~128112, `_broker_converge_root_commit` ~128011, `_broker_converge_running_source` ~128047, `_startup_pin_console_service_home` ~116561, stack backup and restore ~103168 and ~103799, patch-now reader ~31862 to 32110.

**Authentik Google sign-in (ops #1640).** Only on an admin's Connect press: `_gsi_connect` makes a Google source, a sign-in flow, a gate policy and two flow bindings per agency and adds the source to the login page's identification stage; `_gsi_disconnect` removes them. State file `.config/google-signin.json` (no secrets). Update, rollback and redeploy leave all of it alone. The LDAP cache watch (`_ak_ldap_cache_changed_users`) also flushes after a user is switched off.

**Authentik.** Local Update `authentik_control` ~71836; remote Update ~71735; target `_get_authentik_target_release` ~46736 and `_ak_upgrade_hop` ~46782 (`AUTHENTIK_UPGRADE_STEPS` ~1758); version read `_get_authentik_version_info` ~46937; pin `_ak_env_pin_tag` ~46858; Deploy and Reconfigure `run_authentik_deploy` ~87187 (tag pin ~87796 to 87870); remote Deploy `_run_authentik_deploy_remote` ~73870; redis `_authentik_redis_image_target` ~74843, `_ensure_authentik_compose_patches` ~75103, `AUTHENTIK_REDIS_IMAGE` ~1905; Postgres `_postgres_compose_converge` ~31373; pgbouncer `_ensure_authentik_pgbouncer_image` ~80056 (`_AUTHENTIK_PGBOUNCER_IMAGE` ~78160); compose heal `_self_heal_authentik_compose` ~90773, `authentik_compose_heal` ~72314; `.env` writers through `_open_secret_w` ~1148 (about 22 sites, e.g. ~78105, ~86124); migration lock `_clear_stale_authentik_migration_lock` ~77500; converges `_startup_authentik_idle_load_converge` ~121480, `_authentik_docker_socket_converge` ~85892, `_startup_app_access_policy_converge` ~121792; LDAP heals `_tak_heal_ldap_sessions` ~80794, `_authentik_reconfigure_heal_tak_clients` ~81782.

**TAK Portal.** `_takportal_update_git` ~48458, `_takportal_run_update` ~50057, `_takportal_release_tag_strict` ~48322, Deploy `_takportal_checkout_existing` ~19898, settings `_takportal_merged_settings_json` ~48831, `_takportal_write_settings_json` ~48946, `_takportal_get_existing_settings` ~48212, guardrail `_takportal_admin_guardrail` ~85101, token heal `_heal_takportal_authentik_token` ~49030, SSH key heal `_heal_takportal_ssh_key` ~49562.

**CloudTAK.** `run_cloudtak_update` ~62679, deploy ~60495 (lookup fallback `CLOUDTAK_VETTED_RELEASE`), remote re-clone ~58454, rollback `_cloudtak_rollback_after_failed_up` ~62460 with `_cloudtak_snapshot_images` ~62383 and `_cloudtak_drop_rollback_pins` ~62427, Garage move `_cloudtak_migrate_minio_to_garage` ~58543, `_cloudtak_garage_converge` ~58629, remote `_cloudtak_remote_garage_sh` ~59460, PostGIS `POSTGIS_IMAGE` ~55790 and `_cloudtak_build_override_yml` ~55974, extensions `_cloudtak_postgis_extensions_upgrade` ~61904, media `MEDIA_INFRA_IMAGE` ~55767 and `_cloudtak_media_hls_heal` ~56485, heals `_cloudtak_upload_limit_heal` ~56659, `_cloudtak_etl_layer_heal` ~56937, `_cloudtak_print_converge` ~58380, `_cloudtak_tak_cert_heal` ~54373, `_cloudtak_heal_after_ca_change` ~54549, `_selfheal_cloudtak_corrupt_icons` ~128562, `_cloudtak_heal_dockerignore_at_start` ~58981, start-up recreate `_cloudtak_recreate_and_heal` ~120142, plugins `_run_cloudtak_plugin_action` ~55319, `_cloudtak_shield_foreign_plugins` ~59110, `_cloudtak_carry_plugins` ~59310, `_cloudtak_api_plugin_preflight` ~62227, ETL Runner `_etlrunner_net_migrate` ~57621, `_etlrunner_hooks_converge` ~57682, `_etlrunner_startup_converge` ~57720.

**TAK Server.** Native Update `run_takserver_upgrade` ~104491 and `takserver_update` ~101575, RHEL `run_takserver_upgrade_rhel` ~104605, container `run_takserver_upgrade_container` ~104717, two-server `run_takserver_upgrade_two_server` ~105321 (rhel ~105517), 5.8 migrations `run_takserver_58_migration` ~100967, `run_takserver_58_container_migration` ~100591, `run_takserver_58_two_server_migration` ~105097, downgrade guards `_tak_package_downgrade` ~101493, `_tak_cross_minor_downgrade_message` ~101516, rollback `_tak_rollback` ~102708, package pins `takserver_pin_packages` ~16390, `_pgdg_gis_pin_ensure` ~106763, Java `_patch_tak_hardened_java_pin` ~3737 (`_TEMURIN17_FIXED_TAG` ~3709), `_pin_takserver_jvm` ~115908, database image refresh `run_tak_db_refresh` ~31602, CoreConfig heals `_coreconfig_db_tls_converge` ~15027, `_heal_coreconfig_updateinterval_ms` ~89256, `_heal_coreconfig_ldap_connection_pool` ~89313, `_heal_takserver_coreconfig_step8` ~122767, `_startup_heal_coreconfig_owner` ~45863, half-configured heal `_selfheal_takserver_half_configured` ~122545, LE heals `_selfheal_takserver_le_cert` ~45904, `_startup_heal_le_renewal_script` ~122854, `_startup_heal_missing_le_keystore` ~122920, split-DB `_migrate_split_db_tls` ~15520, `_migrate_split_db_keepalives` ~15663, health agent `_deploy_health_agent_to_server_one` ~21345, Federation Hub update `fedhub_update_api` ~35039 and `_fedhub_run_remote_package_install` ~34521.

**NetBird, CoTURN, Remote Assist.** NetBird `_get_netbird_target_images` ~1919, `_heal_netbird_pinned_image` ~67887, `_netbird_sync_compose_image_tags` ~67638, `_heal_netbird_orphaned_store` ~67771, `_netbird_finalize_account_store` ~68010, `_heal_netbird_ca_trust` ~68424, Update `netbird_control_api` ~16939, deploy `_run_netbird_deploy` ~68461; CoTURN `COTURN_IMAGE` ~20431, `_coturn_converge_override_locked` ~20604, `_startup_converge_coturn` ~20661; Remote Assist `_remote_assist_checkout_release` ~19231, `_run_remote_assist_update` ~20287 (`REMOTE_ASSIST_SHA` ~1850).

**MediaMTX, TVR, WebODM, Node-RED, ATLAS.** MediaMTX `mediamtx_recovery` ~51218, `mediamtx_deploy_api` ~51137, overlay `_startup_converge_mediamtx_overlay` ~118468, converges `_startup_converge_mediamtx_*` ~117979 to 119718, `MEDIAMTX_EDITOR_SHA` ~1935; TVR `modules/tvr.py` `_run_update` ~654, `checkout_pin` ~325; WebODM `WEBODM_IMAGES` ~63863, `_webodm_pin_images` ~63877, `_run_webodm_update` ~64865, `_run_webodm_deploy` ~64464, remote ~64255; Node-RED `NODERED_IMAGE` ~69573, `_auto_nodered` ~126480, `_auto_nodered_flows` ~127029, `_auto_nodered_settings` ~126901, `nodered/deploy.sh`; ATLAS `modules/atlas.py` `_run_update` ~5828, `deploy` ~3994, `refresh_database` ~6177, `_atlas_signed_identity_converge` ~68750.

**Caddy, fail2ban, firewall, mail, Guard Dog.** Caddy `_caddy_lift_to_secure_floor` ~42505, `caddy_update` ~38197, `_caddy_apt_repo_heal` ~37901, `generate_caddyfile` ~44138 and the `_startup_caddy_*_converge` group ~42753 to 43519; fail2ban `_f2b_selfheal_*` ~23868 to 25430, `_startup_f2b_ufw_lock_switch` ~128143; firewall `_ufw_ipv4_parity_heal` ~23719, remote firewall converges ~118319; Email Relay `modules/emailrelay.py` `deploy` ~379, `sync_root_alias` ~198; Guard Dog `_auto_update_guarddog` ~116283, `_gd_install_script` ~1024, scripts under `scripts/guarddog`.

**Not covered in this first pass:** the Cesium rehome (`_startup_rehome_cesium` ~117694, low), the Simulator panel, the ETL catalog publish tools, and remote-host code beyond what the rows above name. Each helper read its rows once; the rows marked "Verified" in the bug issues are the ones re-read by hand.
