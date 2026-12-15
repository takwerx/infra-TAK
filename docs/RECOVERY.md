# Recovery

Use this page when the console will not start, **Update Now** fails, or you cannot sign in.
Back to the [README](../README.md).

## Universal recovery (SSH)

Use this on the **VPS** when anything below is true:

- **Update Now** failed (including **`would clobber existing tag`**, merge/rebase errors, or a vague git error).
- The sidebar **VERSION** does not match the **Latest release** line at the top of the [README](../README.md) (e.g. stuck on **v0.2.4** while the README says **v0.4.5-alpha**).
- You are unsure whether **`git remote -v`** points at **`github.com/takwerx/infra-TAK`** (forks, typos, and old mirrors leave **`origin/main`** years behind — **`git fetch origin`** is not safe until **`origin` is fixed**).

This pulls **`main` from the official repo URL** (same as the **Quick Start** in [INSTALL.md](INSTALL.md#quick-start)), checks **`VERSION`**, restarts the service. Your **`.config/`** is not touched.

```bash
cd $(grep -oP 'WorkingDirectory=\K.*' /etc/systemd/system/takwerx-console.service)
git fetch https://github.com/takwerx/infra-TAK.git main
git checkout --force -B main FETCH_HEAD
grep '^VERSION' app.py
sudo systemctl restart takwerx-console
```

**Check:** The **`grep`** line should show **`VERSION = "…"`** matching the current **Latest release** at the top (without the **`v`**, e.g. **`0.6.2-alpha`**). If it still shows an old number, you are in the wrong directory (compare with **`grep WorkingDirectory /etc/systemd/system/takwerx-console.service`**) or the fetch failed (network).

**Fix `origin` once (recommended):** so future **`git fetch origin`** hits upstream:

```bash
git remote set-url origin https://github.com/takwerx/infra-TAK.git
```

**No `grep -oP`?** Run **`grep WorkingDirectory /etc/systemd/system/takwerx-console.service`**, **`cd`** to that path, then run the four lines starting with **`git fetch https://github.com/...`** (skip the **`cd`** line).

**Shallow / single-branch clone** (`fetch` errors): clone the full repository (not a single-branch or shallow clone) and re-run `start.sh` from that directory.

**After the console is up:** If **Guard Dog** is installed, open **Guard Dog** and click **↻ Update Guard Dog** once (see the **Guard Dog** note under **Quick Start** in [INSTALL.md](INSTALL.md#quick-start)).

**Why:** Older builds used **`git pull --rebase`** or bulk **`git fetch --tags`**, which break on many field installs. Current **Update Now** (v0.4.1+) is safer, but recovery over SSH must **not** trust a wrong **`origin`** — always use the **`https://github.com/takwerx/infra-TAK.git`** fetch above.

### If the privilege broker does not start after an update (non-root boxes)

On a non-root box, root runs the privilege broker from its own copy of the code, one folder per version in **`/usr/local/lib/infratak-broker/`**. The link **`current`** points at the copy in use, and the last 3 copies stay on disk. The console user cannot change these files, so the fix needs root over SSH.

Use this when console actions fail with "broker not answering" after an update, and **`systemctl status takwerx-broker`** shows the broker failing or restarting over and over. Go back to the previous copy:

```bash
sudo ls -lt /usr/local/lib/infratak-broker/
sudo ln -sfn /usr/local/lib/infratak-broker/<previous folder> /usr/local/lib/infratak-broker/current
sudo systemctl restart takwerx-broker
sudo systemctl status takwerx-broker --no-pager
```

**`ls -lt`** shows the newest folder first; **`current ->`** names the copy that fails. Use the folder just below it. Then open a GitHub issue with the output of **`sudo journalctl -u takwerx-broker -n 50 --no-pager`**. The next update that installs a fixed broker moves **`current`** again by itself.

## Go back after a failed Authentik move

Use this when the **Authentik** Update button failed while it moved Authentik to a new release family (for example 2026.8.7 to 2026.11.0), and Authentik does not start on its old version. The error text says so and names a dump. Updates inside one family (2026.8.6 to 2026.8.7) do not need this.

**Why the old version does not start.** The new version changes the Authentik database in a way the old version cannot read (`Major version skips are not allowed`). Putting the old image back does not undo that. The way back is the database dump the Update button took **before** the move. It is in `/var/lib/infratak-backups/authentik-family-move-<time>/authentik.pgdump`, with a small `premove.json` next to it that says which version wrote it.

**Which dump.** The first one for that move. If you pressed Update again after the failure, the button keeps the first dump and does not take a new one (a dump of the changed database is no way back). With more than one `authentik-family-move-*` folder, use the one the error text names, or the oldest one made on the day of the move.

**Do not restore over the changed database.** A plain `pg_restore --clean` removes only what is in the dump. The tables the new version made stay behind. The old version then starts, but the next Update fails with `relation "authentik_admin_systemsettings" already exists`, and the dump it took first is also no good. Drop the database and make it again from the dump:

```bash
R=/usr/local/lib/infratak-broker/current/scripts/authentik-restore-dump.sh
sudo bash $R --check /var/lib/infratak-backups/authentik-family-move-<time>/authentik.pgdump
sudo bash $R /var/lib/infratak-backups/authentik-family-move-<time>/authentik.pgdump
```

`/usr/local/lib/infratak-broker/current/` holds the copy of the script that root owns (see [Scripts you run as root](#scripts-you-run-as-root)). If the file is not there (an older install), use the copy in the folder the console runs from: `cd /opt/infratak`, then the same two lines with `R=scripts/authentik-restore-dump.sh`.

The first line only checks the dump and changes nothing. The second asks you to type `restore`, then:

1. stops Authentik (server, worker, LDAP outpost, pgbouncer). TAK sign-in through Authentik is down until step 6.
2. keeps a copy of the current database in `/var/lib/infratak-backups/authentik-before-restore-<time>/`, so you can undo this command.
3. restores the dump into a new database and checks it. If this fails, the live database is as it was and Authentik is started again.
4. drops the live database and renames the new one.
5. sets the Authentik tag back in `.env` and the compose file (the version in `premove.json`; use `--tag 2026.8.7` for a dump without that file, or `--keep-tag`).
6. starts Authentik and waits for the server to be healthy.

Before step 1 the command checks the Authentik folder and changes nothing if the check fails. If it says the compose file asks for host access, read the lines it prints, and run again with `--allow-compose` only if each line is meant to be there. If it says `.env` or the compose file is not a plain file, put a plain file there, or use `--keep-tag` and set the tag by hand.

Everything Authentik did after the dump was taken is lost (users made, tokens issued). After it, press **Update** again when you want to retry the move. The button takes a new dump first.

A **full-stack backup** restore of an Authentik dump now does the same: it restores into a new database and swaps it in, so it no longer leaves newer tables behind.

## Recovery / backdoor (when Authentik or Caddy is broken)

Git / version / **Update Now** issues: use **[Universal recovery (SSH)](#universal-recovery-ssh)** above, not this section.

If Authentik or Caddy is down and you can't reach **https://infratak.yourdomain.com**:

- **Backdoor:** Open **https://&lt;VPS_IP&gt;:5001** in your browser (use the server's real IP, not the domain). Log in with the **console password** you set when you ran `start.sh`. That path skips Caddy and Authentik, so you can get back into the console and fix things. **If you have applied Hardening (W1), this port is closed — see the next section.**

### If you have applied Hardening (Cyber Controls W1 — SSO + MFA)

**The direct-IP backdoor above is closed on purpose once W1 is applied.** That control's whole point is that the console must not be reachable from the internet with only a password — otherwise anyone could bypass SSO and MFA entirely. So on a hardened server, `https://<VPS_IP>:5001` will simply time out.

On those servers the recovery path is an **SSH tunnel**. From your own computer:

```bash
ssh -L 5001:localhost:5001 <user>@<VPS_IP>
```

Leave that session open, then browse to **https://localhost:5001** and log in with the **console password**. The tunnel reaches the console directly, so it works even when Caddy is completely down — and the password login is deliberately preserved for exactly this case.

> **This means SSH access is your only way back in on a hardened server.** If you lose both the console password and SSH access to the box, there is no remote recovery. Keep the console password in a password manager and make sure at least one SSH key still works.

### If your box is behind a relay (no public inbound)

Both paths above assume you can reach the box's own address. A **relayed** box — behind CGNAT, Starlink or cellular — doesn't have one, so use the **relay's** address instead of the box's.

**Backdoor:** open **https://&lt;RELAY_IP&gt;:5001**. The relay forwards that port to your box, so this is the same direct-IP backdoor described above, reached at the relay's address. Log in with the console password.

**On a hardened box (W1), that port is closed** — same as any other server, because W1 shuts it at the box's own firewall no matter which way the packet arrives. The tunnel version of the SSH recovery path is below. You don't need to open any ports for it: the relay is already an SSH server you can reach, and your box always sits at **`172.31.99.2`** at the other end of the tunnel. From your own computer:

```bash
ssh-add ~/Downloads/your-relay-key.key
ssh -J ubuntu@<RELAY_IP> -L 5001:localhost:5001 <user>@172.31.99.2
```

Leave that session open and browse to **https://localhost:5001**, exactly as above.

- `ubuntu` is the relay's login (Oracle's Ubuntu images use it). `172.31.99.2` is the same on every infra-TAK box — it's the box's address inside the tunnel, not something you set.
- **`ssh-add` matters:** `-i` applies only to the box at the far end, not to the hop through the relay, so a `-i`-only command fails with `Permission denied (publickey)` at the relay.
- If the relay refuses your key, check its permissions — a `.key` file left at `0644` is ignored with only a warning. `chmod 600` it.
- Works whether or not the box is hardened: the traffic arrives over the tunnel as if you were sitting next to the box, and nothing is exposed to the internet.
- **Relays built before v10.1.28 don't forward 5001.** The console re-runs the relay setup by itself on the next restart after the update, so this comes right on its own — no action needed. The SSH path above works either way.

Full relay documentation: [RELAY-SETUP.md](RELAY-SETUP.md).

Not sure whether a server is hardened? Check on the box:

```bash
sudo grep -o '"posture": *"[a-z]*"' /opt/infratak/.config/hardening.json 2>/dev/null || echo "not hardened"
```

The console password is stored as a **hash** in the install directory at `.config/auth.json` (e.g. `/opt/infratak/.config/auth.json`). You **cannot** recover the plaintext password from that file. If you forget it, run the reset script:

```bash
sudo bash /usr/local/lib/infratak-broker/current/reset-console-password.sh
```

That file is the copy of the script that root owns (see [Scripts you run as root](#scripts-you-run-as-root)). It reads the systemd unit to find the directory the console runs from. If the file is not there (an older install), run the copy **from the directory the console runs from** — a server can carry more than one clone, and only the one in the systemd unit counts (the script refuses to run from the wrong one):

```bash
systemctl cat takwerx-console | grep WorkingDirectory   # shows the live install dir
cd /opt/infratak   # ← use the directory the line above shows
sudo ./reset-console-password.sh
```

Enter a new password twice; the script updates `.config/auth.json` and restarts the console. Then log in with the new password — at **https://&lt;VPS_IP&gt;:5001**, or at **https://localhost:5001** through the SSH tunnel above if the server is hardened. Store the console password somewhere safe (e.g. password manager); it's your only way in when the domain or Authentik is broken.

---

## Scripts you run as root

Two scripts in this guide are run with `sudo`: the Authentik restore (`scripts/authentik-restore-dump.sh`) and the console password reset (`reset-console-password.sh`). Run the copies under **`/usr/local/lib/infratak-broker/current/`**:

```bash
sudo bash /usr/local/lib/infratak-broker/current/scripts/authentik-restore-dump.sh --check <dump>
sudo bash /usr/local/lib/infratak-broker/current/reset-console-password.sh
```

Root owns that folder. infra-TAK's root helper (the broker) fetches each release from GitHub itself, checks it, and unpacks these files there. The console's own folder (for example `/opt/infratak`) belongs to the console user on a console that does not run as root, so root should not run scripts from it. The copies in the console folder stay for older installs and for consoles that run as root.

If a file is missing under `/usr/local/lib/infratak-broker/current/` right after an update, wait a minute: the broker adds it at its next start (`sudo systemctl restart takwerx-broker` starts it now, and `sudo grep root-complete /var/log/takwerx-broker/audit.log | tail -n 3` says why if it cannot reach GitHub).
