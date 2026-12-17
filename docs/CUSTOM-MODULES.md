# Custom modules from a private GitHub repository

Marketplace → **Custom modules** installs a small service that lives in your own private
GitHub repository. It is a different thing from a registry module (see
[MODULE-DEVELOPMENT.md](MODULE-DEVELOPMENT.md)): a custom module is not part of infra-TAK's
code, and infra-TAK gives it as little as it needs.

## What a module gets (version 1)

| | |
|---|---|
| A user | `infratak-mod-<id>`: a system user with no login shell and no group but its own. It cannot read the console's files. |
| A folder | `/opt/infratak-mod-<id>/` (root's), with `src/` (the repository at the pinned commit, plus what `install.sh` builds there) and `data/` (kept across updates). Both are the module user's, mode 700. infra-TAK picks the folder; the module cannot. |
| An install step | `install.sh` runs **as the module user, never as root**, in a sandbox: no privileges to gain, the rest of the system read-only, an empty `/opt` with only its own folder in it, no `/home`, no Caddy, console or certificate folders. It brings its own files (a venv, binaries). **No system packages in version 1.** |
| One service | `infratak-mod-<id>.service`, written by infra-TAK from the manifest: the command, the user, the same sandbox, and `SocketBindAllow=` for its one port only. |
| One port | Above 1024, on `127.0.0.1`. After the service starts, infra-TAK checks what it listens on and stops it if it listens on anything but loopback. The firewall never opens the port. |
| One route | `https://<subdomain>.<your domain>`, through Caddy, behind a login. infra-TAK writes the Caddy block itself. |

The module never gives infra-TAK unit text, Caddy text or a script for root. It lists what it
needs in `infratak-module.json`; infra-TAK does every root step itself, as small jobs of the
privileged broker (op `custom_module`): `create_user`, `install`, `write_unit`, `service`,
`remove`.

## For the operator

1. On GitHub make a **fine-grained token**: Settings → Developer settings → Fine-grained tokens →
   *Only select repositories* → pick the repo → *Repository permissions* → **Contents: Read-only**.
2. In the console open **Marketplace**, scroll to **Custom modules**, enter the repository URL
   (`https://github.com/<owner>/<repo>`), a branch or tag if not the default branch, and the token.
   Press **Check repository**.
3. The page shows **the commit** that would be installed (full id, message, date) and everything
   it will set up: the user, the folder, the install command, the service command, the port and
   the web address. Nothing has been downloaded yet.
4. Enter the console admin password and press **Install this commit**. Exactly that commit is
   installed, even if the branch moves in the meantime.
5. When it is done the module's row shows its web address and a **login** (user `admin` and a
   generated password). Save the password: it is shown until you press **Hide**.
   **New login** makes another one.

**Check for update** asks GitHub where the branch is now and shows that commit beside the
installed one, with the same summary. **Update to this commit** installs it: the service stops,
the new code is unpacked, `install.sh` runs, the unit is rewritten and the service starts again.
If `install.sh` fails, the previous `src/` is put back and started. **Remove** stops the service
and deletes its unit, its route, its folder and its user. **Restart** restarts the service.

**The token.** It is used for the GitHub API and for the download, by the console only. It
reaches git through the environment (never a command line, never a file), and the module gets
`git archive` output: no `.git`, no remote URL, no credentials. It is kept for updates only if you
tick **Remember the token** (off by default), in `.config/custom_module_tokens.json` (mode 600).
**Forget token** deletes it.

The module's log is `/var/log/infratak-mod-<id>.log` (install and service output); the page
shows the end of it during a job.

## Not in version 1

- **System packages, root steps, Docker.** A module that needs them is not a version 1 module.
- **Authentik single sign-on in front of a module.** The login is Caddy's own (the same as the
  Node-RED editor on a box without Authentik).
- **Adopting a hand-made install.** A module is always a fresh install into its own folder.
  CrowdCAD for TAK, installed by hand into `/opt/crowdcad-tak`, is not managed from here and is
  not touched: its installer needs root steps (a TAK client certificate, Docker, a console hook)
  that version 1 does not allow.

## Files

| Path | What |
|---|---|
| `.config/custom_modules.json` (600) | What is installed: repo, branch, commit, and the checked manifest fields |
| `.config/custom_module_tokens.json` (600) | Tokens the operator chose to keep |
| `.config/custom_module_logins.json` (600) | Login per module (hash; the password only until hidden) |
| `.config/custom-modules/<id>/` (700) | The download during a job (deleted after) |
| `/opt/infratak-mod-<id>/` | The module's folder |
| `/etc/systemd/system/infratak-mod-<id>.service` | Its unit, written by infra-TAK |
| `/var/log/infratak-mod-<id>.log` | Its log |

For module authors: [INFRATAK-MODULE-AGENT-GUIDE.md](INFRATAK-MODULE-AGENT-GUIDE.md) (also on the
Marketplace page as a download).
