#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# ops #1631: behaviour test of a TAK Portal marketplace-helper file. Run as root on a scratch Linux
# box (the CI runner or a test VM). It makes a throwaway user and /tmp/h1631-PID and removes both on exit
# (names carry the process id, so runs in parallel do not collide).
#   usage: helper_behaviour_ops1631.sh /path/to/helper-file
# Prints one PASS/FAIL line per check and exits with the number of FAILs.
set -u
SRC="$1"
W=/tmp/h1631-$$
U=h1631u$$
fails=0
ok()  { echo "PASS  $1"; }
bad() { echo "FAIL  $1"; fails=$((fails+1)); }
asu() { runuser -u "$U" -- env HOME="/home/$U" "$@"; }
cleanup() { rm -f /etc/sudoers.d/h1631-$$; userdel -r "$U" >/dev/null 2>&1; rm -rf "$W"; }
trap cleanup EXIT
cleanup
useradd -m -s /bin/bash "$U" || exit 99
UID_U="$(id -u "$U")"
mkdir -p "$W/m" && chmod 755 "$W" && chmod 777 "$W/m"
install -o root -g root -m 755 "$SRC" "$W/helper"
H="$W/helper"
echo "== helper: $("$H" version) sha256 $(sha256sum "$H" | cut -c1-12) git $(git --version | cut -d' ' -f3) =="
echo "$U ALL=(root) NOPASSWD: $H" > /etc/sudoers.d/h1631-$$
chmod 440 /etc/sudoers.d/h1631-$$
visudo -cf /etc/sudoers.d/h1631-$$ >/dev/null || { echo "sudoers bad"; exit 99; }

mk_ct() { # $1 = dir; user-owned CloudTAK-like checkout with one tracked core plugin folder
  local ct="$1"
  rm -rf "$ct"; mkdir -p "$ct"; chown "$U:$U" "$ct"
  asu bash -c "set -e; cd '$ct'; mkdir -p api app/src/plugins/core1 app/plugins api/web/plugins; echo '{}' > api/package.json; echo x > app/src/plugins/core1/a.ts; git init -q .; git config user.email a@b.c; git config user.name a; git add -A; git commit -q -m init"
}

# ---- T1: the hole. The portal user plants core.fsmonitor in its own checkout, then root runs rm-plugin.
cat > "$W/marker.sh" <<EOF
#!/bin/sh
id -u > $W/m/marker
exit 0
EOF
chmod 755 "$W/marker.sh"
mk_ct "$W/ct1"
mkdir -p "$W/ct1/app/src/plugins/livewx"; chown "$U:$U" "$W/ct1/app/src/plugins/livewx"
asu git -C "$W/ct1" config core.fsmonitor "$W/marker.sh"
rm -f "$W/m/marker"
asu sudo -n "$H" rm-plugin "$W/ct1" livewx >/dev/null 2>&1
if [ -f "$W/m/marker" ]; then m="$(cat "$W/m/marker")"; else m=none; fi
echo "T1 marker content: $m (0 = root ran the user's program; $UID_U = the user did; none = nothing ran)"
if [ "$m" = 0 ]; then bad "T1 user-planted core.fsmonitor ran as ROOT"; else ok "T1 user-planted core.fsmonitor did not run as root"; fi
# control: nothing planted, so no marker
mk_ct "$W/ct1c"; rm -f "$W/m/marker"
asu sudo -n "$H" rm-plugin "$W/ct1c" livewx >/dev/null 2>&1
[ -f "$W/m/marker" ] && bad "T1c control wrote a marker" || ok "T1c control (nothing planted): no marker"

# ---- T1r: residual, information only. Root-owned .git with one config file the user can write.
rm -rf "$W/ct1r"; mkdir -p "$W/ct1r/api" "$W/ct1r/app/src/plugins/livewx"; echo '{}' > "$W/ct1r/api/package.json"
( cd "$W/ct1r" && git init -q . && git config user.email a@b.c && git config user.name a && git add -A && git commit -q -m init )
chown "$U:$U" "$W/ct1r"
chown "$U:$U" "$W/ct1r/.git/config"
printf '[core]\n\tfsmonitor = %s\n' "$W/marker.sh" >> "$W/ct1r/.git/config"
rm -f "$W/m/marker"
"$H" rm-plugin "$W/ct1r" livewx >/dev/null 2>&1
if [ -f "$W/m/marker" ]; then m="$(cat "$W/m/marker")"; else m=none; fi
echo "T1r (information only; root-owned .git with a user-writable config) marker: $m"

# ---- T2: remove a plugin; keep CloudTAK's own tracked folder
mk_ct "$W/ct2"
for p in app/src/plugins api/web/plugins app/plugins; do mkdir -p "$W/ct2/$p/livewx"; echo d > "$W/ct2/$p/livewx/f"; done
chown -R "$U:$U" "$W/ct2"
out="$("$H" rm-plugin "$W/ct2" livewx 2>&1)"; rc=$?
n=$(ls -d "$W"/ct2/app/plugins/livewx "$W"/ct2/app/src/plugins/livewx "$W"/ct2/api/web/plugins/livewx 2>/dev/null | wc -l)
[ $rc = 0 ] && [ "$n" = 0 ] && ok "T2a rm-plugin removes an added plugin from every plugin folder" || bad "T2a rc=$rc left=$n: $(echo "$out" | head -3)"
out="$("$H" rm-plugin "$W/ct2" core1 2>&1)"; rc=$?
[ -d "$W/ct2/app/src/plugins/core1" ] && echo "$out" | grep -q "kept" && ok "T2b a git-tracked CloudTAK folder is kept" || bad "T2b core1 gone or no 'kept' (rc=$rc): $(echo "$out" | head -3)"
mv "$W/ct2/.git" "$W/ct2/.git.off"
echo "export const corePlugins = []" > "$W/ct2/app/src/plugins/index.ts"; mkdir -p "$W/ct2/app/src/plugins/core2"
out="$("$H" rm-plugin "$W/ct2" core2 2>&1)"; rc=$?
[ -d "$W/ct2/app/src/plugins/core2" ] && ok "T2c without git, corePlugins index keeps the folder" || bad "T2c core2 deleted: $out"

# ---- T3: links on the path are never followed
mk_ct "$W/ct3"; rm -rf "$W/ct3/app/plugins"
mkdir -p "$W/outside3"; echo keep > "$W/outside3/victim"; chown -R root:root "$W/outside3"
ln -s "$W/outside3" "$W/ct3/app/plugins"
out="$("$H" rm-plugin "$W/ct3" victim 2>&1)"; rc=$?
[ -f "$W/outside3/victim" ] && ok "T3a symlinked plugin folder: file outside survives (rc=$rc)" || bad "T3a root deleted a file outside the checkout through a linked folder"
mk_ct "$W/ct3b"; mkdir -p "$W/outside3b"; echo keep > "$W/outside3b/victim"
ln -s "$W/outside3b" "$W/ct3b/app/src/plugins/livewx"; chown -h "$U:$U" "$W/ct3b/app/src/plugins/livewx"
"$H" rm-plugin "$W/ct3b" livewx >/dev/null 2>&1
[ -f "$W/outside3b/victim" ] && [ ! -e "$W/ct3b/app/src/plugins/livewx" ] && ok "T3b a link named like the plugin: link removed, target untouched" || bad "T3b target touched or link left"

# ---- T4: reclaim hands folders back to the user, creates missing ones owned by the user, skips links
mk_ct "$W/ct4"; rm -rf "$W/ct4/api/web/plugins"
mkdir -p "$W/outside4"; chown root:root "$W/outside4"
ln -s "$W/outside4" "$W/ct4/api/web/plugins"
mkdir -p "$W/ct4/app/plugins/x"; chown -R root:root "$W/ct4/app/plugins"
out="$("$H" reclaim "$W/ct4" "$U" "$U" 2>&1)"; rc=$?
o1="$(stat -c %U "$W/ct4/app/plugins/x" 2>/dev/null)"; o2="$(stat -c %U "$W/ct4/api/test" 2>/dev/null)"; o3="$(stat -c %U "$W/outside4")"
[ $rc = 0 ] && [ "$o1" = "$U" ] && [ "$o2" = "$U" ] && ok "T4a reclaim: root-owned folder handed back, missing folder made user-owned" || bad "T4a rc=$rc app/plugins/x=$o1 api/test=$o2: $(echo "$out" | head -3)"
[ "$o3" = root ] && ok "T4b reclaim: linked folder target keeps its owner" || bad "T4b target of a link was chowned to $o3"

# ---- T5: install-plugin copies the staged tree; a link inside it stays a link; links on the path are refused
mk_ct "$W/ct5"
ST="$W/home/.cache/cloudtak-marketplace/pl1"
mkdir -p "$ST/sub" "$ST/.git" "$W/outside5"; echo a > "$ST/index.ts"; echo b > "$ST/sub/b.ts"; echo g > "$ST/.git/x"; ln -s "$W/outside5" "$ST/evil"
chown -R "$U:$U" "$W/home"
out="$("$H" install-plugin "$W/ct5" pl1 pl1 "$ST" 2>&1)"; rc=$?
T="$W/ct5/app/plugins/pl1"
[ $rc = 0 ] && [ -f "$T/index.ts" ] && [ -f "$T/sub/b.ts" ] && [ -L "$T/evil" ] && [ ! -e "$T/.git" ] && ok "T5a install-plugin: files copied, .git dropped, link kept as a link" || bad "T5a rc=$rc: $(echo "$out" | head -3)"
mk_ct "$W/ct5b"; rm -rf "$W/ct5b/app/plugins"; mkdir -p "$W/outside5b"; chown root:root "$W/outside5b"
ln -s "$W/outside5b" "$W/ct5b/app/plugins"
"$H" install-plugin "$W/ct5b" pl1 pl1 "$ST" >/dev/null 2>&1
if [ -n "$(ls -A "$W/outside5b")" ]; then bad "T5b root wrote the plugin into a folder outside the checkout through a link"; else ok "T5b install-plugin refused a linked plugin folder; nothing written outside"; fi

# ---- T6: arguments are still checked
"$H" rm-plugin "$W/ct2" '../x' >/dev/null 2>&1 && bad "T6a dotdot dest accepted" || ok "T6a dest with .. refused"
"$H" rm-plugin "relative/ct" livewx >/dev/null 2>&1 && bad "T6b relative checkout path accepted" || ok "T6b relative checkout path refused"

echo "== done: $fails failed =="
exit $fails
