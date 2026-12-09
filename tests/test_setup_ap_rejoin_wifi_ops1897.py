"""ops #1897: after the Setup AP hotspot stops, the saved wifi must come back.

Field evidence (nuc, Mon Dec 7, 2026): the box lost internet at 2:19 AM, the
watcher raised the hotspot at 2:20 AM (start_ap runs `nmcli device disconnect`
on the wifi card), the internet came back and the hotspot stopped at 4:13 AM.
The card then stayed "disconnected, reason: Device disconnected by user or
client" for 7 hours, with two saved autoconnect wifi profiles and no scan.

`tak-setup-ap.sh stop` (restore_client, NetworkManager branch) must therefore
bring a saved infrastructure wifi profile back up itself. These tests run the
real script with fake `nmcli`, `systemctl`, `ip` and friends on PATH and read
back what it asked NetworkManager to do. No NetworkManager is needed.
"""
import os
import stat
import subprocess
import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "guarddog" / "tak-setup-ap.sh"

# UUID,TYPE,AUTOCONNECT,AUTOCONNECT-PRIORITY,TIMESTAMP (nmcli -t connection show)
def _wifi_iface():
    """The card name the script will pick: a real /sys wireless card first, else the iw stub's."""
    net = Path("/sys/class/net")
    if net.is_dir():
        for n in sorted(os.listdir(net)):
            if (net / n / "wireless").is_dir():
                return n
    return "wlp1s0"


IFACE = _wifi_iface()

PROFILES = [
    # hotspot profile the engine writes: mode=ap, autoconnect off, used last
    "uuid-hotspot:802-11-wireless:no:0:1796645000",
    # an operator's own hotspot-style profile: autoconnect on but mode=ap
    "uuid-ownap:802-11-wireless:yes:0:1700000500",
    # two saved client networks
    "uuid-oxford:802-11-wireless:yes:0:1796000000",
    "uuid-ajn20:802-11-wireless:yes:5:1790000000",
    "uuid-eth:802-3-ethernet:yes:0:1796640000",
]
SSIDS = {"uuid-oxford": "OXFORD", "uuid-ajn20": "AJ N20", "uuid-hotspot": "hs", "uuid-ownap": "own"}
MODES = {"uuid-hotspot": "ap", "uuid-ownap": "ap", "uuid-oxford": "infrastructure", "uuid-ajn20": "infrastructure"}


def _stub(path: Path, body: str):
    path.write_text("#!/bin/bash\n" + textwrap.dedent(body))
    path.chmod(path.stat().st_mode | stat.S_IEXEC)


def _run_stop(tmp_path, *, in_range=("OXFORD", "AJ N20"), nm=True, up_fails=(), all_fail=False, has_iface=True):
    """Run `tak-setup-ap.sh stop` with fakes. Returns (rc, calls list, log text)."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    state = tmp_path / "state"
    state.mkdir()
    # A saved password skips the script's random-password generation (tr on /dev/urandom).
    (state / "setup-ap.conf").write_text("SETUP_AP_PASS=test-password-1897\n")
    logdir = tmp_path / "log"
    logdir.mkdir()
    calls = tmp_path / "calls.txt"
    calls.write_text("")

    # Copy of the script with the root-only paths moved under tmp_path.
    src = SCRIPT.read_text()
    src = src.replace("/var/lib/takguard", str(state)).replace("/var/log/takguard", str(logdir))
    src = src.replace("/tmp/takwerx-hostapd.conf", str(tmp_path / "hostapd.conf"))
    src = src.replace("/tmp/takwerx-dnsmasq-ap.conf", str(tmp_path / "dnsmasq.conf"))
    script = tmp_path / "tak-setup-ap.sh"
    script.write_text(src)

    profiles = "\\n".join(PROFILES)
    modes_case = "\n".join(f'        *{u}*) echo {m} ;;' for u, m in MODES.items())
    fail_list = " ".join(up_fails)
    ssid_case = "\n".join(f'        *{u}*) echo "{v}" ;;' for u, v in SSIDS.items())
    _stub(bindir / "nmcli", f"""
        echo "nmcli $*" >> {calls}
        case "$*" in
          *TIMESTAMP*"connection show"*) printf '{profiles}\\n' ;;
          *"-g 802-11-wireless.mode connection show uuid"*)
            case "$*" in
{modes_case}
            esac ;;
          *"-t -e no -f SSID device wifi list"*) printf '%s\\n' {" ".join(repr(v) for v in in_range)} ;;
          *"-g 802-11-wireless.hidden connection show uuid"*) echo no ;;
          *"-g 802-11-wireless.ssid connection show uuid"*)
            case "$*" in
{ssid_case}
            esac ;;
          *"connection up uuid"*)
            [ "{1 if all_fail else 0}" = 1 ] && exit 4
            for f in {fail_list}; do case "$*" in *" $f "*) exit 4 ;; esac; done
            echo "Connection successfully activated"; exit 0 ;;
        esac
        exit 0
    """)
    # NM present and running (have_nm), or not (hostapd/netplan branch).
    _stub(bindir / "systemctl", f"""
        echo "systemctl $*" >> {calls}
        case "$*" in
          *"is-active --quiet NetworkManager"*) exit {0 if nm else 1} ;;
          *"is-active --quiet firewalld"*) exit 1 ;;
        esac
        exit 0
    """)
    if not nm:
        # no nmcli at all on a netplan box
        (bindir / "nmcli").unlink()
    _stub(bindir / "iw", f'[ "{1 if has_iface else 0}" = 1 ] && echo "Interface wlp1s0"; exit 0\n')
    for tool in ("ip", "pkill", "netplan", "firewall-cmd", "logger"):
        _stub(bindir / tool, f'echo "{tool} $*" >> {calls}; exit 0\n')
    # `iptables -D` runs in `while ...; do :; done` loops: a rule that is already gone
    # must answer non-zero or the loop never ends.
    _stub(bindir / "iptables", f'echo "iptables $*" >> {calls}; exit 1\n')

    env = {"PATH": f"{bindir}:/usr/bin:/bin", "HOME": str(tmp_path)}
    proc = subprocess.run(
        ["bash", str(script), "stop"], env=env, capture_output=True, text=True, timeout=30
    )
    log = (logdir / "setup-ap.log").read_text() if (logdir / "setup-ap.log").exists() else ""
    return proc.returncode, calls.read_text().splitlines(), log


@pytest.mark.skipif(not SCRIPT.exists(), reason="script missing")
class TestRejoinWifiAfterStop:
    def test_stop_rejoins_best_saved_wifi(self, tmp_path):
        rc, calls, log = _run_stop(tmp_path)
        assert rc == 0
        ups = [c for c in calls if "connection up uuid" in c]
        # highest priority first (ajn20 has priority 5), and the join targets the wifi card
        assert ups, f"stop never asked NetworkManager to bring a saved wifi up: {calls}"
        assert ups[0].startswith(f"nmcli -w 15 connection up uuid uuid-ajn20 ifname {IFACE}"), ups
        assert "rejoined" in log

    def test_autoconnect_is_allowed_again_and_card_rescanned(self, tmp_path):
        _, calls, _ = _run_stop(tmp_path)
        assert f"nmcli device set {IFACE} autoconnect yes" in calls
        assert f"nmcli device wifi rescan ifname {IFACE}" in calls
        # the rejoin comes after the hotspot went down
        down = next(i for i, c in enumerate(calls) if "connection down takwerx-hotspot" in c)
        up = next(i for i, c in enumerate(calls) if "connection up uuid" in c)
        assert down < up

    def test_never_brings_up_the_hotspot_or_a_non_client_profile(self, tmp_path):
        _, calls, _ = _run_stop(tmp_path, up_fails=("uuid-ajn20", "uuid-oxford"))
        ups = " ".join(c for c in calls if "connection up" in c)
        assert "uuid-hotspot" not in ups
        assert "uuid-ownap" not in ups  # mode=ap, even though autoconnect is on
        assert "uuid-eth" not in ups
        # and it never uses `device connect`, which can pick the hotspot (most recently used)
        assert not any(" device connect" in c for c in calls)

    def test_falls_through_to_next_profile_when_first_is_out_of_range(self, tmp_path):
        _, calls, log = _run_stop(tmp_path, up_fails=("uuid-ajn20",))
        ups = [c for c in calls if "connection up uuid" in c]
        assert [u.split()[6] for u in ups] == ["uuid-ajn20", "uuid-oxford"]
        assert "rejoined" in log

    def test_network_out_of_range_is_skipped_not_waited_for(self, tmp_path):
        _, calls, log = _run_stop(tmp_path, in_range=("OXFORD",))
        ups = [c.split()[6] for c in calls if "connection up uuid" in c]
        assert ups == ["uuid-oxford"], ups  # AJ N20 has priority but is not in the scan

    def test_nothing_in_range_still_stops_cleanly(self, tmp_path):
        rc, calls, log = _run_stop(tmp_path, all_fail=True)
        assert rc == 0  # a failed rejoin never fails the stop
        assert "stop: done" in log
        assert "no saved wifi rejoined" in log
        # autoconnect was left on so NetworkManager keeps trying
        assert f"nmcli device set {IFACE} autoconnect yes" in calls

    def test_no_wifi_card_does_nothing(self, tmp_path):
        if any(Path("/sys/class/net").glob("*/wireless")):
            pytest.skip("this machine has a real wifi card; the script would find it")
        rc, calls, log = _run_stop(tmp_path, has_iface=False)
        assert rc == 0
        assert not any("autoconnect" in c or "connection up" in c for c in calls)

    def test_hostapd_netplan_branch_is_untouched(self, tmp_path):
        rc, calls, log = _run_stop(tmp_path, nm=False)
        assert rc == 0
        assert not any(c.startswith("nmcli") for c in calls)
        assert any(c.startswith("netplan apply") for c in calls)
        assert "systemctl start wpa_supplicant.service" in calls
