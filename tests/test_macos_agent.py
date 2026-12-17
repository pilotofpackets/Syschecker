"""macOS-Agent (JavaScript for Automation) und seine Anbindung: Auswertung der Befehlsausgaben (mit node getestet,
macOS-Befehle nachgebildet), Bericht an den Server, nur Client, Grundschutz, Lücken, Firewall, Jobs, Installation."""

import base64
import json
import os
import shutil
import subprocess

import pytest
from fastapi.testclient import TestClient

from conftest import enroll
from syschecker_server import firewall, signing

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AGENT = os.path.join(REPO, "agent", "syschecker-agent-macos.js")
NODE = shutil.which("node")
needs_node = pytest.mark.skipif(not NODE, reason="node nicht installiert")

IFCONFIG = """lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tether a4:83:e7:12:34:56
\tinet6 fe80::1c2b:3d4e:5f60:7182%en0 prefixlen 64 secured scopeid 0xb
\tinet 10.20.0.42 netmask 0xffffff00 broadcast 10.20.0.255
\tmedia: autoselect
\tstatus: active
awdl0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tether 3e:11:22:33:44:55
utun3: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1380
\tinet 10.99.0.5 --> 10.99.0.5 netmask 0xffffffff
"""
LSOF = "\n".join(["p88", "csshd", "f5", "tIPv4", "PTCP", "n*:22", "f6", "tIPv6", "PTCP", "n*:22",
                  "p412", "crapportd", "f7", "tIPv4", "PTCP", "n*:49152",
                  "p500", "cnode", "f20", "tIPv4", "PTCP", "n127.0.0.1:3000",
                  "p600", "cmDNSResponder", "f9", "tIPv4", "PUDP", "n*:5353",
                  "f10", "tIPv4", "PUDP", "n10.20.0.42:5353->224.0.0.251:5353",
                  "p700", "cZoom", "f30", "tIPv4", "PTCP", "n*:8801"])
PS = """   88 /usr/sbin/sshd
  412 /System/Library/CoreServices/rapportd.app/Contents/MacOS/rapportd
  500 /opt/homebrew/bin/node
  600 /usr/sbin/mDNSResponder
  700 /Applications/zoom.us.app/Contents/MacOS/zoom.us
"""
LISTAPPS = """ALF: total number of apps = 2

1 :  /Applications/zoom.us.app
 \t ( Allow incoming connections )

2 :  /opt/homebrew/bin/node
 \t ( Block incoming connections )
"""
SOFTWAREUPDATE = """Software Update Tool

Finding available software
Software Update found the following new or updated software:
* Label: macOS Sonoma 14.7.1-23H222
\tTitle: macOS Sonoma 14.7.1, Version: 14.7.1, Size: 1543210K, Recommended: YES, Action: restart,
* Label: Safari18.1SonomaAuto-18.1
\tTitle: Safari, Version: 18.1, Size: 157000K, Recommended: YES,
* Label: Command Line Tools for Xcode-16.1
\tTitle: Command Line Tools for Xcode, Version: 16.1, Size: 763000K, Recommended: NO,
"""
APPS = json.dumps({"SPApplicationsDataType": [
    {"_name": "Safari", "version": "17.6", "obtained_from": "apple", "path": "/Applications/Safari.app"},
    {"_name": "zoom.us", "version": "6.2.5", "obtained_from": "identified_developer"},
    {"_name": "zoom.us", "version": "6.2.5"},
    {"_name": "group.is.workflow", "obtained_from": "unknown",
     "path": "/Users/anna/Library/Group Containers/group.is.workflow.my.app/x.app"},
    {"_name": "Simulator", "obtained_from": "apple",
     "path": "/Applications/Xcode.app/Contents/Developer/Applications/Simulator.app"}]})
HARDWARE = json.dumps({"SPHardwareDataType": [{"machine_model": "Mac14,2", "machine_name": "MacBook Air",
                                               "chip_type": "Apple M2", "serial_number": "C02XYZ123",
                                               "platform_UUID": "1A2B3C4D-0000-1111-2222-333344445555"}]})
DSCL = """RecordName: _amavisd amavisd
UniqueID: 83
UserShell: /usr/bin/false
-
RecordName: anna
UniqueID: 501
UserShell: /bin/zsh
-
RecordName: it-admin
UniqueID: 502
UserShell: /bin/zsh
-
RecordName: nobody
UniqueID: -2
UserShell: /usr/bin/false"""
# Befehl (Teilstring) -> Ausgabe; erster Treffer gewinnt, fehlt er: Exit-Code 1
CMDS = [
    ("sw_vers -productVersion", "14.6.1"), ("sw_vers -buildVersion", "23G93"),
    ("sysctl -n kern.boottime", "{ sec = 1760000000, usec = 0 } Thu Oct  9 10:13:20 2025"),
    ("sysctl -n hw.memsize", "17179869184"), ("sysctl -n hw.ncpu", "8"),
    ("sysctl -n vm.swapusage", "total = 2048.00M  used = 1024.50M  free = 1023.50M  (encrypted)"),
    ("sysctl -n vm.loadavg", "{ 1.52 1.81 2.03 }"), ("sysctl -n machdep.cpu.brand_string", "Apple M2"),
    ("vm_stat", "Mach Virtual Memory Statistics: (page size of 16384 bytes)\nPages free: 10000.\n"
                "Pages inactive: 20000.\nPages speculative: 1000.\nPages purgeable: 500."),
    ("scutil --get LocalHostName", "MacBook-Anna"), ("/bin/hostname", "macbook-anna.firma.lan"),
    ("uname -r", "23.6.0"), ("uname -m", "arm64"),
    ("SPHardwareDataType", HARDWARE), ("SPApplicationsDataType", APPS),
    ("df -kP", "Filesystem 1024-blocks Used Available Capacity Mounted on\n"
               "/dev/disk3s1s1 482797652 10294580 290000000 4% /\n"
               "devfs 205 205 0 100% /dev\n"
               "/dev/disk3s6 482797652 2097152 290000000 1% /System/Volumes/VM\n"
               "/dev/disk3s5 482797652 180000000 290000000 39% /System/Volumes/Data\n"
               "/dev/disk5s1 976762584 500000000 476762584 52% /Volumes/Backup\n"
               "/dev/disk9s1 17000000 16500000 480000 97% /Library/Developer/CoreSimulator/Volumes/iOS_22A3351\n"
               "/dev/disk7s1 17000000 16500000 480000 97% /private/var/run/com.apple.security.cryptexd/mnt/iOS_24A434\n"
               "/dev/disk8s1 400000 400000 0 100% /Volumes/Firefox"),
    ("/sbin/mount", "/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)\n"
                    "/dev/disk3s5 on /System/Volumes/Data (apfs, local, journaled, nobrowse, protect)\n"
                    "/dev/disk5s1 on /Volumes/Backup (apfs, local, journaled)\n"
                    "/dev/disk7s1 on /private/var/run/com.apple.security.cryptexd/mnt/iOS_24A434 (apfs, local, "
                    "read-only, journaled, noowners)\n"
                    "/dev/disk8s1 on /Volumes/Firefox (hfs, local, nodev, nosuid, read-only, noowners, quarantine, "
                    "mounted by anna)"),
    ("ifconfig -a", IFCONFIG), ("ipconfig getpacket 'en0'", "op = BOOTREPLY\ndomain_name_server (ip_mult): {10.20.0.10, 10.20.0.11}\n"
                                  "router (ip_mult): {10.20.0.1}"),
    ("route -n get -inet6 default", ""), ("route -n get default", "   route to: default\n    gateway: 10.20.0.1\n  interface: en0"),
    ("ps -axo", PS), ("lsof", LSOF),
    ("--getglobalstate", "Firewall is enabled. (State = 1)"), ("--getblockall", "Firewall has block all state set to disabled."),
    ("--getallowsigned", "Automatically allow built-in signed software ENABLED.\nAutomatically allow downloaded signed software DISABLED."),
    ("--getstealthmode", "Firewall stealth mode is off"), ("--listapps", LISTAPPS),
    ("scutil --dns", "resolver #1\n  search domain[0] : firma.lan\n  nameserver[0] : 10.20.0.10\n  nameserver[1] : 10.20.0.11"),
    ("dscl . -readall", DSCL), ("dscl . -read /Groups/admin", "GroupMembership: root it-admin"),
    ("GuestEnabled", "0"), ("fdesetup status", "FileVault is On."), ("spctl --status", "assessments enabled"),
    ("csrutil status", "System Integrity Protection status: enabled."),
    ("profiles status", "Enrolled via DEP: No\nMDM enrollment: Yes (User Approved)"),
    ("com.openssh.sshd", ""), ("softwareupdate -l", SOFTWAREUPDATE),
    ("AutomaticCheckEnabled", "1"), ("AutomaticDownload", "1"), ("CriticalUpdateInstall", "1"),
    ("ConfigDataInstall", "1"), ("stat -f %Su /dev/console", "anna"), ("id -u", "501"),
    ("--setglobalstate on", "Firewall is enabled. (State = 1)"), ("defaults write", ""), ("launchctl asuser", ""),
]

HARNESS = r"""
const a = require(process.argv[2]);
const spec = JSON.parse(require('fs').readFileSync(process.argv[3], 'utf8'));
const files = {}, calls = [];
const sys = {
  sh(cmd) {
    calls.push(cmd);
    for (const [k, v] of spec.cmds) if (cmd.includes(k)) return { code: v === null ? 1 : 0, out: v || '' };
    if (/^(mv|rm|chmod|umask|mkdir|cp|printf|\/usr\/bin\/nohup|stat|ls)\b/.test(cmd) || cmd.startsWith('umask')) return { code: 0, out: '' };
    return { code: 1, out: '' };
  },
  read(p) { return files[p] || ''; }, readBase64() { return ''; },
  write(p, t) { files[p] = t; }, now() { return spec.now * 1000; }, sleep() {},
};
a.setSys(sys, { server_url: 'https://sc.lan', token: 't', machine_id: 'mac-1a2b', update_key_fp: 'abc' });
let out;
if (spec.job) {
  files['/tmp/job.json'] = JSON.stringify(spec.job);
  a.runJobFile('/tmp/job.json');
  out = { result: JSON.parse(files['/tmp/job.result.json']), calls: calls };
} else out = a.getReport();
process.stdout.write(JSON.stringify(out));
"""


def run_node(tmp_path, cmds=CMDS, job=None):
    (tmp_path / "h.js").write_text(HARNESS)
    (tmp_path / "spec.json").write_text(json.dumps({"cmds": [list(c) for c in cmds], "job": job, "now": 1760086400}))
    r = subprocess.run([NODE, str(tmp_path / "h.js"), AGENT, str(tmp_path / "spec.json")], capture_output=True,
                       text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


@needs_node
def test_report_from_macos_commands(tmp_path):
    rep = run_node(tmp_path)
    assert rep["os"] == {"id": "macos", "id_like": "", "version_id": "14.6.1", "version_codename": "Sonoma",
                         "pretty_name": "macOS Sonoma 14.6.1 (23G93)"}
    assert rep["hostname"] == "macbook-anna" and rep["fqdn"] == "macbook-anna.firma.lan"
    assert rep["uptime_seconds"] == 86400 and rep["arch"] == "arm64" and rep["package_manager"] == "macos"
    assert rep["hardware"]["uuid"] == "1a2b3c4d-0000-1111-2222-333344445555" and rep["hardware"]["memory_kb"] == 16777216
    assert rep["resources"]["load"] == [1.52, 1.81, 2.03]
    assert rep["resources"]["mem_available_kb"] == (10000 + 20000 + 1000 + 500) * 16
    assert [d["mount"] for d in rep["disks"]] == ["/", "/Volumes/Backup"]                    # Daten-Volume als /
    ifs = {i["name"]: i for i in rep["net"]["interfaces"]}
    assert set(ifs) == {"en0", "utun3"}                                                      # lo0/awdl0 weg
    assert ifs["en0"]["addresses"][1] == {"family": "inet", "address": "10.20.0.42", "prefix": 24, "scope": "global",
                                          "dynamic": True}
    assert rep["net"]["routes"] == [{"dst": "default", "gateway": "10.20.0.1", "dev": "en0", "family": "inet"}]
    # DNS-Server kommen per DHCP, die Suchdomäne ist fest eingetragen (nicht im DHCP-Paket)
    assert rep["net"]["dns"] == {"servers": ["10.20.0.10", "10.20.0.11"], "search": ["firma.lan"],
                                 "servers_source": "dhcp", "search_source": "static",
                                 "servers_dhcp": ["10.20.0.10", "10.20.0.11"], "servers_static": []}
    ports = {(p["proto"], p["port"]): p for p in rep["net"]["listening"]}
    assert set(ports) == {("tcp", 22), ("tcp6", 22), ("tcp", 49152), ("tcp", 3000), ("udp", 5353), ("tcp", 8801)}
    assert ports[("tcp", 8801)]["path"] == "/Applications/zoom.us.app/Contents/MacOS/zoom.us"
    assert ports[("tcp", 3000)]["loopback"] is True
    fw = rep["net"]["firewall"]
    assert fw["active"] and not fw["block_all"] and fw["allow_signed"] and not fw["allow_signed_downloaded"]
    assert fw["rules"] == [{"action": "allow", "direction": "in", "program": "/Applications/zoom.us.app", "scope": "app"},
                           {"action": "block", "direction": "in", "program": "/opt/homebrew/bin/node", "scope": "app"}]
    ups = {u["label"]: u for u in rep["updates"]}
    # komplettes macOS-Update: eigenes Systemupdate, kein Sicherheitsupdate
    assert not ups["macOS Sonoma 14.7.1-23H222"]["security"] and ups["macOS Sonoma 14.7.1-23H222"]["restart"]
    assert ups["Safari18.1SonomaAuto-18.1"]["name"] == "Safari 18.1" and ups["Safari18.1SonomaAuto-18.1"]["security"]
    assert not ups["Command Line Tools for Xcode-16.1"]["security"]
    assert rep["packages"] == [{"name": "Safari", "version": "17.6", "arch": "", "source": "apple",
                                "path": "/Applications/Safari.app"},
                               {"name": "zoom.us", "version": "6.2.5", "arch": "", "source": "identified_developer",
                                "path": ""}]
    assert [(u["name"], u["admin"]) for u in rep["users"]] == [("anna", False), ("it-admin", True)]
    mac = rep["macos"]
    assert mac["filevault"] and mac["gatekeeper"] and mac["sip"] and not mac["guest"] and mac["mdm"]
    assert mac["model_name"] == "MacBook Air" and mac["serial"] == "C02XYZ123" and mac["auto_login"] == ""
    au = rep["autoupdate"]
    assert au["enabled"] is False and "AutomaticallyInstallMacOSUpdates" in au["detail"]   # nicht gesetzt = aus


@needs_node
def test_parsers_edge_cases(tmp_path):
    script = r"""
const a = require(process.argv[1]);
const r = {
  old: a.parseSoftwareUpdate("Software Update found the following new or updated software:\n   * Security Update 2021-001-10.15.7\n\tSecurity Update 2021-001 (10.15.7), 1873214K [recommended] [restart]\n"),
  rsr: a.parseSoftwareUpdate("* Label: macOS Ventura 13.4.1 (a)-22F770820d\n\tTitle: Rapid Security Response, Version: 13.4.1 (a), Size: 85000K, Recommended: YES, Action: restart,\n* Label: Background Security Improvement-26.1.1\n\tTitle: macOS Background Security Improvement, Version: 26.1.1, Size: 9000K, Recommended: YES,\n").map(u => u.security),
  none: a.parseSoftwareUpdate("Software Update Tool\n\nFinding available software\nNo new software available.\n"),
  blockall: a.parseFirewall("Firewall is enabled. (State = 2)", "", "", "Firewall stealth mode is on", ""),
  off: a.parseFirewall("Firewall is disabled. (State = 0)", "", "", "", ""),
  ver: [a.compareVersion('0.1.0-mac', '0.2.0-mac'), a.compareVersion('1.0.0-mac', '1.0.0-mac')],
  q: a.q("it's"),
};
process.stdout.write(JSON.stringify(r));
"""
    r = subprocess.run([NODE, "-e", script, AGENT], capture_output=True, text=True, timeout=60)
    out = json.loads(r.stdout)
    assert out["old"] == [{"name": "Security Update 2021-001 10.15.7", "arch": "", "current_version": "",
                           "new_version": "10.15.7", "source": "Softwareupdate", "security": True,
                           "label": "Security Update 2021-001-10.15.7", "restart": True}]
    assert out["rsr"] == [True, True]          # Sicherheits-Antworten bleiben Sicherheitsupdates
    assert out["none"] == []
    assert out["blockall"]["block_all"] and out["blockall"]["stealth"] and out["blockall"]["active"]
    assert not out["off"]["active"]
    assert out["ver"] == [-1, 0] and out["q"] == "'it'\\''s'"


@needs_node
def test_signature_check_matches_server(app, client):
    """Der Agent prüft die Signatur des ausgelieferten Agents mit dem Server-Schlüssel – und lehnt Änderungen ab."""
    rel = signing.macos_release(app.state.settings)
    assert rel["version"] == "0.2.10-mac" and rel["sig"]
    code = client.get("/macos/syschecker-agent.js").content
    sig = client.get("/macos/syschecker-agent.js.sig").text.strip()
    assert signing.verify(base64.b64decode(rel["pubkey"]), code, base64.b64decode(sig))
    script = r"""
const a = require(process.argv[1]);
const [pub, sig, msg] = process.argv.slice(2).map(a.b64decode);
const bad = Uint8Array.from(msg); bad[100] ^= 1;
process.stdout.write(JSON.stringify([a.verifyEd25519(pub, msg, sig), a.verifyEd25519(pub, bad, sig)]));
"""
    r = subprocess.run([NODE, "-e", script, AGENT, rel["pubkey"], sig, base64.b64encode(code).decode()],
                       capture_output=True, text=True, timeout=60)
    assert json.loads(r.stdout) == [True, False], r.stderr
    assert client.get("/macos/agent-version").json() == {"version": "0.2.10-mac"}


@needs_node
def test_jobs_in_agent(tmp_path):
    out = run_node(tmp_path, job={"id": 7, "type": "mac_harden", "params": {"action": "firewall_on"}})
    assert out["result"]["status"] == "success" and "Firewall einschalten" in out["result"]["output"]
    assert any("--setglobalstate on" in c for c in out["calls"])
    out = run_node(tmp_path, job={"id": 8, "type": "install", "params": {"packages": ["x"]}})
    assert out["result"]["status"] == "failed" and "gibt es für macOS nicht" in out["result"]["output"]
    out = run_node(tmp_path, job={"id": 9, "type": "reboot", "params": {"delay_minutes": 10}})
    assert out["result"]["status"] == "success"
    assert any("osascript -e" in c and "launchctl asuser '501'" in c for c in out["calls"])     # Mitteilung
    assert any("/sbin/shutdown -r +10" in c for c in out["calls"])
    out = run_node(tmp_path, job={"id": 10, "type": "diagnose", "params": {"topic": "unit", "unit": "x; rm -rf /"}})
    assert out["result"]["status"] == "failed" and "Ungültiger Dienstname" in out["result"]["output"]
    out = run_node(tmp_path, job={"id": 12, "type": "mac_notify", "params": {"title": "IT", "message": "lang …", "items": [
        {"title": "Update: Firefox", "message": "128 → 131 · bitte aktualisieren"},
        {"title": "Update: VLC", "message": "3.0.20 → 3.0.21 · bitte aktualisieren"}]}})
    notes = [c for c in out["calls"] if "display notification" in c]
    assert len(notes) == 2 and "Update: Firefox" in notes[0] and "Update: VLC" in notes[1]
    assert out["result"]["status"] == "success" and "2 Mitteilungen angezeigt" in out["result"]["output"]
    out = run_node(tmp_path, job={"id": 13, "type": "mac_notify", "params": {"title": "IT", "message": "Bitte neu starten"}})
    assert sum("display notification" in c for c in out["calls"]) == 1 and out["result"]["status"] == "success"
    out = run_node(tmp_path, job={"id": 11, "type": "autoupdate_set", "params": {"enabled": True}})
    assert sum("defaults write" in c for c in out["calls"]) == 6



def _upgrade(tmp_path, install_out, arch="arm64", listing=SOFTWAREUPDATE, security_only=True):
    cmds = [("softwareupdate --install", install_out), ("uname -m", arch), ("softwareupdate -l", listing)] + CMDS
    return run_node(tmp_path, cmds=cmds, job={"id": 20, "type": "upgrade", "params": {"security_only": security_only}})


@needs_node
def test_upgrade_downloads_macos_updates_on_apple_silicon(tmp_path):
    """„Nur Sicherheit“ lässt komplette macOS-Updates aus (kein Sicherheitsupdate). Alle Updates: auf Macs mit
    Apple-Chip wird das macOS-Update nur heruntergeladen (installieren braucht die Bestätigung eines Benutzers), der
    Rest installiert; die Fortschrittszeilen von softwareupdate schrumpfen auf den letzten Stand."""
    progress = "".join("Downloading: %.2f%%\n" % (i / 3) for i in range(1, 301))
    out = _upgrade(tmp_path, "Software Update Tool\n\nFinding available software\nDownloading Safari\n" + progress +
                   "Downloading: 100.00%\rDone with Safari\nDone.\n")
    res = out["result"]
    assert [c for c in out["calls"] if "softwareupdate --" in c] == [
        "/usr/sbin/softwareupdate --install 'Safari18.1SonomaAuto-18.1' --agree-to-license"]
    assert res["status"] == "success" and "macOS" not in res["output"]
    assert res["output"].count("Downloading:") == 1 and "Downloading: 100.00%\nDone with Safari" in res["output"]
    cmds = [("softwareupdate --download", "Downloading macOS Sonoma 14.7.1\n" + progress + "Downloaded macOS Sonoma 14.7.1\n"),
            ("softwareupdate --install", "Done.")]
    out = run_node(tmp_path, cmds=cmds + CMDS, job={"id": 21, "type": "upgrade", "params": {"security_only": False}})
    calls = [c for c in out["calls"] if "softwareupdate --" in c]
    assert calls == ["/usr/sbin/softwareupdate --install 'Safari18.1SonomaAuto-18.1' 'Command Line Tools for Xcode-16.1' "
                     "--agree-to-license", "/usr/sbin/softwareupdate --download 'macOS Sonoma 14.7.1-23H222'"]
    res = out["result"]
    assert res["status"] == "success" and res["output"].count("Downloading:") == 1
    assert ("Heruntergeladen, Installation braucht die Bestätigung eines Benutzers am Mac (oder MDM): "
            "macOS Sonoma 14.7.1 14.7.1\nAm Mac: Systemeinstellungen") in res["output"]
    # Herunterladen schlägt fehl → Job fehlgeschlagen
    out = run_node(tmp_path, cmds=[("softwareupdate --download", None)] + cmds[1:] + CMDS,
                   job={"id": 22, "type": "upgrade", "params": {"security_only": False}})
    assert out["result"]["status"] == "failed" and "Herunterladen fehlgeschlagen: macOS Sonoma" in out["result"]["output"]
    # nichts Passendes offen: kein Aufruf
    only_os = SOFTWAREUPDATE.split("* Label: Safari")[0]
    out = _upgrade(tmp_path, "darf nicht laufen", listing=only_os)
    assert not any("softwareupdate --" in c for c in out["calls"])
    assert out["result"]["status"] == "success" and out["result"]["output"] == "Keine Sicherheitsupdates offen.\nNoch offen: 1"


@needs_node
def test_upgrade_on_intel_and_long_output(tmp_path):
    """Intel-Macs installieren wie bisher alles Empfohlene; lange Ausgaben behalten das Ende (Ergebnis, Fehler)."""
    long = "".join("Zeile %d mit etwas Text, damit es lang wird\n" % i for i in range(3000)) + "Error: Ende mit Fehler\n"
    out = _upgrade(tmp_path, long, arch="x86_64")
    assert any(c.endswith("softwareupdate --install 'Safari18.1SonomaAuto-18.1' --agree-to-license") for c in out["calls"])
    text = out["result"]["output"]
    assert len(text) <= 60100 and "[… gekürzt …]" in text and text.startswith("Zeile 0 ")
    assert "Error: Ende mit Fehler\nNoch offen: 3" in text
    out = _upgrade(tmp_path, "Done.", arch="x86_64", security_only=False)
    assert any(c.endswith("softwareupdate --install --all --agree-to-license") for c in out["calls"])


def test_server_keeps_the_end_of_long_job_output():
    from syschecker_server.db import clip_output
    assert clip_output(None) == "" and clip_output("kurz") == "kurz"
    text = "A" * 150000 + "Fehler am Ende"
    clipped = clip_output(text)
    assert len(clipped) <= 100000 and clipped.startswith("A" * 1000) and clipped.endswith("Fehler am Ende")
    assert "[… gekürzt …]" in clipped

SPAWN_HARNESS = r"""
// startJob/sendJobResults mit echter Shell: Pfade auf tmp umgebogen, osascript durch ein Skript ersetzt
const fs = require('fs'), cp = require('child_process');
const [agentPath, dir, mode] = process.argv.slice(2);
let src = fs.readFileSync(agentPath, 'utf8').replace("'/Library/Application Support/syschecker'", JSON.stringify(dir))
    .split('/usr/bin/osascript').join(dir + '/osascript').split('/usr/bin/pgrep').join('pgrep');
src = src.replace("stat -f %m", "stat -c %Y");          // Linux-stat statt BSD-stat
fs.writeFileSync(dir + '/agent.js', src);
const a = require(dir + '/agent.js');
const posted = [];
const sys = {
  sh(cmd) { try { return { code: 0, out: cp.execSync(cmd, { shell: '/bin/sh', encoding: 'utf8' }) }; }
            catch (e) { return { code: e.status || 1, out: String(e.stdout || '') }; } },
  read(p) { try { return fs.readFileSync(p, 'utf8'); } catch (e) { return ''; } },
  readBase64() { return ''; }, write(p, t) { fs.writeFileSync(p, t); }, now() { return Date.now(); }, sleep() {},
};
if (mode === 'spawn') sys.spawn = (path, args, log) => {
  const fd = fs.openSync(log, 'a');
  cp.spawn(path, args, { detached: true, stdio: ['ignore', fd, fd] }).unref();
};
a.setSys(sys, { server_url: 'https://sc.lan', token: 't' });
a.startJob({ id: 41, type: 'refresh', params: {} });
a.startJob({ id: 42, type: 'mac_notify', params: {} });   // dieser Prozess stirbt ohne Ergebnis
cp.execSync('sleep 1');
const results = fs.readdirSync(dir + '/jobs').sort();
process.stdout.write(JSON.stringify({ results, log: fs.readFileSync(dir + '/agent.log', 'utf8') }));
"""

FAKE_OSASCRIPT = """#!/bin/sh
# Ersatz für osascript: Job 41 schreibt sein Ergebnis, Job 42 stürzt mit Meldung ab
file="$5"
case "$file" in
  *job-41.json) printf '{"id": 41, "type": "refresh", "status": "success", "exit_code": 0, "output": "ok"}' \
                  > "${file%.json}.result.json" ;;
  *) echo "execution error: Error: kaputt (-2700)" >&2; exit 1 ;;
esac
"""


@needs_node
@pytest.mark.parametrize("mode", ["spawn", "shell"])
def test_jobs_start_in_background_and_report_crashes(tmp_path, mode):
    """Jobs laufen als eigener Prozess (NSTask bzw. Shell ohne nohup – nohup bricht unter launchd ab); ein Prozess
    ohne Ergebnis wird nach der Wartezeit mit seiner Ausgabe als fehlgeschlagen gemeldet."""
    (tmp_path / "osascript").write_text(FAKE_OSASCRIPT)
    (tmp_path / "osascript").chmod(0o755)
    (tmp_path / "h.js").write_text(SPAWN_HARNESS)
    r = subprocess.run([NODE, str(tmp_path / "h.js"), AGENT, str(tmp_path), mode], capture_output=True, text=True,
                       timeout=60)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    assert "job-41.result.json" in out["results"] and "job-42.result.json" not in out["results"]
    assert "nohup" not in open(AGENT).read().split("function startJob")[1].split("function reapStaleJobs")[0] \
        .replace("Nicht über nohup", "").replace("bricht nohup ab", "")
    assert ("(NSTask)" if mode == "spawn" else "(Shell)") in out["log"]
    assert "kaputt" in (tmp_path / "jobs" / "job-42.log").read_text()
    # nach der Wartezeit: Job 42 hat kein Ergebnis und keinen Prozess mehr -> als fehlgeschlagen gemeldet
    old = 1_000_000_000
    os.utime(tmp_path / "jobs" / "job-42.json", (old, old))
    reap = (f"const a = require({json.dumps(str(tmp_path / 'agent.js'))}); const fs = require('fs'), cp = "
            "require('child_process'); a.setSys({ sh(c) { try { return { code: 0, out: cp.execSync(c, { shell: "
            "'/bin/sh', encoding: 'utf8' }) }; } catch (e) { return { code: e.status || 1, out: '' }; } }, "
            "read(p) { try { return fs.readFileSync(p, 'utf8'); } catch (e) { return ''; } }, write(p, t) { "
            "fs.writeFileSync(p, t); }, now() { return Date.now(); } }, { server_url: 'http://127.0.0.1:9', "
            "token: 't' }); a.sendJobResults({});")
    subprocess.run([NODE, "-e", reap], capture_output=True, text=True, timeout=60)
    res = json.loads((tmp_path / "jobs" / "job-42.result.json").read_text())
    assert res["status"] == "failed" and "ohne Ergebnis beendet" in res["output"] and "kaputt" in res["output"]


def mac_report(tmp_path):
    rep = run_node(tmp_path)
    rep["agent_update_key"] = ""
    return rep


@needs_node
def test_server_side(app, client, api, web, tmp_path):
    db = app.state.db
    creds = enroll(client, "macbook-anna")
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    r = a.post("/api/v1/agent/report", json=mac_report(tmp_path))
    assert r.status_code == 200, r.text
    hid = creds["host_id"]
    h = db.get_host(hid)
    assert h["os_id"] == "macos" and h["role"] == "client" and h["update_count"] == 3 and h["security_count"] == 1
    assert h["autoupdate_enabled"] == 0 and h["facts"]["macos"]["filevault"] is True
    # nur Client: Server-Rolle wird abgelehnt
    assert api.post(f"/api/v1/hosts/{hid}/role", json={"role": "server"}).status_code == 400
    # Lücken = ausstehende Sicherheitsupdates
    vulns = db.query("SELECT package, fixed, source FROM vuln_hits WHERE host_id = ? ORDER BY package", (hid,))
    assert [v["package"] for v in vulns] == ["Safari 18.1"]
    assert vulns[0]["source"] == "Apple Softwareupdate"
    # Firewall je Programm
    exp = {(p["proto"], p["port"]): p["exposure"] for p in db.query("SELECT proto, port, exposure FROM listening_ports "
                                                                   "WHERE host_id = ?", (hid,))}
    assert exp[("tcp", 8801)] == firewall.OPEN and exp[("tcp", 22)] == firewall.OPEN       # zoom / sshd (Apple)
    assert exp[("tcp", 3000)] == firewall.LOCAL and exp[("tcp", 49152)] == firewall.OPEN
    # Grundschutz mit macOS-Prüfungen
    from syschecker_server import baseline
    res = {c["id"]: c["status"] for c in baseline.evaluate(db, db.get_host(hid))["checks"]}
    assert res["mac_filevault"] == res["mac_sip"] == res["mac_gatekeeper"] == res["firewall"] == "pass"
    assert res["autoupdate"] == "partial" and "win_defender" not in res and "ssh_root" not in res
    # Jobs: nur was der macOS-Agent kann
    assert api.post(f"/api/v1/hosts/{hid}/jobs", json={"type": "install", "params": {"packages": ["htop"]}}).status_code == 400
    assert api.post(f"/api/v1/hosts/{hid}/jobs", json={"type": "win_harden", "params": {"action": "uac_on"}}).status_code == 400
    r = api.post(f"/api/v1/hosts/{hid}/jobs", json={"type": "mac_harden", "params": {"action": "guest_off"}})
    assert r.status_code == 200, r.text
    assert api.post(f"/api/v1/hosts/{hid}/jobs", json={"type": "mac_harden", "params": {"action": "x"}}).status_code == 400
    r = api.post(f"/api/v1/hosts/{hid}/fix", json={"key": "firewall_on"})
    assert r.status_code == 200, r.text
    job = db.get_job(r.json()["job_id"])
    assert job["type"] == "mac_harden" and job["params"] == {"action": "firewall_on"} and job["status"] == "draft"
    # Seiten
    page = web.get(f"/hosts/{hid}").text
    assert "macOS Sonoma 14.6.1" in page and "FileVault" in page and "MacBook Air" in page
    assert "Apple-Sicherheitshinweise" in web.get(f"/hosts/{hid}?tab=security").text
    net = web.get(f"/hosts/{hid}?tab=network").text
    assert "/Applications/zoom.us.app" in net and "Programm zugelassen" in net
    # Programme: nachträglich installiert getrennt von Apple-Systemprogrammen (Herkunft laut system_profiler)
    sw = web.get(f"/hosts/{hid}?tab=software").text
    user_part, apple_part = sw.split("Apple-Systemprogramme", 1)
    assert "zoom.us" in user_part and "identifizierter Entwickler" in user_part and "Safari" not in user_part
    assert "Safari" in apple_part
    jobs = web.get(f"/hosts/{hid}?tab=jobs").text
    assert "com.openssh.sshd" in jobs and "Defender" not in jobs
    assert "macbook-anna" in web.get("/clients?filter=macos").text
    assert "macbook-anna" not in web.get("/clients?filter=linux").text
    # Über-Seite und Fußzeile
    about = api.get("/api/v1/about").json()
    assert about["macos_agent"]["version"] == "0.2.10-mac" and about["macos_agent"]["signed"]
    assert {"os": "macOS", "version": "0.2.10-mac", "hosts": 1, "state": "aktuell"} in about["agents_in_use"]
    assert "macOS-Agent 0.2.10-mac" in web.get("/").text
    # Metriken
    assert 'syschecker_hosts{role="client",os="macos",status="online"} 1' in api.get("/api/v1/metrics").text
    # Support-Ende: macOS 13 eingebaut abgelaufen
    from syschecker_server import eol
    assert eol.eol_for(db, "macos", "13.7.1") == ("2025-09-15", "eingebaut")


def test_install_script(client, api, tmp_path):
    text = client.get("/macos/install.sh").text
    server = next(line for line in text.splitlines() if line.startswith("SERVER="))[8:-1]
    assert text.startswith("#!/bin/sh") and server.startswith("http")
    assert "de.syschecker.agent" in text and "PUBKEY='" in text and "launchctl bootstrap system" in text
    (tmp_path / "install.sh").write_text(text)
    assert subprocess.run(["sh", "-n", str(tmp_path / "install.sh")]).returncode == 0
    e = api.get("/api/v1/clients/enroll").json()
    assert e["macos_oneliner"] == f"curl -fsSL {server}/macos/install.sh | sudo sh -s -- --token {e['token']}"


STUBS = {
    "uname": 'echo Darwin', "id": 'echo 0', "sw_vers": 'echo 14.6.1',
    "osacompile": 'exit 0', "chown": 'exit 0', "scutil": 'echo MacBook-Anna',
    "ioreg": 'echo \'    "IOPlatformUUID" = "1A2B3C4D-0000-1111-2222-333344445555"\'',
    "launchctl": 'echo "$@" >> "$STUB_LOG"',
    "shasum": 'sha256sum',
    "plutil": 'python3 -c "import json,sys; v=json.load(open(sys.argv[2])).get(sys.argv[1]); '
              'sys.exit(1) if v is None else print(str(v).lower() if isinstance(v, bool) else v)" "$2" "$6"',
    "curl": '''out=""; data=""; url=""
while [ $# -gt 0 ]; do case "$1" in -o) out="$2"; shift 2;; --data-binary) data="${2#@}"; shift 2;;
  -X|-H|--max-time|--cacert) shift 2;; -*) shift;; *) url="$1"; shift;; esac; done
echo "curl $url" >> "$STUB_LOG"
case "$url" in
  */macos/syschecker-agent.js) cp "$AGENT_SRC" "$out" ;;
  */api/v1/agent/enroll) cp "$data" "$STUB_DIR/enroll-body.json"; printf '{"agent_token": "tok-123", "host_id": "h-1", "pending": true}' > "$out" ;;
  *) exit 22 ;;
esac''',
}


def test_install_script_runs(client, tmp_path):
    """install.sh mit nachgebildeten macOS-Befehlen: registriert, schreibt agent.json und LaunchDaemon."""
    stub = tmp_path / "bin"
    stub.mkdir()
    for name, body in STUBS.items():
        (stub / name).write_text("#!/bin/sh\n" + body + "\n")
        (stub / name).chmod(0o755)
    (tmp_path / "install.sh").write_text(client.get("/macos/install.sh").text)
    env = dict(os.environ, PATH=f"{stub}:{os.environ['PATH']}", SYSCHECKER_DIR=str(tmp_path / "sc dir"),
               SYSCHECKER_PLIST=str(tmp_path / "agent.plist"), STUB_LOG=str(tmp_path / "log"),
               STUB_DIR=str(tmp_path), AGENT_SRC=AGENT)
    r = subprocess.run(["sh", str(tmp_path / "install.sh"), "--token", "ct_abc"], env=env, capture_output=True,
                       text=True, timeout=60)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "wartet auf Freigabe" in r.stdout
    body = json.loads((tmp_path / "enroll-body.json").read_text())
    assert body == {"enroll_token": "ct_abc", "machine_id": "mac-1a2b3c4d-0000-1111-2222-333344445555",
                    "hostname": "macbook-anna", "previous_token": ""}
    conf = json.loads((tmp_path / "sc dir" / "agent.json").read_text())
    pub = signing.macos_release(client.app.state.settings)["pubkey"]
    assert conf["token"] == "tok-123" and conf["host_id"] == "h-1" and conf["update_pubkey"] == pub
    assert conf["update_key_fp"] == signing.key_fingerprint(pub)
    assert oct((tmp_path / "sc dir" / "agent.json").stat().st_mode & 0o777) == "0o600"
    assert (tmp_path / "sc dir" / "syschecker-agent.js").read_bytes() == open(AGENT, "rb").read()
    assert "<string>de.syschecker.agent</string>" in (tmp_path / "agent.plist").read_text()
    assert "bootstrap system" in (tmp_path / "log").read_text()
    # Aktualisieren ohne Token: Registrierung bleibt
    r = subprocess.run(["sh", str(tmp_path / "install.sh")], env=env, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    assert json.loads((tmp_path / "sc dir" / "agent.json").read_text())["token"] == "tok-123"
    r = subprocess.run(["sh", str(tmp_path / "install.sh"), "--uninstall"], env=env, capture_output=True, text=True)
    assert r.returncode == 0 and not (tmp_path / "sc dir").exists() and not (tmp_path / "agent.plist").exists()
