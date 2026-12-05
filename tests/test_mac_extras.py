"""macOS-Zusatzinfos (Agent 0.2.4-mac): Autostart, Hintergrundobjekte, Berechtigungen, Akku, Time Machine,
Startsicherheit, Profile, Browser-Erweiterungen (Safari, Chrome, Firefox …), Freigaben, Bluetooth, Drucker."""

import json
import os
import shutil
import subprocess

import pytest
from fastapi.testclient import TestClient

from conftest import enroll, make_report

NODE = shutil.which("node")
AGENT = os.path.join(os.path.dirname(__file__), "..", "agent", "syschecker-agent-macos.js")

BTM = """ Records for UID 501 : 1234
 #1:
                 Name: Docker
       Developer Name: Docker Inc
                 Type: app (0x2)
          Disposition: [enabled, allowed, visible, notified] (0xb)
           Identifier: 2.com.docker.docker
                  URL: file:///Applications/Docker.app/
"""
POWER = {"SPPowerDataType": [{"sppower_battery_charge_info": {"sppower_battery_state_of_charge": 81},
                              "sppower_battery_health_info": {"sppower_battery_cycle_count": 213,
                                                              "sppower_battery_health": "Good",
                                                              "sppower_battery_health_maximum_capacity": "89%"}}]}
HARNESS = r"""
const a = require(process.argv[2]);
const spec = JSON.parse(require('fs').readFileSync(process.argv[3], 'utf8'));
const files = spec.files;
a.setSys({
  sh(cmd) { for (const [k, v] of spec.cmds) if (cmd.includes(k)) return { code: v === null ? 1 : 0, out: v || '' };
            return { code: 1, out: '' }; },
  read(p) { return files[p] || ''; }, write() {}, now() { return 1795800000000; }, sleep() {} }, {});
process.stdout.write(JSON.stringify(a.collectExtras()));
"""


@pytest.mark.skipif(not NODE, reason="node nicht installiert")
def test_collect_extras(tmp_path):
    chrome = "/Users/anna/Library/Application Support/Google/Chrome/Default/Extensions/cjpalhdlnbpafiamejdnhcphjbkeiagm/1.60_0/manifest.json"
    ff = "/Users/anna/Library/Application Support/Firefox/Profiles/abc.default-release/"
    cmds = [
        ["dscl . -readall", "RecordName: anna\nUniqueID: 501\nUserShell: /bin/zsh"],
        ["test -d '/Users/anna'", ""],
        ["stat -f %Su /dev/console", "anna"], ["id -u 'anna'", "501"],
        ["ls '/Library/LaunchDaemons'", "com.docker.vmnetd.plist\nnotes.txt"],
        ["plutil -convert json -o - '/Library/LaunchDaemons/com.docker.vmnetd.plist'",
         json.dumps({"Label": "com.docker.vmnetd", "Program": "/Library/PrivilegedHelperTools/com.docker.vmnetd",
                     "RunAtLoad": True, "KeepAlive": True})],
        ["codesign -dv", "Authority=Developer ID Application: Docker Inc (9BNSXJN65R)\nTeamIdentifier=9BNSXJN65R"],
        ["sfltool dumpbtm", BTM],
        ["sqlite3 -json '/Library/Application Support/com.apple.TCC/TCC.db'", None],   # ohne Festplattenvollzugriff
        ["uname -m", "arm64"], ["bputil -d", "Local policy:\n Security Mode: Full"],
        ["defaults read /Library/Preferences/com.apple.TimeMachine",
         'AutoBackup = 1;\nDestinations = ( { SnapshotDates = ( "2026-11-27 10:15:02 +0000" ); } );'],
        ["tmutil destinationinfo", "====\nName          : Backup\nKind          : Local\n"],
        ["profiles show -all", "_computerlevel[1] attribute: name: WLAN Firma\n_computerlevel[1] attribute: profileIdentifier: com.firma.wifi"],
        ["find '/Users/anna/Library/Application Support/Google/Chrome'", chrome],
        ["ls -d '/Users/anna/Library/Application Support/Firefox/Profiles'/*/", ff],
        ["com.apple.Safari.web-extension", "+    com.agilebits.onepassword7.safari(7.9.3)\n            Display Name = 1Password"],
        ["print-disabled system", '"com.apple.smbd" => enabled\n"com.openssh.sshd" => disabled'],
        ["SPPowerDataType", json.dumps(POWER)],
        ["SPBluetoothDataType", json.dumps({"SPBluetoothDataType": [{"controller_properties": {"controller_state": "attrib_on"},
                                                                     "device_connected": [{"AirPods Pro": {}}]}]})],
        ["lpstat -v", "device for HP_LaserJet: ipp://drucker.firma.lan/ipp/print"], ["lpstat -d", "system default destination: HP_LaserJet"],
        ["test -d '/opt/homebrew/Cellar'", ""],
        ["find '/opt/homebrew/Cellar'", "/opt/homebrew/Cellar/nginx/1.27.2\n/opt/homebrew/Cellar/nginx/1.27.3\n"
                                        "/opt/homebrew/Cellar/pcre2/10.44"],
        ["find '/opt/homebrew/Caskroom'", "/opt/homebrew/Caskroom/firefox/133.0"],
        ["ls '/Users/anna/Library/LaunchAgents'", "homebrew.mxcl.nginx.plist"],
        ["plutil -convert json -o - '/Users/anna/Library/LaunchAgents/homebrew.mxcl.nginx.plist'",
         json.dumps({"Label": "homebrew.mxcl.nginx", "ProgramArguments": ["/opt/homebrew/opt/nginx/bin/nginx"]})],
        ["pkgutil --pkgs", "com.apple.pkg.Core\ncom.mysql.mysql\n"],
        ["pkgutil --pkg-info 'com.mysql.mysql'", "package-id: com.mysql.mysql\nversion: 8.4.3\nlocation: usr/local/mysql\n"
                                                  "install-time: 1732000000"],
    ]
    files = {chrome: json.dumps({"name": "__MSG_extName__", "version": "1.60.0", "default_locale": "en"}),
             chrome.replace("manifest.json", "_locales/en/messages.json"): json.dumps({"extName": {"message": "uBlock Origin"}}),
             "/opt/homebrew/Cellar/pcre2/10.44/INSTALL_RECEIPT.json": json.dumps({"installed_on_request": False}),
             "/opt/homebrew/Cellar/nginx/1.27.3/INSTALL_RECEIPT.json": json.dumps({"installed_on_request": True}),
             ff + "extensions.json": json.dumps({"addons": [
                 {"id": "{446900e4-71c2-419f-a6a7-df9c091e268b}", "type": "extension", "location": "app-profile",
                  "version": "2024.11", "active": True, "defaultLocale": {"name": "Bitwarden"}},
                 {"id": "formautofill@mozilla.org", "type": "extension", "location": "app-builtin"}]})}
    (tmp_path / "h.js").write_text(HARNESS)
    (tmp_path / "spec.json").write_text(json.dumps({"cmds": cmds, "files": files}))
    r = subprocess.run([NODE, str(tmp_path / "h.js"), os.path.abspath(AGENT), str(tmp_path / "spec.json")],
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    ex = json.loads(r.stdout)
    auto = ex["autostart"]
    assert [a["label"] for a in auto] == ["com.docker.vmnetd", "homebrew.mxcl.nginx"]
    assert auto[0]["signature"]["team"] == "9BNSXJN65R" and auto[1]["scope"] == "user:anna"
    assert ex["background_items"][0]["name"] == "Docker" and ex["background_items"][0]["enabled"]
    assert ex["permissions"]["readable"] is False
    assert ex["battery"] == {"cycles": 213, "condition": "Good", "max_capacity": 89, "charge": 81, "charging": False}
    assert ex["startup_security"]["security_mode"] == "full"
    tm = ex["time_machine"]
    assert tm["auto"] and tm["configured"] and tm["destinations"][0]["name"] == "Backup" and tm["last_backup"] == 1795774502
    assert ex["profiles"][0]["identifier"] == "com.firma.wifi"
    names = {(e["browser"], e["name"]) for e in ex["browser_extensions"]}
    assert names == {("Chrome", "uBlock Origin"), ("Firefox", "Bitwarden"), ("Safari", "1Password")}
    assert ex["sharing"]["file_sharing"] is True and ex["sharing"]["remote_login"] is False
    assert ex["bluetooth"]["connected"] == ["AirPods Pro"] and ex["printers"][0]["default"]
    brew = ex["homebrew"]
    assert brew["prefix"] == "/opt/homebrew" and brew["casks"] == [{"name": "firefox", "version": "133.0"}]
    assert brew["formulae"] == [{"name": "nginx", "version": "1.27.3", "requested": True, "service": "user"},
                                {"name": "pcre2", "version": "10.44", "requested": False}]
    assert ex["installer_packages"] == [{"id": "com.mysql.mysql", "version": "8.4.3", "location": "usr/local/mysql",
                                         "installed": 1732000000}]


def test_mac_pages_show_extras(app, client, web, tmp_path):
    extra = {
        "autostart": [{"label": "com.evil.helper", "program": "/Users/anna/.x/helper", "scope": "user:anna",
                       "run_at_load": True, "signature": {"signed": False}}],
        "background_items": [{"name": "Docker", "developer": "Docker Inc", "type": "app", "enabled": True, "allowed": True}],
        "permissions": {"readable": True, "items": [{"service": "full_disk", "client": "com.apple.Terminal", "user": "anna"}]},
        "battery": {"cycles": 213, "condition": "Service Recommended", "max_capacity": 71, "charge": 50},
        "startup_security": {"security_mode": "reduced"},
        "time_machine": {"configured": True, "auto": True, "destinations": [{"name": "Backup"}], "last_backup": 1},
        "profiles": [{"name": "WLAN Firma", "identifier": "com.firma.wifi", "scope": "device"}],
        "browser_extensions": [{"browser": "Firefox", "name": "Bitwarden", "user": "anna", "id": "x", "version": "1"}],
        "sharing": {"file_sharing": True, "remote_login": False},
        "bluetooth": {"on": True, "connected": ["AirPods Pro"]},
        "printers": [{"name": "HP_LaserJet", "uri": "ipp://drucker", "default": True}],
        "homebrew": {"prefix": "/opt/homebrew", "formulae": [{"name": "nginx", "version": "1.27.3", "requested": True,
                                                             "service": "user"},
                                                            {"name": "pcre2", "version": "10.44", "requested": False}],
                     "casks": [{"name": "firefox", "version": "131.0"}]},
        "installer_packages": [{"id": "com.mysql.mysql", "version": "8.4.3", "location": "usr/local/mysql"}]}
    creds = enroll(client, "mac01")
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    rep = make_report("mac01")
    rep["os"] = {"id": "macos", "version_id": "15.1", "pretty_name": "macOS Sequoia 15.1"}
    rep["macos"] = {"serial": "C02X", "extra": extra}
    assert a.post("/api/v1/agent/report", json=rep).status_code == 200
    hid = creds["host_id"]
    ov = web.get(f"/hosts/{hid}").text
    assert "Dateifreigabe" in ov and "Wartung empfohlen" in ov and "reduzierte Sicherheit" in ov and "AirPods Pro" in ov
    assert "HP_LaserJet" in ov and "Ladezyklen" in ov
    # Ladestand groß vorn, „Akkuleistung“ statt „Kapazität“; Bluetooth nach verbunden/gekoppelt getrennt
    assert '<span class="bat-pct">50 %</span>' in ov and "71 %</strong> Akkuleistung" in ov and "Kapazität</span>" not in ov
    assert "sonst gekoppelt" not in ov
    auto = web.get(f"/hosts/{hid}?tab=autostart").text
    assert "com.evil.helper" in auto and "nicht signiert" in auto and "Docker Inc" in auto
    priv = web.get(f"/hosts/{hid}?tab=privacy").text
    assert "Festplattenvollzugriff" in priv and "com.apple.Terminal" in priv and "heikel" in priv
    sw = web.get(f"/hosts/{hid}?tab=software").text
    assert "Bitwarden" in sw and "nginx" in sw and "1 Abhängigkeiten" in sw and "com.mysql.mysql" in sw
    assert ">Dienst<" in sw
    assert "com.firma.wifi" in web.get(f"/hosts/{hid}?tab=security").text
    # ohne Festplattenvollzugriff: klarer Hinweis samt Abwägung
    db = app.state.db
    facts = db.get_host(hid)["facts"]
    facts["macos"]["extra"]["permissions"] = {"readable": False, "items": [], "error": "authorization denied"}
    db.execute("UPDATE hosts SET facts_json = ? WHERE id = ?", (json.dumps(facts), hid))
    priv = web.get(f"/hosts/{hid}?tab=privacy").text
    assert "nicht lesbar" in priv and "jedes" in priv and "authorization denied" in priv


def test_uninstaller_only_hidden_when_program_exists(app, client, web):
    creds = enroll(client, "mac02")
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    rep = make_report("mac02")
    rep["os"] = {"id": "macos", "version_id": "15.1", "pretty_name": "macOS Sequoia 15.1"}
    rep["packages"] = [
        {"name": "JDownloader2", "version": "2.0", "source": "identified_developer",
         "path": "/Applications/JDownloader 2.0/JDownloader2.app"},
        {"name": "Uninstall JDownloader", "version": "2.0", "source": "identified_developer",
         "path": "/Applications/JDownloader 2.0/Uninstall JDownloader.app"},
        {"name": "TeamViewer Uninstaller", "version": "15.73.5", "source": "identified_developer",
         "path": "/Applications/TeamViewer Uninstaller.app"}]
    assert a.post("/api/v1/agent/report", json=rep).status_code == 200
    page = web.get(f"/hosts/{creds['host_id']}?tab=software").text
    user_part = page.split("Apple-Systemprogramme", 1)[0]
    assert "JDownloader2" in user_part and "<td>Uninstall JDownloader" not in user_part
    assert "1 Deinstallationsprogramm ausgeblendet" in page
    # TeamViewer selbst fehlt: unter seinem Namen, mit Hinweis
    assert ">TeamViewer <span" in user_part and "nur Deinstallationsprogramm gefunden" in user_part
    # … und dann wird das Deinstallationsprogramm gestartet, nicht gelöscht (es räumt Dienste und Plugins mit ab)
    row = user_part.split(">TeamViewer <span", 1)[1].split("</tr>", 1)[0]
    assert "<summary>deinstallieren</summary>" in row and "open &#39;/Applications/TeamViewer Uninstaller.app&#39;" in row
    assert "rm -rf" not in row


@pytest.mark.skipif(not NODE, reason="node nicht installiert")
def test_dev_builds_detected_in_agent(tmp_path):
    script = """
const a = require(%s);
const j = JSON.stringify({SPApplicationsDataType: [
  {_name: 'Gluecksglas', version: '1.0', obtained_from: 'unknown',
   path: '/Users/n/Library/Developer/Xcode/DerivedData/G-abc/Build/Products/Debug/Gluecksglas.app'},
  {_name: 'GluecksglasUITests-Runner', version: '1.0', obtained_from: 'unknown',
   path: '/Users/n/Library/Developer/Xcode/DerivedData/G-abc/Build/Products/Debug/GluecksglasUITests-Runner.app'},
  {_name: 'Pingscape', version: '0.3', obtained_from: 'unknown', path: '/Applications/Pingscape.app'},
  {_name: 'Tool', version: '1', obtained_from: 'unknown', path: '/Applications/Tool.app'},
  {_name: 'Firefox', version: '133', obtained_from: 'identified_developer', path: '/Applications/Firefox.app'}]});
const apps = a.markDevBuilds(a.parseApps(j), p => p.includes('Pingscape') ? 'Authority=Apple Development: N (X)' :
                                                  p.includes('Tool') ? 'Signature=adhoc' : 'Authority=Developer ID Application: M');
process.stdout.write(JSON.stringify(apps.map(x => [x.name, x.source, x.dev || ''])));
""" % json.dumps(os.path.abspath(AGENT))
    (tmp_path / "d.js").write_text(script)
    r = subprocess.run([NODE, str(tmp_path / "d.js")], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout) == [["Gluecksglas", "development", "build_folder"],
                                    ["GluecksglasUITests-Runner", "development", "build_folder"],
                                    ["Pingscape", "development", "dev_certificate"], ["Tool", "development", "adhoc"],
                                    ["Firefox", "identified_developer", ""]]


def test_dev_builds_listed_separately(app, client, web):
    creds = enroll(client, "mac03")
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    rep = make_report("mac03")
    rep["os"] = {"id": "macos", "version_id": "15.1", "pretty_name": "macOS Sequoia 15.1"}
    rep["packages"] = [
        {"name": "Pingscape", "version": "0.3", "source": "development", "path": "/Applications/Pingscape.app"},
        {"name": "GluecksglasUITests-Runner", "version": "1.0", "source": "unknown"},        # älterer Agent ohne Pfad
        {"name": "Gluecksglas", "version": "1.0", "source": "unknown",
         "path": "/Users/n/Library/Developer/Xcode/DerivedData/G/Build/Products/Debug/Gluecksglas.app"},
        {"name": "Firefox", "version": "133", "source": "identified_developer", "path": "/Applications/Firefox.app"}]
    assert a.post("/api/v1/agent/report", json=rep).status_code == 200
    page = web.get(f"/hosts/{creds['host_id']}?tab=software").text
    user_part, rest = page.split("Selbst gebaut (Entwicklung)", 1)
    assert "Firefox" in user_part and "Pingscape" not in user_part and "Gluecksglas" not in user_part
    dev_part = rest.split("Apple-Systemprogramme", 1)[0]
    for name in ("Pingscape", "GluecksglasUITests-Runner", "Gluecksglas"):
        assert name in dev_part
    assert "Xcode-Build-Ordner" in dev_part and "Entwicklungs-Signatur" in dev_part and "Testläufer" in dev_part


@pytest.mark.skipif(not NODE, reason="node nicht installiert")
def test_mac_manual_dns_wins(tmp_path):
    """DHCP gibt 10.10.20.1, 10.20.32.11 vor, fest eingetragen sind 10.20.32.11, 10.20.32.12: statisch, nicht gemischt."""
    script = """
const a = require(%s);
const order = '(1) Wi-Fi\\n(Hardware Port: Wi-Fi, Device: en0)\\n(2) USB LAN\\n(Hardware Port: USB LAN, Device: en7)\\n';
const svc = a.parseServiceOrder(order);
const manual = a.parseManualList('10.20.32.11\\n10.20.32.12\\n');
const none = a.parseManualList("There aren't any DNS Servers set on Wi-Fi.");
const dhcp = ['10.10.20.1', '10.20.32.11'];
process.stdout.write(JSON.stringify([svc.en0, svc.en7, a.sourceOf(['10.20.32.11', '10.20.32.12'], manual, dhcp),
  a.sourceOf(['10.10.20.1', '10.20.32.11'], none, dhcp), none]));
""" % json.dumps(os.path.abspath(AGENT))
    (tmp_path / "n.js").write_text(script)
    r = subprocess.run([NODE, str(tmp_path / "n.js")], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout) == ["Wi-Fi", "USB LAN", "static", "dhcp", []]


def test_purgeable_space_shown(app, client, web):
    creds = enroll(client, "mac04")
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    rep = make_report("mac04")
    rep["os"] = {"id": "macos", "version_id": "15.1", "pretty_name": "macOS Sequoia 15.1"}
    gb = 1000 ** 3
    rep["disks"] = [{"device": "/dev/disk3s5", "mount": "/", "fstype": "apfs", "total": 495 * gb, "used": 480 * gb,
                     "free": 15 * gb, "purgeable": 16 * gb}]
    assert a.post("/api/v1/agent/report", json=rep).status_code == 200
    page = web.get(f"/hosts/{creds['host_id']}").text
    assert "zu 97 % voll" in page and "löschbar (iCloud, Caches, Snapshots" in page and "· dazu" in page


@pytest.mark.skipif(not NODE, reason="node nicht installiert")
def test_agent_finds_apps_in_folders(tmp_path):
    """Programme, die system_profiler nicht kennt (JDownloader mit eigenem Installer), kommen aus den Programme-Ordnern."""
    script = """
const a = require(%s);
const apps = [{name: 'Safari', path: '/Applications/Safari.app', source: 'apple'}];
const run = c => c.startsWith('/usr/bin/find') ? '/Applications/Safari.app\\n/Users/n/Library/Application Support/JDownloader 2/JDownloader2.app\\n' +
                                                '/Applications/Foo.app/Contents/Helpers/Bar.app\\n/Users/n/Library/Application Support/X/deep/Y.app'
  : c.includes('-convert json') && c.includes('JDownloader2.app') ? JSON.stringify({CFBundleName: 'JDownloader2',
      CFBundleShortVersionString: '2.0', CFBundleIdentifier: 'org.jdownloader.launcher'})
  : c.includes('-extract CFBundleIdentifier') ? 'com.apple.Safari' : '';
a.scanAppFolders(apps, [], run, p => '');
a.markDevBuilds(apps, p => p.includes('JDownloader') ? 'Authority=Developer ID Application: AppWork GmbH (X)' : '');
a.addBundleIds(apps, run);
process.stdout.write(JSON.stringify(apps));
""" % json.dumps(os.path.abspath(AGENT))
    (tmp_path / "s.js").write_text(script)
    r = subprocess.run([NODE, str(tmp_path / "s.js")], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    apps = json.loads(r.stdout)
    assert [a["name"] for a in apps] == ["Safari", "JDownloader2"]
    assert apps[1]["source"] == "identified_developer" and apps[1]["bundle_id"] == "org.jdownloader.launcher"
    assert "bundle_id" not in apps[0]                                   # Apples eigene: keine Abfrage


def test_software_page_uninstall_commands_and_order(app, client, web):
    creds = enroll(client, "mac05")
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    rep = make_report("mac05")
    rep["os"] = {"id": "macos", "version_id": "15.1", "pretty_name": "macOS Sequoia 15.1"}
    rep["packages"] = [{"name": "JDownloader2", "version": "2.0", "source": "identified_developer",
                        "path": "/Applications/JDownloader 2.0/JDownloader2.app", "bundle_id": "org.jdownloader.launcher"},
                       {"name": "TeamViewer Uninstaller", "version": "15.73.5", "source": "identified_developer",
                        "path": "/Library/Application Support/TeamViewer/TeamViewer Uninstaller.app"},
                       {"name": "Evil", "version": "1", "source": "unknown", "path": "/Applications/Evil.app",
                        "bundle_id": "x; rm -rf /"}]
    rep["macos"] = {"extra": {
        "homebrew": {"prefix": "/opt/homebrew", "formulae": [{"name": "nginx", "version": "1.27", "requested": True}],
                     "casks": []},
        "installer_packages": [{"id": "com.mysql.mysql", "version": "8.4.3", "location": "usr/local/mysql"},
                               {"id": "com.teamviewer.teamviewer", "version": "15.73.5", "location": "Applications/",
                                "installed": 1768495020},
                               {"id": "com.teamviewer.remoteaudiodriver", "version": "1.0.4",
                                "location": "Library/Audio/Plug-Ins/HAL", "installed": 1768495020},
                               {"id": "bad id; rm -rf /", "version": "1", "location": "/"}],
        "background_items": [{"name": "Zoom", "type": "app", "enabled": False, "allowed": True},
                             {"name": "Alt", "type": "agent", "enabled": True, "allowed": False},
                             {"name": "Docker", "type": "app", "enabled": True, "allowed": True}],
        "printers": [{"name": "HP_OfficeJet_Pro_7740_series__B3D0F6__20260208185652", "uri": "ipp://10.10.10.5/ipp/print"}],
        "bluetooth": {"on": True, "connected": ["MX Master 3S"], "paired": ["Niklas’s AirPods Pro"]}}}
    assert a.post("/api/v1/agent/report", json=rep).status_code == 200
    hid = creds["host_id"]
    sw = web.get(f"/hosts/{hid}?tab=software").text
    assert "sudo rm -rf &#39;/Applications/JDownloader 2.0&#39;" in sw
    assert "Library/Preferences/org.jdownloader.launcher.plist" in sw
    assert "x; rm" not in sw.split("Evil")[1][:2000]                   # ungültige Bundle-ID: keine Reste-Pfade
    assert "brew uninstall nginx" in sw and "for id in com.mysql.mysql; do" in sw
    # Installer-Pakete je Hersteller: ein Eintrag, ein Befehl, fehlende Quittung wird übersprungen statt Fehler
    assert "com.teamviewer</span> <span class=\"muted\">· 2 Pakete" in sw
    assert "for id in com.teamviewer.remoteaudiodriver com.teamviewer.teamviewer; do" in sw
    assert "schon entfernt" in sw and "sudo pkgutil --forget &#34;$id&#34;" in sw and "bad id" not in sw
    assert "open &#39;/Library/Application Support/TeamViewer/TeamViewer Uninstaller.app&#39;" in sw
    # mehrere anhaken: je Befehl ein Häkchen mit dem Befehl, eine Leiste für den Sammelbefehl
    assert sw.count('class="unpick"') >= 4 and 'id="unbar"' in sw and 'data-copy-from="un-cmd"' in sw
    assert 'data-uncmd="brew uninstall nginx"' in sw
    # Programm im Herstellerordner unter Application Support (JDownloader): aufgeführt, Ordner ohne sudo entfernen
    from syschecker_server.web import mac_uninstall
    cmd = mac_uninstall({"name": "JDownloader2", "bundle_id": "org.jdownloader.launcher",
                         "path": "/Users/n/Library/Application Support/JDownloader 2/JDownloader2.app"})
    assert cmd.startswith("V=org.jdownloader\n")                  # erst Dienste des Herstellers abmelden …
    assert "\nrm -rf '/Users/n/Library/Application Support/JDownloader 2'\n" in cmd      # … dann den Ordner löschen
    assert 'id="sw-q"' in sw and 'class="sw"' in sw
    auto = web.get(f"/hosts/{hid}?tab=autostart").text
    assert auto.index(">Docker<") < auto.index(">Zoom<") < auto.index(">Alt<")    # aktiv, aus, nicht erlaubt
    ov = web.get(f"/hosts/{hid}").text
    assert ">Verbunden</div>" in ov and ">Gekoppelt</div>" in ov
    assert ov.index("MX Master 3S") < ov.index(">Gekoppelt</div>") < ov.index("AirPods Pro")
    assert "HP OfficeJet Pro 7740 series" in ov and ">Netzwerk <span class=\"mono\">10.10.10.5</span>" in ov \
        and 'class="ico"' in ov and "🖱" not in ov


def test_simulator_volumes_are_not_disks():
    """Xcode-Simulatoren sind schreibgeschützte Images und immer fast voll – kein Laufwerk, keine Warnung."""
    from syschecker_server import db as dbm
    rep = {"disks": [{"mount": "/", "used": 400, "free": 100},
                     {"mount": "/Library/Developer/CoreSimulator/Volumes/iOS_23F77", "used": 97, "free": 3},
                     {"mount": "/Library/Developer/CoreSimulator/Cryptex/Images/bundle/SimRuntimeBundle-1", "used": 9,
                      "free": 1},
                     {"mount": "/private/var/run/com.apple.security.cryptexd/mnt/iOS_24A434", "used": 97, "free": 3}]}
    assert [d["mount"] for d in dbm.clean_health_facts(rep)["disks"]] == ["/"]


@pytest.mark.skipif(not NODE, reason="node nicht installiert")
def test_agent_app_sizes_cached(tmp_path):
    """Größe je Programm per du – nur neu messen, was neu ist oder sich geändert hat; Apples eigene nicht."""
    script = """
const a = require(%s);
const calls = [];
const apps = () => [{name: 'Safari', path: '/System/Applications/Safari.app', source: 'apple'},
                    {name: 'Xcode', path: '/Applications/Xcode.app', source: 'mac_app_store'},
                    {name: 'JD', path: '/Users/n/Library/Application Support/JDownloader 2/JDownloader2.app', source: ''},
                    {name: 'Weg', path: '/Applications/Weg.app', source: ''}];
let mt = '1700000000 /Applications/Xcode.app\\n1700000001 /Users/n/Library/Application Support/JDownloader 2/JDownloader2.app';
const run = c => { calls.push(c);
  if (c.startsWith('/usr/bin/stat')) return mt;
  if (c.includes('du -sk')) return c.includes('Xcode') ? '12582912\\t/Applications/Xcode.app' : '204800\\tx';
  return ''; };
const r1 = a.addAppSizes(apps(), run, {});
const du1 = calls.filter(c => c.includes('du -sk')).length;
const r2 = a.addAppSizes(apps(), run, r1.cache);                      // unverändert: kein du
const du2 = calls.filter(c => c.includes('du -sk')).length - du1;
mt = mt.replace('1700000001', '1700000099');                          // JDownloader aktualisiert
a.addAppSizes(apps(), run, r2.cache);
const du3 = calls.filter(c => c.includes('du -sk')).length - du1 - du2;
process.stdout.write(JSON.stringify({sizes: r1.apps.map(x => x.size || null), du1, du2, du3,
  apple: calls.some(c => c.includes('Safari'))}));
""" % json.dumps(os.path.abspath(AGENT))
    (tmp_path / "z.js").write_text(script)
    r = subprocess.run([NODE, str(tmp_path / "z.js")], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    assert out["sizes"] == [None, 12 * 1024 ** 3, 200 * 1024 ** 2, None]  # nicht mehr vorhandene App: keine Größe
    assert out["du1"] == 2 and out["du2"] == 0 and out["du3"] == 1 and not out["apple"]


def test_program_sizes_stored_shown_and_sorted(app, client, web):
    creds = enroll(client, "mac07")
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    rep = make_report("mac07")
    rep["os"] = {"id": "macos", "version_id": "15.1", "pretty_name": "macOS Sequoia 15.1"}
    rep["packages"] = [{"name": "Klein", "version": "1", "source": "identified_developer", "path": "/Applications/Klein.app",
                        "size": 5 * 1024 ** 2},
                       {"name": "Xcode", "version": "16", "source": "mac_app_store", "path": "/Applications/Xcode.app",
                        "size": 12 * 1024 ** 3},
                       {"name": "Ohne", "version": "1", "source": "unknown", "path": "/Applications/Ohne.app",
                        "size": "viel"},
                       {"name": "Kaputt", "version": "1", "source": "unknown", "path": "/Applications/Kaputt.app",
                        "size": -5}]
    assert a.post("/api/v1/agent/report", json=rep).status_code == 200
    rows = {r["name"]: r["size"] for r in app.state.db.query("SELECT name, size FROM packages WHERE host_id = ?",
                                                             (creds["host_id"],))}
    assert rows == {"Klein": 5 * 1024 ** 2, "Xcode": 12 * 1024 ** 3, "Ohne": None, "Kaputt": None}
    page = web.get(f"/hosts/{creds['host_id']}?tab=software&sort=size").text
    assert "12.0 GB" in page and "5.0 MB" in page
    assert page.index("<td>Xcode") < page.index("<td>Klein") < page.index("<td>Ohne")       # größte zuerst, unbekannte am Ende
    page = web.get(f"/hosts/{creds['host_id']}?tab=software&sort=-size").text
    assert page.index("<td>Klein") < page.index("<td>Xcode")


def test_uninstall_removes_vendor_services_but_not_others():
    """„entfernen“ meldet Dienste, Helfer und Anmelde-Plugins des Herstellers ab und löscht sie – nie Apples, und sind
    noch andere Programme des Herstellers installiert, nur die des Programms selbst."""
    from syschecker_server.web import mac_service_prefix, mac_services, mac_uninstall, pkg_groups
    tv = {"name": "TeamViewer", "bundle_id": "com.teamviewer.TeamViewer", "path": "/Applications/TeamViewer.app"}
    cmd = mac_uninstall(tv, [tv])
    assert cmd.startswith("V=com.teamviewer\n") and "launchctl bootout system" in cmd and "sudo rm -rf /Applications" in cmd
    assert cmd.index("launchctl bootout") < cmd.index("sudo rm -rf /Applications")       # erst abmelden, dann löschen
    assert "#" not in cmd.replace("$(", "")                         # zsh im Terminal: keine Kommentare
    chrome = {"name": "Google Chrome", "bundle_id": "com.google.Chrome"}
    drive = {"name": "Google Drive", "bundle_id": "com.google.drivefs"}
    assert mac_service_prefix("com.google.Chrome", [chrome, drive]) == "com.google.chrome"   # Drive behält seine
    assert mac_service_prefix("com.google.Chrome", [chrome]) == "com.google"
    assert mac_services("com.apple.Safari") == "" and mac_services("x; rm -rf /") == "" and mac_services("") == ""
    assert mac_uninstall({"name": "Evil", "bundle_id": "x; rm -rf /", "path": "/Applications/Evil.app"}).startswith("sudo rm")
    group = pkg_groups([{"id": "com.teamviewer.teamviewer"}, {"id": "com.teamviewer.remoteaudiodriver"}])[0]
    assert group["cmd"].startswith("V=com.teamviewer\n") and "pkgutil --forget" in group["cmd"]


@pytest.mark.skipif(not shutil.which("bash"), reason="bash fehlt")
def test_vendor_services_command_runs(tmp_path):
    """Den Befehl wirklich ausführen (bash, nachgebaute Mac-Umgebung): TeamViewer-Dienste, Helfer und Anmelde-Plugin
    weg, Einträge in der Anmeldung entfernt, fremde bleiben; lässt sich die Anmeldung nicht ändern, bleibt das Plugin."""
    import plistlib
    import subprocess
    import sys
    from syschecker_server.web import mac_services

    def setup(root):
        def touch(rel, data=b"<plist/>"):
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
        for rel in ("Library/LaunchDaemons/com.teamviewer.teamviewer_service.plist", "Library/LaunchDaemons/com.other.foo.plist",
                    "Library/LaunchAgents/com.teamviewer.teamviewer.plist", "home/Library/LaunchAgents/com.teamviewer.desktop.plist",
                    "home/Library/LaunchAgents/com.other.agent.plist", "Library/PrivilegedHelperTools/com.teamviewer.Helper",
                    "Library/PrivilegedHelperTools/com.other.Helper"):
            touch(rel)
        for name, bid in (("TeamViewerAuthPlugin", "com.teamviewer.TeamViewerAuthPlugin"), ("OtherPlugin", "com.other.x")):
            touch(f"Library/Security/SecurityAgentPlugins/{name}.bundle/Contents/Info.plist",
                  plistlib.dumps({"CFBundleIdentifier": bid}))
        touch("authdb.plist", plistlib.dumps({"mechanisms": ["builtin:prelogin", "TeamViewerAuthPlugin:start",
                                                             "loginwindow:login", "OtherPlugin:x"]}))

    py = sys.executable
    fakes = {
        "sudo": '#!/bin/bash\nexec "$@"\n',
        "launchctl": "#!/bin/bash\nexit 0\n",
        "systemextensionsctl": "#!/bin/bash\nexit 0\n",
        "defaults": f"#!{py}\nimport plistlib, sys\nprint(plistlib.load(open(sys.argv[2] + '.plist', 'rb'))[sys.argv[3]])\n",
        "security": '#!/bin/bash\ncase "$2" in read) cat "$AUTHDB" ;; write) [ -n "$FAIL_WRITE" ] && exit 1; cat > "$AUTHDB" ;; esac\n',
        "PlistBuddy": (f"#!{py}\nimport plistlib, sys\nverb, key = sys.argv[2].split(' ', 1)\npath = sys.argv[3]\n"
                       "d = plistlib.load(open(path, 'rb'))\nparts = key.lstrip(':').split(':')\n"
                       "if verb == 'Print':\n    v = d[parts[0]] if len(parts) == 1 else d[parts[0]][int(parts[1])]\n"
                       "    print('Array {\\n' + ''.join(f'    {x}\\n' for x in v) + '}' if isinstance(v, list) else v)\n"
                       "else:\n    del d[parts[0]][int(parts[1])]\n    plistlib.dump(d, open(path, 'wb'))\n")}
    bindir = tmp_path / "bin"
    bindir.mkdir()
    for name, text in fakes.items():
        (bindir / name).write_text(text)
        (bindir / name).chmod(0o755)
    for fail in ("", "1"):
        root = tmp_path / f"mac{fail or 0}"
        setup(root)
        cmd = (mac_services("com.teamviewer").replace("/usr/libexec/PlistBuddy", str(bindir / "PlistBuddy"))
               .replace('"$HOME/Library', '"$HOME/LIBX').replace("/Library/", f"{root}/Library/")
               .replace('"$HOME/LIBX', '"$HOME/Library'))
        (root / "cmd.sh").write_text(cmd)
        env = dict(os.environ, HOME=str(root / "home"), AUTHDB=str(root / "authdb.plist"), FAIL_WRITE=fail,
                   PATH=f"{bindir}:{os.environ['PATH']}")
        out = subprocess.run(["bash", str(root / "cmd.sh")], env=env, capture_output=True, text=True, timeout=60).stdout
        left = sorted(str(p.relative_to(root)) for p in root.rglob("*") if "teamviewer" in p.name.lower())
        mech = plistlib.loads((root / "authdb.plist").read_bytes())["mechanisms"]
        assert (root / "Library/LaunchDaemons/com.other.foo.plist").exists()
        assert (root / "home/Library/LaunchAgents/com.other.agent.plist").exists()
        assert (root / "Library/Security/SecurityAgentPlugins/OtherPlugin.bundle").exists()
        if not fail:
            assert left == [] and mech == ["builtin:prelogin", "loginwindow:login", "OtherPlugin:x"], (left, out)
        else:
            assert left == ["Library/Security/SecurityAgentPlugins/TeamViewerAuthPlugin.bundle"] and "ACHTUNG" in out
            assert "TeamViewerAuthPlugin:start" in mech
