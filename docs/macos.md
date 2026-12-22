# macOS-Clients

Macs (Notebooks, Arbeitsplätze) bindet syschecker **nur als Client** ein: keine Offline-Meldung, „nicht verbunden“
statt offline, Jobs ohne Wartungsfenster, verwaist nach N Tagen – wie Windows- und Linux-Clients (siehe
[clients.md](clients.md)). Eine Server-Rolle für Macs gibt es nicht.

> **Stand:** macOS-Agent 0.2.10-mac. Läuft auf einem ersten echten Mac (macOS 15, Apple-Chip): Installation, Inventar,
> Jobs, Mitteilungen. Auswertung der Befehlsausgaben, Signaturprüfung und Installationsskript sind zusätzlich mit
> nachgebildeten macOS-Befehlen getestet. Neue Funktionen bitte erst auf einem Test-Mac ausprobieren.

## Was der Agent braucht

- macOS 12 (Monterey) oder neuer, Intel oder Apple-Chip.
- **Keine Zusatzsoftware:** Der Agent ist ein Skript in *JavaScript for Automation* (`osascript -l JavaScript`, in
  macOS eingebaut) und nutzt nur Bordmittel (`curl`, `softwareupdate`, `system_profiler`, `socketfilterfw`,
  `fdesetup`, `dscl` …).
- Netz: HTTPS (443) zum syschecker-Server, auch über VPN. Kein offener Port auf dem Mac.

## Installieren

Am Mac im Terminal (fragt nach dem Admin-Passwort); den Befehl mit dem aktuellen Client-Token zeigt
*Clients → Agent per GPO* (Abschnitt „macOS-Clients“):

```sh
curl -fsSL https://syschecker.firma.lan/macos/install.sh | sudo sh -s -- --token ct_…
```

Per **MDM** (Jamf Pro, Intune, Mosyle, Kandji …): das Skript `https://<server>/macos/install.sh` als Skript
hinterlegen, Parameter `--token ct_…`, als root ausführen. Interne CA: steckt im Skript und landet in
`/Library/Application Support/syschecker/ca.crt` (der Agent nutzt sie für `curl --cacert`).

Was das Skript tut:

1. Agent nach `/Library/Application Support/syschecker/syschecker-agent.js` laden (Verzeichnis nur für root, 700).
2. Mit dem Token registrieren; Machine-ID = Hardware-UUID (`mac-…`), Name = lokaler Hostname.
3. `agent.json` (0600) mit Server-Adresse, Host-Token und öffentlichem Update-Schlüssel schreiben.
4. LaunchDaemon `/Library/LaunchDaemons/de.syschecker.agent.plist` (KeepAlive) laden.

**Freigabe:** wie bei Windows – steht der Mac aktiviert im AD (gebundene Macs) und meldet sich aus einem Client-Netz,
wird er automatisch freigegeben; sonst wartet er unter *Maschinen → Server* (Abschnitt „Freigabe“).

Aktualisieren (Registrierung bleibt): dasselbe ohne `--token`. Entfernen: `… | sudo sh -s -- --uninstall`.
Danach aktualisiert sich der Agent selbst (signiert, wie Linux und Windows; bei Clients automatisch).

Prüfen am Mac: `sudo launchctl print system/de.syschecker.agent`, Protokoll
`/Library/Application Support/syschecker/agent.log`. Jeder Job läuft als eigener Prozess; seine Ausgabe steht bis zur
Rückmeldung in `jobs/job-<Nr>.log`. Endet ein Job-Prozess ohne Ergebnis, meldet der Agent ihn nach 2 Minuten mit
dieser Ausgabe als fehlgeschlagen.

**Agent 0.2.0-mac aktualisieren:** Dort starteten Jobs unter launchd nicht (sie blieben auf „läuft“, auch
„Inventar aktualisieren“ und Mitteilungen). Weil auch das automatische Agent-Update ein Job ist, einmal von Hand
aktualisieren – derselbe Befehl wie bei der Installation, **ohne** `--token` (die Registrierung bleibt):
`curl -fsSL https://<server>/macos/install.sh | sudo sh`. Hängende Jobs danach unter *Jobs* abbrechen.

## Was gemeldet wird

| Bereich | Quelle |
|---|---|
| macOS-Version, Build, Kernel, Uptime | `sw_vers`, `uname`, `sysctl kern.boottime` |
| Modell, Chip, Seriennummer, RAM | `system_profiler SPHardwareDataType` |
| Programme | `system_profiler SPApplicationsDataType` (stündlich); Reiter *Programme* trennt nach Herkunft (`obtained_from`): **vom Benutzer installiert** (App Store, identifizierter Entwickler, unbekannte Herkunft; mit Pfad, sortierbar nach Name oder Herkunft) und eingeklappt die **Apple-Systemprogramme**. Gezählt werden Apps aus `/Applications`, `~/Applications`, `/System/Applications`, CoreServices und – direkt im Herstellerordner – unter `Application Support` (z. B. JDownloader: `~/Library/Application Support/JDownloader 2/`, mit Hinweis „außerhalb der Programme-Ordner“); was `system_profiler` nicht kennt, findet der Agent über eine Suche in diesen Ordnern (ab 0.2.4-mac). Je Programm gibt es den Befehl **„entfernen“** zum Kopieren (zuerst meldet er die **Hintergrunddienste des Herstellers** ab und löscht sie – LaunchDaemons und LaunchAgents mit dessen Kennung, z. B. `com.teamviewer.*`, Helfer unter `/Library/PrivilegedHelperTools` und **Anmelde-Plugins** unter `/Library/Security/SecurityAgentPlugins`; ein Anmelde-Plugin wird erst aus der Anmeldung ausgetragen (`security authorizationdb`, Eintrag `system.login.console`) und nur gelöscht, wenn es dort danach nicht mehr steht – sonst bleibt es mit Warnung, damit die Anmeldung am Mac nicht gestört wird; Systemerweiterungen meldet er nur, die entfernt man in den Systemeinstellungen; Apples eigene Dienste nie, und sind noch andere Programme desselben Herstellers installiert – etwa Google Drive neben Chrome –, nur die mit der Kennung des Programms selbst; dann App bzw. Herstellerordner, dazu Einstellungen, Caches, Logs unter `~/Library` anhand der Bundle-ID; Homebrew: `brew uninstall`, Installer-Pakete je Hersteller zusammengefasst – ein Befehl für alle Pakete, z. B. die acht von TeamViewer: Dienste, Helfer und Anmelde-Plugins des Herstellers wie oben, Dateien laut Quittung löschen, leere Herstellerordner aufräumen, `pkgutil --forget`; eine schon fehlende Quittung meldet er als „schon entfernt“ und macht weiter; liegt ein Deinstallationsprogramm des Herstellers bei, steht dessen `open`-Befehl daneben und ist der bessere Weg) – ausgeführt wird er nur von Hand im Terminal. **Größe** je Programm (ab 0.2.6-mac, `du -sk` mit niedriger Priorität; zwischengespeichert in `appsizes.json`, neu gemessen nur, was neu ist oder sich geändert hat – höchstens 60 je Stunde), Liste danach sortierbar. Mehrere auf einmal: Häkchen setzen, die Leiste unten fasst alles zu einem **Sammelbefehl** zusammen (einmal Passwort per `sudo -v`, dann je Eintrag nacheinander). Die Suche filtert alle Listen der Seite. – keine Helfer in Datencontainern (`group.is.workflow`, `com.apple.…`) und keine in andere Apps eingebetteten; Deinstallationshelfer („Uninstall …“, „… Uninstaller“) sind ausgeblendet, wenn das Programm selbst da ist (gleicher Ordner oder passender Name) – sonst steht der Programmname mit „nur Deinstallationsprogramm gefunden“ und statt „entfernen“ gibt es **„deinstallieren“** (`open …` startet das Deinstallationsprogramm des Herstellers – es räumt Dienste, Treiber und Anmelde-Plugins mit ab; einfach löschen würde diese zurücklassen). Gibt es eine App doppelt (Siri, Tipps), zählt die aus dem Programme-Ordner (ab 0.2.3-mac). **Selbst gebaute Apps** (Xcode-Build-Ordner `DerivedData`/`Archives`/`…/Build/Products/`, oder signiert mit Entwicklungszertifikat „Apple Development“ bzw. nur lokal „ad hoc“ – per `codesign -dv` geprüft) stehen getrennt unter *Selbst gebaut (Entwicklung)*, zählen nicht als installiert und nicht für veraltete Programme (ab 0.2.4-mac; Testläufer „…Tests-Runner“ auch bei älteren Agents) |
| Ausstehende Updates | `softwareupdate -l` (alle 6 Stunden und nach Update-Jobs) |
| Netzwerk, DNS, Gateway | `ifconfig`, `ipconfig getpacket` (DHCP – auch, ob DNS-Server und Suchdomänen vom DHCP-Server kommen oder fest eingetragen sind), `route`, `scutil --dns`; Kachel **Netzwerk** auf der Übersicht – mit Art der Verbindung (**WLAN**, **LAN**, VPN … aus `networksetup -listnetworkserviceorder`, ab 0.2.8-mac) und beim WLAN dem Netznamen (`ipconfig getsummary`; ohne Ortungsdienste-Freigabe verschweigt macOS ihn, dann bleibt er leer) |
| Lauschende Ports mit Programm | `lsof -iTCP -sTCP:LISTEN -iUDP`, `ps` |
| Firewall | `socketfilterfw` (an/aus, alles blockieren, Tarnmodus, signierte Software, Programmregeln) |
| FileVault, Gatekeeper, SIP, Gastzugang, automatische Anmeldung | `fdesetup`, `spctl`, `csrutil`, `defaults` |
| MDM-Einschreibung, SSH, Bildschirmfreigabe | `profiles status`, `launchctl print` |
| Konten (UID ab 500) und Admins | `dscl` |
| Automatische Updates | `defaults read com.apple.SoftwareUpdate` (verwaltete MDM-Einstellung hat Vorrang) |
| Angemeldeter Benutzer | `stat -f %Su /dev/console` |
| Sicherheitsprotokoll (nur wenn am Server eingeschaltet) | `log show --style ndjson` mit festem Filter: sshd, sudo, fehlgeschlagene Anmeldung (opendirectoryd), Konten (sysadminctl) – siehe [log-weiterleitung.md](log-weiterleitung.md#sicherheitsprotokolle-der-hosts) |

## Autostart, Berechtigungen und mehr (ab 0.2.4-mac)

Stündlich liest der Agent zusätzlich – nur lesend, nichts wird geändert:

| Was | Wo zu sehen | Quelle |
|---|---|---|
| **Anmelde- und Hintergrundobjekte** (wie *Systemeinstellungen → Allgemein → Anmeldeobjekte*) | Reiter *Autostart* | `sfltool dumpbtm` (macOS 13+) |
| **LaunchAgents/LaunchDaemons** in `/Library/LaunchDaemons`, `/Library/LaunchAgents`, `~/Library/LaunchAgents` mit Programm, Startart und **Signatur** (Entwickler, Team-ID, „nicht signiert“) – Apples eigene unter `/System` nicht | Reiter *Autostart* | `plutil`, `codesign -dv` |
| **Berechtigungen** (Festplattenvollzugriff, Bedienungshilfen, Bildschirmaufnahme, Eingabeüberwachung, Kamera, Mikrofon, Automation, Ordner, Kontakte …) je Programm und Benutzer | Reiter *Berechtigungen* | TCC-Datenbanken mit `sqlite3` – **nur mit Festplattenvollzugriff**, siehe unten |
| **Akku**: Ladestand (groß), Zustand, Akkuleistung (verbliebene Kapazität gegenüber neu), Ladezyklen | Übersicht → Akku & Zubehör | `system_profiler SPPowerDataType` |
| **Time Machine**: eingerichtet, automatisch, Ziele, letzte Sicherung (grün < 2 Tage, gelb < 7, rot älter) | Übersicht → System | `defaults read com.apple.TimeMachine`, `tmutil` |
| **Startsicherheit**: Apple-Chip *volle/reduzierte/eingeschränkte Sicherheit*; Intel Secure Boot und Firmware-Passwort | Übersicht → System | `bputil -d` bzw. `nvram`, `firmwarepasswd -check` |
| **Konfigurationsprofile** (Gerät und Benutzer) mit Organisation und Kennung | Reiter *Sicherheit* | `profiles show -all` |
| **Browser-Erweiterungen**: Safari (inkl. Inhaltsblocker), Chrome, Edge, Brave, Chromium, Vivaldi, Arc, Opera, **Firefox** – je Benutzer und Profil, mit Version; nach Browser gruppiert | Reiter *Programme* | `pluginkit` (Safari, als angemeldeter Benutzer), `manifest.json` der Chromium-Browser, `extensions.json` von Firefox (ohne eingebaute) |
| **Homebrew**: Pakete (auf Wunsch installiert, Abhängigkeiten eingeklappt), Dienste per `brew services`, Casks mit Hinweis auf neuere Version (Homebrew-Katalog) | Reiter *Programme* | Ordner `/opt/homebrew` bzw. `/usr/local` (`Cellar`, `Caskroom`, `INSTALL_RECEIPT.json`) – `brew` selbst wird nicht ausgeführt |
| **Mit dem Installer installiert** (`.pkg`, z. B. MySQL, Treiber, VPN-/Sicherheits-Agenten) mit Version, Datum, Ort – ohne Apples eigene | Reiter *Programme* | `pkgutil --pkgs`, `pkgutil --pkg-info` |
| **Freigaben**: SSH, Bildschirmfreigabe, Entfernte Verwaltung, Datei-, Internet- und Druckerfreigabe | Übersicht → System | `launchctl print-disabled`, `cupsctl`, NAT-Einstellung |
| **Löschbarer Speicher** (iCloud-Dateien, Caches, lokale Time-Machine-Snapshots): „dazu X löschbar“ bei Laufwerke und in der Meldung „Platte voll“ – die Warnung richtet sich weiter nach dem wirklich freien Platz | Übersicht → Laufwerke, Zustand | macOS-Volumenwerte (verfügbar für wichtige Daten minus verfügbar) |
| **Ohne schreibgeschützte Volumes:** Systemabbilder (Xcode-Simulatoren unter `/Library/Developer/`, Cryptex-Abbilder unter `/private/var/run/com.apple.security.cryptexd/`) und eingehängte `.dmg`-Installer sind immer fast voll, laufen aber nie voll – sie zählen nicht als Laufwerke, keine Warnung, keine Prognose (ab 0.2.7-mac alle schreibgeschützten Volumes laut `mount`; der Server verwirft die Abbild-Pfade auch von älteren Agents) | – | `df -kP`, `mount` |
| **Bluetooth** (an/aus, verbundene und gekoppelte Geräte) und **Drucker** (Standarddrucker, Adresse ohne Zugangsdaten) | Übersicht → Hardware | `system_profiler SPBluetoothDataType`, `lpstat` |

### Berechtigungen und Festplattenvollzugriff – abwägen

macOS schützt die Berechtigungsdatenbank (TCC) auch vor root. Der Agent kann sie nur lesen, wenn er
**Festplattenvollzugriff** hat. Der Agent ist aber ein Skript, das über `/usr/bin/osascript` läuft – macOS vergibt
den Zugriff an **`osascript`**, nicht an das Skript. Dann hätte **jedes** `osascript` auf dem Mac Festplattenvollzugriff,
auch eines, das ein Schadprogramm startet. Ohne den Zugriff zeigt der Reiter *Berechtigungen* „nicht lesbar“ – alles
andere funktioniert trotzdem.

Wer die Berechtigungen zentral sehen muss: nur auf **verwalteten Macs per MDM** mit einem Profil *Privacy Preferences
Policy Control* (PPPC) – Identifier `/usr/bin/osascript`, Identifier-Typ *path*, Code Requirement
`identifier "com.apple.osascript" and anchor apple`, Dienst `SystemPolicyAllFiles` = erlauben. Von Hand ginge es unter
*Systemeinstellungen → Datenschutz & Sicherheit → Festplattenvollzugriff* (+, `/usr/bin/osascript` mit ⌘⇧G) – davon raten
wir ab.

## Sicherheit und Updates

- **Grundschutz** mit eigenen macOS-Prüfungen: Firewall, FileVault, Gatekeeper, Systemintegritätsschutz,
  Gastzugang, automatische Anmeldung, automatische Updates – dazu wie überall Sicherheitsupdates, Neustart,
  Support-Ende, Lücken, unverschlüsselte Dienste. Fix-Knöpfe: Firewall an, Gastzugang aus, Gatekeeper an,
  automatische Anmeldung aus (FileVault lässt sich nicht ohne Benutzer einschalten – Hinweis statt Fix).
- **Sicherheitslücken:** Apple kennzeichnet Sicherheitsupdates nicht eigens. Als Sicherheitsupdate zählen empfohlene
  Updates, Sicherheits-Antworten (RSR/BSI) und XProtect; jedes ausstehende ist eine offene Lücke mit Link auf die
  Apple-Sicherheitshinweise (CVEs liefert `softwareupdate` nicht). Ein komplettes macOS-Update (auch Punkt-Updates wie
  15.3) ist ein eigenes Systemupdate und zählt ab 0.2.10-mac als normales Update, nicht als Sicherheitsupdate.
- **Support-Ende:** eingebaut sind nur abgelaufene Versionen (macOS 11–13); aktuelle Daten kommen vom täglichen
  Abgleich mit endoflife.date. Apple nennt selbst keine Termine.
- **Updates installieren** (Job „Updates installieren“, auch per Zeitplan/Rollout): `softwareupdate --install`.
  „Nur Sicherheitsupdates“ installiert gezielt die Sicherheitsupdates (ab 0.2.10-mac je Label statt `--recommended`,
  das auch komplette macOS-Updates mitnahm). **Wichtig:** Auf Macs mit **Apple-Chip** brauchen macOS-Updates die
  Bestätigung eines Benutzers oder ein MDM. Bei „alle Updates“ installiert der Job deshalb den Rest (Safari, Programme
  …) und lädt das macOS-Update nur herunter (`softwareupdate --download`) – der Benutzer installiert es danach in
  wenigen Minuten unter *Systemeinstellungen → Allgemein → Softwareupdate*; das Ergebnis nennt es unter
  „Heruntergeladen“. Vorher lief `softwareupdate` stundenlang, fragte nach dem Passwort und brach ab. Intel-Macs
  installieren alles. Fortschrittszeilen fasst der Job auf den letzten Stand zusammen, lange Ausgaben behalten Anfang
  und Ende (Ergebnis und Fehler stehen am Schluss).
  Für macOS-Updates auf Apple-Chip-Macs ist das MDM (Declarative Device Management) der richtige Weg.
- **Neustart:** der angemeldete Benutzer bekommt vorher eine Mitteilung (Vorwarnzeit aus den Client-Einstellungen).
- **Ohne MDM bleibt es analog:** macOS-Updates auf Apple-Chip-Macs und Programm-Updates installiert der Benutzer. Damit es nicht liegen bleibt: Knopf **„Benutzer erinnern“** (Reiter Updates, oder flottenweit unter *Veraltete Programme*) schickt ihm eine Mitteilung mit den ausstehenden Updates (Job `mac_notify`) – ab Agent 0.2.1-mac **je Programm eine
  kurze Mitteilung** („Update: Firefox – 128.0 → 131.0 · bitte aktualisieren“, macOS-Updates als eigene, höchstens 8,
  der Rest gesammelt). macOS kürzt lange Mitteilungen ab, und ein Klick auf eine Skript-Mitteilung öffnet nur den
  (leeren) Skripteditor – das lässt sich ohne eigene, signierte App nicht ändern. Per API: `mac_notify` mit
  `message` und optional `items` (bis 10 × `{title, message}`).
- **Veraltete Programme** (Chrome, Firefox, Zoom, VLC …) erkennt der Server über den öffentlichen Homebrew-Katalog (neu geladen standardmäßig alle 2 Stunden, einstellbar; Programme, die Homebrew nicht kennt, fehlen; Abgleich über den Programmnamen – Apples eigene Programme bleiben außen vor, die kommen über die Softwareupdates) – siehe [clients.md](clients.md#veraltete-programme).
- **Automatische Updates einschalten** (Job/Fix): setzt prüfen, laden, Sicherheits-Antworten, macOS-Updates und
  App-Store-Updates. Ein MDM-Profil überschreibt das.
- **Firewall-Auswertung:** die macOS-Firewall arbeitet je Programm. „Von außen“ wertet „alle blockieren“, die
  Programmregeln und „signierte Software automatisch zulassen“ aus; pf-Regeln werden nicht berücksichtigt.

## Jobs, die der macOS-Agent ausführt

`refresh`, `upgrade`, `reboot`, `agent_update` (nur mit gültiger Ed25519-Signatur, kein Downgrade), `verify`
(launchd-Dienste, Ports, URLs), `autoupdate_set`, `diagnose` (nur lesend: Systemprotokoll, Softwareupdate, Netzwerk,
DNS, Firewall, Zeit, Agent, Laufwerke, ein launchd-Dienst) und `mac_harden` (`firewall_on`, `stealth_on`,
`guest_off`, `gatekeeper_on`, `autologin_off`) und `mac_notify` (Mitteilung an den Benutzer). Alles andere lehnt der Agent ab; Programme installiert syschecker
auf Macs nicht (dafür MDM oder App Store).

## API

| Aufruf | Zweck |
|---|---|
| `GET /macos/install.sh` | Installationsskript (öffentlich, enthält kein Geheimnis; Token als Parameter) |
| `GET /macos/syschecker-agent.js` · `GET /macos/syschecker-agent.js.sig` · `GET /macos/agent-version` | Agent, Signatur, Version |
| `GET /api/v1/clients/enroll` | Client-Token mit `macos_oneliner` |
| `GET /api/v1/clients?filter=macos` | nur Macs |
| `POST /api/v1/hosts/{id}/jobs` mit `{"type": "mac_harden", "params": {"action": "firewall_on"}}` | Härtung |
