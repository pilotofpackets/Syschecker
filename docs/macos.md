# macOS-Clients

Macs (Notebooks, Arbeitsplätze) bindet syschecker **nur als Client** ein: keine Offline-Meldung, „nicht verbunden“
statt offline, Jobs ohne Wartungsfenster, verwaist nach N Tagen – wie Windows- und Linux-Clients (siehe
[clients.md](clients.md)). Eine Server-Rolle für Macs gibt es nicht.

> **Stand:** macOS-Agent 0.2.3-mac. Läuft auf einem ersten echten Mac (macOS 15, Apple-Chip): Installation, Inventar,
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
„Inventar neu melden“ und Mitteilungen). Weil auch das automatische Agent-Update ein Job ist, einmal von Hand
aktualisieren – derselbe Befehl wie bei der Installation, **ohne** `--token` (die Registrierung bleibt):
`curl -fsSL https://<server>/macos/install.sh | sudo sh`. Hängende Jobs danach unter *Jobs* abbrechen.

## Was gemeldet wird

| Bereich | Quelle |
|---|---|
| macOS-Version, Build, Kernel, Uptime | `sw_vers`, `uname`, `sysctl kern.boottime` |
| Modell, Chip, Seriennummer, RAM | `system_profiler SPHardwareDataType` |
| Programme | `system_profiler SPApplicationsDataType` (stündlich); Reiter *Programme* trennt nach Herkunft (`obtained_from`): **vom Benutzer installiert** (App Store, identifizierter Entwickler, unbekannte Herkunft; mit Pfad, sortierbar nach Name oder Herkunft) und eingeklappt die **Apple-Systemprogramme**. Gezählt werden nur Apps aus `/Applications`, `~/Applications`, `/System/Applications` und CoreServices – keine Helfer in Datencontainern (`group.is.workflow`, `com.apple.…`) und keine in andere Apps eingebetteten; Deinstallationshelfer („Uninstall …“, „… Uninstaller“) sind ausgeblendet. Gibt es eine App doppelt (Siri, Tipps), zählt die aus dem Programme-Ordner (ab 0.2.3-mac) |
| Ausstehende Updates | `softwareupdate -l` (alle 6 Stunden und nach Update-Jobs) |
| Netzwerk, DNS, Gateway | `ifconfig`, `ipconfig getpacket` (DHCP – auch, ob DNS-Server und Suchdomänen vom DHCP-Server kommen oder fest eingetragen sind), `route`, `scutil --dns`; Kachel **Netzwerk** auf der Übersicht |
| Lauschende Ports mit Programm | `lsof -iTCP -sTCP:LISTEN -iUDP`, `ps` |
| Firewall | `socketfilterfw` (an/aus, alles blockieren, Tarnmodus, signierte Software, Programmregeln) |
| FileVault, Gatekeeper, SIP, Gastzugang, automatische Anmeldung | `fdesetup`, `spctl`, `csrutil`, `defaults` |
| MDM-Einschreibung, SSH, Bildschirmfreigabe | `profiles status`, `launchctl print` |
| Konten (UID ab 500) und Admins | `dscl` |
| Automatische Updates | `defaults read com.apple.SoftwareUpdate` (verwaltete MDM-Einstellung hat Vorrang) |
| Angemeldeter Benutzer | `stat -f %Su /dev/console` |
| Sicherheitsprotokoll (nur wenn am Server eingeschaltet) | `log show --style ndjson` mit festem Filter: sshd, sudo, fehlgeschlagene Anmeldung (opendirectoryd), Konten (sysadminctl) – siehe [log-weiterleitung.md](log-weiterleitung.md#sicherheitsprotokolle-der-hosts) |

## Sicherheit und Updates

- **Grundschutz** mit eigenen macOS-Prüfungen: Firewall, FileVault, Gatekeeper, Systemintegritätsschutz,
  Gastzugang, automatische Anmeldung, automatische Updates – dazu wie überall Sicherheitsupdates, Neustart,
  Support-Ende, Lücken, unverschlüsselte Dienste. Fix-Knöpfe: Firewall an, Gastzugang aus, Gatekeeper an,
  automatische Anmeldung aus (FileVault lässt sich nicht ohne Benutzer einschalten – Hinweis statt Fix).
- **Sicherheitslücken:** Apple kennzeichnet Sicherheitsupdates nicht eigens. Als Sicherheitsupdate zählen empfohlene
  Updates, Sicherheits-Antworten (RSR/BSI), XProtect und macOS-Updates; jedes ausstehende ist eine offene Lücke mit
  Link auf die Apple-Sicherheitshinweise (CVEs liefert `softwareupdate` nicht).
- **Support-Ende:** eingebaut sind nur abgelaufene Versionen (macOS 11–13); aktuelle Daten kommen vom täglichen
  Abgleich mit endoflife.date. Apple nennt selbst keine Termine.
- **Updates installieren** (Job „Updates installieren“, auch per Zeitplan/Rollout): `softwareupdate --install`
  (`--recommended` bei „nur Sicherheitsupdates“). **Wichtig:** Auf Macs mit **Apple-Chip** brauchen macOS-Updates die
  Bestätigung eines Benutzers oder ein MDM – der Job installiert, was ohne geht (Safari, XProtect …), und meldet den
  Rest. Für macOS-Updates auf Apple-Chip-Macs ist das MDM (Declarative Device Management) der richtige Weg.
- **Neustart:** der angemeldete Benutzer bekommt vorher eine Mitteilung (Vorwarnzeit aus den Client-Einstellungen).
- **Ohne MDM bleibt es analog:** macOS-Updates auf Apple-Chip-Macs und Programm-Updates installiert der Benutzer. Damit es nicht liegen bleibt: Knopf **„Benutzer erinnern“** (Reiter Updates, oder flottenweit unter *Veraltete Programme*) schickt ihm eine Mitteilung mit den ausstehenden Updates (Job `mac_notify`) – ab Agent 0.2.1-mac **je Programm eine
  kurze Mitteilung** („Update: Firefox – 128.0 → 131.0 · bitte aktualisieren“, macOS-Updates als eigene, höchstens 8,
  der Rest gesammelt). macOS kürzt lange Mitteilungen ab, und ein Klick auf eine Skript-Mitteilung öffnet nur den
  (leeren) Skripteditor – das lässt sich ohne eigene, signierte App nicht ändern. Per API: `mac_notify` mit
  `message` und optional `items` (bis 10 × `{title, message}`).
- **Veraltete Programme** (Chrome, Firefox, Zoom, VLC …) erkennt der Server über den öffentlichen Homebrew-Katalog (neu geladen standardmäßig alle 2 Stunden, einstellbar; Programme, die Homebrew nicht kennt, fehlen) – siehe [clients.md](clients.md#veraltete-programme).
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
