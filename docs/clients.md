# Clients (Arbeitsplätze, Laptops)

syschecker unterscheidet **Server** und **Clients**. Server sollen immer laufen – fällt einer aus, gibt es sofort eine Meldung. Clients sind Arbeitsplätze und Laptops, die abends aus sind, im Homeoffice per VPN hängen oder wochenlang im Schrank liegen. Für sie gelten eigene Regeln, und sie haben eine eigene Seite (*Maschinen → Clients*) und eigene Kacheln auf der Seite *Maschinen → Server*. In Zahlen, Meldungen und der Server-Übersicht tauchen sie nicht auf.

Mit Proxmox haben Clients nichts zu tun: kein Sicherheitsnetz-Snapshot, keine VM-Ansicht.

## Rolle: Server oder Client

Jeder Host hat eine Rolle. Automatisch bestimmt wird sie in dieser Reihenfolge:

1. Windows-Server-Edition → **Server**
2. über das **Client-Token** registriert (GPO-Skript, SSH-Push) → **Client**
3. einer Proxmox-VM zugeordnet → **Server**
4. Windows 10/11 → **Client**
5. eine Adresse liegt in einem der **Client-Netze** → **Client**
6. sonst → **Server**

Von Hand ändern: Host-Seite → *Rolle* (Server, Client oder wieder „automatisch“), per API `POST /api/v1/hosts/{id}/role` mit `{"role": "client"}`. Eine von Hand gesetzte Rolle bleibt, bis du sie auf „automatisch“ zurückstellst.

Die **Client-Netze** stehen unten auf der Seite *Clients* (Admins), z. B. `10.50.0.0/16` – je Zeile ein Netz. Nach dem Speichern werden alle Rollen neu bestimmt.

## Regeln für Clients

| | Server | Client |
|---|---|---|
| Offline | Meldung nach `SYSCHECKER_OFFLINE_AFTER` | keine Meldung – Status „nicht verbunden“ ist normal |
| Ping | ja | nein (wechselnde Adressen per DHCP, Laptops unterwegs) |
| lange nicht gemeldet | – | **verwaist** nach 30 Tagen (einstellbar): eine Meldung „Client hat sich lange nicht gemeldet“, wieder scharf, sobald er sich meldet |
| Jobs | warten auf das Wartungsfenster | gehen raus, **sobald sich der Client meldet**. War er offline, als ein Zeitplan- oder Rollout-Job fällig wurde (zugeklappt, unterwegs), läuft der Job erst **5 Minuten nach dem Wiederkommen** (einstellbar: *Einstellungen → Clients → Nach dem Wiederkommen*, 0 = sofort; „sofort“-Aufträge immer direkt); die Jobliste zeigt „Client offline“ bzw. „startet um …“. Nach 14 Tagen ohne Abholung verfallen sie (Status „abgebrochen“, Grund im Job) |
| Neustart | wie geplant | mindestens **10 Minuten Vorwarnung** (einstellbar). Windows zeigt die Meldung als Hinweisfenster, Linux als Desktop-Benachrichtigung und in Terminals |
| Updates nach Plan | Zeitplan, ggf. mit Snapshot | derselbe Zeitplan – der Job wartet, bis der Client online ist |
| Agent-Updates | per Knopf, Zeitplan oder Welle | **automatisch** (abschaltbar), sobald eine neue signierte Version da ist |

Die Agents melden sich nach dem Aufwachen aus dem Ruhezustand und nach dem Verbinden mit dem Netz bzw. VPN sofort (Linux-Agent ab 0.10.0, Windows-Agent ab 0.11.0-win, macOS-Agent).

**Unterwegs:** Der Agent braucht den syschecker-Server. Laptops außerhalb des Büros melden sich, sobald das VPN steht. Ohne VPN sammeln sie nichts an; beim nächsten Kontakt kommt der aktuelle Stand.

## Standard-Team für Clients

Unter *Maschinen → Teams* legt **Neue Regel** fest, welche Maschinen automatisch zu einem Team gehören. Für ein
Standard-Team genügt die Rolle *Clients*; genauer geht es mit:

| Merkmal | Beispiel |
|---|---|
| Rolle | Clients |
| System | Windows, macOS, iPhone/iPad, Linux |
| Name | regulärer Ausdruck, Groß-/Kleinschreibung egal: `^nb-ber-` (beginnt mit), `-dev$` (endet auf), `^nb-\d{3}$` (genau drei Ziffern) |
| Tag | `technik` |
| Netz | `192.0.2.0/24` – zählt mit der Hauptadresse der Maschine |

Innerhalb eines Merkmals reicht ein Treffer, mehrere Merkmale müssen alle zutreffen. Die Vorschau im Formular zeigt sofort,
wen die Regel trifft. Ausdrücke mit mehr als vier Wiederholungen (`*`, `+`, `?`) oder wiederholten Klammern wie `(a+)+`
lehnt syschecker ab, weil sie sehr lange rechnen können.

Welches Team gilt, entscheidet sich in dieser Reihenfolge:

1. direkt an der Maschine eingetragen (*Verantwortlich → Bearbeiten*),
2. über eine Gruppe mit Team,
3. die erste passende Regel von oben – das Standard-Team gehört deshalb ans Ende.

Nichts davon wird in die Maschine geschrieben: Neue Maschinen und geänderte Regeln gelten sofort. API: `GET`/`POST
/api/v1/team-rules`, `PUT`/`DELETE /api/v1/team-rules/{id}`, `PUT /api/v1/team-rules/order` mit `{"ids": [2, 1]}`.

## Server und Clients getrennt steuern

Überall, wo Hosts ausgewählt werden, gibt es zusätzlich die Auswahl **Rolle: Server und Clients / nur Server / nur Clients**:

- **Massenaktion** unter *Updates & Jobs → Jobs* (eingeklappt über der Jobliste): Rolle „nur Server“ (Standard), „nur Clients“ oder beide; der Link auf der Seite *Clients* wählt „nur Clients“ vor,
- **Zeitpläne** (z. B. „Sicherheitsupdates, nur Clients, täglich 12:00“ und „…, nur Server, Sonntag 03:00 im Wartungsfenster“),
- **Rollouts** und **Änderungen** (NTP/DNS/Benutzer),
- per API: Feld `role` (`server`, `client`, leer = beide) bei `POST /api/v1/jobs/bulk`, `/schedules`, `/rollouts`, `/changes`.

Der **Patch-Bericht** weist Server und Clients getrennt aus (Erfüllungsgrad je Rolle, im PDF je eine Tabelle, im CSV die Spalte „Rolle“) oder zeigt nur eine Rolle (`?role=server|client`, im Zeitplan „Patch-Bericht“ über die Rollenauswahl).

**Meldungen nur für Server:** Unter *Verwaltung → Benachrichtigungen → Dienst → Was wird gemeldet?* hat jedes Ereignis je ein Häkchen für Server und Clients. So meldet ein Dienst z. B. „Festplatte fast voll“ nur bei Servern. Dass ein Client aus ist oder sich nicht meldet, löst nie „Host meldet sich nicht mehr“ aus. API: `client_events` je Kanal in `PUT /api/v1/settings/notify`.

**Neustart-Hinweis unter Linux:** Vor einem Neustart mit Vorwarnung bekommen grafisch angemeldete Benutzer (GNOME, KDE … über systemd-logind) eine Desktop-Benachrichtigung („Neustart in N Minuten – bitte Arbeit speichern“, braucht `notify-send`, Paket `libnotify-bin` bzw. `libnotify`); Terminals bekommen weiterhin die Meldung von `shutdown`.

## Clients aufnehmen

### Windows: Agent per GPO

*Maschinen → Clients → per GPO-Skript (Anleitung)* (nur Admins) zeigt alle Schritte und bietet das fertige Skript `syschecker-gpo.ps1` zum Download – mit Server-Adresse, **Client-Token** und ggf. interner CA. Es läuft als Computer-Startskript bei jedem Start als SYSTEM und:

- installiert den Agent und registriert ihn mit dem Client-Token, wenn er fehlt,
- repariert ihn, wenn Datei oder geplante Aufgabe fehlen (die Registrierung bleibt),
- schaltet die Aufgabe wieder ein, wenn sie deaktiviert wurde,
- lädt ihn neu, wenn er älter ist als die Version am Server (`/windows/agent-version`); dazwischen aktualisiert sich der Agent auf Clients selbst (signiert).

Kurzfassung der Einrichtung:

1. **Das GPO-Skript in eine Freigabe legen, die nur Domänencomputer lesen dürfen** (z. B. `\\dateiserver\syschecker$`). Es enthält das Client-Token, deshalb **nicht in SYSVOL ablegen** (SYSVOL ist für alle Domänenbenutzer lesbar).
2. GPO an die OU der Arbeitsplätze: *Computerkonfiguration → Richtlinien → Windows-Einstellungen → Skripts → Starten → Reiter „Skripts“*: Programm `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe`, Parameter `-NoProfile -NonInteractive -ExecutionPolicy Bypass -File \\dateiserver\syschecker$\syschecker-gpo.ps1`.
3. *Administrative Vorlagen → System → Anmelden → „Beim Neustart … immer auf das Netzwerk warten“* aktivieren.
4. Testen: `gpupdate /force`, neu starten, Protokoll `C:\ProgramData\syschecker\gpo.log`.

Das Client-Token lässt sich dort neu erzeugen (danach das Skript austauschen); registrierte Clients sind davon nicht betroffen. Per API: `GET /api/v1/clients/enroll`, `GET /api/v1/clients/gpo-script`, `POST /api/v1/clients/token/rotate`.

### Automatische Freigabe

Registriert sich ein Rechner mit dem Client-Token, wird er **sofort aufgenommen**, wenn

- sein Computerkonto **aktiviert im AD** steht (der AD-Abgleich unter *Verwaltung → Erkennung* muss eingerichtet sein) und
- die Anfrage aus einem **Client-Netz** kommt (VPN-Adressbereich mit eintragen; ohne Client-Netze entfällt die Prüfung).

Sonst wartet er auf der Seite *Maschinen → Server* auf eine Freigabe; der Grund steht in der Meldung „Host wartet auf Freigabe“. Abschaltbar unter *Clients → Einstellungen* („automatisch freigeben“) – dann wartet jede Client-Registrierung. Ein bereits bekannter Rechner ohne sein bisheriges Token wartet immer.

### Linux: SSH-Push

*Gefundene Geräte → „per SSH aufnehmen“* oder *Clients → SSH-Push* (`/clients/push`, Operatoren):

1. Adresse, Port und Benutzer (root oder ein Benutzer mit sudo) eingeben → **Server-Schlüssel abrufen**. syschecker zeigt den Fingerprint; vergleiche ihn mit dem Ziel (`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`).
2. Anmelden mit dem **syschecker-Schlüssel** (öffentlicher Teil steht auf der Seite – beim Zielbenutzer in `~/.ssh/authorized_keys`, z. B. per Image oder Ansible) und/oder einem **Passwort**. Das Passwort dient für Anmeldung und `sudo`, wird nur für diesen Vorgang benutzt und **nicht gespeichert** (auch nicht im Protokoll).
3. syschecker führt `install.sh` mit einem **Einmal-Token** (Rolle Client, 2 h gültig) aus. Der Host kommt als Client herein und ist sofort freigegeben.

Der Server-Schlüssel wird gepinnt – ändert er sich zwischen Abruf und Push, bricht die Verbindung ab. Als **fremd** markierte Geräte sind gesperrt. Jeder Vorgang steht im Audit-Log und mit Ausgabe auf der Seite. Benötigt `ssh` und `ssh-keyscan` (OpenSSH-Client) auf dem syschecker-Server; auf dem Ziel `curl` oder `wget`.

Ohne SSH: `curl -fsSL 'https://<syschecker>/install.sh?token=<Client-Token>' | sudo sh` – solche Linux-Clients stehen meist nicht im AD und warten deshalb auf eine Freigabe.

### macOS

Einzeiler im Terminal oder dasselbe Skript per MDM (Jamf, Intune …): `curl -fsSL https://<syschecker>/macos/install.sh | sudo sh -s -- --token <Client-Token>`. Macs sind immer Clients; automatische Freigabe wie bei Windows (aktiviert im AD + Client-Netz). Alles Weitere: [macos.md](macos.md).

**iPhone und iPad** nimmt der Gerätemodus der syschecker-App auf (QR-Code unter *Maschinen aufnehmen*): iOS-Version,
Code-Sperre, Erinnerung per Mitteilung – [ios.md](ios.md).

## Veraltete Programme

*Software → Veraltete Programme* listet für Windows- und macOS-Rechner Programme, für die es eine neuere Version gibt – flottenweit je Programm und auf jeder Host-Seite (Reiter „Updates“).

| | Windows | macOS |
|---|---|---|
| Woher | Der Agent fragt **winget** (`winget upgrade`, standardmäßig alle 2 Stunden, nach Update-Jobs sofort) – Versionen aus dem Herstellerkatalog von Microsoft | Der Server lädt den öffentlichen **Homebrew-Katalog** (`formulae.brew.sh`, standardmäßig alle 2 Stunden) und vergleicht bei jedem Bericht eines Macs |
| Aktualisieren | Knopf „Ausgewählte/alle aktualisieren“ bzw. flottenweit „Windows aktualisieren“ → Job `app_update` (`winget upgrade --id … --silent`) | ohne MDM macht das der Benutzer: Knopf „Benutzer erinnern“ → Mitteilung am Mac mit den ausstehenden Updates (Job `mac_notify`) |
| Grenzen | winget läuft unter SYSTEM und sieht für alle Benutzer installierte Programme; nur für einen Benutzer installierte (z. B. Zoom im Profil) fehlen. Windows Server 2022 ohne winget: keine Liste | Vergleich über den Programmnamen; Programme, die Homebrew nicht kennt, fehlen. Apple-Programme kommen über Softwareupdate |

Beide Abstände (1–24 Stunden) stehen unten auf der Seite (*Einstellungen*) bzw. in der API (`winget_hours`, `cask_hours`); die Windows-Agents bekommen den Abstand mit der Antwort auf ihren nächsten Bericht (ab 0.13.1-win). Die Grenzen stehen auch als Hinweis auf der Seite und den Host-Seiten.

**Als Sicherheitslücke** zählen standardmäßig nur **riskante** Programme – Browser, PDF-Reader, Java, Zoom/Teams/Webex, Fernwartung (AnyDesk, TeamViewer), VPN-Clients, Packer, Office-Pakete … Die Muster-Liste (ein Muster je Zeile, ganzes Wort im Namen) steht unten auf der Seite und ist änderbar; wahlweise zählen alle veralteten Programme. Lücken erscheinen wie alle anderen unter *Sicherheit → Sicherheitslücken*, mit Meldung „Neue bekannte Sicherheitslücke“.

API: `GET /api/v1/apps/outdated`, `GET /api/v1/hosts/{id}/apps/outdated`, `POST /api/v1/apps/outdated/update` bzw. `/remind` mit `{"name": "Google Chrome"}`, `GET`/`PUT /api/v1/settings/appupdates`, `POST /api/v1/apps/catalog/sync`.

## Gefundene Geräte (AD, DHCP)

*Maschinen → Gefundene Geräte* listet Rechner aus dem **Active Directory** und den **DHCP-Leases** – mit Name, IP, MAC, Betriebssystem (AD), Hersteller (OPNsense), Quelle, zuletzt gesehen und ob schon ein Agent läuft. Ansichten: ohne Agent, im AD ohne Agent, mit Agent, ignoriert, fremd. Geräte werden **nur aufgelistet, nie angefasst**. Je Gerät: ignorieren (z. B. Drucker), als **fremd** markieren (nie ein Agent, kein SSH-Push) oder per SSH aufnehmen. Neue Geräte ohne Agent werden gemeldet („Neues Gerät im Netz“, nicht beim ersten Abgleich).

Zusammengeführt wird über die MAC (DHCP) bzw. den Rechnernamen (AD); meldet sich ein Agent, wird das Gerät über MAC oder Namen mit dem Host verknüpft. DHCP-Leases werden standardmäßig nur aus den Client-Netzen übernommen.

### Quellen einrichten (*Verwaltung → Erkennung (AD, DHCP)*, Admins)

Alle Quellen lassen sich **gleichzeitig** nutzen (z. B. AD + Windows-DHCP auf den Domänencontrollern + OPNsense + Kea); Geräte werden über MAC bzw. Rechnernamen zu einem Eintrag zusammengeführt, die Spalte „Quelle“ zeigt, wer sie kennt. Von jeder DHCP-Quelle gehen **beliebig viele Instanzen** – mehrere Windows-DHCP-Server, mehrere Kea-Server, mehrere OPNsense-Firewalls (z. B. je Standort eine). Jede Kea-/OPNsense-Instanz hat einen Namen (z. B. `fw-berlin`; leer = aus der Adresse), eigene Zugangsdaten, ein eigenes Häkchen und einen eigenen Test-Knopf; in der Spalte „Quelle“ steht `kea:<Name>` bzw. `opnsense:<Name>`. Die Übersicht zeigt eine Karte je Quelle mit Zustand und letztem Abgleich; jede Quelle hat eine eigene Seite. Auf der Seite von Kea bzw. OPNsense ist jede Instanz einzeln aufklappbar; neue Instanz über „+ … Instanz hinzufügen“, „diese Instanz beim Speichern entfernen“ löscht eine. Abgleich-Abstand und Meldungen stehen auf der Übersicht. Alle Quellen werden nur gelesen. Zugangsdaten werden nie wieder angezeigt; „testen“ prüft die Verbindung, ohne etwas zu übernehmen. Abgleich standardmäßig alle 30 Minuten, „jetzt abgleichen“ auf der Geräteseite.

| Quelle | Was eintragen | Hinweise |
|---|---|---|
| **Active Directory** | Server (`ldaps://dc1.firma.lan`), Basis-DN (z. B. `OU=Clients,DC=firma,DC=lan`), Lesekonto und Passwort – oder „Verbindung der Web-Anmeldung verwenden“ | Ein normales Domänenkonto reicht, **kein Admin**. Gelesen: Name, DNS-Name, Betriebssystem, OU, letzte Anmeldung, aktiviert. Filter Standard `(objectCategory=computer)` |
| **Kea** | Adresse des Control Agents (`https://dhcp1:8000`), optional Basic-Auth, optional Zertifikat-Fingerprint | DHCPv4 mit Hook `libdhcp_lease_cmds.so`; Befehl `lease4-get-all` |
| **Windows-DHCP** | nur den DHCP-Server auswählen (er braucht den syschecker-Windows-Agent ab 0.11.0-win) | Der Agent liefert die Leases mit seinem Bericht (`Get-DhcpServerv4Lease`) – keine Zugangsdaten |
| **OPNsense** | Adresse, API-Key und -Secret, optional Zertifikat-Fingerprint | eigener API-Benutzer nur mit dem Lese-Recht für DHCP-Leases; Kea, Dnsmasq oder ISC-DHCP werden automatisch erkannt |

Selbst signierte Zertifikate (OPNsense, Kea): je Instanz den SHA-256-Fingerprint des Zertifikats eintragen (z. B. `openssl s_client -connect fw:443 </dev/null | openssl x509 -noout -fingerprint -sha256`) – dann wird genau dieses Zertifikat akzeptiert.

Mehrere Standorte per API – die Liste ersetzt alle Instanzen dieser Art; fehlende Felder und leere Geheimnisse bleiben wie bei der Instanz gleichen Namens, `previous_name` benennt um, `"delete": true` entfernt:

```bash
curl -X PUT -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  https://syschecker.firma.lan/api/v1/settings/discovery -d '{
  "kea": [{"name": "dhcp-berlin",  "url": "http://dhcp1.berlin.firma.lan:8000"},
          {"name": "dhcp-hamburg", "url": "http://dhcp1.hamburg.firma.lan:8000", "username": "kea", "password": "…"}],
  "opnsense": [{"name": "fw-berlin",  "url": "https://fw.berlin.firma.lan",  "api_key": "…", "api_secret": "…"},
               {"name": "fw-hamburg", "url": "https://fw.hamburg.firma.lan", "api_key": "…", "api_secret": "…",
                "fingerprint": "AB12…"}]}'
curl -X POST -H "Authorization: Bearer $TOKEN" https://syschecker.firma.lan/api/v1/settings/discovery/test/opnsense:fw-hamburg
```

Gibt es höchstens eine Instanz, geht weiter die Kurzform als einzelnes Objekt (`{"kea": {"url": "…"}}`). Einstellungen aus 0.10 (je eine Instanz) werden beim Update automatisch übernommen; der Name kommt dann aus der Adresse (`https://fw.firma.lan` → `fw`).

## API

| Aufruf | Zweck |
|---|---|
| `GET /api/v1/clients?filter=…` | Clients mit Status (`online`/`away`), zuletzt gesehen, verwaist; Filter `connected`, `away`, `orphaned`, `security`, `vulns`, `reboot`, `windows`, `linux` |
| `GET /api/v1/clients/stats` | Kennzahlen wie die Kacheln |
| `GET`/`PUT /api/v1/settings/clients` | Client-Netze, verwaist nach, Jobs verfallen nach, Neustart-Vorwarnung, Wartezeit nach dem Wiederkommen (`reconnect_delay`, Minuten), automatische Agent-Updates, automatische Freigabe |
| `POST /api/v1/hosts/{id}/role` | Rolle setzen (`server`, `client`, `auto`) |
| `GET /api/v1/clients/enroll` · `GET /api/v1/clients/gpo-script` · `POST /api/v1/clients/token/rotate` | Client-Token, GPO-Skript, Token neu erzeugen (Admin) |
| `GET /api/v1/clients/push/key` · `POST /api/v1/clients/push/hostkey` · `POST /api/v1/clients/push` · `GET /api/v1/clients/pushes[/{id}]` | SSH-Push: syschecker-Schlüssel, Server-Schlüssel abrufen, Push starten, Ergebnis |
| `GET /api/v1/discovery/devices?filter=…` · `PATCH /api/v1/discovery/devices/{id}` | gefundene Geräte, Status setzen (`new`, `ignored`, `foreign`) |
| `POST /api/v1/discovery/run` · `GET /api/v1/discovery/sources` | jetzt abgleichen, letzter Abgleich je Quelle |
| `GET`/`PUT /api/v1/settings/discovery` · `POST /api/v1/settings/discovery/test/{ad,kea:<name>,opnsense:<name>}` | Quellen einrichten (Geheimnisse nur als `…_set`), Verbindung testen; Kea/OPNsense als Liste von Instanzen, siehe unten |
