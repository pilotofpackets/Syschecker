# syschecker

Zentrale Verwaltung und Überwachung von Linux-Maschinen – mit Zero-Touch-Installation.

> **English:** [docs/en/README.md](docs/en/README.md) (overview, installation, security, architecture, on call, Proxmox and VM backup, API).
> **Alle Funktionen auf einen Blick**, nach Bereichen geordnet: [docs/funktionen.md](docs/funktionen.md) (English: [docs/en/features.md](docs/en/features.md)); so sieht es aus: [Screenshots](docs/screenshots/aktuell/README.md) (hell und dunkel).
> **Neu hier?** Die Schritt-für-Schritt-Anleitung steht in [INSTALL.md](INSTALL.md). Nach der ersten Anmeldung führt syschecker selbst durch die ganze Einrichtung. Auf jeder Seite erklärt der Knopf **❓** oben rechts, worum es geht; alles Weitere steht im Hilfe-Center (*Übersicht → Hilfe & erste Schritte*). Änderungen je Version: [CHANGELOG.md](CHANGELOG.md); Releases erstellt `tools/release.sh`, installierte Server aktualisieren sich per Knopf (*Verwaltung → syschecker aktualisieren*, [INSTALL.md → B6](INSTALL.md#b6-syschecker-aktualisieren)).
> **Abnahmetest** gegen ein echtes Test-Proxmox: [docs/abnahme.md](docs/abnahme.md). Was als Nächstes kommt: [ROADMAP.md](ROADMAP.md).
> **Sicherheit:** Rechte des Agents, Firewall-Ports und Kommunikationswege stehen in [docs/sicherheit.md](docs/sicherheit.md), alle Netzwerkzugriffe kompakt in [docs/netzwerk.md](docs/netzwerk.md). Sicherheitstest: [docs/sicherheitstest.md](docs/sicherheitstest.md), Schwachstellen melden: [SECURITY.md](SECURITY.md). Signierte Releases und SBOM: [docs/releases.md](docs/releases.md). PostgreSQL und Standby-Server: [docs/standby.md](docs/standby.md).

- **Inventar**: installierte Pakete inkl. Version, Kernel (laufend und installiert), OS, Hardware, Datenträger, Netzwerk, fehlgeschlagene systemd-Units
- **Updates**: welche Pakete veraltet sind, welche davon Sicherheitsupdates sind, wo ein Neustart nötig ist
- **„Welche Version ist wo?“**: Paket-Matrix über alle Hosts, Kernel-Übersicht, Versions-Streuung innerhalb gleicher OS-Versionen
- **Bekannte Sicherheitslücken**: täglicher Abgleich der installierten Pakete mit den Sicherheitsmeldungen der Distributionen (Ubuntu USN, Debian DSA/DLA, Rocky, Alma, SUSE/openSUSE; Daten von osv.dev oder einem internen Spiegel) – mit CVE-Nummern, betroffenen Hosts und Benachrichtigung. Je Host steht dabei, was hilft: Update installieren, Neustart (neuer Kernel liegt schon bereit), alte Kernel aufräumen – oder ob es noch **gar kein Update** gibt; solche Lücken stehen getrennt unter „nur beobachten“
- **Host-Seite**: Selten Gebrauchtes steht in der Karte *Eigenschaften* (Zuordnung mit Profil, Tags und Gruppen; Verantwortlich; Zeit & DNS) und wird in einem Seitenpanel bearbeitet. NTP-Server, DNS-Server, Suchdomänen und Tags haben je ein Feld mit ✕ und „+“, DNS ist mit dem Ist-Stand vorbelegt. **Host entfernen …** ist ein kleiner roter Knopf: Im Panel wählst du „nur aus syschecker“ oder „auch die Proxmox-VM löschen“ und bestätigst mit dem Namen. Zusätzliche Netzwerkkarten stehen im Reiter *Netzwerk*, aktive Karten oben.
- **Abweichungen (Drift)**: Hosts gegen ein Profil (Soll-Zustand) prüfen – fehlende/verbotene Pakete, Versionsvorgaben, OS-Version, Kernel-Muster. Eine neuere OS-Version als im Profil ist nur ein grauer Hinweis. Was bewusst so gewollt ist, lässt sich im Reiter „Abweichungen“ **bestätigen** (mit Grund; API: `POST /api/v1/hosts/{id}/issues/ack`). Es zählt dann nicht mehr für Zeilenfarbe und Kennzahlen, bis sich die Meldung ändert (z. B. neue Version). Reiter mit offenen Punkten (Updates, Abweichungen, Zustand, Lücken, Git) sind auf der Host-Seite farbig hervorgehoben.
- **Änderungshistorie**: was wann auf welchem Host installiert, entfernt oder aktualisiert wurde
- **Software-Kategorien**: Welche Software einer Kategorie (Webserver, Datenbank, Backup, VPN, Monitoring, NVR …) läuft wo in welcher Version; zusätzlich installierte Software getrennt vom Basissystem
- **Konten**: alle Benutzerkonten jedes Hosts (auch Systemkonten) mit Admin-Rechten, Passwortstatus und SSH-Keys (Fingerprint), dazu „welcher Key ist wo hinterlegt“
- **Netzwerk**: Netzwerkkarten, IPs, Subnetze, Routing, DNS, offene Ports; IP-Übersicht je Subnetz mit Erkennung doppelter IPs
- **Dienste**: alle systemd-Dienste, abgeglichen mit vergleichbaren Hosts
- **Zustand**: Festplatte fast voll (auch Inodes) und **Prognose, wann sie voll ist**, fehlgeschlagene systemd-Dienste, ablaufende TLS-Zertifikate (in Dateien und an lokalen TLS-Ports gefunden), anhaltend knapper RAM oder hohe Last, **Verläufe** von CPU, RAM, Platte und Antwortzeit (6 Stunden bis 1 Jahr, Minutenwerte mit Spitzen, auch für fremde VMs), Sicherheitsupdates zu lange offen, **Support-Ende des Betriebssystems**, **VMs ohne aktuelles Backup** (aus Proxmox, auch ohne Agent); **Wartungsmodus** pro Host/Gruppe ohne Meldungen – mit einstellbaren Grenzwerten, Benachrichtigung und „ignorieren“ pro Host, siehe [docs/zustand.md](docs/zustand.md)
- **Sicherheits-Grundcheck**: Punktzahl je Host (Root-Login per SSH, Passwort-Login, Firewall, automatische Updates, Konten ohne Passwort, Telnet/FTP offen …) mit Ausnahmen und Meldung bei Verschlechterung; für Windows eigene Prüfungen (Defender, SMBv1, RDP/NLA, UAC …) mit Fix-Knöpfen
- **Dateiänderungen**: wichtige Konfigurationsdateien (`sshd_config`, `sudoers`, `passwd`, Cron, Paketquellen …) werden überwacht – jede Änderung mit Diff, Rechte-/Besitzerwechsel und Meldung; Geheimnisse wie `shadow` nur per Prüfsumme
- **Cronjobs & Timer**: alle crontabs (System, `/etc/cron.d`, Benutzer), `cron.daily`-Skripte und systemd-Timer – deaktivieren/aktivieren und Zeitplan ändern per Klick, neue Cronjobs als Änderung erfasst
- **Globale Suche** nach Host, IP, MAC, Paket, Konto, Container oder Dienst
- **Docker/Podman**: Container mit Status, Health, Restarts und Compose-Projekt; welche Image-Version wo läuft; ob es neuere Images gibt; Pflicht-Container (z. B. „frigate muss laufen“)
- **Alle Aktivitäten unter Jobs**: Aufträge an die Agents und alles, was syschecker selbst erledigt (VM-Sicherungspläne, Jetzt sichern, Snapshots, Wiederherstellen, Umzüge, Backup, Update) – jeweils mit Status, Auslöser und Protokoll, bei Proxmox-Fehlern mit dem Grund aus dem Proxmox-Protokoll
- **Aktionen per Job-Queue**: Updates (alle / nur Sicherheit), dist-upgrade, Pakete installieren/entfernen, autoremove, Neustart, Container starten/stoppen/neu starten, Compose-Projekt aktualisieren – einzeln oder als Massenaktion; **bestimmte Pakete überall aktualisieren** (z. B. `nodejs`, `php*` nach einer Sicherheitslücke): Vorschau aller Hosts mit passendem Update, dann je Host ein Job mit genau diesen Paketen (*Jobs → Pakete gezielt aktualisieren*, auch von einer Sicherheitsmeldung aus)
- **Proxmox**: mehrere Umgebungen (Cluster/Standorte), gekennzeichnet als **Produktion, Test oder Entwicklung** (auch einzelne Nodes); **Cluster-tauglich** mit Ausweich-Adressen je Node, Cluster-CA, Klonen über Nodes und Node-Nachfrage vor jeder Aktion, siehe [docs/proxmox.md](docs/proxmox.md#cluster-mit-mehreren-nodes); **VMs verschieben** – auf einen anderen Node oder in eine andere Umgebung, z. B. von Test nach Produktion ([docs/proxmox.md](docs/proxmox.md#9-vms-verschieben-anderer-node-andere-umgebung)); alle VMs mit Status, CPU, RAM, Disk, Node, Snapshots und Backups – auch ohne Agent; starten, herunterfahren, neu starten, löschen, nach Bauplan neu aufsetzen; Snapshots anlegen, löschen und **per Knopf zurücksetzen**; automatischer Snapshot vor Updates und Backup vor dem Neu-Aufsetzen; **geprüfte Docker- und Git-Updates**: Snapshot, Update, Funktionsprüfung (Dienste, Container, URLs) – bestanden → Snapshot weg, nicht bestanden → automatisch zurückgespielt und gemeldet ([docs/proxmox.md](docs/proxmox.md#geprüftes-update-für-docker-und-git-snapshot-funktionsprüfung-zurückspielen)); **Proxmox selbst überwachen**: Nodes, Storages mit Prognose „voll in N Tagen“, ZFS, Ceph, Quorum, Zertifikate und Updates der Nodes – mit Meldung, siehe [docs/proxmox.md](docs/proxmox.md#8-proxmox-selbst-überwachen-nodes-storage-zfs-ceph)
- **IPAM-Anbindung** (NetBox oder eigene API): Netz im Bauplan aus dem IPAM wählen, nächste freie Adresse vorschlagen, beim Erstellen der VM eintragen (Konflikt = keine VM), Namen aus dem IPAM auf der Netzwerk-Seite – gelöscht wird dort nie etwas, siehe [docs/ipam.md](docs/ipam.md)
- **VM-Bestell-API**: VMs nach Vorlage (Katalog mit Größen und Grenzen) über die REST-API bestellen, abfragen, steuern und löschen – auch als **fremde Maschine ohne Agent** (nur Proxmox + Grundinstallation), siehe [docs/api-vms.md](docs/api-vms.md)
- **Neuer Host per Bauplan**: Hostname, Netzwerk (direkt oder VLAN, DHCP oder statische IP mit Maske/Gateway, IPv6 an/aus, DNS), Benutzer (auch nur mit SSH-Key, ohne Passwort) und Pakete festlegen – syschecker erstellt die VM direkt in **Proxmox** (API-Token in der Weboberfläche hinterlegen) oder liefert alles an PXE bzw. USB-Stick aus; **Serien** wie `lxws01`, `lxws02` … aus einem Bauplan (Präfix + Name + laufende Nummer, IPs aus einem Bereich, „Weitere Hosts dieser Serie“ per Knopf), das **Proxmox-Template** lässt sich an ein Profil binden und ist im Bauplan vorausgewählt – siehe [docs/bauplan.md](docs/bauplan.md#serien-mehrere-gleiche-hosts-lxws01-lxws02-)
- **Soll-Zustand je Host**: Profil + hostspezifische Ergänzungen; Abweichungen bei Netzwerk, Benutzern und Paketen werden nur angezeigt und **erst auf Knopfdruck** angewendet (Netzwerk mit automatischer Rückabwicklung)
- **Zero-Touch**: USB/ISO und PXE für Ubuntu, Debian, Rocky, AlmaLinux und Fedora, cloud-init für VMs (Proxmox), Einzeiler für bestehende Maschinen. Der Agent registriert sich jeweils automatisch
- **Hostgruppen**: nach Diensten/Paketen, Tags, Profilen, Kategorien, Hostnamen-Mustern oder fest zugewiesen – z. B. „alle Reverse-Proxys“
- **Updates und Neustarts in Wellen**: erst eine Testgruppe, dann z. B. die Reverse-Proxys **einzeln nacheinander** (erst wenn der vorige wieder online ist), dann der Rest; hält bei Fehlern an
- **Git-Projekte auf Servern**: Anwendungen aus GitHub & Co. binden oder klonen, auf Wunsch einmal eingerichtet und auf mehreren Maschinen gleich (z. B. drei Webserver, nacheinander aktualisiert), Stand abgleichen (neue Commits, lokale Änderungen), `git pull` plus Startskript per Knopf oder automatisch, öffentliche Repositories per https, private per SSH mit Deploy-Key je Projekt (danach geht auch ein normales `git pull` ohne Rückfrage) – nur in per `git_roots` freigegebenen Verzeichnissen (Freigabe auch direkt aus syschecker), siehe [docs/git.md](docs/git.md)
- **Dienstzugang**: eingeschränktes Linux-Konto, mit dem ein anderes System per SSH genau einen Befehl ausführen darf, mit Vorschau, auch in Profil und Bauplan, siehe [docs/dienstzugang.md](docs/dienstzugang.md)
- **App für iPhone und iPad** (eigenes Repository, Android folgt): dieselben Funktionen und Rechte wie im Web, Koppeln per QR-Code, Anmeldung mit 2FA und Face ID, Geräteverwaltung, Mitteilungen per Hintergrundabruf, **Apple Push ohne Inhalte** und **Local Push im Firmen-WLAN** – nur im LAN/VPN, siehe [docs/app.md](docs/app.md)
- **Benutzer & Rollen**: Betrachter, Operator, Admin, mit Audit-Log; **Rechte pro Hostgruppe**; Anmeldung über **LDAP/Active Directory oder SSO (OpenID Connect)**, siehe [docs/anmeldung.md](docs/anmeldung.md)
- **Berichte & Export**: CSV und JSON (Hosts, Host-Details, Updates, Pakete, Dienste, Konten, Netzwerk, Lücken, Zustand, Kennzahlen) und **monatlicher Patch-Bericht als PDF** – auch automatisch per E-Mail
- **Backup** der Datenbank, täglich, mit Kopie an einen zweiten Ort (Verzeichnis/NFS, SFTP, SMB, S3)
- **Benachrichtigungen**: E-Mail und Slack bei Sicherheitsupdates, Offline-Hosts, fehlgeschlagenen Jobs, Container-Problemen … – gezielt an das **verantwortliche Team** des Hosts (Teams mit Mitgliedern, weiteren Adressen und eigenen Kanälen – Slack, Microsoft Teams, Webhook –, Ansprechpartner und Standort je Host)
- **Veraltete Programme** auf Windows- und macOS-Rechnern (Browser, PDF-Reader, Java, Zoom, VPN-Clients …): Windows über winget mit Aktualisieren per Knopf, macOS gegen den Homebrew-Katalog mit Erinnerung an den Benutzer; riskante Programme zählen als Sicherheitslücke – siehe [docs/clients.md](docs/clients.md#veraltete-programme)
- **Inventar**: Aufstellung aller Rechner mit Hersteller, Modell, Seriennummer, CPU/RAM/Speicher, Betriebssystem, Support-Ende, Inventarnummer, Anschaffung, Garantie, Standort – CSV (Excel), JSON, CSV-Import, siehe [docs/inventar.md](docs/inventar.md)
- **CIS-Abgleich für Linux**: OpenSCAP mit den CIS-Profilen von ComplianceAsCode (Level 1/2, Server/Workstation) für Ubuntu 22.04/24.04, Debian 12/13, RHEL 8/9 und AlmaLinux 9 – Erfüllungsgrad je Maschine, Regeln mit CIS-Nummer, Begründung und Behebungs-Skript, Ausnahmen mit Begründung, Verlauf, CSV-Bericht für Audits, Meldung bei Rückschritten, wöchentlich automatisch; nur prüfen, nie auf Proxmox-Nodes, siehe [docs/cis.md](docs/cis.md)
- **Bereich Sicherheit** mit eigener Navigation (Grundschutz, CIS-Abgleich, Sicherheitslücken, Anmeldungen & Ereignisse, Benutzerkonten, Zertifikate, Dateiänderungen, Mindestversionen): jede Seite erklärt oben in Alltagssprache, worum es geht („Kurz erklärt“, einklappbar), Kennzahlen dienen als Filter, Prüfungen und Ereignisse haben verständliche Titel und eine Begründung, warum sie wichtig sind.
- **Anmeldungen & Ereignisse** (Sicherheitsprotokolle der Hosts): fehlgeschlagene Anmeldungen, Sperren, Konten, Admin-Rechte, gelöschte Protokolle, Schadsoftware – von Linux, Windows und macOS, mit Meldung und Weiterleitung an Splunk/SIEM, siehe [docs/log-weiterleitung.md](docs/log-weiterleitung.md#sicherheitsprotokolle-der-hosts)
- **Bereitschaft**: kritische Meldungen werden zu Alarmen, die jemand bestätigen muss; Bereitschaftsplan mit Rotation und Vertretungen, Eskalation (Bereitschaft → Vertretung → Admins) per E-Mail, App-Push und ntfy, Entwarnung schließt Alarme selbst, siehe [docs/bereitschaft.md](docs/bereitschaft.md)
- **Prometheus/Grafana**: `/api/v1/metrics` mit Hosts, Updates, Lücken, Grundschutz, Jobs, Meldungen, Proxmox, Backups und dem Zustand von syschecker selbst; Beispiel-Alarme und fertiges Grafana-Dashboard, siehe [docs/monitoring.md](docs/monitoring.md)
- **Log-Weiterleitung**: Audit-Log und alle Ereignisse an **Syslog** (UDP/TCP/TLS, JSON oder CEF), **Splunk HEC** und SIEM per HTTP/JSON – mit Warteschlange, die bei Ausfällen nachholt, siehe [docs/log-weiterleitung.md](docs/log-weiterleitung.md)
- **Schnittstellen**: REST-API (`/api/docs`) und Prometheus-Metriken (`/api/v1/metrics`)

| Distribution | Monitoring | Zero-Touch (ISO/PXE) | cloud-init (VM) |
|---|---|---|---|
| Ubuntu 22.04+ | apt | Autoinstall | ✓ |
| Debian 12/13 | apt | Preseed | ✓ |
| Rocky / AlmaLinux / RHEL 8–10 | dnf | Kickstart | ✓ |
| Fedora | dnf | Kickstart (ungetestet) | ✓ |
| openSUSE Leap / Tumbleweed, SLES 15 | zypper (Sicherheitsupdates über Patches) | – | ✓ |
| Arch Linux | pacman (Sicherheit über `arch-audit`, falls installiert) | – | ✓ |

Der Agent läuft ab Python 3.6 (auch auf SLES 15 und Rocky/Alma 8 mit dem System-Python). Netzwerk per Bauplan: netplan, NetworkManager, ifupdown und systemd-networkd; *wicked* (SLES/Leap 15 Standard) wird nicht verändert.

```
┌──────────────┐  HTTPS: Inventar alle 5 min,       ┌───────────────────────────┐
│ syschecker-  │  Lebenszeichen/Jobs alle 10 s       │  syschecker-Server        │
│ agent (root) │ ──────────────────────────────────► │  FastAPI + SQLite         │◄── Browser / API
│ Python, ohne │ ◄────────────────────────────────── │  Web-UI, REST, Metriken   │
│ Abhängigk.   │  Jobs (nur fest definierte Typen)   │  Provisionierung          │◄── Installer / PXE
└──────────────┘                                     └───────────────────────────┘
```

Der Agent baut die Verbindung immer selbst auf (Pull). Maschinen hinter NAT oder Firewalls funktionieren also ohne eingehende Ports.

## Schnellstart

### Server mit Docker

```bash
git clone https://github.com/pilotofpackets/syschecker.git
cd syschecker
sudo sh tools/install.sh                # fragt nur nach dem Namen, richtet Docker, HTTPS und Admin-Passwort ein
```

Schritt für Schritt: [INSTALL.md](INSTALL.md) (Teil B0). Von Hand: `deploy/.env.example` nach `deploy/.env` kopieren, anpassen, `docker compose -f deploy/docker-compose.yml build --pull`, dann `… up -d`.

Die Web-UI läuft dann unter `https://<SYSCHECKER_DOMAIN>`. Caddy kümmert sich um TLS, mit Zertifikat aus eurer internen CA, einer vom Installer angelegten eigenen CA, Let's Encrypt oder hinter einem vorhandenen Proxy ([docs/tls.md](docs/tls.md)). Erreichbar ist sie nur aus privaten Netzen bzw. `SYSCHECKER_ADMIN_NETS`. Der Server läuft als drei Container aus einem Image: `web` (Oberfläche und API), `ingest` (nur Agent- und Installer-Pfade, auch über `http://<server>:8000` für PXE) und `worker` (Hintergrundaufgaben). Details: [docs/architektur.md](docs/architektur.md). Mit PostgreSQL statt SQLite läuft auf Wunsch ein zweiter Server als Standby: [docs/standby.md](docs/standby.md).

### Server ohne Docker

```bash
python3 -m venv .venv && .venv/bin/pip install .
# nur zum Ausprobieren ohne HTTPS – für den Betrieb TLS einrichten (docs/tls.md)
SYSCHECKER_PUBLIC_URL=http://10.0.0.10:8000 SYSCHECKER_REQUIRE_HTTPS=false SYSCHECKER_SECURE_COOKIES=false \
    SYSCHECKER_ADMIN_PASSWORD=geheim .venv/bin/syschecker-server
```

Für den Dauerbetrieb gibt es `deploy/syschecker-server.service`.

### Erste Maschine anbinden

In der Web-UI unter **Bereitstellen → Maschinen aufnehmen** (Reiter „Bestehende Maschine“) steht der fertige Einzeiler:

```bash
curl -fsSL 'https://syschecker.example.lan/install.sh?token=<TOKEN>&profile=ubuntu-24.04' | sudo sh
```

Der Befehl installiert Python3 und curl (falls nötig), den Agent als systemd-Dienst und registriert die Maschine.

## Zero-Touch-Installation

| Weg | Wofür | Was passiert |
|---|---|---|
| **cloud-init (Proxmox)** | VMs | Template aus einem Cloud-Image, Klone werden beim ersten Boot eingerichtet. Ohne Installer, fertig in ca. 1 Minute |
| **USB-Stick / ISO** | einzelne physische Maschinen | Original-ISO mit zusätzlichem Booteintrag. Installiert ohne Rückfrage und schaltet sich danach aus |
| **PXE (iPXE)** | viele physische Maschinen im LAN | Netzwerkboot. MAC-Adresse vorab einem Hostnamen und Profil zuordnen, Maschine einschalten, fertig |

Am einfachsten geht es über **Neuer Host** in der Weboberfläche: Bauplan ausfüllen (Name, Netzwerk, Benutzer, Pakete, Installationsweg) – bei Proxmox wird die VM sofort erstellt und gestartet, bei PXE die MAC vorgemerkt, bei USB/ISO der passende Befehl für genau diesen Host angezeigt. Sobald sich der Agent meldet, wird der Host mit dem Bauplan verbunden. Details: [docs/bauplan.md](docs/bauplan.md).

Alle drei Wege nutzen dasselbe **Profil**. Das Profil legt Sprache, Benutzer, SSH-Keys, Partitionierung und Pakete fest und dient später auch als Soll-Zustand für die Abweichungsprüfung. Wann welcher Weg passt, steht in [docs/zero-touch.md](docs/zero-touch.md). Details zu PXE: [docs/pxe.md](docs/pxe.md), zu Proxmox: [docs/proxmox.md](docs/proxmox.md).

## Profile (Soll-Zustand)

```
Pflichtpakete:     openssh-server
                   openssl>=3.0.13
                   chrony
Verbotene Pakete:  telnetd
Kernel-Muster:     6.8.0-*
OS:                ubuntu 24.04
```

Hosts mit Profil werden laufend dagegen geprüft. Fehlende Pakete lassen sich in der UI direkt per Klick installieren, verbotene direkt entfernen. Das Kernel-Muster darf auch eine Mindestversion sein (`>=7.0`, ebenso `>`, `<`, `<=`, `=`). Die OS-Version wird so genau verglichen, wie der Host sie meldet: Ubuntu meldet `26.04` ohne Punktstand, ein Profil mit `26.04.1` passt dazu. Pflichtdienste mit Socket-Aktivierung (Ubuntu 24.04+: `ssh` über `ssh.socket`) gelten als laufend, auch wenn der Dienst selbst erst bei der ersten Verbindung startet – und als „startet automatisch“, obwohl `ssh.service` dort absichtlich *disabled* ist (der Agent meldet das ab 0.11.14 als „über Socket“; bei älteren Agents erkennt der Server SSH ab Ubuntu 22.10 selbst).

Für neue Maschinen legt das Profil außerdem **Zeitzone, NTP-Server, DNS-Server und Suchdomänen** fest (z. B. interne Zeitserver, wenn öffentliches NTP gesperrt ist). Das Profil hat Vorrang, ein Bauplan kann weitere NTP-/DNS-Server ergänzen (DNS des Profils: „DNS-Server für neue Maschinen“, sonst die „Erwarteten DNS-Server“) – siehe [docs/bauplan.md](docs/bauplan.md#profil-und-bauplan-das-profil-hat-vorrang). Der Soll-Zustand einer bestehenden Maschine übernimmt die DNS-Server des Profils nur bei statischer IPv4 – mit DHCP kommen sie weiter vom DHCP. Gesetzt wird beim Installieren (Autoinstall, cloud-init, Preseed, Kickstart, Proxmox-Nameserver) und nach der Registrierung noch einmal per Agent (`time_set`, chrony oder systemd-timesyncd).

**Später ändern:** Auf der Host-Übersicht gibt es den Bereich **Zeit & DNS**:
- NTP-Server/Zeitzone setzt der Agent sofort. Gesetzte Server gelten **ausschließlich**: bei systemd-timesyncd ohne Fallback (`FallbackNTP=` leer), bei chrony werden `pool`-, `server`- und `sourcedir`-Zeilen (Ubuntu-Pools, NTP vom DHCP) auskommentiert. Wird später chrony installiert (löst timesyncd ab) oder ein Paket-Update ändert den Zeitdienst, wendet der Agent die Server danach automatisch erneut an (ab Linux-Agent 0.11.4). Neue Maschinen aus einem Bauplan stellen die Uhr schon im Installationsskript beim ersten Start um, noch bevor der Agent läuft – auch dort nur mit diesen Servern.
- DNS-Server und Suchdomänen werden im Soll-Zustand des Hosts gespeichert. Dann schreibt der Agent das Netzwerk neu und rollt nach 90 s automatisch zurück, wenn der Server nicht mehr erreichbar ist. Das geht nur, wenn IP, Gateway und VLAN im Soll-Zustand zum Ist passen.
- Auf der Profilseite setzt **NTP/Zeitzone auf alle Hosts anwenden** geänderte NTP-Server auf allen Hosts des Profils.

**Änderungen mit Protokoll** (Updates & Jobs → Änderungen (NTP, DNS, Benutzer)): NTP/Zeitzone, DNS und Benutzer (anlegen, bearbeiten – Passwort, SSH-Keys, Gruppen, sudo, Shell –, sperren oder löschen; aus dem Konten-Tab eines Hosts direkt je Benutzer) nachträglich für ausgewählte Hosts, eine Gruppe, ein Profil oder alle Hosts. Optional wird die Änderung auch im Soll-Zustand gespeichert. Jede Änderung hat eine Seite mit dem Ergebnis je Host und ein Protokoll (Anlass/Ticket, was geändert wurde, Status und Agent-Ausgabe je Host), das sich kopieren oder als Markdown-Datei herunterladen lässt. Passwörter erscheinen dort nie.

## Docker / Podman

Der Agent erkennt `/var/run/docker.sock` bzw. `/run/podman/podman.sock` automatisch. Er braucht dafür keine Docker-CLI und keine Registry-Zugangsdaten. Das ist alles: Agent installieren, und die Container erscheinen unter **Container** und im Container-Tab des Hosts.

- **Problem** = Container ist `unhealthy`, startet ständig neu oder hat sich mit einem Exit-Code ≠ 0 beendet. Einmal-Container mit Exit-Code 0 gelten nicht als Problem.
- **Update verfügbar** = die Registry liefert für den Tag (z. B. `frigate:stable`) einen anderen Digest als das laufende Image. Der Docker-Daemon fragt das selbst ab, standardmäßig alle 6 h (`image_check_interval`).
- **Neu erstellen** = das neuere Image ist schon gepullt, aber der Container läuft noch mit dem alten.
- **Projekt aktualisieren** führt für Compose-Projekte `docker compose pull && docker compose up -d` im Projektverzeichnis aus.
- **Pflicht-Container** im Profil (eine Zeile pro Name) erscheinen als Abweichung, wenn sie fehlen oder nicht laufen.

## Zeitpläne & Wartungsfenster

Menü **Updates & Jobs → Zeitpläne & Wartungsfenster**. Oben zeigt eine **Wochenübersicht**, wann Zeitpläne laufen (Punkte) und wann Wartungsfenster offen sind (Balken). Neue Zeitpläne entstehen in drei Schritten – *Was soll passieren?* (z. B. Sicherheitsupdates installieren, Neu starten, Update-Bericht), *Wann?* (Uhrzeit, Wochentage), *Für welche Maschinen?* – oder mit einem Klick aus den **Vorschlägen** (Sicherheitsupdates jede Nacht, Neustart sonntags wenn nötig, Update-Bericht werktags, Paketquellen nachts). Jeder Zeitplan steht als Karte in Klartext da („Jeden Tag um 03:00 Uhr – für Maschinen mit offenen Sicherheitsupdates“) mit *Jetzt ausführen*, *Pausieren* und *Löschen*; seltene Optionen (eigener Name, andere Aktionen, Wellen, Prüfungen) stehen unter „Erweitert“.

- **Zeitplan**: legt zu festen Zeiten Jobs an, z. B. *Updates installieren (nur Sicherheit) · Hosts mit Sicherheitsupdates · täglich 03:00* oder *Neustart · Hosts mit ausstehendem Neustart · So 04:30*. Verpasste Termine (Server aus) werden bis zu 6 h nachgeholt.
- **Wartungsfenster**: Jobarten wie Neustart oder Updates werden nur innerhalb des Fensters an den Agent ausgeliefert (für alle Hosts oder ein Profil). Außerhalb warten sie – auch manuell angelegte, außer „sofort (Wartungsfenster ignorieren)“ ist angehakt. Wartende Jobs zeigen, wann ihr Fenster öffnet.

Zeitzone: Standard `Europe/Berlin`, als Admin auf der Seite änderbar.

**Update-Steuerung** (gleiche Seite, Reiter „Update-Steuerung“):

- **Update-Bericht senden**: Aktion für Zeitpläne – schickt per E-Mail/Slack, welche Hosts veraltete Pakete und Sicherheitsupdates haben (optional auch, wenn alles aktuell ist). Typisch: nachts „Paketquellen aktualisieren“, morgens „Update-Bericht senden“, installiert wird nach eigenem Zeitplan oder von Hand.
- **Automatische Updates komplett sperren** (Admin): Zeitpläne, die Pakete ändern, werden übersprungen; Bericht und Paketquellen laufen weiter.
- **Sperre je Host** (Host → Updates): keinerlei Paketänderungen, auch nicht manuell, per Massenaktion, API oder Zeitplan – bereits angelegte Jobs werden zurückgehalten.
- **Automatische OS-Updates** (unattended-upgrades, dnf-automatic): Status je Host, ein-/ausschalten pro Host oder überall.


**Bearbeiten:** Jede Karte unter *Zeitpläne* und *Wartungsfenster* hat *Bearbeiten* – es öffnet dasselbe Panel wie beim Anlegen, mit allen Einstellungen vorausgefüllt (auch Wellen, Prüfungen und Pakete unter *Erweitert*). Per API: `PUT /api/v1/schedules/{id}` bzw. `PUT /api/v1/maintenance-windows/{id}`.
## Hostgruppen, Wellen und Rechte

**Maschinen → Gruppen**: Eine Gruppe fasst Hosts nach Regeln zusammen (ein Host gehört dazu, wenn er *eine* Regel erfüllt): Tags, Profile, Software-Kategorien, Pakete bzw. laufende Dienste (`haproxy`, `nginx*`), Hostnamen-Muster (`rp-*`), Betriebssystem oder fest zugewiesene Hosts (auch direkt auf der Host-Seite). „Nur mit Tag“ schränkt zusätzlich ein, einzelne Hosts lassen sich ausschließen. Die Mitglieder werden laufend neu bestimmt.

**Updates in Wellen** (Updates & Jobs → Zeitpläne & Wartungsfenster → „In Wellen ausrollen“ oder *Updates & Jobs → Rollouts in Wellen*): je Zeile `Gruppe | Wartezeit in h | gleichzeitig`, `*` = alle übrigen Hosts:

```
Testgruppe     | 0  | alle
Reverse-Proxys | 24 | 1
*              | 24 | 5
```

Die nächste Welle startet erst nach der Wartezeit und nur, wenn in der vorigen nichts fehlgeschlagen ist.

**Funktionsprüfung nach jedem Host** (Haken „Nach jedem Host prüfen“, Standard an): Nach dem Job – beim Neustart, sobald der Host wieder da ist – prüft der Agent, ob alle Dienste wieder laufen, die vorher liefen und beim Booten starten. Zusätzlich lassen sich Prüfungen angeben, je Zeile `service haproxy`, `port 443`, `url https://localhost/health` oder `container web-1` (ab Linux-Agent 0.11.13) (Antwort unter 400 genügt, das Zertifikat wird dabei nicht geprüft). Fehlgeschlagene Prüfungen werden bis zur eingestellten Wartezeit (Standard 180 s) wiederholt. Bleibt etwas rot, hält der Rollout an, der nächste Host wird nicht angefasst. Die Prüfung ist ein eigener, rein lesender Job („Funktionsprüfung“) – er läuft auch, wenn `allowed_jobs` am Host eingeschränkt ist, und lässt sich auf der Host-Seite einzeln starten. „1 gleichzeitig“ heißt einer nach dem anderen – beim Neustart erst, wenn der vorige wieder online ist (höchstens 30 min). Schlägt etwas fehl, hält der Rollout an und meldet sich; *Fortsetzen* überspringt den fehlgeschlagenen Host.

**Rechte pro Hostgruppe** (Benutzer → „darf steuern“): Operatoren mit Gruppen dürfen Jobs, Aktionen und Zeitpläne nur für Hosts dieser Gruppen auslösen; ansehen dürfen sie weiterhin alles. Leer = alle Hosts, Admins sind nie eingeschränkt. Bei LDAP/SSO kommt die Zuordnung aus den Verzeichnisgruppen ([docs/anmeldung.md](docs/anmeldung.md)).

## Design (hell / dunkel)

Oben rechts **Design: System / Hell / Dunkel**. „System“ folgt der Einstellung des Betriebssystems bzw. Browsers. Die Wahl wird beim Benutzer gespeichert, gilt also auf allen Geräten; die Anmeldeseite merkt sie sich per Cookie. Per API: `PATCH /api/v1/account` mit `{"theme": "dark"}` (`"light"`, `"dark"` oder `""` für System).

**Aktualisierung im Hintergrund:** Listen und Übersichten aktualisieren sich von selbst (Standard alle 5 s; Takt je Seite im Benutzermenü oben rechts unter *Anzeige → Automatisch aktualisieren*; ↻ aktualisiert sofort). Dabei werden nur die Bereiche ausgetauscht, die sich geändert haben – aufgeklappte Abschnitte, Scrollposition, Suchfelder und angefangene Eingaben bleiben erhalten; solange ein Dialog offen ist, wartet die Aktualisierung.

**Anlegen und Bearbeiten im Seitenpanel:** Neue Gruppen, Teams, Änderungen, VM-Vorlagen, Sicherungsziele und -pläne, Zeitpläne, Wartungsfenster, Massenaktionen und Inventardaten öffnen ein Panel von rechts – die Liste bleibt dahinter sichtbar, Schließen (✕, Esc, Klick daneben) führt zurück. Große Editoren mit eigener Gliederung (Bauplan, Profil) bleiben eigene Seiten.

**Bedienung per Tastatur und Screenreader:** „Zum Inhalt springen“ als erster Tab-Stopp, sichtbarer Fokus-Rahmen, beschriftete Navigationen, Suchfelder und Filter, Hinweise werden vorgelesen (`role="status"`). Wer im System „Bewegung reduzieren“ eingestellt hat, bekommt keine Animationen.

## Sprache (Deutsch / Englisch)

syschecker spricht Deutsch und Englisch – **je Benutzer**: oben rechts im Menü unter *Anzeige → Sprache*, unter *Mein Konto* oder in der App (*Mein Konto → Sprache*). Die Wahl gilt für **alles, was dieser Benutzer bekommt**: Weboberfläche, Meldungen und Hinweise, Downloads (CSV, PDF-Berichte, Skripte wie `install-agent.ps1`, GPO- und macOS-Skript, Windows-Vorlage), E-Mails an ihn (Benachrichtigungen, Anmeldecode, monatlicher Patch-Bericht) und die API-Beschreibung unter `/api/docs`. „Standard des Servers“ nimmt die **Standardsprache**, die ein Admin unter *Verwaltung → Benutzer & Rollen → Richtlinien → Standardsprache* festlegt (oder `SYSCHECKER_LANGUAGE`). In der Standardsprache gehen auch Meldungen an Kanäle (Slack, Teams, Matrix, Telegram, ntfy, Webhook), E-Mails an Adressen ohne Benutzerkonto, die Log-Weiterleitung (Syslog/SIEM) und alles, was Maschinen selbst abrufen (`install.sh`, PXE, cloud-init). Die Anmeldeseite folgt dem Browser bzw. der zuletzt gewählten Sprache. Die App zeigt ihre Oberfläche in der Sprache des iPhones.

Nicht übersetzt werden Kennungen (Hostnamen, Status- und Art-Werte der API) und was Benutzer selbst eingeben. Signierte Agent-Dateien bleiben unverändert. Die Anleitungen in `docs/` sind deutsch. Technik und Pflege des Katalogs: [docs/app.md](docs/app.md#sprache).

## Berichte & Export

**Übersicht → Berichte & Export**:

- **CSV oder JSON** (CSV: Semikolon, UTF-8 – öffnet direkt in Excel/LibreOffice; JSON: Liste von Objekten): Hosts, offene Updates, installierte Pakete, Sicherheitslücken, Zustandsprobleme, Dienste, Benutzerkonten, Netzwerk (IP-Adressen/Karten), Container und die Kennzahlen der Übersicht – für alle Hosts, eine Gruppe oder nur Zeilen mit einem Suchtext.
- **Host-Übersicht**: „Export CSV / JSON“ neben dem Filterfeld – exportiert genau die gefilterten Hosts. **Dashboard**: Kennzahlen als CSV/JSON.
- **Host-Seite** → Menü „Mehr“ → Export: alles zu einem Host als **ein JSON-Dokument** (Stammdaten, Hardware, Pakete, Updates, Dienste, Konten, Netzwerk, Container, Cron, Lücken, Zustand, Jobs, Bauplan, Proxmox-VM) oder einzelne Bereiche als CSV/JSON. Passwort-Hashes und Tokens nur für Admins.
- Per API: `GET /api/v1/exports/{art}?format=csv|json&group=&host_id=&q=`, `GET /api/v1/hosts/{id}/export`, `GET /api/v1/summary`. Jeder Export steht im Audit-Log.
- **Patch-Bericht** je Monat (oben auf der Seite: Monat und Hosts wählen, dann ansehen, PDF oder CSV): Quote ohne überfällige Sicherheitsupdates, aktualisierte Pakete, Update-Jobs ok/fehlgeschlagen, wartende Neustarts, bekannte Lücken, Support-Ende – je Host mit Status *aktuell / offen / überfällig*.
- **Monatlich per E-Mail**: Zeitplan mit der Aktion „Patch-Bericht des Vormonats“, z. B. Mo–Fr 07:00 → geht am ersten Werktag des Monats einmal raus (PDF im Anhang, Kurzfassung auch an Slack). Hostauswahl „aus Gruppe“ ergibt einen Bericht je Gruppe.

## Freigabe neuer Hosts

Unter **Bereitstellen → Maschinen aufnehmen → Tokens & Registrierung → Freigabe neuer Hosts einschalten** (Admin): Hosts, die sich mit dem globalen Registrierungs-Token anmelden, erscheinen zunächst nur oben auf der Hosts-Seite unter „warten auf Freigabe“ – mit Hostname, IP, MAC, System und Absender-IP. Bis zur Freigabe speichert der Server kein Inventar und liefert keine Jobs aus. Meldet sich ein **bekannter** Host neu an (gleiche Machine-ID, z. B. nach Neuinstallation), muss das ebenfalls bestätigt werden. Bauplan- und Einmal-Tokens gelten als freigegeben, weil sie bewusst erzeugt wurden.

## Backup

Menü **Verwaltung → Backup** (Admin): tägliches Backup (Standard 02:30, 14 Tage Aufbewahrung, die letzten drei bleiben immer), „Jetzt sichern“, Download. Gesichert werden Datenbank und Signaturschlüssel als `.tar.gz` (0600) unter `SYSCHECKER_BACKUP_DIR` (Standard: `backups/` neben der Datenbank, im Docker-Volume `/data/backups`).

**Kopie an einen zweiten Ort** (gleiche Seite): nach jedem Backup automatisch in ein Verzeichnis (z. B. eingehängtes NFS), per **SFTP** (Schlüssel, Server-Schlüssel gepinnt), auf eine **SMB-Freigabe** oder in einen **S3-Bucket** (MinIO, Ceph, AWS …), mit eigener Aufbewahrungsdauer. Fehler lösen die Benachrichtigung „Backup fehlgeschlagen“ aus. Achtung: Das Backup enthält die Datenbank mit allen Zugangsdaten (Proxmox-Tokens, LDAP-Dienstkonto, …) – Ziel entsprechend schützen.

Wiederherstellen bei gestopptem Server: `syschecker-server restore <backup.tar.gz> --force` (die alte Datenbank wird umbenannt, nicht gelöscht).

**Verschlüsselung** (Verwaltung → Backup): wahlweise nur die Kopie am zweiten Ort (S3, SFTP, SMB, Verzeichnis) oder alle Backups. AES-256-GCM, Schlüssel per scrypt aus einer Passphrase – am besten über `SYSCHECKER_BACKUP_PASSPHRASE` setzen (dann liegt sie nicht in der Datenbank), sonst in der Weboberfläche. Verschlüsselte Dateien enden auf `.tar.gz.enc`; `syschecker-server restore` erkennt sie (Passphrase per Umgebungsvariable), `syschecker-server decrypt-backup datei.enc ziel.tar.gz` entschlüsselt nur. **Passphrase getrennt aufbewahren** – ohne sie ist das Backup wertlos.

## Benutzer & Rollen

| Rolle | darf |
|---|---|
| Betrachter | alles ansehen (ohne Tokens und Passwort-Hashes) |
| Operator | zusätzlich Jobs auslösen, Hosts Profilen zuordnen, PXE-Maschinen pflegen |
| Admin | zusätzlich Profile, Benutzer, Benachrichtigungen, Tokens, Hosts löschen |

Benutzer verwaltest du unter **Benutzer**, die Anmeldung über LDAP/Active Directory oder SSO unter **Anmeldung (LDAP/SSO)** ([docs/anmeldung.md](docs/anmeldung.md)); lokale Konten bleiben als Notfallzugang. Operatoren lassen sich auf Hostgruppen beschränken (siehe oben). Dort steht auch das Audit-Log (Logins, Jobs, Profil- und Benutzeränderungen). Rollenwechsel, Deaktivierung und Passwortänderungen wirken sofort, auch auf bereits angemeldete Sitzungen. Der letzte aktive Admin lässt sich nicht herabstufen oder löschen.

Ein Konto lässt sich in der Liste jederzeit **deaktivieren** und später wieder **aktivieren** (Rolle, Hostgruppen, 2FA und Tokens bleiben) oder mit einem **Ablaufdatum** versehen: Unter *Läuft ab* wählst du beim Anlegen oder Bearbeiten, ob das Konto zu Tag und Uhrzeit deaktiviert oder gelöscht wird. Der Ablauf steht danach unter *Jobs*.

Passwort vergessen:

```bash
syschecker-server reset-password admin        # Docker: docker compose -f deploy/docker-compose.yml exec web syschecker-server reset-password admin
```

## Clients (Arbeitsplätze, Laptops)

Neben Servern überwacht syschecker auch **Clients**, die nicht immer an sind: eigene Seite *Maschinen → Clients*, eigene Kacheln, keine Offline-Meldung und kein Ping, Meldung erst nach 30 Tagen ohne Lebenszeichen („verwaist“), Jobs ohne Wartungsfenster (sobald der Client online ist, mit Ablauf), Neustarts mit Vorwarnung, automatische Agent-Updates. Die Rolle Server/Client wird automatisch bestimmt (Windows-Edition, Client-Netze, Proxmox-VM) oder von Hand gesetzt.

- **Aufnehmen:** Windows per **GPO-Startskript** (installiert, repariert und aktualisiert den Agent; Anleitung und Download in der Oberfläche) mit **automatischer Freigabe**, wenn der Rechner im AD steht und aus einem Client-Netz kommt; Linux per **SSH-Push** (gepinnter Server-Schlüssel, syschecker-Schlüssel oder einmaliges Passwort); **macOS** per Einzeiler oder MDM-Skript (eigener Agent ohne Zusatzsoftware, nur als Client – siehe [docs/macos.md](docs/macos.md)); **iPhone/iPad** per QR-Code im Gerätemodus der App (iOS-Version, Code-Sperre, Erinnerung – siehe [docs/ios.md](docs/ios.md)).
- **Gefundene Geräte:** Rechner aus dem **Active Directory** (nur lesend) und den **DHCP-Leases** (Kea und OPNsense – je Standort eine Instanz –, Windows-DHCP über den Agent) – mit „ohne Agent“, ignorieren, als fremd markieren und Meldung bei neuen Geräten.

Details: [docs/clients.md](docs/clients.md).

## Benachrichtigungen

Unter *Verwaltung → Benachrichtigungen* (nur Admins) steht je Dienst eine Karte; ein Klick öffnet seine Seite: einrichten (mit Anleitung), Ereignisse wählen, **Testnachricht senden**, einschalten. Jeder Dienst ist aus, bis er eingerichtet und eingeschaltet ist. *Ereignisse je Dienst* zeigt alle Dienste in einer Tabelle; was wann verschickt wurde, steht im **Versandprotokoll** (*Verwaltung → Versandprotokoll*).

| Kanal | Einrichten | Was ankommt |
|---|---|---|
| E-Mail | SMTP-Server, Absender, Empfänger (optional alle Admins) | gebündelte Mail, aufgebaut wie die SMS: Betreff „[syschecker] Warnung: web01 – …“, darunter je Meldung, was passiert ist, Details, Zeitpunkt und Link zur Maschine; mehrere nach Dringlichkeit gruppiert. Als gestaltete HTML-Mail (ohne Inhalte aus dem Netz) und als Text |
| Slack | Incoming-Webhook-URL | Nachricht im Kanal, aufgebaut wie die E-Mail: fett Stufe und Maschine, darunter was passiert ist, Details, Zeitpunkt und Link „Maschine öffnen“; mehrere nach Dringlichkeit gruppiert |
| Microsoft Teams | Workflow „Post to a channel when a webhook request is received“ am Kanal, URL eintragen | Adaptive Card im Kanal wie die E-Mail: Überschrift in der Farbe der Stufe, je Meldung ein farbiger Kasten (Maschine, was passiert ist, Details, Zeitpunkt) mit Link bzw. Knopf „Maschine öffnen“ |
| Matrix | Homeserver, Raum-ID (`!…:server`), Access-Token eines Bot-Kontos im Raum | Nachricht im Raum wie Telegram: fett Stufe und Maschine mit farbigem Punkt, darunter was passiert ist, Details, Zeitpunkt und Link „Maschine öffnen“; mehrere nach Dringlichkeit gruppiert (formatiert und als Text) |
| Telegram | Bot über `@BotFather`, Bot-Token, Chat-ID der Gruppe | Nachricht des Bots wie die E-Mail: fett Stufe und Maschine mit farbigem Punkt, darunter was passiert ist, Details, Zeitpunkt und Link „Maschine öffnen“; mehrere nach Dringlichkeit gruppiert |
| ntfy | Server (ntfy.sh oder eigener), Thema, optional Zugriffstoken | Push aufs Handy wie die E-Mail: Titel Stufe und Maschine, darunter was passiert ist, Details und Zeitpunkt; Antippen bzw. Knopf „Maschine öffnen“ öffnet die Maschine; Priorität und Symbol nach Schwere |
| SMS-Gateway | beliebiges HTTP-SMS-Gateway: Adresse, Methode (GET/POST), Inhalt und Anmelde-Header als Vorlage mit `{to}`, `{text}`, `{key}`; Schlüssel/Passwort in eigenem, geheimem Feld; Empfänger (Nummern oder Gruppennamen des Gateways) | je Empfänger eine SMS: Stufe und Maschine, darunter die Meldung („[syschecker] Warnung: web01“), ohne Emoji und Link, nur SMS-Standardzeichen, höchstens 300 Zeichen; ohne eigene Auswahl nur kritische Ereignisse; `Idempotency-Key` gegen doppelte SMS. Beispiele (eigene JSON-API mit `Authorization: Bearer {key}`, Teltonika-Router per GET, Formular-Gateway) auf der Einstellungsseite |
| Webhook | URL, optional Geheimnis | JSON `{source, subject, title, text, severity, events[]}`: `subject` und `text` wie die E-Mail (Stufe und Maschine zuerst), `title` Stufe und Maschine bzw. Anzahl; je Ereignis `kind`, `severity`, `level`, `host`, `what`, `details`, `time` (UTC, ISO 8601), `link` sowie wie bisher `title`, `body`, `host_id`, `hostname`, `ts`; signiert mit `X-Syschecker-Signature: sha256=<HMAC>` |

Tokens, Passwörter und Webhook-URLs werden nie wieder angezeigt (auch nicht per API, dort `…_set`); leer lassen = unverändert. Per API: `GET`/`PUT /api/v1/settings/notify`, Test: `POST /api/v1/settings/notify/test/{kanal}`.

**Teams & Verantwortliche** (*Maschinen → Teams*): Ein Team hat **Mitglieder** (syschecker-Benutzer – ihre E-Mail-Adresse wird beim Versand nachgeschlagen, deaktivierte Benutzer bekommen nichts), **weitere Adressen** ohne Konto (Verteiler, Gruppenpostfach) und optional eigene **Webhooks** (Slack, Microsoft Teams, JSON-Webhook); Adressen und Webhooks werden im Formular per „+“ ergänzt. Zugeordnet wird direkt am Host (Reiter Übersicht → Karte *Eigenschaften* → *Verantwortlich: Bearbeiten*, ein Seitenpanel mit Ansprechpartner, Standort und Notiz) oder für alle Hosts einer Gruppe (z. B. Gruppe „Reverse-Proxys“ → Team Netzwerk; die direkte Zuordnung gewinnt). Meldungen zu einem Host gehen dann **zusätzlich** an sein Team – oder, umstellbar unter Benachrichtigungen, **nur** an das Team (Hosts ohne Team weiterhin an alle). Fällt ein Ziel aus, wird nur dieses erneut versucht. Team, Ansprechpartner und Standort stehen auch im Host-Export und sind per API setzbar (`PATCH /api/v1/hosts/{id}` mit `team`, `contact`, `location`, `notes`). Ereignisse, die kurz nacheinander auftreten, werden zu einer Nachricht gebündelt (Durchlauf etwa alle 10 s). Fehlgeschlagene Zustellungen werden pro Kanal bis zu insgesamt 5-mal versucht und im Versandprotokoll angezeigt.

## Jobs

**Massenaktion** (*Jobs → ▶ Massenaktion*, auch von Übersicht und Clients aus): ein Seitenpanel in drei Schritten – *Was soll passieren?* (z. B. Sicherheitsupdates installieren, alle Updates, Neustart, Pakete installieren/entfernen, Agent aktualisieren; weitere Aktionen aufklappbar), *Für welche Maschinen?* (Server/Clients und Auswahl wie „mit Sicherheitsupdates“ oder „mit ausstehendem Neustart“ – passend zur Aktion vorgeschlagen) und *Wann?* (im Wartungsfenster oder sofort). Eine Vorschau zeigt schon beim Auswählen, welche Maschinen den Job bekommen und welche wegen Update-Sperre oder anderem Betriebssystem ausgelassen werden; ohne Treffer wird nichts angelegt. Die Zahl *wartend oder laufend* zählt nur Jobs, die noch ausgeführt werden – kurz fehlgeschlagene automatische Abrufe (*wird wiederholt*) sind erledigt und stehen nur unter *alle*.

**Abbrechen und Zeitlimit:** Wartende **und laufende** Jobs lassen sich abbrechen (Job-Seite, Jobliste in der App, `POST /api/v1/jobs/{id}/cancel`). Einen laufenden Job beendet der Linux-Agent ab 0.11.19 beim nächsten Lebenszeichen (alle paar Sekunden während des Jobs); ein späteres Ergebnis wird verworfen. Bei einem geprüften Update entscheidet danach die Funktionsprüfung, ob der Snapshot gelöscht oder zurückgespielt wird. Hängt ein Job, beendet syschecker ihn selbst als fehlgeschlagen:
- **Ergebnis verloren:** War der Host gerade kurz offline, als der Job fertig wurde, liefert der Agent ab 0.11.19 das Ergebnis nach, sobald er wieder erreichbar ist. Fragt ein älterer Linux-Agent nach neuen Jobs, obwohl noch einer „läuft“, ist dessen Ergebnis verloren – der Job wird sofort als „Ergebnis nicht angekommen“ beendet.
- **Kein Lebenszeichen** zu einem laufenden Job seit 10 Minuten (Agent ab 0.11.19).
- **Zeitlimit je Art:** Git-Update/Startskript: Zeitlimit des Startskripts + 15 min; Updates 3–4 h; Pakete installieren/entfernen 2 h; Inventar, Neustart, Agent-Update 30 min; sonst 6 h. Die Job-Seite zeigt, wann ein laufender Job spätestens endet.

Der Agent führt **ausschließlich** diese Job-Typen aus. Beliebige Shell-Befehle sind bewusst nicht vorgesehen:

| Typ | apt | dnf |
|---|---|---|
| `refresh` | Inventar sofort melden | |
| `update_cache` | `apt-get update` | `dnf makecache` |
| `upgrade` | `apt-get upgrade` (optional nur Sicherheit oder einzelne Pakete; `include_phased`: von Ubuntu gestaffelt verteilte Updates sofort mitnehmen) | `dnf upgrade [--security]` |
| `full_upgrade` | `apt-get dist-upgrade` | `dnf distro-sync` |
| `install` / `remove` | `apt-get install/remove` (`remove` mit `only_installed`: nur, was installiert ist; Pakete des laufenden Kernels werden nie entfernt) | `dnf install/remove` |
| `autoremove` | `apt-get autoremove --purge`; mit `old_kernels`: zuerst alle Kernel-Pakete älter als der laufende entfernen (nur wenn der neueste Kernel läuft; ab Agent 0.11.16, Massenaktion „Alte Kernel entfernen“) | `dnf autoremove` (zypper: `purge-kernels`) |
| `reboot` | `shutdown -r +N`; mit `only_if_required` nur, wenn ein Neustart aussteht (ab Agent 0.11.11) | |
| `container_start` / `_stop` / `_restart` | Docker-/Podman-API | |
| `compose_update` | `docker compose pull && up -d` | |
| `image_prune` | ungenutzte (dangling) Images entfernen | |
| `user_ensure` | Benutzer anlegen/anpassen (Gruppen, Shell, Passwort-Hash, SSH-Keys, sudo) – nie root/Systemkonten; mit `locked: true` als gesperrtes Konto ohne Zugangsdaten (Pflichtbenutzer laut Profil) | |
| `service_access` | Dienstzugang prüfen, anlegen, ändern, entfernen ([docs/dienstzugang.md](docs/dienstzugang.md)) – nicht über den allgemeinen Job-Endpunkt, sondern über `/api/v1/hosts/{id}/service-access` | |
| `network_apply` | Netzwerk aus dem Bauplan schreiben, mit automatischer Rückabwicklung nach 90 s | |
| `cron_set` | Cronjob (de)aktivieren, Zeitplan ändern; Befehl nur mit `allow_cron_command_edit` | |
| `autoupdate_set` | automatische OS-Updates (unattended-upgrades / dnf-automatic) ein/aus | |
| `agent_update` | Agent durch signierte neue Version ersetzen | |
| `ssh_password` | SSH-Anmeldung mit Passwort für bestimmte Benutzer/alle erlauben oder sperren (mit `sshd -t`-Prüfung) | |
| `user_edit` | Benutzer anlegen oder gezielt ändern: Passwort setzen/sperren, SSH-Keys hinzufügen/ersetzen/exklusiv oder per Fingerprint entfernen, Gruppen hinzufügen/entfernen/genau setzen, sudo, Shell | |
| `cis_scan` | CIS-Abgleich mit OpenSCAP (nur prüfen): Parameter `product`, `profile`, `sha256` setzt der Server – auslösen über `POST /api/v1/hosts/{id}/cis/scan`. Installiert `openscap-scanner`, falls er fehlt. Nie auf Proxmox-Nodes. Ab Linux-Agent 0.11.25 ([docs/cis.md](docs/cis.md)) | |
| `linux_harden` | Grundschutz: `actions` aus `cloud_users` (Standardkonten des Cloud-Images löschen, Parameter `users`, nie die in `keep` und nie den letzten Admin), `cloud_sudo` (NOPASSWD-Regel `90-cloud-init-users` entfernen, nur wenn der Benutzer Admin bleibt), `x11_off` (`X11Forwarding no`, mit `sshd -t`-Prüfung). Ab Linux-Agent 0.11.11 | |
| `service_set` | Dienste einschalten + starten (`enable`) bzw. abschalten + stoppen (`disable`), z. B. laut Profil; socket-aktivierte Dienste über ihren Socket, nie der syschecker-Agent. Ab Linux-Agent 0.11.11 | |
| `locale_set` | Sprache (`locale`, z. B. `de_DE.UTF-8`) und Tastatur (`keyboard`, z. B. `de`) über `localectl`. Ab Linux-Agent 0.11.11 | |
| `user_remove` | Benutzer sperren (Passwort und SSH-Key-Login, umkehrbar) oder löschen (optional mit Home) – nie root/Systemkonten, nie den letzten Admin | |
| `nic_apply` / `nic_remove` | zusätzliche Netzwerkkarte einrichten (eigene Datei, Rückabwicklung) bzw. entfernen | |
| `firewall_enable` | ufw/firewalld einschalten; SSH-Ports und bisher erreichbare Ports bleiben offen, ausgehend bleibt erlaubt. Erreicht der Agent syschecker danach nicht innerhalb von 60 s, wird die Firewall wieder in den vorherigen Zustand versetzt (ab Linux-Agent 0.11.6) | |
| `root_set` | root-Passwort setzen/sperren, SSH-Anmeldung als root (aus / nur Schlüssel / Passwort) | |
| `time_set` | NTP-Server und Zeitzone setzen (chrony oder systemd-timesyncd) | |
| `win_install` | **Windows-Agent:** Programme aus dem Windows-Programmkatalog installieren, Parameter `programs` (z. B. `winget:Mozilla.Firefox`, `choco:7zip`). Windows-Hosts führen sonst nur `refresh`, `upgrade` (Windows-Updates, optional `security_only`), `reboot`, `verify`, `diagnose`, `win_harden`, `autoupdate_set`, `pkg_search` und `agent_update` aus | – |
| `app_update` | **Windows-Agent:** veraltete Programme per winget aktualisieren, Parameter `ids` (winget-IDs) oder `all: true` | – |
| `mac_notify` | **macOS-Agent:** Mitteilung an den angemeldeten Benutzer, Parameter `message` (leer = ausstehende Updates und veraltete Programme), `title` | – |
| `mac_harden` | **macOS-Agent:** eine Härtung aus dem Grundschutz, Parameter `action`: `firewall_on`, `stealth_on`, `guest_off`, `gatekeeper_on`, `autologin_off`. Macs führen sonst nur `refresh`, `upgrade` (`softwareupdate`, optional `security_only`), `reboot`, `verify`, `diagnose`, `autoupdate_set` und `agent_update` aus | – |
| `win_harden` | **Windows-Agent:** eine Härtung aus dem Grundschutz, Parameter `action`: `firewall_on`, `smb1_off`, `rdp_nla_on`, `guest_off`, `uac_on`, `defender_on` (meist als Fix-Entwurf über `POST /api/v1/hosts/{id}/fix`) | – |
| `verify` | Funktionsprüfung: Dienste, Ports, URLs (nur lesend) | |
| `pkg_search` | Paketquellen nach einem Namen durchsuchen – nur lesend (`apt-cache search`, `dnf repoquery`, `zypper search`, `pacman -Ss`; Windows: `winget search`), für den Paketkatalog. Parameter `query`, `limit` (höchstens 200). Nie auf Proxmox-Nodes. Ab Linux-Agent 0.11.33 bzw. Windows-Agent 0.14.4-win | |
| `diagnose` | Status und Log zu einem Thema holen – feste, nur lesende Befehle (z. B. `timedatectl`, `journalctl -u …`; Windows: Ereignisanzeige, `w32tm`, `Get-MpComputerStatus` …). Themen je Betriebssystem: `GET /api/v1/diagnose-topics` (nur Linux: `ssh`, `cloud-init`; nur Windows: `defender`, `rdp`) | |

**Warum ist nichts passiert?** Die Job-Seite wertet die Ausgabe von Paket-Jobs aus und erklärt sie unter *Was ist passiert?* – z. B. „Es wurde nichts geändert“, Updates, die Ubuntu gestaffelt verteilt (**Phasing**: kommen in den nächsten Tagen von selbst, Knopf *Zurückgehaltene trotzdem installieren*), zurückgehaltene Updates mit neuen Abhängigkeiten (Knopf *Vollständiges Upgrade*), belegte Paketverwaltung, falsche Uhrzeit, nicht erreichbare Paketquellen, voller Datenträger. Gestaffelte und zurückgehaltene Updates sind schon in der Update-Liste des Hosts markiert (ab Linux-Agent 0.11.12). **Gestaffelte Updates zählen nicht als offen** – weder in der Übersicht und den Filtern noch in Zeitplänen (Ziel „mit Updates“), Berichten, Kennzahlen oder `update_count` der API. Sie zählen erst, wenn Ubuntu sie freigibt, oder sofort, wenn es Sicherheitsupdates sind oder sie eine bekannte Lücke (CVE) schließen. Die Update-Liste des Hosts zeigt sie weiterhin mit dem Hinweis *gestaffelt*. API: `GET /api/v1/jobs/{id}` liefert dieselben Hinweise unter `hints`. Alte Kernel mit gemeldeten Lücken entfernt der Reiter *Lücken* gezielt (*Alten Kernel entfernen*) – `apt autoremove` behält den Vorgänger-Kernel absichtlich als Rückfallebene.

**Erneut ausführen:** Ein fehlgeschlagener oder abgebrochener Job hat in der Jobliste, auf der Host-Seite und auf der Job-Seite den Knopf **↻ erneut** – er legt einen neuen Job mit denselben Parametern an (der alte bleibt im Verlauf, Eintrag im Audit-Log). Es gelten dieselben Regeln wie beim ersten Mal: Rechte auf den Host, Update-Sperren, Wartungsfenster (außer der ursprüngliche Job lief sofort). Gibt es eine neuere signierte Agent-Version, wird **vorher automatisch das Agent-Update** eingereiht – Fehlerbehebungen stecken oft im Agent. API: `POST /api/v1/jobs/{id}/retry`.

**Fehlschläge abschließen:** Ist ein Fehlschlag angesehen und erledigt (z. B. von Hand behoben), markiert **erledigt** in der Jobliste bzw. **Als erledigt markieren** auf der Job- oder Aufgabenseite ihn als erledigt (operator): Er bleibt unter „alle“ sichtbar (mit „von wem“), zählt aber nicht mehr als Fehlschlag – wie eine erfolgreiche Wiederholung. Unter *Jobs → fehlgeschlagen* markiert **Alle als erledigt markieren** alle offenen auf einmal (Jobs der eigenen Hosts und Server-Aufgaben). **Löschen** (Papierkorb, admin) entfernt einen fehlgeschlagenen oder abgebrochenen Job bzw. eine Server-Aufgabe samt Ausgabe; Jobs eines Rollouts, einer Änderung oder eines geprüften Updates bleiben für deren Verlauf (dort nur „erledigt“), Aufgaben, zu denen noch etwas aufzuräumen ist (Test-VM, geholte Datei), erst danach. Beides steht im Audit-Log. API: `POST /api/v1/jobs/{id}/resolve`, `DELETE /api/v1/jobs/{id}`, `POST /api/v1/tasks/{id}/resolve`, `DELETE /api/v1/tasks/{id}`, `POST /api/v1/jobs/resolve-failed`.

**Aufbewahrung:** Fertige Jobs und Server-Aufgaben bleiben 180 Tage, die Ausgabe von Jobs wird nach 30 Tagen gekürzt.

**Log anzeigen:** Bei fehlgeschlagenen Punkten im Sicherheits-Grundcheck (z. B. „Zeit synchronisiert“) und bei Problemen im Tab „Zustand“ (Dienst ausgefallen, Platte voll) gibt es einen Knopf **Log anzeigen**; im Tab „Jobs“ lässt sich das Log zu jedem Thema abrufen. `diagnose`, `refresh` und `verify` laufen auch auf Hosts, die per `allowed_jobs` eingeschränkt sind.

zypper und pacman entsprechend. Welche Typen ein Host annimmt, begrenzt `allowed_jobs` in der `agent.conf`; Details in [docs/sicherheit.md](docs/sicherheit.md).

Paketnamen werden auf Server und Agent gegen ein striktes Muster geprüft. Die Konfigurationsdateien bleiben bei Updates erhalten (`--force-confold`).

## API

Swagger-Dokumentation unter `/api/docs`. Authentifizierung mit `Authorization: Bearer <API-Token>`:

- **Persönliche Tokens** (empfohlen): unter **Mein Konto → API-Tokens** mit Rolle (höchstens die eigene) und Ablaufdatum erzeugen. Admins sehen und widerrufen alle Tokens unter Benutzer.
- **Globales Token** (Admin-Rechte, unter Maschinen aufnehmen → Tokens & Registrierung): für ältere Skripte; unter Benutzer deaktivierbar.

Die aktuellen Versionen von Server, Linux- und Windows-Agent stehen unten auf jeder Seite; *Übersicht → Über syschecker* zeigt zusätzlich Signatur-Status, welche Agent-Versionen im Einsatz sind und was neu ist (`GET /api/v1/about`).

**Alles, was die Weboberfläche kann, geht auch über die API** – **[vollständige Liste aller Endpunkte mit Rolle und Zweck: docs/api.md](docs/api.md)** (aus der OpenAPI-Beschreibung erzeugt), interaktiv unter `/api/docs`. Bereiche: Hosts (Jobs, Wartung, Zeit/DNS/NICs/root/SSH, Fix-Entwürfe, Cron, Soll-Zustand, Grundschutz-Ausnahmen, Zustand, Export), Jobs und Massen-Jobs, Änderungen, Zeitpläne, Wartungsfenster, Update-Sperren und OS-Autoupdates, Rollouts, Hostgruppen und Teams, Profile, Mindestversionen, Paket- und Windows-Programmkatalog, Inventar und Suche, Sicherheitslücken, Baupläne, Proxmox (Umgebungen, alle VMs, Snapshots, Backups, Gastsystem, Verschieben, Vorlagen, Sicherheitsnetz), VM-Sicherung, Bereitstellung (PXE, Tokens, Freigabe), Benutzer und Tokens, alle Einstellungen (Benachrichtigungen, LDAP/SSO, Log-Weiterleitung, Grenzwerte, Backup, Server-Adresse, Windows), Berichte, Exporte und Audit-Log. Antworten gibt es auf Deutsch oder Englisch – in der Sprache des Kontos bzw. mit `Accept-Language: en` ([docs/app.md](docs/app.md#sprache)). Auch der eigene zweite Faktor lässt sich per API einrichten (`/api/v1/account/2fa…`: Authenticator-App oder E-Mail-Code, neue Wiederherstellungscodes, abschalten); Admins können 2FA per API zurücksetzen. Ist 2FA für die Rolle Pflicht und noch nicht eingerichtet, muss das beim ersten Mal im Web geschehen, weil die Anmeldung per API vorher abgelehnt wird.

Rollen: **viewer** liest, **operator** löst aus, **admin** richtet ein; Rechte pro Hostgruppe gelten auch für die API. Geheimnisse liefert die API nie zurück (nur `…_set: true`), schreibende Aufrufe landen im Audit-Log.

```bash
# Alle Hosts mit Sicherheitsupdates patchen
curl -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
     -d '{"type": "upgrade", "target": "security", "params": {"security_only": true}}' \
     https://syschecker.example.lan/api/v1/jobs/bulk

# Wo ist welche openssl-Version installiert?
curl -H "Authorization: Bearer $TOKEN" https://syschecker.example.lan/api/v1/packages/openssl

# NTP und Zeitzone auf allen Hosts des Profils ändern – mit Protokoll unter Änderungen
curl -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
     -d '{"target": "profile", "profile": "ubuntu-24.04", "time": {"ntp_servers": "ntp1.firma.lan", "timezone": "Europe/Berlin"}, "note": "CHG-4711"}' \
     https://syschecker.example.lan/api/v1/changes

# Alle Daten eines Hosts als JSON; Pakete aller Hosts als CSV
curl -H "Authorization: Bearer $TOKEN" https://syschecker.example.lan/api/v1/hosts/$HOST_ID/export
curl -H "Authorization: Bearer $TOKEN" "https://syschecker.example.lan/api/v1/exports/packages?format=csv" -o pakete.csv

# Snapshot einer (auch fremden) Proxmox-VM anlegen
curl -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
     -d '{"name": "vor-wartung", "description": "Ticket 4711"}' \
     https://syschecker.example.lan/api/v1/proxmox/vms/1/100/snapshots

# Paket für Installationen freigeben (Paketkatalog)
curl -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
     -d '{"label": "Prozessmonitor", "category": "Werkzeuge"}' https://syschecker.example.lan/api/v1/package-catalog/htop
```

Prometheus-Scrape-Config (Metriken, Beispiel-Alarme und Grafana-Dashboard: **[docs/monitoring.md](docs/monitoring.md)**):

```yaml
- job_name: syschecker
  scheme: https
  metrics_path: /api/v1/metrics
  authorization: { credentials: "<API-Token>" }
  static_configs: [{ targets: ["syschecker.example.lan"] }]
```

## Windows-VMs (Proxmox)

Windows 11 Pro und Windows Server 2022/2025 aus einem Proxmox-Template – Anleitung: **[docs/windows.md](docs/windows.md)**.
- **Template**: Windows + VirtIO + cloudbase-init installieren, dann das Skript `prepare-template.ps1` aus **Verwaltung → Windows → Template vorbereiten** ausführen: entfernt überflüssige Store-Apps, beschleunigt die erste Anmeldung, gibt Ping und RDP frei, richtet cloudbase-init und das syschecker-Bootstrap ein, schreibt die Antwortdatei (Deutsch) und startet sysprep.
- **Bauplan** (Proxmox-VM, Betriebssystem Windows): Edition, **Domänenbeitritt** (eigenes Beitrittskonto, OU), **lokale Administratoren** (Domänenkonten/-gruppen), **Remotedesktop**, **Programme** aus dem Windows-Programmkatalog (winget/Chocolatey). Beim ersten Start holt sich die VM mit dem Einmal-Token des Bauplans ihre Einrichtung (`POST /api/v1/windows/setup`); der Fortschritt steht im Bauplan-Protokoll. **Windows LAPS** verwaltet danach das lokale Administrator-Passwort je VM.
- **syschecker-Windows-Agent** (eigene VMs „mit Agent“ oder bestehende Windows-Rechner per `install-agent.ps1`): PowerShell-Skript als geplante Aufgabe unter SYSTEM, kein Dienst, kein offener Port.
  - Meldet: Programme, Windows-Updates (mit CVEs und Schweregrad), Netzwerkkarten mit Einstellungen, lauschende Ports, Dienste, Konten, Laufwerke, Defender, Firewall, SMBv1, UAC, Secure Boot, BitLocker, Domäne.
  - **Sicherheit wie bei Linux:** Grundschutz mit eigenen Windows-Prüfungen und Fix-Knöpfen (Firewall, Defender, SMBv1, RDP/NLA, UAC, Gastkonto …), fehlende Sicherheitsupdates als **Sicherheitslücken** (mit CVEs), **Support-Ende** der Windows-Versionen, **Diagnose** (Ereignisanzeige, Windows Update, Netzwerk, Defender, RDP …) – siehe [docs/windows.md](docs/windows.md#sicherheit-und-diagnose-wie-bei-linux).
  - Jobs: Updates (alle/Sicherheit, auch nach Plan mit Snapshot vorher und in Wellen), Neustart, Programme aus dem Windows-Katalog, Funktionsprüfung, automatische Windows-Updates ein/aus, signiertes Selbstupdate (wie Linux).
- **Überwachung ohne Agent** (fremde VMs): Ping (IP fest an der VM, vom QEMU-Guest-Agent oder aus der Cloud-Init-IP); antwortet eine VM über 60 s nicht mehr, kommt eine Meldung (und wieder, wenn sie zurück ist). **Snapshots, Backups, Start/Stopp, Sicherungspläne** wie bei allen Proxmox-VMs; Windows- und Linux-VMs sind farbig gekennzeichnet.

Der Ping gilt für alle VMs ohne Agent, also auch für fremde Linux-VMs.

## VM-Sicherung (Backups, Snapshots, zweiter Ort)

**Proxmox → Sicherung**: Sicherungspläne für Proxmox-VMs – alle, eine Umgebung, eine Hostgruppe, ein Proxmox-Tag (`tag:produktiv`) oder einzelne VMs (`vms:1/100,1/101`), auch fremde VMs ohne Agent. Je Plan Uhrzeit und Wochentage.
- **Sicherungsziele** werden vorher angelegt und in den Plänen nur noch ausgewählt: Proxmox-Storages (Proxmox Backup Server, NFS, SMB …) oder externe Ziele **S3, SFTP, FTP/FTPS** – optional verschlüsselt. Externe Ziele laufen über ein Hook-Skript auf den Proxmox-Nodes (syschecker zeigt den Befehl zum Einrichten); Details in [docs/proxmox.md](docs/proxmox.md#vm-sicherung-und-sicherungsziele).
- **Backup (vzdump)** auf ein Ziel (Proxmox-Storage), optional zusätzlich an einen **zweiten Ort** (anderer Proxmox-Storage oder S3/SFTP/FTP). Aufbewahrung: Proxmox-Storages die letzten N je Plan (`prune-backups keep-last`), externe Ziele die letzten N je VM (im Ziel eingestellt).
- **Snapshots** rollierend: die letzten N Snapshots des Plans bleiben, eigene Snapshots werden nicht angefasst.
- **Wiederherstellungstest** nach Plan: das neueste Backup als Test-VM **ohne Netzwerk** zurückspielen, starten, prüfen, ob das Gastsystem antwortet (QEMU-Guest-Agent), wieder löschen – rollierend über alle VMs, mit Meldung bei Fehlschlag. Details: [docs/proxmox.md](docs/proxmox.md#wiederherstellungstest-geht-das-backup-wirklich)
Jeder Lauf wird je VM protokolliert, Fehler werden gemeldet („Backup fehlgeschlagen“). „jetzt ausführen“ startet einen Plan sofort.

## Paketkatalog

**Bereitstellen → Paketkatalog**: Pakete, die installiert werden dürfen, werden vorher angelegt (Name, Anzeigename, Kategorie, abweichender RPM-Name für Rocky/Alma/Fedora/SUSE) oder aus dem Bestand der Hosts übernommen. Profile, Baupläne, VM-Vorlagen, Installations-Jobs, Massenaktionen, Zeitpläne und Rollouts wählen daraus aus – kein Freitext. Solange „Installationen nur aus dem Katalog“ an ist (Standard, sobald der Katalog Einträge hat), lehnt der Server andere Pakete ab, auch über die API. RPM-Hosts bekommen automatisch den hinterlegten RPM-Namen.

**In Paketquellen suchen** (nur Admins): Suchbegriff eingeben und einen Host wählen, dessen Paketquellen durchsucht werden – ein Linux-Host mit apt, dnf, zypper oder pacman oder ein Windows-Host (winget). Der Host führt dafür den nur lesenden Job `pkg_search` aus (zu sehen unter *Jobs*), installiert wird nichts. Die Treffer (Name, Version, Beschreibung; höchstens 200, genaue Namen zuerst) wählt man an und nimmt sie mit einer Kategorie in den Paket- bzw. Windows-Programmkatalog auf; die Beschreibung aus der Paketquelle wird übernommen. Proxmox-Nodes und Macs stehen nicht zur Wahl: Proxmox-Nodes bekommen grundsätzlich keine solchen Jobs, und für Macs gibt es keinen Installationskatalog. Braucht Linux-Agent 0.11.33 bzw. Windows-Agent 0.14.4-win – ältere Agents melden das im Job. API: `GET /api/v1/package-catalog/search/hosts`, `POST /api/v1/package-catalog/search`, `GET /api/v1/package-catalog/search/{job_id}`, `POST /api/v1/package-catalog/search/{job_id}/add`.

## Mehrere Netzwerkkarten

Im Bauplan unter **Weitere Netzwerkkarten** (bis zu 7): je Karte Bridge und VLAN (Proxmox), Name im System, IPv4 (DHCP/statisch, Gateway meist leer lassen) und IPv6. Proxmox-VMs bekommen sie als `net1`, `net2` … mit eigener MAC und cloud-init-Einstellung (`ipconfig1` …); bei PXE/USB richtet der Agent sie nach der Installation ein. **Nachträglich** auf der Host-Übersicht: „Netzwerkkarte hinzufügen“ hängt sie an die laufende Proxmox-VM (Hotplug) und der Agent richtet sie ein – in einer eigenen Datei, die Hauptkarte bleibt unberührt; ist der Server danach nicht erreichbar, wird die Änderung zurückgenommen. „entfernen“ nimmt Konfiguration und VM-Karte wieder weg.

**CPU-Typ** (Bauplan, Proxmox): Standard `x86-64-v2-AES` – mit AES-Befehlen (schnelles SSH/TLS) und weiter zwischen Nodes migrierbar; `host` reicht alle Befehle der echten CPU durch (schnellste Variante, aber keine Live-Migration zwischen Nodes mit unterschiedlichen CPUs). Gilt nur für neu erstellte VMs; bestehende VMs stellt man in Proxmox um (VM → Hardware → Prozessoren → Typ, dann VM neu starten). Die VM-Seite in syschecker zeigt den CPU-Typ und warnt bei `kvm64`/`qemu64` (keine AES-Befehle, langsames SSH/TLS).

## Server-Adresse, DNS und Umzug

Für `SYSCHECKER_PUBLIC_URL` am besten einen **DNS-Namen** verwenden (z. B. `https://syschecker.firma.lan`) statt einer IP. Ändert sich die IP des Servers, wird nur der DNS-Eintrag angepasst. Fällt DNS einmal aus, nutzen die Agents automatisch die **zuletzt bekannte IP** des Namens (Zertifikat und Host-Header weiter mit dem Namen).

**Verwaltung → Server-Adresse & Umzug**: neue Adresse eintragen (testen, übernehmen). Sie gilt sofort für install.sh, USB/PXE, cloud-init und Links; jeder Agent bekommt sie mit der Antwort auf seinen nächsten Bericht, prüft sie (`/healthz` mit Zertifikatsprüfung) und stellt erst dann um – die bisherige Adresse bleibt als Rückfall. Die Seite zeigt, welche Hosts noch über die alte Adresse kommen. Hosts mit IP in der Adresse (z. B. aus der Test-Installation) lassen sich so auf einen DNS-Namen umziehen.

Ändert sich die **IP eines Hosts**, übernimmt der Server sie beim nächsten Bericht (Ping, SSH-Link, Übersicht); maßgeblich ist die Adresse der Schnittstelle mit der Default-Route. Der Wechsel wird als Ereignis gemeldet („IP-Adresse eines Hosts hat sich geändert“).

## Konfiguration

| Variable | Standard | Bedeutung |
|---|---|---|
| `SYSCHECKER_PUBLIC_URL` | aus Request | URL, unter der Agents und Installer den Server erreichen |
| `SYSCHECKER_ADMIN_USER` / `_PASSWORD` | `admin` / generiert | Erster Admin, wird **nur beim ersten Start** angelegt. Ein generiertes Passwort steht im Log |
| `SYSCHECKER_ENROLL_TOKEN` | generiert | Registrierungs-Token für Agents und Provisionierung |
| `SYSCHECKER_API_TOKEN` | generiert | Bearer-Token für die Admin-API |
| `SYSCHECKER_DB` | `data/syschecker.db` | SQLite-Datenbank; ihr Ordner ist auch das Datenverzeichnis (Schlüssel, Backups) |
| `SYSCHECKER_DATABASE_URL` | – | PostgreSQL statt SQLite, z. B. `postgresql://syschecker:…@db1:5432/syschecker?sslmode=verify-full` – Voraussetzung für einen Standby-Server, siehe [docs/standby.md](docs/standby.md) |
| `SYSCHECKER_NODE_NAME` | Hostname | Name dieses Servers im Standby-Betrieb (*Über syschecker → Server und Datenbank*) |
| `SYSCHECKER_BOOT_DIR` | `data/boot` | Netboot-Dateien, ausgeliefert unter `/boot/` |
| `SYSCHECKER_OFFLINE_AFTER` | `30` | Sekunden ohne HTTPS-Lebenszeichen **oder** ohne Ping-Antwort bis „offline“ |
| `SYSCHECKER_REPORT_INTERVAL` | `300` | vollständiges Inventar (Sekunden) |
| `SYSCHECKER_HEARTBEAT_INTERVAL` | `10` | Lebenszeichen des Agents (Sekunden) |
| `SYSCHECKER_PING_INTERVAL` | `10` | ICMP-Ping vom Server zu jedem Host (Sekunden) |
| `SYSCHECKER_REQUIRE_HTTPS` | `true` | Web, API und Agent nur über HTTPS (HTTP → Weiterleitung bzw. 403) |
| `SYSCHECKER_TLS_CERT` / `_KEY` | – | Zertifikat direkt im Server (ohne Reverse-Proxy) |
| `SYSCHECKER_CA_FILE` | – | interne CA (PEM); wird neuen Maschinen eingebettet, unter `/ca.crt` angeboten und gilt zusätzlich für ausgehende Verbindungen (Mailserver, Proxmox, OSV-Spiegel) |
| `SYSCHECKER_TLS_MODE` | `files` | nur Docker/Caddy: `files` (deploy/tls/), `auto` (Let's Encrypt), `internal` (Caddys eigene CA) |
| `SYSCHECKER_LOCK_AFTER` / `SYSCHECKER_LOCK_MINUTES` | 5 / 15 | Kontosperre nach Fehlversuchen (0 = aus); gilt nicht für Adressen, von denen sich der Benutzer in den letzten 90 Tagen erfolgreich angemeldet hat |
| `SYSCHECKER_IP_LOCK_AFTER` / `SYSCHECKER_IP_LOCK_MINUTES` | 10 / 30 | Sperre pro Absender-Adresse nach Fehlversuchen innerhalb einer Stunde, unabhängig vom Benutzernamen (0 = aus) |
| `SYSCHECKER_OSV_URL` | osv.dev | Quelle der Sicherheitsmeldungen (interner Spiegel: `https://…` oder `file:///…`, gleiche Struktur wie der OSV-Bucket) |
| `SYSCHECKER_BACKUP_DIR` | `backups/` neben der DB | Ziel der Backups |
| `SYSCHECKER_BACKUP_PASSPHRASE` | – | Passphrase für verschlüsselte Backups (dann nicht in der Datenbank); auch für `restore` nötig |
| `SYSCHECKER_AGENT_SIGNING_KEY` | `agent-signing.key` neben der DB | Schlüssel, mit dem der Server Agent-Updates signiert (wird erzeugt) |
| `SYSCHECKER_AGENT_PUBKEY` | – | öffentlicher Schlüssel eines **offline** verwahrten Signaturschlüssels; dann signiert der Server nicht selbst (siehe `docs/sicherheit.md`) |
| `SYSCHECKER_PROVISIONING_URL` | – | optionale HTTP-Adresse **nur** für Boot-Dateien/Installer-Konfiguration (PXE) |
| `SYSCHECKER_SECURE_COOKIES` | wie `REQUIRE_HTTPS` | Cookies nur über HTTPS |
| `SYSCHECKER_ROLE` | `all` | Rolle des Prozesses: `all`, `web` (Oberfläche + API), `ingest` (nur Agent-/Installer-Pfade), `worker` (nur Hintergrundaufgaben, genau einmal; mit PostgreSQL einer je Server, aktiv ist nur einer) – siehe [docs/architektur.md](docs/architektur.md) |
| `SYSCHECKER_ADMIN_NETS` | `private_ranges` | nur Docker/Caddy: Netze, aus denen Oberfläche und Benutzer-API erreichbar sind (Leerzeichen-getrennt, z. B. `10.10.0.0/24 10.99.0.0/16`); Agent-Pfade gelten überall |
| `SYSCHECKER_LANGUAGE` | `de` | Standardsprache (`de` oder `en`), solange ein Admin sie nicht unter *Benutzer & Rollen → Richtlinien* festlegt |
| `SYSCHECKER_HOST` / `SYSCHECKER_PORT` | `0.0.0.0` / `8000` | Adresse und Port des Servers |
| `SYSCHECKER_TRUSTED_PROXIES` | `127.0.0.1` | Reverse-Proxys, deren `X-Forwarded-*` gelten (Docker: nur der Caddy-Container). Nie `*`, wenn der Server-Port direkt erreichbar ist |
| `SYSCHECKER_AGENT_DIR` | `agent/` im Paket | Verzeichnis der ausgelieferten Agent-Dateien (Linux und Windows) |
| `SYSCHECKER_AGENT_CONFIG` | `/etc/syschecker/agent.conf` | **auf dem Linux-Host:** anderer Pfad der Agent-Konfiguration |

Agent-Konfiguration: `/etc/syschecker/agent.conf` (siehe `agent/agent.conf.example`).

## Sicherheit

- Jeder Host bekommt ein eigenes Token. Der Server speichert davon nur den SHA-256-Hash. Ein Host sieht und beendet ausschließlich seine eigenen Jobs.
- Die Session ist ein signiertes Cookie (HttpOnly, SameSite=Strict) und ist an eine Sitzungsgeneration des Benutzers gebunden. Zusätzlich lehnt der Server POST-Anfragen von fremden Origins ab.
- Der API-Token hat Admin-Rechte. SMTP-Passwort und Slack-Webhook liegen in der Datenbank, sichere sie also wie ein Geheimnis.
- Das **Registrierungs-Token** ist ein Gemeinschafts-Geheimnis. Es steckt in Installer-URLs, PXE-Konfiguration und Cloud-init-Snippets. Wer es kennt, kann Maschinen registrieren und die Provisionierungsdaten lesen (dazu gehört auch der Passwort-Hash aus dem Profil). Daher: Provisionierung nur im vertrauenswürdigen Netz betreiben, SSH-Keys statt Passwörtern verwenden, das Token bei Bedarf über `SYSCHECKER_ENROLL_TOKEN` rotieren.
- Den Server im Produktivbetrieb hinter TLS betreiben (Caddy liegt bei). Mit eigener CA genügt `SYSCHECKER_CA_FILE` – neue Agents bekommen sie automatisch ([docs/tls.md](docs/tls.md)).

## Entwicklung

```bash
pip install -e ".[dev]"
pytest
SYSCHECKER_ADMIN_PASSWORD=dev python -m syschecker_server.main   # http://localhost:8000
python3 agent/syschecker_agent.py -c /dev/null collect              # Inventar lokal ansehen
```

Aufbau:

```
agent/                      Agent (eine Datei, nur Standardbibliothek) + systemd-Unit
server/syschecker_server/   FastAPI-Server: api.py, web.py, provisioning.py, installers.py,
                            drift.py, notify.py, db.py
tools/                      ISO-Builder, Netboot-Vorbereitung, Proxmox-Template, iPXE-Build
deploy/                     Docker Compose, Caddy, systemd, dnsmasq
docs/                       Zero-Touch, PXE, Proxmox
```

## Lizenz

syschecker steht unter der [GNU Affero General Public License 3.0](LICENSE) (`AGPL-3.0-only`), © 2026 pilotofpackets.

- Benutzen, ansehen, ändern und weitergeben darf es jeder, auch in Firmen.
- Wer eine **geänderte** Fassung weitergibt oder anderen über das Netz anbietet, muss ihnen deren Quellcode unter derselben Lizenz geben.
- Es gibt keine Gewährleistung.

Mitgeliefert wird Swagger UI (Apache-2.0, `server/syschecker_server/static/swagger/LICENSE`). Die Lizenzen aller Python-Pakete stehen in der SBOM (*Über syschecker → SBOM herunterladen*).

## Roadmap-Ideen

- Weitere Benachrichtigungskanäle (Matrix, Teams, Telegram)
- Festplatten-Prognose mit Wochenrhythmus (z. B. sonntägliche Vollbackups)
