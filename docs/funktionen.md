# Funktionsübersicht

Alles, was syschecker kann – nach Bereichen geordnet, je kurz zusammengefasst, mit Verweis auf die ausführliche
Anleitung. English: [en/features.md](en/features.md). **Screenshots** der wichtigsten Seiten:
[screenshots/aktuell](screenshots/aktuell/README.md) (neu erzeugen mit `python3 tools/screenshots.py`). Stand: syschecker 0.17, Linux-Agent 0.11.38. Was wann dazukam, steht im [CHANGELOG](../CHANGELOG.md).

**In einem Satz:** syschecker inventarisiert, überwacht und steuert Linux-, Windows- und macOS-Maschinen sowie
iPhones/iPads, baut neue Maschinen per Bauplan (Proxmox, PXE, USB), sichert Proxmox-VMs und prüft die Sicherheit –
über eine Weboberfläche, eine REST-API und eine iPhone/iPad-App.

| Bereich | Kurz |
|---|---|
| [1. Maschinen aufnehmen und bereitstellen](#1-maschinen-aufnehmen-und-bereitstellen) | Bauplan, Serien, Zero-Touch (Proxmox, PXE, USB), Einzeiler, Windows per GPO, Mac, iPhone/iPad per QR-Code |
| [2. Inventar und Überblick](#2-inventar-und-überblick) | Pakete, Kernel, Software, Konten, Netzwerk, Dienste, Container, Cron, Inventarliste, Suche, Gruppen |
| [3. Updates und Jobs](#3-updates-und-jobs) | Updates (auch nur Sicherheit), Aufträge an die Agents, Zeitpläne, Wartungsfenster, Wellen, Änderungen |
| [4. Soll-Zustand und Abweichungen](#4-soll-zustand-und-abweichungen) | Profile, Abweichungen, Soll-Zustand je Host, Mindestversionen, Paketkatalog |
| [5. Zustand und Leistung](#5-zustand-und-leistung) | Platte, Dienste, Zertifikate, RAM/Last, Verläufe, Prognosen, Support-Ende, Wartungsmodus |
| [6. Sicherheit](#6-sicherheit) | Grundschutz, CIS-Abgleich, Sicherheitslücken, Anmeldungen & Ereignisse, Konten, Dateiänderungen |
| [7. Proxmox](#7-proxmox) | Umgebungen und Cluster, VMs steuern, Snapshots, Sicherheitsnetz, geprüfte Updates, Umzug, Proxmox-Zustand |
| [8. VM-Sicherung](#8-vm-sicherung) | Sicherungspläne, Ziele (PBS, S3, SFTP, Restic, Borg, Rclone), Wiederherstellen, Wiederherstellungstest |
| [9. Git-Projekte](#9-git-projekte) | Anwendungen aus GitHub & Co.: Stand abgleichen, pull + Startskript, Deploy-Keys |
| [10. Clients (Arbeitsplätze)](#10-clients-arbeitsplätze) | Rolle Client, Windows/macOS-Agent, veraltete Programme, gefundene Geräte (AD, DHCP) |
| [11. Meldungen und Bereitschaft](#11-meldungen-und-bereitschaft) | E-Mail, Slack, Teams, Telegram, Matrix, ntfy, SMS-Gateway, Webhook, App-Push, Bereitschaftsplan mit Eskalation |
| [12. Berichte, Export und Schnittstellen](#12-berichte-export-und-schnittstellen) | CSV/JSON, PDF-Berichte, REST-API, Prometheus/Grafana, Syslog/Splunk/SIEM |
| [13. Benutzer, Anmeldung und Rechte](#13-benutzer-anmeldung-und-rechte) | Rollen, Rechte je Hostgruppe, LDAP/AD, SSO, Zwei-Faktor, API-Tokens, Audit-Log |
| [14. App für iPhone und iPad](#14-app-für-iphone-und-ipad) | Verwalten wie im Web, Push ohne Inhalte, Gerätemodus für Mitarbeiter-Geräte |
| [15. Betrieb von syschecker](#15-betrieb-von-syschecker) | Docker, PostgreSQL, Standby, Load Balancer, Backup, signierte Updates, TLS, Einrichtungsassistent |
| [16. Grundsätze](#16-grundsätze) | Pull statt Push, feste Auftragstypen, Proxmox-Nodes geschützt, prüfen statt still ändern |

---

## 1. Maschinen aufnehmen und bereitstellen

- **Neuer Host per Bauplan:** Hostname, Netzwerk (DHCP oder statisch, VLAN, IPv6, DNS), Benutzer (auch nur mit
  SSH-Key), Pakete, Profil – syschecker legt die VM direkt in **Proxmox** an (Klon eines Cloud-Image-Templates mit
  cloud-init) oder liefert alles an **PXE** bzw. einen **USB-Stick/ISO** aus. Die VM wartet aufs Netz, statt
  aufzugeben; das Gateway wird vorher geprüft. [bauplan.md](bauplan.md), [zero-touch.md](zero-touch.md), [pxe.md](pxe.md)
- **Serien:** `lxws01`, `lxws02` … aus einem Bauplan (Präfix + Name + laufende Nummer, IPs aus einem Bereich),
  „Weitere Hosts dieser Serie“ per Knopf. Ein Proxmox-Template lässt sich an ein Profil binden.
- **IPAM (NetBox oder eigene API):** im Bauplan das Netz aus dem IPAM wählen – Maske, Gateway, VLAN und die
  nächste freie Adresse kommen von dort; beim Erstellen der VM trägt syschecker die Adresse ein (mit Hostname und MAC),
  steht sie dort schon unter anderem Namen, entsteht keine VM. Die Netzwerk-Seite zeigt zu jeder Adresse den Namen aus
  dem IPAM und markiert, was dort fehlt. Gelöscht wird im IPAM nie etwas. [ipam.md](ipam.md)
- **Komplett neu aufsetzen** nach Bauplan – vorher automatisch ein vzdump-Backup.
- **Bestehende Maschinen** (*Maschinen aufnehmen*): fertige Befehle für Linux (Einzeiler), **Windows** (Server mit
  Registrierungs-Token, Arbeitsplätze per GPO-Startskript), **Mac** (Einzeiler oder MDM), **iPhone/iPad**
  (QR-Code). Linux auch per **SSH-Push** aus syschecker. [clients.md](clients.md), [windows.md](windows.md),
  [macos.md](macos.md), [ios.md](ios.md)
- **Windows-VMs** aus Templates mit Domänenbeitritt, Windows LAPS und Programmkatalog. [windows.md](windows.md)
- **Freigabe neuer Hosts:** neue Agents warten auf einen Admin – oder werden automatisch freigegeben (Client-Netz +
  im AD, Einmal-Token, Bauplan-Token).
- **Fremde Maschinen ohne Agent** (nur Proxmox + Ping) und eine **VM-Bestell-API** mit Katalog und Grenzen.
  [api-vms.md](api-vms.md)

Unterstützt (Agent): Ubuntu, Debian, Rocky/Alma/RHEL, Fedora, openSUSE/SLES, Arch (apt, dnf, zypper, pacman),
Windows (PowerShell-Agent), macOS (eigener Agent ohne Zusatzsoftware), iPhone/iPad (Gerätemodus der App).

## 2. Inventar und Überblick

- **Je Maschine:** Betriebssystem, Kernel (laufend und installiert), Hardware, Datenträger, Netzwerkkarten,
  installierte Pakete mit Version, Dienste, offene Ports, Konten mit Admin-Rechten und SSH-Keys, Container, Cronjobs
  und Timer, überwachte Konfigurationsdateien, Änderungshistorie (was wann installiert/entfernt wurde).
- **Flotte:** Paket-Matrix „welche Version ist wo?“, Kernel-Übersicht, **Software nach Kategorien** (Webserver,
  Datenbank, VPN …) und zusätzlich installierte Software, „welcher SSH-Key ist wo?“, IP-Übersicht je Subnetz mit
  doppelten IPs, Container-Images und neuere Versionen.
- **Inventarliste** aller Rechner mit Hersteller, Modell, Seriennummer, Support-Ende, Inventarnummer, Garantie,
  Standort – CSV/JSON-Export und CSV-Import. [inventar.md](inventar.md)
- **Globale Suche** nach Host, IP, MAC, Paket, Konto, Container, Dienst.
- **Hostgruppen** nach Diensten, Paketen, Tags, Profilen, Kategorien, Namensmustern oder fest; **Teams** mit
  Verantwortlichen, Ansprechpartner und Standort je Host – auch bei Clients und Proxmox-Nodes; der Ansprechpartner des
  Teams gilt für alle Hosts ohne eigenen. **Regeln** ordnen Teams automatisch zu, z. B. ein Standard-Team für alle
  Clients oder nach System, Name (regulärer Ausdruck), Tag und Netz. [clients.md](clients.md#standard-team-für-clients)
- **Gefundene Geräte ohne Agent** aus Active Directory, Windows-DHCP, Kea und OPNsense (mehrere Instanzen).
  [clients.md](clients.md#gefundene-geräte-ad-dhcp)

## 3. Updates und Jobs

- **Updates:** offene Updates je Host, Sicherheitsupdates getrennt („9 Sicherheit“; „Updates“ zählt nur die übrigen,
  nicht beide doppelt), Neustart nötig. **Gestaffelte bzw.
  zurückgehaltene Updates** (z. B. Ubuntu-Phasing) werden ruhig als „zurückgestellt“ angezeigt, nicht als Fehler.
  [zustand.md](zustand.md#zurückgestellte-updates-gestaffelt-zurückgehalten)
- **Aufträge an die Agents (Jobs)** – nur fest definierte Typen: Updates (alle/nur Sicherheit), dist-upgrade,
  Pakete installieren/entfernen, alte Kernel entfernen, Neustart, Container und Compose-Projekte, Benutzer, SSH,
  Zeit/NTP, DNS, Netzwerk (mit automatischer Rückabwicklung), Dienste, Sprache/Tastatur, Cron, automatische Updates,
  Grundschutz-Fixes, Diagnose, CIS-Abgleich, Agent-Update. Einzeln, als **Massenaktion** (auch „Zurückgestellte
  Updates installieren“ für alle Maschinen mit gestaffelten/zurückgehaltenen Updates) oder als **Fix-Entwurf**,
  der erst nach Bestätigung läuft. [README → Jobs](../README.md#jobs)
- **Pakete gezielt überall aktualisieren** (z. B. `nodejs` nach einer Lücke): Vorschau, dann je Host ein Job.
- **Zeitpläne und Wartungsfenster** (je Host, Gruppe, Rolle), Update-Sperren, „sofort“ zum Übergehen des Fensters.
- **Rollouts in Wellen:** erst Testgruppe, dann z. B. Reverse-Proxys einzeln nacheinander, dann der Rest; Stopp
  bei Fehlern.
- **Änderungen** (NTP, DNS, Benutzer) für viele Hosts auf einmal. Benutzer sperren, entsperren und löschen geht
  direkt in der Kontenliste einer Maschine – auf Wunsch gleich auf allen Maschinen mit demselben Konto.
  Nach dem Entsperren gilt alles wie vorher (Passwort, Gruppen, sudo, SSH-Freigabe).
- **Alle Aktivitäten unter Jobs:** Agent-Aufträge **und** Server-Aufgaben (VM-Sicherung, Snapshots,
  Wiederherstellung, Umzug, Backup, Update, CIS-Inhalt laden) mit Status, Auslöser und Protokoll; abbrechen,
  Zeitüberschreitung erkennen, „erneut ausführen“; ein Fehlschlag gilt als erledigt, wenn die Wiederholung klappt –
  oder von Hand **als erledigt markiert** (einzeln oder alle auf einmal); **löschen** für Admins. [README → Jobs](../README.md#jobs)
  Laufende Sicherungen und Wiederherstellungstests lassen sich **abbrechen** (laufende Proxmox-Sicherung wird gestoppt).
  „Git-Abgleiche ausblenden“ blendet die Abgleiche aus, auch laufende und wiederholte. Sichtbar bleibt nur, was du selbst
  gestartet hast und noch läuft, und ein Abgleich, der länger als 15 Minuten hängt.
- **VM gesperrt (Backup läuft):** Update-Jobs warten, bis das Backup fertig ist, statt zu scheitern; früher so
  gescheiterte Jobs werden einmal automatisch wiederholt. [proxmox.md](proxmox.md#7-sicherheitsnetz-snapshot-vor-updates-backup-vor-dem-neu-aufsetzen)

## 4. Soll-Zustand und Abweichungen

- **Profile:** Pflicht- und verbotene Pakete, Versionsvorgaben, OS-Version, Kernel-Muster, Pflicht-Container,
  Dienste, Benutzer, Firewall. [README → Profile](../README.md#profile-soll-zustand)
- **Abweichungen (Drift)** je Host, farbige Zeilen, Bestätigen mit Grund („bewusst so gewollt“).
- **Soll-Zustand je Host:** Profil + Ergänzungen aus dem Bauplan; Netzwerk, Benutzer und Pakete werden **erst auf
  Knopfdruck** angewendet.
- **Mindestversionen** (z. B. „OpenSSL ≥ 3.0.13“) mit Meldung.
- **Paketkatalog** (Linux) und **Programmkatalog** (Windows, winget) für Baupläne und Profile – Pakete direkt in den
  Paketquellen eines Hosts suchen (apt, dnf, zypper, pacman, winget; nur lesender Job, nie auf Proxmox-Nodes) und
  mit Beschreibung übernehmen.

## 5. Zustand und Leistung

- Festplatte/Inodes fast voll mit **Prognose „voll in N Tagen“**, fehlgeschlagene systemd-Dienste, ablaufende
  **TLS-Zertifikate** (Dateien und lokale Ports), anhaltend knapper RAM oder hohe Last, Sicherheitsupdates zu lange
  offen, **Support-Ende des Betriebssystems**, VMs ohne aktuelles Backup. [zustand.md](zustand.md)
- **Verläufe** von CPU, RAM, Platte und Antwortzeit (6 Stunden bis 1 Jahr, auch für VMs ohne Agent); der Agent misst
  alle 10–30 s und liefert Minutenwerte mit **Spitzen**, bei Ausfall bis 24 h nachgeliefert.
- **Wartungsmodus** je Host oder Gruppe (keine Meldungen), Grenzwerte einstellbar, „ignorieren“ je Host.
- Erreichbarkeit per Ping und Lebenszeichen; Offline-Gründe werden angezeigt.
- **Mac im Detail:** Autostart (Anmelde-/Hintergrundobjekte, LaunchAgents/Daemons mit Signatur), Berechtigungen
  (Festplattenvollzugriff, Bildschirmaufnahme …), Akku, Time Machine, Startsicherheit, Konfigurationsprofile,
  Browser-Erweiterungen (Safari, Chrome, Edge, Firefox …), Freigaben, Bluetooth, Drucker. [macos.md](macos.md)
- **Mac-Programme aufräumen:** je Programm, Homebrew-Paket und Installer-Paket (je Hersteller) ein Befehl zum
  Entfernen; mehrere anhaken → **ein Sammelbefehl**. Kein Fernlöschen – ausgeführt wird von Hand im Terminal.
- **Netzwerk auf einen Blick** (Übersicht jeder Maschine): aktive Karte, IP, Gateway, DNS-Server und Suchdomänen –
  jeweils ob **automatisch (DHCP)** oder **statisch**.

## 6. Sicherheit

Eigener Bereich mit Erklärungen in Alltagssprache. [sicherheit.md](sicherheit.md)

- **Grundschutz:** Punktzahl je Host – Linux (Root-Login per SSH, Passwort-Login, Firewall, automatische Updates,
  Konten ohne Passwort, Telnet/FTP …), Windows (Defender, SMBv1, RDP/NLA, UAC, BitLocker …), macOS (FileVault,
  Gatekeeper, SIP …); Ausnahmen mit Begründung, Fix-Knöpfe, Meldung bei Verschlechterung.
- **CIS-Abgleich für Linux:** OpenSCAP mit den CIS-Profilen von ComplianceAsCode (Level 1/2, Server/Workstation) –
  Erfüllungsgrad, Regeln mit CIS-Nummer, Begründung und Behebungs-Skript, Ausnahmen, Verlauf, CSV-Bericht;
  nur prüfen. [cis.md](cis.md)
- **Sicherheitslücken:** täglicher Abgleich mit den Sicherheitsmeldungen der Distributionen (osv.dev oder Spiegel) –
  CVEs, betroffene Hosts, was hilft (Update, Neustart, alte Kernel weg) oder „nur beobachten“.
- **Anmeldungen & Ereignisse** (Sicherheitsprotokolle von Linux, Windows, macOS): Fehlanmeldungen, Sperren,
  Admin-Rechte, gelöschte Protokolle, Schadsoftware. [log-weiterleitung.md](log-weiterleitung.md#sicherheitsprotokolle-der-hosts)
- **Dienstzugang:** eingeschränktes Konto, mit dem ein anderes System per SSH genau einen Befehl ausführen darf, am Host
  und in Profil und Bauplan, mit Vorschau. [dienstzugang.md](dienstzugang.md)
- **Benutzerkonten** und SSH-Keys, **Zertifikate**, **Dateiänderungen** (sshd_config, sudoers, passwd, Cron,
  Paketquellen … mit Diff; Geheimnisse nur per Prüfsumme), **Mindestversionen**.
- **Veraltete Programme** auf Windows/macOS zählen als Lücke.
- **iPhone/iPad:** iOS veraltet, keine Code-Sperre, meldet sich nicht. [ios.md](ios.md)

## 7. Proxmox

[proxmox.md](proxmox.md)

- **Mehrere Umgebungen** (Standorte, Cluster), gekennzeichnet als Produktion, Test oder Entwicklung; Cluster mit
  Ausweich-Adressen, Cluster-CA, gepinnte Fingerprints.
- **VMs automatisch wieder starten** nach einem unerwarteten Ausfall – je VM einschaltbar, einmal je Ausfall, nur mit genug
  freiem Arbeitsspeicher.
- **Alarm, wenn eine VM unerwartet aus ist** – auch ohne Agent; solche VMs lassen sich in die Serverliste übernehmen.
- **VMs im Blick und steuern** – auch ohne Agent: Status, CPU, RAM, Disk, Node, Snapshots, Backups; starten,
  herunterfahren, neu starten, löschen, neu aufsetzen; Snapshots anlegen, löschen, zurücksetzen.
- **Sicherheitsnetz:** Snapshot vor jedem Update (wartet, wenn die VM gesperrt ist), Backup vor dem Neu-Aufsetzen,
  automatisches Aufräumen.
- **Geprüfte Docker- und Git-Updates:** Snapshot → Update → Funktionsprüfung (Dienste, Container, URLs) →
  Snapshot löschen oder automatisch zurückspielen.
- **VMs verschieben** auf einen anderen Node oder in eine andere Umgebung.
- **Proxmox selbst überwachen:** Nodes, Storages mit Prognose, ZFS, Ceph, Quorum, Zertifikate, SMART/Wearout der
  Platten, **Updates der Nodes (nur Anzeige)**, Proxmox Backup Server (Belegung, Verify, GC, Sync).
- **Geschützte Proxmox-Nodes:** Auf Nodes führt syschecker nie Updates, Neustarts oder Änderungen aus – weder per
  Server noch per Agent; nur lesende Aufträge und, ausdrücklich ausgelöst, die Einrichtung von Sicherungszielen.
- **VM-Vorlagen** und **VM-Bestell-API** mit Katalog. [api-vms.md](api-vms.md)

## 8. VM-Sicherung

[proxmox.md → VM-Sicherung](proxmox.md#vm-sicherung-und-sicherungsziele)

- **Sicherungs- und Snapshot-Pläne** je VM, Gruppe oder Umgebung; „Jetzt sichern“ für einzelne VMs;
  Fortschritt mit Restzeit, Dauer und Upload-Menge vorher geschätzt und am Ende gemessen.
- **Ziele:** Proxmox-Storages, **PBS**, **S3, SFTP, FTP**, **Restic, Borg, Rclone** (verschlüsselt); Einrichtung
  auf den Nodes per Knopf; fehlende Werkzeuge werden mitinstalliert.
- **Bandbreite und Upload-Zeitfenster** je Ziel, **Platz am Ziel** mit Verlauf und Warnung, Bedarf je VM.
- **Sicherungs-Übersicht (3-2-1):** Ist jede VM gesichert, wie alt, geprüft, außer Haus, getestet?
- **Prüfung der Kopien außer Haus** (borg/restic check, Dateiliste).
- **Wiederherstellen** aus syschecker (neue VM oder ersetzen), auch **von externen Zielen**.
- **Wiederherstellungstest:** Geht das Backup wirklich? Auch von Restic/Borg/S3, mit „Beheben“-Knopf.
- **Monatlicher Sicherungsbericht als PDF** und Meldung „VM-Sicherung fertig“ mit Menge je VM.
- **Backup von syschecker selbst** (Datenbank, täglich, Kopie an zweiten Ort).

## 9. Git-Projekte

[git.md](git.md)

- Anwendungen aus GitHub & Co. binden oder klonen, Stand abgleichen (neue Commits, lokale Änderungen).
- `git pull` plus Startskript per Knopf oder automatisch; öffentliche Repos per https, private per SSH mit
  Deploy-Key je Projekt.
- Nur in freigegebenen Verzeichnissen (`git_roots`), Git läuft als Besitzer des Repositorys.
- Optional als **geprüftes Update** mit Snapshot und Zurückspielen.

## 10. Clients (Arbeitsplätze)

[clients.md](clients.md)

- **Rolle Server oder Client** (automatisch nach Client-Netzen), eigene Regeln: keine Wartungsfenster, verwaist
  nach N Tagen, getrennt steuerbar.
- **Windows-Agent** (Updates nach Plan, Grundschutz, winget-Programme), **macOS-Agent** (softwareupdate,
  Grundschutz, Hinweis an den Benutzer), **iPhone/iPad** im Gerätemodus der App.
- **Veraltete Programme** (Browser, PDF-Reader, Java, Zoom, VPN …): Windows über winget mit Aktualisieren per
  Knopf, macOS gegen den Homebrew-Katalog.
- **Gefundene Geräte** ohne Agent aus AD und DHCP.

## 11. Meldungen und Bereitschaft

- **Kanäle:** E-Mail, Slack, Microsoft Teams, Telegram, Matrix, ntfy, SMS (beliebiges HTTP-SMS-Gateway), Webhook, Apple Push an die App, Local Push im
  WLAN. Gezielt an das **verantwortliche Team** des Hosts; Ereignisse einzeln und für **Server und Clients getrennt** wählbar (Sicherheitsupdates, offline,
  Job fehlgeschlagen, Container, Platte voll, Zertifikat, Grundschutz, CIS-Rückschritt, Backup, Proxmox …);
  Versandprotokoll. Mehrere Meldungen auf einmal kommen zusammengefasst („KRITISCH: 3 Meldungen: offline: web01, db02, app03“).
  E-Mail, Slack, Teams, Matrix, Telegram, ntfy, Webhook, SMS und die Mitteilungen der App nennen zuerst Stufe und Maschine, darunter, was
  passiert ist. E-Mail, Slack, Teams, Matrix, Telegram, ntfy und Webhook zeigen dazu Details, Zeitpunkt und einen Link zur Maschine und gruppieren mehrere Meldungen nach Dringlichkeit (die
  E-Mail als HTML und Text, Teams als Karte in der Farbe der Stufe, ntfy mit Priorität und Knopf „Maschine öffnen“, der Webhook zusätzlich mit
  Feldern je Ereignis: Stufe, Maschine, was, Details, Zeit in UTC, Link). Die SMS kommt ohne Link und ohne Emoji
  („[syschecker] Warnung: web01“ / „Systemplatte (/) ist … in etwa 13 Tagen voll“), bei mehreren je Zeile Stufe und
  Meldung („KRITISCH offline: web01, db02“); nur Zeichen des SMS-Standardalphabets, damit 160 Zeichen in eine SMS passen.
  Jede Meldung trägt ihre echte Stufe: Eine Platte, die erst in Tagen voll ist, kommt als Warnung (nicht als kritisch)
  und löst in der Bereitschaft (Voreinstellung „alle kritischen“) keinen Alarm aus.
- **Kein Alarm für das, was syschecker selbst auslöst:** geplante oder von Hand gestartete Neustarts, Updates,
  Agent-Updates und andere Jobs, „VM neu starten/herunterfahren“, Snapshots, Wiederherstellen und Umzüge melden keine
  Ausfälle (offline, Ping, Container neu gestartet) – solange die Maschine im erwarteten Zeitfenster wiederkommt
  (Neustart: geplante Zeit + 15 min, andere Jobs 10 min, VM-Aufgaben 15 min). Auch ein **Neustart von syschecker
  selbst** löst nichts aus: Die Zeit, in der der Server weg war, zählt nicht, und die Agents bekommen gut 5 Minuten,
  sich wieder zu melden. Schlägt eine Aufgabe fehl, wird das weiterhin gemeldet.
- **Bereitschaft:** kritische Meldungen werden Alarme, die jemand bestätigen muss; Bereitschaftsplan mit Rotation
  und Vertretungen, Eskalation (Bereitschaft → Vertretung → Admins), Entwarnung schließt Alarme. [bereitschaft.md](bereitschaft.md)

## 12. Berichte, Export und Schnittstellen

- **Export** als CSV (Excel) und JSON: Hosts, Updates, Pakete, Dienste, Konten, Netzwerk, Lücken, Zustand,
  Inventar, CIS-Ergebnisse.
- **PDF-Berichte:** monatlicher Patch-Bericht, monatlicher Sicherungsbericht – auch automatisch per E-Mail.
- **REST-API** für alles, was die Oberfläche kann (`/api/docs`, [api.md](api.md)), persönliche API-Tokens.
- **Prometheus-Metriken** (`/api/v1/metrics`), Beispiel-Alarme, fertiges **Grafana-Dashboard**. [monitoring.md](monitoring.md)
- **Log-Weiterleitung** von Audit-Log und Ereignissen an Syslog (UDP/TCP/TLS, JSON/CEF), Splunk HEC und SIEM,
  mit Warteschlange. [log-weiterleitung.md](log-weiterleitung.md)

## 13. Benutzer, Anmeldung und Rechte

[anmeldung.md](anmeldung.md)

- **Rollen** Betrachter, Operator, Admin; **Rechte je Hostgruppe**.
- Konten **aus- und einschalten**; **Ablaufdatum** mit Uhrzeit, zu dem ein Konto deaktiviert oder gelöscht wird.
- Anmeldung lokal, über **LDAP/Active Directory** oder **SSO (OpenID Connect)**, Gruppen → Rollen.
- **Zwei-Faktor** (Authenticator-App oder E-Mail-Code, Wiederherstellungscodes), Pflicht-2FA je Rolle,
  Sperre nach Fehlversuchen.
- **Audit-Log** aller Änderungen; **Zeitzone und Sprache** je Benutzer.

## 14. App für iPhone und iPad

Eigenes Repository; [app.md](app.md), [ios.md](ios.md)

- **Verwalten** mit denselben Funktionen und Rechten wie im Web: Übersicht, Maschinen, Updates & Jobs, Proxmox,
  VM-Sicherung, Sicherheit (inkl. CIS), Bereitstellen, Verwaltung.
- Koppeln per QR-Code mit Zertifikats-Pinning, Anmeldung mit 2FA, **Face ID**, Geräteverwaltung.
- Mitteilungen per **Apple Push ohne Inhalte**, Hintergrundabruf und **Local Push im Firmen-WLAN**.
- **Gerätemodus:** Mitarbeiter-iPhones/iPads per QR-Code ohne Konto anbinden; die App meldet iOS-Version,
  Code-Sperre, Face ID/Touch ID und Akku (kein Standort, keine Apps), täglich per Kurzbefehl; Erinnerung per Push.

## 15. Betrieb von syschecker

- **Installation** per Docker Compose oder ohne Docker; **Einrichtungsassistent**, der nach der ersten Anmeldung durch alles führt (*Verwaltung → Einrichtung*).
  [INSTALL.md](../INSTALL.md)
- **Eingebaute Hilfe:** der Knopf **❓** oben rechts (oder die Taste <kbd>?</kbd>) erklärt die aktuelle Seite – worum
  es geht, wie man vorgeht, die Begriffe darauf. Das **Hilfe-Center** (*Übersicht → Hilfe & erste Schritte*, `/help`)
  bündelt erste Schritte, alle Bereiche, die Farben, ein Glossar und häufige Fragen, mit Suche; Deutsch und Englisch.
- **Bedienung auf dem Handy:** unter 900 px Breite klappt das Hauptmenü über den Knopf *Menü* auf.
- **Datenbank** SQLite oder PostgreSQL; **Standby-Server** und **mehrere Server hinter einem Load Balancer**;
  getrennte Prozess-Rollen (web, ingest, worker). [standby.md](standby.md), [architektur.md](architektur.md)
- **Updates von syschecker per Knopf** – nur signierte Releases; signierte Agents (Ed25519), SBOM.
  [releases.md](releases.md)
- **TLS** mit interner CA, vorhandenem Reverse-Proxy oder Let's Encrypt. [tls.md](tls.md)
- **Server-Adresse umziehen** (Agents übernehmen die neue Adresse mit Rückfall).
- **Zweisprachig** (Deutsch/Englisch – Oberfläche, API, E-Mails, App), helles/dunkles Design, barrierearm; jeder
  Menübereich mit eigener Farbe, einheitliche Seitenköpfe, Knöpfe und Kennzahl-Kacheln, auch am Handy bedienbar.
- Netzwerk- und Firewall-Übersicht: [netzwerk.md](netzwerk.md); Angriffsfläche: [angriffsflaeche.md](angriffsflaeche.md);
  Sicherheitstest: [sicherheitstest.md](sicherheitstest.md).

## 16. Grundsätze

- **Pull statt Push:** Der Agent baut die Verbindung selbst auf (HTTPS) – keine eingehenden Ports auf den Hosts.
- **Nur fest definierte Aufträge:** keine beliebigen Befehle; Parameter werden auf Server und Agent geprüft;
  `allowed_jobs` begrenzt je Host.
- **Proxmox-Nodes sind geschützt:** keine Updates, Neustarts oder automatisierten Änderungen.
- **Prüfen statt still ändern:** Grundschutz, CIS, Abweichungen und Soll-Zustand zeigen an; geändert wird erst auf
  Knopfdruck, per Fix-Entwurf oder Zeitplan – mit Snapshot davor, wo möglich.
- **Nachvollziehbar:** jede Aktivität unter Jobs, jede Änderung im Audit-Log.
