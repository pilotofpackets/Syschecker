# Sicherheitsanalyse

Stand: Version 0.12 (Agent 0.11.0, Windows-Agent 0.13.0-win, macOS-Agent 0.2.0-mac), nach einer vollständigen Code-Prüfung (Anmeldung, Agent, Provisionierung/Proxmox, Server-Kern, Oberfläche). Die Angaben sind aus dem Quellcode abgeleitet: Befehle, Dateien und Netzwerkziele wurden direkt aus `agent/syschecker_agent.py` bzw. dem Server-Code ermittelt.

**Kurzfassung:**
- Der **Agent läuft als root** und baut nur **ausgehende** Verbindungen auf.
- Auf überwachten Hosts sind **keine eingehenden Ports** nötig.
- Der **syschecker-Server ist ein besonders schützenswertes System**: Wer ihn oder ein Admin-/Operator-Konto übernimmt, kann auf allen Hosts Pakete installieren und entfernen, Container steuern und Neustarts auslösen.
- **Beliebige Shell-Befehle kann der Server nicht ausführen lassen.**

---

## 1. Was passiert bei der Agent-Installation?

`curl -fsSL 'https://SERVER/install.sh?token=…&profile=…' | sudo sh` macht genau Folgendes:

| Schritt | Wirkung |
|---|---|
| prüft `python3` und `curl` | fehlen sie, werden sie über den Paketmanager installiert (`apt-get update` + `install` bzw. `dnf install`) |
| lädt `/usr/local/bin/syschecker-agent` | eine Python-Datei, ohne weitere Abhängigkeiten |
| lädt `/etc/systemd/system/syschecker-agent.service` | systemd-Dienst als `root`, `Nice=10`, I/O-Klasse `idle` |
| schreibt `/etc/syschecker/agent.conf` (Rechte `0600`) | enthält Server-URL, **Registrierungs-Token** und Profil (nur angelegt, wenn die Datei noch nicht existiert) |
| aktiviert und startet den Dienst | `systemctl enable --now syschecker-agent` |

Beim ersten Start:
1. **Registrierung** beim Server (`POST /api/v1/agent/enroll`) mit Machine-ID und Hostname. Der Server antwortet mit einem **eigenen Token für diesen Host**, gespeichert in `/var/lib/syschecker/state.json` (`0600`).
2. `apt-get update` bzw. `dnf makecache` aktualisiert die Paketquellen, danach alle 6 h (`refresh_interval`). Das ist die einzige Änderung am System im Normalbetrieb.
3. Inventar senden (alle 5 min) und alle 10 s ein Lebenszeichen schicken, das gleichzeitig nach Jobs fragt.

**Deinstallation:**

```bash
sudo systemctl disable --now syschecker-agent
sudo rm -rf /usr/local/bin/syschecker-agent /etc/systemd/system/syschecker-agent.service /etc/syschecker /var/lib/syschecker
sudo systemctl daemon-reload
```

Danach den Host in der Web-UI löschen. Das macht auch sein Token ungültig.

Bei Zero-Touch-Installationen (ISO/PXE) legt `late.sh` dieselben Dateien direkt im Zielsystem ab. Bei Profilen ohne Passwort kommt `/etc/sudoers.d/90-syschecker` (NOPASSWD für den Profil-Benutzer) dazu, bei Debian `authorized_keys`, bei SELinux-Systemen ein `restorecon`.

## 2. Welche Rechte hat der Agent und wofür?

Der Agent läuft als **root**. Das ist nötig für:

| Zweck | braucht root, weil … |
|---|---|
| Updates/Pakete installieren (Jobs) | Paketmanager |
| Passwortstatus der Konten | `/etc/shadow` ist nur für root lesbar |
| Prozess hinter offenen Ports | `/proc/<pid>/fd` fremder Prozesse |
| Docker/Podman | Zugriff auf den Socket ist root-äquivalent |
| Neustart-Jobs | `shutdown -r` |
| Dateiüberwachung (`sshd_config`, `sudoers`, …) | einige Dateien (z. B. `/etc/sudoers`) sind nur für root lesbar |

**Was die Dateiüberwachung überträgt:** Prüfsumme, Größe, Rechte und Besitzer der überwachten Dateien; den **Inhalt nur bei einer Änderung** (für den Diff) und **nie** für Geheimnisse – `/etc/shadow`, `/etc/gshadow`, `*.key`, `*.pem`, `*.p12`, `*/private/*`, SSH-Hostschlüssel und Dateien mit „secret“, „password“, „token“ oder „credentials“ im Namen. Die Liste der überwachten Dateien kann der Server vorgeben, aber **nur Pfade unter `/etc/`** (auch Symlinks werden aufgelöst und geprüft); andere Pfade nur lokal per `watch_files` in `agent.conf`. Abschalten pro Host: `file_watch = false` in `agent.conf`.

Wer nur überwachen will, schaltet die Fernaktionen ab. Der Agent läuft dann weiter als root, führt aber keine verändernden Aktionen aus:

```ini
# /etc/syschecker/agent.conf
allowed_jobs = none                         # nur Überwachung
# allowed_jobs = update_cache,upgrade       # nur Updates erlauben
docker = false                              # Docker-Socket nicht anfassen
```

### Gelesen wird (nur lesend)

| Bereich | Quelle |
|---|---|
| System | `/etc/os-release`, `/etc/machine-id`, `/proc/cpuinfo`, `/proc/meminfo`, `/proc/stat` (CPU-Auslastung), `/proc/mounts`, `/proc/uptime`, Lastmittel, `statvfs` (Belegung/Inodes), `/sys/class/dmi/id/{sys_vendor,product_name,product_uuid,product_serial}`, `/boot` (Kernel-Dateinamen), angemeldete Benutzer (`loginctl`) |
| Sicherheitsprotokoll (nur wenn am Server eingeschaltet) | `journalctl -o json` nur für sshd, sudo, su, useradd, userdel, usermod, gpasswd, passwd, chpasswd, login – ersatzweise `/var/log/auth.log` bzw. `/var/log/secure` ab der zuletzt gelesenen Stelle |
| Cron | `/etc/crontab`, `/etc/cron.d/*`, Benutzer-crontabs (`/var/spool/cron…`), `/etc/cron.{hourly,daily,weekly,monthly}`, `systemctl list-timers` |
| Zertifikate | Zertifikatsdateien an üblichen Orten (Let's Encrypt, nginx, Apache, HAProxy, Postfix, Dovecot, `/etc/pki`, `/etc/ssl`, eigene `cert_paths`) – nur der **öffentliche** Teil (`BEGIN CERTIFICATE`), Schlüsseldateien werden übersprungen; TLS-Handshake zu eigenen lauschenden Ports (443, 8443, 636, 993 …) |
| Firewall | `ufw status`, `firewall-cmd --list-all` |
| Pakete | `dpkg-query`, `apt list --upgradable`, `apt-mark`, `/var/log/apt/history.log*`, `/var/log/installer/initial-status.gz` bzw. `rpm -qa`, `dnf check-update`, `dnf updateinfo` |
| Konten | `/etc/passwd`, `/etc/group`, `/etc/shadow`, `/etc/sudoers`, `/etc/sudoers.d/*`, `~/.ssh/authorized_keys` aller Konten |
| Dienste | `systemctl list-units`, `systemctl list-unit-files`, `systemctl --failed` |
| Netzwerk | `ip -j addr/link/route`, ersatzweise `/proc/net/*`, `/sys/class/net/*`, `/etc/resolv.conf`, `/run/systemd/resolve/resolv.conf`, `/proc/<pid>/comm` |
| Container | Docker-/Podman-API über `/var/run/docker.sock` bzw. `/run/podman/podman.sock` |

### Was an den Server geht und was nicht

| wird gesendet | wird **nicht** gesendet |
|---|---|
| Paketnamen und -versionen, verfügbare Updates | Dateiinhalte, Konfigurationsdateien |
| Kontoname, UID, Gruppen, Shell, Home, Admin ja/nein | **Passwort-Hashes**: nur der Status *gesetzt / gesperrt / leer* |
| SSH-Key-Typ, **SHA256-Fingerprint** und Kommentar | der öffentliche Schlüssel selbst |
| Dienstnamen und Zustand | Logs (Ausnahme: ausgewählte Sicherheitseinträge, s. u.), Prozessargumente (Ausnahme: Cron-Befehlszeilen) |
| Sicherheitsprotokoll: fehlgeschlagene/entfernte Anmeldungen (Konto, Absender-IP), Konten angelegt/gelöscht, Admin-Rechte, Passwort geändert (nur *dass*), Protokoll gelöscht, Schadsoftware, Virenschutz aus – je Eintrag die Zeile (gekürzt auf 300–500 Zeichen) | übrige Protokolleinträge, Passwörter |
| Seriennummer, angemeldeter Benutzer (Inventar) | |
| IPs, MACs, Routen, DNS-Server, offene Ports mit Prozessnamen | Netzwerkverkehr |
| Containername, Image, Status, Health, Compose-Projekt | **Umgebungsvariablen** und Volumes der Container (enthalten oft Passwörter) |
| Hardware (inkl. SMBIOS-UUID zur sicheren VM-Zuordnung), Datenträger-Belegung, CPU-Auslastung/Last/RAM, Kernel | |
| Cronjobs und Timer: Zeitplan, Benutzer, **Befehlszeile** (gekürzt auf 500 Zeichen) | Skriptinhalte |
| Zertifikate: Name, weitere Namen, Aussteller, Ablaufdatum, Fundort | private Schlüssel |
| Firewall-Regeln (ufw/firewalld; Windows: eingeschaltete Eingangsregeln mit Programmpfad und Dienst) | |

Hinweis: Der Kommentar eines SSH-Keys ist oft eine E-Mail-Adresse oder ein Gerätename.

### Ausgeführt wird

Nur diese festen Programme, immer ohne Shell (kein `shell=True`, keine Zeichenketten-Kommandos):

`dpkg-query`, `apt`, `apt-get`, `apt-mark`, `apt-config`, `unattended-upgrade`, `rpm`, `dnf`/`yum`, `needs-restarting`, `zypper`, `pacman`, `checkupdates`, `arch-audit`, `systemctl`, `systemd-detect-virt`, `ip`, `loginctl`, `journalctl` (nur lesend), `ufw` (nur `status`), `firewall-cmd` (nur lesend), `shutdown`, `docker compose` / `docker-compose` / `podman-compose`

Nur für die Jobs `user_ensure`, `user_remove`, `service_access`, `linux_harden` und `network_apply`: `useradd`, `usermod`, `userdel`, `visudo` (prüft die sudoers-Datei vor dem Aktivieren), `restorecon` (SELinux), `netplan`, `nmcli`, `systemctl restart networking`, `systemctl restart systemd-networkd`. Für `cron_set`: `crontab -u <benutzer>`, `systemctl enable/disable --now <timer>`.

### Was der Server auslösen kann (Jobs)

| Job | Wirkung | Einschränkung |
|---|---|---|
| `refresh` | Inventar sofort senden | – |
| `update_cache` | `apt-get update` / `dnf makecache` | – |
| `upgrade`, `full_upgrade` | Updates einspielen (`dist-upgrade` / `distro-sync`) | Konfig-Dateien bleiben erhalten (`--force-confold`) |
| `install`, `remove`, `autoremove` | Pakete aus den **konfigurierten Paketquellen** | Paketnamen werden auf Server **und** Agent gegen `^[A-Za-z0-9][A-Za-z0-9+._:~-]*(=…)?$` geprüft, damit sind keine Optionen und keine Shell-Zeichen möglich |
| `reboot` | `shutdown -r +N` | – |
| `container_start/stop/restart`, `image_prune` | Docker-API | Containername gegen striktes Muster geprüft |
| `compose_update` | `docker compose pull && up -d` im Projektverzeichnis | Verzeichnis aus den Container-Labels; die setzt nur, wer ohnehin Docker-Rechte hat |
| `user_ensure` | Benutzer anlegen/anpassen: Gruppen, Shell, sudo (`/etc/sudoers.d/90-syschecker-<name>`), Passwort-Hash, SSH-Keys | Nur auf Knopfdruck (Host → Soll-Zustand) oder einmalig nach einer Bauplan-Installation. Name, Gruppen und Shell gegen feste Muster/Liste geprüft; nur SHA-512-/yescrypt-Hashes, nie Klartext; SSH-Keys werden in einem markierten Block in `authorized_keys` verwaltet, eigene Keys bleiben erhalten – geschrieben **mit den Rechten des Benutzers** (Kindprozess mit dessen uid/gid), damit Symlinks im Home nichts außerhalb erreichen; Shell muss in `/etc/shells` stehen; `root` und Systemkonten (UID < 1000) sind tabu |
| `linux_harden` | Standardkonto des Cloud-Images löschen (`userdel -r`), NOPASSWD-Regel `/etc/sudoers.d/90-cloud-init-users` entfernen, `X11Forwarding no` | Nur einmalig nach einer Bauplan-Installation oder als Fix-Entwurf. Nie Benutzer aus Profil/Bauplan, nie root/Systemkonten, nie den letzten Admin; eine sudo-Regel fällt nur weg, wenn der Benutzer danach weiter Admin ist (sonst bleibt sie mit Hinweis); geänderte SSH-Konfiguration wird mit `sshd -t` geprüft und sonst zurückgesetzt |
| `service_access` | Dienstzugang: Systemkonto für genau **einen** Befehl unter `/usr/local/sbin` oder `/usr/local/bin`, dazu Schlüsselzeile (`restrict,command=…`) und auf Wunsch `/etc/sudoers.d/95-syschecker-dienst-<name>` nur für diesen Pfad ([dienstzugang.md](dienstzugang.md)) | Nur Admins, mit Eintrag im Audit-Log (SHA-256, nie der Skriptinhalt). Schlüsselzeile und sudo-Regel baut der Agent selbst aus geprüften Feldern. Vorhandene Konten übernimmt er nicht, fremde Dateien ersetzt er nur nach Bestätigung in der Vorschau. Skript und Ordner darüber müssen root gehören und dürfen für andere nicht beschreibbar sein. **Skripte installieren** entspricht beliebigem Code als root: nur mit passender SHA-256, fremde Dateien nur nach Vorschau. Abschalten mit `allow_service_scripts = false` in agent.conf; der Server kann das nicht aufheben. Nie auf Proxmox-Nodes. Ab Linux-Agent 0.11.40 |
| `service_set` | `systemctl enable --now` / `disable --now` für einzelne Dienste | Nur einmalig nach einer Bauplan-Installation (Pflicht-/verbotene Dienste des Profils) oder als Fix-Entwurf. Unit-Namen gegen festes Muster geprüft; der syschecker-Agent wird nie abgeschaltet |
| `locale_set` | `locale-gen`, `localectl set-locale` / `set-x11-keymap` / `set-keymap`, `/etc/default/keyboard`, bei Bedarf `apt-get install console-setup`, `setupcon` | Nur Sprache und Tastatur aus dem Profil, Werte gegen feste Muster geprüft |
| `network_apply` | Netzwerk nach Bauplan (IP, Maske, Gateway, VLAN, IPv6 an/aus, DNS, MTU) über netplan, NetworkManager, ifupdown oder systemd-networkd | Alle Werte prüft auch der Agent (IP-Adressen, Domains, Zahlen), bevor er eine Datei anfasst. Alte Konfiguration wird gesichert; zurückgenommen wird genau, was diese Änderung verändert hat. Erreicht der Agent den Server danach nicht innerhalb von **90 s**, stellt er die alte Konfiguration automatisch wieder her (auch nach einem Absturz/Neustart des Agents) |
| `cron_set` | Cronjob deaktivieren/aktivieren (Zeile wird mit `#syschecker-off#` auskommentiert), Zeitplan ändern; cron.daily-Skripte per Ausführungsrecht, systemd-Timer per `systemctl enable/disable` | Nur der Zeitplan ist frei änderbar. **Befehle ändern** entspricht beliebigem Code als root und ist deshalb nur mit `allow_cron_command_edit = true` in agent.conf möglich (Standard: aus). Änderung nur, wenn die Zeile noch exakt so aussieht wie gemeldet |
| `autoupdate_set` | unattended-upgrades bzw. dnf-automatic ein-/ausschalten (eigene Datei `/etc/apt/apt.conf.d/52syschecker-auto-upgrades` bzw. `systemctl enable/disable` der dnf-automatic-Timer) | installiert das Werkzeug beim Einschalten bei Bedarf aus den konfigurierten Quellen |
| `pkg_search` | Paketquellen nach einem Namen durchsuchen (`apt-cache search`/`policy`, `dnf repoquery`, `zypper search`, `pacman -Ss`) für den Paketkatalog | **Nur lesen** – kein Paket wird installiert, keine Paketquelle aktualisiert. Suchbegriff auf Server und Agent gegen `^[A-Za-z0-9][A-Za-z0-9+._-]{1,63}$` geprüft, Programme ohne Shell. Nie auf Proxmox-Nodes. Ab Linux-Agent 0.11.33 |
| `agent_update` | eigene Agent-Datei durch die Version vom Server ersetzen und neu laden | nur mit gültiger Ed25519-Signatur zum bei der Installation hinterlegten Schlüssel, nie ein Downgrade (siehe unten) |
| `cis_scan` | CIS-Abgleich: `openscap-scanner` installieren, falls er fehlt (aus den konfigurierten Quellen, sonst kein Paket, nie Updates), Datastream vom syschecker-Server holen (SHA-256 aus dem Auftrag muss passen, abgelegt unter `/var/lib/syschecker/cis`, 0600) und `oscap xccdf eval` mit `nice`/`ionice` ausführen; Ergebnis per `POST /api/v1/agent/cis` | **Nur prüfen** – OpenSCAP führt hier keine Behebung aus (kein `--remediate`). Produkt, Profil und Prüfsumme werden auf Server und Agent gegen feste Muster geprüft. Nie auf Proxmox-Nodes. Ab Linux-Agent 0.11.25 ([cis.md](cis.md)) |
| `pve_restore_fetch` | nur auf Proxmox-Nodes: für den Wiederherstellungstest **eine** Sicherung vom eingerichteten Ziel in die Zwischenablage holen (`restic dump`, `borg extract --stdout`, `rclone cat`, ggf. `openssl` zum Entschlüsseln) | Server schickt nur Storage-Name und Stand (Name, ID, Pfad, Größe), alles geprüft; Zugangsdaten aus der Einrichtung auf dem Node. Platzprüfung vorher (mind. 5 GiB bzw. 10 % bleiben frei), niedrige Priorität, Datei erst nach Erfolg unter ihrem Namen. Kein Paket, kein Update, kein Neustart |
| `pve_backup_setup` | nur auf Proxmox-Nodes: Sicherungsziel einrichten oder entfernen – `rclone`/`restic`/`borgbackup` installieren falls fehlend (nie Updates), Zwischenablage per `pvesm add dir` anlegen, Konfiguration unter `/etc/syschecker/` (0600), Upload-Hook in `/etc/vzdump.conf`, Verbindung prüfen | Der Server schickt nur Daten; jedes Feld wird geprüft (Storage-Name, Paketliste, erlaubte rclone-Optionen, Umgebungsvariablen), Programme laufen ohne Shell. Das Upload-Skript steckt im signierten Agent. Nur ausdrücklich von einem Admin ausgelöst |

**Proxmox-Nodes sind geschützt:** Auf einem Host mit `/etc/pve` führt der Agent nur `refresh`, `verify`, `diagnose`,
`pve_backup_setup`, `pve_restore_fetch` und `agent_update` aus und lehnt alles andere ab – auch wenn der Server es schickt. Der Server legt
für erkannte Proxmox-Nodes ohnehin nur lesende Aufträge an; Sicherungsziel und Agent-Update nur, wenn ein Admin sie für
genau diesen Node auslöst. Zeitpläne, Rollouts und Massenaktionen lassen Proxmox-Nodes aus
([proxmox.md](proxmox.md#geschützte-proxmox-nodes)).

**Nicht möglich:** ein allgemeiner Job für beliebige Befehle, beliebige Dateien lesen oder schreiben, Pakete aus fremden Quellen, sonstige Konfiguration ändern. Ausnahmen, die eigenem Code als root entsprechen: Skripte für Dienstzugänge (`service_access`, abschaltbar), Benutzer mit sudo (`user_ensure`) und, nur nach Freigabe auf dem Host, Befehle von Cronjobs (`allow_cron_command_edit`).

**Dienstzugang – was neu möglich ist und was nicht:** Ein Admin kann ein Skript unter `/usr/local/sbin` oder `/usr/local/bin` ablegen und einem fremden SSH-Schlüssel erlauben, genau dieses aufzurufen, auf Wunsch als root. **Wer den Server oder ein Admin-Konto übernimmt, kann damit eigenen Code als root auf den Linux-Hosts ausführen.** Mit `user_ensure` (Benutzer mit sudo und eigenem Schlüssel) ging das im Ergebnis schon vorher, dafür brauchte es aber einen SSH-Zugang zum Host. Nicht möglich sind über diesen Job andere Pfade, feste Argumente, Dateien außerhalb dieser zwei Ordner und unbemerktes Ersetzen fremder Skripte. Ein Skript mit sudo darf alles, was es selbst zulässt: Prüft es die Anfrage nicht, hilft auch die Einschränkung nicht. Auf sensiblen Hosts `allow_service_scripts = false` setzen (dann bleibt nur der Aufruf schon vorhandener Programme aus den zwei Ordnern) oder `service_access` in `allowed_jobs` weglassen. Wer mit [Offline-Schlüssel](#agent-updates-agent_update) arbeitet, damit ein übernommener Server keinen Code verteilen kann, braucht eines von beiden auf jedem Host.

Wer `user_ensure`/`network_apply` auf einem Host nicht möchte, schließt sie per `allowed_jobs` aus (z. B. `allowed_jobs = refresh,update_cache,upgrade,install`). Dasselbe gilt für `git_roots_set` (Admins geben Verzeichnisse für Git-Projekte aus syschecker frei, der Agent schreibt sie in seine agent.conf): ohne diesen Job-Typ gilt nur die lokale Freigabe. Ein Git-Projekt mit **„Startskript als root ausführen“** (nur Admins, im Audit-Log) gibt jedem, der in das Repository pushen darf, root auf dem Host – nur für eigene, geschützte Repositories nutzen; wer das auf einem Host ausschließen will, lässt `git_pull` und `git_script` in `allowed_jobs` weg.

**Git-Projekte** (`git_status`, `git_pull`, `git_script`, `git_keygen`, `git_clone`, siehe [git.md](git.md)) laufen nur in Verzeichnissen, die auf dem Host selbst per `git_roots` in der agent.conf freigegeben sind (Standard: keine). Git und das Startskript laufen als Besitzer des Repositorys, nie als root; das Startskript muss eine eingecheckte, ausführbare Datei im Repository sein. Der Server kann also keinen beliebigen Befehl vorgeben. Deploy-Keys werden auf dem Host erzeugt, der private Schlüssel verlässt ihn nie; Zugangsdaten in Repository-Adressen werden abgelehnt bzw. nie gemeldet. Aufträge, die ein älterer Agent falsch verstehen würde (nur Startskript, nur bis zu einem Commit, Startskript als root), gibt der Server nur an einen Agent ab der nötigen Version heraus. Steht ein Agent-Update an, wartet der Auftrag. Sonst schlägt er mit Hinweis fehl, statt etwas anderes auszuführen.

**Trotzdem mächtig:** Wer den Server kontrolliert, kann z. B. `openssh-server` entfernen, Hosts neu starten oder ein Paket aus deinen Quellen installieren, das einen Dienst öffnet. Neu installierte Hosts laden außerdem den Agent vom Server. Ein kompromittierter Server könnte dort also manipulierten Code ausliefern. Über Dienstzugänge kann er eigenen Code als root ausführen, außer auf Hosts mit `allow_service_scripts = false` und auf Proxmox-Nodes.

### Agent-Updates (`agent_update`)

Agents aktualisieren sich **nur auf Knopfdruck** (Host-Seite oder Bereitstellen → Maschinen aufnehmen → Agent-Updates) und nur, wenn die neue Datei eine gültige **Ed25519-Signatur** trägt. Den öffentlichen Schlüssel bekommt der Agent bei der Installation (`update_pubkey` in agent.conf); ändern kann ihn nur root auf dem Host. Ältere Versionen werden nicht installiert (kein Downgrade auf eine verwundbare, aber gültig signierte Version) – außer `allow_downgrade = true` steht lokal in der agent.conf; per Server lässt sich das nicht einschalten. Vor dem Austausch prüft der Agent die Syntax, die alte Datei bleibt als `.bak` liegen.

| Betriebsart | Wer signiert | Schutz |
|---|---|---|
| **Server-Schlüssel** (Standard) | der Server, Schlüssel `agent-signing.key` neben der Datenbank (0600) | gegen manipulierte Dateien und Übertragungsfehler – **nicht** gegen einen übernommenen Server |
| **Offline-Schlüssel** (`SYSCHECKER_AGENT_PUBKEY`) | du, auf einem anderen Rechner | ein übernommener Server kann keinen eigenen Code an die Hosts verteilen |

Offline-Schlüssel einrichten:

```bash
# auf deinem Admin-Rechner (nicht dem Server):
syschecker-server agent-keygen ~/syschecker-agent.key      # gibt SYSCHECKER_AGENT_PUBKEY=… aus
# bei jeder neuen Agent-Version:
syschecker-server sign-agent ~/syschecker-agent.key agent/syschecker_agent.py   # erzeugt …py.sig
syschecker-server sign-agent ~/syschecker-agent.key agent/syschecker-agent.ps1  # Windows-Agent (…ps1.sig)
```

`SYSCHECKER_AGENT_PUBKEY` in der Server-Konfiguration setzen, `syschecker_agent.py.sig` neben die Agent-Datei legen, Hosts einmal per `install.sh` neu installieren (neuer Schlüssel). Ohne gültige `.sig` bietet der Server kein Update an.

Wer Selbstupdates auf einem Host gar nicht möchte: `agent_update` nicht in `allowed_jobs` aufnehmen.

## 3. Firewall und Kommunikation

Vollständige Liste aller Verbindungen (Server, Agent, Proxmox, VMs ohne Agent, PXE, API-Nutzer): **[netzwerk.md](netzwerk.md)**.

**Grundsatz:** Agents verbinden sich zum Server, nie umgekehrt.

```
 Hosts (Agent) ──HTTPS 443──►  syschecker-Server  ◄──HTTPS 443── Admin-Browser
                                   │
                                   ├──► SMTP (587/465/25)  Mailserver
                                   └──► HTTPS 443          hooks.slack.com
```

### Auf dem syschecker-Server: eingehend

| Port | von | wofür | nötig? |
|---|---|---|---|
| **443/tcp** | allen Agents und Admins | Web-UI, API, Agent-Verbindungen (Caddy). Docker: Web-UI und Benutzer-API nur aus `SYSCHECKER_ADMIN_NETS`, Agent-Pfade gehen an den eigenen Container `ingest` ([architektur.md](architektur.md)) | ja |
| 80/tcp | LAN | Caddy: Weiterleitung auf HTTPS; aus dem Internet nur bei Let's Encrypt (`SYSCHECKER_TLS_MODE=auto`) | nein |
| 8000/tcp | Installationsnetz | `SYSCHECKER_PROVISIONING_URL`: HTTP nur für Boot-Dateien und Installer-Konfiguration (PXE/iPXE); Docker: nur der Container `ingest`, Oberfläche und Admin-API gibt es dort nicht | nur für PXE, sonst sperren. Alles andere wird über HTTP abgelehnt |

### Auf dem syschecker-Server: ausgehend

| Ziel | Port | wofür |
|---|---|---|
| Mailserver | 587 (STARTTLS) / 465 (SSL) / 25 | E-Mail-Benachrichtigungen, Ruf der Bereitschaft |
| `hooks.slack.com` | 443 | Slack-Benachrichtigungen |
| Teams-Workflow, `api.telegram.org`, Matrix-Homeserver, ntfy-Server (auch persönliche Themen der Bereitschaft), Webhook-Ziel | wie eingetragen | weitere Benachrichtigungskanäle (nur wenn eingerichtet) |
| `api.push.apple.com` | 443 | Push an die App (nur wenn eingerichtet) |
| `acme-v02.api.letsencrypt.org` | 443 | **nur** bei Let's Encrypt über Caddy (`SYSCHECKER_TLS_MODE=auto`); mit interner CA entfällt das, siehe [tls.md](tls.md) |
| DNS | 53 | Namensauflösung |
| Proxmox-API (jede Umgebung) | 8006 | VMs erstellen, Inventar jede Minute, Aktionen – nur mit Proxmox |
| `osv-vulnerabilities.storage.googleapis.com` | 443 | Sicherheitsmeldungen (täglich, nur Download; abschaltbar oder interner Spiegel) |
| `github.com`, `objects.githubusercontent.com` | 443 | **nur** beim Laden des CIS-Prüfinhalts (ComplianceAsCode-Release, ~175 MB, SHA-512 geprüft; Knopf eines Admins). Ohne Internet: Archiv hochladen oder eigenen Spiegel eintragen ([cis.md](cis.md)) |
| `formulae.brew.sh` | 443 | Homebrew-Katalog für veraltete Programme auf Macs (standardmäßig alle 2 h, nur Download, nur wenn es Macs gibt; abschaltbar) |
| `api.hetzner.com` | 443 | **nur** mit Hetzner-API-Token bei einem Sicherungsziel auf einer Storage Box: Größe, Belegung und Snapshots lesen (alle 30 Minuten, nur `GET`), siehe [proxmox.md](proxmox.md#hetzner-storage-box) |

### Auf jedem überwachten Host

| Richtung | Ziel | Port | wofür |
|---|---|---|---|
| ausgehend | syschecker-Server | 443 (bzw. 8000) | Agent. **Die einzige neue Verbindung.** |
| ausgehend | Paketquellen (archive.ubuntu.com, security.ubuntu.com, deb.debian.org, Rocky-/Alma-Mirror oder eigener Mirror) | 80/443 | gab es schon vorher; der Agent löst `apt-get update` aus |
| ausgehend | Container-Registries (registry-1.docker.io, ghcr.io, …) | 443 | nur mit Docker: der **Docker-Daemon** fragt alle 6 h nach neuen Image-Digests (`image_check_interval = 0` schaltet das ab) |
| eingehend | syschecker-Server | ICMP Echo (Ping) | optional: Ping-Anzeige, Verlauf der Antwortzeit und Offline-Erkennung. Ohne ICMP zählt nur das HTTPS-Lebenszeichen |
| eingehend | sonst | – | **keine** |

Proxy: Der Agent beachtet `HTTPS_PROXY`/`NO_PROXY`. Als systemd-Override setzen:

```bash
sudo systemctl edit syschecker-agent
# [Service]
# Environment=HTTPS_PROXY=http://proxy.lan:3128
```

### Während einer Zero-Touch-Installation

| Wer | Ziel | Port | wofür |
|---|---|---|---|
| Installer | syschecker-Server | 8000 bzw. 443 | Konfiguration (Autoinstall/Preseed/Kickstart), `late.sh`, Agent |
| Installer (Ubuntu PXE) | syschecker-Server | 8000 | ISO-Download (~3 GB) aus `/boot/` |
| Installer | Paketquellen | 80/443 | Pakete (Debian, Rocky, Ubuntu-Updates) |
| PXE-Client | DHCP/Proxy-DHCP | 67/udp, 4011/udp | Netzwerkboot |
| PXE-Client | TFTP-Server | 69/udp | iPXE-Binary |
| Proxmox-Host | syschecker-Server | 443 | cloud-init-Snippet laden |
| Proxmox-Host | cloud-images.ubuntu.com | 443 | Cloud-Image (einmalig) |

Die Tools zum Vorbereiten (`prepare-netboot.sh`, `build-ipxe.sh`) laden von releases.ubuntu.com, deb.debian.org, dl.rockylinux.org, repo.almalinux.org, dl.fedoraproject.org und github.com (iPXE-Quellcode).

### Maschinen ohne Agent (fremde VMs)

Für Proxmox-VMs mit `managed: false` installiert syschecker **keinen** Agent. Die VM lädt beim ersten Start mit ihrem Einmal-Token ein Skript (Hostname, Pakete aus den eigenen Quellen, Benutzer mit SSH-Keys/Passwort-Hash/sudo), schickt die letzten Zeilen des Protokolls zurück (`/var/log/syschecker-grundinstallation.log`) und hat danach keine Verbindung mehr; das Token verfällt dabei. syschecker sieht und steuert die Maschine anschließend nur noch über die Proxmox-API.

### Windows (Einrichtung und Windows-Agent)

- **Einrichtung beim ersten Start**: Das Bootstrap im Template liest das Bauplan-Token aus der SMBIOS-Seriennummer und holt per HTTPS (`POST /api/v1/windows/setup`) ein Skript nur für diese VM. Es enthält – falls Domänenbeitritt gewählt – das **Passwort des Beitrittskontos**. Deshalb: eigenes Konto, das nur Computerobjekte in der Ziel-OU anlegen darf (kein Domänen-Admin). Das Skript wird nur im Speicher ausgeführt; die Antwortdatei mit dem Administrator-Passwort löscht `SetupComplete.cmd` bzw. die Einrichtung. Ohne Agent verfällt das Token nach der Einrichtung, mit Agent bei dessen Registrierung. Solange das Token gilt, kann jeder, der es kennt (z. B. Proxmox-Admins über die VM-Konfiguration), das Skript abrufen.
- **Windows-Agent**: PowerShell-Skript als geplante Aufgabe unter **SYSTEM** (entspricht root), kein offener Port. Das Host-Token liegt mit **DPAPI (LocalMachine)** verschlüsselt in `C:\ProgramData\syschecker\agent.json`, das Verzeichnis ist nur für SYSTEM und Administratoren zugänglich. Er führt **nur** `refresh`, `upgrade` (Windows Update), `reboot`, `win_install` (Programme aus dem Windows-Katalog, winget/Chocolatey), `verify` (nur lesend), `diagnose` (nur lesend, fest vorgegebene Befehle je Thema), `win_harden` (genau eine von sechs fest eingebauten Härtungen: Firewall an, SMBv1 aus, RDP nur mit NLA, Gastkonto aus, UAC an, Defender-Echtzeitschutz an), `autoupdate_set` (Windows-Update-Richtlinie), `app_update` (veraltete Programme per `winget upgrade`, nur gültige winget-IDs), `pkg_search` (nur lesend `winget search` für den Programmkatalog, ab 0.14.4-win) und `agent_update` aus; gelesen werden zusätzlich `winget upgrade` (standardmäßig alle 2 h) und – nur wenn am Server eingeschaltet – ausgewählte Ereignisse der Ereignisanzeige (Sicherheit, System, Defender); jeder andere Job bzw. jedes andere Thema/jede andere Härtung wird abgelehnt. Selbstupdates wie beim Linux-Agent: nur mit gültiger **Ed25519-Signatur** (derselbe Schlüssel, auch Offline-Schlüssel; der öffentliche Schlüssel steht seit der Installation in `agent.json`) und nie als Downgrade.
- **macOS-Agent** (nur Clients): Skript (JavaScript for Automation) als LaunchDaemon unter **root**, kein offener Port. Host-Token in `/Library/Application Support/syschecker/agent.json` (0600, Verzeichnis 0700); für `curl` steht es in einer Header-Datei (0600) statt auf der Befehlszeile (sonst in `ps` sichtbar). Er führt **nur** `refresh`, `upgrade` (`softwareupdate`), `reboot`, `agent_update` (Ed25519-Signatur, kein Downgrade), `verify`, `autoupdate_set`, `diagnose` (feste Befehle je Thema), `mac_harden` (fünf feste Härtungen) und `mac_notify` (Mitteilung an den angemeldeten Benutzer) aus; alles andere wird abgelehnt. Ab 0.2.4-mac liest er stündlich zusätzlich – nur lesend – Autostart (`sfltool dumpbtm`, LaunchAgents/Daemons mit `codesign -dv`), Akku, Time Machine, Startsicherheit (`bputil -d`/`firmwarepasswd -check`), Konfigurationsprofile, Browser-Erweiterungen (Dateien in `~/Library/Application Support`, Safari per `pluginkit` als angemeldeter Benutzer), Freigaben, Bluetooth und Drucker (Druckeradressen ohne Zugangsdaten). Die Berechtigungsdatenbank (TCC) liest er nur, wenn `osascript` Festplattenvollzugriff hat – das empfehlen wir nicht ohne MDM, siehe [macos.md](macos.md#berechtigungen-und-festplattenvollzugriff--abwägen). Sicherheitsprotokoll (nur wenn eingeschaltet): `log show` mit festem Filter (sshd, sudo, fehlgeschlagene Anmeldung, Konten).
- **Fremde Windows-VMs** bekommen keinen Agent; syschecker liest dort nur über Proxmox die Infos des QEMU-Guest-Agents (ohne `exec`).

### Externe Sicherungsziele (S3, SFTP, FTP)

Die Zugangsdaten liegen in der syschecker-Datenbank und – nach der Einrichtung – auf jedem Proxmox-Node unter `/etc/syschecker/` (nur root lesbar). Der Befehl zum Einrichten enthält sie im Klartext und ist nur für Admins sichtbar (Aufruf steht im Audit-Log). Für S3 einen Schlüssel nur mit Rechten auf den Ziel-Bucket/-Präfix anlegen; mit Passphrase werden die Sicherungen vor dem Upload verschlüsselt.

## 4. Geheimnisse und wo sie liegen

| Geheimnis | Ort | Schutz |
|---|---|---|
| Agent-Token (pro Host) | Host: `/var/lib/syschecker/state.json` (0600) · Server: nur **SHA-256-Hash** | Host im UI löschen = Token ungültig |
| Registrierungs-Token (global) | Server-DB, `agent.conf` (0600), **in Installer-URLs und PXE-Konfiguration** | gemeinsames Geheimnis, siehe Risiken |
| Bauplan-Token (`pl_…`) | Server-DB, Installer-URLs/ISO dieses einen Hosts, SMBIOS-Seriennummer der Proxmox-VM | gilt nur für einen Bauplan, öffnet nur dessen Installer-Daten, verfällt bei der Registrierung |
| API-Token, global (Admin-Rechte) | Server-DB, nur Admins sehen ihn | als Admin-Passwort behandeln; besser deaktivieren (Benutzer → API-Tokens) |
| Persönliche API-Tokens (`sc_…`) | Server-DB nur als **SHA-256-Hash**, einmalig angezeigt | Rolle höchstens die des Benutzers, Ablaufdatum (max. 365 Tage), ungültig bei deaktiviertem Konto, widerrufbar; Audit zeigt den Benutzer |
| Updater-Token (`upd_…`) | Server-DB nur als **SHA-256-Hash**; auf dem syschecker-Host in `/etc/syschecker-updater.conf` | darf nur Releases melden und angeforderte Updates abholen |
| Web-Passwörter | Server-DB, PBKDF2-SHA256 (600 000 Runden; ältere Hashes werden beim nächsten Anmelden erneuert) | mind. 10 Zeichen |
| Passwort-Hash im Profil | Server-DB, ausgeliefert in Autoinstall/Kickstart/Preseed/cloud-init | SHA-512-crypt; besser leer lassen und SSH-Keys verwenden |
| Client-Token (GPO-Skript, Einzeiler) | Server-DB; im GPO-Skript | Skript nur für Domänencomputer lesbar ablegen; Token rotierbar. Registriert nur als Client; freigegeben automatisch nur bei aktiviertem AD-Konto + Client-Netz |
| AD-Lesekonto, Kea-Passwort, OPNsense-API-Secret | Server-DB im Klartext, in UI und API nie angezeigt | nur Leserechte vergeben (AD: normales Domänenkonto; OPNsense: eigener API-Benutzer nur für DHCP-Leases) |
| SSH-Schlüssel für den SSH-Push | Server-DB (privat), öffentlicher Teil auf der Seite | nur auf Clients eintragen, die syschecker aufnehmen darf; rotierbar. Push-Passwörter werden nicht gespeichert |
| SMTP-Passwort, Slack-/Teams-Webhook, Matrix-Access-Token, Telegram-Bot-Token, ntfy-Token, Webhook-Geheimnis, persönliche ntfy-Themen der Bereitschaft | Server-DB im Klartext, in UI und API nie angezeigt (ntfy-Themen nur für Admins) | DB-Datei und Backups schützen; für Matrix/Telegram eigene Bot-Konten nur mit Zugang zum Meldungsraum |
| Proxmox-API-Token | Server-DB im Klartext, in der UI nie angezeigt | Token mit Privilege Separation und nur den nötigen Rollen (`PVEVMAdmin`, `PVEDatastoreUser`, `PVEAuditor` – letztere nur lesend) anlegen; TLS per Fingerprint-Pinning |
| LDAP-Dienstkonto, SSO-Client-Secret | Server-DB im Klartext, in der UI nie angezeigt | Dienstkonto nur mit Leserechten; Benutzerpasswörter prüft der Verzeichnisserver (Bind), syschecker speichert sie nie – siehe [anmeldung.md](anmeldung.md) |
| Splunk-HEC-Token, SIEM-Header | Server-DB im Klartext, in der UI nie angezeigt | Token nur mit Schreibrecht auf den Ziel-Index; Audit-Log zusätzlich extern ablegen (Syslog/SIEM), damit es auch bei kompromittiertem Server erhalten bleibt |
| Passwort-Hashes in Bauplänen | Server-DB, ausgeliefert an den Agent (`user_ensure`) bzw. Proxmox (`cipassword`) | SHA-512-crypt; Benutzer ohne Passwort (nur SSH-Key) bevorzugen |
| Session-Secret | Server-DB | signiert die Login-Cookies |
| Domänen-Beitrittskonto (Windows) | Server-DB im Klartext, in der UI nie angezeigt; einmalig per HTTPS an neue Windows-VMs | Konto nur mit Recht „Computerobjekte erstellen“ in der Ziel-OU |
| Zugangsdaten externer Sicherungsziele (S3-Secret, SFTP-Schlüssel, FTP-Passwort, Passphrase) | Server-DB und `/etc/syschecker/` auf den Proxmox-Nodes (0600) | Rechte am Ziel auf Schreiben/Löschen im eigenen Bereich beschränken |
| Windows-Agent-Token | Windows: `agent.json`, DPAPI-verschlüsselt · Server: nur **SHA-256-Hash** | Host im UI löschen = Token ungültig |

**Die Datenbank (`/data/syschecker.db`) ist das wertvollste Ziel** – und damit auch jedes Backup (`/data/backups/*.tar.gz`, enthält zusätzlich den Signaturschlüssel). Backups sind 0600; wer sie woanders ablegt, muss sie dort genauso schützen. Mit PostgreSQL ([standby.md](standby.md)) gilt dasselbe für den Datenbank-Server: Zugriff nur von den syschecker-Servern (`pg_hba.conf`), Verbindung mit TLS (`sslmode=verify-full`), das Passwort steht in `SYSCHECKER_DATABASE_URL` (`deploy/.env`, 0600). Neben den Geheimnissen enthält sie eine vollständige Landkarte deiner Infrastruktur: Konten, offene Ports, Versionen mit bekannten Lücken.

## 5. Schutzmechanismen im Server

- Jeder Host hat ein eigenes Token und sieht und beendet **nur seine eigenen** Jobs.
- Rollen: Betrachter, Operator, Admin, serverseitig für Web und API geprüft. Tokens und Passwort-Hashes sehen nur Admins – auch in Job-Parametern und Profil-Benutzern werden sie für andere geschwärzt.
- Sessions: signiertes Cookie, `HttpOnly`, `SameSite=Strict`, gebunden an eine Sitzungsgeneration. Passwortwechsel, Deaktivierung **und Abmelden** beenden alle Sitzungen sofort.
- 2FA-Pflicht gilt auch für persönliche API-Tokens; den zweiten Faktor wechseln geht nur nach Deaktivieren mit Passwort.
- CSRF: schreibende Anfragen mit fremdem `Origin` werden abgelehnt, auch `null` (abgeschottete Rahmen) und auch ohne Cookie. Rücksprung-Adressen (`next`, `back`) führen nur auf den eigenen Server.
- Container: der Server läuft als Benutzer ohne Rechte, ohne Linux-Capabilities und mit `no-new-privileges`.
- LDAP: Verweise (Referrals) auf andere Server werden nicht verfolgt, damit das Dienstkonto-Passwort nur an die eingetragenen Server geht.
- **Nichts aus dem Internet im Browser:** Oberfläche und API-Doku (`/api/docs`, Swagger UI aus `static/swagger/`) laden Skripte, Stile, Schriften und Bilder nur vom eigenen Server – keine Web-Schriften, kein CDN. Eine **Content-Security-Policy** (`default-src 'self'`, Bilder nur eigene und `data:`, `frame-ancestors 'self'`) lässt den Browser alles andere verweigern; dazu `form-action 'self'`, `X-Content-Type-Options: nosniff` (alle Antworten), `Cache-Control: no-store` (API) und `Referrer-Policy: same-origin`. (Der Server selbst holt nur Kataloge, die du einschaltest – Lücken, Programmversionen, Support-Ende –, siehe jeweilige Einstellung.)
- Ausgaben werden HTML-escaped (Jinja-Autoescape). Daten von Agents oder Proxmox (Hostnamen, Cron-Benutzer, VM-Namen) landen nie in JavaScript – Sicherheitsabfragen stehen als `data-confirm`-Attribut.
- Ein bekannter Host (gleiche Machine-ID) wird nur mit seinem bisherigen Token neu verschlüsselt; ohne landet die Anmeldung in der Freigabeliste.
- Proxmox-VMs werden Hosts über Bauplan, dann SMBIOS-UUID und erst zuletzt über eine eindeutige MAC zugeordnet – ein Host kann sich keine fremde VM „holen“ (Snapshots, Neu-Aufsetzen).
- **App (iPhone/iPad):** je Gerät ein Geräte-Token (Rechte wie im Web, auf dem Gerät nur nach Face ID lesbar) und ein Feed-Token, das ausschließlich Meldungen lesen darf; beide 90 Tage, gleitend verlängert, einzeln abmeldbar (Mein Konto, Verwaltung → App-Geräte). Apple Push überträgt keine Inhalte – auch der Ruf der Bereitschaft nur „Alarm – bitte bestätigen“ ([bereitschaft.md](bereitschaft.md)). Details: [app.md](app.md).
- `X-Forwarded-*` gilt nur vom konfigurierten Reverse-Proxy (`SYSCHECKER_TRUSTED_PROXIES`; Docker: nur der Caddy-Container)
  und von Load Balancern, die ausdrücklich in `SYSCHECKER_LB_NETS` stehen ([standby.md](standby.md#mehrere-server-gleichzeitig-hinter-einem-load-balancer)).
- Audit-Log für Logins (auch fehlgeschlagene), Jobs, Profil- und Benutzeränderungen, bestätigte und erledigte Alarme.
- Provisionierungs-Endpunkte verlangen das Registrierungs-Token. Ein Bauplan-Token gilt nur für das Profil seines Bauplans; ist das globale Token abgeschaltet, liefert es außer dem PXE-Einstieg nichts mehr. Unbekannte MACs installieren per PXE standardmäßig **nicht** automatisch.

## 6. Bekannte Risiken und Grenzen

| Risiko | Bewertung | Gegenmaßnahme |
|---|---|---|
| **Übernahme des Servers oder eines Admin-/Operator-Kontos** | hoch: Pakete installieren/entfernen und Neustarts auf allen Hosts | Server isolieren, Web-UI nur über VPN/Management-Netz, wenige Operatoren/Admins, Audit-Log prüfen; `allowed_jobs` auf sensiblen Hosts |
| **Registrierungs-Token bekannt** | mittel: Ein Angreifer kann Fantasie-Hosts anmelden (falsche Inventardaten). Einen **bekannten** Host übernehmen geht seit 0.8 nicht mehr ohne dessen bisheriges Token – sonst wartet die Anmeldung auf Freigabe | **Freigabe neuer Hosts** einschalten (Bereitstellen → Maschinen aufnehmen → Tokens & Registrierung): per globalem Token registrierte Hosts – auch eine Neuanmeldung mit der Machine-ID eines bekannten Hosts – landen erst in einer Freigabeliste und bekommen bis dahin weder Jobs noch Einblick; das alte Token des bekannten Hosts bleibt so lange gültig. Zusätzlich **Einmal-Tokens** für das Onboarding nutzen und das globale Token für Agent-Registrierungen sperren – Baupläne (Proxmox, PXE, USB/ISO) bringen automatisch ihr eigenes Einmal-Token mit und funktionieren weiter; globales Token in der UI rotieren. Agents löschen das Token nach dem Onboarding aus ihrer Konfiguration |
| **HTTP** (nur Provisionierungs-URL für PXE) | gering bis mittel im Installationsnetz: Installer-Konfiguration kann mitgelesen werden | HTTPS ist erzwungen; der Agent-Code und alle Agent-Verbindungen laufen immer über HTTPS mit eingebetteter CA. Die Provisionierungs-URL nur im Installations-VLAN anbieten |
| `curl … \| sh` | Vertrauen in Server und Transport | nur über HTTPS; alternativ Skript erst herunterladen und prüfen |
| Passwort-Raten | gering: 1 s Verzögerung pro Fehlversuch; **Sperre pro Adresse** nach 10 Fehlversuchen in einer Stunde für 30 min (egal welcher Benutzername); **Kontosperre** nach 5 Fehlversuchen (Passwort oder 2FA-Code) für 15 min, danach sperrt jeder weitere Fehlversuch sofort erneut – die Kontosperre gilt aber nicht für Adressen, von denen sich der Benutzer schon erfolgreich angemeldet hat, damit Fremde niemanden dauerhaft aussperren können; Benachrichtigung „Web-Konto gesperrt“ | zusätzlich **2FA** für Admins/Operatoren zur Pflicht machen. Admins entsperren Konten und Adressen unter Benutzer; `SYSCHECKER_LOCK_AFTER` / `_LOCK_MINUTES`, `SYSCHECKER_IP_LOCK_AFTER` / `_IP_LOCK_MINUTES`. Hinter einem Reverse-Proxy `SYSCHECKER_TRUSTED_PROXIES` richtig setzen, sonst sehen alle Anmeldungen wie eine Adresse aus |
| Agent als root | inhärent | Code ist eine Datei ohne Abhängigkeiten und prüfbar; `allowed_jobs`, `docker = false` |
| Docker-Daemon fragt Registries ab | gering: Metadaten-Anfragen, kein Pull | `image_check_interval = 0` |

## 7. Empfehlungen (Reihenfolge = Priorität)

*Für einen externen Sicherheitstest:* [sicherheitstest.md](sicherheitstest.md) und die Liste aller Routen [angriffsflaeche.md](angriffsflaeche.md). *Releases prüfen, SBOM:* [releases.md](releases.md).

1. **HTTPS überall**: am besten mit einem Zertifikat aus eurer internen CA und `SYSCHECKER_CA_FILE` – dann bekommen alle neuen Maschinen die CA automatisch, und auch Mailserver/Proxmox mit Zertifikaten der eigenen CA werden geprüft ([tls.md](tls.md)). Dazu `SYSCHECKER_PUBLIC_URL=https://…`, `SYSCHECKER_SECURE_COOKIES=true`.
2. **Port 8000 nur im Installationsnetz** freigeben bzw. ganz schließen, wenn du kein PXE/ISO nutzt.
3. **Web-UI nicht öffentlich**, sondern nur über VPN oder Management-Netz erreichbar machen – in Docker mit `SYSCHECKER_ADMIN_NETS` (Standard: nur private Netze), siehe [architektur.md](architektur.md).
4. **Wenige Admins und Operatoren**; alle anderen bekommen die Rolle Betrachter. Benachrichtigung „Konto erhält Admin-Rechte“ und „Neuer SSH-Key“ aktiv lassen.
5. **Profile mit SSH-Keys statt Passwort.**
6. **Registrierungs-Token rotieren**, wenn ISOs, Snippets oder PXE-Konfigurationen nicht mehr gebraucht werden oder in falsche Hände geraten sein könnten.
7. **Datenbank-Backups verschlüsseln** (Volume `syschecker-data`).
8. Auf besonders sensiblen Hosts `allowed_jobs = none` oder nur `update_cache,upgrade`.


