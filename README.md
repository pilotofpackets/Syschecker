# syschecker

Zentrale Verwaltung und Überwachung von Linux-Maschinen – mit Zero-Touch-Installation.

- **Inventar**: installierte Pakete inkl. Version, Kernel (laufend und installiert), OS, Hardware, Datenträger, Netzwerk, fehlgeschlagene systemd-Units
- **Updates**: welche Pakete veraltet sind, welche davon Sicherheitsupdates sind, wo ein Neustart nötig ist
- **„Welche Version ist wo?“**: Paket-Matrix über alle Hosts, Kernel-Übersicht, Versions-Streuung innerhalb gleicher OS-Versionen
- **Abweichungen (Drift)**: Hosts gegen ein Profil (Soll-Zustand) prüfen – fehlende/verbotene Pakete, Versionsvorgaben, OS-Version, Kernel-Muster
- **Änderungshistorie**: was wann auf welchem Host installiert, entfernt oder aktualisiert wurde
- **Aktionen per Job-Queue**: Updates (alle / nur Sicherheit), dist-upgrade, Pakete installieren/entfernen, autoremove, Neustart – einzeln oder als Massenaktion
- **Zero-Touch**: Ubuntu-Autoinstall per USB/ISO und PXE, cloud-init für VMs (Proxmox), Einzeiler für bestehende Maschinen – der Agent registriert sich jeweils automatisch
- **Schnittstellen**: REST-API (`/api/docs`) und Prometheus-Metriken (`/api/v1/metrics`)

Unterstützt: Ubuntu/Debian (apt) und RHEL/Rocky/Alma/Fedora (dnf/yum) für das Monitoring. Die Zero-Touch-Installation per Autoinstall ist Ubuntu-spezifisch; cloud-init funktioniert mit jedem Cloud-Image.

```
┌──────────────┐  HTTPS: Inventar alle 15 min,      ┌───────────────────────────┐
│ syschecker-  │  Jobs abholen jede Minute           │  syschecker-Server        │
│ agent (root) │ ──────────────────────────────────► │  FastAPI + SQLite         │◄── Browser / API
│ Python, ohne │ ◄────────────────────────────────── │  Web-UI, REST, Metriken   │
│ Abhängigk.   │  Jobs (nur fest definierte Typen)   │  Provisionierung          │◄── Installer / PXE
└──────────────┘                                     └───────────────────────────┘
```

Der Agent baut die Verbindung immer selbst auf (Pull). Maschinen hinter NAT oder Firewalls funktionieren also ohne eingehende Ports.

## Schnellstart

### Server mit Docker

```bash
cp deploy/.env.example deploy/.env      # Domain, Passwort, PUBLIC_URL anpassen
docker compose -f deploy/docker-compose.yml up -d
```

Die Web-UI läuft dann unter `https://<SYSCHECKER_DOMAIN>` (Caddy kümmert sich um TLS) und unter `http://<server>:8000`.

### Server ohne Docker

```bash
python3 -m venv .venv && .venv/bin/pip install .
SYSCHECKER_PUBLIC_URL=http://10.0.0.10:8000 SYSCHECKER_ADMIN_PASSWORD=geheim .venv/bin/syschecker-server
```

Für den Dauerbetrieb gibt es `deploy/syschecker-server.service`.

### Erste Maschine anbinden

In der Web-UI unter **Provisionierung** steht der fertige Einzeiler:

```bash
curl -fsSL 'https://syschecker.example.lan/install.sh?token=<TOKEN>&profile=ubuntu-24.04' | sudo sh
```

Der Befehl installiert Python3 und curl (falls nötig), den Agent als systemd-Dienst und registriert die Maschine.

## Zero-Touch-Installation

| Weg | Wofür | Was passiert |
|---|---|---|
| **cloud-init (Proxmox)** | VMs | Template aus Ubuntu-Cloud-Image, Klone werden beim ersten Boot eingerichtet. Ohne Installer, fertig in ca. 1 Minute |
| **USB-Stick / ISO** | einzelne physische Maschinen | Original-ISO mit zusätzlichem Booteintrag. Installiert ohne Rückfrage und schaltet sich danach aus |
| **PXE (iPXE)** | viele physische Maschinen im LAN | Netzwerkboot. MAC-Adresse vorab einem Hostnamen und Profil zuordnen, Maschine einschalten, fertig |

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

Hosts mit Profil werden laufend dagegen geprüft. Fehlende Pakete lassen sich in der UI direkt per Klick installieren, verbotene direkt entfernen.

## Jobs

Der Agent führt **ausschließlich** diese Job-Typen aus. Beliebige Shell-Befehle sind bewusst nicht vorgesehen:

| Typ | apt | dnf |
|---|---|---|
| `refresh` | Inventar sofort melden | |
| `update_cache` | `apt-get update` | `dnf makecache` |
| `upgrade` | `apt-get upgrade` (optional nur Sicherheit oder einzelne Pakete) | `dnf upgrade [--security]` |
| `full_upgrade` | `apt-get dist-upgrade` | `dnf distro-sync` |
| `install` / `remove` | `apt-get install/remove` | `dnf install/remove` |
| `autoremove` | `apt-get autoremove --purge` | `dnf autoremove` |
| `reboot` | `shutdown -r +N` | |

Paketnamen werden auf Server und Agent gegen ein striktes Muster geprüft. Die Konfigurationsdateien bleiben bei Updates erhalten (`--force-confold`).

## API

Swagger-Dokumentation unter `/api/docs`. Authentifizierung mit `Authorization: Bearer <API-Token>` (Token steht in der UI unter Provisionierung).

```bash
# Alle Hosts mit Sicherheitsupdates patchen
curl -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
     -d '{"type": "upgrade", "target": "security", "params": {"security_only": true}}' \
     https://syschecker.example.lan/api/v1/jobs/bulk

# Wo ist welche openssl-Version installiert?
curl -H "Authorization: Bearer $TOKEN" https://syschecker.example.lan/api/v1/packages/openssl
```

Prometheus-Scrape-Config:

```yaml
- job_name: syschecker
  scheme: https
  metrics_path: /api/v1/metrics
  authorization: { credentials: "<API-Token>" }
  static_configs: [{ targets: ["syschecker.example.lan"] }]
```

## Konfiguration

| Variable | Standard | Bedeutung |
|---|---|---|
| `SYSCHECKER_PUBLIC_URL` | aus Request | URL, unter der Agents und Installer den Server erreichen |
| `SYSCHECKER_ADMIN_USER` / `_PASSWORD` | `admin` / generiert | Login der Web-UI. Ein generiertes Passwort steht im Log |
| `SYSCHECKER_ENROLL_TOKEN` | generiert | Registrierungs-Token für Agents und Provisionierung |
| `SYSCHECKER_API_TOKEN` | generiert | Bearer-Token für die Admin-API |
| `SYSCHECKER_DB` | `data/syschecker.db` | SQLite-Datenbank |
| `SYSCHECKER_BOOT_DIR` | `data/boot` | Netboot-Dateien, ausgeliefert unter `/boot/` |
| `SYSCHECKER_OFFLINE_AFTER` | `1800` | Sekunden ohne Meldung bis „offline“ |
| `SYSCHECKER_REPORT_INTERVAL` | `900` | Meldeintervall der Agents |
| `SYSCHECKER_SECURE_COOKIES` | `false` | hinter HTTPS auf `true` setzen |

Agent-Konfiguration: `/etc/syschecker/agent.conf` (siehe `agent/agent.conf.example`).

## Sicherheit

- Jeder Host bekommt ein eigenes Token. Der Server speichert davon nur den SHA-256-Hash. Ein Host sieht und beendet ausschließlich seine eigenen Jobs.
- Die Admin-Session ist ein signiertes Cookie (HttpOnly, SameSite=Strict). Zusätzlich lehnt der Server POST-Anfragen von fremden Origins ab.
- Das **Registrierungs-Token** ist ein Gemeinschafts-Geheimnis. Es steckt in Installer-URLs, PXE-Konfiguration und Cloud-init-Snippets. Wer es kennt, kann Maschinen registrieren und die Provisionierungsdaten lesen (dazu gehört auch der Passwort-Hash aus dem Profil). Daher: Provisionierung nur im vertrauenswürdigen Netz betreiben, SSH-Keys statt Passwörtern verwenden, das Token bei Bedarf über `SYSCHECKER_ENROLL_TOKEN` rotieren.
- Den Server im Produktivbetrieb hinter TLS betreiben (Caddy liegt bei). Bei einer eigenen CA trägst du sie im Agent unter `ca_file` ein.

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
server/syschecker_server/   FastAPI-Server: api.py, web.py, provisioning.py, drift.py, db.py
tools/                      ISO-Builder, Netboot-Vorbereitung, Proxmox-Template, iPXE-Build
deploy/                     Docker Compose, Caddy, systemd, dnsmasq
docs/                       Zero-Touch, PXE, Proxmox
```

## Roadmap-Ideen

- Kickstart (RHEL/Rocky) und Preseed (Debian) als weitere Zero-Touch-Varianten
- zypper (SUSE) und pacman (Arch) als Agent-Backends
- Benachrichtigungen (E-Mail/Matrix/Slack) bei neuen Sicherheitsupdates oder Offline-Hosts
- Mehrere Benutzer und Rollen
- Geplante Wartungsfenster für Jobs
