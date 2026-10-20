# Architektur: getrennte Container

syschecker läuft in Docker als **drei Prozesse aus demselben Image**, mit einer gemeinsamen Datenbank. Davor steht Caddy und verteilt die Anfragen nach Pfad. Ohne Docker (systemd) oder zum Ausprobieren bleibt alles in einem Prozess (`SYSCHECKER_ROLE=all`, Standard).

```
                       ┌──────────── Caddy (443, TLS) ─────────────┐
 Admins / VPN ────────▶│ alles andere   (nur SYSCHECKER_ADMIN_NETS) │──▶ web     Oberfläche + Benutzer-API (+ Handy-App)
 Agents, Installer ───▶│ Agent-/Installer-Pfade        (überall)    │──▶ ingest  Melden, Jobs, Installer, Boot-Dateien
                       └────────────────────────────────────────────┘
 PXE/Installer (HTTP) ─────────────── Port 8000 ─────────────────────────▶ ingest  (nur Agent-/Installer-Pfade)
                                                                            worker  Zeitpläne, Ping, Benachrichtigungen,
                                                                                    Log-Weiterleitung, Proxmox-Abgleich
                          web, ingest, worker teilen sich das Volume syschecker-data (SQLite, WAL)
```

## Warum so – und nicht „Backend und Frontend“?

Die Oberfläche wird auf dem Server erzeugt (HTML-Vorlagen) und nutzt dieselben Funktionen wie die REST-API. Ein eigener Frontend-Container hätte nur statische Dateien ausgeliefert und die Oberfläche hätte komplett neu geschrieben werden müssen, ohne dass sie dadurch sicherer wird. Sinnvoll ist die Trennung nach **wer spricht mit dem Server**:

| Container | Wer greift zu | Was er beantwortet | Darf es mehrere geben? |
|---|---|---|---|
| `web` | Admins im Browser, Skripte, die Handy-App | Oberfläche, REST-API (`/api/v1/…` außer Agent-Pfaden), `/api/docs` | derzeit **einer** (siehe [Skalieren](#skalieren)) |
| `ingest` | Agents, Installer, PXE, GPO-/MDM-Skripte | nur die Pfade unten, alles andere ist `404` | derzeit **einer** |
| `worker` | niemand | nur `/healthz` – arbeitet im Hintergrund | **genau einer** |

### Was das für die Sicherheit bringt

- **Kleinere Angriffsfläche dort, wo viele Geräte hinkommen:** Agents und Installer erreichen nur `ingest`. Anmeldeseite, Admin-API, API-Doku und Einstellungen gibt es dort nicht. Ein Fehler in der Oberfläche ist aus dem Maschinennetz nicht erreichbar, auch nicht über Port 8000 (PXE).
- **Oberfläche nur aus Admin-Netzen:** Caddy lässt `web` nur aus `SYSCHECKER_ADMIN_NETS` zu (Standard: private Adressbereiche, also LAN und VPN). Von anderswo sieht man nur `404`. Beispiel: `SYSCHECKER_ADMIN_NETS=10.10.0.0/24 10.99.0.0/16` (Admin-VLAN und VPN).
- **Fremde Maschinen** (nur Proxmox und Grundinstallation, kein Agent) sprechen ohnehin nicht mit syschecker; daran ändert die Aufteilung nichts.
- **Der `worker` nimmt keine Anfragen an** (außer `/healthz` im internen Docker-Netz); er hat keinen Port nach außen.
- Alle drei laufen als unprivilegierter Benutzer (`syschecker`, UID 10001); nur `ingest` hat einen Port nach außen (8000, nur für PXE, sonst löschen).

### Pfade von `ingest`

Festgelegt in `server/syschecker_server/roles.py` und gleichlautend im `deploy/Caddyfile` (ein Test prüft, dass beide übereinstimmen):

| Pfad | Zweck |
|---|---|
| `/api/v1/agent/*` | Registrieren, Melden, Lebenszeichen, Jobs (Agent-Token) |
| `/agent/*`, `/install.sh`, `/ca.crt` | Linux-Agent, Installer, interne CA |
| `/windows/install-agent.ps1`, `/windows/syschecker-agent.ps1(.sig)`, `/windows/agent-version` | Windows-Agent und Selbstupdate |
| `/api/v1/windows/setup`, `/api/v1/windows/setup/log` | Einrichtung neuer Windows-VMs (Bauplan-Token) |
| `/macos/*` | macOS-Agent, Installer, Selbstupdate |
| `/provision/*`, `/boot/*` | Installer-Konfiguration und Boot-Dateien (PXE, USB/ISO) |
| `/healthz` | Lebenszeichen für Docker/Monitoring |

Nicht dabei, weil eine Anmeldung nötig ist: `/windows/prepare-template.ps1`, `/windows/unattend.xml` und das GPO-Skript (`/clients/gpo/…`). Diese lädt ein Admin über die Oberfläche herunter.

## Betrieb

```bash
docker compose -f deploy/docker-compose.yml up -d --build --remove-orphans
docker compose -f deploy/docker-compose.yml ps                 # worker, web, ingest, caddy – alle "healthy"/"running"
docker compose -f deploy/docker-compose.yml logs -f worker web ingest
docker compose -f deploy/docker-compose.yml exec web syschecker-server reset-password admin
```

- **Startreihenfolge:** Erst `worker`. Er legt beim ersten Start Datenbank, Tokens und den ersten Admin an und bringt das Schema auf Stand. `web` und `ingest` starten erst, wenn er gesund ist. So schreiben nie zwei Prozesse gleichzeitig das Schema.
- **Umstieg von der alten Variante mit einem Container `syschecker`:** Daten und Volume bleiben gleich. `--remove-orphans` entfernt den alten Container.
- **Wiederherstellen eines Backups:** alle drei stoppen, mit einem Einmal-Container zurückspielen, wieder starten:

  ```bash
  docker compose -f deploy/docker-compose.yml stop web ingest worker
  docker compose -f deploy/docker-compose.yml run --rm --no-deps worker syschecker-server restore /data/backups/<datei> --force
  docker compose -f deploy/docker-compose.yml up -d
  ```

- **Alles in einem Container** (kleine Umgebungen, Tests): `deploy/docker-compose.test.yml` oder `SYSCHECKER_ROLE=all`. Dann den Caddyfile-Block `handle @ingest` auf denselben Container zeigen lassen. Ohne Docker (systemd, [INSTALL.md](../INSTALL.md#b5-ohne-docker-für-fortgeschrittene)) ist das der Normalfall.
- `SYSCHECKER_ROLE`: `all` (Standard), `web`, `ingest`, `worker`. Ein unbekannter Wert verhindert den Start.

## Handy-App

Eine App (iOS/Android) spricht nur mit `web`, also über dieselbe REST-API wie Skripte, mit persönlichem Token pro Gerät (`Authorization: Bearer sc_…`, Rolle und Hostgruppen-Rechte wie beim Benutzer). Weil `web` nur aus `SYSCHECKER_ADMIN_NETS` erreichbar ist, funktioniert die App im LAN oder über VPN, nicht offen aus dem Internet.

Was es für eine App noch braucht (geplant, noch nicht umgesetzt):

- `POST /api/v1/auth/login`: Anmeldung mit Benutzer, Passwort und zweitem Faktor. Liefert ein Geräte-Token (heute legt man Tokens nur angemeldet in der Oberfläche an).
- `GET /api/v1/app/feed?since=…`: neue Ereignisse für lokale Benachrichtigungen auf dem Gerät.

Push über Apple/Google ginge nur über deren Server im Internet. Ohne Internet holt die App Meldungen selbst ab, wenn das Betriebssystem sie lässt (siehe Planung der App).

## Skalieren

Was die Aufteilung heute schon bringt: Lastspitzen der Agents (viele Clients morgens um 8, ISO-Downloads beim PXE) bremsen die Oberfläche nicht mehr aus, und lange Hintergrundläufe (Proxmox-Abgleich, OSV-Abgleich, Backups) blockieren keine Anfragen. Die SQLite-Datenbank läuft im WAL-Modus: Lesen geht parallel, Schreiben nacheinander. Jeder Prozess wartet bis zu 30 s auf eine Schreibsperre statt sofort mit „database is locked“ abzubrechen.

**Grenzen, ehrlich:**

- **Ein Host:** SQLite liegt auf einem Volume, alle Container müssen auf derselben Maschine laufen.
- **Je eine Instanz von `web` und `ingest`:** Ein paar Laufzeit-Zustände liegen noch im Speicher des Prozesses, zum Beispiel der Fortschritt eines VM-Backups, das in der Oberfläche gestartet wurde, und die Sperre „Snapshot vor Update läuft gerade“. Mit zwei Instanzen könnte ein Snapshot doppelt laufen.
- **`worker` immer genau einmal:** Sonst laufen Zeitpläne, Pings und Benachrichtigungen doppelt.

Für einige hundert bis wenige tausend Maschinen reicht das. **Nächster Schritt**, wenn mehr nötig ist (nicht umgesetzt): PostgreSQL statt SQLite und die restlichen Laufzeit-Zustände in die Datenbank. Danach dürfen `web` und `ingest` beliebig oft und auf mehreren Hosts laufen. Der `worker` bliebe einmalig, abgesichert über eine Sperre in der Datenbank.
