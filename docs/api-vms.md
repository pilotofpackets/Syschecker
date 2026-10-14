# VM-Bestell-API

Für Bestellportale und andere Systeme: VMs nach Vorlage bestellen, Status abfragen, steuern und löschen. syschecker gibt die Bestellung an Proxmox weiter und kümmert sich um Netzwerk, Benutzer, Pakete und – auf Wunsch – den Agent.

## Vorbereitung

1. **Proxmox-Umgebung** einrichten (Menü *Verwaltung → Proxmox-Umgebungen*, siehe [proxmox.md](proxmox.md)).
2. **VM-Vorlagen** anlegen (Menü *Bereitstellen → VM-Vorlagen*, Admin): Kennung, Umgebung, Node, Template, Standardgröße, Obergrenzen, **erlaubte VLANs** (leer = nur ohne VLAN, `*` = alle, z. B. `30,40-49`), Profil und ob mit/ohne Agent erlaubt ist.
3. **Technischen Benutzer** für das Bestellportal anlegen (Rolle *Operator*), damit anmelden und unter *Mein Konto → API-Tokens* ein Token mit Rolle *Operator* erzeugen. Das Portal schickt es als `Authorization: Bearer sc_…`.

## Mit oder ohne Agent

| | `"managed": true` | `"managed": false` – fremde Maschine |
|---|---|---|
| Proxmox-VM, Netzwerk (VLAN, IP, DNS) | ✓ | ✓ |
| Hostname, Benutzer, SSH-Keys, Pakete | ✓ (per Agent) | ✓ einmalig beim ersten Start |
| Agent, Inventar, Updates, Jobs, Cron, Sicherheitslücken | ✓ | – (kein Zugriff auf das System) |
| Status, Start/Stopp/Neustart, Snapshots/Backups-Sicht, Löschen | ✓ | ✓ (über Proxmox) |

Bei Maschinen ohne Agent lädt die VM beim ersten Start mit ihrem Einmal-Token ein kurzes Skript, richtet Hostname, Pakete und Benutzer ein, meldet das Ergebnis und hat danach keine Verbindung mehr zu syschecker. Das Token verfällt mit der Meldung.

## Endpunkte

Basis: `https://syschecker.lan/api/v1`. Interaktive Doku: `/api/docs` (Abschnitt *vms*).

| Methode | Pfad | Rolle | Zweck |
|---|---|---|---|
| GET | `/vm-templates` | Betrachter | Katalog (Kennung, Größe, Grenzen, Agent-Modus) |
| POST | `/vms` | Operator | bestellen → `201` mit Bestellung |
| GET | `/vms` (`?reference=…`, `?mine=true`) | Betrachter | alle Bestellungen |
| GET | `/vms/{id}` | Betrachter | Status |
| POST | `/vms/{id}/actions` | Operator | `{"action": "start\|shutdown\|reboot\|stop"}` |
| POST | `/vms/{id}/rebuild` | Admin oder Besteller | sichern (vzdump), löschen und nach gleicher Bestellung neu aufsetzen; `{"backup": false}` ohne Sicherung |
| DELETE | `/vms/{id}` | Admin oder Besteller | VM samt Disks löschen |

### Bestellen

```bash
curl -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' https://syschecker.lan/api/v1/vms -d '{
  "template": "ubuntu-klein",
  "hostname": "kunde01",
  "managed": false,
  "reference": "BEST-4711",
  "cores": 2, "memory": 4096, "disk": "40G",
  "network": {"vlan": 30,
              "ipv4": {"mode": "static", "address": "10.0.30.10/24", "gateway": "10.0.30.1"},
              "ipv6": {"mode": "off"}, "dns": ["10.0.30.53"], "search": ["kunde.lan"]},
  "users": [{"name": "kunde", "ssh_keys": ["ssh-ed25519 AAAA… kunde@pc"], "sudo": true}],
  "packages": ["htop"]
}'
```

Fehler: `404` Vorlage unbekannt, `409` Hostname vergeben, Proxmox nicht eingerichtet oder VM wird gerade erstellt/neu aufgesetzt, `422` ungültige Angaben (z. B. Größe über der Grenze, VLAN nicht freigegeben, Gateway nicht im Subnetz, Benutzer ohne Passwort und ohne SSH-Key).

### Status

```json
{
  "id": 17, "hostname": "kunde01", "reference": "BEST-4711", "template": "ubuntu-klein", "managed": false,
  "status": "fertig", "state": "ready",
  "created_by": "portal", "created_at": 1760000000, "updated_at": 1760000400,
  "network": {"vlan": 30, "ipv4": {"mode": "static", "address": "10.0.30.10/24", "gateway": "10.0.30.1"}, "mac": "02:5e:…"},
  "size": {"cores": 2, "memory": 4096, "disk": "40G"},
  "proxmox": {"cluster": "Standort A", "node": "pve1", "vmid": 123, "status": "running", "cpu_percent": 3.1,
              "mem": 812000000, "maxmem": 4294967296, "maxdisk": 42949672960, "uptime": 5400,
              "snapshots": 0, "last_backup": null, "synced_at": 1760000390},
  "host": null,
  "log": ["10:02:11 Klone Template 9000 auf pve1 als VM 123 (kunde01)", "…"]
}
```

`state`: `planned` → `creating` → `booting` (VM läuft, Agent bzw. Grundinstallation steht aus) → `ready`; außerdem `failed` und `deleted`. Am einfachsten pollt das Portal `GET /vms/{id}` alle 10–30 Sekunden, bis `ready` oder `failed`.

Fehler bei `GET /vms/{id}`, Aktionen, Neu-Aufsetzen und Löschen: `404` unbekannt, `410` VM existiert in Proxmox nicht mehr (Löschen räumt dann nur noch den Eintrag auf), `502` Proxmox nicht erreichbar bzw. Aufgabe fehlgeschlagen.

Bei `"managed": true` enthält `host` die Agent-Sicht (`online`, `last_seen`, `ips`, `agent_version`) – alle weiteren Host-Funktionen (Updates, Jobs …) laufen über die normale API mit `host.id`.
