# syschecker überwachen: Prometheus und Grafana

syschecker liefert Metriken im Prometheus-Text-Format unter **`GET /api/v1/metrics`**. Damit überwachst du zweierlei:
den **Zustand deiner Hosts** (Updates, Lücken, Grundschutz, offline …) und **syschecker selbst** (läuft der Abgleich,
stauen sich Jobs oder Meldungen, wann war das letzte Backup). Zusätzlich gibt es `GET /healthz` ohne Anmeldung als
einfaches Lebenszeichen (Docker, Load-Balancer).

- **Anmeldung:** API-Token ab Rolle *Betrachter*, `Authorization: Bearer <Token>`. Am besten einen eigenen Benutzer
  `prometheus` mit Rolle Betrachter anlegen und unter *Mein Konto → API-Tokens* ein Token **ohne** höhere Rechte
  erzeugen.
- **Kosten:** Alles kommt aus der Datenbank – ein Abruf fragt keine Hosts, Agents oder Proxmox ab. 60 s Scrape-Intervall
  reichen (die Agents melden sich alle 5 Minuten).
- **Größe:** Je Host gibt es rund 12 Reihen, je Container 3. Bei sehr vielen Hosts `?hosts=0`: nur die Summen.
- **Netz:** Prometheus braucht nur 443/tcp zum syschecker-Server (siehe [netzwerk.md](netzwerk.md)).

## Prometheus

```yaml
scrape_configs:
  - job_name: syschecker
    scheme: https
    metrics_path: /api/v1/metrics
    scrape_interval: 60s
    authorization:
      credentials_file: /etc/prometheus/syschecker.token     # nur das Token, Rechte 600
    tls_config:
      ca_file: /etc/prometheus/syschecker-ca.crt             # interne CA: https://<server>/ca.crt
    static_configs:
      - targets: ["syschecker.firma.lan"]
```

Nur Summen (z. B. für ein zentrales Prometheus mehrerer Standorte): zusätzlich `params: { hosts: ["0"] }`.

### Beispiel-Alarme

```yaml
groups:
  - name: syschecker
    rules:
      - alert: SyscheckerDown
        expr: up{job="syschecker"} == 0
        for: 5m
      - alert: SyscheckerHostOffline
        expr: syschecker_host_up == 0 and on(id) syschecker_host_info{role="server"}
        for: 15m
      - alert: SyscheckerSecurityUpdatesOld
        expr: syschecker_host_security_updates > 0
        for: 7d
      - alert: SyscheckerBackupMissing
        expr: time() - syschecker_backup_last_timestamp_seconds > 2 * 86400
      - alert: SyscheckerNotificationsFailing
        expr: syschecker_notifications{status="failed"} > 0
        for: 30m
      - alert: SyscheckerLogForwardBacklog
        expr: syschecker_log_forward_backlog > 1000
        for: 30m
      - alert: SyscheckerProxmoxUnreachable
        expr: syschecker_proxmox_up == 0
        for: 10m
```

## Grafana

Ein fertiges Dashboard liegt in [`grafana-dashboard.json`](grafana-dashboard.json): *Dashboards → Neu → Importieren* →
Datei hochladen → Prometheus-Datenquelle wählen. Es zeigt Hosts nach Status, Sicherheitsupdates, Lücken, Grundschutz,
Jobs, Meldungen, Proxmox und Backups sowie eine Tabelle je Host.

## Metriken

Summen (immer):

| Metrik | Labels | Bedeutung |
|---|---|---|
| `syschecker_info` | `version` | immer 1; Version des Servers |
| `syschecker_scrape_timestamp_seconds` | | Zeitpunkt der Auswertung |
| `syschecker_hosts` | `role`, `os` (linux/windows/macos), `status` | Hosts je Rolle, OS und Status: `online`, `offline`, `away` (Client nicht verbunden – kein Fehler), `new` (noch kein Bericht) |
| `syschecker_hosts_security_updates` · `_updates` · `_reboot_required` · `_vulnerable` · `_exposed_ports` · `_maintenance` · `_firewall_inactive` | `role` | Anzahl Hosts mit Sicherheitsupdates, Updates, ausstehendem Neustart, bekannten Lücken, von außen erreichbaren Ports, im Wartungsmodus, mit inaktiver Firewall (ohne Grundschutz-Ausnahme) |
| `syschecker_baseline_score_avg` / `_min` | `role` | Grundschutz: Durchschnitt und schlechteste Punktzahl |
| `syschecker_agents_outdated` | `os` | Hosts mit veraltetem Agent |
| `syschecker_health_issues` | `severity` | aktive Betriebsprobleme (Speicher, Dienste, Zertifikate, Last) |
| `syschecker_jobs` | `status` | Jobs je Status (`draft`, `pending`, `running`, `success`, `failed`, `cancelled`, `retry` = automatisch wiederholt) |
| `syschecker_jobs_failed_24h` | | in den letzten 24 h fehlgeschlagene Jobs |
| `syschecker_notifications` | `status` | Benachrichtigungen `pending` (noch nicht zugestellt) und `failed` |
| `syschecker_pending_approvals` | | Registrierungen, die auf Freigabe warten |
| `syschecker_discovered_unmanaged` | | gefundene Geräte ohne Agent |
| `syschecker_clients_orphaned` | | verwaiste Clients |
| `syschecker_proxmox_up` | `cluster` | Proxmox-Umgebung beim letzten Abruf erreichbar |
| `syschecker_proxmox_issues` | `cluster`, `severity` | Probleme der Umgebung (Nodes, Storage, ZFS, Ceph, Quorum, Zertifikate) |
| `syschecker_proxmox_checked_timestamp_seconds` | `cluster` | letzter Abruf |
| `syschecker_vm_backup_alerts` | `severity` | VMs ohne aktuelles Backup |
| `syschecker_restore_tests_failed` | | VMs, deren letzter Wiederherstellungstest fehlschlug |
| `syschecker_hosts_outdated_apps` | `role` | Hosts mit veralteten Programmen (winget/Homebrew) |
| `syschecker_seclog_events_24h` | `kind` | Einträge in den Sicherheitsprotokollen der Hosts (24 h) je Art |
| `syschecker_log_forward_backlog` | | noch nicht weitergeleitete Audit-/Ereigniseinträge (Syslog, Splunk, HTTP) |
| `syschecker_backup_last_timestamp_seconds` | | letzte erfolgreiche Sicherung der Server-Datenbank (0 = keine) |
| `syschecker_db_size_bytes` | | Größe der Datenbank (SQLite-Datei bzw. PostgreSQL-Datenbank) |
| `syschecker_server_node_up` | `node`, `role` | nur PostgreSQL: Server mit Lebenszeichen der letzten 90 s (1/0) – [standby.md](standby.md) |
| `syschecker_server_node_active` | `node`, `role` | nur PostgreSQL: dieser Server führt die Hintergrund-Dienste aus; genau einer sollte 1 sein |

Je Host (Labels `host`, `id`; ohne `?hosts=0`):

| Metrik | Bedeutung |
|---|---|
| `syschecker_host_info` | immer 1; zusätzliche Labels `os`, `kernel`, `profile`, `role`, `os_family`, `agent` |
| `syschecker_host_up` | 1 = online (Clients: verbunden), 0 = offline / nicht verbunden / neu |
| `syschecker_host_updates` · `_security_updates` · `_reboot_required` | ausstehende Updates, Sicherheitsupdates, Neustart (1/0) |
| `syschecker_host_last_seen_seconds` | Unix-Zeit der letzten Meldung |
| `syschecker_host_vulnerabilities` · `_exposed_ports` · `_baseline_score` | bekannte Lücken, erreichbare Ports, Grundschutz-Punktzahl |
| `syschecker_host_health_critical` · `_health_warning` | Betriebsprobleme |
| `syschecker_host_ping_seconds` | Antwortzeit beim letzten Ping (NaN = keine Antwort; nur Hosts mit Ping) |
| `syschecker_container_running` · `_problem` · `_update_available` | je Container (Labels `host`, `container`, `image`) |

Clients sind oft aus – für Alarme `syschecker_host_up` mit `syschecker_host_info{role="server"}` verknüpfen (siehe oben).
