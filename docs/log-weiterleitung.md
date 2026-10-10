# Log-Weiterleitung: Syslog, Splunk, SIEM

Menü **Verwaltung → Log-Weiterleitung (Syslog/SIEM)** (Admin). Weitergeleitet werden:

- **das Audit-Log** – wer hat was getan: Anmeldungen und Fehlversuche (mit IP), Sperren, Jobs, Rollouts, Änderungen an Benutzern, Rechten, Einstellungen, Hosts, VMs, Snapshots, Exporte …
- **alle Ereignisse** – Sicherheitsupdates, offline/online, Zustand, Dateiänderungen, Grundschutz, VM-Backups … Auch solche, die für E-Mail/Slack abgeschaltet sind oder aus dem Wartungsmodus stammen.

Einträge kommen zuerst in eine **dauerhafte Warteschlange** in der Datenbank. Ein Hintergrund-Thread schickt sie alle 5 Sekunden gebündelt an jedes eingeschaltete Ziel und merkt sich je Ziel, bis wohin es angekommen ist. Ist ein Ziel nicht erreichbar, wird nachgeholt (bis zu 7 Tage bzw. 100 000 Einträge). Ein neu eingeschaltetes Ziel beginnt ab dem Einschalten. Status, letzter Fehler und wartende Einträge stehen auf der Seite. Jedes Ziel hat einen Knopf **„Speichern & Test senden“**.

## Ziele

| Ziel | Einstellungen | Hinweise |
|---|---|---|
| **Syslog** | Server, Port, UDP / TCP / **TLS** (empfohlen, 6514), Facility (Standard `log audit`), Trennung (Zeilenumbruch oder Längenpräfix nach RFC 6587/5425) | RFC 5424; Nachricht als **JSON** oder **CEF** (ArcSight, QRadar, Sentinel, LogRhythm …). Mit rsyslog getestet. |
| **Splunk HEC** | `https://splunk:8088`, HEC-Token, Index, Sourcetype (`syschecker`), Source | `POST /services/collector/event`, gebündelt; `host` = betroffener Host bzw. syschecker-Server |
| **SIEM / HTTP (JSON)** | URL, optional ein Header (z. B. `Authorization: Bearer …`) | JSON-Array per POST – für Elastic/Logstash, Graylog, Wazuh, Sentinel (Logic App) oder eigene Annahmen |

**TLS:** geprüft gegen System-CAs, die interne CA (`SYSCHECKER_CA_FILE`) und optional eine eigene CA (PEM). Für selbst signierte Zertifikate (z. B. Splunk-Standardzertifikat) lässt sich stattdessen der **SHA-256-Fingerprint pinnen**. Der Knopf „Fingerprint vom Server übernehmen“ holt ihn – bitte mit dem Server vergleichen.

## Aufbau eines Eintrags

```json
{"time": "2026-10-10T07:12:03Z", "app": "syschecker", "server": "checker01", "type": "audit",
 "action": "login.failed", "severity": "warning", "user": "anna", "host": null, "host_id": null,
 "message": "anna: login.failed", "detail": "10.0.0.15"}
```

- `type`: `audit` (Handlung eines Benutzers/Systems) oder `event` (Ereignis an einem Host)
- `action`:
  - beim Audit z. B. `login`, `login.failed`, `login.lock`, `user.update`, `job.create`, `host.delete`, `vm.rollback`, `export.csv`
  - bei Ereignissen die Ereignisart, z. B. `security`, `offline`, `disk_full`, `config_changed`, `baseline`, `vm_backup`
- `severity`: `info`, `notice`, `warning`, `critical`, `ok`
  - Fehlversuche und Sperren sind `warning`.
  - Löschen, Zurücksetzen sowie Admin- und Token-Änderungen sind `notice`.

Syslog-Kopf: `<PRI>1 ZEIT SERVER syschecker - ACTION - NACHRICHT`. Die MSGID ist dabei die `action` – praktisch zum Filtern.

Benötigte Verbindungen (vom syschecker-Server aus): Syslog-Server 514/udp, 514 oder 601/tcp bzw. 6514/tcp, Splunk 8088/tcp, SIEM 443/tcp.
