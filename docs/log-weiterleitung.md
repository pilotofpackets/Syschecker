# Log-Weiterleitung: Syslog, Splunk, SIEM

Menü **Verwaltung → Log-Weiterleitung (Syslog, SIEM)** (Admin). Weitergeleitet werden:

- **das Audit-Log** – wer hat was getan: Anmeldungen und Fehlversuche (mit IP), Sperren, Jobs, Rollouts, Änderungen an Benutzern, Rechten, Einstellungen, Hosts, VMs, Snapshots, Exporte …
- **alle Ereignisse** – Sicherheitsupdates, offline/online, Zustand, Dateiänderungen, Grundschutz, VM-Backups … Auch solche, die für E-Mail/Slack abgeschaltet sind oder aus dem Wartungsmodus stammen.
- **die Sicherheitsprotokolle der Hosts** – ausgewählte Einträge von den Rechnern selbst (siehe unten), Typ `hostlog`.

Einträge kommen zuerst in eine **dauerhafte Warteschlange** in der Datenbank. Ein Hintergrund-Thread schickt sie alle 5 Sekunden gebündelt an jedes eingeschaltete Ziel und merkt sich je Ziel, bis wohin es angekommen ist. Ist ein Ziel nicht erreichbar, wird nachgeholt (bis zu 7 Tage bzw. 100 000 Einträge). Ein neu eingeschaltetes Ziel beginnt ab dem Einschalten. Die Seite zeigt je Ziel eine Karte mit Status (läuft, Fehler, aus); ein Klick öffnet die Einrichtung des Ziels mit letztem Fehler, wartenden Einträgen und dem Knopf **„Speichern & Test senden“**. Der Aufbau eines Eintrags (JSON) steht beim Ziel *SIEM / HTTP*.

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

- `type`: `audit` (Handlung eines Benutzers/Systems), `event` (Ereignis an einem Host) oder `hostlog` (Eintrag aus dem Sicherheitsprotokoll eines Hosts)
- `action`:
  - beim Audit z. B. `login`, `login.failed`, `login.lock`, `user.update`, `job.create`, `host.delete`, `vm.rollback`, `export.csv`
  - bei Ereignissen die Ereignisart, z. B. `security`, `offline`, `disk_full`, `config_changed`, `baseline`, `vm_backup`
- `severity`: `info`, `notice`, `warning`, `critical`, `ok`
  - Fehlversuche und Sperren sind `warning`.
  - Löschen, Zurücksetzen sowie Admin- und Token-Änderungen sind `notice`.

Syslog-Kopf: `<PRI>1 ZEIT SERVER syschecker - ACTION - NACHRICHT`. Die MSGID ist dabei die `action` – praktisch zum Filtern.

Benötigte Verbindungen (vom syschecker-Server aus): Syslog-Server 514/udp, 514 oder 601/tcp bzw. 6514/tcp, Splunk 8088/tcp, SIEM 443/tcp.

## Sicherheitsprotokolle der Hosts

*Sicherheit → Anmeldungen & Ereignisse* (früher „Sicherheitsprotokolle“). Die Agents liefern mit jedem Bericht (alle 5 Minuten) ausgewählte, sicherheitsrelevante Einträge aus den Protokollen der Rechner – seit dem letzten bestätigten Bericht, höchstens 300 je Bericht. syschecker speichert sie (Standard 30 Tage), zeigt sie an (Seite und je Host im Reiter Sicherheit/Lücken) und leitet sie an alle eingeschalteten Ziele weiter (`"type": "hostlog"`, `action` = Art, `host`, `user` = Konto, `detail` = Quelle/IP).

| Art (`action`) | Linux (journald bzw. auth.log/secure) | Windows (Ereignisanzeige) | macOS (`log show`) |
|---|---|---|---|
| `login_failed` | sshd „Failed password …“, su | Sicherheit 4625 | sshd, opendirectoryd |
| `login_remote` | sshd „Accepted …“ | 4624 Anmeldetyp 10 (RDP) | sshd |
| `sudo_failed` | sudo „incorrect password attempts“ | – | sudo |
| `account_locked` | pam_faillock | 4740 | – |
| `user_created` / `user_deleted` | useradd / userdel | 4720 / 4726 | sysadminctl |
| `user_changed` | – | 4722 / 4725 (aktiviert/deaktiviert) | – |
| `admin_added` | usermod/gpasswd → sudo, wheel, admin | 4728/4732/4756 → Administratoren, Domänen-/Organisations-Admins | – |
| `group_added` | – | 4728/4732/4756 andere Gruppen | – |
| `password_changed` | passwd | – | – |
| `log_cleared` | – | 1102, System 104 | – |
| `audit_policy` | – | 4719 | – |
| `service_installed` | – | System 7045 | – |
| `malware` / `av_disabled` | – | Defender 1116/1117 / 5001 | – |

**Gemeldet** (Ereignis „Sicherheitsprotokoll“ unter Benachrichtigungen): Admin-Rechte vergeben, Protokoll gelöscht, Schadsoftware, Virenschutz aus, Konto gesperrt – und eine Häufung fehlgeschlagener Anmeldungen (Schwelle einstellbar, Standard 10 je Bericht) mit den häufigsten Absendern.

Einstellungen: sammeln an/aus (aus = die Agents lesen gar nicht erst), weiterleiten an/aus, Aufbewahrung, Schwelle. API: `GET /api/v1/seclog?host_id=&kind=&days=1|7|30`, `GET`/`PUT /api/v1/settings/seclog`.

Splunk-Beispiele:

```
index=security sourcetype=syschecker type=hostlog action=login_failed | stats count by host, detail
index=security sourcetype=syschecker type=hostlog action IN (admin_added, log_cleared, malware)
```

Das ist bewusst eine Auswahl, **kein vollständiger Log-Forwarder**. Wer alle Protokolle zentral braucht, nimmt den Splunk Universal Forwarder bzw. Winlogbeat/Filebeat. Agent-Versionen: Linux ab 0.11.0, Windows ab 0.13.0-win, macOS ab 0.2.0-mac. Unter Windows muss die Überwachung der Anmeldungen (Richtlinie „Anmeldeversuche überwachen“) eingeschaltet sein – auf Domänencontrollern und Servern ist sie es standardmäßig, auf Clients je nach GPO.
