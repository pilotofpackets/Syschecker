# CIS-Abgleich für Linux

syschecker prüft Linux-Maschinen gegen den **CIS-Benchmark** – mit **OpenSCAP** und den CIS-Profilen des offenen
Projekts [ComplianceAsCode](https://github.com/ComplianceAsCode/content) (SCAP Security Guide). Der Abgleich
**prüft nur**: Er ändert nichts am System. Einzige Ausnahme: Fehlt `openscap-scanner`, installiert der Agent das Paket
aus den konfigurierten Paketquellen.

Zu finden unter **Sicherheit → CIS-Abgleich** (Flotte, häufigste Abweichungen, Ausnahmen, Einstellungen) und am
Reiter **CIS** jeder Linux-Maschine (Erfüllungsgrad, Regeln, Details, Ausnahmen, Verlauf).

> ComplianceAsCode bildet die CIS-Benchmarks Regel für Regel ab und verweist auf die Nummer im Benchmark. Es ist aber
> kein offizielles Werkzeug des Center for Internet Security. Für ein Audit zählt der Bericht mit Profil und
> Inhaltsversion (CSV-Export). Die Regeltexte (Beschreibung, Begründung, Skript) stammen aus ComplianceAsCode und sind
> englisch.

## Unterstützte Systeme

| System | Produkt im Inhalt | Profile |
|---|---|---|
| Ubuntu 22.04, 24.04 (20.04, falls im Inhalt) | `ubuntu2204`, `ubuntu2404` | Level 1/2, Server/Workstation |
| Debian 12, 13 | `debian12`, `debian13` | Level 1/2, Server/Workstation |
| RHEL 8, 9 | `rhel8`, `rhel9` | Level 1/2 Server, Level 1/2 Workstation |
| AlmaLinux 9 | `almalinux9` | wie RHEL |

Nicht unterstützt: andere Systeme (z. B. Rocky Linux, SUSE, ältere Ubuntu-Versionen) – die Maschine zeigt dann den
Grund. **Proxmox-Nodes** sind immer ausgenommen: dort installiert syschecker nichts und startet keine Aufträge.
Windows und macOS haben den eigenen [Grundschutz](sicherheit.md).

## Einrichten

1. **Prüfinhalt laden** (Admin, einmal und bei neuen Versionen): *Sicherheit → CIS-Abgleich → Einstellungen & Inhalt →
   „Prüfinhalt 0.1.83 laden“*. syschecker lädt das Release `scap-security-guide-<version>.zip` (~175 MB) von GitHub,
   prüft die **SHA-512** gegen die Prüfsumme des Releases, nimmt daraus nur die Datastreams der unterstützten Systeme
   und speichert sie in der Datenbank (gilt damit für alle syschecker-Server). Fortschritt unter *Jobs → Server*.
   - **Ohne Internet:** dasselbe Archiv (oder einzelne `ssg-<system>-ds.xml`) unter *Ohne Internet: hochladen*.
   - **Eigener Spiegel:** Download-Adresse ändern (`{v}` steht für die Version); daneben muss `….zip.sha512` liegen.
2. **Profil wählen:** Level 1 (empfohlen: grundlegende Härtung mit wenig Einfluss auf den Betrieb) oder Level 2
   (streng). Maschinen mit der Rolle **Client** werden standardmäßig mit dem Workstation-Profil geprüft, Server mit
   dem Server-Profil.
3. **Prüfen:** „Alle jetzt prüfen“ oder am Reiter *CIS* einer Maschine „Jetzt prüfen“. Danach automatisch alle
   **7 Tage** gegen **2:00 Uhr** (Zeitzone des Servers; einstellbar, abschaltbar). Maschinen, die sich seit drei Tagen
   nicht gemeldet haben, kommen dran, sobald sie wieder da sind.

## Was beim Abgleich passiert

1. syschecker legt den Job **`cis_scan`** an (unter *Jobs* sichtbar) mit System, Profil und SHA-256 des Inhalts.
2. Der Agent installiert `openscap-scanner` (apt, dnf/yum; zypper: `openscap-utils`), falls er fehlt.
3. Er holt den Datastream für sein System vom syschecker-Server (`GET /api/v1/agent/cis/content/<produkt>`, mit
   Agent-Token), prüft die SHA-256 und legt ihn unter `/var/lib/syschecker/cis` ab (nur root, wird wiederverwendet).
4. `oscap xccdf eval --profile … --results …` läuft mit `nice -n 19` und `ionice -c3` – typisch 2–5 Minuten.
   **Keine Behebung** (`--remediate` wird nie benutzt).
5. Der Agent schickt je Regel Ergebnis, Schwere und CIS-Nummer an `POST /api/v1/agent/cis`; der Job zeigt die
   Zusammenfassung („146 erfüllt, 82 nicht erfüllt …“).

Ab **Linux-Agent 0.11.25** (Agent-Update über die Host-Seite bzw. automatisch).

## Ergebnis lesen

- **Erfüllungsgrad** = erfüllt / (erfüllt + nicht erfüllt). Nicht anwendbare Regeln zählen nicht, ebenso Regeln mit
  Ausnahme. Frisch installierte Systeme liegen oft bei 50–70 % – CIS verlangt deutlich mehr als die
  Standardinstallation (eigene Partitionen für `/tmp`, `/var/log` …, AIDE, auditd, strengere Passwort- und
  SSH-Regeln).
- **Von Hand prüfen:** Regeln, die OpenSCAP nicht automatisch prüfen kann (`notchecked`) oder deren Prüfung mit einem
  Fehler endete – getrennt aufgelistet.
- **Regel öffnen:** Was geprüft wird, warum, und ein **Behebungs-Skript** aus ComplianceAsCode. syschecker führt es
  **nicht** aus: Manche Härtungen (Mount-Optionen, Dienste abschalten, Firewall) können Anwendungen stören – erst auf
  einer Testmaschine ausprobieren, dann ins Profil/die Vorlage übernehmen.
- **Verlauf** je Maschine und **Häufigste Abweichungen** über die Flotte (lohnt sich meist in Profil oder VM-Vorlage).

## Ausnahmen

Passt eine Regel bewusst nicht (z. B. „AIDE setzen wir nicht ein, wir haben Wazuh“), Regel öffnen → **Ausnahme
eintragen** mit Begründung – für diese Maschine (Operator) oder für **alle Maschinen** (Admin). Ausnahmen zählen
nicht in den Erfüllungsgrad, stehen mit Begründung im CSV-Bericht und im Audit-Log.

## Meldungen

**„CIS-Abgleich: Regel nicht mehr erfüllt“** (unter *Benachrichtigungen* wählbar): Regeln, die beim letzten Abgleich
erfüllt waren und jetzt nicht mehr – z. B. nach einer Konfigurationsänderung. Ausnahmen lösen nichts aus.

## Bericht

*Bericht als CSV* (Flotte) bzw. *Als CSV (Excel)* (eine Maschine): je Regel Host, System, Profil, Inhaltsversion,
Prüfzeitpunkt, CIS-Nummer, Regel, Kennung, Schwere, Ergebnis und Begründung einer Ausnahme.

## API

| Methode | Pfad | Rolle | Zweck |
|---|---|---|---|
| GET | `/api/v1/cis` | viewer | Flotte: Erfüllungsgrad je Host, Gründe, häufigste Abweichungen, Inhalt, Einstellungen |
| GET | `/api/v1/hosts/{id}/cis` | viewer | Ergebnis mit allen Regeln, Ausnahmen, Verlauf, Ziel-Profil bzw. Grund |
| POST | `/api/v1/hosts/{id}/cis/scan` | operator | Abgleich starten (409 mit Grund, wenn nicht möglich) |
| POST | `/api/v1/cis/scan-all` | operator | alle erreichbaren, unterstützten Linux-Hosts prüfen |
| GET | `/api/v1/cis/rules/{produkt}/{regel}` | viewer | Regel im Detail (Beschreibung, Begründung, Behebungs-Skript) |
| PUT / DELETE | `/api/v1/hosts/{id}/cis/exceptions/{regel}` | operator | Ausnahme je Host (`{"reason": "…"}`) |
| GET / PUT / DELETE | `/api/v1/cis/exceptions[/{regel}]` | viewer / admin | Ausnahmen für alle Hosts |
| GET | `/api/v1/hosts/{id}/cis.csv`, `/api/v1/cis.csv` | viewer | CSV-Bericht |
| GET / PUT | `/api/v1/settings/cis` | viewer / admin | Level, Workstation für Clients, Zeitplan, Version und Adresse des Inhalts |
| POST | `/api/v1/cis/content/download` | admin | Inhalt im Hintergrund laden (SHA-512) |
| POST | `/api/v1/cis/content/upload` | admin | Archiv oder Datastream hochladen (Feld `file`) |
| DELETE | `/api/v1/cis/content/{produkt}` | admin | Inhalt eines Systems entfernen |
| GET | `/api/v1/agent/cis/content/{produkt}` | Agent | Datastream (gzip) |
| POST | `/api/v1/agent/cis` | Agent | Ergebnis melden |

## Fragen

- **Wird etwas am System verändert?** Nein – außer der Installation von `openscap-scanner`, falls er fehlt. Wer auch
  das nicht möchte, installiert ihn vorher selbst oder lässt `cis_scan` in `allowed_jobs` der `agent.conf` weg.
- **`NOPASSWD` bei einem [Dienstzugang](dienstzugang.md)?** CIS verlangt für sudo immer ein Passwort. Die Regel eines
  Dienstzugangs erlaubt nur einen Befehl, zählt hier aber trotzdem als Abweichung. Bei Bedarf eine Ausnahme mit
  Begründung eintragen.
- **Last?** Ein Abgleich läuft einige Minuten mit niedrigster CPU- und I/O-Priorität. Regeln, die das ganze
  Dateisystem durchsuchen (z. B. Dateien ohne Besitzer), dauern auf großen Datenträgern länger; nach 90 Minuten bricht
  der Agent ab.
- **Warum ein anderes Ergebnis als ein anderes CIS-Werkzeug?** Jedes Werkzeug setzt die Benchmarks etwas anders um
  (Version des Benchmarks, Auslegung einzelner Regeln). Inhalts- und Profilversion stehen im Bericht.
