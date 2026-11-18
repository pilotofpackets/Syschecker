# PostgreSQL und Standby-Server

Standardmäßig speichert syschecker alles in einer SQLite-Datei (`/data/syschecker.db`). Das reicht für einige hundert
bis wenige tausend Maschinen – aber alles hängt an **einem** Server. Mit **PostgreSQL** als Datenbank kann ein
**zweiter syschecker-Server als Standby** mitlaufen und übernimmt, wenn der erste ausfällt.

English version: [en/standby.md](en/standby.md)

| | SQLite (Standard) | PostgreSQL |
|---|---|---|
| Einrichtung | nichts zu tun | Datenbank-Server, `SYSCHECKER_DATABASE_URL` |
| syschecker-Server | einer | mehrere an derselben Datenbank – als Standby oder alle gleichzeitig hinter einem Load Balancer |
| Ausfall des syschecker-Servers | Ausfall, bis er wieder läuft bzw. aus dem Backup neu aufgesetzt ist | der Standby übernimmt nach etwa 30 s |
| Ausfall der Datenbank | – | mit einer Standby-Datenbank (Streaming-Replikation): umschalten, siehe [Teil 5](#5-ausfall-der-datenbank) |
| Backups | wie bisher | wie bisher (gleiches Format), zusätzlich gerne `pg_dump`/pgBackRest |

## 1. Wie es funktioniert

```
                 Admins, Agents, Installer
                            │
                  DNS-Name / virtuelle IP  (keepalived, Load Balancer)
                 ┌──────────┴──────────┐
         syschecker A (aktiv)    syschecker B (Standby)
         web, ingest, worker     web, ingest, worker
                 └──────────┬──────────┘
                    PostgreSQL (primär) ──Streaming-Replikation──▶ PostgreSQL (Standby, optional)
```

- **Alle Daten liegen in PostgreSQL** – Hosts, Jobs, Einstellungen, Sitzungs-Schlüssel, Tokens, Sicherungspläne und
  auch die Zustände „läuft gerade“ (Sicherungsplan, Wiederherstellung, Snapshot vor einem Update, reservierte VMIDs).
  Beide Server sehen dasselbe; Anmeldungen und Tokens gelten auf beiden.
- **Nur ein Server führt die Hintergrund-Dienste aus** (Zeitpläne, VM-Sicherungen, Wiederherstellungstests,
  Benachrichtigungen, Bereitschaft, Ping, Log-Weiterleitung, Proxmox-Abgleich). Das entscheidet die Datenbank über eine
  Sperre (`pg_try_advisory_lock`): Wer sie hält, ist **aktiv**. Fällt der aktive Server aus oder verliert er die
  Verbindung, gibt PostgreSQL die Sperre nach etwa 30 Sekunden frei, und der Standby übernimmt. Es gibt also nie zwei
  gleichzeitig laufende Zeitpläne – auch nicht, wenn beide Server noch leben, sich aber nicht sehen.
- **Weboberfläche, API und Agents** beantworten beide Server. Damit Admins und Agents immer einen erreichen, zeigt ein
  gemeinsamer Name auf beide: eine **virtuelle IP** mit keepalived (empfohlen, Beispiel unten) oder ein
  [Load Balancer](#mehrere-server-gleichzeitig-hinter-einem-load-balancer), der die Anfragen auf alle verteilt.
- Schreibende Transaktionen laufen nacheinander (wie bei SQLite), über eine zweite Sperre in der Datenbank.

Welcher Server gerade aktiv ist: **Über syschecker → Server und Datenbank**, per API `GET /api/v1/system/nodes`
oder auf dem Server `docker compose exec web syschecker-server standby-status`.

## 2. PostgreSQL einrichten

### Variante A: PostgreSQL im selben Docker-Compose (ein Server, zum Einstieg)

```bash
cd syschecker/deploy
echo "POSTGRES_PASSWORD=$(openssl rand -hex 24)" >> .env
docker compose -f docker-compose.yml -f docker-compose.postgres.yml up -d
```

[`deploy/docker-compose.postgres.yml`](../deploy/docker-compose.postgres.yml) startet PostgreSQL 16 im internen Netz
(kein Port nach außen) und setzt `SYSCHECKER_DATABASE_URL` für `web`, `ingest` und `worker`. Das ist noch kein
Standby – aber der Schritt dorthin, und größere Installationen profitieren schon davon.

### Variante B: eigener PostgreSQL-Server (für Standby)

Auf dem Datenbank-Server (PostgreSQL 14 oder neuer):

```sql
CREATE USER syschecker WITH PASSWORD '…';
CREATE DATABASE syschecker OWNER syschecker;
-- optional, damit „Über syschecker“ die Replikation anzeigen kann:
GRANT pg_monitor TO syschecker;
```

In `deploy/.env` beider syschecker-Server:

```bash
SYSCHECKER_DATABASE_URL=postgresql://syschecker:PASSWORT@db1.example.lan:5432/syschecker?sslmode=verify-full&sslrootcert=/tls/ca.crt
```

- Das Passwort darf keine Zeichen enthalten, die in einer URL etwas bedeuten (`@ : / ? # &`) – am einfachsten
  `openssl rand -hex 24`.
- Über das Netz **immer mit TLS** (`sslmode=verify-full`); die CA liegt wie die übrigen Zertifikate in
  `deploy/tls/` (im Container `/tls`).
- syschecker legt Tabellen selbst an und bringt sie bei Updates auf Stand. Superuser-Rechte braucht es nicht.

## 3. Umzug von SQLite nach PostgreSQL

Die bestehenden Daten kommen mit einem Befehl in die neue Datenbank (Hosts, Verlauf, Tokens, Einstellungen –
alles):

```bash
cd syschecker/deploy
docker compose exec worker syschecker-server backup-now        # zur Sicherheit vorher ein Backup (oder in der Oberfläche)
docker compose stop web ingest worker
# SYSCHECKER_DATABASE_URL in .env eintragen, dann:
docker compose run --rm worker syschecker-server migrate-db    # liest /data/syschecker.db, schreibt nach SYSCHECKER_DATABASE_URL
docker compose up -d
```

Mit Variante A zuerst die Datenbank starten (`docker compose -f docker-compose.yml -f docker-compose.postgres.yml
up -d postgres`) und `migrate-db` mit beiden `-f` aufrufen.

- `migrate-db` schreibt nur in eine **leere** Datenbank; `--force` ersetzt vorhandene Daten. `--from datei.db`
  nimmt eine andere SQLite-Datei (z. B. aus einem Backup), `--to postgresql://…` eine andere Ziel-Datenbank.
- Die SQLite-Datei bleibt unverändert liegen – zurück geht es jederzeit, indem `SYSCHECKER_DATABASE_URL` wieder
  entfernt wird (Änderungen seit dem Umzug fehlen dann; dafür Backup + `restore`, siehe unten).
- Zeilen mit ungültigen Verweisen (sehr alte Datenbanken) überspringt der Befehl und sagt, wie viele.

**Backups** funktionieren mit PostgreSQL genauso (*Verwaltung → Backup*, Zeitplan, zweiter Ort). Das Archiv enthält
weiterhin eine SQLite-Datei mit dem Stand der Datenbank – es lässt sich auf **beiden** wiederherstellen:
`syschecker-server restore <backup> --force` schreibt bei gesetzter `SYSCHECKER_DATABASE_URL` nach PostgreSQL, sonst
in die SQLite-Datei. Für sehr große Installationen zusätzlich die Werkzeuge von PostgreSQL nutzen (`pg_dump`,
pgBackRest, Snapshots des Datenbank-Servers).

## 4. Zweiten syschecker-Server als Standby einrichten

Voraussetzung: PostgreSQL nach Variante B, beide syschecker-Server erreichen die Datenbank.

1. **Zweiten Server aufsetzen** wie den ersten ([INSTALL.md](../INSTALL.md), Teil B) – mit **derselben**
   `deploy/.env` (vor allem `SYSCHECKER_DATABASE_URL`, `SYSCHECKER_PUBLIC_URL`, `SYSCHECKER_DOMAIN`,
   `SYSCHECKER_ADMIN_NETS`). Dazu je Server `SYSCHECKER_NODE_NAME=syschecker-a` bzw. `-b` – sonst erscheint der
   Hostname, in Docker also die Container-ID.
2. **Dieselben Dateien** auf beide Server kopieren:
   - `deploy/tls/` (Zertifikat und Schlüssel für den gemeinsamen Namen, CA),
   - den Signaturschlüssel der Agent-Updates aus dem Volume (`/data/agent-signing.key`; Offline-Schlüssel braucht nur
     die öffentliche Datei),
   - bei PXE die Boot-Dateien unter `/data/boot` (oder dort neu herunterladen).
   ```bash
   # auf Server A
   docker compose cp worker:/data/agent-signing.key ./agent-signing.key
   scp -r ./agent-signing.key deploy/tls serverb:syschecker/deploy/
   # auf Server B
   docker compose cp ./agent-signing.key worker:/data/agent-signing.key
   ```
3. **Gemeinsamer Name:** `SYSCHECKER_DOMAIN` bzw. `SYSCHECKER_PUBLIC_URL` zeigt auf eine **virtuelle IP**, die
   keepalived dem Server gibt, der gesund ist. Beispiel `/etc/keepalived/keepalived.conf` (auf B mit
   `state BACKUP` und `priority 100`):
   ```
   vrrp_script syschecker {
       script "/usr/bin/curl -fsk https://127.0.0.1/healthz"
       interval 5
       fall 3
       rise 2
   }
   vrrp_instance SYSCHECKER {
       state MASTER
       interface eth0
       virtual_router_id 53
       priority 150
       advert_int 1
       virtual_ipaddress { 10.10.0.50/24 }
       track_script { syschecker }
   }
   ```
   `/healthz` antwortet nur, wenn syschecker läuft **und** die Datenbank erreicht. Agents und Admins sprechen immer
   mit der virtuellen IP; welcher der beiden die Hintergrund-Dienste ausführt, ist davon unabhängig.
4. Starten (`docker compose up -d`) und prüfen: *Über syschecker → Server und Datenbank* zeigt beide Server, einen
   davon **aktiv**, den anderen **bereit**.

### Ausfall testen

1. Auf dem aktiven Server `docker compose stop` (oder den Server ausschalten).
2. Nach spätestens etwa 30 Sekunden zeigt der andere Server sich als **aktiv**; keepalived schiebt die virtuelle IP
   hinüber, die Oberfläche ist nach einem Neuladen wieder da, Agents melden sich beim nächsten Lebenszeichen.
3. Den ersten Server wieder starten: Er bleibt **bereit** (der aktive gibt nicht von selbst ab). Wer zurück will,
   startet die Container des gerade aktiven Servers neu.

**Was bei einem Ausfall verloren geht:** Aufgaben, die gerade auf dem ausgefallenen Server liefen (z. B. eine
VM-Sicherung oder ein Snapshot), brechen ab. Unter **Jobs** erscheinen sie als abgebrochen; ihre Sperren werden nach
spätestens 30 Minuten frei, danach startet der Plan beim nächsten Termin wieder. Ein Update-Job an einen Agent
läuft auf dem Host weiter und wird an den anderen Server gemeldet.

### Mehrere Server gleichzeitig hinter einem Load Balancer

Statt der virtuellen IP kann ein Load Balancer (HAProxy, nginx, eine Appliance oder der Load Balancer eines
Rechenzentrums) die Anfragen auf **alle** syschecker-Server verteilen: Oberfläche, API, App und Agents beantwortet
dann jeder Server. Die Hintergrund-Dienste laufen weiterhin nur auf dem aktiven Server (siehe oben). Das bringt mehr
Leistung für viele gleichzeitige Admins und Agents und übersteht den Ausfall eines Servers ohne Umschalten.

1. **Server einrichten** wie oben in Schritt 1 und 2 (dieselbe `deploy/.env`, dieselben Dateien), beliebig viele.
2. **Gemeinsamer Name:** `SYSCHECKER_DOMAIN` und `SYSCHECKER_PUBLIC_URL` zeigen auf den Load Balancer.
3. **Echte Absender-Adresse durchreichen.** Caddy lässt Oberfläche und API nur aus `SYSCHECKER_ADMIN_NETS` zu, und
   syschecker sperrt Adressen nach Fehlversuchen. Sieht der Server nur die Adresse des Load Balancers, greift beides
   nicht mehr (der Load Balancer steht meist in einem privaten Netz – dann käme jeder durch). Zwei Wege:
   - **Load Balancer auf HTTP-Ebene** (HAProxy `mode http`, nginx `proxy_pass`): Er setzt `X-Forwarded-For`. Auf
     **allen** syschecker-Servern in `deploy/.env` seine Adressen eintragen, mit Leerzeichen getrennt:
     `SYSCHECKER_LB_NETS=10.10.0.5 10.10.0.6`. Nur von diesen Adressen glauben Caddy und syschecker dem Kopf; von
     allen anderen zählt weiter der Absender der Verbindung.
   - **Load Balancer auf TCP-Ebene, der die Absender-Adresse behält** (Linux IPVS/LVS im Modus DR oder NAT, z. B.
     keepalived `virtual_server`): nichts weiter einzustellen, `SYSCHECKER_LB_NETS` leer lassen.

   **Nicht geeignet** ist ein TCP-Load-Balancer, der die Verbindung selbst neu aufbaut (HAProxy `mode tcp`, nginx
   `stream`) – alle Anfragen kämen von seiner Adresse.
4. **Gesundheitsprüfung:** `GET /healthz` – antwortet nur mit 200, wenn syschecker läuft **und** die Datenbank
   erreicht. Prüfen über HTTPS mit dem gemeinsamen Namen (SNI), denn Caddy liefert das Zertifikat nur für diesen Namen.
5. **Lange Verbindungen erlauben:** Der Live-Stream der App (`/api/v1/app/stream`) bleibt offen, große Downloads
   (Installer-ISO beim PXE) dauern. Zeitlimits des Load Balancers mindestens 30 Minuten, Antworten nicht puffern.

„Sticky Sessions“ sind **nicht** nötig: Die Anmeldung steckt in einem signierten Cookie, dessen Schlüssel in der
Datenbank liegt; Zustände wie „Sicherung läuft gerade“ und alle Sperren liegen ebenfalls in der Datenbank, der
Live-Stream liest neue Ereignisse aus ihr. Jede Anfrage kann also an einen anderen Server gehen.

Beispiel HAProxy (`/etc/haproxy/haproxy.cfg`, Auszug). Der Load Balancer nimmt TLS mit demselben Zertifikat an
(`deploy/tls/server.crt` und `server.key` zusammen in einer Datei) und spricht mit den Servern wieder über TLS, geprüft
gegen eure CA:

```
frontend syschecker
    bind :443 ssl crt /etc/haproxy/syschecker.pem
    mode http
    option forwardfor
    timeout client 1h
    default_backend syschecker

backend syschecker
    mode http
    balance roundrobin
    timeout server 1h
    option httpchk
    http-check send meth GET uri /healthz hdr Host syschecker.firma.lan
    default-server check ssl verify required ca-file /etc/haproxy/syschecker-ca.crt sni str(syschecker.firma.lan) check-sni syschecker.firma.lan
    server a 10.10.0.11:443
    server b 10.10.0.12:443
```

Auf den syschecker-Servern dazu `SYSCHECKER_LB_NETS=<Adresse des HAProxy>`. Port 8000 (nur PXE und Installer) kann
direkt auf einen der Server zeigen oder ebenfalls über den Load Balancer laufen.

## 5. Ausfall der Datenbank

Für eine wirklich ausfallsichere Einrichtung braucht auch PostgreSQL einen Standby (Streaming-Replikation).
Die Kurzfassung – Einzelheiten in der PostgreSQL-Dokumentation („High Availability, Load Balancing, and
Replication“):

```bash
# auf dem primären Datenbank-Server (postgresql.conf): wal_level = replica, max_wal_senders = 5
# pg_hba.conf:  hostssl replication replicator 10.10.0.0/24 scram-sha-256
psql -c "CREATE ROLE replicator WITH REPLICATION LOGIN PASSWORD '…'"

# auf dem Standby-Datenbank-Server (leeres Datenverzeichnis):
pg_basebackup -h db1.example.lan -U replicator -D /var/lib/postgresql/16/main -R -X stream -P
systemctl start postgresql
```

syschecker spricht mit beiden Datenbank-Servern über eine Adresse mit **mehreren Hosts** – es verbindet sich
automatisch mit dem, der schreiben darf:

```bash
SYSCHECKER_DATABASE_URL=postgresql://syschecker:PASSWORT@db1.example.lan:5432,db2.example.lan:5432/syschecker?target_session_attrs=read-write&sslmode=verify-full&sslrootcert=/tls/ca.crt
```

Fällt der primäre Datenbank-Server aus, den Standby **befördern** (`pg_ctl promote` bzw. `SELECT pg_promote();`) –
syschecker verbindet sich danach von selbst neu (Anfragen in den Sekunden dazwischen schlagen fehl). Automatisch
umschalten können Werkzeuge wie Patroni oder ein verwalteter PostgreSQL-Dienst; syschecker braucht dafür nichts
Besonderes. **Nie** beide Datenbanken gleichzeitig schreibbar machen (Split-Brain): den alten primären Server erst
wieder als Standby einbinden (`pg_rewind` oder neu mit `pg_basebackup`).

*Über syschecker → Server und Datenbank* zeigt unter **Replikation** die verbundenen Standby-Datenbanken mit
Verzögerung (braucht `pg_monitor`, siehe oben).

## 6. Hinweise

- **Versionen:** Beide syschecker-Server immer auf derselben Version betreiben. Der Updater
  ([releases.md](releases.md)) aktualisiert jeden Server einzeln – erst den Standby, dann den aktiven.
- **Backups** legt der aktive Server an, in seinem Volume. Den **zweiten Ort** (*Verwaltung → Backup*) einrichten,
  damit die Backups nicht mit dem Server verloren gehen.
- **Zeit:** Beide Server und die Datenbank brauchen eine richtige Uhr (NTP), sonst gelten Sperren zu früh oder zu spät
  als abgelaufen.
- **Sicherheit:** Die Datenbank enthält alle Zugangsdaten (Proxmox-Tokens, Sicherungsziele, Mail) – Zugriff nur von
  den syschecker-Servern (`pg_hba.conf`), Verbindung mit TLS, Datenbank-Backups verschlüsselt ablegen
  ([sicherheit.md](sicherheit.md)).
- **Monitoring** ([monitoring.md](monitoring.md)): `syschecker_server_node_active` (genau einer sollte 1 sein),
  `syschecker_server_node_up` je Server und `syschecker_db_size_bytes`. Beispiel-Alarm:
  `sum(syschecker_server_node_active) != 1` für 2 Minuten. Einen ausgefallenen Server zeigt
  *Über syschecker* als „nicht erreichbar“; `GET /api/v1/system/nodes` liefert dasselbe für eigene Prüfungen.
