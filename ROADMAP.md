# Fahrplan

Was als Nächstes kommt – damit nichts verloren geht. Erledigtes steht in [CHANGELOG.md](CHANGELOG.md).

## Vereinbart, später
- **Abnahmetest auf dem Test-Proxmox ausführen** (`tools/abnahme.py`, [docs/abnahme.md](docs/abnahme.md)) und das
  Protokoll `abnahme-*.log` auswerten. Voraussetzung: Test-Installation auf dem aktuellen Stand, Agents auf 0.11.22.

## Geplant
- **Mehr Last verteilen:** mehrere `web`/`ingest` hinter einem Load Balancer gleichzeitig aktiv (heute: alle Server
  antworten, empfohlen ist eine virtuelle IP auf einem). Fortschrittsanzeigen, die noch im Speicher eines Prozesses
  liegen (z. B. „Jetzt sichern“ über die alte API), dafür in die Datenbank.

## Erledigt (0.14.0, siehe CHANGELOG)
Verläufe · Bereitschaft · Einrichtung Schritt für Schritt und englische Doku · SBOM, signierte Releases und
Unterlagen für einen Sicherheitstest · VM-Sicherung an jedes Ziel und einzelne VMs · alle Aktivitäten unter Jobs ·
PostgreSQL und Standby-Server · neues Design mit Hilfe auf jeder Seite · IPAM (NetBox, Intranet-API; IPv4 und
IPv6) · Suche in Paketquellen.

## App
- Bauen, auf Geräten testen und über TestFlight verteilen (läuft).
