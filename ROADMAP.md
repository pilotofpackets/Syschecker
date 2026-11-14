# Fahrplan

Was als Nächstes kommt – damit nichts verloren geht. Erledigtes steht in [CHANGELOG.md](CHANGELOG.md).

## Vereinbart, später
- **Abnahmetest auf dem Test-Proxmox ausführen** (`tools/abnahme.py`, [docs/abnahme.md](docs/abnahme.md)) und das
  Protokoll `abnahme-*.log` auswerten. Voraussetzung: Test-Installation auf 0.13.0, Agents auf 0.11.19.

## Geplant (in dieser Reihenfolge)
1. **Verläufe:** CPU, RAM, Platte und Antwortzeiten über Wochen als Diagramm je Host (Web, API, App).
2. **Bereitschaft:** kritische Meldungen bestätigen, eskalieren wenn niemand reagiert, Bereitschaftsplan je Team.
3. **Einstieg:** Einrichtungs-Assistent beim ersten Start (Proxmox, erstes Profil, erste Maschine); Doku auf Englisch.
4. **Vertrauen:** SBOM, signierte Releases, Unterlagen für einen externen Sicherheitstest.
5. **Datenbank und Ausfallsicherheit:** PostgreSQL statt SQLite, zweiter syschecker-Server als Standby.

## App
- Bauen, auf Geräten testen und über TestFlight verteilen (läuft).
