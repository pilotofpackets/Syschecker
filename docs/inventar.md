# Inventar

*Maschinen → Inventar* ist eine Aufstellung aller Rechner mit Agent (Server und Clients, Linux, Windows, macOS) – zum
Nachschlagen, für die Hardware-Planung und als Export für Excel oder eine Inventarverwaltung (Snipe-IT, GLPI …).

## Was drinsteht

| Spalte | Quelle |
|---|---|
| Name, Rolle, Art (physisch, VM, Proxmox-VM, Mac) | Agent / Proxmox-Zuordnung |
| Hersteller, Modell, **Seriennummer** | Agent (Linux: SMBIOS `/sys/class/dmi/id`, Windows: `Win32_BIOS`, macOS: `system_profiler`) |
| CPU, Kerne, RAM, Speicher und Belegung | Agent |
| Betriebssystem, Version, **Support-Ende** | Agent, Support-Ende wie unter Grundschutz (eingebaut + endoflife.date) |
| IP, MAC, Domäne, angemeldeter Benutzer | Agent |
| Standort, Ansprechpartner, Team | von Hand (hier oder auf der Seite der Maschine unter *Verantwortlich*), Team auch über Gruppen und [Regeln](clients.md#standard-team-für-clients); ohne eigenen Ansprechpartner gilt der des Teams |
| **Inventarnummer, Händler, Anschaffung, Garantie bis** | von Hand oder per CSV-Import |
| Agent-Version, Status, erstmals/zuletzt gesehen, Grundschutz, Lücken, veraltete Programme | syschecker |

Oben stehen Kennzahlen: Anzahl je Art, **Garantie endet in ≤ 90 Tagen**, **Support-Ende in ≤ 180 Tagen**, Rechner
ohne Inventarnummer. Filter über der Tabelle: Rolle (Server/Clients), System (Linux/Windows/macOS) und Suche (Name,
Modell, Seriennummer, Standort …). Darüber zeigen zwei Karten die
Verteilung nach Betriebssystem und Gerät; ein Klick auf eine Zeile filtert die Liste. Virtuelle Maschinen zählen als
eine Zeile, weil ihr Modell nur die vorgetäuschte Hauptplatine ist.

Seriennummer und angemeldeter Benutzer kommen mit Linux-Agent 0.11.0, Windows-Agent 0.13.0-win und macOS-Agent
0.2.0-mac; ältere Agents zeigen sie nach dem Update.

## Pflegen

- **Je Zeile** über ✎ (rechts): Inventarnummer, Händler (wo gekauft; schon eingetragene werden vorgeschlagen),
  Anschaffung, Garantie bis, Standort, Team, Ansprechpartner (Operatoren mit Rechten auf den Host). Datum als
  `TT.MM.JJJJ` tippen oder über den Kalender wählen; `JJJJ-MM-TT` geht auch.
- **CSV-Import** (Admins, unten auf der Seite): Kopfzeile mit `Name` oder `Seriennummer` und beliebigen dieser Spalten:
  `Inventarnummer`, `Händler`, `Anschaffung`, `Garantie bis`, `Standort`, `Ansprechpartner`. Semikolon oder Komma. Leere Zellen
  ändern nichts. So lässt sich z. B. eine vorhandene Excel-Liste aus der Beschaffung über die Seriennummer zuordnen:

  ```
  Seriennummer;Inventarnummer;Händler;Anschaffung;Garantie bis;Standort
  PF3K9X2;INV-2024-017;Muster IT GmbH;01.03.2024;01.03.2027;Berlin, Raum 2.14
  ```

## Export

- **CSV (Excel):** Knopf „CSV (Excel)“ – Semikolon, UTF-8 mit BOM, öffnet direkt in Excel; enthält alle Spalten
  (auch IP, MAC, Domäne, Team, Agent, Grundschutz …). Datum als `TT.MM.JJJJ`. Gilt für
  den eingestellten Filter.
- **JSON / API:** `GET /api/v1/inventory?role=client&os=windows&q=…` (mit `summary` und `items`),
  `GET /api/v1/inventory?format=csv`.
- **Snipe-IT / GLPI:** die CSV-Datei der API (`/api/v1/inventory?format=csv`, Knopf im Fenster *CSV-Import*; Datum als
  `JJJJ-MM-TT`) im Import der Inventarverwaltung hochladen und die Spalten zuordnen
  (Name → Asset Name, Seriennummer → Serial, Modell → Model, Inventarnummer → Asset Tag, Händler → Supplier, Anschaffung → Purchase Date …).

## API

| Aufruf | Zweck |
|---|---|
| `GET /api/v1/inventory` | Aufstellung (Filter `role`, `os`, `q`; `format=csv`) |
| `PATCH /api/v1/hosts/{id}/asset` | `{"inventory_no": "INV-17", "supplier": "Muster IT GmbH", "purchase_date": "2024-03-01", "warranty_until": "2027-03-01", "location": "…", "contact": "…"}` |
| `POST /api/v1/inventory/import` | `{"csv": "Name;Inventarnummer\npc-0815;INV-17"}` – Ergebnis: aktualisiert, nicht gefunden, Fehler |
