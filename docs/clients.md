# Clients (Arbeitsplätze, Laptops)

syschecker unterscheidet **Server** und **Clients**. Server sollen immer laufen – fällt einer aus, gibt es sofort eine Meldung. Clients sind Arbeitsplätze und Laptops, die abends aus sind, im Homeoffice per VPN hängen oder wochenlang im Schrank liegen. Für sie gelten eigene Regeln, und sie haben eine eigene Seite (*Hosts → Clients*) und eigene Kacheln auf der Übersicht. In Zahlen, Meldungen und der Server-Übersicht tauchen sie nicht auf.

Mit Proxmox haben Clients nichts zu tun: kein Sicherheitsnetz-Snapshot, keine VM-Ansicht.

## Rolle: Server oder Client

Jeder Host hat eine Rolle. Automatisch bestimmt wird sie in dieser Reihenfolge:

1. Windows-Server-Edition → **Server**
2. über das **Client-Token** registriert (GPO-Skript, SSH-Push) → **Client**
3. einer Proxmox-VM zugeordnet → **Server**
4. Windows 10/11 → **Client**
5. eine Adresse liegt in einem der **Client-Netze** → **Client**
6. sonst → **Server**

Von Hand ändern: Host-Seite → *Rolle* (Server, Client oder wieder „automatisch“), per API `POST /api/v1/hosts/{id}/role` mit `{"role": "client"}`. Eine von Hand gesetzte Rolle bleibt, bis du sie auf „automatisch“ zurückstellst.

Die **Client-Netze** stehen unten auf der Seite *Clients* (Admins), z. B. `10.20.0.0/16` – je Zeile ein Netz. Nach dem Speichern werden alle Rollen neu bestimmt.

## Regeln für Clients

| | Server | Client |
|---|---|---|
| Offline | Meldung nach `SYSCHECKER_OFFLINE_AFTER` | keine Meldung – Status „nicht verbunden“ ist normal |
| Ping | ja | nein (wechselnde Adressen per DHCP, Laptops unterwegs) |
| lange nicht gemeldet | – | **verwaist** nach 30 Tagen (einstellbar): eine Meldung „Client hat sich lange nicht gemeldet“, wieder scharf, sobald er sich meldet |
| Jobs | warten auf das Wartungsfenster | gehen raus, **sobald sich der Client meldet**; nach 14 Tagen ohne Abholung verfallen sie (Status „abgebrochen“, Grund im Job) |
| Neustart | wie geplant | mindestens **10 Minuten Vorwarnung** (einstellbar). Windows zeigt die Meldung als Hinweisfenster, Linux schickt sie an angemeldete Terminals |
| Updates nach Plan | Zeitplan, ggf. mit Snapshot | derselbe Zeitplan – der Job wartet, bis der Client online ist |
| Agent-Updates | per Knopf, Zeitplan oder Welle | **automatisch** (abschaltbar), sobald eine neue signierte Version da ist |

Die Agents melden sich nach dem Aufwachen aus dem Ruhezustand und nach dem Verbinden mit dem Netz bzw. VPN sofort (Linux-Agent ab 0.10.0, Windows-Agent ab 0.11.0-win).

**Unterwegs:** Der Agent braucht den syschecker-Server. Laptops außerhalb des Büros melden sich, sobald das VPN steht. Ohne VPN sammeln sie nichts an; beim nächsten Kontakt kommt der aktuelle Stand.

## API

| Aufruf | Zweck |
|---|---|
| `GET /api/v1/clients?filter=…` | Clients mit Status (`online`/`away`), zuletzt gesehen, verwaist; Filter `connected`, `away`, `orphaned`, `security`, `vulns`, `reboot`, `windows`, `linux` |
| `GET /api/v1/clients/stats` | Kennzahlen wie die Kacheln |
| `GET`/`PUT /api/v1/settings/clients` | Client-Netze, verwaist nach, Jobs verfallen nach, Neustart-Vorwarnung, automatische Agent-Updates, automatische Freigabe |
| `POST /api/v1/hosts/{id}/role` | Rolle setzen (`server`, `client`, `auto`) |
