# IPAM anbinden: NetBox oder die eigene Intranet-API

syschecker liest Netze und vergebene Adressen aus einem IPAM und nutzt sie an drei Stellen:

- **Netzwerk-Seite** (*Netzwerk & IP-Adressen*, `/network`): Zu jeder Adresse, die die Agents melden, steht der Name aus dem IPAM
  (Rückwärtsauflösung). Adressen in einem IPAM-Netz, die dort **fehlen** oder unter einem **anderen Namen** stehen,
  sind markiert. Der Reiter **IPAM** zeigt alle Netze mit VLAN, Gateway, Standort und Belegung.
- **Bauplan** (*Neuer Host*, *Bauplan bearbeiten*, App): Bei statischer IPv4 bzw. IPv6 wählst du **„Netz aus dem
  IPAM“** statt IP, Maske und Gateway einzutippen. syschecker trägt Maske, Gateway und VLAN ein; **„Nächste freie IP“** schlägt eine
  Adresse vor, die im IPAM *und* in syschecker frei ist. Serien überspringen Adressen, die im IPAM schon vergeben sind.
- **Vor dem Erstellen einer Proxmox-VM:** Steht die Adresse im IPAM schon unter einem anderen Namen, bricht die
  **Vorab-Prüfung** ab – es entsteht **keine VM**. Ist „im IPAM eintragen“ gewählt, trägt syschecker die Adresse mit
  Hostname, MAC und Bauplan dort ein.

**Gelöscht oder geändert wird im IPAM nie etwas.** syschecker liest und legt höchstens neue Adressen an.

**IPv4 und IPv6:** Beide Familien werden abgeglichen und im Bauplan getrennt angeboten – siehe [IPv6](#ipv6).

## Einrichten

*Verwaltung → Anbindungen → IPAM (NetBox, Intranet-API)* (`/settings/ipam`, nur Admins):

1. **IPAM abfragen** einschalten und das **System** wählen (NetBox oder Intranet-API).
2. **Adresse** eintragen, ohne `/api` – den Pfad ergänzt syschecker (z. B. `https://netbox.firma.lan`).
3. **Token** bzw. **API-Schlüssel** eintragen (siehe unten). Er bleibt in der Datenbank des Servers und wird nie
   wieder angezeigt (die API meldet nur `token_set`); ein leeres Feld lässt ihn unverändert, „gespeichertes löschen“
   entfernt ihn. Am besten ein eigenes Token nur für syschecker mit den unten genannten Rechten.
4. Optional den **Zertifikat-Fingerprint** (SHA-256 des Zertifikats, 64 Hex-Zeichen) eintragen, wenn das IPAM ein selbst
   signiertes Zertifikat hat, das der Server nicht kennt. Ohne Fingerprint gilt die normale Zertifikatsprüfung.
5. **„im IPAM eintragen“ bei neuen Bauplänen vorschlagen** – Voreinstellung für neue Baupläne (in jedem Bauplan änderbar).
6. **Abgleich alle … Minuten** (5–1440, Standard 15).
7. **„Speichern & testen“** – syschecker meldet sich am IPAM an, holt Netze und Adressen und zeigt, wie viele es sind.

### NetBox

- Token unter *Admin → API-Token* anlegen. **Lesen** reicht für Netzwerk-Seite und Bauplan; zum **Eintragen** braucht
  das Token zusätzlich das Recht `ipam.add_ipaddress`. Klassische Token (`Authorization: Token …`) und die neuen
  `nbt_…`-Token ab NetBox 4.5 (`Authorization: Bearer …`) gehen beide.
- Gelesen werden **Prefixe** (`/api/ipam/prefixes/`, IPv4 und IPv6, ohne Status *Container*) und **IP-Adressen**
  (`/api/ipam/ip-addresses/`). Name eines Netzes = Beschreibung des Prefix, VLAN und Standort (Scope/Site)
  kommen vom Prefix, *reserviert* = Status *Reserved*.
- **Gateway:** Custom Field `gateway` (oder `default_gateway`, `gw`) am Prefix – sonst eine Adresse im Prefix mit der
  Rolle VIP, Anycast, HSRP, VRRP, CARP oder GLBP bzw. dem Tag `gateway`.
- **Name einer Adresse:** DNS-Name, sonst das zugewiesene Gerät bzw. die VM.
- **Freie Adressen:** `/api/ipam/prefixes/{id}/available-ips/`.
- **Eintragen:** `POST /api/ipam/ip-addresses/` mit Adresse/Präfixlänge, Status *Active*, DNS-Name = Hostname,
  Beschreibung (Bauplan, MAC) und der VRF des Prefix.

### Intranet-API (TEMP-Intranet)

- Ein **Dienstkonto** anlegen (*Einstellungen → Benutzer*, Kontotyp *Dienstkonto*) und ihm einen **API-Schlüssel**
  geben (`tik_…`, steht nur einmal in der Antwort). Die Rolle des Kontos braucht das Recht **`network.view`**
  (Network Management ansehen); zum Eintragen **`network.edit`**. syschecker schickt ihn als `X-API-Key`.
- Gelesen werden `GET /api/v1/ip-networks` (ein Netz je VLAN: Subnetz, Maske, Gateway, VLAN, Gebäude und Bereich als
  Standort, *reserviert*) und `GET /api/v1/ip-entries` (Adresse, Gerätename, Beschreibung, MAC). Ein Gateway
  `0.0.0.0` bzw. `::` zählt als „kein Gateway“. IPv6-Netze siehe [IPv6](#ipv6).
- **Freie Adressen** rechnet syschecker selbst aus: alle Hosts des Netzes ohne die Einträge aus
  `GET /api/v1/ip-entries?filter[network]=…`, ohne Gateway und ohne die in syschecker belegten Adressen.
- **Eintragen:** `POST /api/v1/ip-entries` mit `ip_address`, `fk_ip_networks_id`, `device_name` = Hostname,
  `description` (Bauplan, höchstens 150 Zeichen) und `mac_address`. Die API prüft selbst, ob die Adresse ins Netz passt
  und nicht doppelt vergeben ist.

## Abgleich

Netze und Adressen werden alle *N* Minuten im Hintergrund geholt und als Stand gespeichert – die Seiten laden dadurch
ohne Wartezeit und funktionieren auch, wenn das IPAM kurz nicht erreichbar ist (der letzte Fehler steht dann auf der
Netzwerk-Seite). **„Jetzt abgleichen“** im Reiter IPAM holt sofort einen neuen Stand; das steht als Aufgabe
*„IPAM abgleichen“* unter **Jobs → Server-Aufgaben**.

**Frisch** gefragt wird das IPAM jedes Mal bei „Nächste freie IP“ und bei der Vorab-Prüfung vor dem Erstellen einer VM.
Abgeschaltet (*IPAM abfragen* aus) verschwindet der gespeicherte Stand, damit keine veralteten Namen angezeigt werden.

## Netzwerk-Seite

- **Spalte „Im IPAM“** in der Adressliste: Name aus dem IPAM; **„fehlt“**, wenn die Adresse in einem IPAM-Netz liegt,
  dort aber nicht eingetragen ist; ein Hinweis, wenn dort ein **anderer Name** steht.
- **Überschrift je Subnetz:** Name und VLAN des passenden IPAM-Netzes.
- **Reiter IPAM:** alle Netze mit Präfix, VLAN, Gateway, Standort, Anzahl eingetragener und gesehener Adressen,
  fehlenden Adressen und Belegung in Prozent. Die Zahl am Reiter ist die Anzahl der fehlenden Adressen.

## Bauplan

Bei **statischer IPv4** (Proxmox, PXE, USB/ISO) – für statische IPv6 gibt es dieselbe Auswahl darunter, siehe
[IPv6](#ipv6):

1. **Netz aus dem IPAM** wählen – Maske, Gateway und (wenn das Netz eines hat) VLAN werden eingetragen; die Anbindung
   wechselt dann auf „VLAN (getaggt)“ (zurückstellen, wenn die Bridge das VLAN schon ungetaggt liefert).
2. **Nächste freie IP** – frisch aus dem IPAM, ohne Adressen, die in syschecker schon Hosts oder Baupläne haben. Bei
   einer **Serie** füllt der Knopf auch das Ende des IP-Bereichs (so viele freie Adressen wie Hosts).
3. **Beim Erstellen der VM im IPAM eintragen** – an oder aus.

Der Bauplan merkt sich das Netz (`network.ipam`: `network_id`, `label`, `register`). Beim Bearbeiten im Web und in der
App bleibt die Auswahl erhalten. Mit DHCP gibt es keinen IPAM-Bezug.

Im **Bauplan** (*Baupläne → Plan*) steht in der Netzwerk-Tabelle, ob die Adresse im IPAM **eingetragen** ist, an wen
sie **vergeben** ist oder ob sie **fehlt**. **„Im IPAM eintragen“** holt das Eintragen nachträglich nach (Operator,
mit Rückfrage) – auch für Baupläne ohne Proxmox.

## IPv6

IPv6-Netze aus dem IPAM verhalten sich wie IPv4-Netze, mit diesen Unterschieden:

- **Bauplan:** Unter *IPv6 → aktiv – statisch* steht eine eigene Auswahl **„IPv6-Netz aus dem IPAM“** (nur
  IPv6-Netze; die IPv4-Auswahl zeigt nur IPv4-Netze). Sie trägt Gateway und VLAN ein; **„Nächste freie IPv6“** setzt
  die Adresse mit Präfix (z. B. `2001:db8:10::2/64`). Der Bauplan merkt sich das Netz als `network.ipam6`
  (`network_id`, `label`, `register`) – getrennt von `network.ipam` für IPv4. „Im IPAM eintragen“ und die
  Vorab-Prüfung gelten für beide Adressen; beide werden erst geprüft und dann eingetragen, damit kein halber Stand
  entsteht.
- **Freie Adressen:** NetBox liefert sie selbst (`available-ips`). Bei der Intranet-API zählt syschecker von vorn
  hoch (`…::1`, `…::2` …) und überspringt vergebene Adressen, das Gateway und die in syschecker belegten.
- **Schreibweise egal:** `2001:DB8:0::5` und `2001:db8::5` sind dieselbe Adresse – syschecker vergleicht immer in
  der kurzen Schreibweise.
- **Netzwerk-Seite:** Name aus dem IPAM und „anderer Name“ wie bei IPv4. **„fehlt im IPAM“ gibt es für IPv6 nicht** –
  automatische Adressen (SLAAC, Privacy Extensions) wechseln und gehören nicht ins IPAM; Link-local (`fe80::`) wird
  übergangen. Die Belegung in Prozent entfällt bei großen Netzen wie `/64`; angezeigt wird die Anzahl der Adressen.
- **Serien** vergeben nur IPv4-Bereiche.

**Intranet-API und IPv6:** syschecker liest IPv6-Netze aus demselben `GET /api/v1/ip-networks`, sobald die API sie
liefert – ohne Änderung an syschecker. Erwartet wird je Netz:

| Feld | IPv4 (heute) | IPv6 |
|---|---|---|
| `subnet_ip` | `10.0.10.0` | `2001:db8:10::` |
| `subnet_mask` | `24` oder `255.255.255.0` | Präfixlänge, z. B. `64` |
| `gateway_address` | `10.0.10.1` oder `0.0.0.0` (keins) | `2001:db8:10::1`, `fe80::1` oder `::` (keins) |
| `ip_address` in `ip-entries` | `10.0.10.20` | `2001:db8:10::20` (beliebige Schreibweise) |

`POST /api/v1/ip-entries` schickt die IPv6-Adresse in kurzer Schreibweise (`2001:db8:10::30`); die API sollte wie bei
IPv4 prüfen, ob sie ins Netz passt.

## Vor dem Erstellen einer Proxmox-VM

Nach der Wahl der MAC und vor dem Belegen der VMID fragt syschecker das IPAM nach der Adresse (bei statischer IPv4
und IPv6 nach beiden):

| Im IPAM | „eintragen“ an | „eintragen“ aus |
|---|---|---|
| nicht vorhanden | wird mit Hostname, MAC, Bauplan eingetragen | Hinweis im Protokoll, VM wird gebaut |
| unter demselben Namen | „steht im IPAM schon als …“, VM wird gebaut | VM wird gebaut |
| unter **anderem Namen** | **Abbruch: keine VM** | **Abbruch: keine VM** |
| IPAM nicht erreichbar | Hinweis im Protokoll, VM wird gebaut | Hinweis im Protokoll, VM wird gebaut |

Das Eintragen steht als Aufgabe *„IPAM: Adresse eintragen“* unter **Jobs → Server-Aufgaben** (mit Link zum Bauplan),
der Abbruch im Protokoll des Bauplans („Vorab-Prüfung fehlgeschlagen – es wurde keine VM angelegt“). Danach gleicht
syschecker den Stand neu ab.

## Rechte

| Was | Rolle |
|---|---|
| Einstellungen ansehen und ändern, testen | Admin |
| Netzwerk-Seite mit IPAM-Namen, `GET /api/v1/ipam`, `…/lookup` | Betrachter |
| Nächste freie IP, Abgleich starten, Adresse eines Bauplans eintragen | Operator |

## API

Alle Endpunkte unter `/api/v1` (Details in [api.md](api.md)):

| Methode und Pfad | Rolle | Wirkung |
|---|---|---|
| `GET /ipam` | Betrachter | letzter Stand: `configured`, `provider`, `fetched_at`, `error`, `networks` (mit `family` 4/6 und Adressen) |
| `GET /ipam/lookup?ip=10.0.20.7` | Betrachter | Rückwärtsauflösung: Name, Beschreibung und Netz zu einer IPv4- oder IPv6-Adresse (`found: false`, wenn sie fehlt) |
| `GET /ipam/networks/{id}/free?count=1` | Operator | nächste freie Adressen (frisch), dazu `family`, `prefixlen`, `gateway`, `vlan` – `502` bei IPAM-Fehler |
| `POST /ipam/sync` | Operator | jetzt abgleichen (Aufgabe unter Jobs) |
| `POST /plans/{id}/ipam` | Operator | Adresse eines Bauplans eintragen – `409` bei anderem Namen, `404` ohne Bauplan |
| `GET /settings/ipam` | Admin | Einstellungen (Token nur als `token_set`) |
| `PUT /settings/ipam` | Admin | Einstellungen ändern (Teiländerung; `token` leer = unverändert, `token_clear` löscht) |
| `POST /settings/ipam/test` | Admin | Verbindung testen und abgleichen |

Bauplan mit Netz aus dem IPAM über die API:

```json
{"hostname": "web07", "method": "proxmox",
 "network": {"vlan": 20,
             "ipv4": {"mode": "static", "address": "10.0.20.7/24", "gateway": "10.0.20.1"},
             "ipam": {"network_id": "12", "label": "Server · 10.0.20.0/24 · VLAN 20", "register": true}}}
```

Mit IPv6 aus dem IPAM zusätzlich:

```json
"ipv6": {"mode": "static", "address": "2001:db8:20::7/64", "gateway": "2001:db8:20::1"},
"ipam6": {"network_id": "13", "register": true}
```

## Netzwerkzugriff

Der syschecker-Server (Container `worker` für den Abgleich, `web` für „Nächste freie IP“ und das Testen) braucht
**ausgehend HTTPS zum IPAM** (Port der Adresse, meist 443). Die Agents brauchen nichts – siehe
[netzwerk.md](netzwerk.md).

## Fehlerbilder

| Meldung | Ursache |
|---|---|
| `401`/`403` beim Testen | Token falsch, abgelaufen oder ohne Leserecht (NetBox) bzw. Rolle ohne `network.view` (Intranet) |
| `403` beim Eintragen | Token ohne `ipam.add_ipaddress` (NetBox) bzw. ohne `network.edit` (Intranet) |
| „Intranet-API: unerwartete Antwort (data fehlt)“ | Adresse zeigt nicht auf die API (z. B. auf die Weboberfläche) |
| Zertifikatsfehler | selbst signiertes Zertifikat: Fingerprint eintragen oder die CA dem Server bekannt machen ([tls.md](tls.md)) |
| „Netz nicht im IPAM-Stand – erst abgleichen“ | Netz neu angelegt: „Jetzt abgleichen“ |
| „In diesem Netz ist keine Adresse mehr frei.“ | alle Adressen im IPAM oder in syschecker vergeben |
