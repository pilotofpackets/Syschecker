# App für iPhone und iPad – Server-Seite

Die syschecker-App (SwiftUI, eigenes, nicht öffentliches Repository) kann dasselbe wie die Weboberfläche, mit denselben Rechten. Diese Seite beschreibt, was der Server dafür bereitstellt und wie man ihn einrichtet. Eine Android-App folgt später als eigene native App und nutzt dieselbe API.

> **Stand:** Die Server-Seite ist gebaut und getestet (`tests/test_app_api.py`, Stream auch durch Caddy). Die App selbst ist noch nicht auf einem Gerät gelaufen. Den Versand über Apple Push konnte ich nicht gegen Apples Server testen, nur mit simuliertem Gegenüber.

## Überblick

| Was | Wie |
|---|---|
| Erreichbarkeit | nur LAN/VPN. Die App spricht mit dem Container `web`, den Caddy nur aus `SYSCHECKER_ADMIN_NETS` durchlässt ([architektur.md](architektur.md)) |
| Koppeln | QR-Code unter **Mein Konto → App verbinden** (Adresse + Fingerabdruck der internen CA) |
| Anmelden | Benutzer + Passwort (lokal oder LDAP) + zweiter Faktor (TOTP, E-Mail-Code oder Wiederherstellungscode), mit Konto- und Adresssperre und Audit-Log wie im Web. SSO (OIDC) geht in der App noch nicht |
| Rechte | wie im Web: Rolle und Hostgruppen des Benutzers. Rollenwechsel und Sperren wirken sofort |
| Geräte | **Mein Konto** (eigene) und **Verwaltung → Zugang → App-Geräte** (alle, für Admins): ansehen und abmelden |
| Meldungen | 1. Abruf im Hintergrund, 2. Apple Push ohne Inhalt, 3. Local Push im Firmen-WLAN – alles parallel möglich |

Dieselbe App hat außerdem einen **Gerätemodus** für Mitarbeiter-iPhones und -iPads: Mit einem QR-Code aus *Maschinen
aufnehmen* meldet sie das Gerät selbst (iOS-Version, Code-Sperre …) – siehe [ios.md](ios.md).

## Einrichten

1. **Interne CA hinterlegen** (empfohlen): `SYSCHECKER_CA_FILE` setzen ([tls.md](tls.md)). Dann enthält der QR-Code den Fingerabdruck der CA, und die App vertraut genau dieser CA, ohne dass auf dem iPhone ein Zertifikatsprofil installiert werden muss. Ohne CA-Datei zeigt die App das Zertifikat beim ersten Verbinden zur Bestätigung an.
2. **Netz**: Die App braucht Zugriff auf `https://<syschecker>` (443) aus dem WLAN bzw. über VPN. Für unterwegs ein VPN mit „bei Bedarf verbinden“ für die syschecker-Adresse.
3. **Koppeln**: In der Weboberfläche **Mein Konto → App verbinden** öffnen, in der App „QR-Code scannen“, anmelden. Wer die Pflicht-2FA (Verwaltung → Benutzer) noch nicht eingerichtet hat, muss das zuerst im Web tun.
4. **Optional – Apple Push**: siehe unten.

## Tokens

Bei der Anmeldung legt der Server zwei Tokens für das Gerät an. Beide stehen unter **Mein Konto → API-Tokens** und verschwinden, wenn das Gerät abgemeldet wird:

| Token | Rechte | Liegt in der App |
|---|---|---|
| **Geräte-Token** („App: iPhone von …“) | wie der Benutzer im Web (Rolle, Hostgruppen) | im Schlüsselbund, nur nach Face ID lesbar (`biometryCurrentSet`: kommt ein neues Gesicht oder ein neuer Finger hinzu, ist es unbrauchbar) |
| **Feed-Token** („… – Meldungen“) | **nur** `GET /app/feed`, `GET /app/stream`, `GET /app/device`; alles andere → 403 | nach dem ersten Entsperren lesbar, damit Hintergrundabruf und Push-Erweiterungen ohne Face ID arbeiten können |

Beide laufen 90 Tage und verlängern sich bei Nutzung. Ein Gerät, das 90 Tage nicht benutzt wurde, muss sich neu anmelden. „Abmelden“ (in der App, unter Mein Konto oder durch einen Admin) widerruft beide sofort. Wird das Konto deaktiviert, gelten beide nicht mehr.

## Meldungen auf dem Gerät

Alle Ereignisse des Servers landen, unabhängig davon, ob E-Mail, Slack usw. eingerichtet sind, 30 Tage lang im **Meldungs-Feed**. Ausgenommen sind Hosts im Wartungsmodus. Kontoereignisse (Sperre, Admin-Rechte, Benutzer angelegt/gelöscht) sehen nur Admins. In der App stellt jeder ein, welche Ereignisarten und ab welcher Schwere er Mitteilungen bekommt. Voreingestellt sind dieselben Ereignisse wie bei den Benachrichtigungen im Web, ab „Warnung“. Der Server übernimmt diese Auswahl für Push und Stream. Mitteilungen zu Clients (Notebooks, PCs) lassen sich je Gerät abschalten (`push_clients: false`); im Feed stehen sie weiter, gekennzeichnet mit `"client": true`.

| Weg | Echtzeit? | Braucht | Inhalt verlässt das Netz? |
|---|---|---|---|
| **Abruf im Hintergrund** | nein – iOS entscheidet, wann (Minuten bis Stunden) | nichts weiter | nein |
| **Apple Push (APNs)** | ja, überall (mit VPN für die Details) | Apple-Developer-Konto, APNs-Schlüssel, ausgehend `api.push.apple.com:443` | **nein** – an Apple geht nur „N neue Meldungen“ |
| **Local Push** (Firmen-WLAN) | ja, nur in den eingetragenen WLANs | Freigabe von Apple für die App (Network Extension „App Push Provider“) | nein – Verbindung nur zwischen Gerät und Server |

### Apple Push einrichten

1. Im Apple-Developer-Konto unter *Certificates, Identifiers & Profiles → Keys* einen Schlüssel mit **Apple Push Notifications service (APNs)** anlegen und die `.p8`-Datei herunterladen. Sie lässt sich nur einmal laden.
2. In syschecker **Verwaltung → Benachrichtigungen → Apple Push (App)** eintragen: Team-ID, Key-ID, Bundle-ID der App und den Inhalt der `.p8`-Datei. Danach einschalten und **Test an meine Geräte** drücken.
3. Firewall: der Container `worker` braucht **ausgehend** `api.push.apple.com:443` (für Entwicklungs-Builds `api.sandbox.push.apple.com:443`). Eingehend wird nichts geöffnet.

Was an Apple geht (Beispiel):

```json
{"aps": {"alert": {"title-loc-key": "PUSH_TITLE", "loc-key": "PUSH_BODY_N", "loc-args": ["3"]},
         "sound": "default", "mutable-content": 1, "thread-id": "syschecker", "interruption-level": "time-sensitive"},
 "sc": {"after": 1234}}
```

Die App zeigt daraus „syschecker – 3 neue Meldungen“. Ihre Erweiterung für Mitteilungen holt per VPN/LAN mit dem Feed-Token `GET /api/v1/app/feed?after=1234` und ersetzt den Text – aufgebaut wie E-Mail und SMS: Bei einem Ereignis steht im Titel Stufe und Maschine („KRITISCH: web01“), darunter was passiert ist und die Details („offline“ / „kein Lebenszeichen seit 10 min“). Bei mehreren steht „3 neue Meldungen“ im Titel und darunter je Zeile Stufe und Meldung, schwerste zuerst; dieselbe Meldung an mehreren Maschinen in einer Zeile („KRITISCH offline: web01, db02“), höchstens sechs Zeilen. Betreffen alle dieselbe Maschine, öffnet Tippen sie. Local Push und Abruf im Hintergrund zeigen Ereignisse genauso. Ist der Server gerade nicht erreichbar, bleibt der neutrale Text. Je Gerät und Durchlauf (alle paar Sekunden) gibt es höchstens eine Mitteilung; mehrere Ereignisse werden gebündelt. Meldet Apple ein Gerätetoken als ungültig (App gelöscht), löscht der Server es.

### Local Push im Firmen-WLAN

Die App kann in festgelegten WLANs (SSIDs) eine dauerhafte Verbindung zu `GET /api/v1/app/stream` halten (Server-Sent Events) und Meldungen sofort anzeigen, ohne Internet und ohne Apple. Das nutzt Apples „Local Push Connectivity“. Für die App ist dafür einmalig eine **Freigabe von Apple** nötig (Entitlement `com.apple.developer.networking.networkextension` mit `app-push-provider`). Die SSIDs trägt man in der App ein. Ob ein Gerät gerade verbunden ist, zeigt **App-Geräte** („WLAN live“).

Hinweis zum Betrieb: Jede Verbindung fragt alle 2 Sekunden die Datenbank nach neuen Ereignissen. Bei wenigen hundert Geräten ist das unkritisch.

## Zeitzone

Gespeichert wird immer UTC. **Angezeigt** werden alle Zeiten in der Zeitzone des angemeldeten Benutzers – auf den
Webseiten, in CSV/JSON-Downloads und in der App:

1. die Zeitzone des Kontos (*Mein Konto → Zeitzone*, im Web und in der App; z. B. `Europe/Berlin` für MEZ/MESZ bzw.
   CET/CEST; per API `PATCH /api/v1/account` mit `{"timezone": "Europe/Berlin"}`, leer = automatisch)
2. automatisch: die Zeitzone des Browsers (Cookie `syschecker_tz`) bzw. in der App die des iPhones
3. die Zeitzone des Servers (*Zeitpläne*, Standard `Europe/Berlin`)

Die Fußzeile jeder Webseite zeigt, welche gerade gilt („Zeiten: Europe/Berlin (CEST)“). `GET /api/v1/account`
liefert `timezone` (eingestellt) und `effective_timezone` (gültig). **Wann** Zeitpläne, Wartungsfenster und die
Monatsberichte laufen (und welcher Monat ein Bericht ist), richtet sich weiterhin nach der Zeitzone des Servers.

## Sprache

syschecker spricht Deutsch und Englisch. Welche Sprache gilt, entscheidet der Server je Anfrage:

1. `?lang=de|en` in der Adresse
2. App und Skripte mit Token: der Header `Accept-Language` (die App schickt die Sprache des iPhones)
3. die Sprache des Kontos (*Mein Konto → Sprache*, im Web auch oben rechts unter *Anzeige*; per API
   `PATCH /api/v1/account` mit `{"language": "en"}`, leer = Standard des Servers)
4. nicht angemeldet: das Cookie der Anmeldeseite, sonst die Sprache des Browsers
5. die Standardsprache des Servers (*Verwaltung → Benutzer & Rollen → Richtlinien → Standardsprache* bzw. `SYSCHECKER_LANGUAGE`)

Die App zeigt ihre eigene Oberfläche in der Sprache des Geräts. Die Einstellung *Mein Konto → Sprache* in der App
legt fest, in welcher Sprache der Server dir E-Mails schickt und Web und Downloads zeigt.

**Was übersetzt wird**

- JSON-Antworten der API: Fehlermeldungen, Bezeichnungen, Begründungen, Meldungen im Feed und im Live-Stream – auch
  solche, die vorher auf Deutsch gespeichert wurden. Kennungen bleiben (Namen, Status- und Art-Werte wie
  `status: "geplant"`), weil App und Skripte damit vergleichen; für deutsche Kennungen steht die Übersetzung daneben
  in `<feld>_label` (`status_label: "planned"`, ebenso `state_label`, `kind_label`, `source_label`, `category_label`,
  `mode_label`, `name_label` bei eingebauten Einträgen wie den Software-Kategorien). Listen von Bezeichnungen
  (`{Kennung: Text}`, z. B. `route_modes`, `kinds`) kommen vollständig übersetzt.
- Die Weboberfläche: Die Vorlagen werden beim ersten Aufruf einmal in eine englische Fassung übersetzt
  (`webi18n.py`); Texte aus dem Server (Meldungen, Tabellenwerte, Ausgaben der Agents) übersetzt die Ausgabe.
- Downloads: CSV (Spaltenköpfe und feste Werte), PDF-Berichte, Skripte und Konfigurationsdateien (Kommentare und
  Ausgabetexte – Code und Variablen bleiben unverändert). Signierte Agent-Dateien werden nie verändert.
- Benachrichtigungen: E-Mails an Benutzerkonten in deren Sprache (je Sprache eine E-Mail), alles andere – Kanäle,
  Verteiler-Adressen, Log-Weiterleitung, Dateien für Maschinen – in der Standardsprache.
- Die API-Beschreibung (`/openapi.json`, `/api/docs`). [api.md](api.md) bleibt deutsch.

**Was deutsch bleibt:** Eingaben der Benutzer (Beschreibungen, Notizen, eigene Kategorienamen), die Anleitungen in
`docs/` und die Kommentare im Quelltext.

**Pflege:** `server/syschecker_server/locale/en.json` enthält die Übersetzungen – feste Texte (`strings`), Vorlagen
mit Platzhaltern aus f-Strings (`patterns`) und die Texte der Weboberfläche (`html`, Tags als `[[n]]`, Ausdrücke
als `{n}`). `locale/identical.json` listet Texte, die im Englischen gleich bleiben. `python tools/i18n_check.py`
findet deutsche Texte ohne Übersetzung in Server-Code, Vorlagen, Skripten, den Agents und der API-Beschreibung;
`--json` gibt ein Gerüst zum Ausfüllen aus. Ein Test schlägt fehl, sobald etwas fehlt.

## API

Alle Endpunkte mit Rolle stehen in [api.md](api.md) (Abschnitt *App*). Die wichtigsten:

| Methode | Pfad | Zweck |
|---|---|---|
| GET | `/api/v1/app/info` | ohne Anmeldung: Version, Anmeldewege, Push-Möglichkeiten, CA-Fingerabdruck |
| POST | `/api/v1/auth/login` | Anmeldung → `token`, `feed_token`, `device_id`, `expires_at`, `role`. 401 mit `mfa_required` = Code fehlt/falsch, 423 Konto gesperrt, 429 Adresse gesperrt (beide mit `locked_until`), 403 2FA-Pflicht/SSO/LDAP ohne Gruppe, 502 LDAP oder E-Mail nicht erreichbar |
| POST | `/api/v1/auth/logout` | Gerät abmelden (beide Tokens) |
| GET/PATCH | `/api/v1/app/device` | eigenes Gerät, Push-Einstellungen, APNs-Gerätetoken |
| GET | `/api/v1/app/events` | Ereignisarten für die Einstellungen |
| GET | `/api/v1/app/feed?after=<id>&limit=` | Meldungen; `last_id` ist der Wert für den nächsten Aufruf |
| GET | `/api/v1/app/stream` | Server-Sent Events (`Last-Event-ID` wird beachtet), Lebenszeichen alle 25 s |
| GET/DELETE | `/api/v1/account/devices[/{id}]` | eigene Geräte |
| GET/DELETE | `/api/v1/devices[/{id}]` | alle Geräte (Admin) |
| GET | `/api/v1/account/pairing` | Inhalt des QR-Codes |
| GET/PUT/POST | `/api/v1/settings/app-push[/test]` | Apple Push einrichten und testen (Admin) |

| GET/POST | `/api/v1/account/2fa[/…]` | eigenen zweiten Faktor einrichten (Authenticator-App mit `otpauth://`-Link, E-Mail-Code), neue Wiederherstellungscodes, abschalten |
| GET | `/api/v1/health` | alle Gesundheitsmeldungen der Flotte (wie **Maschinen → Gesundheit**) |

Alles andere (Maschinen, Jobs, Proxmox, Verwaltung …) nutzt die App über die normale API mit dem Geräte-Token. Was bewusst nur im Web bzw. auf der Kommandozeile bleibt: SSO-Anmeldung (OIDC), die erste Einrichtung einer Pflicht-2FA, Backup-Wiederherstellung (`syschecker-server restore`) und die Prometheus-Metriken (`/metrics`, für Monitoring-Systeme).
