# Bereitschaft: Alarme, Bestätigen, Eskalation

*Übersicht → Bereitschaft & Alarme* (`/oncall`). Kritische Meldungen – Host offline, Dienst ausgefallen, Platte voll,
Backup fehlgeschlagen, Proxmox-Problem … – werden zusätzlich zu den normalen Benachrichtigungen zu einem **Alarm**,
den jemand **bestätigen** muss. Bestätigt niemand, ruft syschecker nach und nach weitere Personen.

Solange ein Alarm offen ist, steht oben rechts auf jeder Seite **🚨 1 Alarm**.

## Einrichten (Admin)

*Bereitschaft → Einstellungen*:

| Feld | Bedeutung |
|---|---|
| **Reihenfolge** | syschecker-Benutzer der Rotation. Je Person optional ein eigenes **ntfy-Thema** (siehe unten). |
| **Dienstwechsel** | wöchentlich (Wochentag + Uhrzeit) oder täglich (Uhrzeit), in der Zeitzone des Servers (*Zeitpläne & Wartungsfenster*). |
| **Beginn der Rotation** | Ab dem Dienstwechsel an diesem Tag hat die erste Person Dienst, dann die nächste. Leer: fester Bezugstag. |
| **Stufen** | Wartezeit ab Alarmbeginn → wen rufen. Ziele: *Bereitschaft* (wer gerade Dienst hat; niemand eingeteilt → alle Admins), *Vertretung* (nächste Person im Plan bzw. bei einer Vertretung die eigentlich eingeteilte Person), *Team der Maschine* (bei VMs ohne Agent das Team der VM; Mitglieder des Teams unter *Maschinen → Teams*), *alle im Bereitschaftsplan*, *alle Admins* oder eine bestimmte Person. Höchstens 5 Stufen. |
| **Erinnerung** | Nach der letzten Stufe alle Gerufenen erneut rufen, bis jemand bestätigt (Minuten, 0 = aus). |
| **Ereignisse** | Welche Meldungen ein Alarm werden – vorausgewählt sind alle kritischen. Dabei zählt die Stufe der einzelnen Meldung: „Platte voll“ als Warnung (z. B. erst in 13 Tagen voll) wird kein Alarm, erst die kritische Stufe. Wer Ereignisse selbst auswählt, bekommt jede Meldung dieser Ereignisse als Alarm. |
| **Clients** | Was bei Notebooks und PCs ein Alarm wird: *wie bei Servern* oder eine eigene Auswahl. Ohne Häkchen rufen Clients niemanden. API: `client_kinds` (`null` = wie bei Servern). |

Voreinstellung: sofort die Bereitschaft, nach 15 min die Vertretung, nach 30 min alle Admins, danach alle 30 min
Erinnerung.

## Wie gerufen wird

Persönlich, an jede gerufene Person – unabhängig von den Kanälen unter *Benachrichtigungen*:

- **E-Mail** an die Adresse im Benutzerkonto (SMTP wie unter *Benachrichtigungen* eingerichtet),
- **App** (iPhone/iPad): Push an alle Geräte der Person, auch wenn dort Mitteilungen gefiltert sind (Apple Push muss
  eingerichtet sein, siehe [app.md](app.md)). Wie jeder Push **ohne Inhalt**: an Apple geht nur „Alarm – bitte
  bestätigen“ bzw. „Alarm übernommen“; Details zeigt die App unter *Bereitschaft & Alarme*,
- **ntfy**, wenn für die Person ein Thema eingetragen ist, z. B. `https://ntfy.sh/bereitschaft-anna-7f3k`: Nachricht mit
  Priorität *dringend* und Knopf „Alarm öffnen“. In der ntfy-App lässt sich für dringende Meldungen „Nicht stören“
  übergehen – gut für nachts. Das Thema ist wie ein Passwort: Wer es kennt, liest mit. Ein eigener ntfy-Server geht
  genauso (`https://ntfy.firma.de/thema`).

E-Mail und ntfy enthalten Titel, Meldung und Host des Alarms sowie den Link zur Alarmseite – bei ntfy.sh liegt das
beim Anbieter; wer das nicht möchte, nimmt einen eigenen ntfy-Server oder nur E-Mail und App.

Die Seite warnt, wenn jemand im Plan keine E-Mail-Adresse hat. Jeder Ruf steht im **Ablauf** des Alarms – auch, wenn
eine Person nicht erreichbar war und warum.

## Alarm bestätigen und erledigen

- **Bestätigen** („ich kümmere mich“): keine weiteren Stufen und Erinnerungen; die anderen bisher Gerufenen bekommen
  „Übernommen von …“.
- **Erledigen**: Alarm schließen, optional mit Notiz („Dienst neu gestartet“). Geht auch ohne vorheriges Bestätigen.
- **Von selbst erledigt**: Kommt die Entwarnung – Host wieder online, Container wieder in Ordnung, Zustandsproblem
  behoben –, schließt syschecker die Alarme dieser Art auf dem Host.
- **Gleiche Meldung noch einmal**, solange der Alarm offen oder bestätigt ist: kein neuer Alarm, sondern „×2“ am
  bestehenden.
- **Kein Alarm** für Hosts im Wartungsmodus und für neue Maschinen, die gerade eingerichtet werden.

Bestätigen und Erledigen dürfen Benutzer ab Rolle **operator** sowie alle, die im Bereitschaftsplan stehen oder als
Vertretung eingetragen sind (auch mit Rolle *viewer*). Das geht im Web (Liste oder Alarmseite – der Link steht in
jeder E-Mail), in der App und per API.

## Vertretungen

*Vertretung eintragen*: Person, von – bis (in deiner Zeitzone, höchstens 90 Tage), Notiz. In dieser Zeit hat sie statt
der eingeteilten Person Dienst; die eingeteilte Person ist dann die Vertretung. Eintragen dürfen Operatoren und
Mitglieder des Plans; löschen Admins, wer sie eingetragen hat, und die vertretende Person.

## API

| Methode | Pfad | |
|---|---|---|
| GET | `/api/v1/oncall` | wer Dienst hat (`now`), nächste Schichten, Vertretungen, offene Alarme, Einstellungen |
| PUT | `/api/v1/oncall` | Einstellungen (Admin; nur angegebene Felder) |
| POST/DELETE | `/api/v1/oncall/overrides[/{id}]` | Vertretung eintragen / löschen |
| GET | `/api/v1/alerts?status=active` | Alarme (`active`, `open`, `acked`, `resolved`, `all`) |
| GET | `/api/v1/alerts/{id}` | Alarm mit Ablauf |
| POST | `/api/v1/alerts/{id}/ack` | bestätigen (409, wenn schon bestätigt oder erledigt) |
| POST | `/api/v1/alerts/{id}/resolve` | erledigen, Body `{"note": "…"}` optional |

Details: [api.md](api.md). Erledigte Alarme bleiben ein Jahr sichtbar.
