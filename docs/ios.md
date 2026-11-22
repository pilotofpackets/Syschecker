# iPhone und iPad (Gerätemodus der App)

Auf iPhone und iPad lässt Apple keinen Agent wie auf Linux, Windows oder macOS zu: Eine App kann keine Updates
installieren, keine anderen Apps sehen und läuft im Hintergrund nur, wenn iOS es erlaubt. Verwalten und erzwingen geht
nur über ein MDM. Die **syschecker-App** hat deshalb einen **Gerätemodus**: Sie meldet ein paar Eckdaten, syschecker
prüft daraus, ob das Gerät in Ordnung ist, und kann den Besitzer erinnern.

## Was gemeldet wird – und was nicht

| gemeldet | nicht gemeldet |
|---|---|
| Modell, Name auf dem Gerät, iOS-/iPadOS-Version | Standort |
| Code-Sperre ja/nein, Face ID / Touch ID eingerichtet | Liste der Apps, Inhalte, Fotos, Nachrichten |
| Akkustand, Stromsparmodus | Benutzerkonten, Netzwerke |
| Version der App, Push-Token für Erinnerungen | freier Speicher (Apple erlaubt die Speicher-Abfrage nur für die Anzeige auf dem Gerät, nicht zum Versenden) |

## Aufnehmen

1. In syschecker *Bereitstellen → Maschinen aufnehmen → Bestehende Maschine → iPhone und iPad*:
   **QR-Code für ein Gerät erzeugen** (optional mit Name, z. B. „iPhone Max Muster“ – so heißt das Gerät dann in syschecker; ohne Name „iPhone-XXXX“). Der Code gilt für **ein** Gerät,
   7 Tage; so aufgenommene Geräte gelten als freigegeben. Geht auch in der App fürs Verwalten unter *Bereitstellen →
   iPhone oder iPad aufnehmen*. API: `POST /api/v1/provisioning/mobile-enroll`.
2. Auf dem Gerät die syschecker-App öffnen, **QR-Code scannen**. Die App erkennt am Code, dass sie dieses Gerät melden
   soll, und braucht keinen Benutzer und kein Passwort. Bei einer internen CA prüft sie deren Fingerabdruck aus dem Code.
3. **Mitteilungen erlauben**, damit Erinnerungen ankommen.
4. **Täglich melden** antippen: Die App zeigt, wie man in der Kurzbefehle-App eine Automation „täglich um 9:00 → Gerät
   an syschecker melden“ anlegt. Das ist der zuverlässige Weg – iOS lässt Apps im Hintergrund nur selten laufen.

Das Gerät erscheint unter **Clients** (Rolle Client) mit eigener, schlanker Seite.

Die App fürs **Verwalten** (für Admins) koppelst du dagegen unter *Mein Konto → App verbinden* – es ist dieselbe App,
der QR-Code entscheidet, wofür sie genutzt wird.

## Wann meldet sich das Gerät?

- beim Öffnen der App und mit dem Knopf **Jetzt melden**,
- im Hintergrund, wenn iOS es zulässt (ein- bis zweimal am Tag, ohne Garantie),
- per **Kurzbefehl-Automation** (Aktion „Gerät an syschecker melden“ der App) – zuverlässig täglich.

## Prüfpunkte

| Prüfung | Schwere | Hinweis für den Besitzer |
|---|---|---|
| iOS veraltet (neuere Version derselben Hauptversion verfügbar) | Warnung | Einstellungen → Allgemein → Softwareupdate |
| iOS bekommt keine Sicherheitsupdates mehr | kritisch | auf die aktuelle Version aktualisieren |
| keine Code-Sperre | kritisch | Einstellungen → Face ID & Code → Code aktivieren |
| meldet sich seit N Tagen nicht (Standard 7) | Warnung | App öffnen |

Die aktuellen iOS-Versionen holt syschecker alle 12 Stunden aus dem öffentlichen **SOFA-Feed** von Mac Admins
(`https://sofafeed.macadmins.io/v1/ios_data_feed.json`; ein eigener Spiegel mit gleichem Aufbau geht auch). Ist der Feed
nicht erreichbar, vergleicht syschecker mit der neuesten Version, die eure eigenen Geräte melden. Einstellen unter
*Maschinen aufnehmen → iPhone und iPad → Einstellungen* (Feed, „meldet sich nicht“ nach N Tagen).

Neue Probleme lösen die Meldung **„iPhone/iPad: iOS veraltet, keine Code-Sperre oder meldet sich nicht“** aus (unter
*Benachrichtigungen* wählbar). Die App selbst zeigt dieselben Punkte mit dem, was zu tun ist.

## Erinnerung

Auf der Geräteseite (und per `POST /api/v1/hosts/{id}/remind`) schickt **Erinnerung senden** eine Mitteilung per Apple
Push. Sie enthält **keinen Inhalt** („Für dieses Gerät gibt es offene Punkte“) – was zu tun ist, zeigt die App. Braucht
eingerichtetes Apple Push (*Verwaltung → App-Geräte → Apple Push*) und ein Gerät, das Mitteilungen erlaubt hat.

## Was es nicht gibt

Aufträge (Updates installieren, Neustart, Programme …) gibt es für iPhone und iPad nicht – iOS lässt das ohne MDM nicht
zu. Ebenso keinen Grundcheck und keine Programmliste. Für Firmengeräte mit MDM ist eine Anbindung an das MDM
(Intune, Jamf, Mosyle …) der vollständigere Weg.

## API

| Methode | Pfad | Zweck |
|---|---|---|
| POST | `/api/v1/provisioning/mobile-enroll` | QR-Inhalt (`payload`) mit Einmal-Token erzeugen (Operator) |
| POST | `/api/v1/agent/enroll` | Anmeldung der App mit dem Token aus dem QR-Code |
| POST | `/api/v1/agent/report` | Bericht der App (`os.id` = `ios`/`ipados`, Feld `mobile`); Antwort enthält `device` mit offenen Punkten |
| POST | `/api/v1/hosts/{id}/remind` | Erinnerung per Apple Push (Operator) |
