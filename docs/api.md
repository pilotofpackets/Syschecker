# REST-API – alle Endpunkte

Automatisch erzeugt aus der OpenAPI-Beschreibung (`python tools/gen_api_doc.py`) – nicht von Hand ändern. English: [en/api.md](en/api.md).
Interaktiv mit allen Feldern und Beispielen: `https://<syschecker>/api/docs`.

Anmeldung: `Authorization: Bearer <API-Token>` (persönliches Token unter *Mein Konto → API-Tokens* oder das globale Token). Rollen: **viewer** liest, **operator** löst aus, **admin** richtet ein; Rechte pro Hostgruppe gelten auch hier. Geheimnisse (Passwörter, Tokens, Schlüssel) liefert die API nie zurück, nur `…_set: true/false`; leere Geheimnis-Felder beim Speichern behalten den alten Wert. Schreibende Aufrufe stehen im Audit-Log. Fehler: `400` ungültig, `403` Rolle/Hostgruppe, `404` unbekannt, `409` Konflikt/belegt, `502` Gegenstelle (Proxmox, Mail …) nicht erreichbar.

Sprache: Texte in den Antworten (Fehlermeldungen, Bezeichnungen, Meldungen) kommen in der Sprache des Kontos bzw. mit `Accept-Language: en` (oder `?lang=en`) englisch, sonst deutsch. Kennungen (Namen, Status, Art …) bleiben unverändert; deutsche Kennungen bekommen daneben die Übersetzung in `<feld>_label` (`status_label`, `state_label`, `kind_label`, `source_label`, `name_label` bei eingebauten Einträgen …). Bezeichnungs-Listen ({Kennung: Text}) kommen übersetzt. `/api/docs` zeigt diese Beschreibung ebenfalls in der Sprache der Anfrage. Details: [app.md](app.md#sprache).

**476 Endpunkte.**

## Agents und Einrichtung

| Methode | Pfad | Rolle | Zweck |
|---|---|---|---|
| POST | `/api/v1/agent/cis` | Agent-Token | Ergebnis eines CIS-Abgleichs (Agent ab 0.11.25): ``product``, ``profile``, ``version``, ``rules`` [{id, t, r, s, c}], ``counts``, ``duration``, ``job_id``. |
| GET | `/api/v1/agent/cis/content/{product}` | Agent-Token | Datastream (gzip) für den Abgleich; der Agent prüft die SHA-256 aus dem Job. |
| POST | `/api/v1/agent/enroll` | Registrierungs-Token | Agent Enroll |
| GET | `/api/v1/agent/jobs` | Agent-Token | Agent Jobs |
| POST | `/api/v1/agent/jobs/{job_id}` | Agent-Token | Agent Job Result |
| GET | `/api/v1/agent/ping` | Agent-Token | Verbindungstest des Agents (z. B. nach einer Netzwerkänderung); zählt als Lebenszeichen. Mit ``job``: Lebenszeichen zu einem laufenden Job – „cancel“: true, wenn er abgebrochen wurde (Agent beendet ihn dann). |
| POST | `/api/v1/agent/report` | Agent-Token | Agent Report |
| POST | `/api/v1/windows/setup` | Bauplan-Token | Einrichtungsskript (PowerShell) für die VM mit diesem Bauplan-Token. Wird nach Neustarts erneut geholt, bis die Einrichtung fertig ist. Enthält ggf. das Passwort des Domänen-Beitrittskontos. |
| POST | `/api/v1/windows/setup/log` | Bauplan-Token | Fortschritt der Einrichtung ins Bauplan-Protokoll; Schritt „fertig“ schließt sie ab. |

## App (iPhone/iPad) – Anmeldung, Geräte, Meldungen

| Methode | Pfad | Rolle | Zweck |
|---|---|---|---|
| GET | `/api/v1/account/devices` | angemeldet | Eigene App-Geräte; `current` = das Gerät des aufrufenden Tokens. |
| DELETE | `/api/v1/account/devices/{device_id}` | angemeldet | Account Device Revoke |
| GET | `/api/v1/account/pairing` | angemeldet | Inhalt des QR-Codes zum Koppeln der App (Adresse, Fingerabdruck der internen CA). |
| GET | `/api/v1/app/device` | angemeldet (auch Feed-Token) | Das eigene Gerät mit Push-Einstellungen (auch mit dem Feed-Token). |
| PATCH | `/api/v1/app/device` | angemeldet | Name, App-Version, Push (an/aus, Ereignisarten, Mindest-Schwere, `push_clients`: auch Clients) und APNs-Gerätetoken (`apns_token` als Hex, leer = abmelden; `apns_env` sandbox/production). Nur mit dem Geräte-Token. |
| GET | `/api/v1/app/events` | angemeldet | Ereignisarten für die Push-Einstellungen der App (Bezeichnung, Schwere, Voreinstellung). |
| GET | `/api/v1/app/feed` | angemeldet (auch Feed-Token) | Ereignisse für die App (aufsteigend). `after` = `last_id` des vorigen Aufrufs; ohne: die letzten `limit`. Kontoereignisse nur für Admins. Auch mit dem Feed-Token. |
| GET | `/api/v1/app/info` | öffentlich | Ohne Anmeldung: Name, Version, Anmeldewege und Push-Möglichkeiten des Servers sowie der Fingerabdruck der internen CA (für das Koppeln der App). |
| GET | `/api/v1/app/stream` | angemeldet (auch Feed-Token) | Server-Sent Events für die Local-Push-Erweiterung (Firmen-WLAN) und die App im Vordergrund: nur Ereignisse, die zu den Push-Einstellungen des Geräts passen. Alle 25 s ein Kommentar als Lebenszeichen; nach einer Stunde en |
| POST | `/api/v1/auth/login` | öffentlich | Anmeldung der App wie im Web (lokal oder LDAP, zweiter Faktor, Konto- und Adresssperre, Audit-Log). Ohne `otp` und mit 2FA: 401 mit `mfa_required` (bei E-Mail wird der Code jetzt verschickt). Liefert ein Geräte-Token (Re |
| POST | `/api/v1/auth/logout` | angemeldet | Meldet dieses Gerät ab: Geräte- und Feed-Token werden widerrufen. |
| GET | `/api/v1/devices` | admin | Alle App-Geräte aller Benutzer. |
| DELETE | `/api/v1/devices/{device_id}` | admin | Device Revoke Any |
| GET | `/api/v1/settings/app-push` | admin | APNs-Zugang (Team-ID, Key-ID, Bundle-ID; der Schlüssel wird nie zurückgegeben, nur `key_set`). |
| PUT | `/api/v1/settings/app-push` | admin | `private_key` = Inhalt der .p8-Datei; leer lässt den gespeicherten Schlüssel unverändert. |
| POST | `/api/v1/settings/app-push/test` | admin | Testmitteilung an alle eigenen Geräte mit aktivierten Push-Mitteilungen. |

## Git-Projekte

| Methode | Pfad | Rolle | Zweck |
|---|---|---|---|
| GET | `/api/v1/git-projects` | viewer | Alle Git-Projekte aller Hosts mit Stand (state: current, behind, ahead, dirty, detached = kein Branch ausgecheckt, error, unknown), laufendem Job (busy: job_id, type, status, label; sonst null) und Zählern. |
| POST | `/api/v1/git-projects/bulk` | operator | Massenaktion: {"ids": [1, 2], "action": "pull" / "run-script" / "check"}. pull = git pull und Startskript wie eingestellt; run-script = nur Startskript auf dem aktuellen Stand (holt nichts). Projekte mit laufendem Git-Jo |
| DELETE | `/api/v1/git-projects/{pid}` | admin | Projekt nicht mehr verwalten – auf dem Host bleibt alles unverändert. Gehört es zu einem gemeinsamen Projekt, fällt nur diese Maschine heraus. |
| GET | `/api/v1/git-projects/{pid}` | viewer | Project Get |
| PUT | `/api/v1/git-projects/{pid}` | admin | Name, Benutzer, Branch, Startskript (auch script_root = als root), Abgleich-Intervall, Aktion und checks (Funktionsprüfung nach dem Update) ändern (Pfad nicht). 400, wenn es zu einem gemeinsamen Projekt gehört (set_id) – |
| POST | `/api/v1/git-projects/{pid}/check` | operator | Jetzt abgleichen (git fetch): Branch, Stand, wie viele Commits voraus/zurück, lokale Änderungen. Läuft oder wartet schon ein Abgleich, kommt dessen ``job_id`` mit ``already: true`` zurück (kein neuer Job, kein Fehler). |
| POST | `/api/v1/git-projects/{pid}/clone` | admin | Klonen (nach dem Eintragen des Deploy-Keys bei GitHub). {"url": "…"} trägt die Repository-Adresse nach bzw. ändert sie (z. B. Projekt gebunden, bevor es das Verzeichnis gab). Fehlende Verzeichnisse unter git_roots legt d |
| POST | `/api/v1/git-projects/{pid}/detach` | admin | Projekt aus dem gemeinsamen Projekt lösen: Es bleibt auf dieser Maschine einzeln bestehen, mit denselben Einstellungen. |
| POST | `/api/v1/git-projects/{pid}/keygen` | admin | Deploy-Key auf dem Host anlegen (bzw. vorhandenen zeigen) und im Repository hinterlegen; {"ssh_remote": true} stellt eine https-Adresse von GitHub/GitLab auf SSH um. Den öffentlichen Schlüssel bei GitHub unter Settings → |
| POST | `/api/v1/git-projects/{pid}/pull` | operator | git pull --ff-only und – bei neuem Stand oder script_always – das Startskript. Bei lokalen Änderungen oder falschem Branch wird nichts verändert. {"target": "<commit>"} aktualisiert nur bis einschließlich dieses Commits  |
| POST | `/api/v1/git-projects/{pid}/run-script` | operator | Startskript jetzt auf dem aktuellen Stand ausführen – holt nichts (neue Commits bleiben draußen). 400, wenn kein Startskript eingestellt ist. |
| GET | `/api/v1/hosts/{host_id}/git-projects` | viewer | Gebundene Projekte eines Hosts und die vom Agent unter git_roots gefundenen Repositories. |
| POST | `/api/v1/hosts/{host_id}/git-projects` | admin | Vorhandenes Repository binden: {"path": "/srv/app", "name", "run_as" (leer = Besitzer), "branch", "script" (relativ, eingecheckt, ausführbar), "script_always", "script_timeout", "script_root" (Startskript als root, Agent |
| POST | `/api/v1/hosts/{host_id}/git-projects/clone` | admin | Neues Projekt beziehen: wie „binden“ plus {"url": "git@github.com:firma/app.git"}; das Verzeichnis darf noch nicht existieren (fehlende Verzeichnisse unter git_roots legt der Agent an). Ohne "path" = erste Freigabe + Nam |

## Hosts

| Methode | Pfad | Rolle | Zweck |
|---|---|---|---|
| GET | `/api/v1/diagnose-topics` | viewer | Themen für POST /hosts/{id}/diagnose (Kennung -> Bezeichnung); "unit" braucht zusätzlich einen Dienstnamen (systemd-Unit bzw. Windows-Dienstname). Nur Linux: ssh, cloud-init; nur Windows: defender, rdp. |
| GET | `/api/v1/hosts` | viewer | Alle Hosts mit Zustand; drift_count = Abweichungen vom Profil (wie die Zeilenfarbe in der Weboberfläche). |
| DELETE | `/api/v1/hosts/{host_id}` | admin | Delete Host |
| GET | `/api/v1/hosts/{host_id}` | viewer | Get Host |
| PATCH | `/api/v1/hosts/{host_id}` | operator | Patch Host |
| GET | `/api/v1/hosts/{host_id}/accounts` | viewer | Benutzerkonten mit SSH-Keys und der letzte Auftrag zur SSH-Passwort-Anmeldung. |
| POST | `/api/v1/hosts/{host_id}/apply/{what}` | operator | Soll-Zustand anwenden: what = packages (fehlende installieren) / users / service_access (nur Admins) / network. |
| GET | `/api/v1/hosts/{host_id}/apps/outdated` | viewer | Veraltete Programme eines Rechners (installiert, verfügbar, Quelle winget/homebrew, riskant ja/nein). |
| PATCH | `/api/v1/hosts/{host_id}/asset` | operator | Inventarnummer, Händler (supplier), Anschaffung, Garantie bis (JJJJ-MM-TT oder TT.MM.JJJJ), Standort, Ansprechpartner und Team (team: Name oder ID, leer = keins) setzen; weggelassene Felder bleiben unverändert. |
| GET | `/api/v1/hosts/{host_id}/baseline` | viewer | Grundcheck eines Hosts: Punktzahl und Ergebnis je Prüfung (excepted = Begründung der Ausnahme). |
| POST | `/api/v1/hosts/{host_id}/baseline/exceptions` | operator | Ausnahme für eine Prüfung eintragen (Begründung Pflicht) – zählt dann nicht mehr in die Punktzahl. |
| DELETE | `/api/v1/hosts/{host_id}/baseline/exceptions/{check_id}` | operator | Baseline Exception Remove |
| GET | `/api/v1/hosts/{host_id}/cis` | viewer | Ergebnis des letzten CIS-Abgleichs eines Hosts mit allen Regeln (``result`` pass / fail / notapplicable / notchecked / error …, ``cis`` = Nummer(n) im Benchmark, ``excepted``) und dem Verlauf. |
| GET | `/api/v1/hosts/{host_id}/cis.csv` | viewer | Cis Host Csv |
| DELETE | `/api/v1/hosts/{host_id}/cis/exceptions/{rule}` | operator | Cis Exception Remove |
| PUT | `/api/v1/hosts/{host_id}/cis/exceptions/{rule}` | operator | Ausnahme für eine Regel auf diesem Host (``reason`` Pflicht) – zählt dann nicht mehr. |
| POST | `/api/v1/hosts/{host_id}/cis/scan` | operator | CIS-Abgleich starten (Job ``cis_scan``): installiert bei Bedarf openscap-scanner, prüft nur. 409 mit Grund, wenn der Host nicht geht (Proxmox-Node, System nicht unterstützt, Prüfinhalt fehlt). |
| GET | `/api/v1/hosts/{host_id}/cron` | viewer | Cronjobs und systemd-Timer des Hosts; cron_edit = Befehle dürfen geändert werden (agent.conf). |
| POST | `/api/v1/hosts/{host_id}/cron/{entry_id}` | operator | Cron-Eintrag/Timer deaktivieren, aktivieren, Zeitplan oder (falls freigegeben) Befehl ändern. |
| GET | `/api/v1/hosts/{host_id}/desired` | viewer | Soll-Ist-Vergleich: Pakete, Benutzer, Netzwerk (ok/Probleme) und der zugehörige Bauplan. |
| GET | `/api/v1/hosts/{host_id}/diagnose` | viewer | Letzte Diagnose-Jobs des Hosts mit Status und Ausgabe (neueste zuerst). |
| POST | `/api/v1/hosts/{host_id}/diagnose` | operator | Log/Status zu einem Thema vom Agent holen. Die Ausgabe steht danach im Job (GET /jobs/{job_id}, Feld output) bzw. unter GET /hosts/{id}/diagnose. |
| POST | `/api/v1/hosts/{host_id}/dns` | operator | DNS-Server ändern: im Soll-Zustand (Bauplan) speichern und das Netzwerk mit Rückabwicklung anwenden. 409, wenn der Host keinen passenden Soll-Zustand mit Netzwerk hat. |
| GET | `/api/v1/hosts/{host_id}/events` | viewer | Get Host Events |
| GET | `/api/v1/hosts/{host_id}/export` | angemeldet | Alle Daten eines Hosts in einem Dokument (Pakete, Updates, Dienste, Konten, Netzwerk, Container, Cron, Lücken, Zustand, Jobs, Bauplan, Proxmox-VM). Geheimnisse nur für Admins. |
| GET | `/api/v1/hosts/{host_id}/files` | viewer | Überwachte Konfigurationsdateien und ihre letzten Änderungen. |
| POST | `/api/v1/hosts/{host_id}/fix` | operator | Fix vorbereiten: passenden Job als Entwurf anlegen. Ausgeführt wird erst mit POST /jobs/{job_id}/run. |
| PUT | `/api/v1/hosts/{host_id}/git-roots` | admin | Freigegebene Verzeichnisse für Git-Projekte setzen: {"roots": ["/srv", "/opt/apps"]} (leer = sperren). Der Agent (ab 0.11.1) schreibt sie als git_roots in seine agent.conf und meldet danach die gefundenen Repositories. N |
| GET | `/api/v1/hosts/{host_id}/groups` | viewer | Gruppen des Hosts (über Regeln oder direkt) und die, denen er direkt zugewiesen ist. |
| PUT | `/api/v1/hosts/{host_id}/groups` | admin | Host direkt genau diesen Gruppen zuweisen (als „fester Host“); Regel-Mitgliedschaften bleiben. |
| GET | `/api/v1/hosts/{host_id}/health` | viewer | Betriebszustand eines Hosts: Meldungen (auch ignorierte, mit key für .../health/ignore) und Speicherplatz-Prognosen je Mountpoint. |
| POST | `/api/v1/hosts/{host_id}/health/ignore` | operator | Meldung auf diesem Host nicht mehr melden (ignored=true) bzw. wieder melden (false). |
| GET | `/api/v1/hosts/{host_id}/history` | viewer | Verlauf der Berichte (Updates, Pakete … je Zeitpunkt). |
| GET | `/api/v1/hosts/{host_id}/inventory-events` | viewer | Änderungen am Inventar (Dienste, Konten, Ports …); Paketänderungen: GET /hosts/{id}/events. |
| GET | `/api/v1/hosts/{host_id}/issues` | viewer | Auffälligkeiten (Profil-Drift, Betriebszustand …) und nicht erfüllte Grundcheck-Punkte, jeweils mit dem Fix-Schlüssel für POST /hosts/{id}/fix (null = kein automatischer Fix). |
| DELETE | `/api/v1/hosts/{host_id}/issues/ack` | operator | Bestätigung zurücknehmen (?key=…) – die Auffälligkeit zählt wieder. |
| POST | `/api/v1/hosts/{host_id}/issues/ack` | operator | Auffälligkeit bestätigen: {"key": "<key aus GET …/issues>", "note": "Grund"}. Sie zählt dann nicht mehr (Zeilenfarbe, Kennzahlen, Abweichungen), bis sich die Meldung ändert (z. B. neue Version). |
| POST | `/api/v1/hosts/{host_id}/jobs` | operator | Create Job |
| DELETE | `/api/v1/hosts/{host_id}/maintenance` | operator | Stop Maintenance |
| POST | `/api/v1/hosts/{host_id}/maintenance` | operator | Wartungsmodus: keine Meldungen für diesen Host bis zum Ende (z. B. aus einem Skript vor Arbeiten). |
| GET | `/api/v1/hosts/{host_id}/network` | viewer | Netzwerkkarten, IP-Adressen, offene Ports, SSH-Zugang und Zusatzkarten laut Bauplan. |
| POST | `/api/v1/hosts/{host_id}/nics` | operator | Netzwerkkarte nachträglich: bei Proxmox-VMs per Hotplug an die VM hängen, dann im System per Agent einrichten und im Bauplan vermerken. |
| POST | `/api/v1/hosts/{host_id}/nics/remove` | operator | Zusatzkarte entfernen (MAC oder Name im System); bei Proxmox-VMs auch von der VM. Nie die Hauptkarte. |
| GET | `/api/v1/hosts/{host_id}/owner` | viewer | Verantwortung: direkt zugewiesenes Team, wirksames Team (ggf. über Gruppe oder Regel), Kontakt, Standort, Notizen. `effective_contact` = eigener Ansprechpartner, sonst der des Teams. |
| PUT | `/api/v1/hosts/{host_id}/owner` | operator | Team, Ansprechpartner, Standort und Notizen des Hosts setzen (ersetzt alle vier Felder). |
| GET | `/api/v1/hosts/{host_id}/packages` | viewer | Get Host Packages |
| POST | `/api/v1/hosts/{host_id}/remind` | operator | iPhone/iPad (Gerätemodus der App): Erinnerung per Apple Push an das Gerät – ohne Inhalt („Für dieses Gerät gibt es offene Punkte“); was zu tun ist, zeigt die App. 409, wenn das Gerät kein Push-Token gemeldet hat oder App |
| POST | `/api/v1/hosts/{host_id}/role` | operator | Rolle setzen (server/client) oder wieder automatisch bestimmen lassen (auto). |
| POST | `/api/v1/hosts/{host_id}/root` | operator | root-Konto: Passwort setzen/sperren, SSH-Anmeldung als root. |
| GET | `/api/v1/hosts/{host_id}/service-access` | viewer | Dienstzugänge dieses Hosts mit Abweichungen. `supported` ist leer, wenn der Host sie anbietet, sonst steht dort der Grund; `scripts_allowed` = der Agent darf Skripte installieren (Standard; aus mit `allow_service_scripts |
| POST | `/api/v1/hosts/{host_id}/service-access` | admin | Anlegen oder ändern: `{"check": 12}` wendet eine geprüfte Vorschau an, aber nur, wenn der Stand auf dem Host noch derselbe ist. Oder direkt die Felder wie bei …/check; dann wird nichts Fremdes ersetzt, sondern der Job sc |
| POST | `/api/v1/hosts/{host_id}/service-access/check` | admin | Angaben prüfen und Vorschau erstellen; ändert nichts auf dem Host. Felder: name, comment, ssh_keys (Liste), from (Liste erlaubter Absender, leer = jeder), path (direkt unter /usr/local/sbin oder /usr/local/bin), sudo, pa |
| GET | `/api/v1/hosts/{host_id}/service-access/checks/{check_id}` | admin | Ergebnis einer Prüfung (gilt einen Tag). `state`: running, failed, blocked (so geht es nicht), waiting (Skript fehlt, `command` einmal als root ausführen), ready (anwendbar) oder applied. `result` enthält Konto, Schlüsse |
| POST | `/api/v1/hosts/{host_id}/service-access/checks/{check_id}/recheck` | admin | Mit denselben Angaben neu prüfen; `install: true` installiert vorher die fehlenden Pakete der Vorlage. |
| DELETE | `/api/v1/hosts/{host_id}/service-access/{name}` | admin | Dienstzugang entfernen: Schlüssel, sudo-Regel und Konto. Das Skript bleibt, außer mit `remove_script=true` (nur, wenn syschecker es installiert hat und es seitdem unverändert ist). |
| GET | `/api/v1/hosts/{host_id}/services` | viewer | Dienste des Hosts und Vergleich mit ähnlichen Hosts (gleiches Profil bzw. gleiche OS-Version). |
| GET | `/api/v1/hosts/{host_id}/software` | viewer | Software nach Kategorie und nachträglich installierte Pakete (nicht aus der Grundinstallation). |
| POST | `/api/v1/hosts/{host_id}/ssh-password` | operator | SSH-Anmeldung per Passwort ein-/ausschalten (für alle, keinen oder bestimmte Benutzer). |
| POST | `/api/v1/hosts/{host_id}/time` | operator | NTP-Server und/oder Zeitzone setzen. |
| GET | `/api/v1/hosts/{host_id}/trends` | viewer | Verlauf von CPU, Systemlast je Kern, Arbeitsspeicher, Platte (am vollsten belegtes Laufwerk) und Antwortzeit. |
| GET | `/api/v1/hosts/{host_id}/vulns` | viewer | Bekannte Sicherheitslücken der installierten Pakete (covered = Ökosystem wird abgeglichen). |

## Jobs und Massen-Jobs

| Methode | Pfad | Rolle | Zweck |
|---|---|---|---|
| GET | `/api/v1/jobs` | viewer | List Jobs |
| POST | `/api/v1/jobs/bulk` | operator | Create Bulk Jobs |
| POST | `/api/v1/jobs/resolve-failed` | operator | Alle offenen Fehlschläge als erledigt markieren – Jobs der eigenen Hosts und Server-Aufgaben. Sie bleiben in den Listen (``resolved_by``/``resolved_note`` gesetzt), zählen aber nicht mehr als Fehlschlag. |
| DELETE | `/api/v1/jobs/{job_id}` | admin | Fehlgeschlagenen oder abgebrochenen Job löschen (admin). 409, wenn er läuft, erfolgreich war oder zu einem Rollout, einer Änderung oder einem geprüften Update gehört (dann als erledigt markieren). |
| GET | `/api/v1/jobs/{job_id}` | viewer | Get Job |
| POST | `/api/v1/jobs/{job_id}/cancel` | operator | Wartenden oder laufenden Job abbrechen. Einen laufenden beendet der Agent (ab 0.11.19) beim nächsten Lebenszeichen; ein späteres Ergebnis wird verworfen. Geprüftes Update: danach entscheidet die Funktionsprüfung. |
| POST | `/api/v1/jobs/{job_id}/now` | operator | Wartenden Job sofort ausliefern – ohne auf das Wartungsfenster zu warten (Update-Sperren gelten weiter). |
| POST | `/api/v1/jobs/{job_id}/resolve` | operator | Fehlgeschlagenen Job als erledigt markieren (bleibt sichtbar, zählt nicht mehr als Fehlschlag; ``resolved_by`` = eigene Nummer, ``resolved_note`` = wer). 409, wenn er nicht fehlgeschlagen oder schon erledigt ist. |
| POST | `/api/v1/jobs/{job_id}/retry` | operator | Fehlgeschlagenen oder abgebrochenen Job erneut ausführen: neuer Job mit denselben Parametern. |
| POST | `/api/v1/jobs/{job_id}/run` | operator | Entwurf (z. B. von einem Fix-Knopf oder mit draft=true angelegt) jetzt ausführen. |

## Änderungen

| Methode | Pfad | Rolle | Zweck |
|---|---|---|---|
| GET | `/api/v1/changes` | viewer | Changes List |
| POST | `/api/v1/changes` | operator | Change Create |
| GET | `/api/v1/changes/{cid}` | viewer | Change Get |

## Zeitpläne, Wartungsfenster, Update-Steuerung

| Methode | Pfad | Rolle | Zweck |
|---|---|---|---|
| GET | `/api/v1/maintenance-windows` | viewer | Windows List |
| POST | `/api/v1/maintenance-windows` | operator | Window Create |
| DELETE | `/api/v1/maintenance-windows/{wid}` | operator | Window Delete |
| GET | `/api/v1/maintenance-windows/{wid}` | viewer | Window Get |
| PUT | `/api/v1/maintenance-windows/{wid}` | operator | Window Update |
| POST | `/api/v1/maintenance-windows/{wid}/disable` | operator | Deaktivieren: zurückgehaltene Jobs laufen sofort. |
| POST | `/api/v1/maintenance-windows/{wid}/enable` | operator | Window Enable |
| GET | `/api/v1/schedules` | viewer | Schedules List |
| POST | `/api/v1/schedules` | operator | Schedule Create |
| GET | `/api/v1/schedules/timezone` | viewer | Timezone Get |
| PUT | `/api/v1/schedules/timezone` | admin | Timezone Set |
| DELETE | `/api/v1/schedules/{sid}` | operator | Schedule Delete |
| GET | `/api/v1/schedules/{sid}` | viewer | Schedule Get |
| PUT | `/api/v1/schedules/{sid}` | operator | Schedule Update |
| POST | `/api/v1/schedules/{sid}/disable` | operator | Schedule Disable |
| POST | `/api/v1/schedules/{sid}/enable` | operator | Schedule Enable |
| POST | `/api/v1/schedules/{sid}/run` | operator | Zeitplan sofort ausführen (Jobs/Rollout anlegen bzw. Bericht senden). |
| GET | `/api/v1/updates/lock` | viewer | Globale Sperre für zeitgesteuerte Paketänderungen und die einzeln gesperrten Hosts. |
| PUT | `/api/v1/updates/lock` | admin | Updates Lock Set |
| GET | `/api/v1/updates/os-autoupdate` | viewer | Hosts nach Zustand der automatischen OS-Updates (an / aus / unbekannt). |
| POST | `/api/v1/updates/os-autoupdate` | operator | Automatische OS-Updates auf allen (erlaubten) apt/dnf-Hosts ein-/ausschalten (legt Jobs an). |
| GET | `/api/v1/updates/packages` | viewer | Welche Hosts haben ein Update für diese Pakete? `packages` = Namen oder Muster, Komma/Leerzeichen getrennt (z. B. `nodejs,php*`). Windows/macOS ausgenommen. |
| POST | `/api/v1/updates/packages` | operator | Bestimmte Pakete überall aktualisieren, wo ein Update bereitliegt: je Host ein Update-Job mit genau den passenden Paketen (z. B. nach einer Lücke in Node.js oder PHP). Update-Sperren und Hostgruppen-Rechte gelten; ohne ` |

## Rollouts

| Methode | Pfad | Rolle | Zweck |
|---|---|---|---|
| GET | `/api/v1/rollouts` | viewer | Rollouts (neueste zuerst) mit Fortschritt (total/done); Protokoll und Hosts unter GET /rollouts/{id}. |
| POST | `/api/v1/rollouts` | operator | Rollout anlegen und erste Welle starten. Hosts nur aus den Gruppen, die der Benutzer steuern darf. |
| GET | `/api/v1/rollouts/{rid}` | viewer | Rollout mit Wellen, Zustand, Hosts (Welle, Status, Job) und Protokoll. |
| POST | `/api/v1/rollouts/{rid}/cancel` | operator | Rollout Cancel |
| POST | `/api/v1/rollouts/{rid}/resume` | operator | Angehaltenen Rollout fortsetzen (fehlgeschlagene Hosts werden übergangen). |

## Hostgruppen und Teams

| Methode | Pfad | Rolle | Zweck |
|---|---|---|---|
| GET | `/api/v1/groups` | viewer | List Host Groups |
| POST | `/api/v1/groups` | admin | Group Create |
| POST | `/api/v1/groups/preview` | admin | Welche Hosts würden diese (noch nicht gespeicherten) Regeln treffen? Aufbau wie `rules` bei POST /groups (Listen oder mehrzeiliger Text). → {"count", "hosts": [{"id", "hostname"}]} (höchstens 200). |
| DELETE | `/api/v1/groups/{gid}` | admin | Group Delete |
| GET | `/api/v1/groups/{gid}` | viewer | Gruppe per ID oder Name, mit Regeln, Team und aktuellen Mitgliedern. |
| PUT | `/api/v1/groups/{gid}` | admin | Regeln/Name ändern (ersetzt alle Regeln). Umbenennen zieht Zeitpläne und Benutzerrechte mit. |
| DELETE | `/api/v1/groups/{gid}/maintenance` | operator | Group Maintenance Stop |
| POST | `/api/v1/groups/{gid}/maintenance` | operator | Wartungsmodus für alle Hosts der Gruppe, die der Benutzer steuern darf. |
| PUT | `/api/v1/groups/{gid}/team` | admin | Verantwortliches Team der Gruppe (gilt für alle Hosts der Gruppe ohne eigenes Team). |
| GET | `/api/v1/teams` | viewer | Teams mit ihren Hosts (direkt, über eine Gruppe oder eine Regel) und VMs ohne Agent, dazu die Hosts ohne Team. |
| POST | `/api/v1/teams` | admin | Team anlegen: Mitglieder (syschecker-Benutzer), weitere E-Mail-Adressen und Webhooks (Slack, Microsoft Teams, JSON). recipients in der Antwort = tatsächliche E-Mail-Empfänger. |
| DELETE | `/api/v1/teams/{tid}` | admin | Team löschen; Hosts und Gruppen verlieren die Zuordnung. |
| GET | `/api/v1/teams/{tid}` | viewer | Team per ID oder Name. |
| PUT | `/api/v1/teams/{tid}` | admin | Team Update |

## Profile, Mindestversionen, Kataloge

| Methode | Pfad | Rolle | Zweck |
|---|---|---|---|
| GET | `/api/v1/min-versions` | viewer | List Min Versions |
| POST | `/api/v1/min-versions` | admin | Add Min Version |
| DELETE | `/api/v1/min-versions/{rule_id}` | admin | Delete Min Version |
| POST | `/api/v1/min-versions/{rule_id}/upgrade` | operator | Update-Jobs für alle betroffenen Hosts dieser Regel (nur Hosts, die der Benutzer steuern darf). |
| GET | `/api/v1/package-catalog` | viewer | Freigegebene Pakete; `only` = Installationen nur aus dem Katalog (gilt, sobald der Katalog Einträge hat). |
| POST | `/api/v1/package-catalog-import` | admin | Mehrere Pakete auf einmal freigeben (z. B. aus den Vorschlägen); ungültige Namen werden übersprungen. |
| POST | `/api/v1/package-catalog-settings` | admin | Catalog Settings |
| GET | `/api/v1/package-catalog-suggestions` | viewer | Auf den Hosts installierte Pakete, die noch nicht im Katalog stehen (mit Anzahl Hosts). |
| POST | `/api/v1/package-catalog/search` | admin | Paketquellen eines Referenzhosts durchsuchen (Auftrag ``pkg_search``, nur lesen, steht unter Jobs). Linux fragt apt/dnf/zypper/pacman, Windows winget. Ergebnis: ``GET /package-catalog/search/{job_id}``. |
| GET | `/api/v1/package-catalog/search/hosts` | viewer | Hosts, auf denen die Paketsuche laufen darf: Linux (apt, dnf, zypper, pacman) und Windows (winget) – ohne Proxmox-Nodes und macOS; ``kind`` linux/windows, ``manager``, zuletzt benutzter zuerst. |
| GET | `/api/v1/package-catalog/search/{job_id}` | viewer | Stand und Treffer einer Paketsuche: ``status`` (pending, running, success, failed), ``manager``, ``items`` (name, version, summary; bei winget name = Paket-ID, label = Programmname) mit ``in_catalog``. |
| POST | `/api/v1/package-catalog/search/{job_id}/add` | admin | Treffer einer Paketsuche aufnehmen: Linux in den Paketkatalog (mit Beschreibung), winget in den Windows-Programmkatalog. Schon vorhandene und unbekannte Namen werden übersprungen. |
| DELETE | `/api/v1/package-catalog/{name}` | admin | Catalog Delete |
| PUT | `/api/v1/package-catalog/{name}` | admin | Catalog Put |
| GET | `/api/v1/profiles` | angemeldet | List Profiles |
| DELETE | `/api/v1/profiles/{name}` | admin | Delete Profile |
| GET | `/api/v1/profiles/{name}` | angemeldet | Get Profile |
| PUT | `/api/v1/profiles/{name}` | admin | Profil anlegen oder ersetzen (Aufbau wie GET; `install.pve_templates` = Proxmox-Template je Umgebung, z. B. {"1": 9000}). Passwörter wie im Formular: `install.password`, `install.users[].password`, `install.root.password |
| POST | `/api/v1/profiles/{name}/apply-time` | admin | NTP-Server und Zeitzone des Profils auf alle Hosts mit diesem Profil anwenden (Bauplan-NTP hat Vorrang). |
| POST | `/api/v1/profiles/{name}/clear-password` | admin | Passwort des Hauptbenutzers entfernen (Login nur noch per SSH-Key). |
| GET | `/api/v1/software` | viewer | Software nach Kategorie auf allen Hosts (optional nur eine Kategorie). |
| GET | `/api/v1/software/added` | viewer | Nachträglich installierte Pakete (nicht aus der Grundinstallation) mit Anzahl Hosts. |
| GET | `/api/v1/software/categories` | viewer | Categories List |
| POST | `/api/v1/software/categories` | admin | Software-Kategorie anlegen oder ändern; alle Hosts werden neu zugeordnet. |
| DELETE | `/api/v1/software/categories/{name}` | admin | Category Delete |
| GET | `/api/v1/windows/programs` | viewer | Win Programs |
| POST | `/api/v1/windows/programs` | admin | Win Program Save |
| DELETE | `/api/v1/windows/programs/{manager}/{package_id}` | admin | Win Program Delete |

## Inventar (gesamter Bestand)

| Methode | Pfad | Rolle | Zweck |
|---|---|---|---|
| GET | `/api/v1/accounts` | viewer | Konten aller Hosts nach Name. filter: login / admin / human / keys / risky / all; dazu SSH-Keys mit Fundorten. |
| GET | `/api/v1/certs` | viewer | Zertifikate aller Hosts nach Ablaufdatum (days = verbleibende Tage); q filtert Name, Host, Aussteller. |
| GET | `/api/v1/containers` | viewer | List Containers |
| GET | `/api/v1/cron` | viewer | Cronjobs/Timer aller Hosts, gleiche Einträge zusammengefasst. show: "" (ohne Skripte) / all / off. |
| GET | `/api/v1/drift` | viewer | Fleet Drift |
| GET | `/api/v1/files` | viewer | Letzte Änderungen an überwachten Dateien (alle Hosts), Muster und Anzahl überwachter Dateien. |
| DELETE | `/api/v1/files/patterns` | admin | Zurück zur Standardliste. |
| GET | `/api/v1/files/patterns` | viewer | Muster der überwachten Dateien (custom = eigene Liste statt Standard). |
| PUT | `/api/v1/files/patterns` | admin | Eigene Musterliste speichern (gilt ab dem nächsten Bericht der Agents). |
| GET | `/api/v1/kernels` | viewer | Kernel-Stände (Hosts je Kernel), ausstehende Kernel-Updates, Hosts mit ausstehendem Neustart. |
| GET | `/api/v1/metrics` | viewer | Prometheus-Metriken (Text-Format): Summen über alle Hosts, Proxmox, Jobs, Meldungen, Backups und – ohne ?hosts=0 – Reihen je Host und Container. Liste der Metriken: docs/monitoring.md. |
| GET | `/api/v1/network` | viewer | IP-Adressen nach Subnetz (mit Doppelbelegungen), DNS-Server, Gateways, offene Ports, Firewalls. Mit angebundenem IPAM je Adresse ``ipam_name`` und ``ipam_state`` (ok, name = anderer Name, missing = fehlt im IPAM), je Sub |
| GET | `/api/v1/packages` | viewer | Search Packages |
| GET | `/api/v1/packages/{name}` | viewer | Package Detail |
| GET | `/api/v1/search` | viewer | Suche über Hosts (Name, FQDN, IP, Machine-ID), IP-/MAC-Adressen, Pakete, Konten, Container und Dienste. |
| GET | `/api/v1/services/{name}` | viewer | Ein Dienst auf allen Hosts (Status, aktiviert). |
| GET | `/api/v1/summary` | viewer | Kennzahlen wie auf Übersicht und Dashboard. |

## Grundschutz, Sicherheitslücken, Zustand

| Methode | Pfad | Rolle | Zweck |
|---|---|---|---|
| GET | `/api/v1/baseline` | viewer | Grundcheck der Flotte (optional einer Hostgruppe): Punktzahl je Host, Verstöße je Prüfung, Ausnahmen. |
| GET | `/api/v1/vulns` | viewer | Bekannte Sicherheitslücken mit betroffenen Hosts (optional ?host=<id>&severity=high). |
| POST | `/api/v1/vulns/sync` | operator | Abgleich der Sicherheitsmeldungen im Hintergrund starten. |
| GET | `/api/v1/vulns/{advisory_id}` | viewer | Vulns Detail |

## Baupläne

| Methode | Pfad | Rolle | Zweck |
|---|---|---|---|
| GET | `/api/v1/plans` | viewer | Plans List |
| POST | `/api/v1/plans` | operator | Bauplan anlegen und starten – Aufbau wie im Formular (docs/bauplan.md), z. B. {"hostname": "web01", "method": "proxmox", "profile": "ubuntu-24.04", "network": {"ipv4": {"mode": "dhcp"}},  "proxmox": {"template": 9000, "n |
| GET | `/api/v1/plans/series/preview` | viewer | Welche Hostnamen und IPs eine Serie bekäme (nächste freie Nummern, wahlweise ab `start`, und Adressen) – legt nichts an. |
| DELETE | `/api/v1/plans/{plan_id}` | operator | Nur den Bauplan löschen – VM/Maschine bleiben unverändert (VM löschen: DELETE /vms/{id}). |
| GET | `/api/v1/plans/{plan_id}` | viewer | Plan Get |
| PUT | `/api/v1/plans/{plan_id}` | operator | Bauplan ändern wie im Formular „Bauplan bearbeiten“ (Aufbau wie POST /plans bzw. GET /plans/{id}). Nichts wird neu installiert (dafür …/rebuild bzw. …/reinstall). Passwörter: ohne neues `password` bleibt der bisherige Ha |
| POST | `/api/v1/plans/{plan_id}/ipam` | operator | Feste IPv4-Adresse des Bauplans im IPAM eintragen (Hostname, MAC, Bauplan). 409, wenn sie dort unter einem anderen Namen steht – dann wird nichts geändert. Gelöscht wird im IPAM nie etwas. |
| POST | `/api/v1/plans/{plan_id}/more` | operator | Weitere Hosts derselben Serie anlegen und starten: {"count": 2} – gleicher Bauplan, nächste Nummern und IPs. |
| POST | `/api/v1/plans/{plan_id}/rebuild` | operator | Proxmox-Maschine nach ihrem Bauplan komplett neu aufsetzen: alte VM (mit "backup": true vorher gesichert) löschen, Host entfernen, neu erstellen und komplett einrichten – gleicher Name, gleiche IP. Bei einer bestehenden  |
| POST | `/api/v1/plans/{plan_id}/reinstall` | operator | PXE/USB-Bauplan erneut verwenden: neues Einmal-Token (PXE: Neuinstallation vormerken, ISO: neuer Befehl). Proxmox-VMs: …/rebuild (löscht die alte VM und baut sie neu). Nicht für bestehende Hosts (Methode agent). |

## Proxmox

| Methode | Pfad | Rolle | Zweck |
|---|---|---|---|
| GET | `/api/v1/proxmox/capacity` | viewer | Arbeitsspeicher (Byte) und Kerne je Node und gesamt: von laufenden VMs genutzt, an sie vergeben, vorhanden. |
| GET | `/api/v1/proxmox/choices` | operator | Auswahllisten einer Umgebung (Standard: erste) für Baupläne/Vorlagen. |
| GET | `/api/v1/proxmox/clusters` | admin | List Clusters |
| POST | `/api/v1/proxmox/clusters` | admin | Create Cluster |
| DELETE | `/api/v1/proxmox/clusters/{cluster_id}` | admin | Delete Cluster |
| GET | `/api/v1/proxmox/clusters/{cluster_id}` | admin | Get Cluster |
| PUT | `/api/v1/proxmox/clusters/{cluster_id}` | admin | Update Cluster |
| POST | `/api/v1/proxmox/clusters/{cluster_id}/test` | admin | Verbindungstest wie „Speichern“ in der Weboberfläche. Fehler der Verbindung stehen in error (ok = false); endpoints prüft jede Node-Adresse einzeln ([{url, ok, error}]). |
| GET | `/api/v1/proxmox/firstboot-snippet` | admin | Cloud-Init-Snippet, das auf dem Snippet-Storage der Nodes liegen muss (enthält kein Geheimnis). |
| GET | `/api/v1/proxmox/health` | viewer | Zustand aller Proxmox-Umgebungen: Nodes, Storages (mit Prognose), ZFS, Ceph, Quorum, Zertifikate, Probleme. Je Node ausstehende Updates nur zur Anzeige: ``updates`` (Anzahl), ``update_list`` (package, old, new, origin, k |
| POST | `/api/v1/proxmox/health/check` | operator | Jetzt prüfen (sonst alle 5 Minuten); liefert die Probleme je Umgebung. |
| GET | `/api/v1/proxmox/health/settings` | viewer | Api Health Settings |
| PUT | `/api/v1/proxmox/health/settings` | admin | Grenzwerte: storage_warn/storage_crit (%), forecast_days, cert_days, mem_warn (%), load_factor, enabled. |
| GET | `/api/v1/proxmox/restores/{rid}` | viewer | Restore Status |
| GET | `/api/v1/proxmox/safety` | admin | Get Safety |
| PUT | `/api/v1/proxmox/safety` | admin | Set Safety |
| GET | `/api/v1/proxmox/snapshots/cleanup` | viewer | Snapshots zum Aufräumen: je VM die auffälligen – ``orphan`` (Plan gelöscht/geändert, wird nie mehr rotiert), ``stale`` (automatischer Update-Snapshot, der laut Aufbewahrung weg sein müsste), ``stuck`` (``vzdump`` einer a |
| GET | `/api/v1/proxmox/sync` | viewer | Zeitpunkt des letzten Abgleichs und Fehler je Umgebung. |
| POST | `/api/v1/proxmox/sync` | operator | Alle Umgebungen jetzt abgleichen (inkl. Details: MACs, Snapshots, Backups, Guest-Agent). |
| GET | `/api/v1/proxmox/vm-moves` | viewer | Umzüge (Node → Node und Umgebung → Umgebung), neueste zuerst; status läuft / Abgleich / fertig / fehlgeschlagen. |
| GET | `/api/v1/proxmox/vm-moves/{move_id}` | viewer | Get Move |
| GET | `/api/v1/proxmox/vm-templates` | operator | Alle VM-Vorlagen samt Konfiguration (auch abgeschaltete). |
| POST | `/api/v1/proxmox/vm-templates` | admin | Create Template |
| DELETE | `/api/v1/proxmox/vm-templates/{tid}` | admin | Delete Template |
| GET | `/api/v1/proxmox/vm-templates/{tid}` | operator | Get Template |
| PUT | `/api/v1/proxmox/vm-templates/{tid}` | admin | Nur übergebene Felder ändern sich. |
| GET | `/api/v1/proxmox/vms` | viewer | Alle VMs und Templates aller Umgebungen (auch fremde, nicht bestellte VMs) aus dem Inventar. |
| DELETE | `/api/v1/proxmox/vms/{cluster_id}/{vmid}` | admin | VM samt Festplatten und Snapshots löschen (läuft sie, wird sie erst gestoppt). confirm_name = Name der VM. |
| GET | `/api/v1/proxmox/vms/{cluster_id}/{vmid}` | viewer | Details einer VM: Status, Snapshots, Backups, Guest-Agent-Infos, Ping, Host und Bauplan. |
| POST | `/api/v1/proxmox/vms/{cluster_id}/{vmid}/actions` | operator | Vm Action |
| PUT | `/api/v1/proxmox/vms/{cluster_id}/{vmid}/adopted` | operator | VM ohne Agent in der Serverliste führen oder wieder herausnehmen; an der VM selbst ändert sich nichts. |
| PUT | `/api/v1/proxmox/vms/{cluster_id}/{vmid}/auto-start` | operator | Automatischer Start nach einem unerwarteten Ausfall: höchstens einmal je Ausfall, nur mit genug freiem Arbeitsspeicher auf dem Node, nicht nach dem Ausschalten über syschecker oder Proxmox. |
| POST | `/api/v1/proxmox/vms/{cluster_id}/{vmid}/backup` | operator | Einmalige Sicherung per vzdump: mit ``target1_id`` an dieses Sicherungsziel (auch extern, z. B. Restic auf der Storage Box; optional ``target2_id`` zusätzlich), sonst auf den Backup-Storage der Umgebung (Standard: erster |
| POST | `/api/v1/proxmox/vms/{cluster_id}/{vmid}/guest` | operator | Guest-Agent-Infos jetzt lesen – nur lesend, daher auch für fremde VMs. |
| PUT | `/api/v1/proxmox/vms/{cluster_id}/{vmid}/ip` | operator | Set Ip |
| POST | `/api/v1/proxmox/vms/{cluster_id}/{vmid}/migrate` | operator | Auf einen anderen Node derselben Umgebung verschieben (laufende VMs live, lokale Platten werden mitkopiert; Container mit kurzem Neustart). Läuft im Hintergrund; Stand unter GET /proxmox/vm-moves/{move_id}. |
| POST | `/api/v1/proxmox/vms/{cluster_id}/{vmid}/move` | admin | In eine andere Proxmox-Umgebung verschieben, z. B. von Test nach Produktion (Proxmox-Remote-Migration, von Proxmox als experimentell gekennzeichnet). Der Quell-Cluster verbindet sich dazu selbst mit dem Ziel-Node (Port 8 |
| POST | `/api/v1/proxmox/vms/{cluster_id}/{vmid}/rebuild` | admin | VM löschen und nach ihrem Bauplan neu erstellen (im Hintergrund, Fortschritt im Bauplan). |
| POST | `/api/v1/proxmox/vms/{cluster_id}/{vmid}/restore` | operator | VM aus einem Backup wiederherstellen (läuft im Hintergrund; Stand: GET /api/v1/proxmox/restores/{id}). |
| GET | `/api/v1/proxmox/vms/{cluster_id}/{vmid}/restores` | viewer | Letzte Wiederherstellungen dieser VM (auch als neue VM) mit Schritten und Ergebnis. |
| POST | `/api/v1/proxmox/vms/{cluster_id}/{vmid}/snapshots` | operator | Snapshot Create |
| DELETE | `/api/v1/proxmox/vms/{cluster_id}/{vmid}/snapshots/{name}` | admin | Snapshot Delete |
| POST | `/api/v1/proxmox/vms/{cluster_id}/{vmid}/snapshots/{name}/rollback` | admin | VM auf einen Snapshot zurücksetzen – alles danach Geänderte geht verloren. |
| PUT | `/api/v1/proxmox/vms/{cluster_id}/{vmid}/team` | operator | Team einer VM ohne Agent: bekommt die Meldungen zu Ausfall, Ping und Sicherung. Für VMs mit Agent gilt das Team der Maschine (409). |
| GET | `/api/v1/proxmox/vms/{cluster_id}/{vmid}/trends` | viewer | Verlauf einer VM. Mit Agent: die Werte des Hosts (wie ``/hosts/{id}/trends``); fremde VM ohne Agent: CPU und Arbeitsspeicher aus Proxmox, bei Containern auch die Platte, dazu die Antwortzeit. |
| GET | `/api/v1/vm-templates` | viewer | List Vm Templates |
| GET | `/api/v1/vms` | viewer | List Vm Orders |
| POST | `/api/v1/vms` | operator | Order Vm |
| DELETE | `/api/v1/vms/{plan_id}` | admin oder Besteller (operator) | Delete Vm Order |
| GET | `/api/v1/vms/{plan_id}` | viewer | Get Vm Order |
| POST | `/api/v1/vms/{plan_id}/actions` | operator | Vm Order Action |
| POST | `/api/v1/vms/{plan_id}/rebuild` | admin oder Besteller (operator) | Rebuild Vm Order |

## VM-Sicherung

| Methode | Pfad | Rolle | Zweck |
|---|---|---|---|
| GET | `/api/v1/vm-backup-targets` | admin | Sicherungsziele (Zugangsdaten nur als gesetzt/nicht gesetzt), mit „transfer“ (was je Lauf übertragen wird), „limits“ (Bandbreite, Upload-Zeitfenster) und bei externen Zielen dem Stand auf den Proxmox-Nodes mit Agent (nod |
| POST | `/api/v1/vm-backup-targets` | admin | Felder wie im Formular, z. B. {"name": "PBS", "type": "pve", "storage": "pbs"}, {"name": "Wasabi", "type": "s3", "via_storage": "offsite", "keep": 14, "s3_bucket": …} oder Restic auf einer Storage Box mit Passwort: {"typ |
| DELETE | `/api/v1/vm-backup-targets/{tid}` | admin | Target Delete |
| PUT | `/api/v1/vm-backup-targets/{tid}` | admin | Leere Geheimnisse behalten ihren bisherigen Wert. |
| PUT | `/api/v1/vm-backup-targets/{tid}/hetzner-token` | admin | Hetzner-API-Token für ein Ziel auf einer Storage Box hinterlegen und die Box gleich abfragen. -> {"ok", "error"} (ok=false: gespeichert, aber die Abfrage scheitert). |
| GET | `/api/v1/vm-backup-targets/{tid}/items` | admin | Was am externen Ziel liegt (vom Proxmox-Node nach jedem Sicherungslauf gemeldet): {"ts": Stand, "items": [{vmid, id, ts, name, size, raw, restore_commands}]}, neueste zuerst (raw: Rohabbilder – restore_commands setzt sie |
| POST | `/api/v1/vm-backup-targets/{tid}/nodes` | admin | Ziel per syschecker-Agent auf den Proxmox-Nodes einrichten – statt den Befehl zu kopieren. Je Node ein Job „Sicherungsziel auf dem Proxmox-Node einrichten“ (installiert höchstens rclone/restic/borgbackup, nie Updates). S |
| GET | `/api/v1/vm-backup-targets/{tid}/setup` | admin | Befehle zum Einrichten des Upload-Hooks auf den Proxmox-Nodes (enthalten Zugangsdaten). |
| GET | `/api/v1/vm-backup-targets/{tid}/space` | admin | Platz am externen Ziel (vom Proxmox-Node nach jedem Sicherungslauf gemeldet, Agent ab 0.11.24): ``state`` mit used (von den Sicherungen belegt), total/free (null, wenn das Ziel es nicht meldet, z. B. S3), pct, forecast_d |
| POST | `/api/v1/vm-backup-targets/{tid}/staging/clear` | admin | Zwischenablage eines externen Ziels leeren: löscht alle Sicherungen dort auf allen Nodes, auch von Hand zurückgeholte; am Ziel bleibt alles. 409, solange auf Proxmox eine Sicherung oder Wiederherstellung läuft. -> {ok, m |
| GET | `/api/v1/vm-policies` | viewer | Policies List |
| POST | `/api/v1/vm-policies` | admin | Policy Create |
| DELETE | `/api/v1/vm-policies/{pid}` | admin | Policy Delete |
| PUT | `/api/v1/vm-policies/{pid}` | admin | Policy Update |
| POST | `/api/v1/vm-policies/{pid}/run` | operator | Plan jetzt im Hintergrund ausführen; Ergebnis unter GET /vm-policies/{id}/runs. |
| GET | `/api/v1/vm-policies/{pid}/runs` | viewer | Letzte Läufe je VM, neueste zuerst: ok, Ergebnis, duration (Sekunden), uploaded und total (Byte bei externen Zielen: hochgeladen bzw. Größe der Sicherung; null = unbekannt). |

## Bereitstellung (PXE, Tokens, Freigabe)

| Methode | Pfad | Rolle | Zweck |
|---|---|---|---|
| GET | `/api/v1/pending` | admin | Registrierungen, die auf Freigabe warten. |
| POST | `/api/v1/pending/{pid}/{action}` | admin | action: approve / reject |
| GET | `/api/v1/provisioning/machines` | operator | Bekannte Maschinen (MAC -> Hostname/Profil) für die PXE-Installation; reinstall = beim nächsten Boot. |
| POST | `/api/v1/provisioning/machines` | operator | Maschine anlegen oder ändern (gleiche MAC = ändern). |
| DELETE | `/api/v1/provisioning/machines/{mac}` | operator | Machine Delete |
| POST | `/api/v1/provisioning/machines/{mac}/reinstall` | operator | Neuinstallation beim nächsten PXE-Boot vormerken (enable=false: aufheben). |
| POST | `/api/v1/provisioning/mobile-enroll` | operator | iPhone/iPad aufnehmen: Inhalt für einen QR-Code (``payload``, JSON mit Server-Adresse, CA-Fingerabdruck und Einmal-Token ``device_token``; ein Gerät, 7 Tage, Rolle Client). Die syschecker-App scannt ihn und wechselt in d |
| GET | `/api/v1/provisioning/tokens` | admin | Einmal-Registrierungstokens (ohne Token-Wert). |
| POST | `/api/v1/provisioning/tokens` | admin | Einmal-Token (label, profile, uses, hours) – der Wert steht nur in dieser Antwort. |
| POST | `/api/v1/provisioning/tokens/global/reveal` | admin | Globales Registrierungs-Token anzeigen (wie für Admins auf der Provisionierungs-Seite; wird protokolliert). |
| POST | `/api/v1/provisioning/tokens/rotate` | admin | Neues globales Registrierungs-Token (bereits angebundene Hosts laufen weiter). |
| DELETE | `/api/v1/provisioning/tokens/{token_id}` | admin | Enroll Token Revoke |

## Benutzer, Konto, Tokens

| Methode | Pfad | Rolle | Zweck |
|---|---|---|---|
| GET | `/api/v1/account` | angemeldet | Eigenes Konto. `timezone`: eingestellte Zeitzone ("" = automatisch: Browser bzw. Gerät), `effective_timezone`: für diese Anfrage gültige (Konto → Browser-Cookie → Server). |
| PATCH | `/api/v1/account` | angemeldet | E-Mail und Passwort ändern; braucht immer das aktuelle Passwort. Ein neues Passwort beendet alle Sessions (persönliche API-Tokens bleiben gültig). `theme` (Design: "", "light", "dark") und `language` (Sprache für Webober |
| GET | `/api/v1/account/2fa` | angemeldet | Stand der eigenen Zwei-Faktor-Anmeldung: method ("", totp, email), Pflicht für die Rolle, Wiederherstellungscodes. |
| POST | `/api/v1/account/2fa/disable` | angemeldet | Zwei-Faktor-Anmeldung ausschalten ({"password"}) – nicht, wenn sie für die Rolle Pflicht ist. |
| POST | `/api/v1/account/2fa/email/confirm` | angemeldet | Schritt 2: {"code"} aus der E-Mail → aktiv; liefert die Wiederherstellungscodes (nur jetzt). |
| POST | `/api/v1/account/2fa/email/start` | angemeldet | Code per E-Mail einrichten, Schritt 1: Code an die hinterlegte Adresse schicken. |
| POST | `/api/v1/account/2fa/recovery-codes` | angemeldet | Neue Wiederherstellungscodes ({"password"}); die alten verlieren ihre Gültigkeit. |
| POST | `/api/v1/account/2fa/totp/confirm` | angemeldet | Schritt 2: {"code"} aus der Authenticator-App → aktiv; liefert die Wiederherstellungscodes (nur jetzt). |
| POST | `/api/v1/account/2fa/totp/start` | angemeldet | Authenticator-App einrichten, Schritt 1: neues Geheimnis → {"secret", "otpauth_uri"} (als QR-Code anzeigen bzw. in der Authenticator-App öffnen). Danach mit einem Code bestätigen. |
| GET | `/api/v1/account/tokens` | angemeldet | Account Tokens |
| POST | `/api/v1/account/tokens` | angemeldet | Neues persönliches Token – der Wert steht nur in dieser Antwort. Höchstens die eigene (bzw. die Rolle des aufrufenden Tokens) und nie länger gültig als das aufrufende Token. |
| DELETE | `/api/v1/account/tokens/{token_id}` | angemeldet | Account Token Revoke |
| GET | `/api/v1/login-blocks` | admin | Wegen Fehlversuchen gesperrte Adressen. |
| POST | `/api/v1/login-blocks/unlock` | admin | Login Blocks Unlock |
| GET | `/api/v1/tokens` | admin | Alle persönlichen API-Tokens (ohne Token-Wert). |
| DELETE | `/api/v1/tokens/{token_id}` | admin | Tokens Revoke Any |
| GET | `/api/v1/users` | admin | Users List |
| POST | `/api/v1/users` | admin | username, password, role, email; optional Ablauf: expires_at (Unix-Sekunden) und expires_action (disable = deaktivieren, Vorgabe, oder delete = löschen). |
| DELETE | `/api/v1/users/{username}` | admin | Users Delete |
| GET | `/api/v1/users/{username}` | admin | Users Get |
| PATCH | `/api/v1/users/{username}` | admin | Rolle, E-Mail, gesperrt (disabled), neues Passwort, Hostgruppen, Sprache (de, en oder leer = Standard des Servers), Ablauf (expires_at in Unix-Sekunden, null = nie; expires_action: disable oder delete) – nicht genannte F |
| POST | `/api/v1/users/{username}/reset-2fa` | admin | Users Reset Mfa |
| POST | `/api/v1/users/{username}/unlock` | admin | Users Unlock |

## Einstellungen

| Methode | Pfad | Rolle | Zweck |
|---|---|---|---|
| GET | `/api/v1/notifications` | admin | Versandprotokoll der Benachrichtigungen (neueste zuerst). |
| GET | `/api/v1/settings/appupdates` | admin | Einstellungen (an/aus, Homebrew-Abgleich, Abstände winget_hours/cask_hours in Stunden, was als Lücke zählt, Muster-Liste) und Stand des Katalogs. |
| PUT | `/api/v1/settings/appupdates` | admin | Teiländerung, z. B. {"scope": "all"}, {"winget_hours": 2, "cask_hours": 2} (1–24) oder {"risky_patterns": "chrome\nfirefox"}. |
| GET | `/api/v1/settings/auth` | admin | Auth Get |
| PUT | `/api/v1/settings/auth` | admin | LDAP/SSO; ldap_bind_password und oidc_client_secret: leer = unverändert, „…_clear“: true löscht. |
| POST | `/api/v1/settings/auth/test` | admin | what: ldap (optional username/password einer Testanmeldung) / oidc (Discovery). |
| GET | `/api/v1/settings/backup` | admin | Backup Get |
| PUT | `/api/v1/settings/backup` | admin | enabled, time (HH:MM), keep_days, encrypt (off/offsite/all), passphrase (leer = unverändert). |
| GET | `/api/v1/settings/backup/offsite` | admin | Offsite Get |
| PUT | `/api/v1/settings/backup/offsite` | admin | Kopie am zweiten Ort (dir/sftp/smb/s3). sftp_key, smb_password, s3_secret_key: leer = unverändert. |
| POST | `/api/v1/settings/backup/offsite/{action}` | admin | keyscan (SFTP-Server-Schlüssel übernehmen) / test / copy_latest |
| GET | `/api/v1/settings/baseline` | admin | Baseline Get |
| PUT | `/api/v1/settings/baseline` | admin | {"disabled": [Prüfungen]} oder {"enabled": [Prüfungen]}; danach werden alle Hosts neu bewertet. |
| GET | `/api/v1/settings/cis` | viewer | ``level`` 1/2, ``workstation_for_clients`` (Clients mit dem Workstation-Profil), ``auto`` + ``interval_days`` + ``hour`` (Zeitplan), ``version`` und ``url`` des ComplianceAsCode-Releases; dazu der geladene Inhalt. |
| PUT | `/api/v1/settings/cis` | admin | Cis Settings Save |
| GET | `/api/v1/settings/clients` | viewer | Api Client Settings |
| PUT | `/api/v1/settings/clients` | admin | networks (Client-Netze, je Zeile/Komma ein CIDR), orphan_days (verwaist nach, Tage), job_days (Jobs verfallen nach, Tage), reboot_warn (Neustart-Vorwarnung, Minuten), reconnect_delay (Minuten nach dem Wiederkommen, bis e |
| GET | `/api/v1/settings/discovery` | admin | Einstellungen der Quellen, Geheimnisse nur als …_set. |
| PUT | `/api/v1/settings/discovery` | admin | Teiländerung, z. B. {"ad": {"enabled": true, "urls": "ldaps://dc1.firma.lan", "bind_dn": "…", "bind_password": "…", "base_dn": "DC=firma,DC=lan"}, "kea": [{"name": "dhcp-berlin", "url": "http://dhcp1.berlin:8000"}, {"nam |
| POST | `/api/v1/settings/discovery/test/{source}` | admin | Verbindung einer Quelle testen (ad, kea:<name>, opnsense:<name>; kea/opnsense allein bei genau einer Instanz): liest, übernimmt aber nichts. |
| GET | `/api/v1/settings/eol` | admin | Eol Get |
| PUT | `/api/v1/settings/eol` | admin | overrides: {"ubuntu 20.04": "2030-04-30"} (oder Text wie im Formular), sync_enabled: bool. |
| POST | `/api/v1/settings/eol/sync` | admin | Supportende-Daten jetzt von endoflife.date holen. |
| GET | `/api/v1/settings/forward` | admin | Forward Get |
| PUT | `/api/v1/settings/forward` | admin | splunk_token und http_header_value: leer = unverändert, „…_clear“: true löscht. |
| POST | `/api/v1/settings/forward/fingerprint/{target}` | admin | Zertifikats-Fingerprint des Ziels abrufen und fest hinterlegen (bitte mit dem Server vergleichen). |
| POST | `/api/v1/settings/forward/test/{target}` | admin | Forward Test |
| GET | `/api/v1/settings/health` | admin | Health Get |
| PUT | `/api/v1/settings/health` | admin | Grenzwerte (Teiländerung); danach werden alle Hosts neu bewertet. |
| GET | `/api/v1/settings/ipam` | admin | Einstellungen der IPAM-Anbindung, das Token nur als ``token_set``. |
| PUT | `/api/v1/settings/ipam` | admin | Teiländerung, z. B. {"enabled": true, "provider": "netbox" / "custom", "url": "https://netbox.firma.lan", "token": "…", "fingerprint": "", "register": true, "interval_minutes": 15}. Token leer = unverändert, ``token_clea |
| POST | `/api/v1/settings/ipam/test` | admin | Verbindung prüfen und gleich abgleichen. |
| GET | `/api/v1/settings/notify` | admin | Notify Get |
| PUT | `/api/v1/settings/notify` | admin | Teiländerung, z. B. {"email": {"enabled": true, "host": "smtp.firma.lan", "password": "…", "events": {"offline": true}}, "slack": {"webhook_url": "https://hooks…"}, "route_mode": "both"}. Je Kanal gilt events für Server  |
| POST | `/api/v1/settings/notify/test/{channel}` | admin | Notify Test |
| GET | `/api/v1/settings/provisioning` | admin | Provisioning Get |
| PUT | `/api/v1/settings/provisioning` | admin | default_profile, pxe_unknown_action (menu/install), global_enroll_enabled, host_approval. |
| GET | `/api/v1/settings/seclog` | admin | Einstellungen: sammeln an/aus, an die Log-Weiterleitung geben, Aufbewahrung, Schwelle für Fehlanmeldungen. |
| PUT | `/api/v1/settings/seclog` | admin | Teiländerung, z. B. {"forward": false} oder {"failed_threshold": 20}. |
| GET | `/api/v1/settings/server` | admin | Server Get |
| PUT | `/api/v1/settings/server` | admin | Neue Adresse übernehmen ({"url": …}); ist sie vom Server aus nicht erreichbar, nur mit "force": true. |
| POST | `/api/v1/settings/server/reset` | admin | Zurück auf SYSCHECKER_PUBLIC_URL (Agents werden nicht umgestellt). |
| POST | `/api/v1/settings/server/test` | admin | Server Test |
| GET | `/api/v1/settings/users` | admin | 2FA-Pflicht ab Rolle, globales API-Token an/aus und Standardsprache des Servers (de/en – für Konten ohne eigene Wahl, Benachrichtigungen an Kanäle und Dateien für Maschinen). |
| PUT | `/api/v1/settings/users` | admin | User Settings Save |
| GET | `/api/v1/settings/vulns` | admin | Vulns Settings Get |
| PUT | `/api/v1/settings/vulns` | admin | enabled, url (leer = Standardquelle). |
| GET | `/api/v1/settings/windows` | admin | Windows Get |
| PUT | `/api/v1/settings/windows` | admin | join_password: leer = unverändert, join_password_clear: true löscht. |

## Backups des Servers

| Methode | Pfad | Rolle | Zweck |
|---|---|---|---|
| GET | `/api/v1/backups` | admin | Backups List |
| POST | `/api/v1/backups` | admin | Backup sofort erstellen (inkl. Kopie an den zweiten Ort, falls eingerichtet). |
| GET | `/api/v1/backups/coverage` | viewer | Sicherungs-Übersicht: jede VM nach der 3-2-1-Regel – state ok / warn / crit / exempt / unknown, die einzelnen Prüfungen (plan, fresh, places, offsite, verified, restored) mit Begründung, Lücken als Text und Summen. |
| DELETE | `/api/v1/backups/{name}` | admin | Backups Delete |
| GET | `/api/v1/backups/{name}` | admin | Backups Download |

## Berichte, Exporte, Audit-Log

| Methode | Pfad | Rolle | Zweck |
|---|---|---|---|
| GET | `/api/v1/audit` | admin | Audit-Log (neueste zuerst), optional gefiltert nach Aktion (Präfix, z. B. `job.`) oder Benutzer. |
| GET | `/api/v1/exports` | viewer | Verfügbare Exporte (Kennung -> Beschreibung). |
| GET | `/api/v1/exports/{kind}` | viewer | Export als JSON (Spalten + Zeilen) oder CSV (`format=csv`), optional nur eine Hostgruppe (`group`), ein Host (`host_id`), nur Server bzw. Clients (`role=server/client`) oder Zeilen mit einem Suchtext (`q`). |
| GET | `/api/v1/reports/backup` | viewer | Sicherungsbericht eines Monats (`YYYY-MM`, Standard: Vormonat) als JSON oder PDF: Bewertung jeder VM nach der 3-2-1-Regel (Stand bei Erstellung), Sicherungsläufe, Prüfungen am Ziel und Wiederherstellungstests im Monat. |
| GET | `/api/v1/reports/patch` | viewer | Patch-Bericht eines Monats (`YYYY-MM`, Standard: Vormonat) als JSON, CSV oder PDF; `role` = server oder client (leer = beide, getrennt ausgewiesen in `by_role`). |

## Weitere

| Methode | Pfad | Rolle | Zweck |
|---|---|---|---|
| GET | `/api/v1/about` | viewer | Versionen: Server, Linux-, Windows- und macOS-Agent (mit Signatur-Status), Agent-Versionen im Einsatz. |
| GET | `/api/v1/alerts` | viewer | Alarme: ``status`` = active (offen und bestätigt) / open / acked / resolved / all. |
| GET | `/api/v1/alerts/{aid}` | viewer | Ein Alarm mit Ablauf (``log``: ausgelöst, gerufen, bestätigt, erledigt). |
| POST | `/api/v1/alerts/{aid}/ack` | viewer | Bestätigen („ich kümmere mich“): keine weitere Eskalation; die anderen Gerufenen erfahren, wer übernommen hat. |
| POST | `/api/v1/alerts/{aid}/resolve` | viewer | Als erledigt schließen (auch ohne vorheriges Bestätigen). |
| POST | `/api/v1/apps/catalog/sync` | admin | Homebrew-Katalog jetzt laden (sonst täglich, sobald es Macs gibt). |
| GET | `/api/v1/apps/outdated` | viewer | Veraltete Programme flottenweit, je Programm mit den betroffenen Rechnern (riskante zuerst). |
| POST | `/api/v1/apps/outdated/remind` | operator | {"name": "Google Chrome"}: die Benutzer aller Macs mit diesem veralteten Programm per Mitteilung erinnern. |
| POST | `/api/v1/apps/outdated/update` | operator | {"name": "Google Chrome"}: auf allen Windows-Rechnern mit diesem veralteten Programm per winget aktualisieren. |
| GET | `/api/v1/cis` | viewer | Flotte: je Linux-Host Erfüllungsgrad (``score`` in %, Ausnahmen zählen nicht), Profil, letzter Abgleich bzw. ``reason``, warum keiner möglich ist; ``top_failing`` = Regeln, die auf den meisten Hosts nicht erfüllt sind; ` |
| GET | `/api/v1/cis.csv` | viewer | Alle Regeln aller geprüften Hosts als Tabelle (Semikolon, Excel) – für Audits. |
| POST | `/api/v1/cis/content/download` | admin | Prüfinhalt der eingestellten Version von ComplianceAsCode laden (im Hintergrund, Fortschritt unter Jobs → Server). Archiv ~175 MB, SHA-512 wird geprüft. |
| POST | `/api/v1/cis/content/upload` | admin | Ohne Internet: ``scap-security-guide-<version>.zip`` oder ``ssg-<produkt>-ds.xml`` hochladen (Feld ``file``). |
| DELETE | `/api/v1/cis/content/{product}` | admin | Cis Content Remove |
| GET | `/api/v1/cis/exceptions` | viewer | Ausnahmen für alle Hosts (z. B. „AIDE setzen wir nicht ein“). |
| DELETE | `/api/v1/cis/exceptions/{rule}` | admin | Cis Global Exception Remove |
| PUT | `/api/v1/cis/exceptions/{rule}` | admin | Cis Global Exception Set |
| GET | `/api/v1/cis/rules/{product}/{rule}` | viewer | Regel im Detail: Beschreibung, Begründung, CIS-Nummer, Schwere und Behebungs-Skript (``fix``, Shell, aus ComplianceAsCode – erst prüfen, dann von Hand ausführen; syschecker führt es nicht aus). |
| POST | `/api/v1/cis/scan-all` | operator | Alle Linux-Hosts prüfen, die gehen und erreichbar sind (nicht doppelt; nie Proxmox-Nodes). |
| GET | `/api/v1/clients` | viewer | Clients mit Status (online / away = nicht verbunden), zuletzt gesehen und verwaist. Filter: connected, away, orphaned, security, vulns, reboot, windows, macos, linux. |
| GET | `/api/v1/clients/enroll` | admin | Client-Token und wie man es nutzt: GPO-Skript (Windows), Einzeiler (Linux, macOS – auch als MDM-Skript). |
| GET | `/api/v1/clients/gpo-script` | admin | GPO-Startskript (PowerShell, UTF-8 mit BOM) mit Server-Adresse, Client-Token und ggf. interner CA. |
| POST | `/api/v1/clients/push` | operator | Linux-Agent per SSH installieren (im Hintergrund); Ergebnis unter GET /clients/pushes/{id}. |
| POST | `/api/v1/clients/push/hostkey` | operator | Server-Schlüssel des Ziels (ssh-keyscan) mit Fingerprint – zum Bestätigen vor dem Push. |
| GET | `/api/v1/clients/push/key` | operator | Öffentlicher SSH-Schlüssel von syschecker (für authorized_keys auf den Linux-Clients). |
| POST | `/api/v1/clients/push/key/rotate` | admin | Neuen syschecker-SSH-Schlüssel für den SSH-Push erzeugen; danach auf den Clients in authorized_keys tauschen. Liefert den neuen öffentlichen Schlüssel. |
| GET | `/api/v1/clients/pushes` | viewer | Api Pushes |
| GET | `/api/v1/clients/pushes/{push_id}` | viewer | Api Push Get |
| GET | `/api/v1/clients/stats` | viewer | Kennzahlen der Clients (wie die Kacheln auf der Übersicht). |
| POST | `/api/v1/clients/token/rotate` | admin | Neues Client-Token (bisheriges wird ungültig; registrierte Hosts sind nicht betroffen). |
| GET | `/api/v1/discovery/devices` | viewer | Gefundene Geräte. Filter: unmanaged (ohne Agent), ad (im AD, ohne Agent), managed, ignored, foreign. |
| PATCH | `/api/v1/discovery/devices/{device_id}` | operator | Gerät ignorieren, als fremd markieren (wird nie angefasst, kein SSH-Push) oder zurück auf „neu“. |
| POST | `/api/v1/discovery/run` | operator | Alle eingeschalteten Quellen jetzt abgleichen (sonst im eingestellten Abstand). |
| GET | `/api/v1/discovery/sources` | viewer | Letzter Abgleich je Quelle (ok, Anzahl, Fehler). |
| GET | `/api/v1/git-sets` | viewer | Gemeinsame Projekte (dasselbe Repository auf mehreren Maschinen): Einstellungen, summary (state: current, mixed, behind, dirty, setup, error, unknown, empty; Zahl der Maschinen), roll (Aktualisieren nacheinander: state r |
| POST | `/api/v1/git-sets` | admin | Repository auf mehreren Maschinen gleich einrichten: {"url": "https://github.com/firma/shop.git", "host_ids": ["…"] (IDs oder Hostnamen) und/oder "groups": ["Webserver"], "path" (leer = /srv/<Name des Repositorys>), "rol |
| DELETE | `/api/v1/git-sets/{sid}` | admin | Gemeinsames Projekt auflösen: Die Projekte bleiben einzeln bestehen, mit ?projects=true werden auch sie nicht mehr verwaltet. Auf den Maschinen bleibt alles unverändert. |
| GET | `/api/v1/git-sets/{sid}` | viewer | Set Get |
| PUT | `/api/v1/git-sets/{sid}` | admin | Einstellungen für alle Maschinen auf einmal ändern (nicht url und path). |
| POST | `/api/v1/git-sets/{sid}/clone` | admin | Auf allen Maschinen klonen, auf denen das Projekt noch fehlt – nach dem Eintragen der Deploy-Keys oder nach einem Fehler. |
| POST | `/api/v1/git-sets/{sid}/hosts` | admin | Weitere Maschinen dazunehmen: {"host_ids": […], "groups": […]} – sie werden genauso eingerichtet. |
| POST | `/api/v1/git-sets/{sid}/{action}` | operator | action: check (abgleichen), pull (aktualisieren), run-script (nur Startskript) oder stop (Aktualisieren anhalten). pull geht nach der Einstellung rolling: nacheinander – die erste Maschine holt den neuesten Stand, alle w |
| GET | `/api/v1/health` | viewer | Betriebszustand aller Hosts wie die Seite Zustand → Betriebszustand: Meldungen (ohne ignorierte), Zähler je Art (kinds: disk, unit, cert, resource, patch, eol) und VMs ohne aktuelles Backup. |
| GET | `/api/v1/inventory` | viewer | Inventar aller Rechner (Filter role, os, Suche q). format=csv: Tabelle wie die Seite (Semikolon), Datum als JJJJ-MM-TT für andere Programme. |
| POST | `/api/v1/inventory/import` | admin | {"csv": "Name;Inventarnummer;Händler;Anschaffung;Garantie bis\npc-0815;INV-123;Muster IT;01.03.2024;01.03.2027"} – zugeordnet über Name oder Seriennummer. |
| GET | `/api/v1/ipam` | viewer | Letzter Abgleich mit dem IPAM: ``configured``, ``provider``, ``fetched_at``, ``error`` und ``networks`` (id, prefix, family 4/6, name, vlan, vlan_name, gateway, site, reserved, addresses [ip, name, description, mac]). |
| GET | `/api/v1/ipam/lookup` | viewer | Rückwärtsauflösung aus dem letzten Abgleich: Name, Beschreibung und Netz zu einer IPv4- oder IPv6-Adresse (``found: false``, wenn sie im IPAM nicht steht; ``network`` = Netz aus dem IPAM, in dem sie liegt). |
| GET | `/api/v1/ipam/networks/{network_id}/free` | operator | Nächste freie Adressen eines IPv4- oder IPv6-Netzes (frisch aus dem IPAM, ohne die in syschecker belegten), dazu ``family``, Präfixlänge, Gateway und VLAN – für Baupläne: ``network.ipv4.address`` bzw. ``network.ipv6.addr |
| POST | `/api/v1/ipam/sync` | operator | Netze und Adressen jetzt abgleichen (sonst im eingestellten Abstand) – erscheint unter Jobs. |
| GET | `/api/v1/oncall` | viewer | Wer gerade Dienst hat (``now``: Person, bis wann, Vertretung), die nächsten Schichten, Vertretungen, Zahl der offenen Alarme und die Einstellungen (ntfy-Themen nur für Admins). ``can_handle``: darf der Aufrufer bestätige |
| PUT | `/api/v1/oncall` | admin | Bereitschaft einrichten (nur angegebene Felder ändern sich). |
| POST | `/api/v1/oncall/overrides` | viewer | Vertretung eintragen (Operatoren und Mitglieder des Plans). |
| DELETE | `/api/v1/oncall/overrides/{oid}` | viewer | Vertretung löschen: Admins, wer sie eingetragen hat, oder die vertretende Person. |
| GET | `/api/v1/pbs` | viewer | Backup Server mit letztem Stand: Datastores (Belegung, Prognose, Prüf-Status, Gruppen mit letzter Sicherung), Prüf- und Sync-Aufträge, Probleme. Das Token-Geheimnis wird nie ausgegeben. |
| POST | `/api/v1/pbs` | admin | Backup Server anlegen: name, url (https://pbs:8007), token_id (benutzer@pbs!name), token_secret, optional fingerprint (sonst vom Server übernommen) und stale_days (Warnung, wenn eine VM so viele Tage nicht gesichert wurd |
| DELETE | `/api/v1/pbs/{sid}` | admin | Api Pbs Delete |
| PUT | `/api/v1/pbs/{sid}` | admin | Ändern; ein leeres token_secret behält das gespeicherte, fetch_fingerprint=true übernimmt den Fingerprint neu. |
| POST | `/api/v1/pbs/{sid}/check` | operator | Jetzt prüfen (sonst alle 5 Minuten mit der Proxmox-Überwachung). |
| GET | `/api/v1/seclog` | viewer | Sicherheitsprotokoll-Einträge der Hosts (neueste zuerst). Filter: host_id, kind, days (1, 7, 30). |
| POST | `/api/v1/service-access/template` | admin | Vorlage prüfen (Format „syschecker-service-access“, Version 1, siehe docs/dienstzugang.md) und die Felder daraus zurückgeben: `spec`, `packages`, `files`. Speichert nichts; `files` zeigt syschecker nur an. |
| GET | `/api/v1/setup` | admin | Einrichtung: Schritte mit erkanntem Stand (``done``), optionale Schritte, Fortschritt der Pflichtschritte und ob der Hinweis auf dem Dashboard ausgeblendet ist. |
| GET | `/api/v1/system/nodes` | viewer | Server und Datenbank: SQLite oder PostgreSQL, alle syschecker-Server mit Rolle, Version und Lebenszeichen, welcher davon aktiv ist (führt Zeitpläne und Sicherungen aus) und – bei PostgreSQL – die Replikation zur Standby- |
| GET | `/api/v1/system/sbom` | admin | Software-Stückliste (SBOM, CycloneDX 1.5 JSON) dieser Installation: Python-Pakete der Laufzeitumgebung, Betriebssystem-Pakete (Debian im Docker-Image) und die ausgelieferten Agents mit SHA-256 – für Grype, Trivy, Depende |
| GET | `/api/v1/system/update` | admin | Installierte Version, neuere Releases mit Changelog, ob der Updater läuft, Zustand eines Updates. |
| POST | `/api/v1/system/update` | admin | Update auf ein neueres Release anfordern: {"version": "0.14.0"}. Der Updater holt es innerhalb einer Minute ab (Datenbank sichern, Tag auschecken, neu starten, prüfen – bei einem Fehler zurück auf die vorige Version). La |
| PUT | `/api/v1/system/update/signers` | admin | Release-Schlüssel hinterlegen: {"keys": "ssh-ed25519 AAAA…"} (öffentliche SSH-Schlüssel, je Zeile einer). Der Updater übernimmt sie beim nächsten Lauf und installiert danach nur noch damit signierte Releases. Hat der Hos |
| POST | `/api/v1/system/updater-token` | admin | Neues Token für den Updater (ersetzt ein altes) – nur einmal im Klartext; für tools/install-updater.sh. |
| GET | `/api/v1/tasks` | viewer | Server-Aufgaben: was syschecker selbst ausführt (VM-Sicherungspläne, „Jetzt sichern“, Wiederherstellen, Umzug, VM-Aktionen, Snapshots, Backup von syschecker, Updates) – ohne Protokoll; ``status`` = running / success / fa |
| DELETE | `/api/v1/tasks/{task_id}` | admin | Fehlgeschlagene oder abgebrochene Server-Aufgabe samt Protokoll löschen (admin). 409, solange sie läuft, erfolgreich war oder zu ihr noch etwas aufzuräumen ist (Test-VM, geholte Datei). |
| GET | `/api/v1/tasks/{task_id}` | viewer | Eine Server-Aufgabe mit Ablauf-Protokoll: ``output`` als Text (Uhrzeiten in der Zeitzone des Kontos) und ``lines`` je Zeile ``{ts, text, level}`` (ts = Unix-Zeit oder null, level = error / warning / info) – für eine eige |
| POST | `/api/v1/tasks/{task_id}/cancel` | operator | Laufende Server-Aufgabe abbrechen – Sicherungspläne, „Jetzt sichern“, Snapshot-Pläne, Wiederherstellungstests. Eine laufende Proxmox-Sicherung (vzdump) wird gestoppt; Snapshot und Zurückspielen laufen zu Ende, danach hör |
| POST | `/api/v1/tasks/{task_id}/resolve` | operator | Fehlgeschlagene Server-Aufgabe als erledigt markieren (``resolved_by`` = wer). 409, wenn nicht fehlgeschlagen oder schon erledigt. |
| GET | `/api/v1/team-rules` | viewer | Automatische Zuordnung in ihrer Reihenfolge: Für Maschinen ohne eigenes Team und ohne Gruppe mit Team gilt die erste passende Regel. Innerhalb eines Merkmals reicht ein Treffer, mehrere Merkmale müssen alle zutreffen. |
| POST | `/api/v1/team-rules` | admin | Regel anlegen (kommt ans Ende), z. B. Standard-Team für Clients: {"team": "IT-Support", "roles": ["client"]}. |
| PUT | `/api/v1/team-rules/order` | admin | Reihenfolge setzen: {"ids": [3, 1, 2]}; nicht genannte Regeln bleiben dahinter. |
| DELETE | `/api/v1/team-rules/{rid}` | admin | Team Rule Delete |
| PUT | `/api/v1/team-rules/{rid}` | admin | Team Rule Update |
| GET | `/api/v1/update-guards` | viewer | Geprüfte Docker-/Git-Updates (neueste zuerst): state = snapshot / update / verify / rollback / recheck / ok / rolled_back / failed / cancelled, dazu Snapshot, Prüfungen, Job-IDs (Update, Prüfung, Prüfung nach dem Zurücks |
| POST | `/api/v1/updater/backup` | angemeldet | Für den Updater: vor dem Update die Datenbank sichern (wie Verwaltung → Sicherung). |
| GET | `/api/v1/updater/poll` | angemeldet | Für den Updater: ist ein Update angefordert? -> {"update": "0.14.0" / null, "current": "0.13.0"} (mit ``signers``, wenn Release-Schlüssel hinterlegt sind) |
| POST | `/api/v1/updater/status` | angemeldet | Für den Updater: Modus, verfügbare Releases mit Changelog und Fortschritt eines Updates ({"state": "running" / "ok" / "failed" / "rolled_back", "target", "message", "log"}). |
| GET | `/api/v1/vm-restore-tests` | viewer | Wiederherstellungstests (neueste zuerst), optional für eine VM: ok, Backup (volid, Zeit), Dauer, Ergebnis. |
| GET | `/api/v1/windows/prepare-template.ps1` | viewer | Skript, das eine Windows-VM als Vorlage vorbereitet (edition: win11 oder server) – wie der Download unter Verwaltung → Windows → Template vorbereiten. |
| GET | `/api/v1/windows/unattend.xml` | viewer | Antwortdatei für sysprep (edition: win11 oder server) – wie der Download unter Verwaltung → Windows → Template vorbereiten. |
| GET | `/ca.crt` | öffentlich | Öffentliches CA-Zertifikat (falls SYSCHECKER_CA_FILE gesetzt ist). |
| GET | `/install.sh` | Registrierungs-Token (Parameter) | Install Sh |
| POST | `/provision/firstboot` | Provisionierungs-/Bauplan-Token im Pfad | Meldung des Firstboot-Skripts einer Proxmox-VM: „start“ (erster Start erreicht, mit Netzwerkdaten) bzw. „failed“ (Agent nicht installiert, mit der Ausgabe des Skripts). Nur mit gültigem Bauplan-Token; landet im Protokoll |
| POST | `/provision/{token}/base-done` | Provisionierungs-/Bauplan-Token im Pfad | Ergebnis der Grundinstallation einer Maschine ohne Agent; verbraucht das Einmal-Token. |
| GET | `/provision/{token}/cloud-init/{profile}` | Provisionierungs-/Bauplan-Token im Pfad | Cloud Init |
| POST | `/provision/{token}/done` | Provisionierungs-/Bauplan-Token im Pfad | Install Done |
| GET | `/provision/{token}/hostname` | Provisionierungs-/Bauplan-Token im Pfad | Hostname |
| GET | `/provision/{token}/installer/{profile}` | Provisionierungs-/Bauplan-Token im Pfad | Installer-Typ eines Profils (für tools/build-autoinstall-iso.sh). Mit seed=plan-<id> zusätzlich die Kernel-Parameter für eine statische IP aus dem Bauplan (damit der Installer die Konfiguration laden kann). |
| GET | `/provision/{token}/ipxe` | Provisionierungs-/Bauplan-Token im Pfad | Einstiegspunkt für PXE: entscheidet anhand der MAC, ob installiert oder lokal gebootet wird. |
| GET | `/provision/{token}/ipxe/{profile}` | Provisionierungs-/Bauplan-Token im Pfad | Ipxe Profile |
| GET | `/provision/{token}/kickstart/{profile}/{mac}` | Provisionierungs-/Bauplan-Token im Pfad | Kickstart für Rocky/Alma/RHEL/Fedora (inst.ks=...). |
| GET | `/provision/{token}/late.sh` | Provisionierungs-/Bauplan-Token im Pfad | Late Sh |
| GET | `/provision/{token}/nocloud/{profile}/{mac}/meta-data` | Provisionierungs-/Bauplan-Token im Pfad | Nocloud Meta Data |
| GET | `/provision/{token}/nocloud/{profile}/{mac}/user-data` | Provisionierungs-/Bauplan-Token im Pfad | Nocloud User Data |
| GET | `/provision/{token}/nocloud/{profile}/{mac}/vendor-data` | Provisionierungs-/Bauplan-Token im Pfad | Nocloud Vendor Data |
| GET | `/provision/{token}/preseed/{profile}/{mac}` | Provisionierungs-/Bauplan-Token im Pfad | Debian-Preseed (preseed/url=...). |
