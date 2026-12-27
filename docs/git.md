# Git-Projekte auf Servern

Für Anwendungen, die auf einem Server als Git-Repository liegen (z. B. von GitHub): syschecker gleicht den Stand ab, zeigt an, ob es etwas Neues gibt, aktualisiert mit `git pull` und startet danach ein Skript (Dienst neu starten, Abhängigkeiten installieren …), auf Knopfdruck oder automatisch.

> Getestet mit echtem Git gegen ein lokales Repository (`tests/test_agent_git.py`, `tests/test_git_projects.py`, `tests/test_git_sets.py`). Nicht getestet gegen GitHub selbst, weil die Entwicklungsumgebung keinen Zugang dorthin hat.

## Einmal auf dem Server freigeben

Der Agent arbeitet nur in **freigegebenen Verzeichnissen** (`git_roots` in `/etc/syschecker/agent.conf`) – im Verzeichnis selbst oder in Repositories darunter. Ohne Freigabe lehnt er alle Git-Aufträge ab.

**Empfohlen: `/srv`** – laut Linux-Standard (FHS) der Ort für die Daten der Dienste, die der Server anbietet. Das Formular schlägt es vor. Das Verzeichnis muss **nicht existieren**: Fehlende Verzeichnisse legt der Agent beim Klonen selbst an (siehe unten).

**In syschecker (Admins):** *Server → Reiter Git → Verzeichnisse freigeben*, z. B. `/srv` oder mehrere – bis zu 10, je Verzeichnis ein Feld (*+ weiteres Verzeichnis*), z. B. `/srv`, `/var/www`, `/opt/apps`. Der Agent (ab Linux-Agent 0.11.1) trägt sie selbst als `git_roots` in seine agent.conf ein und meldet gleich danach die gefundenen Repositories. Ändern oder sperren (leer lassen) unter *Freigegebene Verzeichnisse*. Auch `/var` selbst lässt sich freigeben (ab Linux-Agent 0.11.18, ältere Agents aktualisiert syschecker vorher); beim Suchen nach Repositories überspringt der Agent dort Systemdaten wie `/var/lib/docker`, `/var/cache` und `/var/log`. Systemverzeichnisse wie `/`, `/etc`, `/usr`, `/root` lassen sich nicht freigeben. Jede Änderung steht im Audit-Log. Per API: `PUT /api/v1/hosts/{id}/git-roots` mit `{"roots": ["/srv", "/var/www"]}`; die Empfehlung steht in `GET /api/v1/hosts/{id}/git-projects` unter `found.recommended_root`.

Eine Kurzanleitung gibt es auch direkt in syschecker: Knopf **Anleitung** auf der Seite *Git-Projekte* und im Reiter *Git* jedes Servers.

**Von Hand auf dem Server** – z. B. wenn die Freigabe nur lokal möglich sein soll:

```ini
git_roots = /srv /opt/apps
```

Danach `sudo systemctl restart syschecker-agent`. Beim nächsten Bericht (spätestens nach 5 Minuten) zeigt der Server im Reiter **Git** alle Repositories unter diesen Verzeichnissen.

Soll der syschecker-Server die Freigabe **nicht** ändern können, auf dem Host `allowed_jobs` ohne `git_roots_set` setzen (z. B. `allowed_jobs = refresh, upgrade, git_status, git_pull, git_script`) – dann gilt nur, was lokal in agent.conf steht.

## Projekt binden oder beziehen

**Vorhandenes Repository:** *Server → Reiter Git → Gefundene Repositories → Binden*, oder *Projekt hinzufügen → Schon vorhanden* und das Verzeichnis eintragen. syschecker gleicht sofort ab und zeigt Branch, aktuellen Stand, ob es neue Commits gibt (`3 neu`) und ob lokal Dateien geändert wurden.

**Neu klonen:** *Projekt hinzufügen → Neu klonen*: Repository-Adresse, Verzeichnis unter `git_roots`, Startskript und Automatik; Name, Branch, Benutzer und Funktionsprüfung stehen unter *Weitere Einstellungen*. **Verzeichnis leer lassen** = erste Freigabe plus Name des Repositorys (`git@github.com:firma/shop.git` → `/srv/shop`); das Formular zeigt den Vorschlag im Feld, die API macht es genauso, wenn `path` fehlt. Als **Benutzer** am besten einen eigenen für die Anwendung (z. B. `deploy`); leer = Besitzer des übergeordneten Verzeichnisses, bei `/srv` also root. Öffentlich: `https://github.com/firma/app.git` – wird sofort geklont, ohne Schlüssel. Privat: `git@github.com:firma/app.git` – zuerst legt der Agent den Deploy-Key an, diesen bei GitHub eintragen (siehe unten), dann auf der Projektkarte **Eingetragen – jetzt klonen**.

Fehlende Verzeichnisse legt der Agent beim Klonen selbst an, aber nur innerhalb von `git_roots` (die freigegebene Wurzel eingeschlossen, z. B. `/var/www`). Zwischenverzeichnisse gehören root, das Zielverzeichnis dem Benutzer, als der Git läuft. Ein leeres, schon vorhandenes Zielverzeichnis ist erlaubt. Ist ein Projekt gebunden, das Verzeichnis aber noch kein Repository, zeigt die Karte „noch nicht geklont“ mit Feld für die Adresse und **Jetzt klonen**. Bis zum Klon wird es nicht automatisch abgeglichen, und fehlgeschlagene Abgleiche werden erst nach dem eingestellten Intervall wiederholt.

Lange Jobs (Klonen, Startskript, Updates) sendet der Agent ab Version 0.11.8 währenddessen Lebenszeichen, damit der Host nicht als offline gilt.

## Dasselbe Projekt auf mehreren Maschinen

Beispiel: Drei Webserver sollen dieselbe Webseite aus einem GitHub-Repository bekommen. Statt sie einzeln einzurichten, füllst du **ein** Formular aus: *Maschinen → Git-Projekte → Projekt auf mehreren Maschinen*.

1. **Repository:** die Adresse, `https://…` für öffentliche, `git@…` für private. Das Verzeichnis kann leer bleiben, dann ist es `/srv/<Name des Repositorys>`.
2. **Maschinen:** einzeln anhaken oder eine Hostgruppe mit einem Klick. Zur Auswahl stehen Linux-Maschinen mit Agent. Geschützte Proxmox-Nodes fehlen in der Liste, sie bekommen nie ein Projekt.
3. **Aktualisieren:** *eine nach der anderen* (Vorgabe) oder *alle gleichzeitig*. Darunter stehen Startskript und Automatik, unter *Weitere Einstellungen* Name, Branch, Benutzer und Funktionsprüfung. Alles gilt für alle Maschinen.

syschecker richtet auf jeder Maschine ein, was dort noch fehlt:

- **Git installieren**, wenn es laut Paketliste fehlt. Sind Paketänderungen auf der Maschine gesperrt, wird sie übersprungen und mit Grund genannt.
- **Verzeichnis freigeben** (`git_roots`), zusätzlich zu den vorhandenen Freigaben: `/srv` bei Zielen unter `/srv`, sonst das übergeordnete Verzeichnis.
- **Klonen.** Öffentliche Repositories sofort. Bei privaten legt jede Maschine zuerst ihren eigenen Deploy-Key an; die Projektseite zeigt alle Schlüssel untereinander mit Knopf zum Kopieren und Link zu GitHub. Alle eintragen, dann **Alle eingetragen – jetzt klonen**.

**Startskript gleich nach dem Klonen:** Ohne weiteren Haken läuft das Startskript erst beim nächsten neuen Stand. Mit *gleich nach dem ersten Klonen ausführen* startet es auf jeder Maschine, sobald das Klonen dort fertig ist – auch auf Maschinen, die später dazukommen. Dieser erste Lauf ist ein eigener Job (`git_script`); `$SYSCHECKER_OLD_HEAD` und `$SYSCHECKER_NEW_HEAD` sind dabei gleich, und die Funktionsprüfung läuft erst ab dem ersten Aktualisieren. Scheitert das Skript, steht die Maschine auf *fehlgeschlagen* und es gibt eine Meldung; der Klon bleibt.

Liegt das Repository auf einer Maschine schon im selben Verzeichnis, wird es übernommen und nicht neu geklont. Liegt dort etwas anderes, wird die Maschine übersprungen. Hast du das Projekt bisher nur auf einer Maschine, geht es von dort aus schneller: *Reiter Git → Mehr → Auf weitere Maschinen …* übernimmt alle Einstellungen.

**„Fester Stand, kein Branch“:** Auf der Maschine ist ein einzelner Commit oder ein Tag ausgecheckt. Ob es Neues gibt, ist so nicht feststellbar; `git checkout main` im Verzeichnis stellt den Branch wieder her. Beim Verzeichnis von syschecker selbst ist das der normale Zustand: Der Updater stellt es auf den signierten Stand des Releases. Aktualisiert wird es unter *Verwaltung → syschecker aktualisieren*, nicht als Git-Projekt.

**Projektseite:** Sie zeigt je Maschine Zustand und Commit, oben den Gesamtzustand: *überall gleich*, *neuer Stand verfügbar*, *unterschiedliche Stände*, *wird eingerichtet* oder *Fehler*. Hat eine Maschine schon einen neueren Commit als eine andere, steht dort *älterer Stand*. Unter *Mehr*: abgleichen, die jeweils andere Art zu aktualisieren, Startskript ausführen, Maschinen hinzufügen, Einstellungen, auflösen.

**Eine nach der anderen:** Die erste Maschine holt den neuesten Stand, führt das Startskript aus und durchläuft die Funktionsprüfung. Erst wenn alles in Ordnung ist, kommt die nächste, und zwar auf **genau denselben Commit**, auch wenn inzwischen neuere dazugekommen sind. Scheitert eine Maschine, hält syschecker an: Die übrigen bleiben auf dem alten Stand und laufen weiter. Nach der Korrektur im Repository wieder **Jetzt aktualisieren** – die gescheiterte Maschine kommt zuerst dran, ihr Startskript läuft auch ohne neuen Commit noch einmal. Nicht erreichbare Maschinen und solche mit lokalen Änderungen werden übersprungen und genannt.

**Automatisch:** Mit *automatisch aktualisieren* startet derselbe Ablauf von selbst, sobald ein Abgleich einen neuen Stand findet. Ein gescheiterter Commit wird nicht noch einmal automatisch versucht, erst ein neuerer. Mit *melden* gibt es **eine** Meldung für alle Maschinen statt einer je Maschine.

**Einstellungen** gibt es nur einmal: Änderungen gelten sofort für alle. Im Reiter *Git* der einzelnen Maschine steht statt der Einstellungen ein Verweis auf das gemeinsame Projekt. Soll eine Maschine abweichen, im Zeilenmenü (⋯) **Aus dem Projekt lösen**; das Projekt bleibt dort einzeln bestehen. **Auflösen** entfernt nur die Klammer oder auf Wunsch auch die einzelnen Projekte aus syschecker. Auf den Maschinen bleibt dabei immer alles, wie es ist.

**Grenzen:** Ein eigener Benutzer (z. B. `deploy`) muss auf allen Maschinen schon existieren. Repository und Verzeichnis lassen sich nachträglich nicht ändern. Kommt eine Maschine später in die Hostgruppe, bekommt sie das Projekt nicht von selbst, dafür gibt es *Maschinen hinzufügen*.

Per API:

```bash
# auf allen Maschinen der Gruppe „Webserver“ klonen, automatisch und nacheinander aktualisieren
curl -H "Authorization: Bearer $TOKEN" -X POST https://syschecker.firma.lan/api/v1/git-sets \
     -H 'content-type: application/json' \
     -d '{"url": "https://github.com/firma/webseite.git", "groups": ["Webserver"], "script": "deploy.sh", "script_clone": true, "action": "pull"}'
# jetzt aktualisieren
curl -H "Authorization: Bearer $TOKEN" -X POST https://syschecker.firma.lan/api/v1/git-sets/3/pull
```

## Zugang zu GitHub: https für öffentliche, SSH für private Repositories

| Repository | Adresse | Zugang |
|---|---|---|
| **öffentlich** | `https://github.com/firma/app.git` | nichts nötig – Abgleichen, Aktualisieren und Klonen gehen direkt |
| **privat** | `git@github.com:firma/app.git` (SSH) | **Deploy-Key** – Pflicht, https geht hier nicht |

Benutzername, Passwort oder Token nimmt syschecker **nicht** an – weder im Formular noch in der Adresse (`https://user:token@…` wird abgelehnt). Sie stünden sonst im Klartext in Jobs, Protokollen und Exporten. Ein privates Repository an einer https-Adresse scheitert deshalb mit `could not read Username for 'https://github.com'`; syschecker zeigt dann den Hinweis, auf SSH umzustellen.

**Deploy-Key einrichten (private Repositories):** Der Agent legt je Projekt einen eigenen SSH-Schlüssel an (`~benutzer/.ssh/syschecker_git_<projekt>`). **Der private Schlüssel verlässt den Server nie.**

1. Beim Klonen mit SSH-Adresse entsteht der Schlüssel von selbst. Bei einem vorhandenen Projekt: auf der Projektkarte *Mehr → Deploy-Key anlegen*. Hängt es noch an einer `https://…`-Adresse, heißt der Punkt *Repository ist privat: auf SSH umstellen …* – syschecker stellt die Adresse dann gleich mit um.
2. Den angezeigten öffentlichen Schlüssel bei GitHub eintragen: *Repository → Settings → Deploy keys → Add deploy key* (der Link steht direkt daneben), **ohne** „Allow write access“.
3. *Mehr → Abgleichen*. Der Schlüssel ist im Repository hinterlegt (`git config core.sshCommand`) – auch ein normales `git pull` auf dem Server nutzt ihn.

Private Repositories bei GitLab, Gitea oder Bitbucket gehen genauso (dort heißt es ebenfalls „Deploy key“).

## Aktualisieren und Startskript

**Aktualisieren** holt den neuen Stand und spult vor (`git fetch`, dann `git merge --ff-only`) – wie `git pull --ff-only`, stört sich aber nicht daran, wenn gleichzeitig ein anderer Vorgang im selben Verzeichnis holt (ab Linux-Agent 0.11.36). syschecker verweigert das (und ändert nichts), wenn

- Dateien lokal geändert wurden. Dann zuerst einchecken oder verwerfen (`git status`);
- ein anderer Branch ausgecheckt ist als eingetragen oder gar keiner (einzelner Commit, Tag);
- die Stände auseinandergelaufen sind (kein Fast-Forward möglich);
- es das Projekt **syschecker selbst** ist und gerade Sicherungen, Wiederherstellungen oder Umzüge laufen – das Startskript startet syschecker neu und bräche sie ab. Dann wird „Aktualisieren“ **eingereiht**: Ein kurzer Hinweis nennt, was läuft; der Job steht unter *Jobs* als „wartet bis fertig ist: … – geplant, startet danach automatisch“ und geht an den Agent, sobald nichts mehr läuft. Abbrechen lässt er sich dort wie jeder wartende Job (API: `queued`/`waiting_for` in der Antwort; `{"force": true}` startet sofort).

Danach läuft das **Startskript**, standardmäßig nur bei neuem Stand, auf Wunsch immer und auf Wunsch auch gleich nach dem ersten Klonen (Haken beim Anlegen, API: `script_clone`). Unabhängig davon startet der Knopf **Startskript ausführen** auf der Projektkarte (API: `POST /api/v1/git-projects/{id}/run-script`, Rolle Operator) das Skript sofort auf dem aktuellen Stand, auch ohne neuen Stand – z. B. direkt nach dem Klonen oder zum erneuten Ausrollen. Dabei wird **nichts geholt**: eigener Job-Typ `git_script` (ab Agent 0.11.10). Ältere Agents aktualisiert syschecker vorher. Gelingt das nicht, schlägt der Auftrag mit Hinweis fehl – ein alter Agent bekommt ihn nie und kann deshalb nicht versehentlich einen Pull machen. Lokale Änderungen oder ein anderer Branch blockieren das Startskript nicht.

**Neue Commits ansehen und nur bis zu einem Commit aktualisieren:** Hat der Server neue Commits, listet die Projektkarte sie auf (neueste zuerst, bis zu 50): Stand mit Link zu GitHub/GitLab/Gitea, Betreff, Autor, Zeit und geänderte Dateien (A = neu, M = geändert, D = gelöscht). **bis hierher** holt diesen Commit und alle älteren darunter (`git merge --ff-only <commit>`), die neueren bleiben draußen. Ein einzelner Commit aus der Mitte lässt sich nicht allein holen, weil Commits aufeinander aufbauen. Danach läuft das Startskript wie beim Aktualisieren. Per API: `POST /api/v1/git-projects/{id}/pull` mit `{"target": "<commit>"}`, die Liste steht in `status.incoming`. Beides braucht Agent 0.11.9 – ältere Agents aktualisiert syschecker vorher automatisch.

Regeln für das Startskript:

- eine Datei **im Repository**, relativ angegeben (`deploy.sh`, `scripts/restart.sh`), **eingecheckt** und **ausführbar** (`chmod +x deploy.sh && git add deploy.sh && git commit`);
- läuft im Repository-Verzeichnis als derselbe Benutzer wie Git – oder als root, wenn beim Projekt „als root ausführen“ angehakt ist (siehe unten) –, mit Zeitlimit (Standard 600 s, bis 3600 s);
- bekommt `SYSCHECKER_OLD_HEAD`, `SYSCHECKER_NEW_HEAD` und `SYSCHECKER_REPO` als Umgebungsvariablen.

Beispiel `deploy.sh` für eine Node.js-Anwendung als systemd-Dienst:

```sh
#!/bin/sh
set -e
npm ci --omit=dev
sudo systemctl restart meine-app      # dafür in /etc/sudoers.d/meine-app: deploy ALL=(root) NOPASSWD: /bin/systemctl restart meine-app
```

Alles, was das Skript tun soll, steht also im Repository und ist im Git-Verlauf nachvollziehbar. syschecker selbst führt keine beliebigen Befehle aus.

**Startskript als root:** Braucht das Skript root – z. B. ein Installationsskript mit Docker oder `systemctl` –, beim Projekt **„als root ausführen“** anhaken. Dann läuft nur das Startskript als root, `git` selbst weiter als Besitzer des Repos. Beispiel: syschecker aktualisiert seine eigene Testinstallation mit Startskript `tools/test-install.sh` und diesem Haken. **Achtung:** Wer in das Repository pushen darf, kann damit Befehle als root auf dem Server ausführen – nur für eigene, geschützte Repositories. Der Haken steht im Audit-Log und auf der Projektkarte („als root“).

**Funktionsprüfung nach dem Aktualisieren:** Beim Projekt unter *Funktionsprüfung* eintragen, was danach funktionieren muss – eine Prüfung pro Zeile: `url https://localhost/health` (Antwort unter 400), `service meine-app`, `port 443`, `container meine-app-1`. Zusätzlich prüft syschecker immer alle Dienste, die vorher liefen. Ist der Server eine Proxmox-VM, entsteht vor dem Pull ein Snapshot: Prüfung bestanden → Snapshot gelöscht; nicht bestanden → Snapshot zurückgespielt, noch einmal geprüft und gemeldet, und dieser Stand wird nicht automatisch erneut gezogen. Details: [Geprüftes Update](proxmox.md#geprüftes-update-für-docker-und-git-snapshot-funktionsprüfung-zurückspielen). Per API: Feld `checks` beim Anlegen/Ändern des Projekts.

## Automatisch

Je Projekt:

| Einstellung | Bedeutung |
|---|---|
| **Abgleichen** | aus, alle 5/15 Minuten, stündlich, alle 6 Stunden, täglich (`git fetch`) |
| **Bei neuem Stand** | *nur anzeigen* · *melden* (Ereignis „Git-Projekt: neuer Stand“, einmal je neuem Commit) · *automatisch aktualisieren* (pull + Startskript; nicht bei lokalen Änderungen) |

Meldungen (Benachrichtigungen, App, Syslog/SIEM): **neuer Stand** (Info), **aktualisiert** (ok), **fehlgeschlagen** (kritisch, mit den letzten Zeilen der Ausgabe). **Automatische Abgleiche** sind gegen kurze Aussetzer (DNS, Firewall mit wechselnder IP, Netz) gepuffert: Scheitert einer, versucht syschecker es nach 1 und nach 3 Minuten erneut; diese Versuche stehen im Job-Protokoll grau als *wiederholt*. Erst der **dritte Fehlschlag in Folge** gilt als Fehler und wird gemeldet („Abgleich (3 Versuche) fehlgeschlagen“). Von Hand gestartete Aktionen (Abgleichen, Aktualisieren, Startskript) melden einen Fehler sofort. Ist der Server offline, wartet der Abgleich, bis er wieder da ist; es stapeln sich keine Aufträge.

**Ein Git-Job zur Zeit je Projekt:** Noch einmal **Abgleichen**, während schon ein Abgleich läuft oder wartet, ist kein Fehler: Ein Hinweis nennt den laufenden Abgleich (Nummer, seit wann), es entsteht kein zweiter Job (API: dessen `job_id` mit `already: true`). Ein Abgleich, der noch **wartet** (z. B. weil der Server sich gerade nicht meldet), blockiert nichts: Aktualisieren, Startskript oder ein Abgleich von Hand ersetzen ihn – der wartende wird abgebrochen, die Aktion holt den Stand ohnehin. Läuft dagegen schon ein Git-Job oder wartet ein Aktualisieren/Startskript, nennt die Meldung ihn mit Nummer, Art, Alter und Grund („Für dieses Projekt wartet schon ein Git-Job: #12 Git-Projekt aktualisieren, seit 3 h; wartet darauf, dass app01 sich meldet“); unter *Jobs* lässt er sich abbrechen. Per API: Status 409 mit diesem Text. „Git-Abgleiche ausblenden“ unter *Jobs* blendet nur **abgeschlossene** Abgleiche aus – wartende und laufende bleiben sichtbar, ebenso ältere wartende Jobs jenseits der letzten 300.

**Laufende Jobs:** Solange für ein Projekt ein Abgleich, ein Update, das Startskript, das Klonen oder das Anlegen des Deploy-Keys läuft oder wartet, zeigt die Karte statt des Stands „wird aktualisiert …“, „Startskript läuft …“ usw. (Klick öffnet das Job-Protokoll). „Jetzt abgleichen“, „Aktualisieren“, „Startskript ausführen“ und die Commit-Knöpfe sind so lange ausgegraut; ein nur wartender automatischer Abgleich sperrt nichts. Die API liefert dasselbe im Feld `busy` (`job_id`, `type`, `status`, `label`, sonst `null`).

Übersicht aller Projekte auf allen Servern: *Maschinen → Git-Projekte*. Die Kacheln oben filtern (z. B. „neuer Stand verfügbar“). Mit den Häkchen und den Knöpfen darüber geht es für mehrere Projekte auf einmal: **Abgleichen**, **Startskript ausführen** (auf dem aktuellen Stand, holt nichts) oder **Aktualisieren + Startskript** (`git pull`, danach das Startskript wie eingestellt). Projekte mit laufendem Git-Job (ein nur wartender Abgleich zählt nicht), ohne Startskript oder ohne Berechtigung werden übersprungen und genannt. Per API: `POST /api/v1/git-projects/bulk` mit `{"ids": [1, 2], "action": "pull" | "run-script" | "check"}`.

Neue Commits fallen auch ohne diese Seite auf: In der Server- und Client-Liste steht in der Spalte „Updates“ **⇣ n Git**, auf der Host-Seite oben „neue Commits in n Git-Projekt(en)“ und der Reiter „Git“ ist hervorgehoben. Das Dashboard zeigt die Kachel „Git-Projekte mit neuen Commits“.

## Rechte

| Rolle | darf |
|---|---|
| Betrachter | Projekte und Stand ansehen |
| Operator | abgleichen und aktualisieren, auch gemeinsame Projekte (nur Server seiner Hostgruppen) |
| Admin | Projekte binden, klonen, auf mehreren Maschinen einrichten, Deploy-Key, Startskript und Automatik einstellen, entfernen |

„Entfernen“ beendet nur die Verwaltung in syschecker. Auf dem Server bleibt alles unverändert (Repository, Schlüssel, `core.sshCommand`).

## API

Alle Endpunkte unter *Git-Projekte* in [api.md](api.md), z. B.:

```bash
# Projekt binden, automatisch alle 15 min abgleichen und bei neuem Stand aktualisieren
curl -H "Authorization: Bearer $TOKEN" -X POST https://syschecker.firma.lan/api/v1/hosts/$HOST/git-projects \
     -H 'content-type: application/json' \
     -d '{"path": "/srv/shop", "script": "deploy.sh", "interval_min": 15, "action": "pull"}'
# jetzt aktualisieren (z. B. aus einer CI-Pipeline im Firmennetz)
curl -H "Authorization: Bearer $TOKEN" -X POST https://syschecker.firma.lan/api/v1/git-projects/7/pull
```

## Netzwerk

Der **Server mit dem Projekt** braucht ausgehend Zugang zum Git-Server: GitHub per SSH `github.com:22`, per HTTPS `github.com:443`. GitHub nutzt viele wechselnde Adressen – in der Firewall am einfachsten das ganze Netz von GitHub freigeben (AS36459; die Adressen stehen auch unter `https://api.github.com/meta`, Schlüssel `git`). Nur wenn Port 22 gesperrt, 443 aber offen ist: SSH geht auch über `ssh.github.com:443` (in `~/.ssh/config` `Hostname ssh.github.com` und `Port 443`). Der syschecker-Server selbst spricht nicht mit GitHub.

**Wenn die Firewall beim ersten Verbindungsaufbau hakt** (z. B. weil sie eine Freigabe nach AS oder Adressliste erst auflöst): Der Agent gibt einen Verbindungsaufbau nach 20 Sekunden auf und versucht es bei Verbindungsfehlern nach 10 und 30 Sekunden mit einer neuen Verbindung noch einmal – nicht bei abgelehntem Schlüssel oder fehlendem Repository (ab Linux-Agent 0.11.34). Scheitert ein automatischer Abgleich trotzdem, wiederholt der Server ihn nach 1 und nach 3 Minuten; gemeldet wird erst, wenn auch das nicht klappt.
