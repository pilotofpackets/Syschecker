# Changelog

Alle nennenswerten Änderungen an syschecker. Format nach [Keep a Changelog](https://keepachangelog.com/de/1.1.0/),
Versionen nach [Semantic Versioning](https://semver.org/lang/de/). Ein Release ist ein Git-Tag `vX.Y.Z`
(`tools/release.sh`); installierte Server zeigen neue Releases unter *Verwaltung → syschecker aktualisieren*.
Die Agent-Versionen laufen getrennt (siehe jeweils „Agent“).

## [Unveröffentlicht]

## [0.19.0] – 2027-01-02

### Neu
- **Team für VMs ohne Agent:** auf der VM-Seite oder für alle auf einmal unter *Teams → VMs zuordnen*. Das Team bekommt die
  Meldungen zu Ausfall, Ping und Sicherung. Kommt später ein Agent dazu, übernimmt die Maschine das Team.
- **Bereitschaft: eigene Auswahl für Clients.** Damit ruft z. B. ein Notebook mit voller Platte nachts niemanden mehr.
  Ohne eigene Auswahl bleibt alles wie bisher.
- **App:** Mitteilungen zu Clients lassen sich je Gerät abschalten (API: `push_clients`).
- **Git-Projekte:** Die Übersicht zeigt, wann zuletzt geprüft wurde und wann der nächste Abgleich kommt.

### Geändert
- **syschecker aktualisieren** übersichtlicher: Der Knopf steht oben, die Änderungen sind lesbar formatiert, und die Angaben
  zum Updater haben einen eigenen Kasten.

### Behoben
- **Seite während eines Updates:** Sie aktualisiert sich jetzt wirklich selbst, auch über den Neustart hinweg. Bisher blieb
  sie stehen, bis man sie von Hand neu lud.
- Nach *Auf … aktualisieren* stand dort bis zu einer Minute lang noch das Protokoll des vorigen Updates.

## [0.18.0] – 2027-01-02

Linux-Agent 0.11.40. Den neuen Agent brauchen nur Hosts, auf denen du einen Dienstzugang anlegen willst.

**Sicherheit:** Mit diesem Agent können Admins Skripte auf Linux-Hosts ablegen, die als root laufen. Wer das auf einem Host
nicht will, trägt dort `allow_service_scripts = false` in die agent.conf ein. Auf Proxmox-Nodes geht es nie.

### Neu
- **Dienstzugang:** ein eingeschränktes Linux-Konto, mit dem sich ein anderes System per SSH anmeldet und genau einen
  festgelegten Befehl ausführen darf, auf Wunsch als root. Am Host unter *Konten*, in Profilen und Bauplänen und über die
  API; nur Admins. Vor dem Anwenden zeigt eine Vorschau Konto, Schlüsselzeile, sudo-Regel und Skript. Andere Systeme
  können die Angaben als Vorlage liefern. Das Skript legt syschecker selbst ab; `allow_service_scripts = false` in der
  agent.conf schaltet das auf einem Host ab. Abweichungen erscheinen am Host und im Grundcheck. Braucht den Linux-Agent
  0.11.40, nie auf Proxmox-Nodes. Anleitung: [dienstzugang.md](docs/dienstzugang.md).

## [0.17.4] – 2027-01-02

Linux-Agent 0.11.39. **Nach dem Update:** auf den Linux-Servern *Nur den Agent aktualisieren*, auch auf den Proxmox-Nodes.
Danach Sicherungsziele mit Borg einmal auf den Nodes neu einrichten.

### Neu
- **VMs automatisch wieder starten:** Geht eine VM unerwartet aus, startet syschecker sie wieder – nur für VMs, bei denen
  es eingeschaltet ist (*Virtuelle Maschinen → Automatischer Start* oder auf der VM-Seite). Einmal je Ausfall, frühestens
  6 Stunden nach dem letzten automatischen Start und nur mit genug freiem Arbeitsspeicher auf dem Node. Über syschecker
  oder Proxmox ausgeschaltete VMs bleiben aus. Jeder Start steht unter *Jobs*, das Ergebnis in der Meldung.
  API: `PUT /api/v1/proxmox/vms/{cluster_id}/{vmid}/auto-start`.
- **Inventar: Händler** – wo ein Gerät gekauft wurde, im Fenster *Inventardaten*, in Liste, Suche, CSV-Export und -Import
  und über die API (`supplier`). Schon eingetragene Händler werden vorgeschlagen. Das Anschaffungsdatum steht jetzt auch
  in der Liste.

### Geändert
- **Jedes Datum als TT.MM.JJJJ**, immer mit Jahr (englische Oberfläche: JJJJ-MM-TT): Seiten, Diagramme, Protokolle,
  Zeitpläne, PDF-Berichte und Exporte (CSV, Excel). Auch Eingabefelder: Vorher entschied dort die Sprache des Browsers,
  z. B. MM/DD/YYYY; jetzt eintippen (auch `1.3.2024` oder `01032024`) oder über den Kalender-Knopf wählen. JSON der API,
  `/api/v1/inventory?format=csv`, Dateinamen und Snapshot-Namen bleiben bei JJJJ-MM-TT, damit andere Programme und die
  Sortierung weiter funktionieren.

### Behoben
- **Entsperren stellt „SSH-Anmeldung mit Passwort“ wieder her:** Bis 0.17.2 entfernte das Sperren eines Benutzers auch
  diese Freigabe, und nach dem Entsperren fehlte sie. Seit 0.17.3 bleibt sie beim Sperren erhalten; jetzt kommen auch die
  früher verlorenen zurück – beim Entsperren von selbst, sonst mit einem Knopf im Reiter *Konten*.
- **Benutzer bearbeiten** zeigt bei *sudo* und *SSH-Anmeldung mit Passwort* den jetzigen Stand statt nur „unverändert“.

### Sicherheit
- **Clients-Seite:** Ein präparierter Link (`/clients?filter=…`) konnte im Dialog *Exportieren* fremdes JavaScript mit den
  Rechten der angemeldeten Person ausführen. Unbekannte Filter werden jetzt ignoriert, Werte im Skript sicher kodiert.
- **Operatoren mit Hostgruppen** konnten an einigen Stellen auch fremde Hosts steuern: bestehende Zeitpläne und
  Rollouts für alle Hosts ausführen, ändern oder löschen, Baupläne und PXE-Einträge fremder Maschinen zur
  Neuinstallation vormerken und über die API VMs ein- und ausschalten (`/api/v1/vms/{id}/actions`), ihren
  automatischen Start, ihre IP und ihren Platz in der Serverliste ändern oder einen VM-Sicherungsplan mit fremden VMs
  starten. Überall gilt jetzt dieselbe Prüfung wie bei Jobs. Admins und Operatoren ohne Gruppen sind nicht betroffen.
- **Borg mit Passphrase** sichert nie mehr in ein unverschlüsseltes Repository. Bisher hätte jemand mit Zugriff auf den
  Backup-Server das Repository gegen ein unverschlüsseltes austauschen können; die nächste Sicherung wäre im Klartext dort
  gelandet. Jetzt bricht sie mit einer Meldung ab. Auch beim Einrichten fällt ein vorhandenes unverschlüsseltes Repository
  auf. Agent 0.11.39; Ziele mit Borg danach einmal auf den Nodes neu einrichten.
- **SSH-Befehl zum Kopieren** (*Server → Übersicht*): Adresse und Benutzer meldet der Agent. Ein übernommener Host konnte
  dort Shell-Zeichen unterbringen; jetzt werden nur echte IP-Adressen, Host- und Benutzernamen übernommen.
- Tokens mit Umlauten o. ä. ergaben einen Serverfehler (HTTP 500) statt „ungültig“. Links zu Sicherheitsmeldungen aus
  einem eigenen OSV-Spiegel müssen mit `http(s)://` beginnen.
- **Beispielpasswort nie übernehmen:** Blieb beim ersten Start der Platzhalter aus `deploy/.env.example` oder den
  Anleitungen stehen, galt er als Admin-Passwort. Jetzt erzeugt syschecker dann eines und schreibt es einmal ins Protokoll.
  Bestehende Installationen ändern sich nicht – wer den Platzhalter noch nutzt, bitte unter *Mein Konto* ändern.

## [0.17.3] – 2026-12-28

Linux-Agent 0.11.38. **Nach dem Update:** auf den Linux-Servern *Nur den Agent aktualisieren*, auch auf den Proxmox-Nodes.

### Neu
- **Alarm, wenn eine VM plötzlich aus ist** („VM läuft unerwartet nicht mehr“, kritisch): auch für VMs ohne Agent und
  ohne bekannte IP. Ausgeschaltet über syschecker oder Proxmox zählt nicht als Alarm; die VM-Seite zeigt, wer es war. Die
  Meldung nennt, was syschecker zu der Zeit auf Proxmox tat. Läuft sie wieder, folgt eine Entwarnung.
- **Virtuelle Maschinen → Arbeitsspeicher und Kerne:** unten auf der Seite steht je Node und gesamt, wie viel RAM die
  laufenden VMs nutzen, wie viel an sie vergeben und wie viel vorhanden ist, dazu Swap und Kerne.
- **Warnung bei überbuchtem Arbeitsspeicher eines Nodes:** wenn die laufenden VMs zusammen mehr RAM nutzen dürfen, als
  der Node hat. Ist auch der Swap voll, kommt die Meldung als kritisch – dann kann Linux jederzeit eine VM beenden.
- **Maschinen ohne Agent in der Serverliste:** VMs, auf die kein Agent darf (Appliances, fremde Systeme), übernehmen unter
  *Server aufnehmen → Ohne Agent* oder auf der VM-Seite. Status, Ping, Laufzeit und Backup kommen aus Proxmox.
- **Meldungen für Server und Clients getrennt:** Je Dienst und Ereignis zwei Häkchen, z. B. „Festplatte fast voll“ nur
  bei Servern. Ohne eigene Auswahl bleibt alles wie bisher.
- **„KRITISCH“ steht immer vorn**, auch wenn mehrere Meldungen in einer Nachricht zusammengefasst sind.
- **Eigene Adresse für die Serverliste:** `/servers`. Die Startseite `/` führt weiter dorthin.
- **Benutzer sperren, entsperren, löschen mit einem kleinen Fenster** (*Server → Reiter Konten*): Knopf, bei Bedarf
  weitere Maschinen mit demselben Konto anhaken, fertig. Der Knopf heißt *entsperren*, sobald das Konto gesperrt ist; ob
  es das ist, meldet der Agent. API: Benutzer-Aktion `unlock`.
- **Sicherungspläne mit Zahlen:** Das Protokoll nennt vorab die voraussichtliche Dauer und Upload-Menge, je VM die Dauer
  und die Restzeit und am Ende die Bilanz (Dauer, hochgeladen, Größe, die drei längsten VMs). Kurz auch am Plan, in der
  Jobliste, unter *Letzte Läufe* und in der Meldung.
- **Teams automatisch zuordnen** (*Maschinen → Teams → Neue Regel*): z. B. ein Standard-Team für alle Clients oder nach
  System, Name (regulärer Ausdruck), Tag und Netz – mit Vorschau, in fester Reihenfolge und auch für neue Maschinen.
  API: `/api/v1/team-rules`.
- **Team, Ansprechpartner, Standort, Notiz, Tags und Gruppen für jede Maschine:** jetzt auch bei macOS, Windows,
  iPhone/iPad und Proxmox-Nodes. Das Team lässt sich auch im Inventar eintragen.

### Behoben
- **Wiederherstellungstest prüft jetzt den Arbeitsspeicher des Nodes**, bevor er die Kopie einer VM startet. War zu wenig
  frei, konnte Linux auf dem Node eine laufende VM beenden. Reicht es nicht oder ist der Node überbucht, wird nichts
  zurückgespielt und die Test-VM nicht gestartet.
- **Neue Meldungsarten bleiben nicht mehr stumm:** Hatte ein Kanal eine gespeicherte Ereignisauswahl, waren Ereignisse
  aus späteren Versionen dort ausgeschaltet, ohne dass man es sah. Jetzt gilt für sie die Voreinstellung.
- **Bereitschaft:** Alarme zu VMs ohne Agent schließen sich jetzt selbst, wenn die VM wieder da ist, und zwei VMs mit
  ähnlichem Namen teilen sich keinen Alarm mehr.
- **Pläne** (Backup, Snapshot) schreiben ins Protokoll, wenn eine VM vorher lief und danach aus ist.
- **Inventar zeigte bei Macs die doppelte Plattengröße**, wenn mehrere APFS-Volumes eingehängt sind: Sie teilen sich eine
  Platte und melden alle deren volle Größe. Angesteckte Datenträger zählen nicht mehr mit.
- **Git-Projekte: „aktuell“ ohne Branch.** Ist ein Tag oder einzelner Commit ausgecheckt, steht dort jetzt „fester Stand,
  kein Branch“ mit Erklärung – auch beim Verzeichnis von syschecker selbst, das der Updater auf das Release stellt.

### Geändert
- **IPAM: „Eigene API“ statt eines festen Formats.** Jede JSON-API mit einer Liste der Netze und der Adressen lässt sich
  anbinden: Pfade, Anmelde-Header und Feldnamen sind einstellbar. Bestehende Anbindungen laufen unverändert weiter, ihr
  Format steht danach ausgefüllt in den Einstellungen. API: `provider` heißt `custom` statt `intranet`.
- **Abbrechen und Speichern stehen in jedem Fenster am unteren Rand** und in derselben Reihenfolge.
- **Benutzer sperren** legt nur noch den Auftrag zum Sperren an. Bisher kam ein zweiter Auftrag dazu, der die Liste der
  Benutzer mit SSH-Passwort-Anmeldung neu schrieb und nur die *übrigen* Namen nannte. Beim Löschen steht jetzt dabei,
  wessen Freigabe entfällt.
- **Inventar:** Die Verteilung nach Betriebssystem und Gerät steht oben in zwei Karten mit Anteilen; ein Klick filtert
  die Liste. Virtuelle Maschinen zählen dabei als eine Zeile.
- **Keine Textlinks mehr in der Oberfläche:** Anleitungen und Aktionen sind Knöpfe, Verweise mitten im Satz
  („Maschinen → Teams“) kleine Knöpfe in Zeilenhöhe. Ein Test prüft das jetzt für jede Vorlage.

## [0.17.2] – 2026-12-23

Linux-Agent 0.11.37. **Nach dem Update:** auf den Proxmox-Nodes *Nur den Agent aktualisieren*, danach das externe
Sicherungsziel einmal *Auf allen Nodes einrichten* – erst dann gilt das neue Upload-Skript.

### Behoben
- **Zwischenablage externer Sicherungsziele lief voll:** Nach einem gescheiterten Upload (z. B. Storage Box voll) und bei
  S3/SFTP/FTP/Rclone blieben Sicherungen auf der Platte des Nodes liegen. Jetzt ist die Zwischenablage nach **jeder**
  Sicherung leer, auch nach Fehlern; Reste abgebrochener Läufe werden regelmäßig gesucht und gelöscht.
- **Platz wird vorher geprüft:** Passt eine Sicherung nicht auf die Zwischenablage oder das Ziel, startet sie gar nicht
  erst; der Lauf meldet „zu wenig Platz“ bzw. „Ziel voll“.
- **Übersicht zeigte Dateien der Zwischenablage als letzte Sicherung** und verdeckte so gescheiterte Uploads. Sie zählt
  nur noch, was am Ziel liegt, und sagt, wenn eine Sicherung dort nicht angekommen ist.
- **Frische Maschinen: „Unable to locate package“**, wenn beim Installieren noch ein anderes `apt` lief. Der Agent wartet
  auf die Paketlisten und versucht es erneut; ließen sie sich nicht laden, steht der Grund im Job.
- **„Ergebnis nicht angekommen“ nach großen Updates unter Ubuntu:** `needrestart` darf den Agent nicht mehr neu starten.

### Neu
- **Kein Datenmüll mehr:** Cloud-Abbilder nach dem Anlegen eines Templates, Paketdateien von `apt`, abgelöste
  Docker-Abbilder nach Compose-Updates und nach Updates von syschecker selbst, halb geholte Sicherungen und Kopien
  abgebrochener Datenbank-Sicherungen werden gelöscht. Container-Protokolle sind auf 3 × 10 MB begrenzt, alte Verläufe
  in der Datenbank laufen nach 6 bis 24 Monaten ab.
- **Zwischenablage leeren** als Knopf auf der Ziel-Karte, mit Anzeige, was dort liegt.
- **Hetzner-API-Token hinterlegen** als Knopf mit eigenem Fenster und Anleitung.
- Snapshots einer VM: Die Seite zeigt, wie viele je Regel bleiben und wann der nächste den ältesten ersetzt.

### Geändert
- Aktionen und Links zu Jobs sind überall Knöpfe.
- *Release signieren* zeigt den Befehl auch für Rechner, die per SSH bei GitHub angemeldet sind.
- API: `staging` bei Sicherungszielen, `POST …/staging/clear`, `PUT …/hetzner-token`, `last_backup` bei VMs, `waiting`
  in `/backups/coverage`.

## [0.17.1] – 2026-12-23

### Neu
- **Eingaben überstehen das Neuladen – auf allen Seiten:** Was in einem Formular steht, aber noch nicht gespeichert ist,
  ist nach dem Neuladen (F5), nach „Zurück“, nach ↻ und nach einer abgelaufenen Anmeldung wieder da: Auswahllisten,
  Häkchen, ergänzte Zeilen (Benutzer, Netzwerkkarten, Listen) und das offene Fenster. Ein Hinweis sagt es, *Verwerfen*
  beginnt von vorn. Gemerkt wird nur im Browser-Tab, bis zum Speichern oder Abmelden, höchstens 12 Stunden; Passwörter,
  Schlüssel, Dateien und Lösch-Bestätigungen nie.

### Behoben
- **Neuer Host: Werte landeten nach dem Neuladen in falschen Feldern**, Auswahllisten und Pakete gingen verloren. Der
  Browser hatte die Werte nach Position eingesetzt; das ist jetzt abgeschaltet, syschecker ordnet nach Feldnamen zu und
  wartet auf nachgeladene Listen (Nodes, Templates, Bridges, Storages).
- Das Aktualisieren im Hintergrund und ↻ setzten in manchen Formularen Teile zurück, die ein Profil gesperrt oder
  ausgeblendet hatte.

## [0.17.0] – 2026-12-23

### Neu
- **Benutzer mit Ablaufdatum:** Beim Anlegen und Bearbeiten lässt sich Tag und Uhrzeit setzen, zu der ein Konto
  deaktiviert oder gelöscht wird (*Verwaltung → Benutzer & Rollen → Läuft ab*). Ab dann sind Anmeldung, laufende
  Sitzungen, API-Tokens und App sofort gesperrt; der Ablauf steht unter *Jobs* und im Audit-Log, samt Hinweis auf
  Einträge im Bereitschaftsplan und in Teams. Mindestens ein Admin bleibt immer ohne Ablaufdatum. Konten aus LDAP oder
  SSO lassen sich nur deaktivieren. API: `expires_at`, `expires_action`.
- **Benutzer aus- und einschalten** geht direkt in der Liste (*Deaktivieren*, *Aktivieren*); Rolle, Hostgruppen, 2FA,
  Tokens und gekoppelte Geräte bleiben erhalten.
- **Standard-Ansprechpartner je Team** (*Maschinen → Teams*): gilt für alle Maschinen des Teams ohne eigenen
  Ansprechpartner – auf der Host-Seite („vom Team“), im Bauplan, im Inventar und in den Exporten. Ein Wechsel am Team
  gilt sofort überall. API: `contact` am Team, `effective_contact` beim Host.
- **Neuer Host als Serie:** *Ab Nummer* legt fest, bei welcher Nummer die Serie beginnt (leer = wie bisher die nächste
  nach der höchsten). Vergebene Nummern werden übersprungen, die Vorschau zeigt das sofort. API: `series.start`.

### Geändert
- **Schnellere Seiten:** Das gemeinsame Skript steckt nicht mehr in jeder Seite; Skript und Stil lädt der Browser nur
  noch einmal je Version. Dazu komprimiert syschecker seine Antworten selbst, auch ohne vorgeschalteten Caddy. Eine
  Seite überträgt damit 6 bis 9 KB statt etwa 250 KB (unkomprimiert, mit Stil). Seiten, die eine fremde Website
  auslöst, bleiben unkomprimiert (Schutz vor BREACH); `encode gzip` ist deshalb aus dem Caddyfile entfallen
  (bei Docker wirksam nach `docker compose -f deploy/docker-compose.yml restart caddy`; bis dahin läuft alles wie bisher).
- Proxmox-Abfragen mit hinterlegtem Fingerprint lesen nicht mehr bei jeder Anfrage alle Zertifizierungsstellen ein; der
  erste Start mit SQLite legt die Tabellen in einem Schritt an.
- Die Testsuite baut Datenbank und Routen je Testprozess nur noch einmal auf und läuft deutlich kürzer.

### Behoben
- Benutzer bearbeiten: Das Fenster zeigte bei der Sprache immer „Standard“, und die Rückkehr zu „Standard“ wurde nicht
  gespeichert.
- **Ping:** Hatte der Server mehr als 1024 Dateien und Verbindungen offen (viele Agents, viele Browser), galt jede
  Maschine als „keine Antwort“, ohne Fehler im Protokoll. Die Grenze gibt es nicht mehr.
- Ping: Ein einzelnes verlorenes Paket gilt nicht mehr als „keine Antwort“ – syschecker fragt sofort ein zweites Mal nach.

## [0.16.1] – 2026-12-22

### Behoben
- **Git-Projekt aktualisieren** scheiterte gelegentlich mit „Cannot fast-forward to multiple branches“, obwohl nichts
  auseinandergelaufen war: Zur gleichen Zeit hatte ein anderer Vorgang im selben Verzeichnis geholt, bei syschecker
  selbst etwa der Updater. Die Job-Seite erklärt den Fehler jetzt auch bei älteren Agents.
- Scheitert ein Aktualisieren, nennt das Protokoll den wirklichen Grund (eigene Commits, kein Branch ausgecheckt, Branch
  nicht verknüpft) statt immer auf auseinandergelaufene Stände zu verweisen.

### Agent
- Linux-Agent **0.11.36**: holt und spult Git-Projekte in zwei getrennten Schritten vor.

## [0.16.0] – 2026-12-22

### Neu
- **Geführte Einrichtung:** Nach der ersten Anmeldung an einem frischen Server führt syschecker durch alles: Sprache und
  Zeitzone, Zwei-Faktor-Anmeldung, Adresse, Benachrichtigungen, erste Maschine, Proxmox, Sicherung und Updater. Jeder
  Schritt wird direkt auf der Seite erledigt und gleich geprüft, etwa mit einer Testnachricht; eine neue Maschine
  erscheint von selbst. Schritte lassen sich überspringen, *Später weitermachen* geht immer (*Verwaltung →
  Einrichtung*). Bestehende Installationen landen dort nicht ungefragt.

### Geändert
- **Listen:** überall ein Feld je Eintrag mit Plus-Knopf statt „eins pro Zeile“, z. B. bei *Prüfung nach dem
  Aktualisieren*, Paketen, Rollout-Wellen oder Node-Adressen. Mehrere Zeilen einfügen verteilt sie auf eigene Felder.
- Links zu Jobs sind überall Knöpfe (*Protokoll*).
- **Git-Projekte:** Das Menü *Mehr* ist nach Ausführen, Zugang und Projekt gruppiert. *? So geht's* heißt jetzt
  *Anleitung*.
- Knöpfe und Menüpunkte enden nicht mehr mit „…“.

### Behoben
- Jobs → *Git-Abgleiche ausblenden*: blendet auch laufende und wiederholte automatische Abgleiche aus. Sie verdrängen
  auch keine anderen Jobs mehr aus der Liste (bisher zählten sie beim Limit von 300 mit).
- Zeiten in der Zeitzone des Browsers: Die Automatik griff nie, angezeigt wurde immer die Zeitzone des Servers.
- Nur einmal gezeigte Tokens und Wiederherstellungscodes verschwinden nicht mehr durch die automatische Aktualisierung.
- Testnachricht per E-Mail ohne SMTP-Server oder Empfänger meldet jetzt, was fehlt.
- Nach einem Fehler beim Speichern bleibt ein eigener SMTP-Port erhalten.
- Abstände in Kästen: Aufklappbereiche wie *Deploy-Key* oder *Neue Commits* klebten an der Zeile darüber, Schlüssel am
  Hilfetext. Jetzt überall gleich; der Pfeil sitzt auch aufgeklappt auf Zeilenhöhe.

## [0.15.0] – 2026-12-22

### Neu
- **Ein Git-Projekt auf mehreren Maschinen:** *Maschinen → Git-Projekte → Projekt auf mehreren Maschinen* klont ein
  Repository auf allen gewählten Maschinen gleich, z. B. die Webseite auf drei Webserver. Maschinen einzeln oder als
  Gruppe anhaken; syschecker installiert Git, wo es fehlt, gibt das Verzeichnis frei und klont. Bei privaten
  Repositories stehen die Deploy-Keys aller Maschinen auf einer Seite. Einstellungen gibt es nur noch einmal für alle.
- **Aktualisieren, eine Maschine nach der anderen:** Alle bekommen denselben Commit. Scheitert Pull, Startskript oder
  Funktionsprüfung auf einer Maschine, bleiben die übrigen auf dem alten Stand. Geht auch automatisch.
- Ein vorhandenes Projekt lässt sich mit *Auf weitere Maschinen …* übertragen. API: `/api/v1/git-sets`.
- **Startskript gleich nach dem ersten Klonen:** Mit dem Haken *gleich nach dem ersten Klonen ausführen* ist eine neue
  Maschine nach dem Einrichten fertig, auch bei Projekten auf nur einer Maschine. API: `script_clone`.
- **Git-Projekt hinzufügen, übersichtlicher:** ein Fenster mit Umschalter *Neu klonen* / *Schon vorhanden*, das nur die
  passenden Felder zeigt, jetzt gleich mit Startskript und Automatik. Die Einstellungen öffnen sich im selben Aufbau,
  Aktionen stehen im Menü *Mehr*. Der Haken *https-Adresse auf SSH umstellen* entfällt: Nur wo es nötig ist, gibt es
  dafür einen Knopf.
- **Lizenz:** syschecker steht jetzt unter der GNU AGPL 3.0. Text und Link zum Quellcode stehen unter *Über syschecker*.

### Behoben
- *Über syschecker* zeigte Betonungen aus dem Changelog mit Sternchen statt als Text.

## [0.14.2] – 2026-12-22

### Neu
- **Signaturprüfung für Updates direkt einrichten:** *Verwaltung → syschecker aktualisieren → Signaturen → Einrichten …*
  führt durch alles: Schlüssel anlegen, öffentlichen Teil einfügen, fertig. Der Updater übernimmt den Schlüssel von
  selbst und merkt ihn sich fest auf dem Host; danach installiert syschecker nur noch signierte Releases. *Release
  signieren …* zeigt den fertigen Befehl (`tools/sign-release.sh`). Fehlt einem Release die Signatur, steht es dort mit
  der Lösung. API: `PUT /api/v1/system/update/signers`.
- **Handbuch im Produkt:** Alle Anleitungen stehen jetzt unter *Hilfe → Anleitungen* und lassen sich ohne Internet und
  ohne Zugriff auf das Repository lesen. Die Hilfe jeder Seite (❓) verlinkt die passende. Verweise auf Dateien wie
  `docs/git.md` gibt es in der Oberfläche nicht mehr.
- **syschecker ist öffentlich:** Das Repository heißt jetzt `pilotofpackets/syschecker` und lässt sich ohne GitHub-Konto
  und Zugangsschlüssel herunterladen; Installationsanleitung vereinfacht. Bestehende Installationen im Ordner
  `System-Checker` brauchen nichts zu ändern, GitHub leitet die alte Adresse weiter.

### Sicherheit
- Der Updater prüft bei signierten Releases auch, ob der signierte Name zum Tag passt: Ein altes, gültig signiertes
  Release lässt sich nicht mehr unter neuer Nummer unterschieben.

## [0.14.1] – 2026-12-22

### Sicherheit
Prüfung vom 2026-12-22 (eigener Code, Abhängigkeiten, Container, Git-Verlauf):
- **CSRF-Schutz lückenlos:** Schreibende Anfragen mit `Origin: null` (abgeschotteter Rahmen einer fremden Seite) und
  fremde Anfragen ohne Cookie (unbemerktes Anmelden mit einem fremden Konto) werden jetzt ebenfalls abgelehnt.
- **Rücksprung nach der SSO-Anmeldung** führte mit einer präparierten Adresse (`next=/\…`) auf eine fremde Seite.
  Alle Rücksprung-Adressen prüft jetzt dieselbe Funktion.
- **LDAP:** Verweise (Referrals) des Verzeichnisses auf andere Server werden nicht mehr verfolgt – das Passwort des
  Dienstkontos ging sonst auch an diese Server. Wer mehrere Domänen nutzt, trägt den zuständigen Server
  (bei Active Directory: den globalen Katalog, Port 3269) direkt ein.
- **Datenbankdatei nur für den Server lesbar:** SQLite legte `syschecker.db` für alle Benutzer des Systems lesbar an
  (0644) – bei einer Installation ohne Docker konnte so jeder lokale Benutzer Zugangsdaten lesen. Jetzt 0600, beim
  Start auch für vorhandene Dateien. Die systemd-Vorlage schränkt den Dienst zusätzlich ein.
- **Passwörter** werden mit 600 000 statt 200 000 PBKDF2-Runden gespeichert; vorhandene Hashes erneuert syschecker
  beim nächsten Anmelden, Sitzungen bleiben gültig. Nach einem Zurückgehen auf eine ältere Version solche Konten mit
  `syschecker-server reset-password <benutzer>` neu setzen.
- **Anmeldung:** Unbekannte Benutzer brauchen gleich lange wie bekannte – die Antwortzeit verrät nicht mehr, welche
  lokalen Konten es gibt.
- **Antwort-Header:** `X-Content-Type-Options: nosniff` für alle Antworten (vorher nur HTML), `Cache-Control: no-store`
  für die API, `form-action 'self'` in der Content-Security-Policy.
- **Docker:** Python **3.14** statt 3.13 (3.13 bekommt nur noch Sicherheitskorrekturen); die syschecker-Container laufen
  ohne Linux-Capabilities und mit `no-new-privileges`; die Debian-Sicherheitsupdates werden bei jedem Release neu
  geholt, auch wenn sich das Grundabbild nicht geändert hat.
- **Abhängigkeiten** auf dem Stand vom 2026-12-22, u. a. cryptography ≥ 51.0.1, FastAPI ≥ 0.162.5, Starlette ≥ 1.7,
  certifi ≥ 2026.11.20, anyio ≥ 4.16, idna ≥ 3.22, psycopg ≥ 3.3.10. `pip-audit` meldet keine bekannte Lücke, weder für
  die neueste noch für die niedrigste erlaubte Auflösung noch für Python 3.10.
- **Fedora 45** statt 42 als Vorgabe für Neuinstallationen ohne Versionsangabe (Kickstart, `prepare-netboot.sh`):
  Fedora 42 bekommt seit Mai 2026 keine Sicherheitsupdates mehr, 43 seit Dezember 2026.
- **CIS-Prüfinhalt** (ComplianceAsCode) **0.1.83** statt 0.1.82 als Voreinstellung; eine selbst eingetragene Version
  bleibt.

### Geändert
- **Host-Seite, „Inventar aktualisieren“ bleibt auf der Seite:** statt in den Reiter „Jobs“ zu springen, zeigt der
  Knopf „Wartet auf den Agent …“ bzw. „Inventar wird aktualisiert …“ (die Seite lädt dabei alle 5 s nach) und danach
  das Ergebnis („✓ Inventar aktualisiert vor …“ bzw. „✕ fehlgeschlagen“ mit Link aufs Protokoll, 10 Minuten lang).
  Ein zweiter Klick, solange es läuft, legt keinen zweiten Job an. Der Job steht wie immer unter *Jobs*.
- **Reiter „Jobs“ eines Hosts zeigt nur noch die Ergebnisse:** neue Jobs und „Log abrufen“ über das Menü
  **„＋ Neuer Job“**; die Auswahl öffnet ein Fenster mit genau den Feldern, die zur Aktion gehören (Linux, macOS,
  Windows). Die Liste bietet nur Aktionen an, die ohne weitere Angaben aus anderen Reitern funktionieren; Container-
  Jobs nur bei Hosts mit Containern.
- Git-Karte: mehr Abstand zwischen Projektname und Zustand.
- **„Updates installieren“ und „Agent aktualisieren“ bleiben auf der Seite** und zeigen am Knopf den Stand wie
  „Inventar aktualisieren“: „Geplant“ mit Grund (z. B. „wartet auf Wartungsfenster Fr 25.12. 04:00“, Sperre, laufendes
  geprüftes Update), „Wartet auf den Agent …“, „… werden installiert …“ und danach das Ergebnis mit Link aufs Protokoll.
  Ein zweiter Klick, solange der Job wartet, legt keinen zweiten an.
- **Host-Seite:** Wartungsmodus und Export im Menü **„Mehr“** im Seitenkopf (Wartungsmodus als Fenster); auf dem Handy
  passt der Seitenkopf in eine Zeile („⋯“), die Reiter sind dort eine Auswahl („Reiter ▾“) statt mehrerer umbrochener
  Reihen – auch auf Seiten mit Abschnitts-Reitern (Bereitstellen, Mein Konto …).
- **Ergebnisse oben, Aktionen in Fenstern:** VM-Seite (Snapshot erstellen, auf Snapshot zurücksetzen mit
  Namensbestätigung, IP für Ping, VM löschen, neu aufsetzen), Mein Konto (Sprache, Zeitzone, E-Mail/Passwort,
  Wiederherstellungscodes, 2FA ausschalten, API-Token), Bereitstellen (PXE-Einstellungen, Maschinen mit „Bearbeiten“,
  Einmal-Tokens, iPhone-QR-Code und -Einstellungen). Gefährliches steht abgesetzt und fragt immer nach.
- **VM-Seite: IP-Adressen** im Kasten „Proxmox-VM“ – auch für fremde VMs ohne syschecker-Agent: fest eingetragene
  IP, Adressen vom QEMU-Guest-Agent bzw. bei Containern direkt aus dem Container; ohne Loopback, Link-local und
  Docker-Brücken. Ohne Guest-Agent steht „unbekannt“ statt einer geratenen Adresse.
- **Hinweise auf dem Handy:** Antippen eines Elements mit Hinweis (z. B. Status-Punkt, Badge) zeigt den Text als Blase;
  gepunktete Unterstreichung zeigt, wo es einen gibt.
- **Anmeldung:** kein Hinweis „Eingaben wiederhergestellt“ mehr, Fehlermeldungen stehen über dem Formular statt als
  gestapelte Einblendungen, Feld heißt „Benutzername“. Allgemein: beim erneuten Absenden verschwinden alte Einblendungen.
- **Handy-Ansicht von Tabellen:** Zellen mit mehreren Teilen (Name, Badge, Hinweis) werden nicht mehr zeichenweise
  umbrochen; Badges zerteilen keine Wörter mehr; nachgeladene Tabellen (Verlauf „Als Tabelle“) bekommen ihre
  Spaltenbeschriftung.
- Einheitliche Begriffe: Job-Art „Inventar aktualisieren“ (statt „Inventar neu melden“), „Log abrufen (Diagnose)“.
- Oberfläche intern: häufige Inline-Stile als CSS-Hilfsklassen, Hinweistexte einheitlich 12,5 px.

### Behoben
- **VM-Seite, Kasten „Zuordnung“:** klare Zeilen mit Wert, kurzer Erklärung darunter und Knopf rechts, auch auf dem
  Handy. Steht in Proxmox der Typ „Other“, zeigt syschecker das System als **unbekannt** an statt „other“ doppelt.
- **Snapshot- und Backup-Pläne nahmen die Test-VM des Wiederherstellungstests mit:** Der Inventar-Abgleich (jede
  Minute) übernahm die gerade zurückgespielte Test-VM (Nummer 900–999, in dem Moment noch ohne Namen und Tag) als
  normale VM; ein Plan „alle VMs“ versuchte dann, sie zu sichern („VM 900: FEHLER – Configuration file … does not
  exist“). Test-VMs kommen jetzt nicht mehr ins Inventar – erkannt am Tag `syschecker-restoretest` und an der Nummer,
  die der Test vor dem Zurückspielen reserviert. Außerdem fragt jeder Plan direkt vor jeder VM bei Proxmox nach: Gibt
  es sie nicht mehr, ist sie eine Vorlage oder eine Test-VM, wird sie übersprungen statt als Fehler gemeldet.
- **Hetzner Storage Box: falsche Größe unter „Platz am Ziel“:** Die Größe kam aus der SFTP-Abfrage (statvfs), die die
  gebuchte Größe der Box nicht kennt – angezeigt wurde „belegt + frei“ des Dateisystems (z. B. 381 GB statt der
  gebuchten Größe). Für Storage Boxen zeigt syschecker jetzt **nur genaue Werte**: aus der Hetzner-API (siehe unten)
  oder per `df -m` über SSH (Port 23, so dokumentiert es Hetzner). Die SFTP-Abfrage wird für Storage Boxen nie mehr
  genommen, auch alte gespeicherte Stände daraus werden nicht angezeigt – dann steht dort „nicht bekannt“ mit dem
  Hinweis, wie man genaue Werte bekommt. Unter dem Balken steht jetzt die **Quelle** der Zahlen. Neu ist außerdem
  **„Sonst noch belegt“**: was belegt ist, aber nicht von den Sicherungen.

### Neu
- **Hetzner Storage Box über die Hetzner-API:** Beim Sicherungsziel optional ein *Hetzner-API-Token* (Leserecht
  genügt) hinterlegen. syschecker zeigt dann gebuchte Größe, belegt, frei, **davon Dateien** und **davon Snapshots** –
  genau so, wie Hetzner abrechnet – und unter *Zurückholen → Platz am Ziel* die **Snapshots der Box** (Name, angelegt,
  automatisch oder von Hand, Platz je Snapshot). Abfrage nach dem Speichern, alle 30 Minuten und mit *Storage Box
  jetzt abfragen*; von Hand als Aufgabe „Storage Box abfragen“ unter *Jobs*. Ist die letzte erfolgreiche Abfrage
  älter als 3 Stunden, wird keine Größe mehr angezeigt, sondern der Fehler. Das Token bleibt auf dem Server (nicht in
  der API, nicht auf den Proxmox-Nodes).

### Agent
- Linux-Agent **0.11.35**: Upload-Hook fragt Größe und freien Platz einer Hetzner Storage Box per `df` über SSH ab
  (nie mehr per SFTP-Abfrage) und meldet die Quelle der Zahlen mit (`src=df|about`). Danach die Einrichtung des Ziels
  auf den Nodes erneuern.

## [0.14.0] – 2026-12-20

### Sicherheit
- **Abhängigkeiten ohne bekannte Lücken:** Untergrenzen in `pyproject.toml` auf die erste Version ohne bekannte
  Sicherheitslücke angehoben (PyPI/OSV, Stand 2026-12-18, am 2026-12-20 erneut geprüft) – u. a. Starlette ≥ 1.3.1 (16 Lücken, z. B.
  CVE-2025-54121, CVE-2025-62727), python-multipart ≥ 0.0.31 (CVE-2024-53981, CVE-2026-24486 …), Jinja2 ≥ 3.1.6
  (CVE-2025-27516, CVE-2024-56326 …), cryptography ≥ 50 (CVE-2026-26007, CVE-2024-12797 …), h11 ≥ 0.16
  (CVE-2025-43859), h2 ≥ 4.4.1, anyio ≥ 4.14.2, idna ≥ 3.15, certifi ≥ 2026.10.18, pyasn1 ≥ 0.6.5. Wichtig, weil
  `pip install .` bei einem Update bereits installierte Pakete nur anhebt, wenn sie die Untergrenze nicht erfüllen.
  `pip-audit` meldet sowohl für die neueste als auch für die niedrigste erlaubte Auflösung keine Lücke.
- **Swagger UI 5.36.0** (vorher 5.17.14) für die API-Doku `/api/docs`: die alte Version enthielt DOMPurify 3.1.4 mit
  25 bekannten Lücken (XSS/mXSS). Die neue enthält DOMPurify 3.4.17; die beiden dort noch offenen Hinweise betreffen
  nur die Einstellung `SAFE_FOR_TEMPLATES`, die Swagger UI nicht nutzt.
- **Docker:** Grundabbild Python 3.13 (Debian 13), `apt-get upgrade` beim Bauen. Der Updater holt bei jedem Update
  das Grundabbild sowie Caddy und PostgreSQL frisch (`build --pull`, `pull`) – vorher blieben deren
  Sicherheitsupdates im zwischengespeicherten Abbild liegen. Ohne Verbindung zum Docker-Hub baut er mit dem
  vorhandenen Abbild weiter.

### Neu
- **Paketkatalog: in den Paketquellen suchen.** *In Paketquellen suchen* durchsucht die Paketquellen eines gewählten
  Hosts (Linux mit apt, dnf, zypper oder pacman; Windows mit winget) nach einem Namen – als nur lesender Job, unter
  *Jobs* zu sehen. Die Treffer mit Version und Beschreibung wählt man an und nimmt sie mit einer Kategorie in den
  Paket- bzw. Windows-Programmkatalog auf. Proxmox-Nodes und Macs stehen nicht zur Wahl. Auch per API
  (`/api/v1/package-catalog/search…`). Braucht Linux-Agent 0.11.33 bzw. Windows-Agent 0.14.4-win.
- **IPAM auch für IPv6.** NetBox-Prefixe und -Adressen werden in beiden Familien abgeglichen; die eigene API
  liefert IPv6-Netze, sobald sie `subnet_ip` als IPv6-Adresse und `subnet_mask` als Präfixlänge meldet (Felder in
  [ipam.md](docs/ipam.md#ipv6)). Im Bauplan gibt es bei statischer IPv6 eine eigene Auswahl „IPv6-Netz aus dem IPAM“
  mit „Nächste freie IPv6“ (`network.ipam6`); Eintragen und Vorab-Prüfung gelten für beide Adressen. Die
  Netzwerk-Seite zeigt Namen aus dem IPAM auch für IPv6-Adressen, markiert automatische IPv6-Adressen aber nicht als
  „fehlt“. IPv6 wird überall in kurzer Schreibweise verglichen.
- **IPAM-Anbindung: NetBox oder eine eigene API.** Unter *Verwaltung → IPAM* angebunden, gleicht syschecker
  Netze und Adressen regelmäßig ab (Standard alle 15 Minuten, „Jetzt abgleichen“ als Aufgabe unter Jobs). Die
  Netzwerk-Seite zeigt zu jeder Adresse den Namen aus dem IPAM, markiert fehlende oder anders benannte Adressen und hat
  einen Reiter mit allen Netzen (VLAN, Gateway, Belegung). Im Bauplan – auch in der App – wählt man bei statischer IPv4
  das Netz aus dem IPAM: Maske, Gateway, VLAN und die nächste freie Adresse (frei im IPAM *und* in syschecker) kommen von
  dort; Serien überspringen dort vergebene Adressen. Vor dem Erstellen einer Proxmox-VM prüft syschecker die Adresse:
  steht sie im IPAM unter einem anderen Namen, entsteht keine VM; mit „im IPAM eintragen“ wird sie mit Hostname, MAC und
  Bauplan eingetragen (Aufgabe unter Jobs, auch nachträglich aus dem Bauplan). Im IPAM wird nie etwas gelöscht oder
  geändert. Neue API-Endpunkte `/api/v1/ipam…`, `/api/v1/plans/{id}/ipam` und `/api/v1/settings/ipam`. Siehe
  [docs/ipam.md](docs/ipam.md).
- **Proxmox-Zustand: Storages auf derselben Platte erkennen.** Verzeichnis-Storages wie `cloud-backup` unter
  `/var/lib/vz` zeigen bei Proxmox die Belegung des ganzen Dateisystems – dieselben Zahlen wie `local`. syschecker
  kennzeichnet sie jetzt mit „gleiche Platte wie local“, warnt nur einmal und zeigt bei Verzeichnis-Storages mit
  Sicherungen den echten Inhalt („Inhalt: 2 Sicherungen · 6,1 GB“). API: `same_fs`, `backup_count`, `backup_bytes`.
- **Eingebaute Hilfe:** Knopf **❓** in der Kopfzeile (Taste <kbd>?</kbd>) öffnet zu jeder Seite eine Erklärung –
  worum es geht, Schritt für Schritt, Tipps und die Begriffe der Seite. Neues **Hilfe-Center** `/help` (*Übersicht →
  Hilfe & erste Schritte*, auch im Benutzermenü): erste Schritte mit Stand der Einrichtung, Bedeutung der Farben, alle
  Bereiche des Menüs, Glossar von A bis Z, häufige Fragen; mit Suche, Deutsch und Englisch, je nach Rolle.
- **Neuer Benachrichtigungskanal „SMS-Gateway“** für jedes HTTP-SMS-Gateway (eigene API, Router wie Teltonika,
  Anbieter): Adresse, Methode, Inhalt und Anmelde-Header als Vorlage mit `{to}`, `{text}`, `{key}`; Empfänger als
  Nummern oder Gruppennamen des Gateways. Kurze Meldung ohne Emoji, ohne eigene Auswahl nur kritische Ereignisse,
  Fehlertexte des Gateways im Versandprotokoll.
- **Test-VMs der Wiederherstellungstests** bekommen die erste freie Nummer ab **900** (900–999) – weit weg von den
  echten VMs; ist der Bereich voll, die nächste freie (mit Hinweis im Protokoll).
- **„Aktualisieren“ von syschecker selbst wird eingereiht** statt abgelehnt, wenn gerade Sicherungen,
  Wiederherstellungen oder Umzüge laufen: kurzer Hinweis mit dem Grund, unter *Jobs* als „geplant“, startet danach
  automatisch (Web, API `queued`/`waiting_for`, App).
- **Proxmox-Nodes bekommen Agent-Updates auch aus Zeitplänen** (*Agent aktualisieren*) und Massenaktionen – das
  Update tauscht nur die signierte Agent-Datei und startet den Agent-Dienst neu. Alles andere bleibt auf Nodes gesperrt.
- **Mac „entfernen“ mit Hintergrunddiensten:** Der Befehl meldet zuerst LaunchDaemons/LaunchAgents des Herstellers ab
  und löscht sie, dazu Helfer und Anmelde-Plugins (vorher sicher aus der Anmeldung ausgetragen, sonst bleibt das Plugin
  mit Warnung) – die Reste, die z. B. bei TeamViewer blieben. Nie Apples Dienste; sind weitere Programme des Herstellers
  installiert, nur die des Programms selbst. Auch beim Sammelbefehl für Installer-Pakete.
- **Fehlschläge abschließen:** Fehlgeschlagene Jobs und Server-Aufgaben lassen sich **als erledigt markieren** (bleiben
  sichtbar, zählen nicht mehr als Fehlschlag – einzeln oder „Alle als erledigt markieren“ unter *Jobs →
  fehlgeschlagen*) oder **löschen** (admin; nicht, wenn sie zu einem Rollout, einer Änderung oder einem geprüften
  Update gehören bzw. noch etwas aufzuräumen ist). Audit-Log, API `…/resolve`, `DELETE /jobs/{id}`, `DELETE /tasks/{id}`.
- **API `GET /tasks/{id}`:** Protokoll mit Uhrzeiten in der Zeitzone des Kontos statt roher Zeitstempel, dazu `lines`
  (je Zeile Zeit, Text, Stufe error/warning/info) und `cancellable` – die App zeigt das Protokoll Zeile für Zeile,
  kann laufende Aufgaben abbrechen und auffällige Snapshots aufräumen.
- **Borg/Restic: VM-Platten als Rohabbilder** (Schalter beim Ziel, für neue Ziele vorausgewählt): Der Upload-Hook
  entpackt die unkomprimierte Sicherung (`vma extract`) und sichert jede Platte als eigene Datei – unveränderte Blöcke
  werden so sicher wiedererkannt, je Lauf geht meist nur noch die echte Änderung über die Leitung (Borg mit festen
  4-MiB-Blöcken). Reicht der Platz in der Zwischenablage nicht, wird wie bisher die `.vma`-Datei gesichert.
  Zurückholen, Wiederherstellungstest und die Befehle zum Kopieren setzen die Platten mit `vma create` wieder zu einer
  normalen Proxmox-Sicherung zusammen. API: `"raw": true`. Danach das Ziel auf den Nodes neu einrichten.
- **Plattenwarnung nach freiem Platz:** Warnung/kritisch erst, wenn die Prozent-Schwelle erreicht *und* weniger als
  30 GB bzw. 10 GB frei sind (einstellbar unter *Einstellungen → Zustand*, 0 = nur Prozent). Eine 4-TB-Platte bei 90 %
  meldet so nichts mehr, eine kleine Systemplatte wie bisher.
- **Einheitliche Symbole statt Emoji:** Alle Emoji auf den Seiten (🛡, 💾, ☁, ⏳, ✓ …) werden beim Ausliefern durch
  Linien-Symbole im gleichen Stil ersetzt (lokal, `templates/_icons.html`) – auch in Meldungen aus der Datenbank. In
  Auswahllisten, Tooltips und Seitentiteln bleibt nur der Text.
- **Alles lokal im Browser:** Die API-Doku (`/api/docs`) lädt Swagger UI nicht mehr vom CDN, sondern aus
  `static/swagger/`. Eine Content-Security-Policy lässt den Browser nur noch Inhalte vom eigenen Server laden
  (keine Web-Schriften, kein CDN, keine fremden Bilder); ein Test hält das fest.
- Proxmox-Node: „Nur den Agent aktualisieren“ nur, wenn eine neuere Version da ist (mit alt → neu), sonst „Agent
  aktuell“.
- **Kein Neustart mitten in einer Sicherung:** Ein angefordertes syschecker-Update wartet, bis laufende Sicherungen,
  Wiederherstellungen und Umzüge fertig sind; „Aktualisieren“ beim Git-Projekt von syschecker selbst wird solange
  abgelehnt (mit Hinweis, was läuft). API-Override `{"force": true}`.
- **WLAN oder LAN:** Die Netzwerk-Kachel zeigt die Art der aktiven Verbindung (WLAN, LAN, VPN …) und beim WLAN den
  Netznamen (macOS-Agent 0.2.8-mac; Linux und Windows aus Name bzw. Adapterbeschreibung).
- **Richtige Ein- und Mehrzahl** überall: „1 Tag“, „3 Tagen“, „1 Host“, „5 Hosts“ statt „Tag(en)“, „Host(s)“.
- „/“ heißt in Meldungen **Systemplatte (/)**, Windows-Laufwerke „Laufwerk C:“.
- Mac, Akku: aktuelle Ladung groß vorn, „Kapazität“ heißt jetzt **Akkuleistung**; Bluetooth getrennt nach
  „Verbunden“ und „Gekoppelt“ getrennt statt Legende.
- „Protokoll“ als Knopf neben „Abbrechen“ (laufende Sicherungen, VM-Seite).
- **Snapshots aufräumen:** *Proxmox → Zustand* und die VM-Seite weisen auf verwaiste Snapshots (Plan gelöscht/
  geändert), liegen gebliebene automatische, hängen gebliebene `vzdump` und Snapshots älter als 30 Tage hin – mit
  Grund je Snapshot. Nur Hinweis, gelöscht wird nichts automatisch (API `GET /api/v1/proxmox/snapshots/cleanup`).
- **Aufräumen nach Abbrüchen:** Test-VMs und vom externen Ziel geholte Dateien werden vor dem Anlegen vorgemerkt und
  nach dem Löschen nachgeprüft. Wird syschecker mitten im Lauf neu gestartet, räumt es danach selbst auf (nur
  eindeutig eigene VMs/Dateien, Fremdes wird gemeldet) und schreibt es ins Protokoll der Aufgabe.
- Wiederherstellungstest: **„alle gesicherten VMs je Lauf“** wählbar; das Protokoll nennt „x von y“.
- **Sicherung abbrechen:** laufende Sicherungspläne, „Jetzt sichern“, Snapshot-Pläne und Wiederherstellungstests
  haben einen Knopf **Abbrechen** (Jobs, Seite der Aufgabe, „Läuft gerade“; API `POST /api/v1/tasks/{id}/cancel`).
  Eine laufende Proxmox-Sicherung wird gestoppt, Snapshot/Zurückspielen laufen zu Ende, übrige VMs entfallen.
- **Wiederherstellungstest: ausführliches Protokoll** je Schritt – Stand (Datum, Größe), Holen (Dauer, MB/s),
  Zurückspielen als Test-VM mit eigener Nummer, Absicherung, Hardware, Prüfung und was das Gastsystem meldet
  (Betriebssystem, eingehängte Dateisysteme), Aufräumen. Die Meldung nennt die Test-VM-Nummer und dass das Original
  unberührt bleibt.
- **Programmgröße:** Mac (Agent 0.2.6-mac: `du` je App, zwischengespeichert – neu gemessen wird nur, was sich
  geändert hat) und Windows (Agent 0.14.3-win: Größe laut Installer). Spalte *Größe*, auf dem Mac sortierbar.
- **Browser-Erweiterungen** nach Browser gruppiert, der Browser als hervorgehobene Überschrift mit Anzahl.
- **Mac: mehrere Programme auf einmal entfernen.** Unter *Programme* je Eintrag ein Häkchen; die Leiste unten fasst
  alle gewählten Befehle zu **einem** zusammen (Programme, Homebrew, Installer-Pakete, Deinstallationsprogramme) –
  einmal Passwort (`sudo -v`), dann nacheinander mit Überschrift je Eintrag.
- **Mac-Programme vollständig:** Der Agent durchsucht zusätzlich die Programme-Ordner und die Herstellerordner unter
  `Application Support` (z. B. JDownloader) – auch was `system_profiler` nicht kennt; Herkunft über die Signatur.
  Je Programm ein Befehl **„entfernen“** zum Kopieren (App/Herstellerordner und Reste unter `~/Library`; Homebrew
  `brew uninstall`; Installer-Pakete per Quittung); die Suche filtert alle Listen der Seite.
- **Akku & Zubehör** als eigene Kachel: Kapazität als Balken, Bluetooth-Geräte als Chips mit Symbol (verbunden
  hervorgehoben), Drucker mit lesbarem Namen und Anschluss (USB, Netzwerk mit Adresse, Bonjour).
- **Jobs:** Dauer in der Liste („14 min 40 s“, laufende: „läuft …“).
- **Anmelde- und Hintergrundobjekte** nach Status sortiert (aktiv, aus, nicht erlaubt).
- **Aufnehmen:** eigener Block **„Proxmox-Node“** mit dem Befehl für die Node-Shell (ohne Profil, feste Kategorie,
  Schutz erklärt) und für Linux ein Befehl **ohne Profil** – vorher gab es nur Befehle je Profil.
- **Mac: löschbarer Speicher** (iCloud-Dateien, Caches, lokale Snapshots) wird mitgemeldet und bei „Platte voll“ sowie
  unter Laufwerke als „dazu X löschbar“ angezeigt – der Finder zählt ihn als verfügbar, die Warnung richtet sich
  weiter nach dem wirklich freien Platz (Agent 0.2.4-mac).
- **Clients: nach dem Wiederkommen kurz warten.** War ein Client offline, als ein Zeitplan- oder Rollout-Job fällig
  wurde, läuft der Job erst 5 Minuten nach dem Wiederkommen (Einstellung *Clients → Nach dem Wiederkommen*, API
  `reconnect_delay`); die Jobliste zeigt „Client offline“ bzw. „startet um …“.
- **Mac im Detail (Agent 0.2.4-mac):** neue Reiter *Autostart* (Anmelde- und Hintergrundobjekte, LaunchAgents/
  Daemons mit Signatur) und *Berechtigungen* (TCC – nur lesbar mit Festplattenvollzugriff für `osascript`, Abwägung in
  docs/macos.md); Übersicht mit Akku, Time Machine, Startsicherheit, Freigaben (Datei-, Internet-, Druckerfreigabe,
  Entfernte Verwaltung), Bluetooth und Druckern; Konfigurationsprofile im Reiter *Sicherheit*; Browser-Erweiterungen
  von Safari, Chrome, Edge, Brave, Chromium, Vivaldi, Arc, Opera und Firefox im Reiter *Programme*. Stündlich, nur lesend.
- **Netzwerk-Kachel** auf der Übersicht (Linux, Windows, macOS): aktive Karte (Standardroute) mit IP, MAC, Gateway,
  DNS-Servern und Suchdomänen – jeweils **automatisch (DHCP)**, **statisch** oder gemischt. Die Herkunft melden die
  Agents: Linux 0.11.27 aus den DHCP-Leases (systemd-networkd, NetworkManager, dhclient), Windows 0.14.1-win aus der
  Registry (`NameServer`/`DhcpNameServer`), macOS 0.2.3-mac aus `ipconfig getpacket`; Bericht-Felder
  `net.dns.servers_source`/`search_source`.
- **Mac: Homebrew und Installer-Pakete** (Agent 0.2.4-mac): Homebrew-Pakete (gewünscht/Abhängigkeit, als Dienst
  eingerichtet), Casks mit Hinweis auf neuere Version; über den macOS-Installer installierte Pakete (`.pkg`, z. B.
  MySQL) – im Reiter *Programme*. `brew` selbst wird nicht ausgeführt.
- **DNS gemischt:** bei „teils DHCP, teils statisch“ steht jetzt je Server die Herkunft und was der DHCP-Server gemeldet
  hat (Bericht-Feld `net.dns.servers_dhcp`).
- **DNS-Herkunft:** fest eingetragene DNS-Server/Suchdomänen haben Vorrang – vorher wurde „teils DHCP, teils statisch“
  gemeldet, wenn ein fest eingetragener Server zufällig auch in der DHCP-Vorgabe stand. macOS liest die Einstellung der
  aktiven Verbindung (`networksetup -getdnsservers`), Windows `NameServer` (Registry), Linux netplan, systemd-networkd
  und NetworkManager (Agents macOS 0.2.4, Windows 0.14.2, Linux 0.11.28; Bericht-Feld `servers_static`).
- **Mac: selbst gebaute Apps** (Xcode-Build-Ordner, Entwicklungs- oder Ad-hoc-Signatur) als eigene Liste
  „Selbst gebaut (Entwicklung)“ – nicht als installierte Programme, nicht für veraltete Programme.
- **Mac-Programme:** Pfad je Programm, sortierbar nach Name oder Herkunft; Deinstallationshelfer nur ausgeblendet, wenn
  das Programm selbst da ist (gleicher Ordner oder passender Name) – sonst unter dem Programmnamen mit Hinweis „nur
  Deinstallationsprogramm gefunden“.
- **Feinere Auslastung:** Agents messen CPU, Arbeitsspeicher und Last alle 10 s (Linux, `metrics_interval`) bzw.
  30 s (Windows, macOS; im Akkubetrieb 2 min) und liefern je Minute Mittel und Spitze mit dem Bericht – bei Ausfall
  bis 24 h gepuffert und nachgeliefert. Diagramme: neuer Zeitraum **6 Stunden** (Minuten-Abschnitte), gestrichelte
  Spitzen-Linie bei CPU und RAM; Stundenwerte behalten die Spitzen. Minutenwerte 2 Tage. macOS zeigt jetzt auch die
  CPU-Auslastung. API: `range=6h`, Bericht-Feld `metrics`. Agents: Linux 0.11.26, Windows 0.14.0-win, macOS 0.2.2-mac.
- **Mac-Programme nach Herkunft:** Reiter *Programme* zeigt zuerst die vom Benutzer installierten (App Store,
  identifizierter Entwickler, unbekannte Herkunft), die Apple-Systemprogramme eingeklappt darunter.
- **Mac-Erinnerung je Programm:** „Benutzer erinnern“ schickt je veraltetem Programm eine kurze Mitteilung
  (macOS kürzt lange ab); aus *Veraltete Programme* nur für das gewählte Programm. API: `mac_notify` mit `items`.
- **Proxmox-Nodes als feste Kategorie** statt Profil: überall „Proxmox-Node“ statt „ohne Profil“, kein Profil
  setzbar (Web, API, Agent-Konfiguration), keine Profil-Abweichungen; früher zugeordnete Profile werden entfernt.
- Meldung **„VM-Sicherung fertig“** (Push, E-Mail …) mit der übertragenen Menge je VM; Fehlschläge listen die VMs.
- API: Fortschritt laufender Sicherungen (`running`, `progress_percent` bei Plänen, `progress` bei „Jetzt sichern“),
  je Ziel `transfer` und Stand der Nodes – die App zeigt Balken, geschützte Nodes und „Nodes einrichten“.

- **Proxmox-Nodes geschützt:** Läuft der Agent auf einem Proxmox-Node, führt syschecker dort nie Updates, Neustarts,
  Paket- oder Systemänderungen aus – nicht per Zeitplan, Rollout, Massenaktion, Host-Seite oder API. Der Agent lehnt
  auf dem Node selbst alles außer lesenden Aufträgen ab; abgelehnte Aufträge stehen unter Jobs. Host-Seite mit
  „🛡 Proxmox-Node“ nur zum Ansehen ([docs/proxmox.md](docs/proxmox.md#geschützte-proxmox-nodes)).
- **Sicherungsziele per Knopf auf den Nodes einrichten** (Nodes mit Agent): Stand je Node (eingerichtet, läuft,
  Fehler, veraltet) auf der Ziel-Karte und der Einrichtungsseite; Zugangsdaten stehen nie im Job; beim Löschen eines
  Ziels räumt der Agent es wieder ab; API `POST /api/v1/vm-backup-targets/{id}/nodes`. Der Befehl zum Kopieren bleibt.
- **Fortschritt** laufender Sicherungen: „Sicherung 45 % (2,0 GiB von 4,5 GiB)“, dann „Upload 15 %“ mit Balken
  (Pläne und „Jetzt sichern“).
- **Fehlt rclone/restic/borg** auf einem Node, installiert der Upload-Hook es selbst nach; Fehlermeldungen sagen oben
  in einem Satz, was los ist und was zu tun ist.
- **Installation mit einem Befehl** für den echten Betrieb: `sudo sh tools/install.sh` fragt nur nach dem Namen
  des Servers, installiert Docker, legt `deploy/.env` mit Admin-Passwort an, nimmt ein vorhandenes Zertifikat aus
  `deploy/tls/` oder stellt mit einer eigenen kleinen CA eins aus, startet syschecker und zeigt Adresse und Passwort.
  Erneut ausführen = Update, das eigene Zertifikat wird rechtzeitig erneuert ([INSTALL.md](INSTALL.md), Teil B0).
- **PostgreSQL und Standby-Server:** `SYSCHECKER_DATABASE_URL` setzt PostgreSQL statt SQLite ein
  (`deploy/docker-compose.postgres.yml` für den Einstieg). Umzug mit `syschecker-server migrate-db`. Ein zweiter
  syschecker-Server an derselben Datenbank läuft als Standby: Zeitpläne, Sicherungen, Benachrichtigungen und Ping
  laufen nur auf dem aktiven Server (Sperre in der Datenbank), fällt er aus, übernimmt der andere nach etwa 30 s.
  Mehrere Datenbank-Server über eine Adresse mit mehreren Hosts (`target_session_attrs=read-write`). Anzeige unter
  *Über syschecker → Server und Datenbank* mit Replikation, `GET /api/v1/system/nodes`,
  `syschecker-server standby-status`. Backups behalten ihr Format und lassen sich auf beiden Datenbanken
  wiederherstellen; neu `syschecker-server backup-now` ([docs/standby.md](docs/standby.md)).
- Zustände „läuft gerade“ (Sicherungsplan, Wiederherstellung, Snapshot vor einem Update, geprüftes Update,
  Bauplan-Erstellung, reservierte VMIDs) liegen jetzt in der Datenbank statt im Speicher eines Prozesses – nichts
  startet doppelt, auch nicht zwischen den Containern `web`, `ingest` und `worker`; nach einem Absturz werden sie von
  selbst frei.
- **Abnahmetest** `tools/abnahme.py` gegen eine echte Test-Installation mit Test-Proxmox: Bauplan bis Agent,
  Einrichtung, Jobs, Abbrechen, Neustart mitten im Job, Sicherung mit Zurückholen, Aufräumen
  ([docs/abnahme.md](docs/abnahme.md)).
- **Verläufe** (Reiter „Leistung“ auf Host- und VM-Seiten, API, App): CPU-Auslastung, Arbeitsspeicher, Platte und
  Antwortzeit samt Erreichbarkeit für 1 Tag bis 1 Jahr, mit Grenzwert-Linien, Tabellenansicht und Tastaturbedienung.
  Auch für fremde VMs ohne Agent (Werte aus Proxmox). Rohwerte 14 Tage, Stundenwerte 400 Tage
  ([docs/zustand.md](docs/zustand.md#verläufe-reiter-leistung)).
- **Bereitschaft** (Übersicht → Bereitschaft & Alarme, API, App): kritische Meldungen werden zu Alarmen zum
  Bestätigen und Erledigen; Bereitschaftsplan (wöchentlich/täglich) mit Vertretungen; Eskalation in Stufen mit
  Erinnerung, persönlich per E-Mail, App-Push und ntfy; „Übernommen von …“ an die anderen; Entwarnung schließt den
  Alarm; Hinweis „🚨 Alarm“ in der Kopfzeile ([docs/bereitschaft.md](docs/bereitschaft.md)).
- **VM-Sicherung:** Jedes Ziel kann Ziel 1 sein – auch nur extern (z. B. Restic auf der Hetzner Storage Box). Pläne
  für einzelne VMs per Auswahlliste. **Jetzt sichern** auf der VM-Seite an ein frei gewähltes Ziel (auch Cloud),
  optional mit zweitem Ort (Web, API). Laufende Pläne zeigen ihren Fortschritt oben auf der Seite und aktualisieren
  sich selbst; das Ergebnis je VM steht unter „Letzte Läufe“. Fehler beim Speichern eines Plans behalten alle
  Eingaben.
- **Vertrauen:** SBOM (CycloneDX) jeder Installation (*Über syschecker*, `GET /api/v1/system/sbom`,
  `syschecker-server sbom`) und je Release; **signierte Releases** (SSH-signierter Tag und `SHA256SUMS.sig`,
  `tools/verify-release.sh`), der Updater installiert mit `--signers` nur noch signierte Releases
  ([docs/releases.md](docs/releases.md)). Unterlagen für einen Sicherheitstest ([docs/sicherheitstest.md](docs/sicherheitstest.md)),
  automatisch erzeugte Liste aller Routen mit Anmeldung ([docs/angriffsflaeche.md](docs/angriffsflaeche.md)),
  [SECURITY.md](SECURITY.md) zum vertraulichen Melden von Schwachstellen.
- **Alle Aktivitäten unter Jobs:** Server-Aufgaben (VM-Sicherungspläne, Jetzt sichern, Wiederherstellungstests,
  Wiederherstellen, Umzüge, VM-Aktionen, Snapshots, Backup von syschecker, Updates) stehen unter *Jobs* neben den
  Agent-Jobs – mit Filter, Status, Auslöser und Protokoll (`/tasks/<id>`, API `/api/v1/tasks`). Fehlgeschlagene
  Proxmox-Aufgaben melden den Grund aus dem Proxmox-Protokoll.

- **Mehrere syschecker-Server gleichzeitig hinter einem Load Balancer** (mit PostgreSQL): Oberfläche, API und Agents
  beantwortet jeder Server, ohne „Sticky Sessions“; `SYSCHECKER_LB_NETS` reicht die echte Absender-Adresse durch
  (Admin-Netze, Kontosperre, Audit). „Jetzt sichern“ auf den Backup-Storage und der Abgleich der Sicherheitsmeldungen
  laufen jetzt auch über mehrere Prozesse und Server nur einmal
  ([docs/standby.md](docs/standby.md#mehrere-server-gleichzeitig-hinter-einem-load-balancer)).
- **Wiederherstellungstest von externen Zielen** (Restic, Borg, S3 …), automatisch per Plan: Ein Proxmox-Node mit
  Agent holt den neuesten Stand in die Zwischenablage (Platzprüfung, niedrige Priorität, der Node läuft weiter), daraus
  entsteht die Test-VM, danach wird die Datei gelöscht. Plan-Feld *Sicherungen von* bzw. API `restore_source`
  ([docs/proxmox.md](docs/proxmox.md#wiederherstellungstest-geht-das-backup-wirklich)).
- **Bandbreite und Upload-Zeitfenster je Sicherungsziel:** höchstens N Mbit/s (rclone, Restic, Borg); geplante Läufe
  starten nur im Zeitfenster (z. B. 22:00–06:00) und warten sonst, von Hand gestartete laufen sofort
  ([docs/proxmox.md](docs/proxmox.md#bandbreite-und-upload-zeitfenster)). Danach das Ziel auf den Nodes erneut
  einrichten.
- **Platz am Sicherungsziel:** belegt (Borg/Restic dedupliziert), gesamt und frei, Verlauf, Prognose „voll in ~N
  Tagen“, Bedarf je VM und Meldung „Sicherungsziel wird voll“; API `GET /api/v1/vm-backup-targets/{id}/space`
  ([docs/proxmox.md](docs/proxmox.md#platz-am-ziel)).
- **Updates der Proxmox-Nodes** unter *Proxmox → Zustand* mit Paketliste und Hinweis auf neuen Kernel (Neustart
  nötig) bzw. QEMU – nur zur Anzeige, syschecker installiert dort weiterhin nichts. API: `update_list`,
  `update_kernel`, `update_qemu` je Node in `GET /api/v1/proxmox/health`.
- Englische Anleitung für Proxmox, VM-Sicherung und Sicherungsziele ([docs/en/proxmox.md](docs/en/proxmox.md)).

- **Screenshots** der wichtigsten Seiten je Version unter `docs/screenshots/v<version>/` (hell, dunkles Design unter
  `dunkel/`; mit VM-Sicherung und Sicherungs-Übersicht), erzeugt mit Beispieldaten von `tools/screenshots.py`
  (Playwright); Funktionsübersicht auf Deutsch und Englisch
  ([docs/funktionen.md](docs/funktionen.md), [docs/en/features.md](docs/en/features.md)).
- **Update wartet, solange die VM gesperrt ist:** Läuft auf einer Proxmox-VM gerade ein Backup (oder Snapshot,
  Verschieben …), schlägt ein Update-Job nicht mehr mit „VM is locked (backup)“ fehl. syschecker wartet, versucht es
  alle 2 Minuten erneut und führt Snapshot und Update aus, sobald das Backup fertig ist (Wartungsfenster gelten weiter,
  höchstens 8 Stunden). Am Job steht „wartet: VM gesperrt (Backup läuft) seit …“. Bereits so gescheiterte Jobs der
  letzten 7 Tage legt syschecker einmal automatisch neu an.
- **CIS-Abgleich für Linux** (*Sicherheit → CIS-Abgleich*, Reiter *CIS* je Maschine): OpenSCAP mit den CIS-Profilen von
  ComplianceAsCode (Level 1/2, Server/Workstation) für Ubuntu 22.04/24.04, Debian 12/13, RHEL 8/9 und AlmaLinux 9.
  Prüfinhalt per Knopf (SHA-512 geprüft) oder Upload, Erfüllungsgrad, Regeln mit CIS-Nummer, Begründung und
  Behebungs-Skript (wird nicht ausgeführt), Ausnahmen mit Begründung, Verlauf, CSV-Bericht, Meldung „Regel nicht mehr
  erfüllt“, wöchentlich automatisch. Nur prüfen; nie auf Proxmox-Nodes ([docs/cis.md](docs/cis.md)).
- **iPhone und iPad im Gerätemodus der App:** QR-Code unter *Maschinen aufnehmen* (Einmal-Token), die App meldet
  Modell, iOS-Version, Code-Sperre und Akku – beim Öffnen, im Hintergrund und per Kurzbefehl. syschecker warnt
  bei veraltetem iOS (Vergleich mit dem SOFA-Feed), fehlender Code-Sperre und Geräten, die sich nicht melden; „Erinnerung
  senden“ per Apple Push ohne Inhalt. Kein Standort, keine App-Liste ([docs/ios.md](docs/ios.md)).
- *Maschinen aufnehmen → Bestehende Maschine* zeigt neben Linux auch die fertigen Befehle für **Windows** (Server mit
  Registrierungs-Token, Arbeitsplätze mit Client-Token) und **Mac**, dazu einen Hinweis zu iPhone/iPad und Proxmox-Nodes.
- Laufende Sicherungspläne zeigen die **geschätzte Restzeit** („noch ca. 1 h 10 min“, nach Plattengröße, ab der
  zweiten VM).
- Restic-Stände tragen zusätzlich den **VM-Namen** als Tag (`name-lxws01`); aufgeräumt wird weiter je VM.
- Job-Liste: **Git-Abgleiche ausblenden** (je Benutzer, nur die Anzeige).
- Wiederherstellungstest: fehlt das Ziel auf den Nodes, steht beim Ergebnis ein Knopf **„Beheben“** (richtet es auf
  allen Nodes ein bzw. führt zur Agent-Installation); die Meldung nennt den richtigen Menüweg.

### Geändert
- **Eigene Rückfragen statt Browser-Fenstern:** Sicherheitsabfragen („… wirklich?“), Eingaben (z. B. Grund) und
  Hinweise erscheinen als Dialog im syschecker-Design statt als „10.0.0.10:8000 says“. Der Knopf heißt wie die
  Aktion („Updates installieren“, „Löschen“ in Rot); auf dem Handy kommt der Dialog als Blatt von unten mit großen
  Knöpfen. Esc oder ein Tipp daneben bricht ab.
- **Server- und Client-Liste auf dem Handy als Karten:** Name, Zustand und Status oben, darunter IP, Profil und System,
  dann nur Kennzahlen mit Inhalt (Updates, Warnungen, Abweichungen …) – statt einer abgeschnittenen Tabelle mit
  sehr hohen Zeilen. Auf Tablets entfallen die Spalte „Pakete“ und die Kernel-Zeile; passt die Liste dann immer noch
  nicht, erscheint sie auch dort als Karten.
- **Nie mehr seitlich scrollen:** Tabellen, die nicht in die Breite passen, werden auf jeder Seite automatisch zu
  Karten mit Beschriftung je Wert. Unter-Menüs und die Monatsleiste brechen um statt seitlich zu laufen. Lange
  Befehle, Code und Knöpfe brechen um, Formulare werden auf dem Handy einspaltig. Aufklappmenüs öffnen zur Seite, auf
  der Platz ist. Geprüft wurden alle Seiten bei 360, 390, 820, 1024 und 1280 Pixel Breite.
- **Git: laufende Jobs sind sichtbar:** solange ein Abgleich, ein Update oder das Startskript läuft oder wartet, zeigt
  die Projektkarte „wird aktualisiert …“, „Startskript läuft …“ usw. (mit Link zum Protokoll) statt „neuer Stand
  verfügbar“. „Jetzt abgleichen“, „Aktualisieren“, „Startskript ausführen“ und die Commit-Knöpfe sind bis zum Ende
  ausgegraut.
- **Neues, farbigeres Design auf allen Seiten:** jeder Menübereich hat eine eigene, ruhige Farbe (Punkt im Menü,
  Symbol im Seitenkopf). Alle Seiten haben denselben Seitenkopf mit Symbol, einem Satz zum Zweck und den Aktionen
  rechts; Unterseiten einen Zurück-Knopf, Maschinen- und Detailseiten eine Statuszeile. Kennzahlen stehen in Kacheln
  mit Symbol – rot oder gelb getönt nur, wenn wirklich etwas offen ist, ein Klick zeigt die Betroffenen. Einheitliche
  Knöpfe (Haupt-, Neben-, dezenter und Lösch-Knopf) statt Textlinks; leere Listen erklären, wozu die Seite da ist, und
  haben einen Knopf zum Anlegen; kurze Hinweiskästen an Ort und Stelle. Dashboard neu geordnet (Zustand, Updates,
  Bestand), *Über syschecker* mit Versionskarten, Agents im Einsatz, Server und Datenbank sowie den Neuerungen als
  übersichtliche Liste; Export-Menü der Maschinenseiten aufgeräumt; Fußzeile mit Hilfe, Über, API und Zeitzone.
- **Einheitlicheres Design:** auf dem Handy und in Fenstern bis 1240 px Breite klappt das Hauptmenü über den Knopf
  *Menü* auf, statt Bereiche abzuschneiden; Suche, Hilfe und Konto bleiben in der Kopfzeile. Die eingeklappten
  Erläuterungen oben auf den Seiten sehen aus wie die Kästen „Kurz erklärt“; leere Listen und lange Hinweise
  (z. B. „wartet: VM gesperrt …“) brechen sauber um.
- **Paketkatalog:** Pakete und Windows-Programme werden – wie überall sonst – in einem Seitenpanel angelegt; „Aus
  dem Bestand übernehmen“ ebenfalls.

### Behoben
- **Meldung „VM-Sicherungsplan …: 1 VM fehlgeschlagen“** nannte zuerst alle erfolgreichen VMs – in einer SMS
  wurde die fehlgeschlagene dann abgeschnitten. Jetzt steht der Fehler (VM und Grund) direkt unter dem Titel, die
  erfolgreichen VMs folgen nur als Nummern („Ohne Fehler: 100, 101 …“).
- **Git-Projekte:** Fehlgeschlagene Abgleiche erklären häufige Ursachen in einem Satz – vorn in der Meldung und auf der
  Job-Seite: SSH-Port gesperrt (bei github.com mit dem Hinweis, das Netz von GitHub freizugeben, AS36459), Name nicht auflösbar,
  Deploy-Key nicht hinterlegt, unbekannter Host-Schlüssel, Repository nicht gefunden.
- „Jetzt sichern“ (API ohne Ziel): Wurde die Sicherung genau während einer Statusabfrage fertig, konnte das echte
  Ergebnis mit „abgebrochen – syschecker wurde neu gestartet“ überschrieben werden. Der Stand wird jetzt nach der
  Prüfung der Sperre neu gelesen.
- Sicherungs-Übersicht „2 Orte“: Die Zwischenablage eines externen Ziels (z. B. `cloud-backup`, Dump vor dem Upload
  zur Storage Box) zählte als eigener Ort. Jetzt nicht mehr – Storage Box allein = 1 Ort (mit Hinweis).
- macOS: schreibgeschützte Volumes (Cryptex-/Simulator-Abbilder, eingehängte .dmg) zählen nicht als Laufwerke
  (Agent 0.2.7-mac per `mount`; der Server verwirft die Abbild-Pfade auch von älteren Agents).
- Platten-Prognose: „in etwa 0 Tag(en) voll (zwischen 0 und 0)“ nach einem Sprung (macOS: anderes Volume als „/“,
  Platte vergrößert) – solche Sprünge und Kapazitätswechsel starten die Prognose neu; nicht mehr gemeldete Volumes
  bekommen keine Prognose; „in weniger als einem Tag“ statt „0 Tag(en)“.
- Wiederherstellungstest vom externen Ziel: lag der Stand noch lokal in der Zwischenablage, nahm der Agent diese
  Kopie statt vom Ziel zu holen – und syschecker löschte danach die lokale Sicherung. Agent **0.11.29** holt immer
  vom Ziel unter eigenem Test-Namen; mit älteren Agents meldet der Test das und löscht nichts.
- „abgebrochen (syschecker wurde neu gestartet)“ kam nach 8 Stunden Laufzeit, auch wenn die Aufgabe noch lief
  (lange Uploads). Jetzt per Lebenszeichen erkannt.
- Warten auf Proxmox: kurze Verbindungsabbrüche (bis 5 min) führen nicht mehr sofort zum Fehler.
- Wiederherstellungstest „alle VMs“: nur VMs mit Sicherung an der Quelle (übrige im Protokoll als übersprungen),
  statt ungesicherte VMs jedes Mal als „fehlgeschlagen“ zu melden.
- Wiederherstellungstest, Knopf „Beheben: auf allen Nodes einrichten“: zeigt danach den echten Stand (läuft / Fehler
  mit Meldung / eingerichtet mit „Test jetzt wiederholen“) statt weiter denselben Knopf.
- Veraltete Programme (Mac): Apples eigene Programme (Herkunft „apple“ oder unter `/System/`) werden nicht mehr
  gegen gleichnamige Fremdprogramme im Homebrew-Katalog verglichen – z. B. „Batteries 1.0 → 3.1.5“ war falsch.
- macOS: Ist von einem Programm nur noch das Deinstallationsprogramm da (z. B. TeamViewer), bietet die Liste
  **„deinstallieren“** (`open …`) an statt es zu löschen – sonst blieben Dienste, Treiber und Anmelde-Plugins zurück.
- macOS, Installer-Pakete: je Hersteller **ein** Eintrag mit **einem** Befehl (TeamViewer: acht Pakete). Der Befehl
  liest den Ort aus der Quittung, überspringt schon entfernte Pakete („keine Quittung mehr“) statt abzubrechen und
  räumt leere Herstellerordner auf; liegt ein Deinstallationsprogramm des Herstellers bei, steht es daneben.
- macOS: Xcode-Simulatoren (`/Library/Developer/CoreSimulator/…`, schreibgeschützte Images, immer „zu 97 % voll“)
  zählen nicht mehr als Laufwerke – keine Warnungen, keine Prognose, keine Liste (Agent 0.2.5-mac; der Server
  verwirft solche Einträge auch von älteren Agents).
- Akku & Zubehör: einheitliche Linien-Symbole statt Emoji; Druckeranschluss als eigene Plakette.
- VM-Sicherung: übertragene Menge wurde teils in Byte angezeigt („von 10070919680.0 B“) – jetzt immer lesbar (9.4 GiB).
- macOS: Programme-Liste ohne Helfer aus Datencontainern (`group.is.workflow`, `com.apple.ctcategories`) und ohne
  in Apps eingebettete Hilfs-Apps (Agent 0.2.3-mac; der Server blendet solche Kennungen auch bei älteren Agents aus).
- Doppelte Programmnamen (macOS: Siri/Tipps in `/System/Applications` und CoreServices) wechselten bei jedem Bericht
  die Version („aktualisiert 1.0 → 3605 …“ hin und her) – jetzt zählt immer derselbe Eintrag (Programme-Ordner, dann
  höhere Version).
- Mac-Seriennummer in normaler Schrift mit „kopieren“.
- macOS/Windows vor dem ersten Inventar: laufende Jobs galten nach 60 s als „Ergebnis nicht angekommen“ (der Server
  erkannte den Mac erst am Inventar) – jetzt schon an der Machine-ID (`mac-…`, `win-…`).
- **macOS-Agent 0.2.1-mac:** Jobs starteten unter launchd nicht (`nohup` bricht ohne Konsole ab) und blieben auf
  „läuft“ – jetzt eigener Prozess per NSTask (Rückfall: Shell ohne nohup), Ausgabe je Job in `jobs/job-<Nr>.log`,
  Job-Prozesse ohne Ergebnis werden nach 2 Minuten mit dieser Ausgabe als fehlgeschlagen gemeldet. Von 0.2.0-mac
  einmal von Hand aktualisieren (`install.sh` ohne `--token`, siehe docs/macos.md).
- Dashboard: gerade aufgenommene Maschinen ohne erstes Inventar erscheinen als „noch kein Inventar“ statt mit
  Fragezeichen und zählen nicht als eigenes Betriebssystem, Kernel oder Agent-Version.
- Der tägliche automatische Abgleich der Sicherheitsmeldungen lief seit dem Umbau für mehrere Server nicht mehr (Fehler
  im Zeitplan); von Hand ging er. Ein neuer Test führt jetzt alle Hintergrund-Aufgaben einmal aus.
- Übertragungs-Statistik: Beim ersten Lauf stand „nur Änderungen“, obwohl fast alles neu war – jetzt „fast alles neu“
  bzw. „… % lagen schon am Ziel“.
- „Zurückholen“: Restic-Stände, deren Zeit 7 Nachkommastellen hatte, standen ohne Datum ganz unten – die Zeit wird
  jetzt immer gelesen (sonst aus dem Dateinamen). Hinweis, was die Größe bei Restic/Borg bedeutet.
- Zähler offener Updates an einer Stelle berechnet: Der Abgleich der Sicherheitsmeldungen zählte zurückgestellte
  Updates wieder als offen, und Hosts ohne neues Inventar behielten den alten Zähler – beim Start rechnet syschecker
  jetzt alle Hosts neu. Der Reiter „Updates“ ist bei nur zurückgestellten Updates nicht mehr orange.
- Zurückgehaltene Updates (z. B. Kernel-Metapakete wie `linux-headers-generic`) färben Hosts nicht mehr orange: Wie
  gestaffelte Updates zählen sie nicht als offen und stehen ruhig als „⏳ N zurückgestellt“ neben „aktuell“ –
  Sicherheitsupdates und Updates mit CVE zählen weiter ([docs/zustand.md](docs/zustand.md#zurückgestellte-updates-gestaffelt-zurückgehalten)).
- Sicherungs-Übersicht und „VM ohne aktuelles Backup“ zählen Sicherungen, die nur am externen Ziel liegen (Restic/
  Borg als Ziel 1, „Jetzt sichern“): keine falsche Meldung „noch nie gesichert“ mehr.
- Umlaute aus dem Proxmox-Protokoll („geprÃ¼ft“) werden repariert; „vor vor 2 d“ auf der Ziel-Karte.

### Agent
- Linux-Agent **0.11.34**: Git-Projekte überstehen eine Firewall, die den ersten Verbindungsaufbau verwirft (z. B.
  während sie eine Freigabe nach AS auflöst): Abgleich und Pull geben einen Verbindungsaufbau nach 20 Sekunden auf und
  versuchen es bei Verbindungsfehlern nach 10 und 30 Sekunden mit einer neuen Verbindung noch einmal – nicht bei
  abgelehntem Schlüssel oder fehlendem Repository. Vorher hing ein verworfener Aufbau bis zu zwei Minuten.
- Linux-Agent **0.11.33** und Windows-Agent **0.14.4-win**: neuer, nur lesender Job `pkg_search` für die Suche im
  Paketkatalog (`apt-cache search`, `dnf repoquery`, `zypper search`, `pacman -Ss`; Windows: `winget search`). Auf
  Proxmox-Nodes lehnt der Agent ihn ab. Auf Proxmox-Nodes über *Nur den Agent aktualisieren* einspielen.
- Linux-Agent **0.11.32**: Wiederherstellungstest wartet beim Holen vom externen Ziel bis zu 45 Minuten, wenn das
  Restic-/Borg-Repository gerade gesperrt ist (Aufräumen oder Prüfung der nächtlichen Sicherung), und entfernt dabei
  veraltete Sperren. Bleibt die Sperre, steht im Ergebnis ein klarer Satz (wer sperrt, seit wann) statt nur „the
  `unlock` command can be used to remove stale locks“ – auch bei älteren Agents übersetzt der Server die Meldung.
  Auf Proxmox-Nodes über *Nur den Agent aktualisieren* einspielen.
- macOS-Agent **0.2.10-mac**: Ein komplettes macOS-Update (auch Punkt-Updates wie 15.3) zählt nicht mehr als
  Sicherheitsupdate, sondern als normales Systemupdate – „nur Sicherheitsupdates“ installiert gezielt die
  Sicherheitsupdates (Safari, XProtect, Sicherheits-Antworten) statt alles Empfohlene. Bei „alle Updates“ lädt der Job
  das macOS-Update auf Macs mit Apple-Chip nur herunter (installieren braucht die Bestätigung eines Benutzers; vorher
  lief `softwareupdate` stundenlang, fragte nach dem Passwort und brach ab) und nennt es im Ergebnis. Die tausenden
  Fortschrittszeilen („Downloading: 12.34%“) sind auf den letzten Stand zusammengefasst; lange Ausgaben behalten
  Anfang und Ende – auch der Server kürzt Job-Ausgaben jetzt so.
- Linux-Agent **0.11.31**: Upload-Hook entfernt bei Restic vor Sicherung, Aufräumen und Prüfung veraltete Sperren
  (`restic unlock`) – ein abgebrochener Lauf blockiert die Prüfung am Ziel nicht mehr („the `unlock` command can be
  used to remove stale locks“). Wiederherstellungstest von Restic: Holen mit `restic restore` statt `restic dump`
  (mehrere Teile gleichzeitig, deutlich schneller). Danach das Ziel auf den Nodes neu einrichten.
- Linux-Agent **0.11.30**: Upload-Hook mit Rohabbildern (RAW=1), Wiederherstellungstest setzt Rohabbilder wieder zu
  einer `.vma`-Datei zusammen (Platzprüfung für Platten und Datei, Arbeitsverzeichnis wird immer gelöscht). Die
  automatische Einrichtung von Sicherungszielen verlangt jetzt 0.11.30.
- macOS-Agent **0.2.8-mac**: Art der Netzwerkverbindung (WLAN/LAN/VPN) und WLAN-Name.
- macOS-Agent **0.2.7-mac**: schreibgeschützte Volumes (Systemabbilder, .dmg) werden nicht als Laufwerke gemeldet.
- Linux-Agent **0.11.29**: Wiederherstellungstest holt immer wirklich vom externen Ziel (eigener Test-Dateiname,
  lokale Sicherung bleibt unangetastet). Auf Proxmox-Nodes über *Nur den Agent aktualisieren* einspielen.
- macOS-Agent **0.2.6-mac**: Größe je Programm. **0.2.5-mac**: keine Xcode-Simulatoren als Laufwerke.
- Windows-Agent **0.14.3-win**: Größe je Programm (`EstimatedSize`).
- Linux-Agent **0.11.25**: Auftrag `cis_scan` – CIS-Abgleich mit OpenSCAP (installiert bei Bedarf `openscap-scanner`,
  prüft mit niedriger Priorität, ändert nichts).
- Linux-Agent **0.11.24**: Upload-Hook taggt Restic-Stände mit dem VM-Namen. Auf Proxmox-Nodes über *Nur den Agent
  aktualisieren* einspielen, dann das Ziel erneut einrichten.
- Linux-Agent **0.11.23**: Auftrag `pve_restore_fetch` (Sicherung vom externen Ziel für den Wiederherstellungstest
  holen, nur auf Proxmox-Nodes, mit Platzprüfung). Auf Proxmox-Nodes über *Nur den Agent aktualisieren* einspielen.
- Linux-Agent **0.11.22**: Upload-Hook mit Bandbreiten-Grenze und Meldung des Platzes am Ziel. Auf Proxmox-Nodes über *Nur den Agent aktualisieren*
  (Host-Seite) einspielen, dann das Ziel erneut einrichten.
- Linux-Agent **0.11.21**: erkennt Proxmox-Nodes und führt dort nur lesende Aufträge, die Einrichtung von
  Sicherungszielen (`pve_backup_setup`) und Agent-Updates aus; alles andere lehnt er ab.
- Linux-Agent **0.11.20**: meldet die CPU-Auslastung (`resources.cpu_pct`).

## [0.13.0] – 2026-11-14

Erstes Release mit Versionsnummer, Changelog und Update-Knopf. Es fasst die Entwicklung bis hierher zusammen.

### Neu
- **syschecker aktualisieren:** Releases als Git-Tags, `CHANGELOG.md`, `tools/release.sh` (Tag, Quellarchiv mit
  Prüfsummen, Docker-Image). Der Updater auf dem syschecker-Host (`tools/install-updater.sh`) meldet neue Releases
  samt Changelog; *Verwaltung → syschecker aktualisieren* installiert sie auf Knopfdruck – Datenbank sichern, neu
  bauen und starten, prüfen, bei einem Fehler automatisch zurück auf die vorige Version. Meldungen „Neue
  syschecker-Version verfügbar“, „aktualisiert“, „Update fehlgeschlagen“.
- **Jobs abbrechen**, auch laufende; Zeitlimit je Job-Art; verlorene Ergebnisse werden erkannt bzw. vom Agent
  nachgeliefert. Ein fehlgeschlagener Job, der später mit derselben Aktion erfolgreich wiederholt wurde, gilt als
  erledigt (zählt nicht mehr unter „fehlgeschlagen“).
- **Baupläne:** Serien (`lxws01`, `lxws02` …) mit IP-Bereich, Profil an Proxmox-Template gebunden, Verantwortliche
  vorgeben, neue Maschinen komplett fertig bauen (alle Updates, Neustart, alte Kernel, ohne Wartungsfenster),
  Einrichtungsphase ohne Fehlalarme, „Komplett neu aufsetzen“, Gateway-Prüfung vor dem Bau; die VM wartet ohne
  Zeitlimit, bis das Netz steht.
- **VM-Sicherung:** Ziele Proxmox-Storage, PBS, S3, SFTP, FTP, Borg, Restic (auch Storage Box mit Passwort) und
  Rclone, verschlüsselt; Zwischenablage wird angelegt; Kopien am Ziel regelmäßig geprüft; Sicherungs-Übersicht nach
  der 3-2-1-Regel; Wiederherstellungstest; Wiederherstellen direkt aus syschecker; Inhalt externer Ziele anzeigen und
  einzelne Stände zurückholen; monatlicher Sicherungsbericht als PDF.
- **Proxmox:** PBS-Anbindung, SMART/SSD-Abnutzung der Nodes, VM-Laufzeit, Templates als eigene Liste.
- **Geprüftes Update für Docker und Git:** Snapshot, Funktionsprüfung, bei Fehlern zurückspielen.
- **Git-Projekte:** Verzeichnisse als einzelne Felder freigeben (Empfehlung `/srv`, auch `/var`), Klonen mit
  Zielvorschlag, Anleitung „So geht's“.
- **Zeitzone je Benutzer** für alle Zeiten (Seiten, Downloads, Protokolle, App).
- **Oberfläche:** alle Seiten modern, Anlegen und Bearbeiten im Seitenpanel, Teil-Aktualisierung ohne Unterbrechung,
  Eingaben gehen bei Fehlern nie verloren, Barrierefreiheit, Deutsch und Englisch.

### Geändert
- Sicherungsziele: alle Server-Schlüssel (ed25519, ECDSA, RSA) werden hinterlegt – rclone scheiterte sonst mit
  „knownhosts: key mismatch“.
- `fwupd-refresh` auf VMs wird abgeschaltet und nicht mehr als Fehler gemeldet.

### Agent
- Linux-Agent **0.11.19**: Lebenszeichen je Job, Abbruch auf Anforderung, Ergebnisse werden nachgeliefert, wenn der
  Server kurz nicht erreichbar war; `/var` als Git-Freigabe; alte Kernel aufräumen; Tastatur auf Ubuntu-Cloud-Images.
