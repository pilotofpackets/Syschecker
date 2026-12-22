# Zustand: Speicherplatz, Dienste, Zertifikate, Last/RAM

Jeder Agent meldet alle 5 Minuten Datenträger (inkl. Inodes), fehlgeschlagene systemd-Units, Last und Arbeitsspeicher sowie stündlich die gefundenen TLS-Zertifikate. Der Server bewertet das gegen die **Grenzwerte** (Menü *Verwaltung → Grenzwerte*). In VMs zählt ein fehlgeschlagenes `fwupd-refresh.service` nicht – dort gibt es keine Firmware zu aktualisieren, der Dienst scheitert dort regelmäßig. Es wird auch nicht angezeigt (Host-Seite, API, App), und der Server schaltet den Timer auf der VM automatisch ab (Agent ab 0.11.17).

| Prüfung | Standard | Schwere |
|---|---|---|
| Festplatte belegt (wie `df`) | ab 85 % Warnung, ab 95 % kritisch – jeweils nur, wenn auch weniger als 30 GB bzw. 10 GB frei sind | GB-Grenze 0 = nur Prozent. So meldet eine 4-TB-Platte bei 90 % (400 GB frei) nichts, eine 40-GB-Systemplatte schon |
| Inodes belegt | ab 85 % / 95 % | |
| Fehlgeschlagene systemd-Unit (`systemctl --failed`) | an, auf allen Hosts | kritisch |
| TLS-Zertifikat läuft ab | 21 Tage vorher Warnung, 7 Tage vorher kritisch, abgelaufen kritisch | |
| Arbeitsspeicher belegt (Spalte „available“ wie `free`) | ab 90 %, erst wenn es 15 min anhält | Warnung |
| Last je CPU-Kern (5-min-Mittel) | aus | Warnung, erst nach 15 min |

Ausnahmen: Mounts wie `/snap/*` und `/boot/efi` sowie Units per Muster (z. B. `e2scrub_*`) lassen sich global ausnehmen; einzelne Probleme auf einem Host mit **ignorieren** (Host → Tab *Zustand*). Ignorierte Probleme bleiben sichtbar (blass), lösen aber nichts aus.

## Wo sehe ich was?

- **Host → Zustand**: aktive Probleme, Datenträger mit Balken, Last/RAM/Swap, fehlgeschlagene Dienste, alle Zertifikate des Hosts
- **Maschinen → Betriebszustand** (`/health`): alle aktiven Probleme aller Hosts, filterbar nach Art
- **Sicherheit → Zertifikate** (`/certs`): alle Zertifikate aller Hosts, zuerst die, die am frühesten ablaufen
- Dashboard: Kachel „mit Zustandsproblemen“ und Spalte *Zustand* in der Hostliste; die Probleme erscheinen auch in der Übersicht jedes Hosts

## Verläufe (Reiter „Leistung“)

**Host → Leistung** (Linux, Windows, macOS) und die **VM-Seite** (*Proxmox → VMs → VM*) zeigen, wie sich die Werte
über die Zeit entwickelt haben – vier kleine Diagramme mit gemeinsamer Zeitachse:

| Diagramm | Woher | Hinweis |
|---|---|---|
| **CPU-Auslastung** in % | Linux-Agent ab **0.11.20** (aus `/proc/stat`), Windows-Agent, macOS-Agent ab **0.2.2-mac** (Summe aus `ps`), fremde VM: Proxmox | Ältere Linux- und macOS-Agents: stattdessen **Systemlast je Kern** (1-min-Mittel) |
| **Arbeitsspeicher** belegt in % | Agent (wie `free`, Spalte „available“), fremde VM: Proxmox | gestrichelt: RAM-Grenzwert |
| **Platte** in % | das am vollsten belegte Laufwerk; fremde VM nur bei Containern (LXC) | gestrichelt: Grenzwerte Warnung/kritisch |
| **Antwortzeit** in ms | Ping von syschecker | rote Marken am Boden = Abschnitte ohne Antwort; oben steht die **Erreichbarkeit** in % |

- **Zeitraum:** 6 Stunden, 1 Tag, 7 Tage, 30 Tage, 90 Tage, 1 Jahr (die Auswahl merkt sich der Browser). Je Abschnitt
  (1 min, 5 min, 30 min, 2 h, 6 h, 1 Tag) zeigt die Linie den **Mittelwert**, die dünne gestrichelte Linie bei CPU und
  Arbeitsspeicher die **Spitze**, wo sie sich abhebt; beim Zeigen mit der Maus (oder Tastatur: Diagramm anwählen, ←/→,
  Pos1/Ende) stehen über allen vier Diagrammen Zeitpunkt, Wert und – wo höher – die Spitze.
- **Lücken** in der Linie: In der Zeit kam kein Bericht (Host aus, Agent gestoppt, VM aus) – syschecker erfindet keine
  Werte. **Als Tabelle** zeigt alle Abschnitte zum Nachlesen.
- **Gemessen** wird auf zwei Wegen:
  - **Minutenwerte vom Agent** (Linux ab **0.11.26**, Windows ab **0.14.0-win**, macOS ab **0.2.2-mac**): der Agent
    misst CPU, Arbeitsspeicher und Last alle **10 s** (Linux; `metrics_interval` in der agent.conf) bzw. **30 s**
    (Windows, macOS; im Akkubetrieb alle 2 min), bildet je Minute **Mittel und Spitze** und liefert die Minuten mit
    dem nächsten Bericht. Kurze Spitzen, die im 5-Minuten-Mittel verschwinden, bleiben so sichtbar. Nur lesen
    (`/proc`, Leistungsindikatoren, `ps`/`vm_stat`), auf Proxmox-Nodes genauso. Ist der Server nicht erreichbar (VPN
    weg, Notebook unterwegs), hebt der Agent die Minuten **bis zu 24 h** auf (Linux auch über einen Neustart des
    Dienstes) und liefert sie nach – keine Lücke im Verlauf.
  - **Alle 5 Minuten auf dem Server** aus dem, was ohnehin gemeldet wird (Bericht, Ping, Proxmox). **Fremde VMs**
    (ohne Agent) bekommen nur Werte aus Proxmox und den Ping, es meldet sich nichts auf der Maschine an. Eine VM mit
    Agent zeigt auf der VM-Seite die Werte ihres Hosts.
- **Aufbewahrung:** Minutenwerte 2 Tage, übrige Rohwerte 14 Tage, stündliche Mittel- und Spitzenwerte 400 Tage
  (tägliches Aufräumen) – die Spitzen der Minutenwerte stecken in den Stundenwerten.
- **API:** `GET /api/v1/hosts/{id}/trends?range=7d` (`range`: `6h`, `1d`, `7d`, `30d`, `90d`, `1y`) bzw. `GET /api/v1/proxmox/vms/{cluster}/{vmid}/trends?range=7d`
  (ab Rolle *viewer*), siehe [api.md](api.md). Die App zeigt dieselben Diagramme.

## Benachrichtigungen

Neue Ereignisarten unter *Verwaltung → Benachrichtigungen*: „Festplatte fast voll“, „Dienst fehlgeschlagen“, „TLS-Zertifikat läuft ab“, „Arbeitsspeicher knapp / hohe Last“ (alle an) und „Zustandsproblem behoben“ (aus).

Gemeldet wird einmal beim Auftreten und noch einmal, wenn es schlimmer wird (Warnung → kritisch) – nicht bei jedem Report. Geht ein Problem weg und kommt wieder, wird es erneut gemeldet.

## Wie findet der Agent Zertifikate?

1. **Dateien** an üblichen Orten: `/etc/letsencrypt/live/*/cert.pem`, nginx, Apache/httpd, HAProxy, Postfix, Dovecot, Traefik, Caddy, `/etc/pki/tls/certs`, `/etc/ssl/*.crt|pem`, `/etc/pve/local` – plus eigene Muster in `cert_paths` (agent.conf). Ketten- und CA-Dateien werden übersprungen, der Systemspeicher `/etc/ssl/certs` ebenfalls.
2. **Lokale TLS-Ports**: Lauscht auf dem Host etwas an 443, 465, 636, 993, 995, 5986, 6443, 8006, 8443 oder 9443 (`cert_ports`), baut der Agent stündlich eine TLS-Verbindung zu sich selbst auf und liest das ausgelieferte Zertifikat (SNI = FQDN des Hosts). So fallen auch Zertifikate in Containern auf.

Liegt dasselbe Zertifikat als Datei vor und wird an einem Port ausgeliefert, zählt es als **ein** Problem. Zertifizierungsstellen (CA) werden nicht überwacht; selbst signierte Serverzertifikate schon.

Die Auswertung braucht keine Zusatzpakete (X.509 wird im Agent selbst gelesen), Python ab 3.6.

## Sicherheitsupdates zu lange offen, Support-Ende, Festplatten-Prognose

Drei weitere Prüfungen laufen pro Host mit (gleiche Seite, gleiche Benachrichtigungslogik):

| Prüfung | Standard | Schwere |
|---|---|---|
| Sicherheitsupdate seit X Tagen nicht eingespielt (ältestes offenes zählt) | 7 Tage Warnung, ab doppelter Zeit kritisch | |
| Betriebssystem erhält keine Sicherheitsupdates mehr | 180 Tage vorher Warnung, danach kritisch | |
| Datenträger läuft bei gleichem Wachstum voll | 14 Tage vorher Warnung, 3 Tage vorher kritisch | |

**Support-Ende (EOL):** gemeint ist das Ende der *kostenlosen* Sicherheitsupdates (Ubuntu Standard-Support ohne Pro/ESM, Debian inkl. LTS, RHEL/Rocky/Alma Ende der Wartung). Quelle: eingebaute Tabelle, täglich mit [endoflife.date](https://endoflife.date) abgeglichen (abschaltbar); eigene Einträge – z. B. wenn ihr Ubuntu Pro habt – unter *Verwaltung → Grenzwerte* haben Vorrang.

**Festplatten-Prognose:** Der Server schreibt die Belegung jedes Datenträgers stündlich mit (45 Tage). Gerechnet wird über die letzten 30 Tage:

1. pro Tag zählt nur das **Tagesmaximum** – Logrotation, nächtliches Aufräumen oder kurzzeitige Temp-Dateien verfälschen den Trend nicht;
2. nach einem großen Einbruch (> 5 % der Kapazität, z. B. alte Backups gelöscht) zählt nur die Zeit danach;
3. der Trend kommt aus dem **Theil-Sen-Schätzer** (Median aller paarweisen Steigungen) – ein robustes Statistikverfahren, das einzelne Ausreißer ignoriert. Aus dem 25./75. Perzentil der Steigungen ergibt sich die Spanne „zwischen … und … Tagen“.

Ein Sprung nach oben um mehr als 20 % an einem Tag oder eine geänderte Kapazität (anderes Volume unter demselben Namen, Platte vergrößert) startet die Rechnung neu – echtes plötzliches Volllaufen meldet die Schwelle „Platte voll“. Volumes, die seit 2 Tagen nicht mehr gemeldet werden, bekommen keine Prognose. Eine Prognose gibt es ab 3 Tagen Daten; wächst die Belegung praktisch nicht (< 0,05 % pro Tag), steht dort „stabil“. Anzeige: Host → *Zustand*, Spalte „Prognose (30 Tage)“ mit Verlaufslinie.

> **Warum kein Machine Learning?** Für „wann ist die Platte voll“ reicht ein robuster Trend – und er ist nachvollziehbar („+1,2 GB pro Tag seit 9 Tagen“). Lernende Modelle bräuchten Monate an Daten je Host, wären schwer zu erklären und würden bei den typischen Mustern (gleichmäßiges Wachstum, gelegentliches Aufräumen) nicht besser treffen. Wochenrhythmen (z. B. sonntags Vollbackup) ließen sich später ergänzen, falls nötig.

### Zurückgestellte Updates (gestaffelt, zurückgehalten)

Manche Updates bleiben bei „Updates installieren“ absichtlich liegen – das System ist trotzdem gepatcht:

- **gestaffelt** („Phasing“): Ubuntu gibt das Update erst nach und nach für alle Rechner frei. Es kommt in den nächsten
  Tagen von selbst; auf der Host-Seite lässt es sich mit *trotzdem jetzt installieren* vorziehen.
- **zurückgehalten** (apt „kept back“): Das Update braucht neue Pakete oder entfernt alte. Typisch sind die
  Kernel-Metapakete (`linux-generic`, `linux-headers-generic`, `linux-image-generic`) – sie kommen mit dem nächsten
  *Vollständigen Upgrade*.

Beide zählen **nicht** als offene Updates: Die Übersicht zeigt den Host als *aktuell* und daneben grau
„⏳ N zurückgestellt“; Filter, Zeitpläne und Kennzahlen zählen sie nicht mit. **Ausnahme:** Sicherheitsupdates und
Updates, die eine bekannte Lücke (CVE) schließen, zählen immer als offen. API: `held_count` je Host, `held_back`
(`phased` | `kept_back`) je Update in `GET /api/v1/hosts/{id}`.

**Alle auf einmal installieren:** *Jobs → Massenaktion → Zurückgestellte Updates installieren* (Auswahl
*mit zurückgestellten Updates* ist dann vorgewählt). Jede betroffene Maschine bekommt ein *Vollständiges Upgrade*
mit den gestaffelten Updates (`full_upgrade` mit `include_phased`) – das nimmt beide Arten mit und kann Pakete
hinzufügen oder entfernen. Als Zeitplan: Aktion *Zurückgestellte Updates installieren*, Maschinen *mit
zurückgestellten Updates*. Per API: `POST /api/v1/jobs/bulk` mit
`{"type": "full_upgrade", "params": {"include_phased": true}, "target": "held"}`; in Zeitplänen nimmt die
Auswahl `held` die gestaffelten Updates automatisch mit. Auch in der App unter *Massenaktion*.

## VMs ohne aktuelles Backup (Proxmox)

Aus den Backup-Listen der Proxmox-Umgebungen (alle 30 Minuten gelesen) – funktioniert also auch für **fremde VMs ohne Agent**. Standard: Warnung, wenn das letzte Backup älter als 2 Tage ist, kritisch ab 7 Tagen oder wenn es noch nie eins gab (*Verwaltung → Grenzwerte*, 0 = aus). Ausgenommen sind Vorlagen, VMs mit dem Proxmox-Tag `no-backup` und Namen nach Muster (z. B. `test-*`); optional nur laufende VMs. Anzeige: *Maschinen → Betriebszustand → VM-Backups* und Kachel auf dem Dashboard; Ereignis „VM ohne aktuelles Backup“.

## Wartungsmodus

Während geplanter Arbeiten (Host-Seite → Menü „Mehr“ → „Wartungsmodus einschalten …“, für eine ganze Gruppe unter *Maschinen → Gruppen*, oder per API `POST /api/v1/hosts/{id}/maintenance` mit `{"duration": "2h", "reason": "…"}`, Ende mit `DELETE`) gibt es für den Host **keine Meldungen** – weder offline noch Zustand, Jobs oder Sicherheitsupdates. Der Modus endet automatisch (höchstens 14 Tage). Zustandsprobleme, die während der Wartung entstanden sind und danach noch bestehen, werden beim nächsten Bericht gemeldet; ein Host, der dann noch offline ist, ebenfalls. Einmalige Ereignisse (z. B. „neue Sicherheitsupdates“) aus der Wartungszeit werden nicht nachgeholt.

## Sicherheits-Grundcheck (Punktzahl)

*Sicherheit → Grundschutz* bewertet jeden Host gegen Mindeststandards – nur aus Daten, die syschecker ohnehin hat, am Host wird nichts verändert:

| Prüfung | Gewicht |
|---|---|
| SSH: kein Root-Login mit Passwort (`no` = erfüllt, `prohibit-password` = teilweise) | 3 |
| SSH: Anmeldung nur mit Schlüssel (PasswordAuthentication/KbdInteractive aus) | 2 |
| SSH: keine leeren Passwörter, X11-Weiterleitung aus | 3 / 1 |
| Firewall aktiv (eingehend standardmäßig erlaubt = teilweise) | 3 |
| Automatische Sicherheitsupdates an | 2 |
| Keine Konten ohne Passwort, nur root mit UID 0 | 3 / 3 |
| sudo nicht „NOPASSWD: ALL“ (aus der Dateiüberwachung) | 1 |
| Sicherheitsupdates eingespielt (offen = teilweise, überfällig = nicht erfüllt), kein Neustart ausstehend | 3 / 1 |
| Betriebssystem mit Support, keine bekannten Lücken | 3 / 2 |
| Kein Telnet/FTP/rsh/rsync von außen erreichbar | 2 |
| Uhrzeit per NTP synchronisiert | 1 |

SSH-Werte sind die **effektiven** Einstellungen (`sshd -T`), sonst aus `sshd_config` samt `Include`. „Teilweise“ zählt halb, nicht anwendbare Prüfungen (z. B. kein SSH-Server) fallen heraus. Prüfungen lassen sich global abschalten; pro Host kann ein Operator eine **Ausnahme mit Begründung** eintragen (z. B. „Firewall davor“) – sie steht im Audit-Log und in der Übersicht. Eine Ausnahme für **„Firewall aktiv“** gilt überall: keine Firewall-Warnung am Host, nicht in „Firewall inaktiv/fehlt“ auf dem Dashboard, im Kennzahlen-Export und in der Metrik `syschecker_hosts_firewall_inactive`; unter *Netzwerk* steht „inaktiv · Ausnahme“. Kippt eine Prüfung auf „nicht erfüllt“, kommt die Meldung „Grundschutz verletzt“. Die Punktzahl steht auch im Patch-Bericht und im Host-Export. **Windows-Hosts** haben eigene Prüfungen (Firewall-Profile, Defender, SMBv1, RDP/NLA, UAC, Gast-/Administratorkonto, BitLocker, Secure Boot) – siehe [windows.md](windows.md#sicherheit-und-diagnose-wie-bei-linux).
