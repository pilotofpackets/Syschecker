# Proxmox: VMs per cloud-init

*English: [en/proxmox.md](en/proxmox.md)*

Zwei Wege:

1. **Direkt aus syschecker (empfohlen):** „Neuer Host → Proxmox-VM“. syschecker klont das Template über die Proxmox-API, setzt CPU/RAM/Platte, Netzwerk (VLAN-Tag, IP, Gateway, DNS) und Benutzer und startet die VM.
2. **Manuell** mit `qm clone` (weiter unten) – ohne API-Zugang.

## Direkt aus syschecker

### 1. API-Token anlegen

In Proxmox unter *Datacenter → Permissions → API Tokens → Add*:

- Benutzer z. B. `root@pam`, Token-ID `syschecker`
- **Privilege Separation** an (empfohlen) und dem Token unter *Permissions → Add → API Token Permission* auf Pfad `/` die Rollen `PVEVMAdmin`, `PVEDatastoreUser` und `PVEAuditor` geben – oder Privilege Separation aus (Token hat dann alle Rechte des Benutzers)
- Das Secret wird nur einmal angezeigt

Benötigt werden: VM.Allocate, VM.Clone, VM.Config.*, VM.PowerMgmt, VM.Audit, VM.Snapshot, VM.Backup, Datastore.AllocateSpace, Datastore.Audit, Sys.Audit (Node-/Netzwerkliste, Proxmox-Zustand), für die Gastsystem-Anzeige VM.Monitor (PVE 8) bzw. VM.GuestAgent.Audit (PVE 9), bei SDN zusätzlich SDN.Use. `Sys.Audit` ist in `PVEVMAdmin`/`PVEDatastoreUser` **nicht** enthalten – dafür zusätzlich die Rolle `PVEAuditor` auf Pfad `/` vergeben (nur lesend).

### 2. In syschecker hinterlegen

Menü **Verwaltung → Proxmox-Umgebungen** (nur Admins). Die Seite zeigt eine Karte je Umgebung, dazu „Umgebung hinzufügen“ und die Karten *Sicherheitsnetz* und *Einrichtung in Proxmox* (Firstboot-Snippet, Cloud-Image-Template). Ein Klick auf eine Umgebung öffnet ihr Formular: oben Verbindung und Voreinstellungen für neue VMs, aufklappbar *Cluster mit mehreren Nodes*, *Zertifikat* und *Weitere Einstellungen* (Backup-Storage, Snippet). Mehrere **Umgebungen** sind möglich (z. B. „Standort A“, „Standort B“ oder getrennte Cluster) – jede mit eigenem Token, Fingerprint und Standard-Node/-Bridge/-Storage. Im Bauplan wird die Umgebung ausgewählt; Nodes, Templates, Bridges und Storages laden dann aus genau dieser Umgebung. Pro Umgebung: URL (`https://pve.lan:8006`, im Cluster zusätzlich die Adressen der anderen Nodes – siehe unten), Token-ID (`root@pam!syschecker`), Secret und der Zweck (Produktion, Test, Entwicklung). Proxmox nutzt meist ein selbst signiertes Zertifikat, deshalb wird der **SHA-256-Fingerprint gepinnt**: „Fingerprint übernehmen“ liest ihn vom Server – vergleiche ihn mit *Node → System → Certificates*. Alternativ eine CA hinterlegen. „Speichern & testen“ zeigt Version, Nodes, Templates, Bridges und Storages.

**Cloud-Image-Template anlegen:** *Einrichtung in Proxmox → 2 · Cloud-Image-Template* erzeugt die Befehle passend zur Umgebung: Node, Storage und Bridge kommen aus Proxmox, als System stehen Ubuntu 26.04/24.04/22.04 LTS, Debian 13/12, Rocky Linux 10/9 und AlmaLinux 10/9 bereit (jeweils der neueste Stand der Version) oder eine eigene Image-URL. Die VMID wird gegen alle VMs und Templates im Cluster geprüft; ist die gewünschte belegt, schlägt syschecker die nächste freie ab 9000 vor. Die Befehle sind ein Block in Klammern, der beim ersten Fehler abbricht, ohne die Shell zu schließen: Er prüft zuerst, ob die VMID im Cluster frei ist (`/etc/pve/nodes/*/…`), lädt das Abbild nach `/var/tmp` (scheitert der Download, etwa wegen DNS, wird gar keine VM angelegt), bindet es per `import-from` ein (Proxmox ab 7.2, unabhängig vom Storage-Typ), löscht das Abbild am Ende wieder und entfernt bei einem Fehler danach die halb angelegte VM wieder. Kaputte Templates – **ohne Systemplatte** (z. B. aus einem früheren, halb gescheiterten Versuch) oder ohne Cloud-Init-Laufwerk – erkennt syschecker gleich mehrfach: die Proxmox-Überwachung prüft alle Templates bei jedem Durchlauf und meldet sie unter *Proxmox → Zustand* (mit Benachrichtigung), die Template-Auswahl im Bauplan markiert sie mit „⚠ kaputt“ samt Erklärung, die Karten unter *VM-Vorlagen* warnen, *Einrichtung in Proxmox* listet sie mit dem passenden `qm destroy`-Befehl, und vor dem Klonen bricht die Vorab-Prüfung ab – eine VM daraus würde nie booten. Darunter stehen die vorhandenen Templates des Clusters.

Das Secret wird nie wieder angezeigt; leer lassen = unverändert.

### Cluster mit mehreren Nodes

Eine Umgebung ist ein ganzer Proxmox-Cluster: VM-Liste, Templates, freie VM-IDs, Quorum und Storages kommen clusterweit,
Aktionen laufen auf dem Node, auf dem die VM gerade steht. Damit das auch klappt, wenn ein Node aus ist:

1. **Mehrere Node-Adressen hinterlegen.** Im Feld *Proxmox-URL* den ersten Node, unter *Weitere Node-Adressen im
   Cluster* (Abschnitt *Cluster mit mehreren Nodes*) die übrigen (eine je Zeile, z. B. `https://pve2.lan:8006`). Ist ein Node nicht erreichbar, nimmt syschecker
   den nächsten und bleibt bei dem, bis er ausfällt. Der Verbindungstest zeigt jede Adresse einzeln.
2. **Zertifikate: am besten die Cluster-CA.** Jeder Node hat ein eigenes Zertifikat, signiert von der Cluster-CA.
   *Zertifikatsprüfung: gegen CA prüfen* und den Inhalt von `/etc/pve/pve-root-ca.pem` (auf einem beliebigen Node,
   `cat /etc/pve/pve-root-ca.pem`) ins Feld *CA-Zertifikat* (Abschnitt *Zertifikat*) – dann gelten alle Nodes, auch später hinzugekommene. Die
   Adressen müssen dabei zum Zertifikat passen (Node-Name, FQDN oder IP des Nodes – so stellt Proxmox sie aus).
   Alternativ beim Fingerprint-Pinning: „Fingerprint übernehmen“ holt die Fingerprints **aller** Adressen; im Feld
   steht dann einer je Node. Kommt ein Node dazu, den Knopf erneut drücken.
3. **Ein Token für den Cluster.** Tokens gelten clusterweit (`/etc/pve` wird repliziert) – einmal anlegen genügt.
4. **Templates.** Ein Template liegt in Proxmox immer auf genau einem Node. Wählt man im Bauplan einen anderen Node,
   nimmt syschecker, was passt:
   - ein **gleichnamiges Template auf dem Ziel-Node** (z. B. `ubuntu-2404` als 9000 auf pve1 und 9001 auf pve2) – oder
   - liegt das Template auf **gemeinsamem Storage** (Ceph, NFS …), wird es auf seinem Node geklont und die VM auf den
     Ziel-Node gelegt (`clone` mit `target`).
   - Sonst bricht die Vorab-Prüfung mit einer Erklärung ab (Template liegt auf lokalem Storage) – es entsteht keine VM.
   In der Template-Auswahl steht der Node dabei.
5. **Firstboot-Snippet:** muss auf **jedem** Node liegen, auf dem VMs entstehen – entweder je Node in `local` ablegen
   oder einmal auf einem gemeinsamen Storage mit Inhaltstyp „Snippets“ (z. B. CephFS, NFS) und diesen als
   *Snippet-Storage* eintragen. Der Verbindungstest prüft alle Nodes.
6. **Backups auf gemeinsamem Storage** (PBS, NFS) sieht jeder Node; syschecker zeigt jedes Backup trotzdem nur einmal.
7. **Live-Migration:** CPU-Typ `x86-64-v2-AES` (Standard im Bauplan), siehe [CPU-Typ](#cpu-typ).

Verschiebt Proxmox eine VM (HA, Wartung, Migration), fragt syschecker vor jeder Aktion (Snapshot, Backup, Start,
Löschen …) den aktuellen Node nach – Aufträge laufen also auch direkt nach einer Migration auf dem richtigen Node.

### Produktion, Test, Entwicklung

Jede Umgebung hat einen **Zweck**: Produktion (Standard), Test oder Entwicklung. Einzelne Nodes können abweichen –
Feld *Einzelne Nodes mit anderem Zweck*, je Zeile `pve-test = test` oder `pve9 = dev` (ein Node ohne Angabe gilt als
Test). So lässt sich ein Test-Node in einem Produktiv-Cluster genauso kennzeichnen wie ein eigener Test-Cluster.
Angezeigt wird das in der VM-Liste (mit Filter, sobald es mehrere Arten gibt), auf der VM- und Host-Seite, in der
Umgebungs-Liste und im Bauplan bei Umgebung und Node. API: Felder `stage` und `node_stages` der Umgebung;
`/proxmox/choices` liefert `node_stages` je Node, VMs haben `stage`.

### 3. Firstboot-Snippet ablegen (einmalig pro Node)

Proxmox erlaubt das Hochladen von Snippets nicht per API. Die Proxmox-Seite in syschecker zeigt den fertigen Befehl. Das Snippet ist für alle VMs gleich: Es lädt beim ersten Start `install.sh` von syschecker und installiert den Agent – dafür braucht die VM **nur eine Verbindung zu syschecker, kein Internet** (`curl` und `python3` bringen die Cloud-Images mit). Danach installiert es den `qemu-guest-agent` aus den Paketquellen; ohne Internet bzw. Spiegel bricht das nach 5 Minuten ab, der Agent läuft trotzdem. Ein Snippet aus einer älteren syschecker-Version installierte Pakete **vor** dem Agent und hing ohne Internet viele Minuten – nach einem Update den Befehl von der Einrichtungsseite auf jedem Node erneut ausführen. **Die VM meldet selbst, wie weit sie ist:** Das Snippet legt das Skript `/usr/local/sbin/syschecker-firstboot` an und führt es aus. Es meldet beim ersten Start sofort „erster Start erreicht“ samt Adressen, Route und DNS an syschecker (`POST /provision/firstboot`, nur mit dem Einmal-Token). Scheitert die Installation, schickt es zusätzlich das Ende seiner Ausgabe – sie steht dann im Bauplan-Protokoll („FEHLER in der VM“). **Ohne Netz wartet es:** Erreicht die VM syschecker nicht (VLAN auf Switch/Router noch nicht angelegt, Gateway fehlt, Firewall …), versucht das Skript es ohne Zeitlimit weiter (alle 5 s, dann jede Minute) – als systemd-Dienst `syschecker-firstboot` auch über Neustarts hinweg. Sobald das Netz steht, meldet sich die VM innerhalb einer Minute und die Einrichtung läuft von selbst weiter; im Bauplan-Protokoll steht dann, wie lange sie gewartet hat. Ist sie geschafft, schaltet sich der Dienst ab (`/var/lib/syschecker/firstboot.done`). Scheitert die Installation selbst, versucht es das Skript dreimal im Abstand von 2 Minuten und meldet dann den Fehler. **Vor dem Bau** pingt syschecker bei fester IPv4 das Gateway; antwortet es nicht, steht eine Warnung im Protokoll und auf der Bauplan-Seite („ist das VLAN eingerichtet?“) – gebaut wird trotzdem, weil manche Firewalls Ping blocken. Snippets bis Fassung 1 gaben nach etwa 3 Minuten auf; meldet sich eine VM mit so einem Snippet, weist das Protokoll darauf hin. Die Bauplan-Seite zeigt die Schritte *VM erstellt → erster Start → Installationsskript geladen → Agent angemeldet* und nach 5 Minuten ohne Fortschritt die passende Diagnose. In der VM steht alles in `/var/log/syschecker-firstboot.log`. **Nach einem syschecker-Update den Snippet-Befehl auf jedem Node erneut ausführen** – ältere Snippets melden sich nicht. Das Snippet enthält **kein Geheimnis**: syschecker setzt das Einmal-Token des Bauplans als SMBIOS-Seriennummer der VM (`smbios1`, in der VM nur für root unter `/sys/class/dmi/id/product_serial` lesbar). Das Token gilt nur für diesen Bauplan und verfällt bei der Registrierung. Eine Rotation des globalen Registrierungs-Tokens betrifft das Snippet nicht.

### 4. Template

Ein Cloud-Image als Template mit Cloud-Init-Laufwerk. Die Befehle erzeugt *Einrichtung in Proxmox → 2 · Cloud-Image-Template* passend zu Node, System, Storage und Bridge, mit freier VMID (siehe oben).

### 5. Neuer Host → Proxmox-VM

Node, Template, Kerne, RAM, Platte, Bridge, Storage wählen; Netzwerk und Benutzer wie bei jedem Bauplan. Ablauf:

`nextid` → Klon (voll) → Konfiguration (`net0` mit MAC/Bridge/VLAN-Tag, `ipconfig0`, `nameserver`, `searchdomain`, `ciuser`/`sshkeys`/`cipassword` für den ersten Benutzer, `cicustom vendor=…`) → Platte vergrößern → Start. Der Fortschritt steht im Protokoll des Bauplans. Meldet sich der Agent, wird der Host verbunden; weitere Benutzer und Pakete legt der Agent danach einmalig an.

**VLAN:** wird als Tag an der virtuellen Netzwerkkarte gesetzt – die VM selbst sieht ein ungetaggtes Netz.

**Start direkt nach dem Klonen:** Proxmox erledigt Konfiguration und Vergrößern der Platte teils als eigene Aufgaben und sperrt die VM so lange. syschecker wartet diese Aufgaben ab und startet erst, wenn die VM nicht mehr gesperrt ist. Antwortet Proxmox trotzdem mit „got no worker upid - start worker failed“ oder „VM is locked“ – häufig, wenn mehrere VMs einer Serie gleichzeitig entstehen –, versucht syschecker den Start bis zu fünfmal innerhalb von knapp einer Minute erneut (steht im Protokoll des Bauplans). Dasselbe gilt beim Wiederherstellen, beim Wiederherstellungstest und nach dem Zurückspielen eines geprüften Updates.

**Template aus dem Profil:** Ist im Profil unter *Proxmox-Template* für die Umgebung ein Template hinterlegt, ist es im Bauplan vorausgewählt (änderbar); ein Bauplan per API ohne Template nimmt es ebenfalls. Siehe [Profil an ein Template binden](bauplan.md#profil-an-ein-template-binden).

### 6. VMs im Blick und steuern

Menü **Proxmox → VMs**: alle VMs und Container aller Umgebungen – Status, CPU, RAM, Festplatte, Node, Laufzeit (jede Minute direkt von Proxmox, auch wenn der Agent nicht erreichbar ist), vorhandene Snapshots und Backups (vzdump/PBS; die Liste wird alle 30 Minuten gelesen – die regelmäßigen Backups macht weiter Proxmox bzw. PBS; syschecker legt nur die Sicherheitsnetz-Snapshots und -Backups aus Abschnitt 7 an). Über die MAC-Adresse wird jede VM ihrem Host zugeordnet; auf der Host-Seite erscheint dann der Kasten „Proxmox-VM“.

**System:** Die Spalte zeigt das tatsächliche Betriebssystem – vom syschecker-Agent, sonst vom QEMU-Guest-Agent (z. B. „Ubuntu 24.04.1 LTS“). Nur wenn beides fehlt, gilt der Proxmox-„OS-Typ“ (`ostype`). Den setzt syschecker beim Erstellen einer VM aus dem Bauplan (`l26` bzw. `win11`), falls das Template keinen hat – Cloud-Image-Templates haben oft keinen.

Aktionen: starten, herunterfahren, neu starten, hart ausschalten (Operator); löschen und – bei VMs mit Bauplan – komplett neu aufsetzen (Admin, Name der VM muss eingetippt werden). Templates werden nie gesteuert oder gelöscht.

**Gastsystem (QEMU-Guest-Agent, nur lesend):** Läuft in einer VM der QEMU-Guest-Agent (Linux: `qemu-guest-agent`, Windows: `virtio-win-guest-tools`; in Proxmox unter Optionen eingeschaltet), zeigt die VM-Seite alle 30 Minuten bzw. auf „jetzt lesen“ Betriebssystem, Rechnername, Netzwerkkarten mit MAC und Adressen, Laufwerke mit Belegung, angemeldete Benutzer und Zeitzone. syschecker ruft dafür nur lesende Befehle auf (`network-get-interfaces`, `get-osinfo`, `get-host-name`, `get-fsinfo`, `get-users`, `get-timezone`) – **kein** `exec`, keine Dateizugriffe. Deshalb gilt das auch für **fremde VMs**: es gehört zum Proxmox-Teil. Recht: `VM.Monitor` (PVE 8) bzw. `VM.GuestAgent.Audit` (PVE 9), beide in `PVEVMAdmin`.

**IP-Adressen:** Im Kasten „Proxmox-VM“ stehen die Adressen der VM – auch bei fremden VMs ohne syschecker-Agent: eine fest eingetragene IP für Ping zuerst, dann die Adressen vom QEMU-Guest-Agent (bei Containern liest Proxmox sie direkt aus dem Container, kein Agent nötig). Loopback, Link-local (`fe80::`) und interne Brücken (Docker, `veth…`, `br-…`) fehlen bewusst. Ist die VM aus, steht der letzte bekannte Stand mit Zeitpunkt da; ohne Guest-Agent steht „unbekannt“ statt einer geratenen Adresse.

Zusätzlich nötige Rechte für das Token: `VM.Audit` (Status), `VM.Snapshot` für Snapshots, `VM.Snapshot.Rollback` nur zum Zurücksetzen (Abschnitt 7); für Backups `Datastore.Audit` auf den Backup-Storages; zum Löschen `VM.Allocate`.

### 7. Sicherheitsnetz: Snapshot vor Updates, Backup vor dem Neu-Aufsetzen

Einstellung unter *Verwaltung → Proxmox-Umgebungen → Sicherheitsnetz* (gilt für alle Umgebungen, Standard: beides an).

**Snapshot vor Updates.** Ist ein Host eine Proxmox-VM (Zuordnung über die MAC) und steht für ihn ein Update-Job an – Updates, Komplett-Upgrade, Pakete installieren/entfernen, Aufräumen; egal ob von Hand, per Zeitplan oder API –, dann:

1. hält syschecker den Job zurück (Anzeige „Snapshot wird erstellt …“),
2. legt in Proxmox den Snapshot `sc-auto-JJJJMMTT-HHMMSS` an (Beschreibung: Job-Nummer und Art, ohne RAM-Inhalt; mit QEMU-Guest-Agent friert Proxmox das Dateisystem kurz ein),
3. liefert den Job erst danach an den Agent aus. Der Snapshot steht im Job („Snapshot vorher: …“).

Weitere Update-Jobs desselben Hosts innerhalb von 30 Minuten nutzen denselben Snapshot. Wartungsfenster und Update-Sperren gelten wie bisher – der Snapshot entsteht erst, wenn der Job wirklich laufen darf.

Aufbewahrung: je VM höchstens *n* automatische Snapshots (Standard 3) und höchstens *x* Tage (Standard 14, wird beim Abgleich alle 30 Minuten geprüft). Aufgeräumt werden **nur** Snapshots, deren Name mit `sc-auto-` beginnt.

**Snapshots aufräumen (Hinweis, kein automatisches Löschen):** *Proxmox → Zustand* listet unter „Snapshots aufräumen“ und die VM-Seite je Snapshot, was niemand mehr wegräumt und Platz belegt: **verwaist** – Snapshot eines Snapshot-Plans (`auto<Plan>_…`), den es nicht mehr gibt, der keine Snapshots mehr macht oder diese VM nicht mehr auswählt (die Rotation des Plans erfasst ihn nie wieder); **liegen geblieben** – `sc-auto-`/`sc-guard-`-Snapshots über der Aufbewahrung (Löschen schlug fehl); **Sicherung hängen geblieben** – `vzdump` älter als ein Tag; **alt** – jeder andere Snapshot älter als 30 Tage. Löschen auf der VM-Seite (Snapshot → löschen). API: `GET /api/v1/proxmox/snapshots/cleanup`. Grundlage ist der letzte Abgleich mit Proxmox.

**VM gesperrt (Backup läuft):** Ist die VM gerade gesperrt – meist weil ein Backup läuft (vzdump/PBS, auch die
VM-Sicherung von syschecker), sonst Snapshot, Verschieben, Klonen –, schlägt der Job **nicht** fehl. syschecker fragt
vor dem Snapshot die Sperre bei Proxmox ab, hält den Job zurück („wartet: VM gesperrt (Backup läuft) seit 02:45 –
Update folgt automatisch …“) und versucht es alle 2 Minuten erneut. Sobald die Sperre weg ist, entsteht der Snapshot und
das Update läuft – Backup und Update kommen sich so nicht in die Quere. Wartungsfenster gelten weiter: Endet das
Fenster vorher, läuft das Update im nächsten Fenster. Nach 8 Stunden Sperre gibt syschecker mit Hinweis auf (Job
„fehlgeschlagen“, Meldung). Dasselbe gilt für geprüfte Docker-/Git-Updates. Update-Jobs, die früher an einer
gesperrten VM gescheitert sind („VM is locked (backup)“, bis 7 Tage zurück), legt syschecker **einmal automatisch neu
an** (Wartungsfenster gelten); der alte Job zeigt „Wiederholt automatisch mit Job #…“ und gilt nach Erfolg als
erledigt. Nicht wiederholt wird, wenn derselbe Auftrag danach schon lief oder ansteht.

Schlägt der Snapshot fehl (z. B. Storage ohne Snapshot-Fähigkeit wie LVM-thick oder raw auf Verzeichnis-Storage, zu wenig Platz), wird das Update standardmäßig **nicht** ausgeführt: Der Job schlägt mit Begründung fehl, es gibt eine Benachrichtigung „Job fehlgeschlagen“. Alternativ „Update trotzdem ausführen“.

Zurückrollen: an der VM (*Proxmox → VMs → VM → Snapshots*) per „zurücksetzen …“ (Admin, Name der VM bestätigen, optional danach starten) – oder in Proxmox selbst. Dort lassen sich auch eigene Snapshots anlegen (Operator, optional mit Arbeitsspeicher) und löschen (Admin). Recht im Token: `VM.Snapshot.Rollback` (in `PVEVMAdmin` enthalten).

**Backup vor dem Neu-Aufsetzen.** Ein Snapshot würde beim Löschen der VM mit verschwinden. Deshalb sichert syschecker die VM vor „Komplett neu aufsetzen“ (Oberfläche und `POST /api/v1/vms/{id}/rebuild`) einmalig per vzdump (Modus Snapshot, VM läuft weiter) auf den Backup-Storage der Umgebung – Feld „Backup-Storage vor Neu-Aufsetzen“, leer = der erste Storage des Nodes mit Backup-Inhalt (auch PBS). `prune-backups=keep-all` sorgt dafür, dass dabei keine anderen Backups weggeräumt werden. Schlägt das Backup fehl, wird die alte VM **nicht** gelöscht (steht im Protokoll des Bauplans). Abwählbar pro Vorgang (Häkchen bzw. `{"backup": false}`).

Rechte: `VM.Snapshot` (Snapshots anlegen/löschen), `VM.Backup` und `Datastore.AllocateSpace` auf dem Backup-Storage – in den Rollen `PVEVMAdmin` + `PVEDatastoreUser` enthalten.

#### Geprüftes Update für Docker und Git (Snapshot, Funktionsprüfung, zurückspielen)

Für **Compose-Updates** (`compose_update`: pull + up) und **Git-Projekte** (`git_pull`: pull + Startskript) geht syschecker einen Schritt weiter – eine klassische Funktionsprüfung des Updates (Einstellung *Docker- und Git-Updates prüfen*, Standard an):

1. **Vorher festhalten, was laufen muss:** alle Dienste, die gerade laufen und beim Booten starten; bei Compose die laufenden Container des Projekts; bei Git-Projekten zusätzlich die beim Projekt eingetragenen Prüfungen (*Funktionsprüfung*: `url …`, `service …`, `port …`, `container …`).
2. **Snapshot:** Ist der Host eine Proxmox-VM, entsteht ein **eigener** Snapshot `sc-guard-JJJJMMTT-HHMMSS` (nie mit anderen Updates geteilt). Schlägt er fehl, gilt *Wenn er fehlschlägt* von oben.
3. **Update** wie gewohnt.
4. **Funktionsprüfung:** Danach – auch wenn das Update selbst fehlschlug – prüft der Agent alles aus Schritt 1 und wiederholt das bis zur *Wartezeit der Prüfung* (Standard 180 s). Container gelten als in Ordnung, wenn sie laufen und – falls sie einen Healthcheck haben – nicht „unhealthy“ oder noch „starting“ sind (ab Linux-Agent 0.11.13; ältere Agents prüfen Container nicht).
5. **Bestanden → Snapshot löschen.** Ist nur das Update fehlgeschlagen, die Funktion aber gegeben (z. B. Registry nicht erreichbar, alte Container laufen weiter), bleibt es bei der normalen Meldung „Job fehlgeschlagen“.
6. **Nicht bestanden → Snapshot zurückspielen** (Haken *Snapshot automatisch zurückspielen*): VM auf den Snapshot zurücksetzen, wieder starten, falls sie lief, und **noch einmal prüfen**. Meldung **„Update zurückgespielt“** (kritisch) mit dem, was fehlte, und ob danach wieder alles läuft. Der Snapshot bleibt bis zum Aufräumen nach *Höchstens Tage* stehen.

**Der Server von syschecker selbst** (z. B. syschecker aktualisiert sich per Git-Projekt mit `tools/test-install.sh`) bekommt **keinen** Snapshot und wird **nie** zurückgespielt – syschecker würde sich sonst mitten im Vorgang samt Datenbank selbst zurücksetzen und das Update danach erneut anstoßen. Dort wird nur geprüft und gemeldet. Erkannt wird der eigene Server an der öffentlichen Adresse (`SYSCHECKER_PUBLIC_URL` bzw. *Benachrichtigungen → Adresse*: IP oder Name passt zum Host) und – ohne Docker – an der machine-id.

Ohne Haken bei *zurückspielen* wird nur gemeldet („Funktionsprüfung nach Update fehlgeschlagen“), der Snapshot bleibt zum Zurücksetzen von Hand. Hosts, die **keine Proxmox-VM** sind, werden genauso geprüft und gemeldet – zurückspielen geht dort nicht.

**Git:** Ein Stand, der zurückgespielt wurde, wird bei *automatisch aktualisieren* **nicht** erneut gezogen (sonst: pull, Fehler, zurück, pull …). Es gibt einmal die Meldung „wird nicht automatisch aktualisiert“; erst ein neuerer Commit oder *Aktualisieren* von Hand hebt die Sperre auf (Projektkarte: „Stand … gesperrt“).

**Achtung:** Zurückspielen setzt die **ganze VM** zurück. Was sie seit dem Snapshot geschrieben hat, ist weg – meist nur die Minuten von Update und Prüfung, bei Datenbanken aber auch deren neue Einträge aus dieser Zeit. Wer das nicht will, nimmt den Haken *zurückspielen* heraus und entscheidet selbst.

Ablauf und Ergebnis stehen am Job (*Geprüftes Update* mit Links zu Update, Prüfung und Prüfung nach dem Zurückspielen) und gesammelt unter *Sicherheitsnetz → Geprüfte Updates*. API: `GET /api/v1/update-guards` (optional `host_id`), Einstellungen über `PUT /api/v1/proxmox/safety` mit `guard`, `guard_rollback`, `guard_wait`.

### 8. Proxmox selbst überwachen (Nodes, Storage, ZFS, Ceph)

**Proxmox → Zustand** zeigt je Umgebung, wie es Proxmox selbst geht – alle 5 Minuten über die Proxmox-API gelesen, ausschließlich lesend (kein Agent auf den Nodes nötig):

| Was | Quelle (API) | Problem, wenn … |
|---|---|---|
| Nodes: online, CPU, RAM, Last, Laufzeit, PVE- und Kernel-Version | `/nodes`, `/nodes/{node}/status` | Node offline (kritisch); RAM ≥ 95 %; RAM überbucht: laufende VMs dürfen zusammen mehr nutzen, als da ist (Warnung, bei vollem Swap kritisch); Last > 2 × CPUs (Warnung) |
| Updates der Nodes | `/nodes/{node}/apt/update` | Hinweis mit Anzahl und aufklappbarer Paketliste (alte → neue Version). Markiert sind **neuer Kernel** (danach Node neu starten, VMs vorher migrieren) und **QEMU** (laufende VMs nutzen die neue Version erst nach Neustart oder Migration). Nur Anzeige, keine Meldung: syschecker installiert auf Proxmox-Nodes nie Updates (siehe [Geschützte Proxmox-Nodes](#geschützte-proxmox-nodes)). Die Liste aktualisiert Proxmox selbst (täglicher `pveupdate`), syschecker stößt nichts an |
| Zertifikate der Nodes | `/nodes/{node}/certificates/info` | läuft in < 30 Tagen ab (Warnung), < 7 Tagen oder abgelaufen (kritisch) |
| Storages inkl. Proxmox Backup Server, NFS, Ceph-RBD …; gemeinsame Storages nur einmal | `/cluster/resources?type=storage` | nicht verfügbar (kritisch); ≥ 85 % (Warnung), ≥ 95 % (kritisch); **voraussichtlich voll in < 14 Tagen** (Warnung) |
| Festplatten der Nodes: Modell, Seriennummer, Typ, SMART-Ergebnis, Abnutzung (SSD/NVMe) | `/nodes/{node}/disks/list` | SMART meldet einen Fehler (kritisch); SSD-Abnutzung ≥ 80 % (Warnung), ≥ 95 % (kritisch) – Grenzwerte einstellbar. Proxmox liefert die verbleibende Lebensdauer, syschecker zeigt wie die Proxmox-Oberfläche die Abnutzung |
| ZFS-Pools | `/nodes/{node}/disks/zfs` | Zustand nicht `ONLINE` (z. B. `DEGRADED`, `FAULTED`) – kritisch |
| Ceph (nur wenn eingerichtet) | `/cluster/ceph/status` | `HEALTH_WARN` (Warnung), `HEALTH_ERR` (kritisch), mit der ersten Ursache |
| Quorum | `/cluster/status` | Cluster ohne Quorum (kritisch) |
| API | – | Proxmox-API nicht erreichbar (kritisch) |

Die **Prognose** rechnet wie bei den Host-Festplatten (siehe [zustand.md](zustand.md)): Die Belegung wird stündlich gespeichert, nach einigen Tagen gibt es „voll in ~N Tagen“.

**Verzeichnis-Storages auf derselben Platte:** Proxmox meldet bei Verzeichnis-Storages (Typ `dir`) die Belegung des ganzen Dateisystems, nicht die des Ordners. Ein Storage wie `cloud-backup` unter `/var/lib/vz/cloud-backup` (siehe [Externe Ziele einrichten](#externe-ziele-s3-sftp-ftp-borg-restic-rclone-einrichten)) zeigt deshalb genau dieselben Zahlen wie `local`. syschecker erkennt das (gleicher Node, gleiche Größe und Belegung), schreibt „gleiche Platte wie local“ dazu, übernimmt die Prognose von `local` und warnt nur einmal. Bei Verzeichnis-Storages mit Inhaltstyp „Backup“ steht zusätzlich, was wirklich darin liegt: „Inhalt: N Sicherungen · Größe“ (gelesen über `GET /nodes/{node}/storage/{storage}/content?content=backup`).

Alle Grenzwerte stellen Admins unten auf der Seite ein (oder per `PUT /api/v1/proxmox/health/settings`); dort lässt sich die Überwachung auch abschalten.

**Arbeitsspeicher und Kerne:** Unten auf *Proxmox → VMs* steht je Node und gesamt, wie viel RAM die laufenden VMs nutzen, wie viel an sie vergeben und wie viel vorhanden ist (API: `GET /api/v1/proxmox/capacity`). „Überbucht“ heißt: Es ist mehr vergeben als vorhanden. Wird der Speicher knapp, beendet Linux auf dem Node die größte VM.

**VM plötzlich aus:** Lief eine VM eben noch und ist jetzt aus, prüft syschecker nach einer Minute den Grund. Hat syschecker sie ausgeschaltet oder steht in Proxmox eine Aufgabe zum Herunterfahren, gibt es keinen Alarm; auf der VM-Seite steht, wer es war. Sonst kommt die Meldung **„VM läuft unerwartet nicht mehr“** (kritisch), mit den Aufgaben, die syschecker zu der Zeit ausführte. Das gilt für alle VMs ohne Agent, auch ohne bekannte IP; bei Maschinen mit Agent meldet sich „Host meldet sich nicht mehr“. Läuft sie wieder, folgt eine Entwarnung. Ursache am Node nachsehen: `journalctl -k | grep -iE "oom|killed process"` zeigt, ob Linux die VM wegen zu wenig Arbeitsspeicher beendet hat.

**Automatischer Start:** Auf Wunsch startet syschecker eine unerwartet ausgegangene VM wieder. Einschalten je VM unter *Virtuelle Maschinen → Automatischer Start* oder auf der VM-Seite; ohne Auswahl passiert nichts. Regeln:

- nur nach einem **unerwarteten** Ausfall: Über syschecker oder Proxmox ausgeschaltete VMs bleiben aus. Fährt jemand das Gastsystem selbst herunter (z. B. `poweroff` in der VM), ist das von außen nicht zu unterscheiden – dann startet sie wieder.
- **ein Versuch je Ausfall**, der nächste automatische Start derselben VM frühestens nach 6 Stunden.
- nur wenn auf dem Node der zugewiesene Arbeitsspeicher der VM plus Reserve (2 GB bzw. 5 %) frei ist. Sonst wartet syschecker und startet sie, sobald Platz ist. Eben gestartete VMs zählen mit ihrem vollen Arbeitsspeicher.
- nicht im Wartungsmodus, nicht während einer Aufgabe an der VM und nicht, solange sie in Proxmox gesperrt ist.

Jeder Start steht unter *Jobs*; Meldung und VM-Seite nennen das Ergebnis oder worauf er wartet. War der ganze Node aus, startet Proxmox die VMs selbst, wenn dort *Beim Booten starten* gesetzt ist.

**Ohne Agent in der Serverliste:** VMs, auf die kein Agent darf (Appliances, fremde Systeme), lassen sich übernehmen: *Server → Server aufnehmen → Ohne Agent* oder auf der VM-Seite unter „Zuordnung“. Sie stehen dann mit Status, Laufzeit, IP, Ping und letztem Backup in der Serverliste. An der VM ändert sich nichts; Updates und Sicherheitslücken sieht syschecker nur mit Agent. API: `PUT /api/v1/proxmox/vms/{cluster}/{vmid}/adopted` mit `{"adopted": true}`.

**Team für VMs ohne Agent:** Auf der VM-Seite unter „Zuordnung“ oder für alle auf einmal unter *Maschinen → Teams → VMs zuordnen*. Das Team bekommt die Meldungen zu Ausfall, Ping und Sicherung der VM und lässt sich in der Bereitschaft als „Team der Maschine“ rufen. Gruppen und Regeln gelten nur für Maschinen mit Agent. Meldet sich später ein Agent, übernimmt die Maschine das Team. API: `PUT /api/v1/proxmox/vms/{cluster}/{vmid}/team` mit `{"team": "Netzwerk"}`.

**Meldungen:** neue Probleme und Verschlechterungen (Warnung → kritisch) lösen das Ereignis „Proxmox: Problem“ aus, behobene „Proxmox: Problem behoben“ – beide unter *Benachrichtigungen* wählbar. Beim allerersten Lauf nach dem Einrichten wird nichts gemeldet (der Ist-Zustand steht auf der Seite). Hinweise (Updates verfügbar) werden nur angezeigt. Das Dashboard zeigt die Zahl offener Proxmox-Probleme als Kachel.

**API:** `GET /api/v1/proxmox/health` (Zustand aller Umgebungen), `POST /api/v1/proxmox/health/check` (jetzt prüfen, Operator), `GET`/`PUT /api/v1/proxmox/health/settings` (Grenzwerte, Admin zum Ändern); die Anzahl steht auch in `GET /api/v1/summary` (`proxmox_problems`).

**Rechte im Token:** `Sys.Audit` (Node-Status, Updates, Zertifikate, ZFS, Ceph, Quorum) und `Datastore.Audit` (Storages) – am einfachsten die Rolle `PVEAuditor` auf Pfad `/` zusätzlich vergeben. Fehlt ein Recht, bleiben die betroffenen Spalten leer („–“), die übrigen Prüfungen laufen weiter.

---

### 8a. Proxmox Backup Server (PBS) überwachen

Proxmox selbst zeigt vom PBS nur die Belegung des Storages. Ob die Sicherungen **geprüft** sind (Verify), ob Aufräumen und Sync laufen und wann eine VM zuletzt gesichert wurde, liest syschecker direkt aus der API des Backup Servers – ausschließlich lesend, zusammen mit der Proxmox-Überwachung alle 5 Minuten.

**Anbinden:** *Proxmox → Zustand → ＋ Backup Server*. Ist der PBS in Proxmox als Storage eingetragen, schlägt syschecker Adresse und Fingerprint zum Übernehmen vor. Dann ein API-Token nur zum Lesen anlegen – in der Oberfläche des PBS (*Konfiguration → Zugriffskontrolle → API-Token*, danach unter *Berechtigungen* auf `/` die Rolle **Audit**) oder in der Shell des PBS:

```
proxmox-backup-manager user generate-token root@pam syschecker
proxmox-backup-manager acl update / Audit --auth-id 'root@pam!syschecker'
```

Token-ID (`root@pam!syschecker`) und das einmal angezeigte Geheimnis eintragen. Ohne Fingerprint übernimmt syschecker ihn beim Speichern vom Server – mit dem Dashboard des PBS (*Fingerprint anzeigen*) vergleichen; danach wird nur noch mit genau diesem Zertifikat verbunden. Der syschecker-Server braucht dafür Zugang zum PBS auf **Port 8007** (siehe [netzwerk.md](netzwerk.md)).

| Was | Quelle (PBS-API) | Problem, wenn … |
|---|---|---|
| Datastores: Belegung und Prognose von PBS („voll am …“) | `/status/datastore-usage` | ≥ 85 % (Warnung), ≥ 95 % (kritisch), voll in ≤ 14 Tagen (Warnung) – Grenzwerte wie bei Proxmox (*⚙ Grenzwerte*); Datastore nicht verfügbar (kritisch) |
| Sicherungen mit Prüf-Status, auch in Namensräumen | `/admin/datastore/{store}/namespace`, `…/snapshots` | Prüfung fehlgeschlagen (**kritisch**, mit den betroffenen VMs); ungeprüfte Sicherungen älter als 7 Tage oder kein Prüfauftrag für den Datastore (Hinweis) |
| Letzte Sicherung je VM/Container | aus den Sicherungen | eine VM wurde länger als *N Tage* nicht gesichert (Warnung, je Backup Server einstellbar, Standard 2). Gruppen ohne Sicherung seit über 30 Tagen gelten als stillgelegt |
| Prüfaufträge (Verify), Sync-Aufträge, Aufräumen (GC) | `/admin/verify`, `/admin/sync`, `/admin/gc` | letzter Lauf mit Fehler (Warnung) |
| Version, CPU, RAM, Systemplatte | `/version`, `/nodes/localhost/status` | – (Anzeige); API nicht erreichbar oder Fingerprint passt nicht (kritisch) |

Neue und behobene Probleme kommen als „Proxmox: Problem“ / „Proxmox: Problem behoben“ (Titel beginnt mit „PBS …“). Auf der Seite jeder VM steht zusätzlich, wann sie zuletzt auf welchem Backup Server gesichert wurde und ob diese Sicherung geprüft ist.

**API:** `GET /api/v1/pbs` (Stand aller Backup Server, das Token-Geheimnis wird nie ausgegeben), `POST /api/v1/pbs` (anlegen und sofort prüfen), `PUT`/`DELETE /api/v1/pbs/{id}` (Admin), `POST /api/v1/pbs/{id}/check` (jetzt prüfen, Operator).

**Empfehlung:** PBS als erstes Sicherungsziel (Proxmox-Storage vom Typ PBS – inkrementell, dedupliziert, clientseitig verschlüsselt, mit Prüfaufträgen), dazu ein zweiter Ort außer Haus (zweiter PBS per Sync-Auftrag, oder Borg/Restic, siehe unten).

### 9. VMs verschieben (anderer Node, andere Umgebung)

Auf der VM-Seite unter **Verschieben**:

- **Auf anderen Node** (gleiche Umgebung, ab Operator): Proxmox-Migration. Laufende VMs werden **live** verschoben,
  lokale Platten mitkopiert (`with-local-disks`); Container werden kurz neu gestartet. API:
  `POST /api/v1/proxmox/vms/{cluster}/{vmid}/migrate` mit `{"node": "pve2"}`.
- **In andere Umgebung**, z. B. von Test nach Produktion (nur Admin, Name der VM bestätigen): Ziel-Umgebung, Ziel-Node,
  Ziel-Storage (für alle Platten) und Ziel-Bridge (für alle Netzwerkkarten) wählen. API:
  `POST /api/v1/proxmox/vms/{cluster}/{vmid}/move` mit `{"cluster": 2, "node": "pve1", "storage": "ceph",
  "bridge": "vmbr0", "delete_source": false, "confirm_name": "app01"}`.

Wie der Umzug zwischen Umgebungen läuft:

- syschecker nutzt die **Remote-Migration von Proxmox** (`remote_migrate`, ab Proxmox VE 7.3, von Proxmox als
  **experimentell** gekennzeichnet). Der **Quell-Cluster verbindet sich selbst mit dem Ziel-Node** (8006/tcp) – diese
  Verbindung muss die Firewall erlauben (siehe [netzwerk.md](netzwerk.md#3-proxmox)).
- Dazu gibt syschecker dem Quell-Cluster für diesen Auftrag Adresse, **API-Token und Zertifikats-Fingerprint der
  Ziel-Umgebung** mit. Den Fingerprint liest syschecker aus der bereits geprüften Verbindung zum Ziel (Fingerprint oder
  CA). Eine Ziel-Umgebung ohne Zertifikatsprüfung wird abgelehnt. Empfehlung: für die Ziel-Umgebung ein eigenes Token
  nur mit den nötigen Rechten.
- **Rechte im Ziel:** wie für Baupläne (VMs anlegen, Storage belegen, Bridge nutzen) und zusätzlich **`Sys.Incoming`**
  auf `/` – das Recht für eingehende Migrationen; es steckt in keiner der Standard-Rollen außer `Administrator`, also z. B.
  eine eigene Rolle mit `Sys.Incoming` anlegen und dem Token geben. Im Quell-Cluster braucht das Token `VM.Migrate`
  (in `PVEVMAdmin` enthalten). Fehlt etwas, steht die Meldung von Proxmox unter *Bisherige Umzüge*.
- Die VM landet auf dem **Node, dessen Adresse** der Quell-Cluster anspricht. Deshalb muss jeder Ziel-Node als
  Node-Adresse der Ziel-Umgebung hinterlegt sein (siehe [Cluster mit mehreren Nodes](#cluster-mit-mehreren-nodes)).
- **VM-ID:** dieselbe, wenn sie im Ziel frei ist, sonst die nächste freie.
- **MAC-Adressen und Hardware-UUID bleiben**, die IP-Adresse im Gastsystem auch – wechselt das Netz (anderes VLAN,
  anderes Subnetz), muss sie im System angepasst werden.
- **Quell-VM:** bleibt standardmäßig **ausgeschaltet** im Quell-Cluster stehen (Rückweg) und ist in der VM-Liste als
  „umgezogen nach …“ gekennzeichnet; mit *Quell-VM nach erfolgreichem Umzug löschen* räumt Proxmox sie weg.
- **Danach** stellt syschecker Bauplan und Sicherungspläne (Auswahl einzelner VMs) auf die VM in der Ziel-Umgebung um
  und gleicht beide Umgebungen ab; der Host (Agent) gehört dann zur neuen VM. Snapshots der Quell-VM ziehen nicht mit.

Umzüge laufen im Hintergrund – je nach Plattengröße dauert das. Stand und Ergebnis: Abschnitt *Bisherige Umzüge* der
VM-Seite, Benachrichtigung „VM verschoben“ bzw. „VM verschieben fehlgeschlagen“, API `GET /api/v1/proxmox/vm-moves`.
Gilt auch für fremde VMs ohne Agent (reiner Proxmox-Teil).

## VM-Sicherung und Sicherungsziele

**Proxmox → Sicherung.** Erst die **Sicherungsziele** anlegen, dann **Pläne**, die ein Ziel (und optional einen zweiten Ort) auswählen.

- **Jedes Ziel kann Ziel 1 sein** – auch ein externes (S3, SFTP, FTP, Borg, Restic, Rclone), z. B. *nur* Restic auf der
  Hetzner Storage Box. Proxmox sichert dann auf die Zwischenablage des Ziels, der Hook auf dem Node lädt hoch; ein
  zweiter Ort ist optional. Die Aufbewahrung im Plan gilt für Proxmox-Storages, bei externen Zielen die des Ziels.
- **Welche VMs:** alle, eine Proxmox-Umgebung, eine Hostgruppe, ein Proxmox-Tag (`tag:produktiv`) oder **einzelne
  VMs** – im Plan unter *Oder einzelne VMs auswählen* (durchsuchbare Liste; gespeichert als `vms:<Umgebung>/<VMID>,…`).
  Ein Plan für genau eine VM ist damit kein Sonderfall.
- **Eine VM jetzt sichern:** auf der VM-Seite (*Proxmox → VMs → VM*) Abschnitt **Sichern → 💾 Jetzt sichern**: Ziel
  frei wählen (auch extern, z. B. direkt in die Cloud) und optional zusätzlich einen zweiten Ort. Die Sicherung ist
  einmalig: Auf Proxmox-Storages räumt syschecker dabei nichts auf (`prune-backups keep-all`), externe Ziele behalten
  wie immer die letzten N je VM. Der Stand steht auf der VM-Seite (aktualisiert sich selbst) und unter *Letzte Läufe*.
  API: `POST /api/v1/proxmox/vms/{cluster}/{vmid}/backup` mit `{"target1_id": …, "target2_id": …}`, Stand unter
  `backup_job` in `GET /api/v1/proxmox/vms/{cluster}/{vmid}`. Ab Rolle *operator*.
- **Wo sehe ich das Ergebnis?** Nach *▶ Jetzt* steht oben auf der Seite **⏳ Läuft gerade** mit Fortschritt („VM 2 von
  5: 104 db02“); die Seite holt den Stand alle 10 Sekunden selbst. Das Ergebnis je VM (✓/✕ mit Meldung) steht im
  Reiter **Letzte Läufe**, das Gesamtergebnis in der Spalte des Plans (*Pläne*) mit Link **Protokoll des Laufs**.
- **Abbrechen:** Ein laufender Sicherungsplan, „Jetzt sichern“, Snapshot-Plan oder Wiederherstellungstest lässt sich
  mit **Abbrechen** stoppen – unter *Jobs* (Server-Aufgaben), auf der Seite der Aufgabe und oben bei **⏳ Läuft
  gerade**. Eine gerade laufende Proxmox-Sicherung (vzdump) wird sofort gestoppt, die halbe Datei räumt Proxmox selbst
  weg; ein Snapshot oder das Zurückspielen einer Test-VM läuft zu Ende (sonst bliebe die VM gesperrt bzw. eine halbe
  Test-VM stehen), danach hört die Aufgabe auf. Die übrigen VMs kommen nicht mehr dran (steht im Protokoll), die
  Aufgabe steht auf „abgebrochen“. Holt ein Wiederherstellungstest gerade einen Stand vom externen Ziel, wird auch
  dieser Auftrag an den Node beendet. API: `POST /api/v1/tasks/{id}/cancel` (ab Rolle *operator*).
- **Alles auch unter Jobs:** Jeder Lauf eines Plans, „Jetzt sichern“, Wiederherstellen, Umzüge, VM-Aktionen und
  Snapshots sind **Server-Aufgaben** unter *Updates & Jobs → Jobs* (Filter *Server-Aufgaben*), mit Status, wer sie
  ausgelöst hat, und vollständigem Protokoll. Schlägt etwas in Proxmox fehl, steht der Grund aus dem
  Proxmox-Protokoll direkt dabei (z. B. „ERROR: Backup of VM 101 failed – no space left on device“). API:
  `GET /api/v1/tasks`, `GET /api/v1/tasks/{id}`.

| Typ | Wie gesichert wird | Aufbewahrung |
|---|---|---|
| **Proxmox-Storage** (PBS, NFS, SMB, Verzeichnis) | vzdump schreibt direkt auf den Storage | `prune-backups keep-last=N` je Plan |
| **S3** (AWS, Wasabi, MinIO, Ceph, Hetzner …) | vzdump schreibt in eine *Zwischenablage* (Proxmox-Storage), ein Hook-Skript lädt per `rclone` hoch | die letzten N je VM, im Ziel eingestellt |
| **SFTP** (SSH-Schlüssel, Server-Schlüssel gepinnt) | wie S3 | wie S3 |
| **FTP / FTPS** (explizites TLS empfohlen) | wie S3 | wie S3 |
| **Borg** (SSH, z. B. Hetzner Storage Box, BorgBase, eigener Server) | vzdump schreibt **unkomprimiert** in die Zwischenablage, der Hook legt mit `borg create` ein Archiv an (Kompression zstd, Verschlüsselung `repokey-blake2`) und löscht die Datei danach | `borg prune --keep-last N` je VM; **dedupliziert** |
| **Restic** (`sftp:`, `s3:`, `rest:`, `b2:` …) | wie Borg, mit `restic backup` – **immer verschlüsselt** | `restic forget --keep-last N --prune` je VM; **dedupliziert** |
| **Rclone** (jedes rclone-Ziel: B2, Google Drive, OneDrive, WebDAV …) | wie S3, Konfiguration aus `rclone config show` | wie S3 |

**Platz sparen mit Borg oder Restic:** Beide verschlüsseln vor dem Upload und **deduplizieren** – nach der ersten Sicherung überträgt und belegt jeder weitere Lauf nur die geänderten Teile, nicht jedes Mal die volle VM. Damit das klappt, sichert vzdump für diese Ziele unkomprimiert (komprimierte Archive lassen sich kaum deduplizieren); Borg und Restic komprimieren selbst. Bei S3/SFTP/FTP/Rclone wird dagegen jede Sicherung vollständig übertragen und gespeichert.

**Noch weniger je Lauf: VM-Platten als Rohabbilder** (Schalter beim Ziel, für neue Borg/Restic-Ziele vorausgewählt, Agent ab 0.11.31): Eine `.vma`-Datei mischt die Plattenblöcke mit Kopfdaten, die bei jeder Sicherung anders sind – deshalb erkennt das Ziel auch unveränderte Teile nicht immer wieder. Mit Rohabbildern entpackt der Hook die Sicherung (`vma extract`, niedrige Priorität) und sichert jede Platte als eigene Datei (`disk-drive-scsi0.raw` …, dazu `qemu-server.conf`): Unveränderte Blöcke stehen jedes Mal an derselben Stelle, je Lauf geht meist nur noch über die Leitung, was sich in der VM wirklich geändert hat. Borg nimmt dafür feste 4-MiB-Blöcke (ab Borg 1.2), Restic seine normale Aufteilung. Am Ziel heißt der Stand `vzdump-qemu-<VMID>-<Zeit>.raw`.
- **Platz:** Während der Sicherung liegen die `.vma`-Datei und die entpackten Platten nebeneinander in der Zwischenablage (dünn belegt, also etwa doppelte Größe der Sicherung). Reicht der Platz nicht (frei weniger als Sicherung + 2 GiB), sichert der Hook wie bisher die `.vma`-Datei und schreibt das ins Protokoll. Beides wird nach dem Upload gelöscht, Reste abgebrochener Läufe räumt der nächste Lauf der VM weg.
- **Zurückholen und Wiederherstellungstest** setzen die Platten mit `vma create` wieder zu einer normalen Proxmox-Sicherung (`.vma`) zusammen – wiederhergestellt wird wie gewohnt. Der Agent prüft vorher den Platz (Platten + `.vma`-Datei + Reserve).
- Container (LXC) werden immer als Archiv gesichert (Dateien deduplizieren dort ohnehin gut). Die **erste** Sicherung nach dem Umschalten überträgt einmal alles neu; ältere `.vma`-Stände bleiben bis zum Aufräumen (`keep`) erhalten und lassen sich weiter zurückholen.
- Nach dem Umschalten das Ziel auf den Nodes neu einrichten (*Auf allen Nodes einrichten*) – vorher den Agent auf 0.11.37 bringen („Nur den Agent aktualisieren“).

**Hetzner Storage Box:** In der Storage Box (Hetzner Robot bzw. Console) *SSH-Support* und *Externe Erreichbarkeit* einschalten.

- **Borg** – Server `uXXXXXX.your-storagebox.de`, Port `23`, Benutzer `uXXXXXX`, Pfad z. B. `backups/proxmox`. Borg braucht einen SSH-Schlüssel: `ssh-keygen -t ed25519 -N "" -f proxmox-borg`, den öffentlichen Teil mit `cat proxmox-borg.pub | ssh -p 23 uXXXXXX@uXXXXXX.your-storagebox.de install-ssh-key` hinterlegen, den privaten Teil ins Feld einfügen.
- **Restic** – Repository `sftp://uXXXXXX@uXXXXXX.your-storagebox.de:23//home/restic`. Anmeldung **entweder** mit SSH-Schlüssel (wie bei Borg, empfohlen) **oder** mit dem **Passwort der Storage Box** im Feld *Passwort für den SSH-Zugang*. Mit Passwort spricht Restic über rclone mit der Storage Box (Restic-Backend `rclone:`); die Einrichtung auf den Nodes installiert rclone mit und legt das Passwort verschleiert in `/etc/syschecker/rclone.conf` ab (nur root lesbar). Das Passwort der Storage Box ist **nicht** das Repository-Passwort aus Schritt 4 – das verschlüsselt die Daten und muss sicher aufgehoben werden.
- In beiden Fällen danach *Server-Schlüssel abrufen* und den Fingerabdruck mit den von Hetzner veröffentlichten vergleichen.

Kommt beim Speichern ein Fehler, zeigt das Panel ihn oben an und behält alle Eingaben – auch Passwörter und Schlüssel, die der Browser sonst nicht zwischenspeichert. Jedes Feld hat eine kurze Erklärung mit Beispielen.

### Sicherungs-Übersicht: Ist jede VM wirklich gesichert?

**Proxmox → Sicherungs-Übersicht** bewertet jede VM nach der **3-2-1-Regel** (3 Kopien – Original und zwei Sicherungen –, auf 2 verschiedenen Speichern, 1 davon außer Haus) und zeigt je VM sechs Punkte:

| Punkt | grün, wenn … | sonst |
|---|---|---|
| **Plan** | in einem aktiven Sicherungsplan | gelb, wenn es nur Proxmox-eigene Sicherungen gibt; rot ohne jede Sicherung |
| **Aktuell** | letzte Sicherung jünger als die Warnschwelle (*Zustand → Grenzwerte → VM-Backups*) | gelb ab Warnschwelle, rot ab kritischer Schwelle oder nie gesichert |
| **2 Orte** | Sicherungen auf mindestens zwei Speichern (bzw. Speicher und zweiter Ort). Die **Zwischenablage** eines externen Ziels (z. B. `cloud-backup`, Dump vor dem Upload) zählt nicht: weder als Ort noch als letzte Sicherung. Liegt dort eine neuere Sicherung als am Ziel, steht bei *Aktuell* „nicht am Ziel angekommen“. Storage Box allein = 1 Ort | gelb |
| **Außer Haus** | der zweite Ort eines Plans hatte einen erfolgreichen Lauf | gelb (kein zweiter Ort, oder noch nie / zu lange nicht erfolgreich) |
| **Geprüft** | Sicherung auf einem angebundenen Proxmox Backup Server verifiziert | rot bei fehlgeschlagener Prüfung, sonst nur Hinweis |
| **Getestet** | Wiederherstellung in den letzten 90 Tagen erfolgreich getestet | rot bei fehlgeschlagenem Test, sonst nur Hinweis |

Oben steht der Anteil vollständig gesicherter VMs und wie viele eine Kopie außer Haus haben, geprüft und getestet sind; die Kacheln filtern nach *vollständig*, *mit Lücken*, *ungesichert/kritisch* und *ausgenommen* (Proxmox-Tag `no-backup` bzw. Ausnahme-Muster). VMs ohne Plan haben direkt den Knopf *In Plan aufnehmen*. API: `GET /api/v1/backups/coverage`.

### Monatlicher Sicherungsbericht (PDF)

*Verwaltung → Berichte → Sicherungsbericht* (Monat wählen, PDF oder JSON) bzw. automatisch per E-Mail: unter *Zeitpläne* die Aktion **Monatlicher Sicherungsbericht** anlegen (z. B. werktags 07:00 – verschickt wird einmal im Monat, am ersten Lauf nach Monatswechsel; fehlgeschlagene Kanäle werden beim nächsten Lauf erneut versucht). Der Bericht enthält die Bewertung jeder VM nach der 3-2-1-Regel (Stand bei Erstellung, wie die Sicherungs-Übersicht), die Sicherungsläufe der Pläne im Monat (erfolgreich/fehlgeschlagen je VM), Prüfungen der Kopien außer Haus und Wiederherstellungstests – fehlgeschlagene einzeln aufgeführt. E-Mails gehen je Empfänger in seiner Sprache, das PDF ebenso. API: `GET /api/v1/reports/backup?month=JJJJ-MM&format=json|pdf`.

### Externe Ziele (S3, SFTP, FTP, Borg, Restic, Rclone) einrichten

1. **Zwischenablage** wählen: ein Proxmox-Storage nur für dieses Ziel, z. B. `offsite-upload`. **Die Einrichtung (Schritt 3) legt ihn selbst an**, falls es ihn noch nicht gibt – als Verzeichnis `/var/lib/vz/<Name>`, Inhalt „VZDump backup file“, je VM nur die letzte Sicherung (`pvesm add dir … --prune-backups keep-last=1`); die Storage-Liste gilt im ganzen Cluster. Soll er auf einer anderen Platte oder einem NFS/SMB-Share liegen, ihn vorher selbst anlegen (Rechenzentrum → Storage → Hinzufügen, Inhalt „VZDump backup file“) – ein vorhandener Storage bleibt unverändert. Kein Proxmox Backup Server – der Hook braucht eine Datei. Platz für die größte Sicherung genügt: Nach jeder Sicherung wird die Datei dort wieder gelöscht.
2. In syschecker **Neues Ziel** → Typ S3/SFTP/FTP, Zugangsdaten, Zwischenablage, Aufbewahrung, und im Schritt **🔒 Verschlüsselung** *Verschlüsseln (empfohlen)* mit Passphrase (mindestens 12 Zeichen, zweimal eingeben oder *Sichere Passphrase erzeugen*) – verschlüsselt wird auf dem Node vor dem Upload mit `openssl enc -aes-256-cbc -pbkdf2 -iter 200000`, die Dateien enden auf `.enc`, der Anbieter sieht nur verschlüsselte Daten. *Unverschlüsselt* nur für Ziele im eigenen, geschützten Netz. Die Ziel-Karten zeigen *🔒 verschlüsselt* bzw. *unverschlüsselt*. Per API: `encrypt_pass` (leer = unverschlüsselt).

   **Zwischenablage:** Sie ist nach jeder Sicherung wieder leer – auch wenn der Upload scheitert (siehe [Zwischenablage](#zwischenablage-platz-prüfen-und-leeren)). Mit Verschlüsselung entsteht während des Uploads kurz eine verschlüsselte Kopie daneben – Platzbedarf etwa doppelte Größe der größten VM-Sicherung.
   SFTP, Borg und Restic per SFTP: privaten Schlüssel ohne Passphrase einfügen (Restic per SFTP alternativ Benutzer im Repository und Passwort, siehe Storage Box oben), „Server-Schlüssel abrufen“ und den Fingerabdruck mit dem Server vergleichen.
   **Borg** verschlüsselt selbst (`repokey-blake2`, Schlüssel im Repository, geschützt durch die Passphrase; die Einrichtung exportiert ihn zusätzlich nach `/etc/syschecker/borg-key-<Zwischenablage>.txt` – mit der Passphrase sicher aufheben). **Restic** verschlüsselt immer, das Passwort ist Pflicht; Zugangsdaten für S3/B2 usw. als Umgebungsvariablen (`AWS_ACCESS_KEY_ID=…`). **Rclone**: Ziel auf einem beliebigen Rechner mit `rclone config` einrichten, Abschnitt aus `rclone config show NAME` einfügen; verschlüsselt wird wie bei S3 mit openssl.
   Bei Borg und Restic ist die Datei in der Zwischenablage unkomprimiert – dort reicht Platz für die größte VM (mit Rohabbildern etwa das Doppelte, sonst fällt der Hook auf die `.vma`-Datei zurück).
3. Nach dem Speichern kommt die Seite **Nodes einrichten**. Zwei Wege:
   - **Automatisch** (empfohlen), wenn auf den Proxmox-Nodes der syschecker-Agent läuft (ab 0.11.39, siehe
     [Geschützte Proxmox-Nodes](#geschützte-proxmox-nodes)): **Auf allen Nodes einrichten** bzw. je Node
     **Einrichten**. Der Agent erledigt dasselbe wie die Befehle unten. Die Seite und die Ziel-Karte zeigen den Stand je
     Node: *eingerichtet*, *läuft*, *Fehler* (mit Protokoll unter Jobs) oder *veraltet*. Veraltet heißt: Das Ziel wurde
     geändert oder syschecker hat ein neues Upload-Skript, also einmal *Erneut einrichten*. Die Zugangsdaten stehen nie
     im Job; der Server gibt sie erst bei der Übergabe an den Agent mit. Wird das Ziel gelöscht, entfernt der Agent es
     auch wieder vom Node. Per API: `POST /api/v1/vm-backup-targets/{id}/nodes`, Stand unter `GET …/setup` → `nodes`.
   - **Von Hand:** Die **Befehle zum Einrichten** auf **jedem** Proxmox-Node als root ausführen (Node → Shell, Knopf
     *Kopieren* oben rechts im Kasten). Sie
   - installieren `rclone`, `borgbackup` bzw. `restic` (Debian-Pakete),
   - legen das Hook-Skript `/usr/local/lib/syschecker/vzdump-upload.sh` und die Ziel-Einstellungen unter `/etc/syschecker/` an (nur root lesbar),
   - tragen `script: /usr/local/lib/syschecker/vzdump-upload.sh` in `/etc/vzdump.conf` ein (gibt es dort schon ein anderes Hook-Skript, meldet der Befehl das – dann von Hand zusammenführen),
   - legen bei Borg/Restic das Repository an, falls es noch fehlt,
   - testen am Ende die Verbindung vom Node zum Ziel.
4. Im Plan das Ziel als **Ziel 1** (allein) oder als **zweiten Ort** wählen. Ist die Zwischenablage derselbe Storage wie Ziel 1, lädt der Hook schon beim ersten Lauf hoch (kein zweiter vzdump). Ist die Zwischenablage selbst ein Sicherungsziel, räumt syschecker dort nichts auf (`keep-all`), sonst wird sie nach jeder Sicherung geleert.

**Wichtig:**
- Der Hook lädt **jede** Sicherung hoch, die auf der Zwischenablage fertig wird – auch die aus Proxmox-eigenen Backup-Jobs.
- syschecker prüft nach jedem Lauf das Aufgabenprotokoll von Proxmox. Fehlt dort „syschecker-upload: OK“, gilt der Lauf als fehlgeschlagen und wird gemeldet (z. B. Hook auf einem Node nicht eingerichtet, Ziel nicht erreichbar).
- syschecker selbst braucht keinen Zugang zum Ziel, nur die Proxmox-Nodes (siehe [netzwerk.md](netzwerk.md#3-proxmox)).
- Nach Änderungen am Ziel (Zugangsdaten, Aufbewahrung, Passphrase) erneut einrichten – per Knopf oder die Befehle
  erneut auf allen Nodes ausführen.
- Fehlt beim Sicherungslauf ein Programm (`rclone`, `restic`, `borg`), installiert der Node es selbst nach
  (`apt-get install`, nie Updates). Lässt es sich nicht installieren, steht oben in der Fehlermeldung, was fehlt und
  was zu tun ist.
- Während eines Laufs zeigt *VM-Sicherung* den Fortschritt: erst die Sicherung („Sicherung 45 % (2,0 GiB von
  4,5 GiB)“), dann den Upload („Upload 15 %“) mit Balken. Das gilt auch für *Jetzt sichern* auf der VM-Seite.
- **Dauer und Upload im Protokoll:** Ein Plan schreibt zu Beginn, wie lange der Lauf voraussichtlich dauert und wie viel
  hochgeladen wird, nach jeder VM ihre Dauer, die Restzeit und die bisher hochgeladene Menge, am Ende die Bilanz mit
  Schätzung und Ergebnis nebeneinander. Geschätzt wird je VM aus den letzten drei erfolgreichen Läufen des Plans, neue
  VMs nach Plattengröße; läuft es schneller oder langsamer, passt sich die Restzeit an. Nach der ersten Sicherung an ein
  leeres Ziel liegt die Schätzung noch zu hoch, weil danach nur Änderungen übertragen werden. Mengen gibt es nur bei
  externen Zielen. API: `duration`, `uploaded` und `total` in `GET /api/v1/vm-policies/{id}/runs`.
- Für S3 entweder einen eigenen Bucket nehmen oder einen Präfix; Versionierung/Object-Lock des Buckets bleiben unberührt.

### Bandbreite und Upload-Zeitfenster

Je externem Ziel (Schritt 3 im Ziel-Formular, per API `bwlimit` und `window`):

- **Bandbreite begrenzen (Mbit/s):** Der Node lädt höchstens so schnell hoch – rclone mit `--bwlimit`, Restic mit
  `--limit-upload`, Borg mit `--upload-ratelimit` (Borg vor 1.2: `--remote-ratelimit`). Leer = unbegrenzt. Im
  Proxmox-Protokoll steht dann „Upload beginnt – höchstens 50 Mbit/s“.
- **Upload-Zeitfenster für geplante Läufe**, z. B. `22:00-06:00` (über Mitternacht geht): Ein Plan mit diesem Ziel
  startet nur in diesem Zeitraum. Liegt seine Uhrzeit davor, wartet der Lauf („⏸ wartet auf das Upload-Zeitfenster“)
  und startet, sobald das Fenster offen ist. Ein begonnener Lauf wird nicht abgebrochen, auch wenn er länger dauert.
  Von Hand gestartete Sicherungen (*▶ Jetzt*, *Jetzt sichern*) laufen sofort. Sicherungen, die Proxmox selbst auf die
  Zwischenablage schreibt (eigene Backup-Jobs), lädt der Hook wie immer gleich hoch – mit der Bandbreiten-Grenze.

Die Ziel-Karte zeigt beides unter *Grenzen*. Die Bandbreite gilt erst, nachdem das Ziel auf den Nodes **erneut
eingerichtet** wurde (die Karte zeigt die Nodes dann als *veraltet*). Für die automatische Einrichtung braucht der
Node den Agent ab 0.11.39 – vorher auf der Host-Seite des Nodes *Nur den Agent aktualisieren*.

### Zwischenablage: Platz prüfen und leeren

Bei externen Zielen schreibt vzdump jede Sicherung erst auf die Zwischenablage, von dort geht sie zum Ziel. Damit die
Platte des Nodes nie vollläuft (Agent ab 0.11.37, Ziel danach einmal auf den Nodes neu einrichten):

- **Vor jeder Sicherung** prüft syschecker den freien Platz auf der Zwischenablage (Größe der letzten Sicherung dieser VM
  plus Reserve), der Hook zusätzlich den am Ziel. Reicht einer davon nicht, wird die VM **nicht gesichert** und der Lauf
  als Fehler gemeldet („zu wenig Platz“ bzw. „Ziel voll“). Ist das Ziel voll, entfernt der Hook vorher noch nicht mehr
  benötigte Daten dort (höchstens alle 6 Stunden). Verrät ein Ziel seinen Platz nicht (z. B. S3), wird gesichert.
- **Nach jeder Sicherung** ist die Datei weg, samt Protokoll, Notiz und entpackten Platten – auch nach einem
  gescheiterten Upload. syschecker schaut nach jedem Lauf noch einmal nach.
- **Reste abgebrochener Läufe** (Stromausfall, Neustart) löscht der Hook am Ende des nächsten Laufs, sobald sie älter als
  ein Tag sind; syschecker sucht zusätzlich regelmäßig danach (Server-Aufgabe *Zwischenablage leeren* unter *Jobs*).
- **Nie von selbst gelöscht** wird, was syschecker nicht angelegt hat: von Hand zurückgeholte Stände und eigene
  Backup-Jobs, deren Upload gescheitert ist. Die Ziel-Karte zeigt, was dort liegt; **Zwischenablage leeren** löscht alles.
- Ist die Zwischenablage **zugleich selbst ein Sicherungsziel**, bleibt dort alles liegen – es gilt die Aufbewahrung im Plan.

Per API: `staging` in `GET /api/v1/vm-backup-targets`, leeren mit `POST /api/v1/vm-backup-targets/{id}/staging/clear`.

Das Sicherheitsnetz *vor Neu-Aufsetzen/Wiederherstellen* nimmt ohne eingestellten Backup-Storage den mit dem meisten
freien Platz (Zwischenablagen zuletzt) und bricht ab, bevor die Platte vollläuft.

### Platz am Ziel

Am Ende jedes Sicherungslaufs meldet der Node, wie viel Platz am Ziel belegt ist (Agent bzw. Einrichtung ab
0.11.24):

- **Sicherungen belegen** – bei Borg der deduplizierte, komprimierte Platz (`borg info`), bei Restic
  `restic stats --mode raw-data`, sonst die Summe der Dateien am Ziel (`rclone size`).
- **Speicher am Ziel** (gesamt, frei, Prozent) – nur wenn das Ziel es verrät (`rclone about`: SFTP, viele
  Cloud-Speicher; bei Borg/Restic über SFTP mit Schlüssel fragt der Node den Server direkt). S3 meldet keinen freien
  Platz – dann steht nur die Belegung da. Unter dem Balken steht die **Quelle** der Zahlen.
- **Sonst noch belegt** – belegt, aber nicht von diesen Sicherungen (Differenz): z. B. Dateien außerhalb des Repositorys oder
  Verwaltungsdaten. Erscheint nur, wenn es mehr als 1 GB und mehr als 2 % der Größe sind.

#### Hetzner Storage Box

Für Storage Boxen zeigt syschecker **nur genaue Werte** – lieber keine Zahl als eine falsche:

- Die **SFTP-Abfrage** (`rclone about`, statvfs) kennt die gebuchte Größe nicht (sie meldet nur „belegt + frei“ des
  Dateisystems). Für Storage Boxen wird sie nie genommen; auch ältere gespeicherte Stände ohne bekannte Quelle werden
  nicht angezeigt.
- **Hetzner-API (empfohlen):** Beim Ziel das Feld *Hetzner-API-Token* ausfüllen. Token anlegen in der
  [Hetzner Console](https://console.hetzner.com) im Projekt der Storage Box unter *Sicherheit → API-Tokens*,
  Berechtigung **Lesen** genügt. syschecker fragt dann `GET /v1/storage_boxes` und
  `GET /v1/storage_boxes/{id}/snapshots` ab (`https://api.hetzner.com`): **gebuchte Größe**, **belegt** gesamt,
  **davon Dateien** und **davon Snapshots** – genau so, wie Hetzner es abrechnet – sowie die **Liste der Snapshots**
  (Name, angelegt, automatisch oder von Hand, Platz, den nur dieser Snapshot belegt). Snapshots halten auch Daten
  fest, die Restic/Borg schon gelöscht hat; löschen kann man sie nur in der Hetzner Console – syschecker ändert an
  der Box nichts.
  Abgefragt wird gleich nach dem Speichern, danach alle 30 Minuten und mit *Storage Box jetzt abfragen*
  (*Zurückholen → Platz am Ziel*). Von Hand (und nach dem Speichern) steht die Abfrage als Aufgabe
  **„Storage Box abfragen“** unter *Jobs*. Ist die letzte erfolgreiche Abfrage älter als 3 Stunden, zeigt syschecker
  keine Größe mehr, sondern den Fehler (z. B. „Token ungültig oder abgelaufen“).
  Das Token bleibt auf dem syschecker-Server: Es steht weder in der API noch im Formular und wird nicht auf die
  Proxmox-Nodes kopiert (die Einrichtung dort wird durch das Token nicht „veraltet“). Unterkonten (`u123456-sub1`)
  gehören zur Box des Hauptkontos. *Hetzner-API-Token entfernen* löscht Token und gespeicherten Stand.
- **Ohne Token:** `df -m` über SSH auf Port 23 – so dokumentiert es Hetzner. Dafür muss in der Hetzner Console
  „SSH-Unterstützung“ eingeschaltet sein und auf dem Node der Linux-Agent ab 0.11.35 laufen (danach die Einrichtung
  auf den Nodes erneuern: Knopf „Beheben“ bzw. *Auf den Nodes einrichten*). Ohne beides steht bei Größe und frei
  „nicht bekannt“.

Die Ziel-Karte zeigt den Stand mit Balken und **Prognose** („voll in ~40 Tagen“, gleiches Verfahren wie bei
Festplatten, ab 3 Tagen Daten). *Zurückholen → Platz am Ziel* zeigt den **Verlauf** (je Tag der letzte Stand, 400
Tage aufbewahrt) und den **Bedarf je VM** (Stände, Größe der letzten Sicherung, Summe; bei Borg/Restic die
ursprünglichen Größen – am Ziel liegt dank Deduplizierung weniger). Die Grenzwerte sind die der Proxmox-Überwachung
(*Proxmox → Zustand → Grenzwerte*: Belegung Warnung/kritisch, Tage bis voll). Wird es schlechter, kommt die Meldung
**„Sicherungsziel wird voll“** (unter *Benachrichtigungen* wählbar). API: `space` je Ziel in
`GET /api/v1/vm-backup-targets`, Einzelheiten unter `GET /api/v1/vm-backup-targets/{id}/space`.

### Prüfung der Kopien außer Haus

Damit eine kaputte Kopie nicht erst im Ernstfall auffällt, prüft das Hook-Skript auf dem Node die Kopie am Ziel:

- **Nach jedem Upload** (S3, SFTP, FTP, Rclone): Die Datei am Ziel muss genau so groß sein wie die hochgeladene – sonst gilt der Upload als fehlgeschlagen („Datei am Ziel unvollständig“).
- **Gründlich alle N Tage** (je Ziel einstellbar, Standard 7; beim nächsten Sicherungslauf danach): Borg mit `borg check --repository-only` und `borg check --archives-only --last 3`, Restic mit `restic check --read-data-subset=5%` (liest jedes Mal einen anderen Teil, über die Wochen alle Daten; vorher – wie auch vor jeder Sicherung und dem Aufräumen – entfernt `restic unlock` veraltete Sperren eines abgebrochenen Laufs, laufende Sicherungen anderer Nodes bleiben unberührt; ab Agent 0.11.31), bei S3/SFTP/FTP/Rclone, ob die Sicherungen am Ziel vorhanden und lesbar sind.

Das Ergebnis steht im Aufgabenprotokoll von Proxmox (`syschecker-check: OK …` bzw. `FEHLER …`); syschecker übernimmt es, zeigt es auf der Ziel-Karte (*Am Ziel geprüft*) und in der Sicherungs-Übersicht (*Außer Haus* wird rot, wenn die Prüfung fehlschlägt). Fehler melden das Ereignis „Backup oder Backup-Kopie fehlgeschlagen“, die Behebung „Kopie außer Haus wieder in Ordnung“. Ältere Einrichtungen prüfen erst, nachdem die *Einrichtung auf den Nodes* einmal erneut ausgeführt wurde.

### Wiederherstellen aus syschecker

Auf der Seite jeder VM unter **Wiederherstellen → ↺ Aus Backup wiederherstellen**: Stand auswählen (alle Backups, die Proxmox für die VM kennt – Proxmox-Storages und Proxmox Backup Server), dann:

- **Als neue VM** (Operator): neben der bestehenden, mit der nächsten freien VMID, eigenem Name (Standard `<Name>-restore`), neuen MAC-Adressen und neuer Hardware-UUID. Die Netzwerkkarten sind getrennt und die VM bleibt aus, solange du nichts anderes wählst – so kommt keine IP doppelt ins Netz. Gut, um Dateien herauszuholen oder einen alten Stand anzusehen.
- **Bestehende VM ersetzen** (nur Admin, Name der VM zur Bestätigung): sichert auf Wunsch zuerst den aktuellen Stand (Sicherheitsnetz, Standard an – so lässt sich das Zurückspielen rückgängig machen), fährt die VM herunter (reagiert sie nicht, wird sie gestoppt), spielt das Backup über dieselbe VMID und startet sie wieder, wenn sie lief. Alles auf der VM nach dem Backup geht verloren.

Die Wiederherstellung läuft im Hintergrund; Schritte und Ergebnis stehen auf der VM-Seite (aktualisiert sich selbst), Meldungen „VM aus einem Backup wiederhergestellt“ bzw. „Wiederherstellung einer VM fehlgeschlagen“. API: `POST /api/v1/proxmox/vms/{cluster_id}/{vmid}/restore` (202, läuft im Hintergrund), `GET /api/v1/proxmox/restores/{id}`, `GET /api/v1/proxmox/vms/{cluster_id}/{vmid}/restores`. Nötige Rechte im Proxmox-Token: `VM.Allocate`, `VM.Config.*`, `VM.PowerMgmt`, `Datastore.AllocateSpace` und `Datastore.Audit` auf dem Backup-Storage.

Sicherungen, die nur außer Haus liegen (S3, Borg, Restic …), erst auf einen Proxmox-Storage zurückholen (nächster Abschnitt) – dann erscheinen sie in der Liste.

### Wiederherstellen von einem externen Ziel

*Proxmox → Sicherung → Ziel → **Zurückholen*** zeigt, was am Ziel liegt – alle Stände je VM mit Zeitpunkt und Größe (VM-Filter oben). Die Liste meldet der Proxmox-Node nach **jedem** Sicherungslauf mit diesem Ziel (Hook, Ende des Laufs: `restic snapshots`, `borg list` bzw. `rclone lsjson`); nach einem syschecker-Update dazu die *Einrichtung auf den Nodes* einmal erneut ausführen. Per API: `GET /api/v1/vm-backup-targets/{id}/items?vmid=100`.

Ein Stand wird in zwei Schritten zurückgespielt:

1. **Zurückholen** beim gewünschten Stand aufklappen und die angezeigten Befehle auf einem Proxmox-Node als root ausführen (*Node → Shell*). syschecker kann das nicht selbst tun: Die Proxmox-API führt keine Befehle aus. Die Befehle sind für genau dieses Ziel fertig – Repository bzw. Bucket, Schlüssel, Passwortdatei, bei Restic mit Passwort die rclone-Konfiguration, bei verschlüsselten S3/SFTP/FTP/Rclone-Zielen das Entschlüsseln mit openssl. Die Datei landet in der Zwischenablage (`…/dump/`).
2. **Backups in Proxmox neu einlesen** – öffnet direkt *Aus Backup wiederherstellen* auf der Seite der VM. Dort den Stand wählen: als neue VM oder anstelle der bestehenden (siehe oben). Danach die geholte Datei löschen: *Proxmox → Sicherung → Ziele → Zwischenablage leeren*. syschecker löscht von Hand Geholtes nie von selbst.

Ohne syschecker (z. B. wenn der syschecker-Server selbst fehlt) auf einem Node mit eingerichtetem Ziel – die Werte stehen in `/etc/syschecker/vzdump-upload.d/<Zwischenablage>.conf`:
```
# S3, SFTP, FTP, Rclone: Datei holen (Name aus „rclone lsf“)
rclone --config /etc/syschecker/rclone.conf lsf syscheckerN:bucket/präfix
rclone --config /etc/syschecker/rclone.conf copyto syscheckerN:bucket/präfix/DATEI /var/lib/vz/ZWISCHENABLAGE/dump/DATEI
# nur bei verschlüsselten Zielen:
openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000 -pass file:/etc/syschecker/vzdump-upload.d/ZWISCHENABLAGE.pass \
  -in DATEI.enc -out DATEI
# Borg: Archive auflisten und eines auspacken (legt die Datei unter ihrem ursprünglichen Pfad ab)
export BORG_REPO='ssh://…' BORG_RSH='ssh -i /etc/syschecker/vzdump-upload.d/ZWISCHENABLAGE.key' BORG_PASSCOMMAND='cat /etc/syschecker/vzdump-upload.d/ZWISCHENABLAGE.pass'
borg list
cd / && borg extract ::vzdump-qemu-100-2026_11_10-01_30_00
# Restic: Stände einer VM auflisten und den neuesten zurückholen
export RESTIC_REPOSITORY='…' RESTIC_PASSWORD_FILE=/etc/syschecker/vzdump-upload.d/ZWISCHENABLAGE.pass
set -a; . /etc/syschecker/vzdump-upload.d/ZWISCHENABLAGE.env; set +a     # falls vorhanden (S3-Zugang, rclone bei Passwort)
restic snapshots --tag vmid-100
restic restore latest --tag vmid-100 --target /
```
Bei Restic mit Passwort-Anmeldung steht im `REPO=` der `.conf`-Datei `rclone:syscheckerN:/pfad`. Ohne Proxmox-Node braucht es das Repository-Passwort und den Zugang zum Ziel (Passwort bzw. SSH-Schlüssel) – deshalb beides außerhalb von Proxmox aufheben.

### Wiederherstellungstest (geht das Backup wirklich?)

Ein Backup ist erst etwas wert, wenn es sich zurückspielen lässt. Plan-Art **„Wiederherstellungstest“** (*Proxmox → Sicherung → Neuer Plan*, oder `POST /api/v1/vm-policies` mit `"kind": "restore_test"`) prüft das regelmäßig und automatisch – auch für fremde VMs, denn es ist reiner Proxmox-Teil:

1. Je Lauf werden die VMs aus der Auswahl geprüft, deren letzter Test am längsten her ist („VMs je Lauf“, Standard 1 – so kommt jede VM der Reihe nach dran; **„alle gesicherten VMs je Lauf“** prüft in jedem Lauf alle – dauert entsprechend länger). Das Protokoll sagt, wie viele von wie vielen dran waren. Nur VMs (qemu), keine Container, und nur VMs, von denen es an der **Quelle** eine Sicherung gibt – „alle VMs“ heißt also: alle gesicherten. Die übrigen stehen als „übersprungen“ im Protokoll (dass eine VM gar nicht gesichert wird, zeigt die Sicherungs-Übersicht). **Quelle** („Sicherungen von“): die Backups auf dem Proxmox (alle Backup-Storages des Nodes, auch PBS – meist Ziel 1) **oder** ein externes Ziel (Restic, Borg, S3 … – meist Ziel 2). Je Plan eine Quelle; beide prüfen = zwei Pläne, z. B. wöchentlich vom Proxmox und monatlich vom externen Ziel.
2. Das **neueste Backup** der VM (alle Backup-Storages des Nodes, auch PBS) wird als **neue VM** zurückgespielt – mit der ersten freien Nummer ab **900** (900–999, weit weg von den echten VMs; belegte werden übersprungen, ist alles belegt, die nächste freie) – auf den „Storage für die Test-VM“ (leer = die Storages aus dem Backup, also meist die produktiven).
   Test-VMs sind **keine echten VMs**: Sie erscheinen nicht unter *VMs* und werden von keinem Plan erfasst (Backup, Snapshot, „alle VMs“), auch nicht in den Sekunden, in denen Proxmox noch zurückspielt und die VM weder Namen noch Tag hat. Zusätzlich fragt jeder Plan direkt vor jeder VM bei Proxmox nach: Gibt es sie nicht mehr, ist sie eine Vorlage oder eine Test-VM, wird sie übersprungen (im Protokoll „übersprungen“, kein Fehler).
   **Arbeitsspeicher:** Die Test-VM ist eine zweite, laufende Kopie. Vor dem Holen und Zurückspielen und noch einmal direkt vor dem Start prüft syschecker, ob der Node dafür genug frei hat – RAM der VM plus Reserve (2 GB, mindestens 5 % des Node-RAMs). Auch bei einem **überbuchten** Node startet sie nicht: wenn die laufenden VMs und die Test-VM zusammen mehr RAM nutzen dürfen, als der Node hat. Dann wird auch nichts geholt oder zurückgespielt, und das Ergebnis nennt die Zahlen. Sonst könnte Linux auf dem Node laufende VMs beenden, um Platz zu schaffen. Der ZFS-Cache (ARC) zählt dabei als belegt.
3. Vor dem Start: **alle Netzwerkkarten getrennt** (`link_down=1`), neue MAC-Adressen (`unique=1`) und neue Hardware-UUID, kein Autostart, Tag `syschecker-restoretest`. Die Test-VM sieht das Netz nie; das Original wird nicht angefasst.
4. Start und Prüfung: Ist in der VM der **QEMU-Guest-Agent** eingeschaltet, wartet syschecker, bis das Gastsystem antwortet (Agent-Ping) – das heißt, das System ist wirklich hochgefahren. Ohne Agent wird nur geprüft, ob die VM die Wartezeit über läuft.
5. Danach wird die Test-VM gestoppt und gelöscht – nur eine VM mit dem Test-Tag, sonst bleibt sie stehen und das Ergebnis sagt, dass von Hand aufgeräumt werden muss.

**Vom externen Ziel wirklich holen:** Der Agent (ab **0.11.29**) holt den Stand immer vom Ziel – unter einem eigenen Test-Dateinamen (`vzdump-…-1970_01_01-00_00_00…`), auch wenn die lokale Kopie desselben Stands noch in der Zwischenablage liegt; die lokale Datei wird nie angefasst. Ältere Agents nahmen eine vorhandene lokale Kopie – dann meldet der Test das als Fehler („nicht vom Ziel geholt“), löscht nichts und rät zum Agent-Update (*Nur den Agent aktualisieren* oder der Zeitplan *Agent aktualisieren*).

**Keine Reste:** Test-VM und geholte Datei merkt sich syschecker vor dem Anlegen. Nach dem Löschen wird **nachgeprüft**, ob beides wirklich weg ist (steht im Protokoll); bleibt etwas übrig, versucht es syschecker später erneut. Wird syschecker mitten im Lauf neu gestartet, räumt es danach auf (alle 2 Minuten): Test-VMs mit dem Test-Tag – oder, falls das Zurückspielen vor dem Markieren abbrach, die eigens reservierte Nummer mit dem Namen der Original-VM; läuft das Zurückspielen auf Proxmox noch, wird gewartet. Geholte Dateien nur mit dem Test-Namen. Alles andere wird nicht angefasst, sondern im Protokoll gemeldet. Die Aufgabe steht danach auf „abgebrochen (syschecker wurde neu gestartet) – Reste siehe Protokoll“; bei Sicherungsplänen steht dort zusätzlich, ob die gestartete Proxmox-Sicherung auf dem Node weiterlief oder fertig ist.

**Verbindung kurz weg** (Firewall-State gelöscht, API-Dienst neu gestartet): Beim Warten auf eine Proxmox-Aufgabe hält syschecker Aussetzer bis 5 Minuten aus; danach bricht es mit klarer Meldung ab (die Aufgabe läuft auf dem Node womöglich weiter). Jede Anfrage hat ein Zeitlimit – es gibt keine endlose Warteschleife.

**Protokoll** (*Jobs* → der Lauf des Plans): je Schritt mit Uhrzeit – gewählter Stand (Datum, Größe), Holen vom externen Ziel (Dauer, MB/s, Job-Nummer), Zurückspielen als Test-VM mit eigener Nummer (Dauer, MB/s), Absicherung (welche Netzwerkkarten getrennt), Hardware (Kerne, RAM, Platten), die Prüfung und ihr Ergebnis – mit Agent zusätzlich, was das Gastsystem meldet (Betriebssystem, Kernel, eingehängte Dateisysteme mit Belegung) – und das Aufräumen.

Ergebnis je VM: Seite *VM-Sicherung* („Wiederherstellungstests“, letzter Test je VM), auf der VM-Seite („Wiederherstellung“) und per `GET /api/v1/vm-restore-tests`. Fehlschläge lösen die Meldung **„Wiederherstellungstest fehlgeschlagen“** aus; erfolgreiche Tests können zusätzlich gemeldet werden (Ereignis „… erfolgreich“, standardmäßig aus).

**Von einem externen Ziel testen** (Restic, Borg, S3, SFTP, FTP, Rclone): Im Plan unter *Sicherungen von* das Ziel
wählen (API: `restore_source` = ID des Ziels). Je VM holt ein Proxmox-Node mit syschecker-Agent (ab 0.11.23, das Ziel
ist dort eingerichtet – bevorzugt der Node der VM) den **neuesten Stand** vom Ziel in die Zwischenablage (Auftrag
*Sicherung vom externen Ziel holen*, unter Jobs zu sehen). Vorher prüft der Agent den Platz: Bleiben danach nicht
mindestens 5 GiB bzw. 10 % des Dateisystems frei, holt er nichts und der Test schlägt mit Begründung fehl. Er arbeitet
mit niedriger Priorität (`nice`/`ionice`), der Node läuft normal weiter. Restic-Stände holt er mit `restic restore` (mehrere Teile gleichzeitig, deutlich schneller als `restic dump`; ab Agent 0.11.31). Ist das Repository am Ziel gerade gesperrt (Aufräumen oder Prüfung der nächtlichen Sicherung läuft), wartet er ab Agent 0.11.32 bis zu 45 Minuten auf die Freigabe und entfernt dabei veraltete Sperren (Borg: `--lock-wait`); bleibt die Sperre, nennt das Ergebnis, wer sperrt und seit wann. Aus der geholten Datei entsteht die Test-VM wie
oben, danach löscht syschecker die Datei wieder über die Proxmox-API. Die Zugangsdaten stehen nie im Auftrag – der Agent
nimmt die Einrichtung auf dem Node. Welche Stände es gibt, kennt syschecker aus der Liste, die der Node nach jedem
Sicherungslauf meldet.

Hinweise: Der Test braucht Platz für eine vollständige Kopie der VM auf dem Test-Storage und belastet Backup-Server und Storage für die Dauer des Zurückspielens – Uhrzeit entsprechend wählen. Rechte im Token: `VM.Allocate`, `VM.Config.*`, `VM.PowerMgmt`, `Datastore.AllocateSpace` auf dem Test-Storage, `Datastore.Audit` auf den Backup-Storages und für den Agent-Ping `VM.Monitor` (PVE 8) bzw. `VM.GuestAgent.Audit` (PVE 9) – alles in `PVEVMAdmin` + `PVEDatastoreUser`.

### Geschützte Proxmox-Nodes

Den syschecker-Agent kannst du auch auf den Proxmox-Nodes selbst installieren (*Bereitstellen → Maschinen aufnehmen*,
wie auf jedem Debian-Server). syschecker erkennt einen Node am Agent (er meldet `/etc/pve`) bzw. am Paket
`pve-manager` und zeigt ihn mit **🛡 Proxmox-Node**. Weil auf dem Node die VMs laufen, womöglich auch syschecker
selbst, ist er **hart geschützt**:

- **Feste Kategorie statt Profil:** Ein Node bekommt kein Soll-Profil – syschecker gleicht dort nur ab. Er erscheint
  überall als *Proxmox-Node* (Zuordnung, Verteilung „Profile“, Abweichungen), ein Profil lässt sich weder auf der
  Host-Seite noch per API (`PATCH /api/v1/hosts/{id}` → 400) noch über die Agent-Konfiguration setzen; ein früher
  zugeordnetes Profil entfernt syschecker beim Erkennen bzw. beim Update.
- syschecker führt dort **nie** Updates, Neustarts, Paket- oder Systemänderungen aus: nicht über Zeitpläne, Rollouts,
  Massenaktionen, nicht über die Host-Seite und nicht über die API.
- Erlaubt sind lesende Aufträge (Inventar, Funktionsprüfung, Diagnose-Log) und das **Update des syschecker-Agents**
  selbst – auch über den Zeitplan *Agent aktualisieren* oder eine Massenaktion, wie bei allen Maschinen. Es tauscht
  nur die (signiert geprüfte) Agent-Datei und startet den Agent-Dienst neu; System, Pakete und VMs bleiben
  unverändert, eine laufende Sicherung läuft weiter (der Upload-Hook ist vom Agent unabhängig). Von Hand geht es mit
  *Nur den Agent aktualisieren* (Host-Seite). Nur ausdrücklich durch einen Admin für diesen Node: *Sicherungsziel
  einrichten* (VM-Sicherung → Ziel → Nodes einrichten).
- Außerdem darf ein Wiederherstellungstest mit externer Quelle (den ein Admin als Plan angelegt hat) automatisch
  *eine Sicherung vom Ziel holen*: Der Agent schreibt genau eine Datei in die Zwischenablage – nur wenn danach noch
  mindestens 5 GiB bzw. 10 % des Dateisystems frei bleiben, mit niedriger Priorität. Nichts wird installiert,
  aktualisiert oder neu gestartet, der Node läuft normal weiter.
- Die Sperre gilt dreifach: Der Server legt verbotene Aufträge gar nicht erst an. Stand vorher schon einer an, liefert
  er ihn nicht aus. Und der Agent selbst lehnt auf einem Proxmox-Node alles andere ab, egal was der Server schickt. Jeder
  abgelehnte Auftrag steht unter **Jobs** als „Nicht ausgeführt“ mit Grund.
- Die Host-Seite zeigt nur an (keine Knöpfe für Updates oder Neustart). Updates des Nodes bitte direkt in Proxmox.

### Ältere Pläne

Pläne aus früheren Versionen mit frei eingetragenem Storage-Namen werden beim ersten Aufruf automatisch auf Sicherungsziele umgestellt (je Storage ein Ziel vom Typ Proxmox-Storage).

## Manuell (ohne API)

## Einmalig: Snippets erlauben

Das Firstboot-Snippet liegt auf einem Storage, der den Inhaltstyp „Snippets“ erlaubt. Am einfachsten in der Weboberfläche: *Datacenter → Storage → local → Edit → Content* → zusätzlich **Snippets** auswählen → OK.

Per Shell: erst nachsehen, was schon erlaubt ist, dann **alle bisherigen Einträge plus `snippets`** setzen (sonst gehen z. B. `import` oder `images` verloren):

```bash
grep -A3 '^dir: local' /etc/pve/storage.cfg          # z. B. "content iso,vztmpl,backup,import"
pvesm set local --content iso,vztmpl,backup,import,snippets
pvesm list local --content snippets                  # zeigt danach local:snippets/syschecker-firstboot.yaml
```

## Template erstellen

Auf dem Proxmox-Host (Skript liegt unter `tools/`):

```bash
./proxmox-create-template.sh --server https://syschecker.example.lan --token <TOKEN> \
    --profile ubuntu-24.04 --vmid 9000 --storage local-lvm --bridge vmbr0
```

Das Skript

1. lädt das Ubuntu-Cloud-Image (Standard: 24.04 „noble“, eigenes Image mit `--image`),
2. holt die cloud-init-user-data des Profils vom Server nach `local:snippets/syschecker-<profil>.yaml`,
3. legt die VM an (virtio, qemu-guest-agent, normale Grafik, DHCP), hängt die Snippets per `cicustom` ein und macht daraus ein Template.

**Keine serielle Konsole:** Viele Anleitungen für Cloud-Images setzen `--serial0 socket --vga serial0`. Dann schreiben Kernel und Cloud-Init beim ersten Start auf die serielle Schnittstelle, und der Start wartet, bis jemand die Konsole in Proxmox öffnet – die VM meldet sich scheinbar nie. syschecker entfernt die serielle Konsole deshalb beim Anlegen jeder Linux-VM aus dem Klon (normale Grafik, Hinweis im Bauplan-Protokoll); die erzeugten Template-Befehle legen sie gar nicht erst an. Das Firstboot-Skript läuft zudem als eigene systemd-Einheit ohne Konsolenausgabe.

## CPU-Typ

syschecker legt neue VMs mit dem CPU-Typ aus dem Bauplan an (Standard `x86-64-v2-AES`):

| Typ | AES (SSH/TLS schnell) | Live-Migration zwischen Nodes | Wann |
|---|---|---|---|
| `x86-64-v2-AES` | ja | ja (alle CPUs ab ~2010) | Standard, Cluster mit gemischter Hardware |
| `host` | ja | nur auf Nodes mit gleicher CPU | Einzel-Node oder identische Hardware, maximale Leistung |
| `kvm64` (alter Standard) | **nein** | ja | nicht empfohlen – Verschlüsselung läuft in Software |

Bestehende VMs ändert syschecker nicht. Umstellen in Proxmox: VM → **Hardware → Prozessoren → Typ**, danach die VM komplett neu starten (Herunterfahren + Start, ein Neustart im Gast reicht nicht). Die VM-Seite in syschecker zeigt den Typ und warnt bei `kvm64`/`qemu64`.

## VMs erzeugen

```bash
qm clone 9000 123 --name web01 --full
qm set 123 --memory 4096 --cores 4          # optional
qm start 123
```

Der VM-Name wird zum Hostnamen. Beim ersten Boot passiert Folgendes: Pakete aktualisieren, Pakete aus dem Profil installieren, Benutzer und SSH-Keys anlegen, Agent installieren. Kurz danach erscheint die VM in syschecker.

Feste IP statt DHCP: `qm set 123 --ipconfig0 ip=10.0.0.50/24,gw=10.0.0.1`. Netzwerk und Hostname kommen weiterhin von Proxmox. Mit `cicustom user=` wird nur die user-data ersetzt.

## Profil geändert?

Das Snippet ist eine Kopie. Nach Änderungen am Profil:

```bash
./proxmox-create-template.sh --server … --token … --profile ubuntu-24.04 --update-snippet
```

Bereits laufende VMs betrifft das nicht. Für die gilt die Abweichungsprüfung gegen das Profil.

## Andere Distributionen

Die cloud-init-user-data ist distributionsneutral (Benutzergruppe `sudo` bzw. `wheel` je nach `os_id` im Profil). Mit `--image` lässt sich z. B. ein Debian-, Rocky- oder Alma-Cloud-Image verwenden.
