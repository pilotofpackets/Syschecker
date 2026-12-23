# Neuer Host per Bauplan

Ein **Bauplan** beschreibt einen Host vollständig – zusätzlich zum Profil:

| Bereich | Inhalt |
|---|---|
| Grunddaten | Hostname, Profil (Basis), Installationsweg: Proxmox-VM, PXE, USB/ISO oder bestehende Maschine |
| Netzwerk | direkt oder **VLAN** (ID), Netzwerkkarte (optional), MTU, **IPv4** DHCP oder statisch (IP, Subnetzmaske als `255.255.255.0` oder `/24`, Gateway), **IPv6** automatisch (SLAAC) / DHCPv6 / statisch / **aus**, **DNS-Server**, Suchdomänen |
| Benutzer | Name, Passwort **oder nur SSH-Key**, Admin-Rechte (sudo), Gruppen, Shell – beliebig viele |
| Pakete | zusätzlich zu den Paketen des Profils |
| Proxmox | Node, Template, Kerne, RAM, Platte, Bridge, Storage |

Das Formular prüft alles vor dem Speichern: Gateway muss im Subnetz liegen, IP darf nicht Netz-/Broadcast-Adresse sein, bei statischer IP ist ein DNS-Server Pflicht, SSH-Keys müssen gültig sein, ein Benutzer braucht Passwort oder Key. `root` und Systemkonten können nicht verwaltet werden.

## Einmal-Token pro Bauplan

Jeder Bauplan bekommt ein eigenes Token (`pl_…`). Es

- öffnet nur die Installer-Daten **dieses** Bauplans,
- registriert genau **einen** Agent und verfällt dabei,
- funktioniert auch, wenn das globale Registrierungs-Token für Agents gesperrt ist (empfohlen).

Wo es landet: im ISO-Befehl (USB), in der iPXE-Antwort für die MAC des Bauplans (die DHCP-Bootadresse bleibt global), bei Proxmox als SMBIOS-Seriennummer der VM. **Neu installieren** auf der Bauplan-Seite (PXE/USB) erzeugt ein neues Token; bei PXE wird die Maschine zur Neuinstallation vorgemerkt. Proxmox-VMs setzt man **komplett neu auf** (siehe unten).

## Benutzer ohne Passwort

Passwortfeld leer lassen und mindestens einen SSH-Key eintragen. Das Konto wird **gesperrt** (`usermod -L`), Anmeldung nur per SSH-Key. Mit Admin-Rechten bekommt der Benutzer `sudo` **ohne Passwort** (`/etc/sudoers.d/90-syschecker-<name>`, vorher mit `visudo -c` geprüft). Mit Passwort verlangt sudo das Passwort.

Passwörter werden sofort als SHA-512-crypt gespeichert, nie im Klartext. Beim Bearbeiten bleibt ein gesetztes Passwort erhalten, wenn das Feld leer bleibt.

## Was wann passiert

| Weg | Während der Installation | Nach der ersten Meldung des Agents |
|---|---|---|
| **Proxmox-VM** | Netzwerk über Proxmox-Cloud-Init (`ipconfig0`, DNS), VLAN als Tag an der VM-NIC, erster Benutzer aus Bauplan **oder Profil** per `ciuser`/`sshkeys` (ersetzt das Standardkonto des Images) | Pakete und alle Benutzer einmalig per Agent; Grundschutz (s. u.); bei „IPv6 aus“ zusätzlich das Netzwerk |
| **PXE** | Hostname und Netzwerk im Installer (Autoinstall/Kickstart/Preseed), statische IP schon beim Booten (`ip=` bzw. `netcfg/…`), Pakete im Image | Benutzer per Agent; bei VLAN das Netzwerk (s. u.) |
| **USB/ISO** | wie PXE – ISO pro Host mit `--seed plan-<id>` | wie PXE |
| **bestehende Maschine** | – | **nichts automatisch** – nur Anzeige unter Host → Soll-Zustand |

Der Agent meldet sich, der Server erkennt den Bauplan an der **MAC-Adresse** (sonst am Hostnamen) und verbindet ihn mit dem Host. Die einmaligen Jobs stehen danach unter *Jobs* des Hosts.

### Profil und Bauplan: das Profil hat Vorrang

Was das Profil festlegt, gilt – der Bauplan **ergänzt** nur:

| Bereich | Profil | Bauplan |
|---|---|---|
| Benutzer | gesetzt (gesperrt angezeigt) | weitere Benutzer; ein Name aus dem Profil wird abgelehnt |
| Pakete | gesetzt (gesperrt), verbotene nicht wählbar | weitere Pakete; ein im Profil verbotenes wird abgelehnt |
| root | gilt immer | nur ohne Profil |
| NTP-Server | zuerst | weitere dahinter; verwendet werden **ausschließlich** diese |
| Zeitzone | gilt | – |
| DNS-Server, Suchdomänen | zuerst | weitere dahinter |
| Proxmox-Template | je Proxmox-Umgebung hinterlegt | **vorausgewählt**, ein anderes ist wählbar; ohne Angabe (auch per API) gilt das des Profils |

Widersprüche werden **beim Speichern abgelehnt** (Formular und API), nichts wird stillschweigend aufgelöst: im Profil ein Paket, das zugleich gewollt und verboten ist, ein Benutzer, der vorgesehen und verboten ist, ein Dienst, der Pflicht und verboten ist – und im Bauplan ein im Profil verbotenes Paket oder ein verbotener Benutzer. Ändert man ein Profil so, dass es einem noch nicht verbundenen Bauplan widerspricht, wird auch das abgelehnt (mit Name des Bauplans).

### Maschine komplett neu aufsetzen

Eine Proxmox-VM, die aus einem Bauplan entstanden ist, lässt sich jederzeit frisch nach diesem Bauplan bauen – gleicher Name, gleiche IP, gleiche Einstellungen:

1. Bauplan öffnen (*Bereitstellen → Baupläne* bzw. auf der VM- oder Host-Seite der Link zum Bauplan) → **Komplett neu aufsetzen …** (oben), oder auf der VM-Seite unter *Löschen* → **Komplett neu aufsetzen**.
2. Zum Bestätigen den Namen der Maschine eintippen; Haken **vorher Backup** (vzdump), wenn auf der VM noch etwas gebraucht wird.
3. syschecker sichert die VM (falls gewählt), löscht sie samt Festplatte und Snapshots, entfernt den Host aus syschecker, erstellt die VM neu und richtet sie **komplett** ein (Pakete, Benutzer, Grundschutz, alle Updates, Neustart – ohne Wartungsfenster). Die neue Maschine meldet sich als neuer Host an; *Verantwortlich* aus dem Bauplan wird wieder eingetragen.

Nur Admins dürfen eine laufende Maschine neu aufsetzen (alle Daten darauf gehen verloren); eine halb erstellte oder fehlgeschlagene VM darf auch ein Operator neu versuchen (*VM erstellen*). Wer vorher Einstellungen ändern will (Template, Größe, Pakete …), ändert erst den Bauplan unter *Bearbeiten* – sie gelten beim Neu-Aufsetzen. Per API: `POST /api/v1/plans/{id}/rebuild` mit `{"confirm_name": "lxws01", "backup": true}`.

### Verantwortlich: Team, Ansprechpartner, Standort, Notiz

Im Bauplan unter *Verantwortlich* lassen sich Team, Ansprechpartner, Standort und Notiz vorgeben. Sobald sich eine Maschine des Bauplans meldet, trägt syschecker die Werte beim Host ein – genau wie unter *Host → Verantwortlich*; bei einer Serie bei jeder Maschine. Ist der Host schon verbunden (bestehende Maschine oder späteres Bearbeiten), gilt eine Änderung sofort. Leere Felder lassen den Host, wie er ist; ohne Ansprechpartner gilt der des Teams (*Maschinen → Teams*). Was am Host von Hand geändert wurde, bleibt, bis der Bauplan es wieder setzt. Das Protokoll des Bauplans nennt, was übernommen wurde.

API: Feld `owner` beim Bauplan, z. B. `"owner": {"team": "Web", "contact": "Anna Muster", "location": "RZ1", "notes": "Shop"}` – Team als Name oder ID; ein unbekanntes Team wird abgelehnt.

### Netz aus dem IPAM

Mit angebundenem IPAM (NetBox oder Intranet-API, [ipam.md](ipam.md)) gibt es bei statischer IPv4 **„Netz aus dem
IPAM“**: Maske, Gateway und VLAN kommen von dort, **„Nächste freie IP“** schlägt eine Adresse vor, die im IPAM und in
syschecker frei ist (bei Serien auch das Ende des Bereichs). Mit **„beim Erstellen der VM im IPAM eintragen“** trägt
syschecker die Adresse beim Erstellen der Proxmox-VM mit Hostname, MAC und Bauplan ein. Steht sie dort schon unter
einem anderen Namen, bricht die Vorab-Prüfung ab und es entsteht keine VM. Bei statischer IPv6 gibt es dieselbe
Auswahl als **„IPv6-Netz aus dem IPAM“** mit **„Nächste freie IPv6“** ([ipam.md](ipam.md#ipv6)).

### Serien: mehrere gleiche Hosts (lxws01, lxws02 …)

Unter *Grunddaten → Benennung* „Serie – fortlaufend nummeriert“ wählen. Der Hostname setzt sich dann zusammen aus **Präfix + Name + Nummer**, z. B. `lx` + `ws` + `01` = `lxws01` (Linux-Webserver 01):

- **Präfix** – kommt aus dem Betriebssystem des Bauplans (Linux `lx`, Windows `win`), änderbar (auch leer). Das Betriebssystem selbst kommt aus Profil und Template.
- **Name** – frei, z. B. `ws`, `db`, `app`.
- **Stellen** – wie viele Ziffern die Nummer hat (2 = `01` … `99`).
- **Ab Nummer** – freiwillig: bei welcher Nummer die Serie beginnt, z. B. `11` für `lxws11`, `lxws12` … Leer = automatisch.
- **Anzahl** – wie viele Hosts jetzt entstehen (bis 50).

Die **Nummer** vergibt syschecker: die nächste nach der höchsten schon vergebenen der Serie – gezählt werden Baupläne, Hosts und VMs in Proxmox. Lücken werden nicht aufgefüllt, damit ein gelöschter Name nicht plötzlich eine andere Maschine bezeichnet. Mit *Ab Nummer* bestimmst du den Anfang selbst, auch unterhalb der höchsten; schon vergebene Nummern überspringt syschecker. Bei **fester IPv4** ist die IP-Adresse der Anfang des Bereichs, dazu kommt „bis (IP-Bereich)“; jeder Host bekommt die nächste freie Adresse daraus (frei = in keinem Bauplan und auf keinem Host gemeldet). Unter den Feldern steht live, welche Hosts mit welchen IPs entstehen. Reicht der Bereich nicht oder passt etwas anderes nicht, wird **keiner** angelegt und die Eingaben bleiben stehen.

Jeder Host der Serie bekommt einen eigenen, ganz normalen Bauplan (eigenes Einmal-Token, eigene VM). Proxmox-VMs entstehen parallel; syschecker hält dabei die VMIDs auseinander. Auf der Bauplan-Seite steht die Serie, und **„Weitere Hosts dieser Serie“** öffnet ein Panel: Anzahl wählen, Vorschau ansehen, erstellen – gleicher Bauplan, nächste Nummer(n), nächste freie IP(s). Serien gibt es für Proxmox-VMs und USB/ISO; bei PXE braucht jede Maschine ihre eigene MAC-Adresse.

**Bearbeiten:** Auch ein bestehender Bauplan zeigt *Benennung* – Präfix, Name, Stellen und **Nummer** (leer = bisherige bzw. nächste freie) sowie den **IP-Bereich der Serie** für weitere Hosts; die IP dieses Hosts steht wie gewohnt unter *Netzwerk*. *Einzelner Host* nimmt den Bauplan aus der Serie. Ein Bauplan, dessen Maschine sich schon gemeldet hat, bleibt beim Bearbeiten ein Bauplan mit Installationsweg und Proxmox-Angaben (bis Version 0.12 stellte „Bearbeiten“ ihn auf „bestehende Maschine“ um – solche Baupläne repariert syschecker beim Start selbst, Hinweis im Protokoll).

Per API: `POST /api/v1/plans` mit `series` statt `hostname`; die Antwort enthält zusätzlich `plans` (je Host `plan_id`, `hostname`, `ip`, `status`, `enroll_token`):

```bash
curl -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"method": "proxmox", "profile": "ubuntu-26.04", "proxmox": {"node": "pve1"},
       "series": {"prefix": "lx", "name": "ws", "digits": 2, "count": 3, "start": 11, "ip_end": "10.0.10.49"},
       "network": {"ipv4": {"mode": "static", "address": "10.0.10.20/24", "gateway": "10.0.10.1"}}}' \
  https://syschecker.lan/api/v1/plans
```

Vorschau ohne anzulegen: `GET /api/v1/plans/series/preview?prefix=lx&name=ws&count=3&ip_start=10.0.10.20&ip_end=10.0.10.49`. Weitere Hosts einer Serie: `POST /api/v1/plans/{id}/more` mit `{"count": 2}`.

### Profil an ein Template binden

Unter *Profile → Profil → Proxmox-Template* wird je Proxmox-Umgebung das Template hinterlegt, aus dem neue VMs mit diesem Profil entstehen – etwa das Cloud-Image „ubuntu-2604“ für das Profil *ubuntu-26.04*. Zur Auswahl stehen die Templates aus dem letzten VM-Abgleich; die zur Distribution und Version des Profils passenden stehen oben („passt zum Profil“). Ist ein hinterlegtes Template in Proxmox nicht mehr vorhanden, steht ein Hinweis dabei.

Im Bauplan ist das Template dann **vorausgewählt** – beim Wechsel von Profil oder Umgebung ebenso. Unter der Auswahl steht „Vorausgewählt aus dem Profil …“; wählt man ein anderes, steht dort „Abweichend vom Profil“ mit einem Link zurück zum Profil-Template. Ein Bauplan per API ohne `proxmox.template` nimmt das Template des Profils für die gewählte (sonst die erste) Umgebung. Hat das Profil keins hinterlegt, muss der Bauplan eins angeben. Wird eine Proxmox-Umgebung gelöscht, verschwindet auch ihre Template-Bindung aus den Profilen.

Per API steht die Bindung im Profil unter `install.pve_templates` (Umgebungs-ID → VMID):

```bash
curl -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"os_id": "ubuntu", "os_version": "26.04", "install": {"pve_templates": {"1": 9000}}}' \
  https://syschecker.lan/api/v1/profiles/ubuntu-26.04
```

Eine unbekannte Umgebungs-ID oder eine ungültige VMID lehnt der Server ab. Achtung: `PUT` ersetzt das ganze Profil – zum Ändern erst `GET`, dann den Wert setzen und alles zurückschicken.

### Reihenfolge nach der Registrierung

Bei einer Neuinstallation wird **alles aus Bauplan und Profil** umgesetzt, was sich umsetzen lässt. Die einmaligen Jobs laufen in dieser Reihenfolge: **Netzwerk/DNS** → **Zeit/NTP** → Pakete installieren → **verbotene Pakete entfernen** → Benutzer (und SSH-Passwort-Freigaben) → **Pflichtbenutzer anlegen / verbotene Benutzer löschen** → root-Konto → Zusatzkarten → **Grundschutz** → **Sprache/Tastatur** → **Dienste** → **Firewall** → **Updates** → **Neustart**:

- **Netzwerk und Zeit zuerst:** Paketquellen, TLS und Signaturen brauchen beides (eine falsche Uhr führt zu „Release file … is not valid yet“). Die Uhrzeit stellt schon das Installationsskript beim ersten Start um – noch bevor der Agent läuft. Die öffentlichen Standardserver der Distribution (`ntp.ubuntu.com`, Pools) werden dabei abgeschaltet, es gelten nur die Server aus Profil und Bauplan.

- **Pakete:** Pflichtpakete, Zusatzpakete, Bauplan-Pakete und bei Proxmox-VMs die „VM-Pakete“ des Profils. Verbotene Pakete werden danach entfernt, sofern sie installiert sind. Steht ein Paket zugleich als gewollt und als verboten drin, gewinnt „gewollt“, mit Hinweis im Protokoll.
- **Benutzer:** Hauptbenutzer und weitere Benutzer mit Zugangsdaten. „Pflichtbenutzer“ ohne eigene Zugangsdaten werden als **gesperrtes Konto** angelegt (z. B. Dienstkonto), gibt es sie schon, passiert nichts. „Verbotene Benutzer“ werden gelöscht, außer sie sind in Profil/Bauplan als Benutzer vorgesehen (dann Hinweis im Protokoll). Bekommt ein Benutzer Admin-Rechte, steht aber nicht unter „Erlaubte Admins“, steht ein Hinweis im Protokoll.
- **Sprache/Tastatur** (`locale_set`, nur Proxmox-VMs): Cloud-Images sind englisch mit US-Tastatur – wichtig für die Anmeldung an der Proxmox-Konsole. Bei PXE/USB setzt das schon der Installer. Auf Debian/Ubuntu schreibt der Agent die Belegung nach `/etc/default/keyboard`; fehlt `console-setup` (oft in Cloud-Images – dann lehnt `localectl` mit „Access denied“ ab), installiert er es nach und wendet die Belegung sofort an (ab Linux-Agent 0.11.15).
- **Dienste** (`service_set`): Pflichtdienste werden eingeschaltet und gestartet (socket-aktivierte wie `ssh` über ihren Socket), verbotene abgeschaltet und gestoppt. Der syschecker-Agent wird nie abgeschaltet.
- **Pflicht-Container** werden nur geprüft: syschecker kennt dafür weder Image noch Einstellungen. Ausrollen z. B. per Git-Projekt mit `docker compose`.
- **OS-Version und Kernel** kommen aus dem Template bzw. Image und werden nur geprüft.

- **Grundschutz** (`linux_harden`): Cloud-Images bringen ein Standardkonto mit (`ubuntu`, `debian`, `rocky`, `almalinux`, `cloud-user` …) und geben ihm in `/etc/sudoers.d/90-cloud-init-users` „sudo ohne Passwort für alles“. Bei Proxmox-VMs wird dieses Konto gelöscht (nie ein Benutzer aus Profil/Bauplan, nie der letzte Admin) und die Regel entfernt – aber nur für Benutzer, die danach weiter Admin sind (syschecker-Regel oder Passwort + sudo-Gruppe). Außerdem `X11Forwarding no` im SSH-Server (ein Server braucht keine grafische Weiterleitung; gilt für alle Baupläne).
- **Firewall** (`firewall_enable`), wenn das Profil „Firewall verlangt“: ufw bzw. firewalld wird bei Bedarf installiert und eingeschaltet. Offen bleiben **nur** die SSH-Ports und die Ports aus „Erlaubte Ports“ des Profils – ein Dienst wie nginx auf Port 80 ist danach von außen nicht erreichbar, solange `80/tcp` dort nicht steht.
- **Updates und Neustart**: Eine neue Maschine wird **komplett fertig gebaut**: Paketquellen aktualisieren, **alle** Updates installieren (vollständiges Upgrade, auch zurückgehaltene mit neuen Abhängigkeiten) und zum Schluss **immer neu starten** – so laufen neuer Kernel, Hostname, Sprache/Tastatur und Dienste sauber an. „Updates beim Installieren“ im Profil gilt nur noch für den Installer (PXE/USB).
- **Firmware-Abgleich auf VMs aus:** `fwupd-refresh` lädt täglich die Firmware-Liste (LVFS) – eine VM hat keine Firmware zum Aktualisieren, der Abruf scheitert dort oft und hinterlässt eine fehlgeschlagene Unit. Der Grundschutz schaltet den Timer bei neuen Proxmox-VMs ab (ab Linux-Agent 0.11.17). Auf bestehenden VMs schaltet der Server den Timer automatisch ab, sobald ein Agent ab 0.11.17 die fehlgeschlagene Unit meldet (einmalig, Job „automatisch“, ohne Wartungsfenster). Ein fehlgeschlagenes `fwupd-refresh` auf einer VM gilt als ohne Bedeutung: Es wird weder gemeldet noch auf der Host-Seite oder in der API (`facts.failed_units`, also auch nicht in der App) angezeigt. Echte Hardware bleibt unberührt.
- **Alte Kernel aufräumen:** Nach dem Neustart – wenn der neue Kernel läuft – entfernt der Agent die Pakete aller älteren Kernel und nicht mehr benötigte Pakete (`apt autoremove` allein behielte den Vorgänger). syschecker liefert diesen Job erst aus, wenn die Maschine nachweislich neu gestartet ist; läuft noch nicht der neueste Kernel, wird nichts entfernt. Braucht die Maschine danach noch einmal einen Neustart (z. B. weil beim Aufräumen etwas nachgezogen wurde), startet sie zum Schluss **bei Bedarf** erneut – sonst nicht. Für bestehende Maschinen gibt es dafür die Massenaktion **Alte Kernel entfernen** (Jobs → Massenaktion → Weitere Aktionen).
- **Einrichtungsphase:** Solange die Einrichtungs-Jobs laufen und noch 10 Minuten danach (Neustart, erste Meldung), zeigt syschecker bei der neuen Maschine keine Auffälligkeiten wie „Firewall inaktiv“, „Neustart erforderlich“ oder fehlende Pakete und verschickt dazu keine Meldungen – das sind erwartete Zwischenstände. Die Host-Seite zeigt stattdessen „Wird eingerichtet“. Fehlgeschlagene Jobs werden weiter gemeldet. Hängt die Einrichtung länger als 6 Stunden, gelten wieder alle Prüfungen.
- **Kein Wartungsfenster:** Alle Einrichtungs-Jobs einer neuen Maschine laufen **sofort** – auf ihr läuft noch nichts, was gestört werden könnte. Update-Sperren des Hosts gelten weiter. Einrichtungs-Jobs, die mit älteren Versionen angelegt wurden und noch auf ein Wartungsfenster warten, gibt syschecker beim Start frei. Andere wartende Jobs lassen sich in der Job-Liste mit **▶ jetzt** sofort ausführen.

### VLAN bei PXE und USB

PXE funktioniert nicht über getaggte VLANs. Die Maschine installiert deshalb im **ungetaggten Installationsnetz per DHCP**. Danach stellt der Agent das Netzwerk auf das VLAN um.

### Netzwerk ändern ohne Aussperren

`network_apply` (Bauplan-Installation oder Knopf „Netzwerk anwenden“):

1. Der Agent sichert die bisherige Konfiguration und schreibt die neue (netplan, NetworkManager oder ifupdown – je nachdem, was das System nutzt).
2. Er wendet sie an und versucht, den Server zu erreichen.
3. Klappt das nicht innerhalb von **90 Sekunden**, wird die alte Konfiguration wiederhergestellt. Das funktioniert auch, wenn der Agent dabei neu startet.

Bei netplan (Ubuntu) ersetzt die Datei `/etc/netplan/60-syschecker.yaml` die bisherigen Dateien (z. B. `50-cloud-init.yaml`, umbenannt in `*.syschecker-disabled`). Die Karte wird darin per **MAC-Adresse** gebunden und ihr Name festgeschrieben. Cloud-Images benennen sie sonst nur über die cloud-init-Datei um (`ens18` → `eth0`), und nach dem nächsten Neustart hätte sie keine IP. Weitere Karten aus den bisherigen Dateien werden übernommen. `/etc/cloud/cloud.cfg.d/99-syschecker-network.cfg` verhindert, dass cloud-init das Netz neu schreibt. Ältere Agents (vor 0.11.7) aktualisiert syschecker vor einer Netzwerkänderung zuerst.

Wichtig: Der Server muss über die neue Adresse/das VLAN erreichbar sein (Routing, Firewall). Sonst bleibt der Host auf der alten Konfiguration, und der Job zeigt den Fehler.

## Soll-Zustand bestehender Hosts

Host → Tab **Soll-Zustand**. Soll ist Profil + Bauplan (gleiche Benutzernamen: Bauplan gewinnt). Angezeigt werden:

- **Netzwerk**: IPv4-Adresse, Gateway, VLAN, IPv6 (an/aus/statisch), DNS – jeweils mit Ist-Wert
- **Benutzer**: fehlt, keine Admin-Rechte, Passwort fehlt bzw. sollte nicht gesetzt sein, fehlende SSH-Keys
- **Pakete**: fehlende

Je Bereich gibt es einen Knopf (ab Rolle Operator). **Ohne Knopfdruck ändert syschecker nichts.** Ein Bauplan für einen bestehenden Host wird über „Netzwerk/Benutzer/Pakete festlegen“ angelegt.

Weitere Benutzer für **alle** Hosts eines Profils legst du im Profil unter „Weitere Benutzer“ an.

## USB-Stick für genau einen Host

Die Bauplan-Seite zeigt den Befehl:

```bash
./tools/build-autoinstall-iso.sh --iso ubuntu-24.04.3-live-server-amd64.iso \
    --server https://syschecker.lan --token <TOKEN> --profile ubuntu-24.04 --seed plan-7 --out web01.iso
```

`--seed plan-<id>` übernimmt Hostname, Netzwerk und Pakete. Bei statischer IP setzt das Skript die passenden Kernel-Parameter, damit der Installer den Server schon vor der Installation erreicht.

## API

Baupläne werden in der Weboberfläche gepflegt. Die Jobs gibt es auch per API:

```bash
curl -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"type": "user_ensure", "params": {"name": "ops", "ssh_keys": ["ssh-ed25519 AAAA… ops@pc"], "sudo": true}}' \
  https://syschecker.lan/api/v1/hosts/<host-id>/jobs

curl -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"type": "network_apply", "params": {"network": {"vlan": 20,
       "ipv4": {"mode": "static", "address": "10.0.20.5/24", "gateway": "10.0.20.1"},
       "ipv6": {"mode": "off"}, "dns": ["10.0.20.53"]}}}' \
  https://syschecker.lan/api/v1/hosts/<host-id>/jobs
```
