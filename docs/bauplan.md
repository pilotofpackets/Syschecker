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

Wo es landet: im ISO-Befehl (USB), in der iPXE-Antwort für die MAC des Bauplans (die DHCP-Bootadresse bleibt global), bei Proxmox als SMBIOS-Seriennummer der VM. **Neu installieren** auf der Bauplan-Seite erzeugt ein neues Token (bei PXE wird die Maschine zur Neuinstallation vorgemerkt, bei Proxmox eine neue VM erstellt; die alte bleibt unangetastet).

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

Widersprüche werden **beim Speichern abgelehnt** (Formular und API), nichts wird stillschweigend aufgelöst: im Profil ein Paket, das zugleich gewollt und verboten ist, ein Benutzer, der vorgesehen und verboten ist, ein Dienst, der Pflicht und verboten ist – und im Bauplan ein im Profil verbotenes Paket oder ein verbotener Benutzer. Ändert man ein Profil so, dass es einem noch nicht verbundenen Bauplan widerspricht, wird auch das abgelehnt (mit Name des Bauplans).

### Reihenfolge nach der Registrierung

Bei einer Neuinstallation wird **alles aus Bauplan und Profil** umgesetzt, was sich umsetzen lässt. Die einmaligen Jobs laufen in dieser Reihenfolge: **Netzwerk/DNS** → **Zeit/NTP** → Pakete installieren → **verbotene Pakete entfernen** → Benutzer (und SSH-Passwort-Freigaben) → **Pflichtbenutzer anlegen / verbotene Benutzer löschen** → root-Konto → Zusatzkarten → **Grundschutz** → **Sprache/Tastatur** → **Dienste** → **Firewall** → **Updates** → **Neustart**:

- **Netzwerk und Zeit zuerst:** Paketquellen, TLS und Signaturen brauchen beides (eine falsche Uhr führt zu „Release file … is not valid yet“). Die Uhrzeit stellt schon das Installationsskript beim ersten Start um – noch bevor der Agent läuft. Die öffentlichen Standardserver der Distribution (`ntp.ubuntu.com`, Pools) werden dabei abgeschaltet, es gelten nur die Server aus Profil und Bauplan.

- **Pakete:** Pflichtpakete, Zusatzpakete, Bauplan-Pakete und bei Proxmox-VMs die „VM-Pakete“ des Profils. Verbotene Pakete werden danach entfernt, sofern sie installiert sind. Steht ein Paket zugleich als gewollt und als verboten drin, gewinnt „gewollt“, mit Hinweis im Protokoll.
- **Benutzer:** Hauptbenutzer und weitere Benutzer mit Zugangsdaten. „Pflichtbenutzer“ ohne eigene Zugangsdaten werden als **gesperrtes Konto** angelegt (z. B. Dienstkonto), gibt es sie schon, passiert nichts. „Verbotene Benutzer“ werden gelöscht, außer sie sind in Profil/Bauplan als Benutzer vorgesehen (dann Hinweis im Protokoll). Bekommt ein Benutzer Admin-Rechte, steht aber nicht unter „Erlaubte Admins“, steht ein Hinweis im Protokoll.
- **Sprache/Tastatur** (`locale_set`, nur Proxmox-VMs): Cloud-Images sind englisch mit US-Tastatur – wichtig für die Anmeldung an der Proxmox-Konsole. Bei PXE/USB setzt das schon der Installer.
- **Dienste** (`service_set`): Pflichtdienste werden eingeschaltet und gestartet (socket-aktivierte wie `ssh` über ihren Socket), verbotene abgeschaltet und gestoppt. Der syschecker-Agent wird nie abgeschaltet.
- **Pflicht-Container** werden nur geprüft: syschecker kennt dafür weder Image noch Einstellungen. Ausrollen z. B. per Git-Projekt mit `docker compose`.
- **OS-Version und Kernel** kommen aus dem Template bzw. Image und werden nur geprüft.

- **Grundschutz** (`linux_harden`): Cloud-Images bringen ein Standardkonto mit (`ubuntu`, `debian`, `rocky`, `almalinux`, `cloud-user` …) und geben ihm in `/etc/sudoers.d/90-cloud-init-users` „sudo ohne Passwort für alles“. Bei Proxmox-VMs wird dieses Konto gelöscht (nie ein Benutzer aus Profil/Bauplan, nie der letzte Admin) und die Regel entfernt – aber nur für Benutzer, die danach weiter Admin sind (syschecker-Regel oder Passwort + sudo-Gruppe). Außerdem `X11Forwarding no` im SSH-Server (ein Server braucht keine grafische Weiterleitung; gilt für alle Baupläne).
- **Firewall** (`firewall_enable`), wenn das Profil „Firewall verlangt“: ufw bzw. firewalld wird bei Bedarf installiert und eingeschaltet. Offen bleiben **nur** die SSH-Ports und die Ports aus „Erlaubte Ports“ des Profils – ein Dienst wie nginx auf Port 80 ist danach von außen nicht erreichbar, solange `80/tcp` dort nicht steht.
- **Updates und Neustart**: Paketquellen aktualisieren und Updates installieren – alle oder nur Sicherheitsupdates, je nach „Updates beim Installieren“ im Profil (Standard: nur Sicherheit). Danach startet die Maschine neu, **wenn** ein Neustart nötig ist (neuer Kernel), sonst nicht.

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
