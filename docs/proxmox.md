# Proxmox: VMs per cloud-init

Zwei Wege:

1. **Direkt aus syschecker (empfohlen):** „Neuer Host → Proxmox-VM“. syschecker klont das Template über die Proxmox-API, setzt CPU/RAM/Platte, Netzwerk (VLAN-Tag, IP, Gateway, DNS) und Benutzer und startet die VM.
2. **Manuell** mit `qm clone` (weiter unten) – ohne API-Zugang.

## Direkt aus syschecker

### 1. API-Token anlegen

In Proxmox unter *Datacenter → Permissions → API Tokens → Add*:

- Benutzer z. B. `root@pam`, Token-ID `syschecker`
- **Privilege Separation** an (empfohlen) und dem Token unter *Permissions → Add → API Token Permission* auf Pfad `/` die Rollen `PVEVMAdmin` und `PVEDatastoreUser` geben – oder Privilege Separation aus (Token hat dann alle Rechte des Benutzers)
- Das Secret wird nur einmal angezeigt

Benötigt werden: VM.Allocate, VM.Clone, VM.Config.*, VM.PowerMgmt, VM.Audit, Datastore.AllocateSpace, Datastore.Audit, Sys.Audit (Node-/Netzwerkliste), bei SDN zusätzlich SDN.Use.

### 2. In syschecker hinterlegen

Menü **Proxmox** (nur Admins). Mehrere **Umgebungen** sind möglich (z. B. „Standort A“, „Standort B“ oder getrennte Cluster) – jede mit eigenem Token, Fingerprint und Standard-Node/-Bridge/-Storage. Im Bauplan wird die Umgebung ausgewählt; Nodes, Templates, Bridges und Storages laden dann aus genau dieser Umgebung. Pro Umgebung: URL (`https://pve.lan:8006`), Token-ID (`root@pam!syschecker`), Secret. Proxmox nutzt meist ein selbst signiertes Zertifikat, deshalb wird der **SHA-256-Fingerprint gepinnt**: „Fingerprint übernehmen“ liest ihn vom Server – vergleiche ihn mit *Node → System → Certificates*. Alternativ eine CA hinterlegen. „Speichern & testen“ zeigt Version, Nodes, Templates, Bridges und Storages.

Das Secret wird nie wieder angezeigt; leer lassen = unverändert.

### 3. Firstboot-Snippet ablegen (einmalig pro Node)

Proxmox erlaubt das Hochladen von Snippets nicht per API. Die Proxmox-Seite in syschecker zeigt den fertigen Befehl. Das Snippet ist für alle VMs gleich: Es installiert beim ersten Start `curl` und `qemu-guest-agent` und lädt den Agent. Das Snippet enthält **kein Geheimnis**: syschecker setzt das Einmal-Token des Bauplans als SMBIOS-Seriennummer der VM (`smbios1`, in der VM nur für root unter `/sys/class/dmi/id/product_serial` lesbar). Das Token gilt nur für diesen Bauplan und verfällt bei der Registrierung. Eine Rotation des globalen Registrierungs-Tokens betrifft das Snippet nicht.

### 4. Template

Ein Cloud-Image als Template mit Cloud-Init-Laufwerk (Befehle auf der Proxmox-Seite in syschecker oder unten unter „Template erstellen“).

### 5. Neuer Host → Proxmox-VM

Node, Template, Kerne, RAM, Platte, Bridge, Storage wählen; Netzwerk und Benutzer wie bei jedem Bauplan. Ablauf:

`nextid` → Klon (voll) → Konfiguration (`net0` mit MAC/Bridge/VLAN-Tag, `ipconfig0`, `nameserver`, `searchdomain`, `ciuser`/`sshkeys`/`cipassword` für den ersten Benutzer, `cicustom vendor=…`) → Platte vergrößern → Start. Der Fortschritt steht im Protokoll des Bauplans. Meldet sich der Agent, wird der Host verbunden; weitere Benutzer und Pakete legt der Agent danach einmalig an.

**VLAN:** wird als Tag an der virtuellen Netzwerkkarte gesetzt – die VM selbst sieht ein ungetaggtes Netz.

### 6. VMs im Blick und steuern

Menü **VMs**: alle VMs und Container aller Umgebungen – Status, CPU, RAM, Festplatte, Node, Laufzeit (jede Minute direkt von Proxmox, auch wenn der Agent nicht erreichbar ist), vorhandene Snapshots und Backups (vzdump/PBS; die Liste wird alle 30 Minuten gelesen – angelegt werden sie weiter von Proxmox bzw. PBS, nicht von syschecker). Über die MAC-Adresse wird jede VM ihrem Host zugeordnet; auf der Host-Seite erscheint dann der Kasten „Proxmox-VM“.

Aktionen: starten, herunterfahren, neu starten, hart ausschalten (Operator); löschen und – bei VMs mit Bauplan – komplett neu aufsetzen (Admin, Name der VM muss eingetippt werden). Templates werden nie gesteuert oder gelöscht.

Zusätzlich nötige Rechte für das Token: `VM.Audit` (Status), `VM.Snapshot.Rollback` ist **nicht** nötig; für Backups `Datastore.Audit` auf den Backup-Storages; zum Löschen `VM.Allocate`.

---

## Manuell (ohne API)

## Einmalig: Snippets erlauben

Die user-data liegt als „Snippet“ auf einem Storage, der Snippets erlaubt:

```bash
pvesm set local --content iso,vztmpl,backup,snippets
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
3. legt die VM an (virtio, qemu-guest-agent, serielle Konsole, DHCP), hängt die Snippets per `cicustom` ein und macht daraus ein Template.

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
