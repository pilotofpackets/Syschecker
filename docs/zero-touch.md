# Zero-Touch: welcher Weg wofür?

Unterstützt: **Ubuntu** (Autoinstall), **Debian** (Preseed), **Rocky / AlmaLinux / RHEL / Fedora** (Kickstart).
Die Distribution wählst du im Profil. Der passende Installer ergibt sich daraus automatisch.

Alle drei Wege enden gleich: Die Maschine ist installiert, hat ihren Hostnamen, die Benutzer und SSH-Keys aus dem Profil, und der Agent hat sich beim Server gemeldet. Sie unterscheiden sich darin, **wie das Betriebssystem auf die Platte kommt**.

## Vergleich

| | cloud-init (Proxmox) | USB-Stick / ISO | PXE |
|---|---|---|---|
| **Geeignet für** | VMs | einzelne physische Rechner | viele physische Rechner |
| **Installer läuft?** | nein, fertiges Cloud-Image | ja (Subiquity) | ja (Subiquity) |
| **Dauer** | ca. 1 min | 10–20 min | 10–20 min |
| **Infrastruktur** | Proxmox-Template, Snippet-Storage | nur der Stick | DHCP-Anpassung, TFTP, ISO auf dem Server |
| **Hostname** | VM-Name in Proxmox | aus der MAC-Zuordnung oder `präfix-<MAC>` | aus der MAC-Zuordnung oder `präfix-<MAC>` |
| **Anfassen nötig** | nein | Stick einstecken, danach abziehen | nein (nur einschalten) |
| **Partitionierung** | Disk des Images (vergrößert) | frei wählbar (LVM/direkt/ZFS) | frei wählbar |

### cloud-init (Proxmox und andere Hypervisoren)

Ein **Cloud-Image** ist ein bereits installiertes, minimales Ubuntu, wie es auch bei AWS oder Hetzner zum Einsatz kommt. Proxmox klont das Image als VM und reicht beim ersten Boot über ein virtuelles CD-Laufwerk die *user-data* durch, und cloud-init richtet damit alles ein. Es gibt keinen Installer, keine Partitionierung und kein Warten auf den ISO-Download.

**Empfehlung für alle VMs.** Ein Template pro Profil reicht, danach `qm clone`. → [proxmox.md](proxmox.md)

### USB-Stick / ISO (Ubuntu Autoinstall)

Das Original-Ubuntu-Server-ISO bekommt einen zusätzlichen GRUB-Eintrag. Der startet den normalen Installer im *Autoinstall*-Modus, und der Installer holt sich seine Antworten vom syschecker-Server. Ein ISO pro Profil passt für beliebig viele Maschinen.

Nach der Installation **schaltet sich die Maschine aus**. So startet der noch steckende Stick die Installation nicht ein zweites Mal. Stick abziehen und einschalten.

Das ISO funktioniert auch für VMs (als CD einlegen), wenn du kein Cloud-Image verwenden willst.

### PXE / Netzwerkboot

Die Maschine bootet über das Netzwerk und holt sich iPXE, iPXE fragt dann den syschecker-Server. Der Server entscheidet anhand der MAC-Adresse:

- **MAC ist bekannt und noch nicht installiert** (oder für Neuinstallation vorgemerkt): Die Installation startet mit dem zugeordneten Profil und Hostnamen.
- **MAC ist bekannt und schon installiert**: Die Maschine bootet von der lokalen Platte. So entsteht keine Endlosschleife, auch wenn im BIOS „Netzwerk zuerst“ eingestellt ist.
- **MAC ist unbekannt**: Ein Menü erscheint und bootet nach 15 s von der lokalen Platte. Wahlweise (Einstellung in der UI) startet die Installation sofort mit dem Standard-Profil.

**Empfehlung für Bare-Metal in größerer Zahl** oder wenn du Server per IPMI/iDRAC remote neu aufsetzen willst. → [pxe.md](pxe.md)

## Was im Installer passiert (ISO und PXE)

1. Der Installer lädt seine Konfiguration vom Server:
   - Ubuntu (Subiquity): `/provision/<token>/nocloud/<profil>/<mac>/user-data`
   - Debian (debian-installer): `/provision/<token>/preseed/<profil>/<mac>`
   - Rocky/Alma/Fedora (Anaconda): `/provision/<token>/kickstart/<profil>/<mac>`
2. Partitionieren, Basis installieren, Benutzer und SSH-Keys anlegen, Pakete aus dem Profil installieren
3. *late-commands*: `late.sh` vom Server holen. Das Skript
   - ermittelt die MAC und erfragt den Hostnamen beim Server,
   - installiert den Agent nach `/target` und aktiviert den Dienst,
   - meldet dem Server „installiert“ (PXE-Schleifenschutz)
4. Neustart bzw. Ausschalten. Beim ersten Boot registriert sich der Agent.

Die erzeugte Konfiguration lässt sich in der UI unter *Bereitstellen → Profile* → Profil → „Installer-Vorschau“ ansehen.

## Hinweise je Distribution

- **Debian**: Der debian-installer lädt die Preseed-Datei erst nach der Netzwerkkonfiguration per DHCP. Er kann keine SSH-Keys setzen, das übernimmt `late.sh`. Mit mehreren Festplatten im Profil `Ziel-Festplatte` setzen (z. B. `/dev/sda`), sonst fragt der Installer nach. HTTPS für die Provisionierung kann der Installer nur eingeschränkt, nutze im LAN daher HTTP.
- **Rocky/Alma/RHEL/Fedora**: Die Installationsquelle ist standardmäßig der offizielle Mirror (Profilfeld `Mirror` für einen lokalen Spiegel). ISOs für USB baut `tools/build-autoinstall-iso.sh` mit dem offiziellen `mkksiso` (Paket `lorax`). SELinux bleibt aktiv, die Dateikontexte des Agents werden gesetzt.
- **Rocky 10** setzt eine x86-64-v3-CPU voraus (ab ca. Intel Haswell / AMD Zen). Ältere Hardware braucht Rocky 9.

## Passwort oder SSH-Key?

Ohne Passwort im Profil wird das Konto gesperrt, und der Login klappt nur per SSH-Key. `sudo` funktioniert dann ohne Passwort. Das ist die empfohlene Variante. Hinterlegst du ein Passwort, speichert der Server es als SHA-512-crypt-Hash. Der Hash ist über die Provisionierungs-URLs für jeden mit Registrierungs-Token lesbar.
