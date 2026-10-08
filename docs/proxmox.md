# Proxmox: VMs per cloud-init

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
