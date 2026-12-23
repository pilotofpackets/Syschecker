"""Cloud-Image-Templates für Proxmox: Katalog offizieller Abbilder und die Befehle zum Anlegen.

Die Befehle werden für die gewählte Umgebung erzeugt: Node, Storage und Bridge aus Proxmox, die VMID wird gegen die im
Cluster belegten IDs geprüft (Templates üblicherweise ab 9000)."""

from __future__ import annotations

import re
import shlex

# Schlüssel -> (Anzeige, Download-URL, Name des Templates). Ubuntu „current“ zeigt immer auf den neuesten Punktstand
# der Version (z. B. 26.04.1), Debian/Rocky/Alma „latest“ ebenso.
IMAGES: dict[str, tuple[str, str, str]] = {
    "ubuntu-26.04": ("Ubuntu 26.04 LTS (Resolute Raccoon)",
                     "https://cloud-images.ubuntu.com/resolute/current/resolute-server-cloudimg-amd64.img",
                     "ubuntu-2604-cloud"),
    "ubuntu-24.04": ("Ubuntu 24.04 LTS (Noble Numbat)",
                     "https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img",
                     "ubuntu-2404-cloud"),
    "ubuntu-22.04": ("Ubuntu 22.04 LTS (Jammy Jellyfish)",
                     "https://cloud-images.ubuntu.com/jammy/current/jammy-server-cloudimg-amd64.img",
                     "ubuntu-2204-cloud"),
    "debian-13": ("Debian 13 (Trixie)",
                  "https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-amd64.qcow2",
                  "debian-13-cloud"),
    "debian-12": ("Debian 12 (Bookworm)",
                  "https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-genericcloud-amd64.qcow2",
                  "debian-12-cloud"),
    "rocky-10": ("Rocky Linux 10",
                 "https://dl.rockylinux.org/pub/rocky/10/images/x86_64/Rocky-10-GenericCloud-Base.latest.x86_64.qcow2",
                 "rocky-10-cloud"),
    "rocky-9": ("Rocky Linux 9",
                "https://dl.rockylinux.org/pub/rocky/9/images/x86_64/Rocky-9-GenericCloud-Base.latest.x86_64.qcow2",
                "rocky-9-cloud"),
    "alma-10": ("AlmaLinux 10",
                "https://repo.almalinux.org/almalinux/10/cloud/x86_64/images/AlmaLinux-10-GenericCloud-latest.x86_64.qcow2",
                "alma-10-cloud"),
    "alma-9": ("AlmaLinux 9",
               "https://repo.almalinux.org/almalinux/9/cloud/x86_64/images/AlmaLinux-9-GenericCloud-latest.x86_64.qcow2",
               "alma-9-cloud"),
}
DEFAULT = "ubuntu-26.04"
TEMPLATE_RANGE = (9000, 9999)            # übliche VMIDs für Templates
NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9.\-]{0,62}$")
URL_RE = re.compile(r"^https?://[^\s'\"`$;|&<>]+$")


def free_vmid(used: set[int], wanted: int | None = None) -> int:
    """Gewünschte VMID, falls frei; sonst die kleinste freie ab 9000 (dann ab 100)."""
    if wanted and wanted not in used:
        return wanted
    for lo, hi in (TEMPLATE_RANGE, (100, 999_999_999)):
        for i in range(lo, hi + 1):
            if i not in used:
                return i
    raise ValueError("keine freie VMID")


def commands(image: str, vmid: int, storage: str, bridge: str, name: str = "", url: str = "") -> list[str]:
    """Befehle für die Proxmox-Shell (als root auf dem gewählten Node). Abbild per import-from (PVE ab 7.2) – so ist
    der Name der Festplatte egal, egal ob LVM-thin, ZFS oder Verzeichnis-Storage."""
    label, default_url, default_name = IMAGES.get(image, ("", "", ""))
    url = (url or default_url).strip()
    name = (name or default_name or f"template-{vmid}").strip()
    if not URL_RE.match(url):
        raise ValueError("Ungültige Image-URL")
    if not NAME_RE.match(name):
        raise ValueError("Ungültiger Template-Name (Buchstaben, Ziffern, Punkt, Bindestrich)")
    for v, what in ((storage, "Storage"), (bridge, "Bridge")):
        if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._\-]*$", v or ""):
            raise ValueError(f"Ungültiger Wert für {what}")
    if not 100 <= int(vmid) <= 999_999_999:
        raise ValueError("Ungültige VMID")
    fname = url.rsplit("/", 1)[-1] or "cloud-image.img"
    path = f"/var/tmp/{fname}"
    q = shlex.quote
    # Ein Block in Klammern (Subshell): bricht beim ersten Fehler ab, ohne die Shell zu schließen. Vorher prüfen, ob die
    # VMID im ganzen Cluster frei ist; scheitert etwas nach dem Anlegen, wird die halbe VM wieder entfernt.
    return [
        "(",
        "set -e",
        f"ID={vmid}; IMG={q(path)}",
        'if ls /etc/pve/nodes/*/qemu-server/$ID.conf /etc/pve/nodes/*/lxc/$ID.conf 2>/dev/null | grep -q .; then',
        '  echo "FEHLER: VMID $ID ist im Cluster schon vergeben – in syschecker eine andere VMID wählen"; exit 1; fi',
        "trap 'rm -f \"$IMG\"' EXIT",             # das Abbild (oft über 600 MB) nicht auf der Systemplatte lassen
        f'wget -N -P /var/tmp {q(url)} || {{ echo "FEHLER: Download gescheitert – Internetzugang des Nodes prüfen"; exit 1; }}',
        'test -s "$IMG" || { echo "FEHLER: $IMG fehlt – Download prüfen"; exit 1; }',
        f"qm create $ID --name {q(name)} --ostype l26 --memory 2048 --cores 2 "
        f"--net0 virtio,bridge={bridge} --scsihw virtio-scsi-pci --agent enabled=1",
        'trap \'echo "FEHLER – halb angelegte VM $ID wird entfernt"; qm destroy $ID --purge >/dev/null 2>&1\' ERR',
        f'qm set $ID --scsi0 {storage}:0,import-from="$IMG"',
        f"qm set $ID --ide2 {storage}:cloudinit --boot order=scsi0",
        "qm template $ID",
        f'echo "Fertig: Template $ID ({name}) – in syschecker jetzt im Bauplan wählbar"',
        ")",
    ]
