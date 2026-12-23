#!/usr/bin/env bash
# Auf dem Proxmox-VE-Host ausführen: erstellt ein VM-Template aus einem Cloud-Image, das beim
# ersten Start per cloud-init (user-data vom syschecker-Server) eingerichtet wird und den Agent installiert.
#
#   ./proxmox-create-template.sh --server https://syschecker.example.lan --token <ENROLL_TOKEN> \
#       --profile ubuntu-24.04 --vmid 9000 [--storage local-lvm] [--snippets local] [--bridge vmbr0]
#       [--image https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img]
#       [--memory 2048] [--cores 2] [--disk 20G]
#
#   Danach:  qm clone 9000 123 --name web01 --full && qm start 123
#   Der VM-Name wird zum Hostname. Nur Snippet aktualisieren (Profil geändert): --update-snippet
set -euo pipefail

SERVER="" TOKEN="" PROFILE="" VMID="9000" STORAGE="local-lvm" SNIPPETS="local" BRIDGE="vmbr0"
IMAGE="https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img"
MEMORY=2048 CORES=2 DISK="20G" UPDATE_ONLY=0

while [ $# -gt 0 ]; do
    case "$1" in
        --server) SERVER="${2%/}"; shift 2 ;;
        --token) TOKEN="$2"; shift 2 ;;
        --profile) PROFILE="$2"; shift 2 ;;
        --vmid) VMID="$2"; shift 2 ;;
        --storage) STORAGE="$2"; shift 2 ;;
        --snippets) SNIPPETS="$2"; shift 2 ;;
        --bridge) BRIDGE="$2"; shift 2 ;;
        --image) IMAGE="$2"; shift 2 ;;
        --memory) MEMORY="$2"; shift 2 ;;
        --cores) CORES="$2"; shift 2 ;;
        --disk) DISK="$2"; shift 2 ;;
        --update-snippet) UPDATE_ONLY=1; shift ;;
        -h|--help) sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "Unbekannte Option: $1" >&2; exit 1 ;;
    esac
done
[ -n "$SERVER" ] && [ -n "$TOKEN" ] && [ -n "$PROFILE" ] || { echo "--server, --token und --profile sind Pflicht" >&2; exit 1; }
command -v qm >/dev/null || { echo "Dieses Skript muss auf einem Proxmox-VE-Host laufen" >&2; exit 1; }

SNIPPET="syschecker-${PROFILE}.yaml"
if ! pvesm status --content snippets 2>/dev/null | awk 'NR>1 {print $1}' | grep -qx "$SNIPPETS"; then
    echo "!! Storage '$SNIPPETS' erlaubt keine Snippets. Aktivieren z. B. mit:" >&2
    echo "   pvesm set $SNIPPETS --content iso,vztmpl,backup,snippets" >&2
    exit 1
fi
SNIPPET_PATH="$(pvesm path "$SNIPPETS:snippets/$SNIPPET")"
mkdir -p "$(dirname "$SNIPPET_PATH")"

echo ">> Lade cloud-init user-data für Profil $PROFILE"
curl -fsSL -o "$SNIPPET_PATH.tmp" "$SERVER/provision/$TOKEN/cloud-init/$PROFILE"
head -n1 "$SNIPPET_PATH.tmp" | grep -q '^#cloud-config' || { echo "!! Ungültige Antwort vom Server" >&2; exit 1; }
mv "$SNIPPET_PATH.tmp" "$SNIPPET_PATH"
echo "   -> $SNIPPET_PATH"
[ "$UPDATE_ONLY" = "1" ] && { echo ">> Snippet aktualisiert."; exit 0; }

if qm status "$VMID" >/dev/null 2>&1; then
    echo "!! VMID $VMID existiert bereits" >&2; exit 1
fi

IMG="/var/lib/vz/template/cache/$(basename "$IMAGE")"
mkdir -p "$(dirname "$IMG")"
trap 'rm -f "$IMG.part"' EXIT
if [ ! -f "$IMG" ]; then
    echo ">> Lade Cloud-Image $IMAGE"
    curl -fL --progress-bar -o "$IMG.part" "$IMAGE" && mv "$IMG.part" "$IMG"
fi

echo ">> Erstelle VM $VMID"
qm create "$VMID" --name "tpl-${PROFILE//./-}" --ostype l26 --memory "$MEMORY" --cores "$CORES" --cpu host \
    --net0 "virtio,bridge=$BRIDGE" --scsihw virtio-scsi-single --agent enabled=1
# keine serielle Konsole: sonst wartet der erste Start (Cloud-Init-Ausgabe), bis jemand die Konsole öffnet
qm set "$VMID" --scsi0 "$STORAGE:0,import-from=$IMG,discard=on,ssd=1"
qm set "$VMID" --ide2 "$STORAGE:cloudinit" --boot order=scsi0
qm set "$VMID" --ipconfig0 ip=dhcp
qm set "$VMID" --cicustom "user=$SNIPPETS:snippets/$SNIPPET"
qm disk resize "$VMID" scsi0 "$DISK"
qm template "$VMID"
rm -f "$IMG"          # steckt jetzt im Template, belegt sonst nur Platz auf der Systemplatte

echo ">> Template $VMID fertig."
echo "   Neue VM:  qm clone $VMID <neue-vmid> --name <hostname> --full && qm start <neue-vmid>"
