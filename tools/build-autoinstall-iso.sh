#!/usr/bin/env bash
# Erzeugt aus einem Original-Ubuntu-Server-ISO (22.04+) ein Zero-Touch-ISO:
# Der Standard-Booteintrag startet Autoinstall und lädt die Konfiguration vom syschecker-Server.
#
#   ./build-autoinstall-iso.sh --iso ubuntu-24.04.3-live-server-amd64.iso \
#       --server https://syschecker.example.lan --token <ENROLL_TOKEN> --profile ubuntu-24.04 \
#       --out syschecker-ubuntu-24.04.iso
#
# Benötigt: xorriso (apt install xorriso)
set -euo pipefail

ISO="" SERVER="" TOKEN="" PROFILE="" OUT="" TIMEOUT=10

usage() { sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'; exit 1; }

while [ $# -gt 0 ]; do
    case "$1" in
        --iso) ISO="$2"; shift 2 ;;
        --server) SERVER="${2%/}"; shift 2 ;;
        --token) TOKEN="$2"; shift 2 ;;
        --profile) PROFILE="$2"; shift 2 ;;
        --out) OUT="$2"; shift 2 ;;
        --timeout) TIMEOUT="$2"; shift 2 ;;
        -h|--help) usage ;;
        *) echo "Unbekannte Option: $1" >&2; usage ;;
    esac
done
[ -n "$ISO" ] && [ -n "$SERVER" ] && [ -n "$TOKEN" ] && [ -n "$PROFILE" ] || usage
[ -f "$ISO" ] || { echo "ISO nicht gefunden: $ISO" >&2; exit 1; }
command -v xorriso >/dev/null || { echo "xorriso fehlt (apt install xorriso)" >&2; exit 1; }
OUT="${OUT:-syschecker-${PROFILE}.iso}"

SEED="${SERVER}/provision/${TOKEN}/nocloud/${PROFILE}/usb/"

echo ">> Prüfe Erreichbarkeit der Konfiguration: ${SEED}user-data"
if command -v curl >/dev/null && ! curl -fsS -o /dev/null "${SEED}user-data"; then
    echo "!! user-data nicht abrufbar – Server-URL, Token und Profil prüfen." >&2
    exit 1
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

xorriso -osirrox on -indev "$ISO" -extract /boot/grub/grub.cfg "$TMP/grub.cfg.orig" >/dev/null 2>&1 || {
    echo "!! /boot/grub/grub.cfg nicht im ISO gefunden – ist das ein Ubuntu-Live-Server-ISO (22.04+)?" >&2
    exit 1
}
chmod u+w "$TMP/grub.cfg.orig"

cat > "$TMP/grub.cfg" <<GRUB
set timeout=${TIMEOUT}
set default=0
loadfont unicode
set menu_color_normal=white/black
set menu_color_highlight=black/light-gray

menuentry "syschecker Zero-Touch: ${PROFILE} (LOESCHT DIE FESTPLATTE)" {
    set gfxpayload=keep
    linux   /casper/vmlinuz autoinstall ds=nocloud-net\;s=${SEED} ---
    initrd  /casper/initrd
}
menuentry "Ubuntu Server manuell installieren" {
    set gfxpayload=keep
    linux   /casper/vmlinuz ---
    initrd  /casper/initrd
}
GRUB
# Restliche Original-Einträge (z. B. HWE-Kernel, Speichertest) anhängen
sed -n '/^menuentry/,$p' "$TMP/grub.cfg.orig" >> "$TMP/grub.cfg"

echo ">> Schreibe $OUT"
rm -f "$OUT"
xorriso -indev "$ISO" -outdev "$OUT" \
    -map "$TMP/grub.cfg" /boot/grub/grub.cfg \
    -boot_image any replay >/dev/null 2>&1

echo ">> Fertig: $OUT"
echo "   USB-Stick: sudo dd if=$OUT of=/dev/sdX bs=4M status=progress oflag=sync"
echo "   Achtung: Nach ${TIMEOUT}s startet die Installation ohne Rückfrage und löscht die größte Festplatte."
