#!/usr/bin/env bash
# Erzeugt aus einem Original-ISO ein Zero-Touch-ISO. Der Installer-Typ wird am Profil erkannt:
#   Ubuntu Server 22.04+   -> Autoinstall  (benötigt xorriso)
#   Debian netinst 12+     -> Preseed      (benötigt xorriso)
#   Rocky/Alma/RHEL/Fedora -> Kickstart    (benötigt mkksiso aus dem Paket "lorax")
#
#   ./build-autoinstall-iso.sh --iso <original.iso> \
#       --server https://syschecker.example.lan --token <ENROLL_TOKEN> --profile <profil> \
#       [--seed plan-<id>] [--out syschecker-<profil>.iso] [--timeout 10]
#
# --seed plan-<id>: Hostname, Netzwerk (z. B. statische IP), Benutzer und Pakete aus einem Bauplan.
# Der Standard-Booteintrag startet nach --timeout Sekunden die Installation ohne Rückfrage.
set -euo pipefail

ISO="" SERVER="" TOKEN="" PROFILE="" OUT="" TIMEOUT=10

usage() { sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit 1; }

while [ $# -gt 0 ]; do
    case "$1" in
        --iso) ISO="$2"; shift 2 ;;
        --server) SERVER="${2%/}"; shift 2 ;;
        --token) TOKEN="$2"; shift 2 ;;
        --profile) PROFILE="$2"; shift 2 ;;
        --out) OUT="$2"; shift 2 ;;
        --seed) SEEDSEG="$2"; shift 2 ;;
        --timeout) TIMEOUT="$2"; shift 2 ;;
        -h|--help) usage ;;
        *) echo "Unbekannte Option: $1" >&2; usage ;;
    esac
done
[ -n "$ISO" ] && [ -n "$SERVER" ] && [ -n "$TOKEN" ] && [ -n "$PROFILE" ] || usage
[ -f "$ISO" ] || { echo "ISO nicht gefunden: $ISO" >&2; exit 1; }
command -v curl >/dev/null || { echo "curl fehlt" >&2; exit 1; }
OUT="${OUT:-syschecker-${PROFILE}.iso}"

SEEDSEG="${SEEDSEG:-usb}"
INFO="$(curl -fsS "$SERVER/provision/$TOKEN/installer/$PROFILE?seed=$SEEDSEG")" || {
    echo "!! Profil-Info nicht abrufbar – Server-URL, Token und Profil prüfen." >&2
    exit 1
}
INSTALLER="$(printf '%s' "$INFO" | sed -n 's/.*"installer": *"\([a-z]*\)".*/\1/p')"
KARGS="$(printf '%s' "$INFO" | sed -n 's/.*"kernel_args": *"\([^"]*\)".*/\1/p')"
echo ">> Profil $PROFILE nutzt: $INSTALLER${KARGS:+ (Netzwerk: $KARGS)}"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

need_xorriso() {
    command -v xorriso >/dev/null || { echo "xorriso fehlt (apt install xorriso / dnf install xorriso)" >&2; exit 1; }
}

extract() {  # extract PFAD_IM_ISO ZIEL
    xorriso -osirrox on -indev "$ISO" -extract "$1" "$2" >/dev/null 2>&1 && chmod u+w "$2"
}

case "$INSTALLER" in
    autoinstall)
        need_xorriso
        SEED="${SERVER}/provision/${TOKEN}/nocloud/${PROFILE}/${SEEDSEG}/"
        curl -fsS -o /dev/null "${SEED}user-data" || { echo "!! user-data nicht abrufbar" >&2; exit 1; }
        extract /boot/grub/grub.cfg "$TMP/grub.cfg.orig" || {
            echo "!! /boot/grub/grub.cfg fehlt – ist das ein Ubuntu-Live-Server-ISO (22.04+)?" >&2; exit 1; }
        cat > "$TMP/grub.cfg" <<GRUB
set timeout=${TIMEOUT}
set default=0
loadfont unicode
set menu_color_normal=white/black
set menu_color_highlight=black/light-gray

menuentry "syschecker Zero-Touch: ${PROFILE} (LOESCHT DIE FESTPLATTE)" {
    set gfxpayload=keep
    linux   /casper/vmlinuz autoinstall ${KARGS} ds=nocloud-net\;s=${SEED} ---
    initrd  /casper/initrd
}
menuentry "Ubuntu Server manuell installieren" {
    set gfxpayload=keep
    linux   /casper/vmlinuz ---
    initrd  /casper/initrd
}
GRUB
        sed -n '/^menuentry/,$p' "$TMP/grub.cfg.orig" >> "$TMP/grub.cfg"
        rm -f "$OUT"
        xorriso -indev "$ISO" -outdev "$OUT" \
            -map "$TMP/grub.cfg" /boot/grub/grub.cfg \
            -boot_image any replay >/dev/null 2>&1
        ;;

    preseed)
        need_xorriso
        PRESEED="${SERVER}/provision/${TOKEN}/preseed/${PROFILE}/${SEEDSEG}"
        curl -fsS -o /dev/null "$PRESEED" || { echo "!! Preseed nicht abrufbar" >&2; exit 1; }
        ARGS="auto=true priority=critical preseed/url=${PRESEED} ${KARGS:-netcfg/choose_interface=auto}"
        extract /boot/grub/grub.cfg "$TMP/grub.cfg.orig" || {
            echo "!! /boot/grub/grub.cfg fehlt – ist das ein Debian-netinst-ISO?" >&2; exit 1; }
        cat > "$TMP/grub.cfg" <<GRUB
set timeout=${TIMEOUT}
set default=0
menuentry "syschecker Zero-Touch: ${PROFILE} (LOESCHT DIE FESTPLATTE)" {
    set background_color=black
    linux   /install.amd/vmlinuz ${ARGS} --- quiet
    initrd  /install.amd/initrd.gz
}
GRUB
        sed -n '/^menuentry/,$p' "$TMP/grub.cfg.orig" >> "$TMP/grub.cfg"
        # BIOS-Boot (isolinux)
        cat > "$TMP/isolinux.cfg" <<ISOLINUX
default syschecker
prompt 0
timeout $((TIMEOUT * 10))
label syschecker
    kernel /install.amd/vmlinuz
    append ${ARGS} vga=788 initrd=/install.amd/initrd.gz --- quiet
ISOLINUX
        MAPS=(-map "$TMP/grub.cfg" /boot/grub/grub.cfg)
        if extract /isolinux/isolinux.cfg "$TMP/isolinux.cfg.orig"; then
            MAPS+=(-map "$TMP/isolinux.cfg" /isolinux/isolinux.cfg)
        fi
        rm -f "$OUT"
        xorriso -indev "$ISO" -outdev "$OUT" "${MAPS[@]}" -boot_image any replay >/dev/null 2>&1
        ;;

    kickstart)
        command -v mkksiso >/dev/null || {
            echo "mkksiso fehlt: auf Rocky/Alma/Fedora 'dnf install lorax', oder per Container:" >&2
            echo "  podman run --rm -v \$PWD:/w -w /w rockylinux:9 sh -c 'dnf -y -q install lorax && ./tools/build-autoinstall-iso.sh ...'" >&2
            exit 1
        }
        curl -fsS -o "$TMP/ks.cfg" "${SERVER}/provision/${TOKEN}/kickstart/${PROFILE}/${SEEDSEG}" || {
            echo "!! Kickstart nicht abrufbar" >&2; exit 1; }
        rm -f "$OUT"
        if [ -n "$KARGS" ]; then
            mkksiso --ks "$TMP/ks.cfg" -c "$KARGS" "$ISO" "$OUT"
        else
            mkksiso --ks "$TMP/ks.cfg" "$ISO" "$OUT"
        fi
        ;;

    *)
        echo "!! Unbekannter Installer-Typ: '$INSTALLER'" >&2
        exit 1
        ;;
esac

echo ">> Fertig: $OUT"
echo "   USB-Stick: sudo dd if=$OUT of=/dev/sdX bs=4M status=progress oflag=sync"
echo "   Achtung: Die Installation startet ohne Rückfrage und löscht die Festplatte."
echo "   Nach der Installation schaltet sich die Maschine aus – Stick abziehen und einschalten."
