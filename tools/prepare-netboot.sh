#!/usr/bin/env bash
# Legt Kernel und Initrd (bei Ubuntu zusätzlich das ISO) so ab, dass der syschecker-Server sie
# unter /boot/<name>/ für PXE ausliefert. Im Profil "Netboot-Verzeichnis" auf <name> setzen.
#
#   ./prepare-netboot.sh --distro ubuntu    --release 24.04 --dir /var/lib/syschecker/boot
#   ./prepare-netboot.sh --distro debian    --release 13    --dir /var/lib/syschecker/boot
#   ./prepare-netboot.sh --distro rocky     --release 9     --dir /var/lib/syschecker/boot
#   ./prepare-netboot.sh --distro almalinux --release 9     --dir /var/lib/syschecker/boot
#   ./prepare-netboot.sh --distro fedora    --release 45    --dir /var/lib/syschecker/boot
#
# Optionen: --name <verzeichnis> (Standard: <distro>-<release>), --mirror <url>, --iso <lokal.iso> (Ubuntu)
# Benötigt: curl, sha256sum; für Ubuntu zusätzlich xorriso oder bsdtar
set -euo pipefail

DISTRO="ubuntu" RELEASE="" DIR="data/boot" NAME="" ISO="" MIRROR=""

while [ $# -gt 0 ]; do
    case "$1" in
        --distro) DISTRO="$2"; shift 2 ;;
        --release) RELEASE="$2"; shift 2 ;;
        --dir) DIR="$2"; shift 2 ;;
        --name) NAME="$2"; shift 2 ;;
        --iso) ISO="$2"; shift 2 ;;
        --mirror) MIRROR="${2%/}"; shift 2 ;;
        -h|--help) sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "Unbekannte Option: $1" >&2; exit 1 ;;
    esac
done

case "$DISTRO" in
    ubuntu) RELEASE="${RELEASE:-24.04}" ;;
    debian) RELEASE="${RELEASE:-13}" ;;
    rocky|almalinux) RELEASE="${RELEASE:-9}" ;;
    fedora) RELEASE="${RELEASE:-45}" ;;
    *) echo "Nicht unterstützte Distribution: $DISTRO" >&2; exit 1 ;;
esac
NAME="${NAME:-$DISTRO-$RELEASE}"
TARGET="$DIR/$NAME"
mkdir -p "$TARGET"

download() {  # download URL DATEI
    echo ">> Lade $1"
    curl -fL --progress-bar -o "$2.part" "$1"
    mv "$2.part" "$2"
}

case "$DISTRO" in
    ubuntu)
        MIRROR="${MIRROR:-https://releases.ubuntu.com}"
        if [ -z "$ISO" ]; then
            SUMS="$(curl -fsSL "$MIRROR/$RELEASE/SHA256SUMS")"
            FILE="$(printf '%s\n' "$SUMS" | grep -o '[^ *]*live-server-amd64\.iso$' | sort -V | tail -n1)"
            [ -n "$FILE" ] || { echo "Kein live-server-ISO für $RELEASE gefunden" >&2; exit 1; }
            ISO="$TARGET/live-server.iso"
            SUM="$(printf '%s\n' "$SUMS" | grep " \*\?$FILE\$" | cut -d' ' -f1)"
            if [ -f "$ISO" ] && echo "$SUM  $ISO" | sha256sum -c --quiet 2>/dev/null; then
                echo ">> $FILE bereits vorhanden und geprüft"
            else
                download "$MIRROR/$RELEASE/$FILE" "$ISO"
                echo "$SUM  $ISO" | sha256sum -c --quiet
            fi
        else
            cp -f "$ISO" "$TARGET/live-server.iso"
            ISO="$TARGET/live-server.iso"
        fi
        echo ">> Extrahiere Kernel und Initrd"
        if command -v xorriso >/dev/null; then
            xorriso -osirrox on -indev "$ISO" -extract /casper/vmlinuz "$TARGET/vmlinuz" \
                -extract /casper/initrd "$TARGET/initrd" >/dev/null 2>&1
        elif command -v bsdtar >/dev/null; then
            bsdtar -xf "$ISO" -C "$TARGET" --strip-components=1 casper/vmlinuz casper/initrd
        else
            echo "xorriso oder bsdtar benötigt (apt install xorriso)" >&2; exit 1
        fi
        echo "   Hinweis: Clients brauchen für den ISO-Download in den RAM mindestens ~4 GB Arbeitsspeicher."
        ;;

    debian)
        MIRROR="${MIRROR:-https://deb.debian.org/debian}"
        case "$RELEASE" in
            11) SUITE=bullseye ;; 12) SUITE=bookworm ;; 13) SUITE=trixie ;; 14) SUITE=forky ;; *) SUITE="$RELEASE" ;;
        esac
        BASE="$MIRROR/dists/$SUITE/main/installer-amd64/current/images"
        download "$BASE/netboot/debian-installer/amd64/linux" "$TARGET/vmlinuz"
        download "$BASE/netboot/debian-installer/amd64/initrd.gz" "$TARGET/initrd"
        SUMS="$(curl -fsSL "$BASE/SHA256SUMS")"
        for pair in "linux:vmlinuz" "initrd.gz:initrd"; do
            SUM="$(printf '%s\n' "$SUMS" | grep " \./netboot/debian-installer/amd64/${pair%%:*}\$" | cut -d' ' -f1)"
            echo "$SUM  $TARGET/${pair##*:}" | sha256sum -c --quiet
        done
        ;;

    rocky|almalinux|fedora)
        if [ -z "$MIRROR" ]; then
            case "$DISTRO" in
                rocky) MIRROR="https://dl.rockylinux.org/pub/rocky/$RELEASE/BaseOS/x86_64/os" ;;
                almalinux) MIRROR="https://repo.almalinux.org/almalinux/$RELEASE/BaseOS/x86_64/os" ;;
                fedora) MIRROR="https://dl.fedoraproject.org/pub/fedora/linux/releases/$RELEASE/Everything/x86_64/os" ;;
            esac
        fi
        download "$MIRROR/images/pxeboot/vmlinuz" "$TARGET/vmlinuz"
        download "$MIRROR/images/pxeboot/initrd.img" "$TARGET/initrd"
        echo "   Installationsquelle (inst.repo): $MIRROR/"
        ;;
esac

chmod 0644 "$TARGET/vmlinuz" "$TARGET/initrd"
echo ">> Fertig: $TARGET"
echo "   Im Profil 'Netboot-Verzeichnis' auf '$NAME' setzen."
