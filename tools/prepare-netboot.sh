#!/usr/bin/env bash
# Lädt ein Ubuntu-Live-Server-ISO und legt Kernel, Initrd und ISO so ab, dass der
# syschecker-Server sie unter /boot/<name>/ für PXE ausliefert.
#
#   ./prepare-netboot.sh --release 24.04 --dir /var/lib/syschecker/boot [--name ubuntu-24.04] [--iso lokal.iso]
#
# Benötigt: curl, sha256sum und xorriso oder bsdtar (libarchive-tools)
set -euo pipefail

RELEASE="24.04" DIR="data/boot" NAME="" ISO="" MIRROR="https://releases.ubuntu.com"

while [ $# -gt 0 ]; do
    case "$1" in
        --release) RELEASE="$2"; shift 2 ;;
        --dir) DIR="$2"; shift 2 ;;
        --name) NAME="$2"; shift 2 ;;
        --iso) ISO="$2"; shift 2 ;;
        --mirror) MIRROR="${2%/}"; shift 2 ;;
        -h|--help) sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "Unbekannte Option: $1" >&2; exit 1 ;;
    esac
done
NAME="${NAME:-ubuntu-$RELEASE}"
TARGET="$DIR/$NAME"
mkdir -p "$TARGET"

if [ -z "$ISO" ]; then
    SUMS="$(curl -fsSL "$MIRROR/$RELEASE/SHA256SUMS")"
    FILE="$(printf '%s\n' "$SUMS" | grep -o '[^ *]*live-server-amd64\.iso$' | sort -V | tail -n1)"
    [ -n "$FILE" ] || { echo "Kein live-server-ISO für $RELEASE gefunden" >&2; exit 1; }
    ISO="$TARGET/live-server.iso"
    if [ -f "$ISO" ] && printf '%s\n' "$SUMS" | grep " \*\?$FILE\$" | sed "s# \*\?$FILE\$#  $ISO#" | sha256sum -c --quiet 2>/dev/null; then
        echo ">> $FILE bereits vorhanden und geprüft"
    else
        echo ">> Lade $MIRROR/$RELEASE/$FILE"
        curl -fL --progress-bar -o "$ISO.part" "$MIRROR/$RELEASE/$FILE"
        printf '%s\n' "$SUMS" | grep " \*\?$FILE\$" | sed "s# \*\?$FILE\$#  $ISO.part#" | sha256sum -c --quiet
        mv "$ISO.part" "$ISO"
    fi
else
    cp -f "$ISO" "$TARGET/live-server.iso"
    ISO="$TARGET/live-server.iso"
fi

echo ">> Extrahiere Kernel und Initrd"
if command -v xorriso >/dev/null; then
    xorriso -osirrox on -indev "$ISO" -extract /casper/vmlinuz "$TARGET/vmlinuz" -extract /casper/initrd "$TARGET/initrd" >/dev/null 2>&1
elif command -v bsdtar >/dev/null; then
    bsdtar -xf "$ISO" -C "$TARGET" --strip-components=1 casper/vmlinuz casper/initrd
else
    echo "xorriso oder bsdtar benötigt (apt install xorriso)" >&2; exit 1
fi
chmod 0644 "$TARGET/vmlinuz" "$TARGET/initrd"

echo ">> Fertig: $TARGET/{vmlinuz,initrd,live-server.iso}"
echo "   Im Profil 'Netboot-Verzeichnis' auf '$NAME' setzen."
echo "   Hinweis: Clients brauchen für den ISO-Download in den RAM mindestens ~4 GB Arbeitsspeicher."
