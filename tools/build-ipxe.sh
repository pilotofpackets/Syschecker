#!/usr/bin/env bash
# Baut iPXE-Binaries mit eingebettetem Skript, das direkt den syschecker-Server anfragt.
# Ideal für Proxy-DHCP (dnsmasq neben bestehendem DHCP) – keine Chainload-Schleife.
#
#   ./build-ipxe.sh --server https://syschecker.example.lan --token <ENROLL_TOKEN> [--out ./ipxe-out]
#
# Ergebnis: undionly.kpxe (BIOS) und ipxe.efi (UEFI) – per TFTP ausliefern.
# Benötigt: git, gcc, make, liblzma-dev (apt install build-essential git liblzma-dev)
set -euo pipefail

SERVER="" TOKEN="" OUT="./ipxe-out" CA=""
while [ $# -gt 0 ]; do
    case "$1" in
        --server) SERVER="${2%/}"; shift 2 ;;
        --token) TOKEN="$2"; shift 2 ;;
        --out) OUT="$2"; shift 2 ;;
        --ca) CA="$2"; shift 2 ;;   # eigene CA (PEM) für HTTPS-Server
        -h|--help) sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "Unbekannte Option: $1" >&2; exit 1 ;;
    esac
done
[ -n "$SERVER" ] && [ -n "$TOKEN" ] || { echo "--server und --token sind Pflicht" >&2; exit 1; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
git clone --depth 1 https://github.com/ipxe/ipxe.git "$WORK/ipxe"

cat > "$WORK/embed.ipxe" <<IPXE
#!ipxe
:retry
dhcp || goto retry
chain ${SERVER}/provision/${TOKEN}/ipxe?mac=\${netX/mac} || goto failed
:failed
echo syschecker nicht erreichbar - boote lokal in 10 s
sleep 10
exit
IPXE

# HTTPS in iPXE aktivieren (lokale Build-Konfiguration)
echo '#define DOWNLOAD_PROTO_HTTPS' > "$WORK/ipxe/src/config/local/general.h"

EXTRA=()
[ -n "$CA" ] && EXTRA+=("CERT=$CA" "TRUST=$CA")

make -C "$WORK/ipxe/src" -j"$(nproc)" bin/undionly.kpxe bin-x86_64-efi/ipxe.efi \
    EMBED="$WORK/embed.ipxe" "${EXTRA[@]}"

mkdir -p "$OUT"
cp "$WORK/ipxe/src/bin/undionly.kpxe" "$WORK/ipxe/src/bin-x86_64-efi/ipxe.efi" "$OUT/"
echo ">> Fertig: $OUT/undionly.kpxe und $OUT/ipxe.efi"
