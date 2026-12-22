#!/bin/sh
# Release prüfen: Signatur der Prüfsummen und Prüfsummen der Dateien.
#
#   sh tools/verify-release.sh <ordner-mit-SHA256SUMS> <allowed_signers>
#
# <allowed_signers>: Datei mit den öffentlichen Release-Schlüsseln, eine Zeile je Schlüssel:
#   release@syschecker namespaces="git,syschecker-release" ssh-ed25519 AAAA…
# Den Git-Tag prüft:  git -c gpg.ssh.program=ssh-keygen -c gpg.ssh.allowedSignersFile=<allowed_signers> verify-tag v0.14.0
set -eu
DIR=${1:-dist}; SIGNERS=${2:-}
fail() { printf 'FEHLER: %s\n' "$*" >&2; exit 1; }
[ -f "$DIR/SHA256SUMS" ] || fail "$DIR/SHA256SUMS fehlt"
[ -n "$SIGNERS" ] && [ -f "$SIGNERS" ] || fail "allowed_signers-Datei angeben (je Zeile: release@syschecker ssh-ed25519 AAAA…)"
[ -f "$DIR/SHA256SUMS.sig" ] || fail "$DIR/SHA256SUMS.sig fehlt – das Release ist nicht signiert"
ssh-keygen -Y verify -f "$SIGNERS" -I release@syschecker -n syschecker-release -s "$DIR/SHA256SUMS.sig" \
    < "$DIR/SHA256SUMS" || fail "Signatur ungültig"
(cd "$DIR" && sha256sum -c SHA256SUMS) || fail "Prüfsummen stimmen nicht"
echo "OK: Signatur gültig, alle Dateien unverändert."
