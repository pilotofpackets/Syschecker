#!/bin/sh
# Release veröffentlichen: Tag vX.Y.Z anlegen, mit dem Release-Schlüssel signieren und zu GitHub hochladen.
# Den fertigen Befehl zeigt syschecker unter Verwaltung → syschecker aktualisieren → Release signieren.
#
#   sh tools/sign-release.sh [X.Y.Z] [--key ~/.ssh/syschecker-release] [--yes]
#
# Ohne Version: die Version, die auf main steht. Gibt es den Tag schon ohne Signatur (z. B. über die GitHub-Seite
# angelegt), wird genau dessen Commit signiert. Läuft auf Linux und macOS (Git ab 2.34, OpenSSH ab 8.2).
set -eu

fail() { printf 'FEHLER: %s\n' "$*" >&2; exit 1; }
VERSION=""; KEY="${HOME:-}/.ssh/syschecker-release"; YES=0
while [ $# -gt 0 ]; do
    case "$1" in
        --key) KEY=$2; shift 2 ;;
        --yes) YES=1; shift ;;
        -*) fail "Unbekannte Option: $1" ;;
        *) VERSION=$1; shift ;;
    esac
done
cd "$(dirname "$0")/.."
command -v ssh-keygen >/dev/null 2>&1 || fail "ssh-keygen fehlt (OpenSSH)"
git --version | awk '{split($3, v, "."); exit !(v[1] > 2 || (v[1] == 2 && v[2] >= 34))}' \
    || fail "Git 2.34 oder neuer ist nötig ($(git --version))"
[ -f "$KEY" ] && [ -f "$KEY.pub" ] || fail "Schlüssel $KEY fehlt – erst anlegen: ssh-keygen -t ed25519 -C syschecker-release -f $KEY"

git fetch -q origin main
git fetch -q --tags --force origin
if [ -z "$VERSION" ]; then
    VERSION=$(git show origin/main:pyproject.toml | sed -n 's/^version = "\(.*\)"/\1/p' | head -n1)
fi
echo "$VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || fail "Version wie 0.14.2 angeben"
TAG="v$VERSION"

SIGNERS=$(mktemp)
trap 'rm -f "$SIGNERS"' EXIT
printf 'release@syschecker namespaces="git,syschecker-release" %s\n' "$(cut -d' ' -f1,2 "$KEY.pub")" > "$SIGNERS"
signed() {
    git -c gpg.format=ssh -c gpg.ssh.program=ssh-keygen -c gpg.ssh.allowedSignersFile="$SIGNERS" verify-tag "$TAG" >/dev/null 2>&1
}

FORCE=""
if git rev-parse -q --verify "refs/tags/$TAG" >/dev/null; then
    if signed; then echo "$TAG ist schon mit diesem Schlüssel signiert – nichts zu tun."; exit 0; fi
    COMMIT=$(git rev-parse "$TAG^{commit}")
    FORCE="--force"                                  # nur dieser eine Tag, gleicher Commit
else
    COMMIT=$(git rev-parse origin/main)
fi
IN=$(git show "$COMMIT:pyproject.toml" | sed -n 's/^version = "\(.*\)"/\1/p' | head -n1)
[ "$IN" = "$VERSION" ] || fail "Im Commit steht Version $IN, nicht $VERSION"
NOTES=$(git show "$COMMIT:CHANGELOG.md" | awk -v v="$VERSION" 'index($0, "## [" v "]") == 1 {on=1; next} /^## / && on {exit} on')
[ -n "$NOTES" ] || fail "In CHANGELOG.md fehlt der Abschnitt ## [$VERSION]"

echo "Release   $TAG"
echo "Commit    $(git log -1 --format='%h vom %cd – %s' --date=format:'%d.%m.%Y %H:%M' "$COMMIT")"
echo "Schlüssel $(ssh-keygen -lf "$KEY.pub" | cut -d' ' -f2)"
if [ "$YES" = 0 ]; then
    printf 'Signieren und veröffentlichen? [j/N] '
    read -r answer
    case "$answer" in j|J|ja|Ja|y|Y|yes) ;; *) echo "Abgebrochen – nichts geändert."; exit 1 ;; esac
fi

git config user.email >/dev/null || git config user.email release@syschecker
git config user.name >/dev/null || git config user.name "syschecker Release"
printf 'syschecker %s\n\n%s\n' "$VERSION" "$NOTES" | \
    git -c gpg.format=ssh -c gpg.ssh.program=ssh-keygen -c user.signingkey="$KEY" \
        tag -f -s --cleanup=whitespace "$TAG" "$COMMIT" -F - >/dev/null
signed || fail "Die Signatur ließ sich nicht prüfen – nichts hochgeladen"
# shellcheck disable=SC2086
git push -q $FORCE origin "refs/tags/$TAG"
echo "Fertig: $TAG ist signiert und veröffentlicht. syschecker bietet das Update innerhalb einer Minute an."
