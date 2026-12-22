#!/bin/sh
# syschecker-Release erstellen:
#   sh tools/release.sh 0.14.0 [--sign-key ~/.ssh/syschecker-release] [--tests] [--image REGISTRY/syschecker] [--push]
#
#   1. prüft: Versionsformat, sauberes Arbeitsverzeichnis, Tag noch frei, Abschnitt „## [0.14.0]“ in CHANGELOG.md
#   2. setzt die Version (pyproject.toml, server/syschecker_server/__init__.py), prüft Übersetzungen und API-Doku,
#      mit --tests zusätzlich die Testsuite
#   3. Commit „Release 0.14.0“ und Tag v0.14.0 (mit Changelog-Abschnitt als Text) – mit --sign-key SSH-signiert
#   4. dist/: Quellarchiv syschecker-0.14.0.tar.gz
#   5. mit Docker: Image syschecker:0.14.0 (und --image NAME:0.14.0 / NAME:latest); --push lädt es hoch
#   6. dist/syschecker-0.14.0.cdx.json: SBOM (CycloneDX) – aus dem Image, ohne Docker aus der lokalen Umgebung
#   7. dist/SHA256SUMS über Archiv und SBOM; mit --sign-key dazu dist/SHA256SUMS.sig (ssh-keygen -Y sign)
#
# Prüfen: sh tools/verify-release.sh dist <allowed_signers>. Ablauf und Schlüssel: docs/releases.md.
# Danach: git push origin HEAD --tags – die Updater der Installationen melden das Release innerhalb einer Minute.
set -eu

fail() { printf 'FEHLER: %s\n' "$*" >&2; exit 1; }
say() { printf '\n==> %s\n' "$*"; }

cd "$(dirname "$0")/.."
VERSION=${1:-}
shift || true
TESTS=0; IMAGE=""; PUSH=0; SIGN_KEY=""
while [ $# -gt 0 ]; do
    case "$1" in
        --tests) TESTS=1; shift ;;
        --image) IMAGE=$2; shift 2 ;;
        --push) PUSH=1; shift ;;
        --sign-key) SIGN_KEY=$2; shift 2 ;;
        *) fail "Unbekannte Option: $1" ;;
    esac
done

echo "$VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || fail "Version wie 0.14.0 angeben"
TAG="v$VERSION"
[ -z "$(git status --porcelain --untracked-files=no)" ] || fail "Arbeitsverzeichnis nicht sauber (git status)"
git rev-parse -q --verify "refs/tags/$TAG" >/dev/null && fail "Tag $TAG gibt es schon"
grep -q "^## \[$VERSION\]" CHANGELOG.md || fail "In CHANGELOG.md fehlt der Abschnitt „## [$VERSION] – JJJJ-MM-TT“"
if [ -n "$SIGN_KEY" ]; then
    [ -f "$SIGN_KEY" ] || fail "Signaturschlüssel $SIGN_KEY nicht gefunden"
    command -v ssh-keygen >/dev/null 2>&1 || fail "ssh-keygen fehlt (OpenSSH 8.2 oder neuer)"
fi

say "Version $VERSION setzen"
sed -i "s/^version = \".*\"/version = \"$VERSION\"/" pyproject.toml
sed -i "s/^__version__ = \".*\"/__version__ = \"$VERSION\"/" server/syschecker_server/__init__.py

say "Prüfen"
python3 tools/i18n_check.py
python3 tools/gen_api_doc.py >/dev/null
if [ "$TESTS" = 1 ]; then
    (cd tests && python3 -m pytest -q -p no:cacheprovider)
fi

NOTES=$(awk -v v="$VERSION" 'index($0, "## [" v "]") == 1 {on=1; next} /^## / && on {exit} on' CHANGELOG.md)
git add pyproject.toml server/syschecker_server/__init__.py docs/api.md
git commit -q -m "Release $VERSION" || true
if [ -n "$SIGN_KEY" ]; then
    printf 'syschecker %s\n\n%s\n' "$VERSION" "$NOTES" | \
        git -c gpg.format=ssh -c gpg.ssh.program=ssh-keygen -c user.signingkey="$SIGN_KEY" tag -s "$TAG" -F -
    say "Tag $TAG angelegt und signiert"
else
    printf 'syschecker %s\n\n%s\n' "$VERSION" "$NOTES" | git tag -a "$TAG" -F -
    say "Tag $TAG angelegt (nicht signiert – signieren und hochladen: sh tools/sign-release.sh $VERSION)"
fi

mkdir -p dist
git archive --format=tar --prefix="syschecker-$VERSION/" "$TAG" | gzip -n > "dist/syschecker-$VERSION.tar.gz"
say "dist/syschecker-$VERSION.tar.gz"

if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    say "Docker-Image bauen"
    docker build -t "syschecker:$VERSION" .
    if [ -n "$IMAGE" ]; then
        docker tag "syschecker:$VERSION" "$IMAGE:$VERSION"
        docker tag "syschecker:$VERSION" "$IMAGE:latest"
        if [ "$PUSH" = 1 ]; then
            docker push "$IMAGE:$VERSION"
            docker push "$IMAGE:latest"
        fi
    fi
else
    echo "(Docker nicht verfügbar – kein Image gebaut; die Installationen bauen es beim Update selbst)"
fi

SBOM="dist/syschecker-$VERSION.cdx.json"
if command -v docker >/dev/null 2>&1 && docker image inspect "syschecker:$VERSION" >/dev/null 2>&1; then
    docker run --rm "syschecker:$VERSION" syschecker-server sbom > "$SBOM"
    say "SBOM aus dem Image: $SBOM"
else
    PYTHONPATH=server python3 -m syschecker_server.sbom --no-os --out "$SBOM"
    say "SBOM aus der lokalen Umgebung (ohne Betriebssystem-Pakete): $SBOM"
fi

(cd dist && sha256sum "syschecker-$VERSION.tar.gz" "syschecker-$VERSION.cdx.json" > SHA256SUMS)
if [ -n "$SIGN_KEY" ]; then
    rm -f dist/SHA256SUMS.sig
    ssh-keygen -Y sign -f "$SIGN_KEY" -n syschecker-release dist/SHA256SUMS
    say "dist/SHA256SUMS und dist/SHA256SUMS.sig (signiert)"
else
    say "dist/SHA256SUMS (nicht signiert)"
fi

say "Fertig. Jetzt veröffentlichen:  git push origin HEAD --tags  – und dist/* ans GitHub-Release hängen"
