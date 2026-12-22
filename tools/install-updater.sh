#!/bin/sh
# syschecker-Updater auf dem syschecker-Host einrichten (systemd-Timer, jede Minute) – als root im Ordner der
# Installation. Den Befehl mit Adresse und Token zeigt syschecker unter Verwaltung → syschecker aktualisieren:
#
#   cd System-Checker && sudo sh tools/install-updater.sh --url https://syschecker.firma.lan --token upd_…
#
# Optional: --mode compose|systemd (sonst erkannt), --compose-file deploy/docker-compose.yml, --venv /opt/…/venv,
#           --service syschecker-server, --ca deploy/tls/ca.crt,
#
# Signierte Releases: Den Release-Schlüssel hinterlegst du in syschecker auf derselben Seite, der Updater übernimmt ihn
# von selbst. Später ändern geht nur hier auf dem Host (Adresse und Token bleiben, wie sie sind):
#   sudo sh tools/install-updater.sh --signer "ssh-ed25519 AAAA…"     diesem Schlüssel vertrauen (ersetzt die alten)
#   sudo sh tools/install-updater.sh --signers datei                  mehrere, Format allowed_signers
#
# Entfernen: systemctl disable --now syschecker-updater.timer; rm /etc/systemd/system/syschecker-updater.*
#            /etc/syschecker-updater.conf
set -eu

fail() { printf 'FEHLER: %s\n' "$*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || fail "Bitte mit sudo starten"
cd "$(dirname "$0")/.."
REPO_DIR=$(pwd)
[ -d .git ] || fail "Kein Git-Repository – der Updater braucht eine Installation aus dem Repository (git clone)"

URL=""; TOKEN=""; MODE=""; COMPOSE_FILE=""; VENV=""; SERVICE=""; CA=""; SIGNERS=""; SIGNER=""
CONF=/etc/syschecker-updater.conf
old() { [ -f "$CONF" ] && sed -n "s/^$1=//p" "$CONF" | tail -n1; }
while [ $# -gt 0 ]; do
    case "$1" in
        --url) URL=$2; shift 2 ;;
        --token) TOKEN=$2; shift 2 ;;
        --mode) MODE=$2; shift 2 ;;
        --compose-file) COMPOSE_FILE=$2; shift 2 ;;
        --venv) VENV=$2; shift 2 ;;
        --service) SERVICE=$2; shift 2 ;;
        --ca) CA=$2; shift 2 ;;
        --signers) SIGNERS=$2; shift 2 ;;
        --signer) SIGNER=$2; shift 2 ;;
        *) fail "Unbekannte Option: $1" ;;
    esac
done
# schon eingerichtet: was nicht angegeben ist, bleibt
if [ -f "$CONF" ]; then
    [ -n "$URL" ] || URL=$(old URL)
    [ -n "$TOKEN" ] || TOKEN=$(old TOKEN)
    [ -n "$MODE" ] || { MODE=$(old MODE); COMPOSE_FILE=${COMPOSE_FILE:-$(old COMPOSE_FILE)}; VENV=${VENV:-$(old VENV)}; }
    [ -n "$CA" ] || CA=$(old CA_FILE)
    [ -n "$SERVICE" ] || SERVICE=$(old SERVICE)
fi
SERVICE=${SERVICE:-syschecker-server}
[ -n "$URL" ] && [ -n "$TOKEN" ] || fail "--url und --token angeben (Verwaltung → syschecker aktualisieren)"
case "$TOKEN" in upd_*) ;; *) fail "Das Token beginnt mit upd_ – unter Verwaltung → syschecker aktualisieren erzeugen" ;; esac

command -v python3 >/dev/null 2>&1 || { apt-get update -q && apt-get install -y -q python3; } \
    || fail "python3 fehlt und ließ sich nicht installieren"
command -v git >/dev/null 2>&1 || fail "git fehlt"

# Wie läuft syschecker? Docker Compose (deploy/.env bzw. .env.test) oder systemd-Dienst mit venv
if [ -z "$MODE" ]; then
    if [ -n "$COMPOSE_FILE" ] || { command -v docker >/dev/null 2>&1 && { [ -f deploy/.env ] || [ -f deploy/.env.test ]; }; }; then
        MODE=compose
    elif systemctl cat "$SERVICE" >/dev/null 2>&1; then
        MODE=systemd
    else
        fail "Nicht erkannt, wie syschecker läuft – --mode compose oder --mode systemd angeben"
    fi
fi
if [ "$MODE" = compose ] && [ -z "$COMPOSE_FILE" ]; then
    if [ -f deploy/.env ]; then COMPOSE_FILE=deploy/docker-compose.yml; else COMPOSE_FILE=deploy/docker-compose.test.yml; fi
fi
if [ "$MODE" = systemd ] && [ -z "$VENV" ]; then
    # venv aus ExecStart des Dienstes (…/venv/bin/syschecker-server)
    VENV=$(systemctl cat "$SERVICE" 2>/dev/null | sed -n 's#^ExecStart=\([^ ]*\)/bin/[^ ]*.*#\1#p' | head -n1)
    [ -n "$VENV" ] || fail "venv des Dienstes $SERVICE nicht gefunden – --venv angeben"
fi
[ -z "$CA" ] && [ -f deploy/tls/ca.crt ] && CA="$REPO_DIR/deploy/tls/ca.crt"

ALLOWED_SIGNERS=$(old ALLOWED_SIGNERS || true)          # erneutes Einrichten schaltet die Prüfung nie ab
if [ -n "$SIGNER" ]; then
    printf '%s\n' "$SIGNER" | grep -Eq '^(sk-)?(ssh|ecdsa)-[a-z0-9@.-]+ AAAA[A-Za-z0-9+/=]+( .*)?$' \
        || fail "--signer erwartet einen öffentlichen SSH-Schlüssel (ssh-ed25519 AAAA…)"
    printf 'release@syschecker namespaces="git,syschecker-release" %s\n' "$SIGNER" > /etc/syschecker-release-signers
    chmod 644 /etc/syschecker-release-signers
    ALLOWED_SIGNERS=/etc/syschecker-release-signers
elif [ -n "$SIGNERS" ]; then
    [ -f "$SIGNERS" ] || fail "Datei $SIGNERS nicht gefunden"
    grep -q 'ssh-' "$SIGNERS" || fail "$SIGNERS enthält keinen SSH-Schlüssel (je Zeile: release@syschecker ssh-ed25519 AAAA…)"
    install -m 644 "$SIGNERS" /etc/syschecker-release-signers
    ALLOWED_SIGNERS=/etc/syschecker-release-signers
fi

umask 077
cat > /etc/syschecker-updater.conf <<CONF
# syschecker-Updater (tools/install-updater.sh) – enthält das Updater-Token
REPO_DIR=$REPO_DIR
URL=$URL
TOKEN=$TOKEN
MODE=$MODE
COMPOSE_FILE=$COMPOSE_FILE
VENV=$VENV
SERVICE=$SERVICE
CA_FILE=$CA
ALLOWED_SIGNERS=$ALLOWED_SIGNERS
CONF
chmod 600 /etc/syschecker-updater.conf
umask 022

cat > /etc/systemd/system/syschecker-updater.service <<UNIT
[Unit]
Description=syschecker-Updater: Releases melden, angeforderte Updates einspielen
After=network-online.target docker.service
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/bin/env python3 $REPO_DIR/tools/syschecker-updater.py
TimeoutStartSec=2h
UNIT
cat > /etc/systemd/system/syschecker-updater.timer <<'UNIT'
[Unit]
Description=syschecker-Updater jede Minute

[Timer]
OnBootSec=1min
OnUnitInactiveSec=1min
AccuracySec=10s

[Install]
WantedBy=timers.target
UNIT
systemctl daemon-reload
systemctl enable --now syschecker-updater.timer >/dev/null

echo "Updater eingerichtet ($MODE). Erster Lauf:"
if python3 "$REPO_DIR/tools/syschecker-updater.py"; then
    echo "OK – syschecker zeigt verfügbare Releases unter Verwaltung → syschecker aktualisieren."
else
    echo "Der erste Lauf ist fehlgeschlagen (siehe oben). Später: journalctl -u syschecker-updater -n 50"
fi
