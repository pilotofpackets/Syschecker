#!/bin/sh
# syschecker zum Ausprobieren auf einer Test-VM installieren – ein Befehl, keine Vorkenntnisse nötig.
#
#   cd syschecker && sudo sh tools/test-install.sh
#
# Was passiert:
#   1. Docker wird installiert, falls es fehlt (offizielles Installationsskript von get.docker.com)
#   2. die Adresse dieser VM wird ermittelt und ein Admin-Passwort erzeugt (deploy/.env.test)
#   3. syschecker wird gebaut und gestartet – ohne HTTPS, Port 8000 (nur fürs Testnetz!)
#   4. am Ende stehen Adresse, Benutzer und Passwort auf dem Bildschirm
# Erneut ausführen ist harmlos: Passwort und Daten bleiben erhalten.
set -eu

cd "$(dirname "$0")/.."
COMPOSE="docker compose -f deploy/docker-compose.test.yml"
ENV_FILE=deploy/.env.test

say() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
fail() { printf '\n\033[31mFEHLER: %s\033[0m\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || fail "Bitte mit sudo starten:  sudo sh tools/test-install.sh"
[ -f deploy/docker-compose.test.yml ] || fail "Bitte im Ordner der Installation starten (syschecker bzw. System-Checker)."

if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
    say "Docker wird installiert (dauert ein bis zwei Minuten) …"
    command -v curl >/dev/null 2>&1 || { apt-get update -q && apt-get install -y -q curl; }
    curl -fsSL https://get.docker.com | sh || fail "Docker konnte nicht installiert werden (Internet erreichbar?)"
fi
systemctl enable --now docker >/dev/null 2>&1 || true

IP="${SYSCHECKER_IP:-}"
if [ -z "$IP" ]; then
    # Adresse, über die diese VM ins Netz geht (die anderen Maschinen erreichen sie darüber)
    IP=$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -n1)
fi
[ -n "$IP" ] || IP=$(hostname -I 2>/dev/null | awk '{print $1}')
[ -n "$IP" ] || fail "IP-Adresse nicht gefunden. Selbst angeben:  sudo SYSCHECKER_IP=192.168.1.50 sh tools/test-install.sh"

if [ -f "$ENV_FILE" ]; then
    say "Vorhandene Einstellungen werden weiterverwendet ($ENV_FILE)"
    PASSWORD=$(sed -n 's/^SYSCHECKER_ADMIN_PASSWORD=//p' "$ENV_FILE")
    sed -i "s#^SYSCHECKER_PUBLIC_URL=.*#SYSCHECKER_PUBLIC_URL=http://$IP:8000#" "$ENV_FILE"
else
    PASSWORD=$(tr -dc 'A-HJ-NP-Za-km-z2-9' </dev/urandom | head -c 16)
    cat >"$ENV_FILE" <<CONF
# Erzeugt von tools/test-install.sh – NUR für Tests (kein HTTPS)
SYSCHECKER_PUBLIC_URL=http://$IP:8000
SYSCHECKER_ADMIN_USER=admin
SYSCHECKER_ADMIN_PASSWORD=$PASSWORD
CONF
    chmod 600 "$ENV_FILE"
fi

say "syschecker wird gebaut und gestartet (beim ersten Mal einige Minuten) …"
$COMPOSE up -d --build

say "Warte, bis syschecker antwortet …"
i=0
until curl -fsS "http://127.0.0.1:8000/healthz" >/dev/null 2>&1; do
    i=$((i + 1))
    [ $i -lt 60 ] || fail "syschecker startet nicht. Protokoll ansehen:  sudo $COMPOSE logs --tail 50"
    sleep 2
done

cat <<DONE

  ┌──────────────────────────────────────────────────────────────┐
     syschecker läuft!

     Im Browser öffnen:  http://$IP:8000
     Benutzer:           admin
     Passwort:           $PASSWORD
  └──────────────────────────────────────────────────────────────┘

  Das Passwort steht auch in $(pwd)/$ENV_FILE.
  Hinweis: Es gilt nur beim allerersten Start. Änderst du es später in
  syschecker, steht hier noch das alte.

  Nützlich:
    Protokoll ansehen:   sudo $COMPOSE logs -f        (Strg+C beendet)
    Stoppen:             sudo $COMPOSE down
    Neu starten:         sudo $COMPOSE restart
    Alles löschen:       sudo $COMPOSE down -v        (Achtung: alle Daten weg)

DONE
