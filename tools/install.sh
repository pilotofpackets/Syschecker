#!/bin/sh
# syschecker für den echten Betrieb installieren (mit HTTPS) – ein Befehl.
#
#   cd syschecker && sudo sh tools/install.sh
#
# Was passiert:
#   1. Docker wird installiert, falls es fehlt (offizielles Installationsskript von get.docker.com)
#   2. Name des Servers: DNS-Name, sonst die IP-Adresse (fragt nach, Vorschlag mit Enter übernehmen)
#   3. Zertifikat: liegt schon eins in deploy/tls/ (server.crt + server.key, z. B. aus eurer Firmen-CA), wird es
#      genommen – sonst legt das Skript eine eigene kleine CA an und stellt damit das Zertifikat aus. syschecker
#      gibt diese CA neuen Maschinen automatisch mit (install.sh, ISO, PXE, Proxmox).
#   4. deploy/.env mit Admin-Passwort wird angelegt, syschecker gebaut und gestartet
#   5. am Ende stehen Adresse, Benutzer und Passwort auf dem Bildschirm
#
# Erneut ausführen ist harmlos (z. B. nach git pull = Update): Einstellungen, Passwort, Zertifikat und Daten bleiben;
# ein vom Skript ausgestelltes Zertifikat, das in weniger als 30 Tagen abläuft, wird erneuert. Bestehende
# Installationen behalten ihren Zertifikats-Weg (Firmen-CA in deploy/tls/, Let's Encrypt oder Caddys eigene CA).
#
# Ohne Rückfragen:  sudo SYSCHECKER_NAME=syschecker.firma.lan sh tools/install.sh
# Let's Encrypt (nur öffentlicher DNS-Name, Port 80 von außen erreichbar):  sudo SYSCHECKER_TLS=auto sh tools/install.sh
set -eu

cd "$(dirname "$0")/.."
COMPOSE="docker compose -f deploy/docker-compose.yml"
ENV_FILE=deploy/.env
TLS=deploy/tls

say() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
fail() { printf '\n\033[31mFEHLER: %s\033[0m\n' "$*" >&2; exit 1; }
is_ip() { printf '%s' "$1" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$'; }
setenv() {      # Zeile KEY=wert in deploy/.env setzen (auskommentierte Vorlage ersetzen oder anhängen)
    if grep -q "^#\{0,1\}$1=" "$ENV_FILE"; then
        sed -i "s#^\#\{0,1\}$1=.*#$1=$2#" "$ENV_FILE"
    else
        printf '%s=%s\n' "$1" "$2" >>"$ENV_FILE"
    fi
}

[ "$(id -u)" = 0 ] || fail "Bitte mit sudo starten:  sudo sh tools/install.sh"
[ -f deploy/docker-compose.yml ] || fail "Bitte im Ordner der Installation starten (syschecker bzw. System-Checker)."

# -- 1. Docker ---------------------------------------------------------------------------------------------------
if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
    say "Docker wird installiert (dauert ein bis zwei Minuten) …"
    command -v curl >/dev/null 2>&1 || { apt-get update -q && apt-get install -y -q curl; }
    curl -fsSL https://get.docker.com | sh || fail "Docker konnte nicht installiert werden (Internet erreichbar?)"
fi
systemctl enable --now docker >/dev/null 2>&1 || true
command -v openssl >/dev/null 2>&1 || { apt-get update -q && apt-get install -y -q openssl; } \
    || fail "openssl fehlt (apt install openssl)"

# -- 2. Name -----------------------------------------------------------------------------------------------------
NAME="${SYSCHECKER_NAME:-}"
if [ -z "$NAME" ] && [ -f "$ENV_FILE" ]; then
    NAME=$(sed -n 's/^SYSCHECKER_DOMAIN=//p' "$ENV_FILE" | head -n1)
    [ "$NAME" = "syschecker.example.lan" ] && NAME=""
fi
if [ -z "$NAME" ]; then
    IP=$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -n1)
    [ -n "$IP" ] || IP=$(hostname -I 2>/dev/null | awk '{print $1}')
    FQDN=$(hostname -f 2>/dev/null || true)
    case "$FQDN" in *.*) SUGGEST="$FQDN" ;; *) SUGGEST="$IP" ;; esac
    if [ -t 0 ]; then
        printf '\nUnter welchem Namen erreichen Browser und Maschinen diesen Server?\n'
        printf 'Am besten ein DNS-Name (z. B. syschecker.firma.lan), sonst die IP-Adresse.\n'
        printf 'Name [%s]: ' "$SUGGEST"
        read -r NAME || NAME=""
    fi
    NAME="${NAME:-$SUGGEST}"
fi
[ -n "$NAME" ] || fail "Kein Name gefunden. Selbst angeben:  sudo SYSCHECKER_NAME=syschecker.firma.lan sh tools/install.sh"
printf '%s' "$NAME" | grep -Eq '^[A-Za-z0-9.-]+$' || fail "Ungültiger Name: $NAME"

# -- 3. Einstellungen --------------------------------------------------------------------------------------------
if [ -f "$ENV_FILE" ]; then
    say "Vorhandene Einstellungen werden weiterverwendet ($ENV_FILE)"
    PASSWORD=$(sed -n 's/^SYSCHECKER_ADMIN_PASSWORD=//p' "$ENV_FILE" | head -n1)
else
    PASSWORD=$(tr -dc 'A-HJ-NP-Za-km-z2-9' </dev/urandom | head -c 16)
    cp deploy/.env.example "$ENV_FILE"
    setenv SYSCHECKER_ADMIN_PASSWORD "$PASSWORD"
    chmod 600 "$ENV_FILE"
fi
setenv SYSCHECKER_DOMAIN "$NAME"
CUR_URL=$(sed -n 's/^SYSCHECKER_PUBLIC_URL=//p' "$ENV_FILE" | head -n1)
case "$CUR_URL" in ""|*example.lan*|"https://$NAME"*) setenv SYSCHECKER_PUBLIC_URL "https://$NAME" ;; esac

# -- 4. Zertifikat -----------------------------------------------------------------------------------------------
mkdir -p "$TLS"
MODE="${SYSCHECKER_TLS:-}"
OWN_CA=""
OLD_MODE=$(sed -n 's/^SYSCHECKER_TLS_MODE=//p' "$ENV_FILE" | head -n1)
if [ -z "$MODE" ] && [ "$OLD_MODE" = internal ]; then
    say "Bisheriges Zertifikat (Caddys eigene CA) bleibt"       # bestehende Agents vertrauen genau dieser CA
elif [ "$MODE" = auto ] || { [ -z "$MODE" ] && [ "$OLD_MODE" = auto ]; }; then
    is_ip "$NAME" && fail "Let's Encrypt geht nur mit einem öffentlichen DNS-Namen, nicht mit einer IP-Adresse."
    setenv SYSCHECKER_TLS_MODE auto
    sed -i 's#^SYSCHECKER_CA_FILE=#\#SYSCHECKER_CA_FILE=#' "$ENV_FILE"
elif [ -f "$TLS/server.crt" ] && [ -f "$TLS/server.key" ] && [ ! -f "$TLS/.syschecker-ca" ]; then
    say "Zertifikat aus $TLS/ wird verwendet"
    setenv SYSCHECKER_TLS_MODE files
    if [ -f "$TLS/ca.crt" ]; then setenv SYSCHECKER_CA_FILE /tls/ca.crt; fi
else
    OWN_CA=1
    if [ ! -f "$TLS/ca.key" ]; then
        say "Eigene kleine CA wird angelegt ($TLS/ca.crt, 10 Jahre gültig)"
        openssl req -x509 -newkey rsa:3072 -nodes -days 3650 -subj "/CN=syschecker CA $NAME" \
            -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
            -keyout "$TLS/ca.key" -out "$TLS/ca.crt" 2>/dev/null
        chmod 600 "$TLS/ca.key"
        touch "$TLS/.syschecker-ca"       # Merker: Zertifikat stammt von diesem Skript (darf erneuert werden)
    fi
    renew=""
    [ -f "$TLS/server.crt" ] || renew=1
    if [ -z "$renew" ] && ! openssl x509 -in "$TLS/server.crt" -noout -checkend 2592000 >/dev/null 2>&1; then renew=1; fi
    if [ -z "$renew" ] && ! openssl x509 -in "$TLS/server.crt" -noout -text 2>/dev/null | grep -q "[:]$NAME\b"; then
        renew=1                           # Name hat sich geändert
    fi
    if [ -n "$renew" ]; then
        say "Zertifikat für $NAME wird ausgestellt (gültig 825 Tage)"
        if is_ip "$NAME"; then SAN="IP:$NAME"; else SAN="DNS:$NAME"; fi
        openssl req -newkey rsa:3072 -nodes -subj "/CN=$NAME" -keyout "$TLS/server.key" -out "$TLS/server.csr" 2>/dev/null
        printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n' "$SAN" >"$TLS/server.ext"
        openssl x509 -req -in "$TLS/server.csr" -CA "$TLS/ca.crt" -CAkey "$TLS/ca.key" -CAcreateserial \
            -days 825 -sha256 -extfile "$TLS/server.ext" -out "$TLS/server.crt" 2>/dev/null
        rm -f "$TLS/server.csr" "$TLS/server.ext"
        chmod 644 "$TLS/server.crt" "$TLS/ca.crt"
        chmod 600 "$TLS/server.key"
    fi
    setenv SYSCHECKER_TLS_MODE files
    setenv SYSCHECKER_CA_FILE /tls/ca.crt
fi

# -- 5. Starten --------------------------------------------------------------------------------------------------
say "syschecker wird gebaut und gestartet (beim ersten Mal einige Minuten) …"
$COMPOSE up -d --build --remove-orphans

say "Warte, bis syschecker antwortet …"
if is_ip "$NAME"; then CHECK="https://$NAME/healthz"; RESOLVE=""; else
    CHECK="https://$NAME/healthz"; RESOLVE="--resolve $NAME:443:127.0.0.1"; fi
i=0
# shellcheck disable=SC2086
until curl -fsSk --noproxy "*" $RESOLVE "$CHECK" >/dev/null 2>&1; do
    i=$((i + 1))
    [ $i -lt 90 ] || fail "syschecker antwortet nicht. Protokoll ansehen:  sudo $COMPOSE logs --tail 50"
    sleep 2
done

FP=""
[ -f "$TLS/ca.crt" ] && FP=$(openssl x509 -in "$TLS/ca.crt" -noout -fingerprint -sha256 | sed 's/^.*=//')

cat <<DONE

  ┌──────────────────────────────────────────────────────────────┐
     syschecker läuft!

     Im Browser öffnen:  https://$NAME
     Benutzer:           admin
     Passwort:           $PASSWORD
  └──────────────────────────────────────────────────────────────┘

  Das Passwort steht auch in $(pwd)/$ENV_FILE (gilt nur beim allerersten Start).
DONE
if [ -n "$OWN_CA" ]; then
    cat <<DONE

  Zertifikat: syschecker hat eine eigene CA angelegt. Damit der Browser nicht warnt,
  einmal deren Zertifikat importieren:  https://$NAME/ca.crt
  (Fingerprint SHA-256: $FP)
  Neue Maschinen bekommen die CA von syschecker automatisch mitgeliefert.
  Den Schlüssel $(pwd)/$TLS/ca.key gut aufheben (er ist auch im Backup nicht enthalten).
DONE
fi
cat <<DONE

  Weiter geht es in syschecker unter  Verwaltung → Einrichtung (Schritt für Schritt).
  Updates: in syschecker unter  Verwaltung → syschecker aktualisieren  (einmal den Updater einrichten)
           oder von Hand:  git pull && sudo sh tools/install.sh

  Nützlich:
    Protokoll ansehen:   sudo $COMPOSE logs -f        (Strg+C beendet)
    Neu starten:         sudo $COMPOSE restart
    Passwort vergessen:  sudo $COMPOSE exec web syschecker-server reset-password admin

DONE
