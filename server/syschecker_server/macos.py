"""macOS-Clients: Installationsskript und Downloads des macOS-Agents (JavaScript for Automation, LaunchDaemon).

macOS gibt es in syschecker nur als Client (Arbeitsplätze, Notebooks). Der Agent braucht nichts außer dem, was macOS
mitbringt (osascript, curl, softwareupdate, system_profiler). Verteilung von Hand (curl … | sudo sh) oder per MDM
(Jamf, Intune, Mosyle, Kandji …) mit demselben Befehl als Skript.
"""

from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import PlainTextResponse, Response

from . import i18n, signing
from .deps import get_settings
from .provisioning import base_url, ca_pem

router = APIRouter(include_in_schema=False)
LABEL = "de.syschecker.agent"


def sh_quote(value: str) -> str:
    return "'" + str(value).replace("'", "'\\''") + "'"


INSTALL = r"""#!/bin/sh
# syschecker: macOS-Agent installieren, aktualisieren oder entfernen – von syschecker erzeugt.
#
#   Neu registrieren:  curl -fsSL __SERVER_RAW__/macos/install.sh | sudo sh -s -- --token <Client-Token>
#   Aktualisieren:     curl -fsSL __SERVER_RAW__/macos/install.sh | sudo sh          (behält die Registrierung)
#   Entfernen:         curl -fsSL __SERVER_RAW__/macos/install.sh | sudo sh -s -- --uninstall
#
# Der Agent läuft als LaunchDaemon „__LABEL__“ unter root, meldet sich per HTTPS beim Server und braucht
# keinen offenen Port. Per MDM (Jamf, Intune …): dieses Skript mit den Parametern „--token <Client-Token>“ verteilen.
set -eu
SERVER=__SERVER__
PUBKEY=__PUBKEY__        # öffentlicher Schlüssel für signierte Agent-Updates
CA_PEM=__CA_PEM__
DIR="${SYSCHECKER_DIR:-/Library/Application Support/syschecker}"
PLIST="${SYSCHECKER_PLIST:-/Library/LaunchDaemons/__LABEL__.plist}"
CONF="$DIR/agent.json"
TOKEN=''
UNINSTALL=0
while [ $# -gt 0 ]; do
    case "$1" in
        --token) TOKEN="${2:-}"; shift 2 ;;
        --uninstall) UNINSTALL=1; shift ;;
        *) echo "Unbekannter Parameter: $1" >&2; exit 2 ;;
    esac
done
[ "$(id -u)" = 0 ] || { echo 'Bitte mit sudo ausführen' >&2; exit 1; }
[ "$(uname -s)" = Darwin ] || { echo 'Nur für macOS' >&2; exit 1; }

if [ "$UNINSTALL" = 1 ]; then
    launchctl bootout system "$PLIST" 2>/dev/null || true
    rm -f "$PLIST"
    rm -rf "$DIR"
    echo 'syschecker-Agent entfernt. Den Mac in syschecker unter Clients entfernen.'
    exit 0
fi

major=$(sw_vers -productVersion | cut -d. -f1)
[ "$major" -ge 12 ] || { echo "macOS $(sw_vers -productVersion) wird nicht unterstützt (ab macOS 12)" >&2; exit 1; }

mkdir -p "$DIR/jobs"
chmod 700 "$DIR" "$DIR/jobs"
if [ -n "$CA_PEM" ]; then printf '%s\n' "$CA_PEM" > "$DIR/ca.crt"; fi
fetch() {
    if [ -f "$DIR/ca.crt" ]; then curl -fsS --max-time 120 --cacert "$DIR/ca.crt" "$@"; else curl -fsS --max-time 120 "$@"; fi
}
json() { plutil -extract "$1" raw -o - "$2" 2>/dev/null || true; }

# Agent laden
fetch -o "$DIR/syschecker-agent.js.new" "$SERVER/macos/syschecker-agent.js"
osacompile -l JavaScript -o /dev/null "$DIR/syschecker-agent.js.new" || { echo 'Agent-Datei fehlerhaft' >&2; exit 1; }
chmod 600 "$DIR/syschecker-agent.js.new"
mv -f "$DIR/syschecker-agent.js.new" "$DIR/syschecker-agent.js"

old_token=''; old_key=''; host_id=''; machine_id=''; url_prev=''
if [ -f "$CONF" ]; then
    old_token=$(json token "$CONF"); old_key=$(json update_pubkey "$CONF"); host_id=$(json host_id "$CONF")
    machine_id=$(json machine_id "$CONF"); url_prev=$(json server_url_previous "$CONF")
fi
[ -n "$machine_id" ] || machine_id="mac-$(ioreg -rd1 -c IOPlatformExpertDevice | awk -F'"' '/IOPlatformUUID/{print tolower($4)}')"
token="$old_token"
# Update-Schlüssel nur ergänzen, nie still austauschen
key="${old_key:-$PUBKEY}"

if [ -n "$TOKEN" ]; then
    name=$(scutil --get LocalHostName 2>/dev/null || hostname -s)
    name=$(printf '%s' "$name" | tr 'A-Z' 'a-z' | tr -cd 'a-z0-9.-')
    umask 077
    printf '{"enroll_token": "%s", "machine_id": "%s", "hostname": "%s", "previous_token": "%s"}' \
        "$(printf '%s' "$TOKEN" | tr -cd 'A-Za-z0-9_.-')" "$machine_id" "$name" "$old_token" > "$DIR/.enroll.json"
    fetch -X POST -H 'Content-Type: application/json' --data-binary @"$DIR/.enroll.json" \
        "$SERVER/api/v1/agent/enroll" -o "$DIR/.enroll-response.json"
    rm -f "$DIR/.enroll.json"
    token=$(json agent_token "$DIR/.enroll-response.json")
    host_id=$(json host_id "$DIR/.enroll-response.json")
    pending=$(json pending "$DIR/.enroll-response.json")
    rm -f "$DIR/.enroll-response.json"
    [ -n "$token" ] || { echo 'Registrierung fehlgeschlagen' >&2; exit 1; }
    if [ "$pending" = true ] || [ "$pending" = 1 ]; then echo 'Registriert – wartet auf Freigabe durch einen Admin (Clients → Freigabe).'
    else echo "Registriert als Host $host_id."; fi
elif [ -z "$token" ]; then
    echo 'Noch nicht registriert: mit --token <Client-Token> aufrufen' >&2
    exit 1
fi

fp=''
[ -z "$key" ] || fp=$(printf '%s' "$key" | shasum -a 256 | cut -c1-16)
ca=''
[ ! -f "$DIR/ca.crt" ] || ca="$DIR/ca.crt"
umask 077
cat > "$CONF" <<JSON
{"server_url": "$SERVER", "server_url_previous": "$url_prev", "token": "$token", "host_id": "$host_id",
 "machine_id": "$machine_id", "update_pubkey": "$key", "update_key_fp": "$fp", "ca_file": "$ca"}
JSON
chmod 600 "$CONF"

cat > "$PLIST" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>__LABEL__</string>
  <key>ProgramArguments</key>
  <array><string>/usr/bin/osascript</string><string>-l</string><string>JavaScript</string>
    <string>$DIR/syschecker-agent.js</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>30</integer>
  <key>ProcessType</key><string>Background</string>
  <key>StandardErrorPath</key><string>$DIR/launchd.log</string>
</dict>
</plist>
PLIST
chmod 644 "$PLIST"
chown root:wheel "$PLIST"
launchctl bootout system "$PLIST" 2>/dev/null || true
launchctl bootstrap system "$PLIST"
launchctl enable system/__LABEL__
echo "syschecker-Agent läuft (launchctl print system/__LABEL__, Protokoll: $DIR/agent.log)."
"""


def install_sh(server_url: str, ca: str = "", pubkey: str = "") -> str:
    server = server_url.rstrip("/")
    return (INSTALL.replace("__SERVER_RAW__", server).replace("__SERVER__", sh_quote(server))
            .replace("__PUBKEY__", sh_quote(pubkey.strip())).replace("__CA_PEM__", sh_quote(ca.strip()))
            .replace("__LABEL__", LABEL))


def oneliner(server_url: str, token: str) -> str:
    return f"curl -fsSL {server_url.rstrip('/')}/macos/install.sh | sudo sh -s -- --token {token}"


@router.get("/macos/install.sh")
def install_download(request: Request):
    """Installationsskript des macOS-Agents (öffentlich wie install.sh – das Token kommt als Parameter)."""
    text = install_sh(base_url(request), ca_pem(request), signing.macos_release(request.app.state.settings)["pubkey"])
    return Response(i18n.script(text), media_type="text/x-shellscript; charset=utf-8")


@router.get("/macos/syschecker-agent.js")
def agent_download(settings=Depends(get_settings)):
    """macOS-Agent – byte-genau wie signiert."""
    path = Path(settings.agent_dir) / signing.MAC_AGENT_FILE
    if not path.is_file():
        raise HTTPException(status_code=404, detail="Agent-Datei nicht gefunden (SYSCHECKER_AGENT_DIR prüfen)")
    return Response(path.read_bytes(), media_type="text/javascript; charset=utf-8")


@router.get("/macos/syschecker-agent.js.sig")
def agent_signature(settings=Depends(get_settings)):
    """Ed25519-Signatur (Base64) des macOS-Agents – derselbe Schlüssel wie bei Linux und Windows."""
    rel = signing.macos_release(settings)
    if not rel["sig"]:
        raise HTTPException(status_code=404, detail=rel["error"] or "keine Signatur")
    return PlainTextResponse(rel["sig"] + "\n")


@router.get("/macos/agent-version")
def agent_version(settings=Depends(get_settings)):
    """Aktuelle Version des macOS-Agents (öffentlich, kein Geheimnis)."""
    return {"version": signing.macos_release(settings).get("version") or ""}
