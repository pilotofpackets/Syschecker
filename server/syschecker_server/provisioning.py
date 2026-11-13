"""Zero-Touch-Provisionierung.

Drei Wege, alle an ein Profil gebunden und mit automatischer Agent-Registrierung:

* Installer-Konfiguration je Distribution (installers.py): Ubuntu Autoinstall,
  Debian Preseed, Kickstart für Rocky/Alma/RHEL/Fedora – genutzt von ISO/USB und PXE
* iPXE-Bootskripte inkl. Schutz vor Installationsschleifen
* cloud-init user-data für VMs aus Cloud-Images (z. B. Proxmox `cicustom`)
* install.sh für bereits laufende Maschinen

Alle Endpunkte sind durch das Registrierungs-Token im Pfad bzw. Query geschützt.
"""

from __future__ import annotations

import hmac
import re
import shlex
from pathlib import Path

import yaml
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import FileResponse, PlainTextResponse

from . import enrollment, hostplan, i18n, installers, signing
from .db import Database, normalize_mac
from .deps import get_db, get_settings
from .installers import admin_group, password_hash_for, username_for

router = APIRouter()

HOSTNAME_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
TEXT = "text/plain; charset=utf-8"


# --------------------------------------------------------------------------
# Hilfsfunktionen
# --------------------------------------------------------------------------

def check_token(db: Database, token: str, profile: str | None = None, entry: bool = False) -> dict | None:
    """Globales Registrierungs-Token (nur wenn nicht abgeschaltet) oder ein noch gültiges Bauplan-Token (liefert
    dann den Bauplan). Ein Bauplan-Token gilt nur für das Profil seines Bauplans – sonst könnte man mit einem
    Bauplan-Token die Installationsdaten (Passwort-Hash, Ubuntu-Pro-Token) beliebiger Profile abrufen."""
    expected = db.get_setting("enroll_token") or ""
    if token and expected and hmac.compare_digest(token, expected):
        if not enrollment.global_enroll_enabled(db) and not entry:
            # abgeschaltet: nur der PXE-Einstieg (steht fest in der DHCP-Konfiguration) bleibt erreichbar und
            # verweist auf das Bauplan-Token der Maschine – keine Profile, Passwort-Hashes oder Installer-Daten
            raise HTTPException(status_code=403, detail="Globales Registrierungs-Token ist abgeschaltet")
        return None
    row = db.plan_by_token(token)
    if row:
        if profile is not None and profile != (row["plan"].get("profile") or ""):
            raise HTTPException(status_code=403, detail="Token gilt nicht für dieses Profil")
        return row
    raise HTTPException(status_code=403, detail="Ungültiges Token")


def render_token(row: dict | None, token: str) -> str:
    """Token, das in Installer-Konfiguration und late.sh landet: bevorzugt das Einmal-Token des Bauplans,
    damit die Maschine sich auch bei gesperrtem globalem Token registrieren kann."""
    return (row or {}).get("enroll_token") or token


def base_url(request: Request) -> str:
    """Öffentliche (HTTPS-)Adresse für Agents, Agent-Code und Web."""
    configured = request.app.state.settings.public_url
    return configured or str(request.base_url).rstrip("/")


def prov_url(request: Request) -> str:
    """Adresse für Boot-Dateien und Installer-Konfiguration (darf HTTP im Installationsnetz sein)."""
    return request.app.state.settings.provisioning_url or base_url(request)


def ca_pem(request: Request) -> str:
    return request.app.state.settings.ca_pem()


def get_profile_or_404(db: Database, name: str) -> dict:
    profile = db.get_profile(name)
    if not profile:
        raise HTTPException(status_code=404, detail=f"Profil '{name}' nicht gefunden")
    return profile


def default_profile_name(db: Database) -> str | None:
    name = db.get_setting("default_profile")
    if name and db.get_profile(name):
        return name
    profiles = db.list_profiles()
    return profiles[0]["name"] if profiles else None


def sanitize_hostname(name: str) -> str:
    name = re.sub(r"[^a-z0-9-]", "-", (name or "").lower()).strip("-")
    return name[:63].strip("-")


def resolve_hostname(db: Database, mac: str, profile: dict | None) -> str:
    machine = db.get_machine(mac) if mac else None
    if machine and HOSTNAME_RE.match(machine["hostname"]):
        return machine["hostname"]
    prefix = sanitize_hostname(((profile or {}).get("install") or {}).get("hostname_prefix") or "linux") or "linux"
    suffix = normalize_mac(mac).replace(":", "")[-6:] if normalize_mac(mac) else ""
    return f"{prefix}-{suffix}" if suffix else prefix


def iso_url_for(profile: dict, url: str) -> str:
    inst = profile.get("install") or {}
    if inst.get("iso_url"):
        return inst["iso_url"]
    return f"{url}/boot/{inst.get('netboot_path') or profile['name']}/live-server.iso"


def dump_cloud_config(data: dict) -> str:
    return "#cloud-config\n" + yaml.safe_dump(data, sort_keys=False, default_flow_style=False, allow_unicode=True,
                                              width=1000)


# --------------------------------------------------------------------------
# Generatoren (auch für Tests und Web-UI nutzbar)
# --------------------------------------------------------------------------

def render_autoinstall(profile: dict, url: str, token: str, hostname: str, mac: str, plan: dict | None = None) -> str:
    """Ubuntu-Autoinstall user-data (Subiquity, Ubuntu 22.04+)."""
    inst = profile.get("install") or {}
    keys = [k.strip() for k in inst.get("ssh_keys") or [] if k.strip()]
    packages = list(dict.fromkeys((inst.get("extra_packages") or []) + ((plan or {}).get("packages") or [])
                                  + ["curl", "python3"]))
    layout = inst.get("storage_layout") or "lvm"
    storage: dict = {"layout": {"name": layout}}
    if layout == "lvm" and inst.get("lvm_sizing_policy"):
        storage["layout"]["sizing-policy"] = inst["lvm_sizing_policy"]

    late = [
        f"curl -fsSL -o /tmp/syschecker-late.sh {shlex.quote(installers.late_url(url, token, profile, mac))}",
        "TARGET=/target sh /tmp/syschecker-late.sh",
    ]
    late += [c for c in inst.get("late_commands") or [] if c.strip()]
    username = username_for(profile)

    autoinstall: dict = {
        "version": 1,
        "interactive-sections": [],
        "locale": inst.get("locale") or "en_US.UTF-8",
        "keyboard": {"layout": inst.get("keyboard") or "us"},
        "timezone": inst.get("timezone") or "Etc/UTC",
        "refresh-installer": {"update": bool(inst.get("refresh_installer", False))},
        "storage": storage,
        "identity": {
            "hostname": hostname,
            "realname": username,
            "username": username,
            "password": password_hash_for(profile),
        },
        "ssh": {
            "install-server": True,
            "allow-pw": not keys,
            "authorized-keys": keys,
        },
        "packages": packages,
        "updates": inst.get("updates") or "security",
        "late-commands": late,
        # Bei USB/ISO ausschalten statt neu starten, sonst bootet der Stick erneut den Installer.
        "shutdown": "poweroff" if installers.powers_off(mac) else "reboot",
    }
    if hostplan.installer_network(plan):
        net_mac = mac if re.match(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$", mac or "") else plan.get("mac", "")
        autoinstall["network"] = hostplan.netplan_config(hostplan.installer_network(plan), net_mac)
    ntp = hostplan.desired_time(profile, plan)["servers"]
    if ntp:
        # an cloud-init des installierten Systems durchgereicht (erster Start)
        autoinstall["user-data"] = {"ntp": {"enabled": True, "servers": ntp}}
    if inst.get("ubuntu_pro_token"):
        autoinstall["ubuntu-pro"] = {"token": inst["ubuntu_pro_token"]}
    return dump_cloud_config({"autoinstall": autoinstall})


def render_cloud_init(profile: dict, url: str, token: str, ca: str = "") -> str:
    """cloud-init user-data für VMs aus Cloud-Images (Proxmox, KVM, OpenStack, Hetzner, ...)."""
    inst = profile.get("install") or {}
    keys = [k.strip() for k in inst.get("ssh_keys") or [] if k.strip()]
    pw = password_hash_for(profile)
    user = {
        "name": username_for(profile),
        "groups": [admin_group(profile)],
        "shell": "/bin/bash",
        "sudo": "ALL=(ALL) NOPASSWD:ALL" if inst.get("passwordless_sudo", True) else "ALL=(ALL) ALL",
        "lock_passwd": pw == "!",
        "ssh_authorized_keys": keys,
    }
    if pw != "!":
        user["passwd"] = pw
    packages = list(dict.fromkeys(
        (inst.get("extra_packages") or []) + (inst.get("vm_packages") or ["qemu-guest-agent"]) + ["curl"]))
    install_url = f"{url}/install.sh?token={token}&profile={profile['name']}"
    data: dict = {
        "locale": inst.get("locale") or "en_US.UTF-8",
        "timezone": inst.get("timezone") or "Etc/UTC",
        "keyboard": {"layout": inst.get("keyboard") or "us"},
        "users": [user],
        "ssh_pwauth": bool(pw != "!" and not keys),
        "package_update": True,
        "package_upgrade": bool(inst.get("upgrade_on_first_boot", True)),
        "packages": packages,
        "runcmd": [
            ["sh", "-c", "systemctl enable --now qemu-guest-agent 2>/dev/null || true"],
            ["sh", "-c", f"curl -fsSL {shlex.quote(install_url)} | sh"],
        ] + [["sh", "-c", c] for c in inst.get("late_commands") or [] if c.strip()],
        "final_message": "syschecker: Provisionierung abgeschlossen nach $UPTIME Sekunden",
    }
    if inst.get("ntp_servers"):
        data["ntp"] = {"enabled": True, "servers": list(inst["ntp_servers"])}
    if ca:
        # interne CA im System hinterlegen, damit install.sh und der Agent dem Server vertrauen
        data["ca_certs"] = {"trusted": [ca]}
    return dump_cloud_config(data)


def render_ipxe_boot(profile: dict, url: str, token: str, mac: str, hostname: str = "", plan: dict | None = None) -> str:
    if installers.installer(profile) == "cloud-init":
        return (f"#!ipxe\necho syschecker: Profil {profile['name']} ({profile.get('os_id')}) unterstützt keine "
                "Installation per PXE - boote lokal\nsleep 5\nexit\n")
    inst = profile.get("install") or {}
    netboot = f"{url}/boot/{inst.get('netboot_path') or profile['name']}"
    args = installers.ipxe_kernel_args(profile, url, token, mac, hostname or profile["name"],
                                       iso_url_for(profile, url), plan)
    extra = inst.get("kernel_params") or ""
    return "\n".join([
        "#!ipxe",
        f"# syschecker: {installers.installer(profile)} mit Profil {profile['name']}",
        f"echo syschecker: installiere Profil {profile['name']} ...",
        f"kernel {netboot}/vmlinuz initrd=initrd {args} {extra}".rstrip(),
        f"initrd --name initrd {netboot}/initrd",
        "boot",
        "",
    ])


def render_ipxe_menu(db: Database, url: str, token: str, mac: str) -> str:
    profiles = db.list_profiles()
    lines = [
        "#!ipxe",
        f"menu syschecker - unbekannte Maschine {mac or ''}",
        "item local Von lokaler Festplatte booten",
        "item --gap -- Installation (LOESCHT DIE FESTPLATTE):",
    ]
    for i, p in enumerate(profiles):
        lines.append(f"item p{i} {p['name']} {('- ' + p['description']) if p['description'] else ''}".rstrip())
    lines += [
        "choose --default local --timeout 15000 target || goto local",
        "goto ${target}",
        ":local",
        "exit",
    ]
    for i, p in enumerate(profiles):
        lines += [f":p{i}", f"chain {url}/provision/{token}/ipxe/{p['name']}?mac=${{netX/mac}}"]
    return "\n".join(lines) + "\n"


LATE_TEMPLATE = r"""#!/bin/sh
# syschecker late-command (@INSTALLER@, Profil @PROFILE_NAME@)
set -u
SERVER=@SERVER@
PUBLIC=@PUBLIC@
TOKEN=@TOKEN@
PROFILE=@PROFILE@
MAC=@MAC@
TARGET="${TARGET:-/target}"

CA_OPT=""
@CA@
if [ -s /tmp/syschecker-ca.crt ]; then CA_OPT="--cacert /tmp/syschecker-ca.crt"; fi

fetch() {  # fetch URL DATEI
    # shellcheck disable=SC2086
    if command -v curl >/dev/null 2>&1; then curl -fsSL $CA_OPT -o "$2" "$1"; else wget -q -O "$2" "$1"; fi
}
get() {
    if command -v curl >/dev/null 2>&1; then curl -fsS "$1"; else wget -q -O - "$1"; fi
}
post() {
    if command -v curl >/dev/null 2>&1; then curl -fsS -X POST "$1"; else wget -q -O - --post-data= "$1"; fi
}

if [ -z "$MAC" ] || [ "$MAC" = "auto" ] || [ "$MAC" = "usb" ] || [ "$MAC" = "iso" ]; then
    IFACE=$(ip route show default 2>/dev/null | awk '{print $5; exit}')
    if [ -z "$IFACE" ]; then
        for d in /sys/class/net/*; do
            n=$(basename "$d"); [ "$n" = "lo" ] && continue; IFACE=$n; break
        done
    fi
    [ -n "$IFACE" ] && MAC=$(cat "/sys/class/net/$IFACE/address" 2>/dev/null)
fi

HOST=$(get "$SERVER/provision/$TOKEN/hostname?profile=$PROFILE&mac=$MAC" || true)
case "$HOST" in
    ''|*[!a-z0-9-]*) echo "syschecker: kein gültiger Hostname erhalten, behalte Installer-Hostname" ;;
    *)
        echo "$HOST" > "$TARGET/etc/hostname"
        if grep -q '^127.0.1.1' "$TARGET/etc/hosts"; then
            sed -i "s/^127\.0\.1\.1.*/127.0.1.1 $HOST/" "$TARGET/etc/hosts"
        else
            echo "127.0.1.1 $HOST" >> "$TARGET/etc/hosts"
        fi
        if [ -d "$TARGET/etc/cloud" ]; then
            mkdir -p "$TARGET/etc/cloud/cloud.cfg.d"
            echo "preserve_hostname: true" > "$TARGET/etc/cloud/cloud.cfg.d/99-syschecker-hostname.cfg"
        fi
        ;;
esac

# Agent installieren
mkdir -p "$TARGET/usr/local/bin" "$TARGET/etc/syschecker" "$TARGET/var/lib/syschecker"
fetch "$PUBLIC/agent/syschecker_agent.py" "$TARGET/usr/local/bin/syschecker-agent"
chmod 0755 "$TARGET/usr/local/bin/syschecker-agent"
fetch "$PUBLIC/agent/syschecker-agent.service" "$TARGET/etc/systemd/system/syschecker-agent.service"
umask 077
CA_LINE=""
if [ -s /tmp/syschecker-ca.crt ]; then
    cp /tmp/syschecker-ca.crt "$TARGET/etc/syschecker/ca.crt"
    CA_LINE="ca_file = /etc/syschecker/ca.crt"
fi
cat > "$TARGET/etc/syschecker/agent.conf" <<CONF
[agent]
server_url = $PUBLIC
enroll_token = $TOKEN
profile = $PROFILE
allow_http = @ALLOW_HTTP@
update_pubkey = @PUBKEY@
$CA_LINE
CONF
umask 022
mkdir -p "$TARGET/etc/systemd/system/multi-user.target.wants"
ln -sf ../syschecker-agent.service "$TARGET/etc/systemd/system/multi-user.target.wants/syschecker-agent.service"
@EXTRA@
# SELinux (Rocky/Alma/RHEL/Fedora): Dateikontexte korrigieren
if [ -x "$TARGET/usr/sbin/restorecon" ]; then
    chroot "$TARGET" /usr/sbin/restorecon -R /usr/local/bin /etc/syschecker /var/lib/syschecker \
        /etc/systemd/system /etc/sudoers.d /etc/hostname /etc/hosts 2>/dev/null || true
fi

# Installation melden (verhindert PXE-Installationsschleifen)
post "$SERVER/provision/$TOKEN/done?profile=$PROFILE&mac=$MAC&hostname=$HOST" >/dev/null || true
echo "syschecker: late-command abgeschlossen ($HOST, $MAC)"
"""


def render_late_script(url: str, token: str, profile: dict, mac: str, public: str = "", ca: str = "",
                       pubkey: str = "") -> str:
    """Läuft am Ende jeder Installation: Hostname setzen, Agent im Zielsystem installieren.

    Aufruf mit TARGET=/target (Subiquity, debian-installer: Zielsystem gemountet) oder
    TARGET=/ (Kickstart-%post im chroot). Nutzt curl oder, im debian-installer, wget.
    """
    q = shlex.quote
    user = username_for(profile)
    extra = ""
    if installers.needs_nopasswd_sudo(profile):
        extra += (
            "\n# Ohne Passwort wäre sudo sonst nicht nutzbar\n"
            'mkdir -p "$TARGET/etc/sudoers.d"\n'
            f'echo {q(user + " ALL=(ALL) NOPASSWD:ALL")} > "$TARGET/etc/sudoers.d/90-syschecker"\n'
            'chmod 0440 "$TARGET/etc/sudoers.d/90-syschecker"\n'
        )
    keys = installers.ssh_keys_for(profile)
    if installers.family(profile) == "debian" and keys:
        # debian-installer kann keine SSH-Keys setzen
        extra += (
            "\n# SSH-Keys (debian-installer unterstützt sie nicht direkt)\n"
            f'mkdir -p "$TARGET/home/{user}/.ssh"\n'
            f'printf \'%s\\n\' {" ".join(q(k) for k in keys)} > "$TARGET/home/{user}/.ssh/authorized_keys"\n'
            f'chmod 0700 "$TARGET/home/{user}/.ssh"\n'
            f'chmod 0600 "$TARGET/home/{user}/.ssh/authorized_keys"\n'
            f'chroot "$TARGET" chown -R {user}: /home/{user}/.ssh\n'
        )
    values = {
        "@INSTALLER@": installers.installer(profile),
        "@PROFILE_NAME@": profile["name"],
        "@SERVER@": q(url),
        "@PUBLIC@": q(public or url),
        "@ALLOW_HTTP@": "true" if (public or url).startswith("http://") else "false",
        "@CA@": _ca_block(ca, "/tmp/syschecker-ca.crt", ""),
        "@TOKEN@": q(token),
        "@PROFILE@": q(profile["name"]),
        "@MAC@": q(mac),
        "@EXTRA@": extra,
        "@PUBKEY@": pubkey if re.match(r"^[A-Za-z0-9+/=]*$", pubkey) else "",
    }
    script = LATE_TEMPLATE
    for key, value in values.items():
        script = script.replace(key, value)
    return script


def render_install_sh(url: str, token: str, profile: str, ca: str = "", pubkey: str = "") -> str:
    """Installer für bestehende Maschinen: curl -fsSL URL/install.sh?token=...&profile=... | sudo sh

    Erneutes Ausführen bindet den Host neu an (gleiche Machine-ID = gleicher Host), eigene Einstellungen
    in agent.conf bleiben erhalten."""
    q = shlex.quote
    allow_http = "true" if url.startswith("http://") else "false"
    return f"""#!/bin/sh
# syschecker-agent Installer
set -eu
SERVER={q(url)}
ENROLL_TOKEN={q(token)}
PROFILE={q(profile)}
CONF=/etc/syschecker/agent.conf
NO_START=0
for arg in "$@"; do
    case "$arg" in
        --no-start) NO_START=1 ;;
        --profile=*) PROFILE="${{arg#--profile=}}" ;;
    esac
done

if [ "$(id -u)" -ne 0 ]; then
    echo "Bitte als root ausführen (sudo)." >&2
    exit 1
fi

need_pkg() {{
    if command -v apt-get >/dev/null 2>&1; then
        DEBIAN_FRONTEND=noninteractive apt-get -qq update && DEBIAN_FRONTEND=noninteractive apt-get -qq install -y "$@"
    elif command -v dnf >/dev/null 2>&1; then
        dnf -q -y install "$@"
    elif command -v yum >/dev/null 2>&1; then
        yum -q -y install "$@"
    elif command -v zypper >/dev/null 2>&1; then
        zypper -q -n install "$@"
    elif command -v pacman >/dev/null 2>&1; then
        # Arch: python3 heißt "python"; immer mit Systemupdate (-Syu), keine Teil-Updates
        pacman -Syu --noconfirm --needed $(echo "$@" | sed 's/\\bpython3\\b/python/')
    else
        echo "Kein unterstützter Paketmanager gefunden; bitte $* manuell installieren." >&2
        exit 1
    fi
}}

command -v python3 >/dev/null 2>&1 || need_pkg python3
command -v curl >/dev/null 2>&1 || need_pkg curl

mkdir -p /etc/syschecker /var/lib/syschecker
CURL_CA=""
{_ca_block(ca, "/etc/syschecker/ca.crt", "")}
if [ -s /etc/syschecker/ca.crt ]; then CURL_CA="--cacert /etc/syschecker/ca.crt"; fi

# shellcheck disable=SC2086
curl -fsSL $CURL_CA -o /usr/local/bin/syschecker-agent.new "$SERVER/agent/syschecker_agent.py"
chmod 0755 /usr/local/bin/syschecker-agent.new
mv /usr/local/bin/syschecker-agent.new /usr/local/bin/syschecker-agent
# shellcheck disable=SC2086
curl -fsSL $CURL_CA -o /etc/systemd/system/syschecker-agent.service "$SERVER/agent/syschecker-agent.service"

set_conf() {{  # set_conf SCHLÜSSEL WERT – setzt nur diesen Wert, eigene Einstellungen bleiben erhalten
    if grep -q "^$1 *=" "$CONF"; then
        sed -i "s|^$1 *=.*|$1 = $2|" "$CONF"
    else
        echo "$1 = $2" >> "$CONF"
    fi
}}
umask 077
[ -f "$CONF" ] || printf '[agent]\\n' > "$CONF"
set_conf server_url "$SERVER"
set_conf enroll_token "$ENROLL_TOKEN"
set_conf profile "$PROFILE"
set_conf allow_http {allow_http}
if [ -s /etc/syschecker/ca.crt ]; then set_conf ca_file /etc/syschecker/ca.crt; fi
{f"set_conf update_pubkey {q(pubkey)}" if pubkey else "# keine Agent-Signatur verfügbar: Selbstupdate bleibt aus"}
umask 022
# neu anmelden (gleiche Machine-ID -> gleicher Host, neues Host-Token)
rm -f /var/lib/syschecker/state.json

if [ "$NO_START" = "1" ] || [ ! -d /run/systemd/system ]; then
    systemctl enable syschecker-agent.service >/dev/null 2>&1 || \\
        ln -sf ../syschecker-agent.service /etc/systemd/system/multi-user.target.wants/syschecker-agent.service
    echo "syschecker-agent installiert (startet beim nächsten Boot)."
else
    systemctl daemon-reload
    systemctl enable --now syschecker-agent.service
    systemctl restart syschecker-agent.service
    echo "syschecker-agent installiert und gestartet."
fi
"""


def _ca_block(ca: str, path: str, prefix: str) -> str:
    """Shell-Schnipsel, das die CA nach prefix+path schreibt (leer, wenn keine CA konfiguriert ist)."""
    if not ca:
        return ""
    return f"cat > \"{prefix}{path}\" <<'SYSCHECKER_CA'\n{ca.strip()}\nSYSCHECKER_CA"




# --------------------------------------------------------------------------
# Endpunkte
# --------------------------------------------------------------------------

@router.get("/agent/syschecker_agent.py.sig", include_in_schema=False)
def agent_signature(settings=Depends(get_settings)):
    """Ed25519-Signatur der aktuellen Agent-Datei (Base64) für das Selbstupdate."""
    rel = signing.agent_release(settings)
    if not rel["sig"]:
        raise HTTPException(status_code=404, detail=rel["error"] or "keine Signatur")
    return PlainTextResponse(rel["sig"] + "\n", media_type=TEXT)


@router.get("/agent/{filename}", include_in_schema=False)
def agent_file(filename: str, settings=Depends(get_settings)):
    if filename not in ("syschecker_agent.py", "syschecker-agent.service", "agent.conf.example"):
        raise HTTPException(status_code=404)
    path = Path(settings.agent_dir) / filename
    if not path.is_file():
        raise HTTPException(status_code=404, detail="Agent-Datei nicht gefunden (SYSCHECKER_AGENT_DIR prüfen)")
    return FileResponse(path, media_type="text/plain")


@router.get("/ca.crt", tags=["provisioning"])
def ca_certificate(request: Request):
    """Öffentliches CA-Zertifikat (falls SYSCHECKER_CA_FILE gesetzt ist)."""
    pem = ca_pem(request)
    if not pem:
        raise HTTPException(status_code=404, detail="Keine CA konfiguriert")
    return PlainTextResponse(pem, media_type="application/x-pem-file")


@router.get("/install.sh", response_class=PlainTextResponse, tags=["provisioning"])
def install_sh(request: Request, token: str, profile: str = "", mac: str = "", db: Database = Depends(get_db)):
    tplan = db.plan_by_token(token)
    if not tplan and not enrollment.valid_for_install(db, token):
        raise HTTPException(status_code=403, detail="Ungültiges oder abgelaufenes Token")
    if tplan:
        # Beleg, dass die Maschine syschecker erreicht – trennt Netzwerkprobleme von Fehlern bei der Installation
        db.plan_log(tplan["id"], f"Maschine hat install.sh geladen (von {request.client.host if request.client else '?'})"
                                 " – Installation läuft")
    if tplan and tplan["plan"].get("managed") is False:
        # fremde Maschine: Grundinstallation ohne Agent
        from . import baseinstall
        prof = db.get_profile(tplan["plan"].get("profile") or "")
        script = baseinstall.render(base_url(request), token, tplan["plan"], prof)
        t = hostplan.desired_time(prof, tplan["plan"])
        head, _, rest = script.partition("\n")
        return PlainTextResponse(i18n.script(head + "\n" + time_prelude(t["servers"], t["timezone"]) + rest),
                                 media_type=TEXT)
    if tplan:
        profile = tplan["plan"].get("profile") or ""
    elif mac and not profile:
        plan = find_plan(db, mac)
        profile = (plan or {}).get("profile") or ""
    if profile:
        get_profile_or_404(db, profile)
    pubkey = signing.agent_release(request.app.state.settings)["pubkey"]
    script = render_install_sh(base_url(request), token, profile, ca_pem(request), pubkey)
    if tplan:
        # neue Maschine aus einem Bauplan: Uhrzeit vor allem anderen auf die eigenen NTP-Server stellen
        t = hostplan.desired_time(db.get_profile(profile) if profile else None, tplan["plan"])
        prelude = time_prelude(t["servers"], t["timezone"])
        if prelude:
            head, _, rest = script.partition("\n")
            script = head + "\n" + prelude + rest
    return PlainTextResponse(i18n.script(script), media_type=TEXT)


def time_prelude(servers: list[str], timezone: str = "") -> str:
    """Zeit als Allererstes (vor Agent und Paketquellen): ausschließlich die NTP-Server aus Profil/Bauplan –
    die öffentlichen Standardserver der Distribution (ntp.ubuntu.com, Pools) werden abgeschaltet. Der Job
    time_set des Agents setzt dasselbe danach noch einmal (gleiche Datei bzw. gleicher Block)."""
    q = shlex.quote
    servers = [s for s in servers if hostplan.NTP_RE.match(s)][:8]
    if not servers and not timezone:
        return ""
    lines = ["# --- syschecker: Zeit zuerst (nur die NTP-Server aus Profil/Bauplan) ---"]
    if timezone and hostplan.TZ_RE.match(timezone):
        lines.append(f"timedatectl set-timezone {q(timezone)} 2>/dev/null || true")
    if servers:
        chrony_lines = " ".join(q(f"server {s} iburst") for s in servers)
        lines += [
            "SC_CHRONY=''",
            "for f in /etc/chrony/chrony.conf /etc/chrony.conf; do",
            "  if [ -f \"$f\" ] && { systemctl is-active -q chrony 2>/dev/null || systemctl is-active -q chronyd 2>/dev/null; }; then",
            "    sed -i -E '/^# BEGIN syschecker: NTP/,/^# END syschecker: NTP/d; "
            "s/^[[:space:]]*(pool|server|peer|sourcedir)[[:space:]]/#syschecker-off# &/' \"$f\"",
            f"    {{ echo; printf '%s\\n' '# BEGIN syschecker: NTP' {chrony_lines} '# END syschecker: NTP'; }} >> \"$f\"",
            "    systemctl restart chrony 2>/dev/null || systemctl restart chronyd 2>/dev/null || true",
            "    SC_CHRONY=1; break",
            "  fi",
            "done",
            "if [ -z \"$SC_CHRONY\" ] && [ -d /etc/systemd ]; then",
            "  mkdir -p /etc/systemd/timesyncd.conf.d",
            f"  printf '%s\\n' '# von syschecker gesetzt' '[Time]' {q('NTP=' + ' '.join(servers))} 'FallbackNTP=' "
            "> /etc/systemd/timesyncd.conf.d/50-syschecker.conf",
            "  systemctl restart systemd-timesyncd 2>/dev/null || true",
            "fi",
        ]
    return "\n".join(lines) + "\n"


FIRSTBOOT_MARK = "Firstboot:"   # Kennung im Bauplan-Protokoll (deutsch gespeichert, Abgleich in web_plans)


@router.post("/provision/firstboot", tags=["provisioning"])
async def firstboot_report(request: Request, token: str, step: str, db: Database = Depends(get_db)):
    """Meldung des Firstboot-Skripts einer Proxmox-VM: „start“ (erster Start erreicht, mit Netzwerkdaten) bzw.
    „failed“ (Agent nicht installiert, mit der Ausgabe des Skripts). Nur mit gültigem Bauplan-Token; landet im
    Protokoll des Bauplans."""
    if step not in ("start", "failed"):
        raise HTTPException(status_code=400, detail="Unbekannter Schritt")
    row = db.plan_by_token(token)
    if not row:
        raise HTTPException(status_code=404, detail="Ungültiges oder verbrauchtes Token")
    if (row["log"] or "").count(FIRSTBOOT_MARK) >= 20:      # Schutz vor Endlosschleifen
        return {"ok": True}
    body = (await request.body())[:65536].decode("utf-8", "replace")
    body = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", "", body)
    lines = [l.rstrip() for l in body.splitlines() if l.strip()]
    if step == "start":
        net = [l for l in lines if not l.startswith("lo ") and ("UP" in l or l.startswith(("default", "nameserver")))]
        waited = next((int(m.group(1)) for l in lines if (m := re.match(r"^syschecker-wait (\d+)$", l))), 0)
        db.plan_log(row["id"], f"{FIRSTBOOT_MARK} VM hat den ersten Start erreicht, syschecker ist erreichbar"
                               + (f" (hat {waited} min auf das Netz gewartet)" if waited else "")
                               + ("\n    " + "\n    ".join(net[:8]) if net else ""))
        if not any(l.startswith("syschecker-firstboot v") for l in lines):
            db.plan_log(row["id"], "Hinweis: Das Firstboot-Snippet auf dem Proxmox-Node ist veraltet – es gibt nach "
                                   "etwa 3 Minuten ohne Netz auf. Den Befehl unter Verwaltung → Proxmox-Umgebungen → "
                                   "Einrichtung in Proxmox (Abschnitt „Firstboot-Snippet“) auf jedem Node erneut "
                                   "ausführen; neuere VMs warten dann, bis das Netz steht.")
    else:
        db.plan_log(row["id"], f"{FIRSTBOOT_MARK} FEHLER in der VM – Agent nicht installiert. Ende der Ausgabe:\n    "
                               + "\n    ".join(lines[-40:]))
    return {"ok": True}


def find_plan_row(db: Database, segment: str) -> dict | None:
    """Bauplan zum Pfadsegment: 'plan-<id>' (USB/ISO) oder eine MAC-Adresse (PXE/Proxmox)."""
    if segment.startswith("plan-") and segment[5:].isdigit():
        return db.get_plan(int(segment[5:]))
    mac = normalize_mac(segment)
    if not mac:
        return None
    for row in db.list_plans():
        if row["plan"].get("mac") == mac:   # neuester zuerst; gilt auch bei Neuinstallation
            return row
    return None


def find_plan(db: Database, segment: str) -> dict | None:
    row = find_plan_row(db, segment)
    return row["plan"] if row else None


def _seed_target(db: Database, mac: str, profile: dict,
                 tplan: dict | None = None) -> tuple[str, str, dict | None, dict | None]:
    """Normalisiert das MAC-Pfadsegment, ermittelt Bauplan und Hostnamen. Mit einem Bauplan-Token gilt immer
    dessen Bauplan (ein Token öffnet nur seinen eigenen Bauplan). Liefert (mac, hostname, plan, plan_row)."""
    row = tplan or find_plan_row(db, mac)
    plan = row["plan"] if row else None
    if tplan and not mac.startswith("plan-") and normalize_mac(mac) != plan.get("mac"):
        mac = f"plan-{tplan['id']}"
    if mac.startswith("plan-"):
        # USB/ISO mit Bauplan: nach der Installation ausschalten (wie "usb")
        return "usb", (plan or {}).get("hostname") or resolve_hostname(db, "", profile), plan, row
    if mac in ("auto", "usb", "iso"):
        return mac, resolve_hostname(db, "", profile), None, None
    mac = normalize_mac(mac) or "auto"
    if mac != "auto":
        db.mark_machine_boot(mac)
    hostname = (plan or {}).get("hostname") or resolve_hostname(db, "" if mac == "auto" else mac, profile)
    return mac, hostname, plan, row


def _profile_for(db: Database, name: str, expected: str) -> dict:
    prof = get_profile_or_404(db, name)
    if installers.installer(prof) != expected:
        raise HTTPException(status_code=409, detail=f"Profil '{name}' nutzt {installers.installer(prof)}, nicht {expected}")
    return prof


@router.get("/provision/{token}/installer/{profile}", tags=["provisioning"])
def installer_info(token: str, profile: str, seed: str = "", db: Database = Depends(get_db)):
    """Installer-Typ eines Profils (für tools/build-autoinstall-iso.sh). Mit seed=plan-<id> zusätzlich die
    Kernel-Parameter für eine statische IP aus dem Bauplan (damit der Installer die Konfiguration laden kann)."""
    tplan = check_token(db, token, profile or None)
    prof = get_profile_or_404(db, profile)
    kernel_args = ""
    plan = tplan["plan"] if tplan else (find_plan(db, seed) if seed else None)
    if plan:
        net = hostplan.installer_network(plan)
        kernel_args = hostplan.installer_ip_arg(net, plan["hostname"], installers.family(prof)) if net else ""
    return {"profile": profile, "family": installers.family(prof), "installer": installers.installer(prof),
            "os_id": prof.get("os_id"), "os_version": prof.get("os_version"), "kernel_args": kernel_args}


@router.get("/provision/{token}/nocloud/{profile}/{mac}/user-data", tags=["provisioning"])
def nocloud_user_data(token: str, profile: str, mac: str, request: Request, db: Database = Depends(get_db)):
    tplan = check_token(db, token, profile or None)
    prof = _profile_for(db, profile, "autoinstall")
    mac, hostname, plan, row = _seed_target(db, mac, prof, tplan)
    text = render_autoinstall(prof, prov_url(request), render_token(row, token), hostname, mac, plan)
    return PlainTextResponse(i18n.script(text), media_type=TEXT)


@router.get("/provision/{token}/preseed/{profile}/{mac}", tags=["provisioning"])
def preseed(token: str, profile: str, mac: str, request: Request, db: Database = Depends(get_db)):
    """Debian-Preseed (preseed/url=...)."""
    tplan = check_token(db, token, profile or None)
    prof = _profile_for(db, profile, "preseed")
    mac, hostname, plan, row = _seed_target(db, mac, prof, tplan)
    text = installers.render_preseed(prof, prov_url(request), render_token(row, token), hostname, mac, plan)
    return PlainTextResponse(i18n.script(text), media_type=TEXT)


@router.get("/provision/{token}/kickstart/{profile}/{mac}", tags=["provisioning"])
def kickstart(token: str, profile: str, mac: str, request: Request, db: Database = Depends(get_db)):
    """Kickstart für Rocky/Alma/RHEL/Fedora (inst.ks=...)."""
    tplan = check_token(db, token, profile or None)
    prof = _profile_for(db, profile, "kickstart")
    mac, hostname, plan, row = _seed_target(db, mac, prof, tplan)
    text = installers.render_kickstart(prof, prov_url(request), render_token(row, token), hostname, mac, plan)
    return PlainTextResponse(i18n.script(text), media_type=TEXT)


@router.get("/provision/{token}/nocloud/{profile}/{mac}/meta-data", tags=["provisioning"])
def nocloud_meta_data(token: str, profile: str, mac: str, db: Database = Depends(get_db)):
    check_token(db, token, profile or None)
    get_profile_or_404(db, profile)
    return PlainTextResponse(f"instance-id: syschecker-{profile}-{mac}\n", media_type=TEXT)


@router.get("/provision/{token}/nocloud/{profile}/{mac}/vendor-data", tags=["provisioning"])
def nocloud_vendor_data(token: str, db: Database = Depends(get_db)):
    check_token(db, token)
    return PlainTextResponse("", media_type=TEXT)


@router.get("/provision/{token}/cloud-init/{profile}", tags=["provisioning"])
def cloud_init(token: str, profile: str, request: Request, db: Database = Depends(get_db)):
    check_token(db, token, profile or None)
    return PlainTextResponse(i18n.script(render_cloud_init(get_profile_or_404(db, profile), base_url(request), token,
                                                           ca_pem(request))), media_type=TEXT)


@router.get("/provision/{token}/late.sh", tags=["provisioning"])
def late_sh(token: str, request: Request, profile: str, mac: str = "", db: Database = Depends(get_db)):
    check_token(db, token, profile or None)
    prof = get_profile_or_404(db, profile)
    pubkey = signing.agent_release(request.app.state.settings)["pubkey"]
    return PlainTextResponse(i18n.script(render_late_script(prov_url(request), token, prof, mac, base_url(request),
                                                            ca_pem(request), pubkey)), media_type=TEXT)


@router.get("/provision/{token}/hostname", tags=["provisioning"])
def hostname(token: str, profile: str = "", mac: str = "", db: Database = Depends(get_db)):
    check_token(db, token, profile or None)
    prof = db.get_profile(profile) if profile else None
    return PlainTextResponse(resolve_hostname(db, mac, prof) + "\n", media_type=TEXT)


@router.post("/provision/{token}/done", tags=["provisioning"])
def install_done(token: str, profile: str = "", mac: str = "", hostname: str = "", db: Database = Depends(get_db)):
    check_token(db, token, profile or None)
    db.mark_machine_installed(mac, sanitize_hostname(hostname) or "unbekannt", profile if db.get_profile(profile) else None)
    return {"ok": True}


@router.post("/provision/{token}/base-done", tags=["provisioning"])
async def base_done(token: str, request: Request, status: str = "ok", db: Database = Depends(get_db)):
    """Ergebnis der Grundinstallation einer Maschine ohne Agent; verbraucht das Einmal-Token."""
    row = db.plan_by_token(token)
    if not row or row["plan"].get("managed") is not False:
        raise HTTPException(status_code=403, detail="Ungültiges Token")
    if not db.consume_plan_token(row["id"], token):
        raise HTTPException(status_code=403, detail="Token bereits verbraucht")
    body = (await request.body())[:8000].decode("utf-8", "replace")
    ok = status == "ok"
    db.plan_log(row["id"], "Grundinstallation " + ("abgeschlossen" if ok else "mit Fehlern beendet") +
                " (ohne Agent):\n" + "\n".join("    " + line for line in body.strip().splitlines()[-60:]),
                "fertig" if ok else "fehlgeschlagen")
    return {"ok": True}


@router.get("/provision/{token}/ipxe", tags=["provisioning"])
def ipxe_entry(token: str, request: Request, mac: str = "", db: Database = Depends(get_db)):
    """Einstiegspunkt für PXE: entscheidet anhand der MAC, ob installiert oder lokal gebootet wird."""
    check_token(db, token, entry=True)
    url = prov_url(request)
    if not mac:
        # iPXE expandiert keine Variablen im DHCP-Dateinamen: mit MAC erneut laden.
        return PlainTextResponse(f"#!ipxe\nchain {url}/provision/{token}/ipxe?mac=${{netX/mac}}\n", media_type=TEXT)
    mac = normalize_mac(mac)
    machine = db.get_machine(mac) if mac else None
    if machine:
        db.mark_machine_boot(mac)
        if machine["installed_at"] and not machine["reinstall"]:
            return PlainTextResponse(i18n.script("#!ipxe\necho syschecker: bereits installiert, boote lokal\nexit\n"),
                                     media_type=TEXT)
        row = find_plan_row(db, mac)
        plan = row["plan"] if row else None
        profile = db.get_profile((plan or {}).get("profile") or machine["profile"] or "") or \
            db.get_profile(default_profile_name(db) or "")
        if profile:
            hostname = (plan or {}).get("hostname") or resolve_hostname(db, mac, profile)
            return PlainTextResponse(i18n.script(render_ipxe_boot(profile, url, render_token(row, token), mac,
                                                                  hostname, plan)), media_type=TEXT)
    elif db.get_setting("pxe_unknown_action") == "install":
        profile = db.get_profile(default_profile_name(db) or "")
        if profile:
            return PlainTextResponse(i18n.script(render_ipxe_boot(profile, url, token, mac,
                                                                  resolve_hostname(db, mac, profile))), media_type=TEXT)
    return PlainTextResponse(i18n.script(render_ipxe_menu(db, url, token, mac)), media_type=TEXT)


@router.get("/provision/{token}/ipxe/{profile}", tags=["provisioning"])
def ipxe_profile(token: str, profile: str, request: Request, mac: str = "", db: Database = Depends(get_db)):
    check_token(db, token, profile or None)
    mac = normalize_mac(mac)
    if mac:
        db.mark_machine_boot(mac)
    prof = get_profile_or_404(db, profile)
    return PlainTextResponse(i18n.script(render_ipxe_boot(prof, prov_url(request), token, mac,
                                                          resolve_hostname(db, mac, prof))), media_type=TEXT)
