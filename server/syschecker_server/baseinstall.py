"""Grundinstallation ohne Agent („fremde“ Maschinen): Hostname, Pakete und Benutzer einmalig beim ersten
Start einrichten und das Ergebnis melden – danach hat syschecker keinen Zugriff auf die Maschine.

Die Proxmox-VM lädt das Skript über dasselbe Firstboot-Snippet wie verwaltete VMs (Einmal-Token aus der
SMBIOS-Seriennummer). Mit dem Ergebnisbericht verfällt das Token."""

from __future__ import annotations

import shlex

from . import hostplan


def _user_block(u: dict) -> str:
    q = shlex.quote
    name = q(u["name"])
    lines = [f"# Benutzer {u['name']}",
             f"if ! id {name} >/dev/null 2>&1; then useradd -m -s {q(u['shell'])} {name} || fail \"useradd {u['name']}\"; fi",
             f"usermod -s {q(u['shell'])} {name} || true"]
    for g in u.get("groups") or []:
        lines.append(f"getent group {q(g)} >/dev/null && usermod -aG {q(g)} {name}")
    if u.get("sudo"):
        rule = f"{u['name']} ALL=(ALL) {'' if u.get('password_hash') else 'NOPASSWD: '}ALL"
        lines += [f"for g in sudo wheel; do getent group $g >/dev/null && usermod -aG $g {name} && break; done",
                  f"printf '%s\\n' {q(rule)} > /etc/sudoers.d/90-syschecker-{u['name']}.tmp",
                  f"chmod 0440 /etc/sudoers.d/90-syschecker-{u['name']}.tmp",
                  f"if visudo -cf /etc/sudoers.d/90-syschecker-{u['name']}.tmp >/dev/null 2>&1; then "
                  f"mv /etc/sudoers.d/90-syschecker-{u['name']}.tmp /etc/sudoers.d/90-syschecker-{u['name']}; "
                  f"else rm -f /etc/sudoers.d/90-syschecker-{u['name']}.tmp; fail \"sudoers {u['name']}\"; fi"]
    if u.get("password_hash"):
        lines.append(f"usermod -p {q(u['password_hash'])} {name} || fail \"Passwort {u['name']}\"")
    else:
        lines.append(f"usermod -L {name} || true")
    if u.get("ssh_keys"):
        keys = " ".join(q(k) for k in u["ssh_keys"])
        lines += [f"H=$(getent passwd {name} | cut -d: -f6); G=$(id -gn {name})",
                  'install -d -m 0700 -o "$(id -u ' + name + ')" -g "$G" "$H/.ssh"',
                  f"printf '%s\\n' {keys} > \"$H/.ssh/authorized_keys\"",
                  f"chown {name}:\"$G\" \"$H/.ssh/authorized_keys\"; chmod 0600 \"$H/.ssh/authorized_keys\""]
    return "\n".join(lines)


def render(public_url: str, token: str, plan: dict, profile: dict | None) -> str:
    q = shlex.quote
    pkgs = q(" ".join(hostplan.desired_packages(profile, plan)))     # Namen sind per PACKAGE_RE geprüft
    users = "\n\n".join(_user_block(u) for u in hostplan.desired_users(profile, plan))
    return f"""#!/bin/sh
# syschecker: Grundinstallation OHNE Agent für {plan['hostname']} (fremde Maschine).
# Richtet Hostname, Pakete und Benutzer einmalig ein und meldet das Ergebnis. Danach keine Verbindung mehr.
set -u
SERVER={q(public_url)}
TOKEN={q(token)}
LOG=/var/log/syschecker-grundinstallation.log
STATUS=ok
fail() {{ echo "!! FEHLER: $*"; STATUS=failed; }}
{{
echo ">> Hostname"
hostnamectl set-hostname {q(plan['hostname'])} 2>/dev/null || echo {q(plan['hostname'])} > /etc/hostname

PKGS={pkgs}
if [ -n "$PKGS" ]; then
    echo ">> Pakete: $PKGS"
    if command -v apt-get >/dev/null 2>&1; then
        export DEBIAN_FRONTEND=noninteractive
        apt-get -q update && apt-get -q install -y $PKGS || fail "Pakete"
    elif command -v dnf >/dev/null 2>&1; then
        dnf -q -y install $PKGS || fail "Pakete"
    elif command -v zypper >/dev/null 2>&1; then
        zypper -q -n install $PKGS || fail "Pakete"
    elif command -v pacman >/dev/null 2>&1; then
        pacman -Syu --noconfirm --needed $PKGS || fail "Pakete"
    else
        fail "kein Paketmanager gefunden"
    fi
fi

echo ">> Benutzer"
{users or ': # keine'}

echo ">> fertig: $STATUS"
}} >> "$LOG" 2>&1

tail -c 6000 "$LOG" | curl -fsS -X POST -H 'Content-Type: text/plain' --data-binary @- \\
    "$SERVER/provision/$TOKEN/base-done?status=$STATUS" >/dev/null || echo "Ergebnis konnte nicht gemeldet werden"
"""
