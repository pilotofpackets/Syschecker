"""Sicherheits-Grundcheck pro Host mit Punktzahl (0–100).

Bewertet werden nur Dinge, die syschecker ohnehin kennt (Agent-Bericht, Zustand, Lücken) – nichts wird am Host
verändert. Linux und Windows haben je eigene Prüfungen (Windows: Firewall, Defender, SMBv1, RDP/NLA, UAC, Gast- und
Administrator-Konto, BitLocker, Secure Boot …); gleiche Sachverhalte (Updates, Support-Ende, Lücken) teilen sich die
Kennung. Jede Prüfung hat ein Gewicht; „teilweise“ zählt halb, „unbekannt“ (z. B. kein SSH installiert) fällt aus
der Wertung. Prüfungen lassen sich global abschalten (Verwaltung → Grenzwerte) oder pro Host mit Begründung als
Ausnahme markieren. Kippt eine Prüfung auf „nicht erfüllt“, gibt es eine Meldung („Grundschutz verletzt“).
"""

from __future__ import annotations

import json
import re

from .db import Database, now
from .plural import count as pl_count

PASS, PARTIAL, FAIL, NA = "pass", "partial", "fail", "na"
STATUS_TEXT = {PASS: "erfüllt", PARTIAL: "teilweise", FAIL: "nicht erfüllt", NA: "nicht anwendbar"}
INSECURE_PORTS = {21: "FTP", 23: "Telnet", 69: "TFTP", 512: "rexec", 513: "rlogin", 514: "rsh", 873: "rsync"}


def _ssh(ctx: dict, key: str) -> str | None:
    sshd = ((ctx["facts"].get("hardening") or {}).get("sshd")) or None
    return sshd.get(key) if sshd else None


def c_root_login(ctx):
    v = _ssh(ctx, "permitrootlogin")
    if v is None:
        return NA, "kein SSH-Server gefunden (oder Agent zu alt)"
    if v == "no":
        return PASS, "PermitRootLogin no"
    if v in ("prohibit-password", "without-password", "forced-commands-only"):
        return PARTIAL, f"PermitRootLogin {v} – root nur mit Schlüssel"
    return FAIL, f"PermitRootLogin {v} – root darf sich mit Passwort anmelden"


def c_password_auth(ctx):
    v = _ssh(ctx, "passwordauthentication")
    if v is None:
        return NA, "kein SSH-Server gefunden"
    kbd = _ssh(ctx, "kbdinteractiveauthentication") or _ssh(ctx, "challengeresponseauthentication") or "no"
    if v == "no" and kbd == "no":
        return PASS, "nur Schlüssel"
    if v == "no":
        return PARTIAL, "PasswordAuthentication no, aber KbdInteractiveAuthentication yes"
    return FAIL, "PasswordAuthentication yes – Anmeldung mit Passwort möglich"


def c_empty_passwords_ssh(ctx):
    v = _ssh(ctx, "permitemptypasswords")
    if v is None:
        return NA, "kein SSH-Server gefunden"
    return (PASS, "PermitEmptyPasswords no") if v == "no" else (FAIL, "PermitEmptyPasswords yes")


def c_firewall(ctx):
    h = ctx["host"]
    if h.get("fw_active") is None:
        return NA, "Firewall-Status unbekannt"
    if not h["fw_active"]:
        return FAIL, f"keine aktive Firewall ({h.get('fw_type') or 'keine gefunden'})"
    if (h.get("fw_default_in") or "").lower() in ("accept", "allow"):
        return PARTIAL, f"{h.get('fw_type')} aktiv, aber eingehend standardmäßig erlaubt"
    return PASS, f"{h.get('fw_type')} aktiv"


def c_autoupdate(ctx):
    v = ctx["host"].get("autoupdate_enabled")
    if v is None:
        return NA, "unbekannt"
    return (PASS, ctx["host"].get("autoupdate_tool") or "an") if v else \
        (FAIL, f"{ctx['host'].get('autoupdate_tool') or 'automatische Updates'} aus")


def c_empty_passwords(ctx):
    bad = [u["name"] for u in ctx["users"] if u["password"] == "empty"]
    if not ctx["users"]:
        return NA, "keine Kontoliste"
    return (FAIL, "leeres Passwort: " + ", ".join(bad[:10])) if bad else (PASS, "keine Konten ohne Passwort")


def c_uid0(ctx):
    bad = [u["name"] for u in ctx["users"] if u["uid"] == 0 and u["name"] != "root"]
    if not ctx["users"]:
        return NA, "keine Kontoliste"
    return (FAIL, "weitere Konten mit UID 0: " + ", ".join(bad)) if bad else (PASS, "nur root hat UID 0")


def c_sudo_nopasswd(ctx):
    files = ctx["sudoers"]
    if not files:
        return NA, "sudoers nicht überwacht oder nicht lesbar"
    bad = []
    for path, text in files.items():
        for line in (text or "").splitlines():
            line = line.split("#", 1)[0].strip()
            if re.search(r"NOPASSWD:\s*ALL\b", line) and not line.startswith(("Defaults", "Cmnd_Alias")):
                bad.append(f"{path}: {line[:80]}")
    return (PARTIAL, "sudo ohne Passwort für alles: " + "; ".join(bad[:3])) if bad else \
        (PASS, "kein „NOPASSWD: ALL“")


def c_patches(ctx):
    if ctx["host"].get("security_count") and "patch" in ctx["health"]:
        return FAIL, "Sicherheitsupdates überfällig"
    if ctx["host"].get("security_count"):
        return PARTIAL, f"{pl_count(ctx['host']['security_count'], 'Sicherheitsupdate|Sicherheitsupdates')} offen (noch nicht überfällig)"
    return PASS, "keine offenen Sicherheitsupdates"


def c_reboot(ctx):
    return (PARTIAL, "Neustart ausstehend – neuer Kernel/Bibliotheken noch nicht aktiv") \
        if ctx["host"].get("reboot_required") else (PASS, "kein Neustart ausstehend")


def c_eol(ctx):
    sev = ctx["health"].get("eol")
    if sev == "critical":
        return FAIL, "Betriebssystem ohne Sicherheitsupdates"
    if sev:
        return PARTIAL, "Support endet bald"
    return PASS, "Betriebssystem wird unterstützt"


def c_vulns(ctx):
    n = ctx["host"].get("vuln_count") or 0
    return (FAIL, ("1 bekannte Sicherheitslücke" if n == 1 else f"{n} bekannte Sicherheitslücken")) if n else (PASS, "keine bekannten Lücken")


def c_insecure_services(ctx):
    bad = sorted({f"{INSECURE_PORTS[p['port']]} ({p['port']})" for p in ctx["ports"]
                  if p["port"] in INSECURE_PORTS and not p["loopback"] and p["proto"].startswith("tcp")
                  and not str(p["address"]).startswith(("127.", "::1", "[::1]"))})
    return (FAIL, "unverschlüsselte Dienste offen: " + ", ".join(bad)) if bad else \
        (PASS, "kein Telnet/FTP/rsh offen")


NTP_GRACE = 10 * 60          # so lange nach dem Start gilt „nicht synchronisiert“ noch nicht als Fehler


def c_ntp(ctx):
    v = (ctx["facts"].get("hardening") or {}).get("ntp_synced")
    if v is None:
        return NA, "unbekannt (kein systemd-timedated)"
    if not v and (ctx["host"].get("uptime_seconds") or 0) < NTP_GRACE:
        # direkt nach dem Start meldet der Agent, bevor der Zeitdienst den Server erreicht hat (meist 10–60 s) –
        # das ist kein Fehler; erst wenn es nach einigen Minuten noch so ist
        return NA, "Uhrzeit wird nach dem Start noch abgeglichen"
    return (PASS, "Uhrzeit synchronisiert") if v else (FAIL, "Uhrzeit nicht synchronisiert (NTP)")


def c_x11(ctx):
    v = _ssh(ctx, "x11forwarding")
    if v is None:
        return NA, "kein SSH-Server gefunden"
    return (PASS, "X11Forwarding no") if v == "no" else (PARTIAL, "X11Forwarding yes")


def c_service_access(ctx):
    from .serviceaccess import OPEN_CODES, reported
    items = reported(ctx["host"])
    if not items:
        return NA, "keine Dienstzugänge"
    bad = [f"{e['name']}: {p['text']}" for e in items for p in e["problems"] if p["code"] in OPEN_CODES]
    return (FAIL, "; ".join(bad[:3])) if bad else \
        (PASS, f"{pl_count(len(items), 'Dienstzugang darf|Dienstzugänge dürfen')} nur den eigenen Befehl")


# id: (Titel, Gewicht, Prüfung)
CHECKS = {
    "ssh_root": ("SSH: kein Root-Login mit Passwort", 3, c_root_login),
    "ssh_password": ("SSH: Anmeldung nur mit Schlüssel", 2, c_password_auth),
    "ssh_empty": ("SSH: keine leeren Passwörter", 3, c_empty_passwords_ssh),
    "firewall": ("Firewall aktiv", 3, c_firewall),
    "autoupdate": ("Automatische Sicherheitsupdates", 2, c_autoupdate),
    "empty_passwords": ("Keine Konten ohne Passwort", 3, c_empty_passwords),
    "uid0": ("Nur root hat UID 0", 3, c_uid0),
    "sudo_nopasswd": ("sudo nicht ohne Passwort für alles", 1, c_sudo_nopasswd),
    "service_access": ("Dienstzugänge auf ihren Befehl beschränkt", 2, c_service_access),
    "patches": ("Sicherheitsupdates eingespielt", 3, c_patches),
    "reboot": ("Kein Neustart ausstehend", 1, c_reboot),
    "eol": ("Betriebssystem mit Support", 3, c_eol),
    "vulns": ("Keine bekannten Sicherheitslücken", 2, c_vulns),
    "insecure_services": ("Kein Telnet/FTP/rsh offen", 2, c_insecure_services),
    "ntp": ("Zeit synchronisiert", 1, c_ntp),
    "x11": ("SSH: X11-Weiterleitung aus", 1, c_x11),
}


# --------------------------------------------------------------------------
# Windows (Daten vom Windows-Agent; Prüfungen mit „win_“ gibt es nur dort)
# --------------------------------------------------------------------------

def _win(ctx) -> dict:
    return ctx["facts"].get("windows") or {}


def w_firewall(ctx):
    fw = ((ctx["facts"].get("net") or {}).get("firewall")) or {}
    profiles = fw.get("profiles") or {}
    if not profiles:
        return NA, "Firewall-Status unbekannt"
    off = sorted(p for p, on in profiles.items() if not on)
    if len(off) == len(profiles):
        return FAIL, "Windows-Firewall in allen Profilen aus"
    if off:
        return PARTIAL, "Windows-Firewall aus im Profil " + ", ".join(off)
    if fw.get("default_incoming") == "allow":
        return PARTIAL, "Windows-Firewall an, aber eingehend standardmäßig erlaubt"
    return PASS, "Windows-Firewall in allen Profilen an"


def w_defender(ctx):
    d = _win(ctx).get("defender")
    if not d:
        return NA, "Defender nicht abfragbar (anderer Virenschutz?)"
    if not d.get("enabled"):
        return FAIL, "Defender-Virenschutz aus"
    if not d.get("realtime"):
        return FAIL, "Echtzeitschutz aus"
    age = d.get("signature_age_days")
    if isinstance(age, int) and age > 3:
        return PARTIAL, f"Signaturen {age} Tage alt"
    return PASS, "Virenschutz und Echtzeitschutz an, Signaturen aktuell"


def w_smb1(ctx):
    v = _win(ctx).get("smb1")
    if v is None:
        return NA, "unbekannt (Agent zu alt?)"
    return (FAIL, "SMBv1-Server ist eingeschaltet") if v else (PASS, "SMBv1 aus")


def w_rdp_nla(ctx):
    w = _win(ctx)
    if "rdp" not in w:
        return NA, "unbekannt"
    if not w.get("rdp"):
        return PASS, "Remotedesktop aus"
    return (PASS, "Remotedesktop nur mit NLA") if w.get("rdp_nla") else \
        (FAIL, "Remotedesktop ohne Netzwerkebenen-Authentifizierung (NLA)")


def w_uac(ctx):
    v = _win(ctx).get("uac")
    if v is None:
        return NA, "unbekannt (Agent zu alt?)"
    return (PASS, "UAC an") if v else (FAIL, "Benutzerkontensteuerung (UAC) aus")


def w_guest(ctx):
    if not ctx["users"]:
        return NA, "keine Kontoliste"
    on = [u["name"] for u in ctx["users"] if u["uid"] == 501 and u["login"]]
    return (FAIL, "Gastkonto aktiv: " + ", ".join(on)) if on else (PASS, "Gastkonto deaktiviert")


def w_admin(ctx):
    if not ctx["users"]:
        return NA, "keine Kontoliste"
    on = [u["name"] for u in ctx["users"] if u["uid"] == 500 and u["login"]]
    if not on:
        return PASS, "eingebautes Administrator-Konto deaktiviert"
    if _win(ctx).get("laps"):
        return PASS, f"{on[0]} aktiv, Passwort von LAPS verwaltet"
    return PARTIAL, f"{on[0]} aktiv ohne LAPS – gleiches Passwort auf mehreren Maschinen?"


def w_bitlocker(ctx):
    vols = _win(ctx).get("bitlocker")
    if not vols:
        return NA, "BitLocker nicht verfügbar"
    sysvol = next((v for v in vols if str(v.get("mount", "")).upper().startswith("C:")), None)
    if sysvol and str(sysvol.get("status")) in ("On", "1"):
        return PASS, "Systemlaufwerk verschlüsselt"
    return PARTIAL, "Systemlaufwerk nicht mit BitLocker geschützt"


def w_secure_boot(ctx):
    v = _win(ctx).get("secure_boot")
    if v is None:
        return NA, "kein UEFI oder unbekannt"
    return (PASS, "Secure Boot an") if v else (PARTIAL, "Secure Boot aus")


def w_autoupdate(ctx):
    v = ctx["host"].get("autoupdate_enabled")
    if v is None:
        return NA, "unbekannt"
    if v:
        return PASS, "Windows installiert Updates selbst"
    if ctx.get("update_plan"):
        return PASS, "nach syschecker-Zeitplan (Updates installieren)"
    return FAIL, "automatische Updates aus und kein Zeitplan „Updates installieren“ für diesen Host"


# --------------------------------------------------------------------------
# macOS (Daten vom macOS-Agent; Prüfungen mit „mac_“ gibt es nur dort)

def _mac(ctx) -> dict:
    return ctx["facts"].get("macos") or {}


def m_firewall(ctx):
    fw = ((ctx["facts"].get("net") or {}).get("firewall")) or {}
    if not fw:
        return NA, "Firewall-Status unbekannt"
    if not fw.get("active"):
        return FAIL, "macOS-Firewall aus"
    return PASS, "macOS-Firewall an" + (" (alle eingehenden blockiert)" if fw.get("block_all") else "")


def _mac_flag(key, on_text, off_text, status_off=FAIL):
    def check(ctx):
        v = _mac(ctx).get(key)
        if v is None:
            return NA, "unbekannt"
        return (PASS, on_text) if v else (status_off, off_text)
    return check


def m_guest(ctx):
    v = _mac(ctx).get("guest")
    if v is None:
        return NA, "unbekannt"
    return (FAIL, "Gastzugang an") if v else (PASS, "Gastzugang aus")


def m_autologin(ctx):
    v = _mac(ctx).get("auto_login")
    if v is None:
        return NA, "unbekannt"
    return (FAIL, f"automatische Anmeldung als {v}") if v else (PASS, "keine automatische Anmeldung")


def m_autoupdate(ctx):
    v = ctx["host"].get("autoupdate_enabled")
    if v is None:
        return NA, "unbekannt"
    if v:
        return PASS, "macOS installiert Updates selbst"
    if ctx.get("update_plan"):
        return PASS, "nach syschecker-Zeitplan (Updates installieren)"
    return PARTIAL, "automatische Updates nicht vollständig an: " + (ctx["host"].get("autoupdate_detail") or "")


# id: (Titel, Gewicht, Prüfung) – Linux und Windows getrennt, gemeinsame Kennungen für dieselbe Sache
LINUX_IDS = list(CHECKS)
WINDOWS_CHECKS = {
    "firewall": ("Firewall aktiv", 3, w_firewall),
    "win_defender": ("Windows: Virenschutz mit Echtzeitschutz", 3, w_defender),
    "win_smb1": ("Windows: SMBv1 aus", 3, w_smb1),
    "win_rdp_nla": ("Windows: Remotedesktop nur mit NLA", 2, w_rdp_nla),
    "win_uac": ("Windows: Benutzerkontensteuerung an", 2, w_uac),
    "win_guest": ("Windows: Gastkonto deaktiviert", 2, w_guest),
    "win_admin": ("Windows: eingebauter Administrator aus oder LAPS", 1, w_admin),
    "autoupdate": ("Automatische Sicherheitsupdates", 2, w_autoupdate),
    "patches": CHECKS["patches"], "reboot": CHECKS["reboot"], "eol": CHECKS["eol"], "vulns": CHECKS["vulns"],
    "insecure_services": CHECKS["insecure_services"],
    "win_bitlocker": ("Windows: Systemlaufwerk verschlüsselt (BitLocker)", 1, w_bitlocker),
    "win_secureboot": ("Windows: Secure Boot", 1, w_secure_boot),
}
MAC_CHECKS = {
    "firewall": ("Firewall aktiv", 3, m_firewall),
    "mac_filevault": ("macOS: Festplatte verschlüsselt (FileVault)", 3,
                      _mac_flag("filevault", "FileVault an", "FileVault aus")),
    "mac_gatekeeper": ("macOS: Gatekeeper an", 2, _mac_flag("gatekeeper", "Gatekeeper an", "Gatekeeper aus")),
    "mac_sip": ("macOS: Systemintegritätsschutz (SIP) an", 3, _mac_flag("sip", "SIP an", "SIP aus")),
    "mac_guest": ("macOS: Gastzugang aus", 2, m_guest),
    "mac_autologin": ("macOS: keine automatische Anmeldung", 2, m_autologin),
    "autoupdate": ("Automatische Sicherheitsupdates", 2, m_autoupdate),
    "patches": CHECKS["patches"], "reboot": CHECKS["reboot"], "eol": CHECKS["eol"], "vulns": CHECKS["vulns"],
    "insecure_services": CHECKS["insecure_services"],
}
# alle Kennungen (für Abschalten, Ausnahmen, Übersicht)
ALL_CHECKS = {**CHECKS, **{k: v for k, v in {**WINDOWS_CHECKS, **MAC_CHECKS}.items() if k not in CHECKS}}


def checks_for(host: dict) -> dict:
    os_id = host.get("os_id") or ""
    if os_id in ("ios", "ipados"):                 # iPhone/iPad: eigene Prüfpunkte (mobile.py), kein Grundcheck
        return {}
    return WINDOWS_CHECKS if os_id == "windows" else MAC_CHECKS if os_id == "macos" else CHECKS


def _update_plan(db: Database, host: dict) -> bool:
    """Gibt es einen aktiven Zeitplan „Updates installieren“, der diesen Host erfasst?"""
    from .api import select_hosts
    for s in db.query("SELECT target, profile, group_name, role FROM schedules WHERE enabled = 1 "
                      "AND job_type = 'upgrade'"):
        if s["role"] and s["role"] != (host.get("role") or "server"):
            continue
        if s["target"] in ("all", "updates", "security"):
            return True
        try:
            if any(h["id"] == host["id"] for h in select_hosts(db, s["target"], (s["group_name"] if s["target"] == "group"
                                                                                  else s["profile"]) or None,
                                                               role=s["role"] or "")):
                return True
        except ValueError:
            continue
    return False


def disabled(db: Database) -> set[str]:
    try:
        return set(json.loads(db.get_setting("baseline_disabled") or "[]"))
    except ValueError:
        return set()


def _worst(rows: list[dict]) -> dict:
    out: dict[str, str] = {}
    for r in rows:
        if out.get(r["kind"]) != "critical":
            out[r["kind"]] = r["severity"]
    return out


def _context(db: Database, host: dict) -> dict:
    hid = host["id"]
    return {
        "host": host, "facts": host.get("facts") or {},
        "users": db.query("SELECT name, uid, password, login FROM host_users WHERE host_id = ?", (hid,)),
        "ports": db.query("SELECT proto, address, port, loopback FROM listening_ports WHERE host_id = ?", (hid,)),
        "health": _worst(db.query("SELECT kind, severity FROM host_health WHERE host_id = ?", (hid,))),
        "sudoers": {r["path"]: r["content"] for r in db.query(
            "SELECT path, content FROM host_files WHERE host_id = ? AND (path = '/etc/sudoers' OR path LIKE "
            "'/etc/sudoers.d/%') AND content IS NOT NULL", (hid,))},
        "update_plan": _update_plan(db, host) if (host.get("os_id") or "") in ("windows", "macos") else False,
    }


def excepted_hosts(db: Database, check_id: str) -> set:
    """Hosts mit Grundschutz-Ausnahme für eine Prüfung – z. B. „firewall“: dort zählt eine inaktive Firewall
    nirgends als Problem (Host-Warnung, Dashboard, Kennzahlen, Metriken)."""
    return {r["host_id"] for r in db.query("SELECT host_id FROM baseline_exceptions WHERE check_id = ?", (check_id,))}


def evaluate(db: Database, host: dict) -> dict:
    """{"score", "checks": [{id, title, weight, status, detail, excepted}]}"""
    ctx = _context(db, host)
    off = disabled(db)
    exceptions = {r["check_id"]: r for r in db.query("SELECT * FROM baseline_exceptions WHERE host_id = ?",
                                                     (host["id"],))}
    checks, earned, possible = [], 0.0, 0
    for cid, (title, weight, func) in checks_for(host).items():
        if cid in off:
            continue
        status, detail = func(ctx)
        exc = exceptions.get(cid)
        checks.append({"id": cid, "title": title, "weight": weight, "status": status, "detail": detail,
                       "excepted": exc["reason"] if exc else None})
        if status == NA or exc:
            continue
        possible += weight
        earned += weight if status == PASS else weight / 2 if status == PARTIAL else 0
    score = round(100 * earned / possible) if possible else None
    return {"score": score, "checks": checks}


def update(db: Database, host: dict, notifier=None) -> dict:
    """Neu bewerten, Punktzahl am Host speichern, neu verletzte Prüfungen melden."""
    from .maintenance import active_id
    result = evaluate(db, host)
    old = {r["check_id"]: r["status"] for r in db.query("SELECT check_id, status FROM host_baseline WHERE host_id = ?",
                                                         (host["id"],))}
    first = not old
    newly_failed = []
    for c in result["checks"]:
        if c["status"] == FAIL and old.get(c["id"]) not in (FAIL, None) and not c["excepted"]:
            newly_failed.append(c)
        db.execute("INSERT INTO host_baseline(host_id, check_id, status, detail, updated_at) VALUES(?, ?, ?, ?, ?) "
                   "ON CONFLICT(host_id, check_id) DO UPDATE SET status = excluded.status, detail = excluded.detail, "
                   "updated_at = excluded.updated_at", (host["id"], c["id"], c["status"], c["detail"][:300], now()))
    db.execute("UPDATE hosts SET baseline_score = ? WHERE id = ?", (result["score"], host["id"]))
    if newly_failed and notifier and not first and not active_id(db, host["id"]):
        name = host.get("hostname") or host["id"]
        notifier.emit("baseline", f"{name}: Grundschutz verletzt – " + ", ".join(c["title"] for c in newly_failed),
                      "\n    ".join(c["detail"] for c in newly_failed) + f"\n    Punktzahl jetzt {result['score']}/100",
                      host)
    return result


def fleet(db: Database, host_ids: set | None = None) -> list[dict]:
    rows = db.query("SELECT id, hostname, os_pretty, baseline_score FROM hosts WHERE last_report IS NOT NULL "
                    "ORDER BY baseline_score IS NULL, baseline_score, hostname COLLATE NOCASE")
    fails, partial = {}, {}
    for r in db.query("SELECT b.host_id, b.check_id, b.status FROM host_baseline b WHERE b.status IN ('fail', 'partial') "
                      "AND NOT EXISTS (SELECT 1 FROM baseline_exceptions e WHERE e.host_id = b.host_id AND "
                      "e.check_id = b.check_id)"):
        (fails if r["status"] == "fail" else partial).setdefault(r["host_id"], []).append(r["check_id"])
    off = disabled(db)
    out = []
    for r in rows:
        if host_ids is not None and r["id"] not in host_ids:
            continue
        r["fails"] = [ALL_CHECKS[c][0] for c in fails.get(r["id"], []) if c in ALL_CHECKS and c not in off]
        # offene Punkte für die Anzeige: nicht erfüllt zuerst, dann teilweise (mit verständlichem Titel)
        r["open"] = [{"id": c, "status": st, "title": PROBLEM.get(c) or plain(c)[1]}
                     for st, src in (("fail", fails), ("partial", partial))
                     for c in src.get(r["id"], []) if c in ALL_CHECKS and c not in off]
        out.append(r)
    return out


# --------------------------------------------------------------------------
# Erklärungen in Alltagssprache (Grundschutz-Seite): Thema, verständlicher Titel, warum es wichtig ist
# --------------------------------------------------------------------------
TOPICS = {"access": ("🔑", "Zugang & Anmeldung"), "updates": ("🔄", "Updates & Lücken"),
          "network": ("🌐", "Netzwerk"), "system": ("🛡️", "Schutz des Systems")}
PLAIN = {
    "ssh_root": ("access", "Kein Zugang als Administrator „root“ per Passwort",
                 "Angreifer probieren im Internet ständig root-Passwörter durch. Ohne Passwort-Anmeldung für root läuft das ins Leere."),
    "ssh_password": ("access", "Fernanmeldung nur mit Schlüssel statt Passwort",
                     "Ein Schlüssel lässt sich nicht erraten – ein Passwort schon."),
    "ssh_empty": ("access", "Fernanmeldung nie ohne Passwort",
                  "Ein Konto ohne Passwort wäre für jeden offen."),
    "empty_passwords": ("access", "Kein Konto ohne Passwort",
                        "Konten ohne Passwort kann jeder benutzen, der an die Maschine kommt."),
    "uid0": ("access", "Nur ein Hauptadministrator",
             "Versteckte zweite Administrator-Konten sind ein typisches Zeichen für einen Einbruch."),
    "sudo_nopasswd": ("access", "Admin-Rechte nur mit Passwort",
                      "Wer Admin-Befehle ohne Passwort ausführen darf, braucht nach einem Einbruch keine weitere Hürde."),
    "service_access": ("access", "Dienstzugänge dürfen nur ihren Befehl",
                       "Wer das Skript ändern kann oder denselben Schlüssel ohne Einschränkung hat, umgeht den Zugang."),
    "win_rdp_nla": ("access", "Remotedesktop nur mit vorheriger Anmeldung (NLA)",
                    "So sieht ein Angreifer nicht einmal den Anmeldebildschirm, ohne gültige Zugangsdaten."),
    "win_guest": ("access", "Gastkonto ausgeschaltet",
                  "Das Gastkonto braucht kein Passwort – jeder könnte sich damit anmelden."),
    "win_admin": ("access", "Eingebauter Administrator aus oder mit wechselndem Passwort (LAPS)",
                  "Gleiche Administrator-Passwörter auf vielen Rechnern öffnen nach einem Fund alle Türen."),
    "mac_guest": ("access", "Gastzugang aus", "Ohne Gastzugang kommt niemand ohne eigenes Konto an den Mac."),
    "mac_autologin": ("access", "Keine automatische Anmeldung",
                      "Sonst ist der Mac nach dem Einschalten für jeden offen, der davor sitzt."),
    "autoupdate": ("updates", "Sicherheitsupdates kommen automatisch",
                   "Lücken werden oft schon wenige Tage nach Bekanntwerden ausgenutzt."),
    "patches": ("updates", "Sicherheitsupdates sind installiert",
                "Ein offenes Sicherheitsupdate heißt: Die Lücke ist bekannt und noch offen."),
    "reboot": ("updates", "Kein Neustart offen",
               "Manche Updates (z. B. am Systemkern) wirken erst nach einem Neustart."),
    "eol": ("updates", "Betriebssystem bekommt noch Updates",
            "Für ein System ohne Herstellerunterstützung werden neue Lücken nicht mehr geschlossen."),
    "vulns": ("updates", "Keine bekannten Sicherheitslücken",
              "Die installierte Software hat keine veröffentlichten Schwachstellen."),
    "firewall": ("network", "Firewall eingeschaltet",
                 "Die Firewall lässt nur die Verbindungen herein, die wirklich gebraucht werden."),
    "insecure_services": ("network", "Keine unverschlüsselten Fernzugänge (Telnet, FTP, rsh)",
                          "Diese alten Dienste übertragen Passwörter lesbar durchs Netz."),
    "x11": ("network", "Keine grafische Weiterleitung über SSH (X11)",
            "Ein Server braucht keine Fenster-Weiterleitung – abgeschaltet ist eine Angriffsfläche weniger."),
    "win_smb1": ("network", "Veraltetes Dateifreigabe-Protokoll SMBv1 aus",
                 "Über SMBv1 haben sich Erpressungstrojaner wie WannaCry verbreitet."),
    "ntp": ("system", "Uhrzeit stimmt",
            "Eine falsche Uhr stört Anmeldungen, Zertifikate und macht Protokolle unbrauchbar."),
    "win_defender": ("system", "Virenschutz aktiv", "Erkennt und blockiert bekannte Schadsoftware."),
    "win_uac": ("system", "Benutzerkontensteuerung an",
                "Programme bekommen Admin-Rechte nur nach Rückfrage."),
    "win_bitlocker": ("system", "Festplatte verschlüsselt (BitLocker)",
                      "Bei Diebstahl des Geräts bleiben die Daten unlesbar."),
    "win_secureboot": ("system", "Sicherer Start (Secure Boot)",
                       "Verhindert, dass sich Schadsoftware schon vor Windows einnistet."),
    "mac_filevault": ("system", "Festplatte verschlüsselt (FileVault)",
                      "Bei Diebstahl des Geräts bleiben die Daten unlesbar."),
    "mac_gatekeeper": ("system", "Nur geprüfte Programme (Gatekeeper)",
                       "macOS startet nur Programme bekannter Entwickler ohne Rückfrage."),
    "mac_sip": ("system", "Systemschutz (SIP) an", "Schützt die Systemdateien vor Veränderung – auch durch Admins."),
}


def plain(cid: str) -> tuple[str, str, str]:
    """-> (Thema, verständlicher Titel, warum wichtig); unbekannte Prüfungen mit ihrem technischen Titel."""
    return PLAIN.get(cid) or ("system", ALL_CHECKS.get(cid, (cid,))[0], "")


def systems(cid: str) -> list[str]:
    """Für welche Systeme es die Prüfung gibt (Linux, Windows, macOS)."""
    return [n for n, d in (("Linux", CHECKS), ("Windows", WINDOWS_CHECKS), ("macOS", MAC_CHECKS)) if cid in d]


# Kurzform eines nicht erfüllten Punkts (Chips in der Maschinenliste)
PROBLEM = {
    "ssh_root": "root darf sich per Passwort anmelden", "ssh_password": "Fernanmeldung mit Passwort möglich",
    "ssh_empty": "Fernanmeldung ohne Passwort möglich", "empty_passwords": "Konto ohne Passwort",
    "uid0": "weiteres Administrator-Konto", "sudo_nopasswd": "Admin-Rechte ohne Passwort",
    "service_access": "Dienstzugang nicht dicht", "win_rdp_nla": "Remotedesktop ohne NLA", "win_guest": "Gastkonto an", "win_admin": "Administrator-Konto aktiv",
    "mac_guest": "Gastzugang an", "mac_autologin": "automatische Anmeldung an",
    "autoupdate": "keine automatischen Updates", "patches": "Sicherheitsupdates offen", "reboot": "Neustart offen",
    "eol": "System ohne Updates (Support-Ende)", "vulns": "bekannte Sicherheitslücken",
    "firewall": "Firewall aus", "insecure_services": "unverschlüsselter Fernzugang offen", "x11": "X11-Weiterleitung an",
    "win_smb1": "SMBv1 an", "ntp": "Uhrzeit nicht synchron", "win_defender": "Virenschutz aus",
    "win_uac": "Benutzerkontensteuerung aus", "win_bitlocker": "Festplatte unverschlüsselt",
    "win_secureboot": "Secure Boot aus", "mac_filevault": "Festplatte unverschlüsselt",
    "mac_gatekeeper": "Gatekeeper aus", "mac_sip": "Systemschutz aus",
}
