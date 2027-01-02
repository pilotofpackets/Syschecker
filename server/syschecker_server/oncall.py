"""Bereitschaft: Alarme bestätigen, Eskalation und Bereitschaftsplan.

**Alarm:** Ein kritisches Ereignis (Host offline, Dienst ausgefallen, Backup fehlgeschlagen …) wird – zusätzlich zu den
normalen Benachrichtigungen – zum Alarm, den jemand **bestätigen** („ich kümmere mich“) und später als **erledigt**
schließen muss. Dasselbe Ereignis noch einmal (gleiche Art, gleicher Host, gleicher Text ohne Zahlen) zählt beim
offenen Alarm mit, statt einen neuen auszulösen. Kommt die passende Entwarnung (Host wieder online, Container wieder in
Ordnung), schließt syschecker den Alarm selbst.

**Bereitschaftsplan:** eine Rotation aus syschecker-Benutzern – Dienstwechsel wöchentlich (Wochentag und Uhrzeit)
oder täglich, in der Zeitzone des Servers – plus **Vertretungen** für einzelne Zeiträume (Urlaub, Tausch).

**Eskalation:** Stufen mit Wartezeit ab Alarmbeginn, z. B. sofort die Bereitschaft, nach 15 min die Vertretung (nächste
Person im Plan), nach 30 min alle Admins. Danach Erinnerung in festem Abstand an alle bisher Gerufenen, bis jemand
bestätigt. Gerufen wird persönlich: E-Mail an die Adresse des Kontos, Push an die App-Geräte des Benutzers (auch wenn
die Mitteilungen dort gefiltert sind; wie jeder Push ohne Inhalt) und, falls hinterlegt, ein eigenes ntfy-Thema (dringend, mit Knopf zum Alarm).
Nach dem Bestätigen erfahren die anderen Gerufenen, wer übernommen hat.
"""

from __future__ import annotations

import json
import logging
import re
import urllib.request
from datetime import date, datetime, time as dtime, timedelta

from . import dates, i18n, tlsctx
from .db import Database, has_role, now

log = logging.getLogger("syschecker.oncall")

PERIODS = {"week": "wöchentlich", "day": "täglich"}
WEEKDAYS = ["Montag", "Dienstag", "Mittwoch", "Donnerstag", "Freitag", "Samstag", "Sonntag"]
TARGETS = {"oncall": "Bereitschaft (wer gerade Dienst hat)", "backup": "Vertretung (nächste Person im Plan)",
           "team": "Team der Maschine", "members": "alle im Bereitschaftsplan", "admins": "alle Admins"}
STATUSES = {"open": "offen", "acked": "bestätigt", "resolved": "erledigt"}
MAX_STEPS = 5
DEFAULTS = {
    "enabled": False,
    "kinds": [],                       # leer = alle kritischen Ereignisse
    "client_kinds": None,              # Auswahl für Clients: None = wie für Server, [] = keine
    "members": [],                     # Rotation in dieser Reihenfolge
    "period": "week",
    "handover_day": 0,                 # Montag
    "handover_time": "09:00",
    "anchor": "",                      # JJJJ-MM-TT: an diesem Dienstwechsel beginnt die erste Person
    "steps": [{"after": 0, "to": "oncall"}, {"after": 15, "to": "backup"}, {"after": 30, "to": "admins"}],
    "repeat": 30,                      # Minuten; 0 = keine Erinnerung
    "contacts": {},                    # Benutzer -> {"ntfy": "https://ntfy.sh/thema"}
}
# Entwarnung -> schließt offene Alarme dieser Arten auf demselben Host
RESOLVES = {"online": ("offline",), "container_recovered": ("container_problem",),
            "health_recovered": ("disk_full", "unit_failed", "resources")}
# VMs ohne Agent haben keine Maschine in syschecker: Entwarnung findet ihren Alarm über die VM am Anfang des Titels
RESOLVES_VM = {"vm_running": ("vm_stopped", " läuft wieder"), "vm_reachable": ("vm_unreachable", " wieder erreichbar")}
NTFY_RE = re.compile(r"^https?://[^\s/]+/[A-Za-z0-9_-]{1,64}$")


# --------------------------------------------------------------------------
# Einstellungen
# --------------------------------------------------------------------------

def config(db: Database) -> dict:
    cfg = json.loads(json.dumps(DEFAULTS))
    try:
        cfg.update(json.loads(db.get_setting("oncall") or "{}"))
    except ValueError:
        pass
    return cfg


def alert_kinds(cfg: dict) -> set[str]:
    from .notify import SEVERITY
    return set(cfg.get("kinds") or [k for k, s in SEVERITY.items() if s == "critical"])


def client_alert_kinds(cfg: dict) -> set[str]:
    """Welche Meldungen von Clients ein Alarm werden. Was es nur einmal gibt (notify.CLIENT_EVENTS), folgt der
    Auswahl für Server."""
    from .notify import CLIENT_EVENTS
    own = cfg.get("client_kinds")
    return alert_kinds(cfg) if own is None else {k for k in alert_kinds(cfg) if k not in CLIENT_EVENTS} | set(own)


def save_config(db: Database, body: dict, actor: str) -> dict:
    """Prüft und speichert. body wie DEFAULTS; fehlende Felder bleiben."""
    from .notify import CLIENT_EVENTS, SEVERITY
    cfg = config(db)
    users = {u["username"]: u for u in db.query("SELECT username, disabled FROM users")}
    if "enabled" in body:
        cfg["enabled"] = bool(body["enabled"])
    if "members" in body:
        members = [str(m).strip() for m in body.get("members") or [] if str(m).strip()]
        unknown = [m for m in members if m not in users]
        if unknown:
            raise ValueError("Unbekannte Benutzer im Bereitschaftsplan: " + ", ".join(unknown))
        cfg["members"] = list(dict.fromkeys(members))
    if "period" in body:
        if body["period"] not in PERIODS:
            raise ValueError("Dienstwechsel: week oder day")
        cfg["period"] = body["period"]
    if "handover_day" in body:
        try:
            day = int(body["handover_day"])
        except (TypeError, ValueError):
            day = -1
        if not 0 <= day <= 6:
            raise ValueError("Wochentag des Dienstwechsels: 0 (Montag) bis 6 (Sonntag)")
        cfg["handover_day"] = day
    if "handover_time" in body:
        hhmm = str(body["handover_time"] or "").strip()
        if not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", hhmm):
            raise ValueError("Uhrzeit des Dienstwechsels als HH:MM, z. B. 09:00")
        cfg["handover_time"] = hhmm
    if "anchor" in body:
        anchor = str(body["anchor"] or "").strip()
        if anchor:
            try:
                anchor = dates.parse_day(anchor)
            except ValueError:
                raise ValueError("Beginn der Rotation als Datum TT.MM.JJJJ")
        cfg["anchor"] = anchor
    if "steps" in body:
        steps = []
        for s in body.get("steps") or []:
            if not isinstance(s, dict) or not str(s.get("to") or "").strip():
                continue
            to = str(s["to"]).strip()
            if to not in TARGETS and not (to.startswith("user:") and to[5:] in users):
                raise ValueError(f"Eskalationsziel {to!r} unbekannt")
            try:
                after = int(s.get("after") or 0)
            except (TypeError, ValueError):
                raise ValueError("Wartezeit der Eskalation in Minuten")
            if not 0 <= after <= 1440:
                raise ValueError("Wartezeit der Eskalation: 0 bis 1440 Minuten")
            steps.append({"after": after, "to": to})
        if not steps:
            raise ValueError("Mindestens eine Eskalationsstufe angeben")
        if len(steps) > MAX_STEPS:
            raise ValueError(f"Höchstens {MAX_STEPS} Eskalationsstufen")
        cfg["steps"] = sorted(steps, key=lambda s: s["after"])
    if "repeat" in body:
        try:
            repeat = int(body["repeat"] or 0)
        except (TypeError, ValueError):
            repeat = -1
        if not 0 <= repeat <= 1440:
            raise ValueError("Erinnerung: 0 (aus) bis 1440 Minuten")
        cfg["repeat"] = repeat
    if "kinds" in body:
        kinds = [str(k) for k in body.get("kinds") or []]
        unknown = [k for k in kinds if k not in SEVERITY]
        if unknown:
            raise ValueError("Unbekannte Ereignisse: " + ", ".join(unknown))
        cfg["kinds"] = kinds
    if "client_kinds" in body:
        chosen = body["client_kinds"]
        unknown = [str(k) for k in chosen or [] if k not in CLIENT_EVENTS]
        if unknown:
            raise ValueError("Unbekannte Ereignisse für Clients: " + ", ".join(unknown))
        cfg["client_kinds"] = None if chosen is None else [str(k) for k in chosen]
    if "contacts" in body:
        contacts = {}
        for user, c in (body.get("contacts") or {}).items():
            url = str((c or {}).get("ntfy") or "").strip()
            if url and not NTFY_RE.match(url):
                raise ValueError(f"ntfy-Thema für {user}: vollständige Adresse wie https://ntfy.sh/mein-thema")
            if url and user in users:
                contacts[user] = {"ntfy": url}
        cfg["contacts"] = contacts
    db.set_setting("oncall", json.dumps(cfg))
    db.audit(actor, "oncall.settings", ("an" if cfg["enabled"] else "aus") + f", {len(cfg['members'])} im Plan")
    return cfg


def public_config(cfg: dict, admin: bool) -> dict:
    """Für API und App; ntfy-Themen (wer sie kennt, kann mitlesen) nur für Admins."""
    out = {k: v for k, v in cfg.items() if k != "contacts"}
    if admin:
        out["contacts"] = cfg.get("contacts") or {}
    return out


# --------------------------------------------------------------------------
# Bereitschaftsplan
# --------------------------------------------------------------------------

def _zone(db: Database):
    from . import usertz
    return usertz.server_zone(db)


def _shift_start(cfg: dict, at: float, tz) -> datetime:
    """Beginn der Schicht, in der ``at`` liegt (lokale Zeit des Servers)."""
    local = datetime.fromtimestamp(at, tz)
    hh, mm = (int(x) for x in cfg["handover_time"].split(":"))
    start = datetime.combine(local.date(), dtime(hh, mm), tz)
    if cfg["period"] == "week":
        start -= timedelta(days=(local.weekday() - int(cfg["handover_day"])) % 7)
    if start > local:
        start -= timedelta(days=7 if cfg["period"] == "week" else 1)
    return start


def _next_start(cfg: dict, start: datetime) -> datetime:
    nxt = start.date() + timedelta(days=7 if cfg["period"] == "week" else 1)
    return datetime.combine(nxt, start.timetz().replace(tzinfo=None), start.tzinfo)


def _index(cfg: dict, start: datetime) -> int:
    """Position in der Rotation für die Schicht ab ``start`` (über Kalendertage gezählt – sommerzeitfest)."""
    members = cfg["members"]
    try:
        anchor = date.fromisoformat(cfg.get("anchor") or "")
    except ValueError:
        anchor = date(2024, 1, 1)
    days = (start.date() - anchor).days
    n = days // 7 if cfg["period"] == "week" else days
    return n % len(members)


def overrides(db: Database, since: float | None = None) -> list[dict]:
    since = now() - 86400 if since is None else since
    return db.query("SELECT * FROM oncall_overrides WHERE ends_at > ? ORDER BY starts_at", (int(since),))


def who(db: Database, at: float | None = None, cfg: dict | None = None) -> dict:
    """Wer hat Dienst? {user, until, override, backup, rotation_user}"""
    cfg = cfg or config(db)
    at = at or now()
    if not cfg["members"]:
        ov = db.one("SELECT * FROM oncall_overrides WHERE starts_at <= ? AND ends_at > ? ORDER BY id DESC LIMIT 1",
                    (int(at), int(at)))
        return {"user": ov["username"] if ov else None, "until": ov["ends_at"] if ov else None,
                "override": ov, "backup": None, "rotation_user": None}
    tz = _zone(db)
    start = _shift_start(cfg, at, tz)
    i = _index(cfg, start)
    rot = cfg["members"][i]
    nxt = cfg["members"][(i + 1) % len(cfg["members"])]
    until = int(_next_start(cfg, start).timestamp())
    ov = db.one("SELECT * FROM oncall_overrides WHERE starts_at <= ? AND ends_at > ? ORDER BY id DESC LIMIT 1",
                (int(at), int(at)))
    user = ov["username"] if ov else rot
    backup = rot if ov and rot != user else (nxt if nxt != user else None)
    return {"user": user, "until": min(until, ov["ends_at"]) if ov else until, "override": ov, "backup": backup,
            "rotation_user": rot}


def shifts(db: Database, count: int = 8, at: float | None = None, cfg: dict | None = None) -> list[dict]:
    """Die nächsten Schichten der Rotation (ohne Vertretungen) – für die Übersicht."""
    cfg = cfg or config(db)
    if not cfg["members"]:
        return []
    tz = _zone(db)
    start = _shift_start(cfg, at or now(), tz)
    out = []
    for _ in range(count):
        end = _next_start(cfg, start)
        s, e = int(start.timestamp()), int(end.timestamp())
        ovs = db.query("SELECT username, starts_at, ends_at, note FROM oncall_overrides WHERE starts_at < ? AND "
                       "ends_at > ? ORDER BY starts_at", (e, s))
        out.append({"user": cfg["members"][_index(cfg, start)], "starts_at": s, "ends_at": e, "overrides": ovs})
        start = end
    return out


def add_override(db: Database, username: str, starts_at: int, ends_at: int, note: str, actor: str) -> int:
    if not db.one("SELECT 1 FROM users WHERE username = ? AND disabled = 0", (username,)):
        raise ValueError(f"Benutzer {username} gibt es nicht (oder er ist deaktiviert)")
    if ends_at <= starts_at:
        raise ValueError("Das Ende der Vertretung muss nach dem Beginn liegen")
    if ends_at - starts_at > 90 * 86400:
        raise ValueError("Eine Vertretung dauert höchstens 90 Tage")
    if ends_at <= now():
        raise ValueError("Die Vertretung liegt ganz in der Vergangenheit")
    cur = db.execute("INSERT INTO oncall_overrides(username, starts_at, ends_at, note, created_by, created_at) "
                     "VALUES(?, ?, ?, ?, ?, ?)", (username, int(starts_at), int(ends_at), note[:200], actor, now()))
    db.audit(actor, "oncall.override", f"{username} {starts_at}–{ends_at}")
    return cur.lastrowid


def delete_override(db: Database, oid: int, actor: str) -> bool:
    ok = db.execute("DELETE FROM oncall_overrides WHERE id = ?", (oid,)).rowcount > 0
    if ok:
        db.audit(actor, "oncall.override_delete", str(oid))
    return ok


# --------------------------------------------------------------------------
# Alarme
# --------------------------------------------------------------------------

def _key(kind: str, host: dict | None, title: str) -> str:
    if any(kind == opened for opened, _ in RESOLVES_VM.values()):     # Nummern gehören hier zum Namen der VM
        return f"{kind}::{title[:160]}"
    return f"{kind}:{(host or {}).get('id') or ''}:{re.sub(r'[0-9]+([.,][0-9]+)?', '#', title)[:160]}"


def _log(db: Database, alert_id: int, action: str, who_: str = "", detail: str = "") -> None:
    db.execute("INSERT INTO alert_log(alert_id, ts, action, username, detail) VALUES(?, ?, ?, ?, ?)",
               (alert_id, now(), action, who_, detail[:1000]))


def on_event(db: Database, kind: str, severity: str, title: str, body: str, host: dict | None,
             client: bool = False, vm_ref: str = "") -> int | None:
    """Aus Notifier.emit: Alarm öffnen bzw. mitzählen oder per Entwarnung schließen. Liefert die Alarm-ID."""
    cfg = config(db)
    if not cfg["enabled"]:
        return None
    if kind in RESOLVES and host:
        for a in db.query("SELECT id FROM alerts WHERE status != 'resolved' AND host_id = ? AND kind IN (%s)"
                          % ",".join("?" * len(RESOLVES[kind])), (host["id"], *RESOLVES[kind])):
            resolve(db, a["id"], "", auto=f"Entwarnung: {title}")
        return None
    if kind in RESOLVES_VM:
        opened, suffix = RESOLVES_VM[kind]
        vm = title.removesuffix(suffix) + " "
        for a in db.query("SELECT id, title FROM alerts WHERE status != 'resolved' AND kind = ?", (opened,)):
            if a["title"].startswith(vm):
                resolve(db, a["id"], "", auto=f"Entwarnung: {title}")
        return None
    if kind not in (client_alert_kinds(cfg) if client else alert_kinds(cfg)):
        return None
    chosen = cfg.get("client_kinds") if client and cfg.get("client_kinds") is not None else cfg.get("kinds")
    if not chosen and severity != "critical":   # Voreinstellung „alle kritischen“: eine Platten-Warnung
        return None                                       # (Art sonst kritisch) weckt niemanden
    key = _key(kind, host, title)
    row = db.one("SELECT id FROM alerts WHERE dedup_key = ? AND status != 'resolved'", (key,))
    ts = now()
    if row:
        db.execute("UPDATE alerts SET count = count + 1, last_at = ?, body = ? WHERE id = ?",
                   (ts, (body or "")[:2000], row["id"]))
        return row["id"]
    cur = db.execute(
        "INSERT INTO alerts(dedup_key, kind, severity, host_id, hostname, title, body, status, opened_at, last_at, "
        "count, level, next_at, paged, vm_ref) VALUES(?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, 1, 0, ?, '[]', ?)",
        (key, kind, severity, (host or {}).get("id"), (host or {}).get("hostname"), title[:300], (body or "")[:2000],
         ts, ts, ts, vm_ref))
    _log(db, cur.lastrowid, "opened", "", title)
    return cur.lastrowid


def get_alert(db: Database, aid: int) -> dict | None:
    a = db.one("SELECT * FROM alerts WHERE id = ?", (aid,))
    if a:
        a["paged"] = json.loads(a.get("paged") or "[]")
        a["status_label"] = STATUSES.get(a["status"], a["status"])
        a["log"] = db.query("SELECT ts, action, username, detail FROM alert_log WHERE alert_id = ? ORDER BY id", (aid,))
    return a


def list_alerts(db: Database, status: str = "active", limit: int = 100) -> list[dict]:
    where = {"active": "status != 'resolved'", "open": "status = 'open'", "acked": "status = 'acked'",
             "resolved": "status = 'resolved'", "all": "1 = 1"}.get(status)
    if where is None:
        raise ValueError("status: active | open | acked | resolved | all")
    rows = db.query(f"SELECT * FROM alerts WHERE {where} ORDER BY status = 'resolved', opened_at DESC LIMIT ?",
                    (min(int(limit), 500),))
    for a in rows:
        a["paged"] = json.loads(a.get("paged") or "[]")
        a["status_label"] = STATUSES.get(a["status"], a["status"])
    return rows


def may_handle(db: Database, username: str, role: str | None = None) -> bool:
    """Bestätigen/Erledigen: ab Rolle operator oder wer im Bereitschaftsplan steht (auch als Vertretung)."""
    if role is None:
        row = db.one("SELECT role FROM users WHERE username = ?", (username,))
        role = row["role"] if row else None
    return bool(role) and (has_role(role, "operator") or username in config(db)["members"]
                           or bool(db.one("SELECT 1 FROM oncall_overrides WHERE username = ?", (username,))))


def ack(db: Database, aid: int, username: str) -> dict:
    a = db.one("SELECT * FROM alerts WHERE id = ?", (aid,))
    if not a:
        raise LookupError("Alarm nicht gefunden")
    if a["status"] == "resolved":
        raise ValueError("Der Alarm ist schon erledigt")
    if a["status"] == "acked":
        raise ValueError(f"Schon bestätigt von {a['acked_by']}")
    db.execute("UPDATE alerts SET status = 'acked', acked_by = ?, acked_at = ?, next_at = NULL, announced = 0 "
               "WHERE id = ? AND status = 'open'", (username, now(), aid))
    _log(db, aid, "acked", username)
    db.audit(username, "alert.ack", f"#{aid} {a['title']}"[:300])
    return get_alert(db, aid)


def resolve(db: Database, aid: int, username: str, note: str = "", auto: str = "") -> dict:
    a = db.one("SELECT * FROM alerts WHERE id = ?", (aid,))
    if not a:
        raise LookupError("Alarm nicht gefunden")
    if a["status"] == "resolved":
        raise ValueError("Der Alarm ist schon erledigt")
    db.execute("UPDATE alerts SET status = 'resolved', resolved_by = ?, resolved_at = ?, resolve_note = ?, "
               "next_at = NULL WHERE id = ?", (username or "syschecker", now(), (note or auto)[:1000], aid))
    _log(db, aid, "resolved", username or "syschecker", note or auto)
    if username:
        db.audit(username, "alert.resolve", f"#{aid} {a['title']}"[:300])
    return get_alert(db, aid)


def open_count(db: Database) -> int:
    if not config(db)["enabled"]:
        return 0
    return db.one("SELECT COUNT(*) AS n FROM alerts WHERE status = 'open'")["n"]


# --------------------------------------------------------------------------
# Rufen und Eskalieren
# --------------------------------------------------------------------------

def targets(db: Database, cfg: dict, to: str, alert: dict, at: float | None = None) -> list[str]:
    """Benutzernamen für ein Eskalationsziel (aktive Konten)."""
    users: list[str] = []
    if to == "oncall" or to == "backup":
        w = who(db, at, cfg)
        users = [w["user"] if to == "oncall" else w["backup"]]
        if to == "oncall" and not w["user"]:                 # niemand eingeteilt: an die Admins
            to = "admins"
    if to == "members":
        users = list(cfg["members"])
    if to == "team":
        from .teams import team_for_host, team_for_vm
        team = team_for_host(db, alert["host_id"]) if alert.get("host_id") else team_for_vm(db, alert.get("vm_ref"))
        users = [u for u in str((team or {}).get("member_users") or "").split(",") if u]
    if to == "admins":
        users = [u["username"] for u in db.query("SELECT username FROM users WHERE role = 'admin' AND disabled = 0")]
    if to.startswith("user:"):
        users = [to[5:]]
    active = {u["username"] for u in db.query("SELECT username FROM users WHERE disabled = 0")}
    return [u for u in dict.fromkeys(users) if u and u in active]


def _send_ntfy(url: str, title: str, body: str, link: str, urgent: bool) -> None:
    headers = {"Title": title.encode("utf-8").decode("latin-1", "replace"), "Priority": "5" if urgent else "3",
               "Tags": "rotating_light" if urgent else "white_check_mark"}
    if link:
        headers["Click"] = link
        headers["Actions"] = f"view, Alarm öffnen, {link}".encode("utf-8").decode("latin-1", "replace")
    req = urllib.request.Request(url, data=body.encode(), headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=15, context=tlsctx.context()) as resp:
        resp.read()


def _page_payload(alert_id: int, urgent: bool) -> dict:
    """Ruf per Apple Push – wie alle Pushes ohne Inhalt: feste Texte aus dem String-Katalog der App, nur die
    Alarm-ID. Die Details sieht die gerufene Person in der App (Bereitschaft & Alarme)."""
    return {"aps": {"alert": {"title-loc-key": "PAGE_TITLE", "loc-key": "PAGE_BODY" if urgent else "PAGE_ACKED"},
                    "sound": "default", "thread-id": "syschecker-alarm",
                    "interruption-level": "time-sensitive" if urgent else "active", "category": "SC_ALERT"},
            "sc": {"alert": alert_id}}


transport_ntfy = _send_ntfy           # austauschbar für Tests


def page(db: Database, alert: dict, users: list[str], reason: str, notifier=None, urgent: bool = True) -> list[str]:
    """Benutzer persönlich rufen (E-Mail, App-Push, ntfy). Liefert die Fehler."""
    from . import apppush, notify
    cfg = config(db)
    ncfg = notify.load_config(db)
    base = (ncfg.get("public_url") or "").rstrip("/")
    link = f"{base}/oncall/alerts/{alert['id']}" if base else ""
    push_cfg = apppush.load(db)
    errors = []
    for user in users:
        u = db.one("SELECT username, email, language FROM users WHERE username = ?", (user,)) or {}
        lang = u.get("language") or i18n.default_language(db)
        t = lambda s: i18n.t(s, lang)  # noqa: E731
        icon = "🔴" if urgent else "✅"
        title = f"{icon} {t(reason)}: {t(alert['title'])}"
        lines = [t(alert.get("body") or ""), (t("Host") + ": " + alert["hostname"]) if alert.get("hostname") else "",
                 (t("Alarm öffnen und bestätigen") + ": " + link) if link and urgent else ""]
        body = "\n".join(x for x in lines if x)
        sent = False
        if u.get("email") and notify.active(ncfg, "email"):
            try:
                notifier_send = notifier.email_transport if notifier else notify.send_email
                notifier_send(ncfg["email"], [u["email"]], f"[syschecker] {title}", body)
                sent = True
            except Exception as e:  # noqa: BLE001
                errors.append(f"{user} E-Mail: {e}")
        if apppush.active(push_cfg):
            for dev in db.query("SELECT * FROM devices WHERE username = ? AND apns_token != ''", (user,)):
                err = apppush.send(db, push_cfg, dev, _page_payload(alert["id"], urgent))
                if err:
                    errors.append(f"{user} App ({dev['name']}): {err}")
                else:
                    sent = True
        url = ((cfg.get("contacts") or {}).get(user) or {}).get("ntfy")
        if url:
            try:
                transport_ntfy(url, title, body, link, urgent)
                sent = True
            except Exception as e:  # noqa: BLE001
                errors.append(f"{user} ntfy: {e}")
        if not sent and not any(e.startswith(user + " ") for e in errors):
            errors.append(f"{user}: keine Adresse (E-Mail im Konto, App mit Mitteilungen oder ntfy-Thema)")
    return errors


def escalate(db: Database, at: int | None = None, notifier=None) -> int:
    """Fällige Stufen und Erinnerungen ausführen; Bestätigungen an die anderen Gerufenen melden."""
    at = int(at or now())
    cfg = config(db)
    if not cfg["enabled"]:
        return 0
    steps = cfg["steps"]
    n = 0
    for a in db.query("SELECT * FROM alerts WHERE status = 'open' AND next_at IS NOT NULL AND next_at <= ? "
                      "ORDER BY id", (at,)):
        paged = json.loads(a.get("paged") or "[]")
        level = int(a["level"])
        if level < len(steps):
            step = steps[level]
            users = targets(db, cfg, step["to"], a, at)
            reason = "Alarm" if level == 0 else "Alarm eskaliert"
            label = TARGETS.get(step["to"]) or step["to"][5:]
            nxt = level + 1
            next_at = (a["opened_at"] + steps[nxt]["after"] * 60) if nxt < len(steps) else \
                (at + cfg["repeat"] * 60 if cfg["repeat"] else None)
            detail = f"Stufe {level + 1} ({label}): " + (", ".join(users) or "niemand erreichbar")
        else:
            users = paged
            reason = "Erinnerung: Alarm nicht bestätigt"
            nxt = level
            next_at = at + cfg["repeat"] * 60 if cfg["repeat"] else None
            detail = "Erinnerung an " + (", ".join(users) or "niemanden")
        errors = page(db, a, users, reason, notifier) if users else []
        paged = list(dict.fromkeys(paged + users))
        db.execute("UPDATE alerts SET level = ?, next_at = ?, paged = ? WHERE id = ? AND status = 'open'",
                   (max(nxt, level), max(next_at, at + 60) if next_at else None, json.dumps(paged), a["id"]))
        _log(db, a["id"], "paged", "", detail + (" – Fehler: " + "; ".join(errors) if errors else ""))
        if errors:
            log.warning("Bereitschaft: Alarm #%s: %s", a["id"], "; ".join(errors))
        n += 1
    for a in db.query("SELECT * FROM alerts WHERE status IN ('acked', 'resolved') AND announced = 0 AND acked_by "
                      "IS NOT NULL"):
        others = [u for u in json.loads(a.get("paged") or "[]") if u != a["acked_by"]]
        db.execute("UPDATE alerts SET announced = 1 WHERE id = ?", (a["id"],))
        if others:
            page(db, a, others, f"Übernommen von {a['acked_by']}", notifier, urgent=False)
    return n


def prune(db: Database, at: int | None = None) -> int:
    cutoff = int((at or now()) - 365 * 86400)
    db.execute("DELETE FROM alert_log WHERE alert_id IN (SELECT id FROM alerts WHERE status = 'resolved' AND "
               "resolved_at < ?)", (cutoff,))
    n = db.execute("DELETE FROM alerts WHERE status = 'resolved' AND resolved_at < ?", (cutoff,)).rowcount
    db.execute("DELETE FROM oncall_overrides WHERE ends_at < ?", (cutoff,))
    return n


def scheduled_task(db: Database, notifier=None):
    def tick(now_ts: float) -> None:
        try:
            escalate(db, int(now_ts), notifier)
        except Exception:  # noqa: BLE001
            log.exception("Bereitschaft: Eskalation fehlgeschlagen")
    return tick
