"""Gemeinsame Git-Projekte: dasselbe Repository identisch auf mehreren Maschinen (z. B. drei Webserver).

Ein gemeinsames Projekt (Tabelle ``git_sets``) hält Adresse, Verzeichnis und Einstellungen einmal. Je Maschine gibt es
weiter ein normales Git-Projekt (``git_projects.set_id``) – Abgleich, Aktualisieren, Startskript, geprüftes Update und
Jobs laufen also genau wie bisher, nur die Einstellungen kommen von hier.

Einrichten einer Maschine (``prepare``), Schritt für Schritt und nur, was noch fehlt:

1. Git installieren (Job ``install``) – die übrigen Schritte warten auf diesen Job;
2. das Verzeichnis freigeben (``git_roots_set``), zusätzlich zu den schon freigegebenen;
3. öffentlich (https): klonen. Privat (SSH): Deploy-Key anlegen; geklont wird, wenn alle Schlüssel eingetragen sind.
   Jede Maschine hat ihren eigenen Schlüssel – der private Teil verlässt sie nie.

Aktualisieren geht auf allen gleichzeitig oder **eine nach der anderen** (``roll``): Die erste holt den neuen Stand, alle
weiteren genau denselben Commit. Schlägt eine fehl (Pull, Startskript oder Funktionsprüfung), bleibt der Rest auf dem
alten Stand.
"""

from __future__ import annotations

import json
import re

from . import gitprojects, runlock
from .db import Database, now
from .plural import count as pl_count

FIELDS = ("name", "run_as", "branch", "script", "script_always", "script_clone", "script_timeout", "script_root", "interval_min",
          "action", "checks")
OFFLINE = 300                   # meldet sich eine Maschine so lange nicht, wird sie beim Aktualisieren übersprungen
PENDING_LIMIT = 900             # so lange darf ein Auftrag bei einer nicht erreichbaren Maschine liegen
_locks = runlock.Guard("git-roll", ttl=120)

STATES = {"empty": ("keine Maschinen", ""), "setup": ("wird eingerichtet", "warn"), "error": ("Fehler", "crit"),
          "behind": ("neuer Stand verfügbar", "warn"), "dirty": ("lokale Änderungen", "warn"),
          "detached": ("kein Branch ausgecheckt", "warn"), "mixed": ("unterschiedliche Stände", "warn"), "unknown": ("noch nicht geprüft", ""),
          "current": ("überall gleich", "ok")}


# --------------------------------------------------------------------------
# Hilfen
# --------------------------------------------------------------------------

def repo_key(url: str) -> str:
    """Adresse ohne Schreibweise: git@github.com:firma/shop.git = https://github.com/firma/shop -> github.com/firma/shop."""
    u = re.sub(r"^[a-z+]+://", "", str(url or "").strip().lower())
    u = re.sub(r"^[^/@]*@", "", u)
    u = re.sub(r":\d+/", "/", u, count=1).replace(":", "/", 1)
    return re.sub(r"\.git$", "", u.rstrip("/"))


def is_public(url: str) -> bool:
    return str(url or "").startswith("https://")


def clean(body: dict, partial: bool = False) -> dict:
    """Eingaben prüfen. Leeres Verzeichnis = /srv/<Name des Repositorys>."""
    body = dict(body)
    out: dict = {}
    if not partial:
        url = str(body.get("url") or "").strip()
        if not str(body.get("path") or "").strip() and url:
            body["path"] = gitprojects.default_target(None, url)
        out["url"] = gitprojects.validate_params("git_clone", {"path": body.get("path"), "url": url,
                                                               "branch": body.get("branch")})["url"]
    else:
        body = {k: v for k, v in body.items() if k in FIELDS + ("rolling",)}
    out.update(gitprojects.clean(body, partial=partial))
    if "path" in out and not partial:
        gitprojects.validate_roots([_root_for(out["path"])])       # Systemverzeichnis? dann gleich sagen
    if "rolling" in body or not partial:
        out["rolling"] = 1 if body.get("rolling", True) not in (False, 0, "", "0", None) else 0
    return out


def unsuitable(host: dict | None) -> str:
    """Warum die Maschine kein Git-Projekt bekommen kann ('' = geeignet)."""
    if not host:
        return "gibt es nicht mehr"
    if (host.get("os_id") or "") in ("windows", "macos", "ios", "ipados"):
        return "Git-Projekte gibt es nur auf Linux-Maschinen"
    if host.get("pve_node"):
        return "geschützter Proxmox-Node"
    return ""


def git_missing(db: Database, host_id: str) -> bool:
    """Fehlt Git laut Paketliste? Ohne Paketliste (noch kein Inventar) lässt sich das nicht sagen: nein."""
    if db.one("SELECT 1 AS x FROM packages WHERE host_id = ? AND name IN ('git', 'git-core') LIMIT 1", (host_id,)):
        return False
    return db.one("SELECT 1 AS x FROM packages WHERE host_id = ? LIMIT 1", (host_id,)) is not None


def candidates(db: Database, taken: set[str] = frozenset()) -> list[dict]:
    """Maschinen, die ein gemeinsames Projekt bekommen können (für die Auswahl)."""
    out = []
    for h in db.list_hosts():
        if unsuitable(h) or h["id"] in taken:
            continue
        out.append({"id": h["id"], "hostname": h["hostname"], "os": h["os_pretty"] or h["os_id"] or "",
                    "git_missing": git_missing(db, h["id"])})
    return out


def group_choices(db: Database, ids: set[str]) -> list[dict]:
    """Hostgruppen mit ihren auswählbaren Mitgliedern: ein Klick hakt alle an."""
    from . import groups
    out = []
    for g in groups.overview(db):
        members = [h["id"] for h in g["members"] if h["id"] in ids]
        if members:
            out.append({"name": g["name"], "ids": members})
    return out


def _root_for(path: str) -> str:
    """Welche Freigabe das Verzeichnis braucht: /srv, sonst das übergeordnete Verzeichnis; ist das ein
    Systemverzeichnis, nur das Projektverzeichnis selbst."""
    if path.startswith(gitprojects.RECOMMENDED_ROOT + "/"):
        return gitprojects.RECOMMENDED_ROOT
    parent = path.rsplit("/", 1)[0] or "/"
    try:
        return gitprojects.validate_roots([parent])[0]
    except ValueError:
        return path


def _roots(db: Database, host_id: str) -> list[str]:
    """Freigaben der Maschine – auch solche, die beauftragt, aber noch nicht im Inventar sind (sonst überschriebe ein
    zweites Projekt die Freigabe des ersten)."""
    row = db.one("SELECT data_json, updated_at FROM git_found WHERE host_id = ?", (host_id,))
    roots = list((json.loads(row["data_json"]) if row else {}).get("roots") or [])
    job = db.one("SELECT params_json, status, finished_at FROM jobs WHERE host_id = ? AND type = 'git_roots_set' AND "
                 "status IN ('pending', 'running', 'success') ORDER BY id DESC LIMIT 1", (host_id,))
    if job and (job["status"] != "success" or not row or (job["finished_at"] or 0) >= (row["updated_at"] or 0)):
        roots = list((json.loads(job["params_json"] or "{}") or {}).get("roots") or [])
    return roots


# --------------------------------------------------------------------------
# Lesen
# --------------------------------------------------------------------------

def _decorate(s: dict) -> dict:
    s["roll"] = json.loads(s.pop("roll_json") or "{}")
    s["public"] = is_public(s["url"])
    m = re.match(r"^github\.com/([a-z0-9._-]+/[a-z0-9._-]+)$", repo_key(s["url"]))
    s["deploy_keys_url"] = f"https://github.com/{m.group(1)}/settings/keys/new" if m else ""
    return s


def get(db: Database, sid: int) -> dict | None:
    row = db.one("SELECT * FROM git_sets WHERE id = ?", (sid,))
    return _decorate(row) if row else None


def members(db: Database, sid: int, projects: list[dict] | None = None) -> list[dict]:
    items = projects if projects is not None else gitprojects.list_projects(db)
    return [p for p in items if p.get("set_id") == sid]


def _mark_old(items: list[dict]) -> None:
    """Maschinen, die laut letztem Abgleich „aktuell“ sind, während eine andere schon einen neueren Commit hat:
    outdated=True – sonst stünde dort „aktuell“, obwohl gerade erst ein Teil aktualisiert wurde."""
    newest = max((p["status"]["head"] for p in items if p["status"].get("head")),
                 key=lambda h: h.get("time") or 0, default=None)
    for p in items:
        p["outdated"] = bool(newest and p["state"] == "current" and _sha(p) != newest.get("sha"))


def summary(items: list[dict]) -> dict:
    """Zustand über alle Maschinen: der wichtigste zuerst."""
    heads = {(p["status"].get("head") or {}).get("sha", "") for p in items if p["state"] != "uncloned"}
    states = [p["state"] for p in items]
    failed = [p for p in items if p["state"] == "error" or p.get("last_error")]
    uncloned = [p for p in items if p["state"] == "uncloned"]
    if not items:
        state = "empty"
    elif failed:
        state = "error"
    elif uncloned:
        state = "setup"
    elif "behind" in states:
        state = "behind"
    elif "dirty" in states:
        state = "dirty"
    elif "detached" in states:
        state = "detached"
    elif "unknown" in states:
        state = "unknown"
    elif len(heads) > 1:
        state = "mixed"
    else:
        state = "current"
    label, cls = STATES[state]
    return {"state": state, "label": label, "cls": cls, "machines": len(items), "cloned": len(items) - len(uncloned),
            "uncloned": len(uncloned), "failed": len(failed), "behind": states.count("behind"),
            "busy": sum(1 for p in items if p.get("busy")), "commits": len(heads - {""}),
            # Schlüssel liegt vor, geklont ist noch nicht: der Benutzer ist am Zug
            "keys_open": sum(1 for p in uncloned if p["status"].get("deploy_key"))}


def full(db: Database, s: dict, projects: list[dict] | None = None) -> dict:
    items = members(db, s["id"], projects)
    _mark_old(items)
    names = {p["id"]: p["hostname"] for p in items}
    roll = s["roll"]
    if roll:
        roll["current_host"] = names.get(roll.get("current"), "")
        roll["queue_hosts"] = [names[i] for i in roll.get("queue") or [] if i in names]
    return dict(s, projects=items, summary=summary(items))


def list_sets(db: Database, projects: list[dict] | None = None) -> list[dict]:
    projects = projects if projects is not None else gitprojects.list_projects(db)
    return [full(db, _decorate(r), projects) for r in db.query("SELECT * FROM git_sets ORDER BY name, id")]


# --------------------------------------------------------------------------
# Anlegen, ändern, Maschinen hinzufügen und entfernen
# --------------------------------------------------------------------------

def create(db: Database, body: dict, host_ids: list[str], user: str, settings=None) -> tuple[dict, list[str]]:
    """Gemeinsames Projekt anlegen und auf allen gewählten Maschinen einrichten. -> (Projekt, übersprungen mit Grund)"""
    data = clean(body)
    host_ids = list(dict.fromkeys(str(h) for h in host_ids or [] if h))
    if not host_ids:
        raise ValueError("Mindestens eine Maschine auswählen")
    for s in db.query("SELECT id, name, url, path FROM git_sets WHERE path = ?", (data["path"],)):
        if repo_key(s["url"]) == repo_key(data["url"]):
            raise ValueError(f"Dieses Repository gibt es in {data['path']} schon als gemeinsames Projekt „{s['name']}“ – "
                             "dort Maschinen hinzufügen")
    cols = ("url", "path", *FIELDS, "rolling")
    sid = int(db.execute(f"INSERT INTO git_sets({', '.join(cols)}, created_at, created_by) "
                         f"VALUES({', '.join('?' * len(cols))}, ?, ?)",
                         (*(data[c] for c in cols), now(), user)).lastrowid)
    added, skipped = add_hosts(db, get(db, sid), host_ids, user, settings)
    if not added:
        db.execute("DELETE FROM git_sets WHERE id = ?", (sid,))
        raise ValueError("Auf keiner Maschine möglich – " + "; ".join(skipped))
    db.audit(user, "git.set_add", f"{data['name']} ({data['url']} → {data['path']}): {', '.join(added)}"
                                  + (" (Startskript als root)" if data["script_root"] else ""))
    return get(db, sid), skipped


def add_hosts(db: Database, s: dict, host_ids: list[str], user: str, settings=None) -> tuple[list[str], list[str]]:
    """-> (Hostnamen der hinzugefügten, übersprungene mit Grund)"""
    added, skipped = [], []
    for hid in dict.fromkeys(host_ids):
        host = db.get_host(str(hid))
        name = (host or {}).get("hostname") or str(hid)[:40]
        try:
            why = unsuitable(host)
            if why:
                raise ValueError(why)
            _add_host(db, s, host, user, settings)
            added.append(name)
        except ValueError as e:
            skipped.append(f"{name}: {e}")
    return added, skipped


def _add_host(db: Database, s: dict, host: dict, user: str, settings) -> None:
    key = repo_key(s["url"])
    row = db.one("SELECT id FROM git_projects WHERE host_id = ? AND path = ?", (host["id"], s["path"]))
    repo = next((r for r in gitprojects.found(db, host["id"])["repos"] if r["path"] == s["path"]), None)
    if row:                                       # dort schon einzeln eingerichtet: übernehmen
        p = gitprojects.get(db, row["id"])
        if p.get("set_id") == s["id"]:
            raise ValueError("gehört schon dazu")
        if p.get("set_id"):
            raise ValueError(f"{s['path']} gehört dort zu einem anderen gemeinsamen Projekt")
        known = [u for u in (p["status"].get("remote"), p.get("clone_url")) if u]
        if known and key not in {repo_key(u) for u in known}:
            raise ValueError(f"in {s['path']} liegt ein anderes Repository ({known[0]})")
        p = gitprojects.update(db, p, {k: s[k] for k in FIELDS}, user)
    else:
        if repo and repo_key(repo.get("remote")) != key:
            raise ValueError(f"in {s['path']} liegt ein anderes Repository ({repo.get('remote') or 'ohne Adresse'})")
        if not repo:
            _check_setup(db, s, host)
        p = gitprojects.create(db, host, {**{k: s[k] for k in FIELDS}, "path": s["path"]}, user)
    db.execute("UPDATE git_projects SET set_id = ?, clone_url = ? WHERE id = ?", (s["id"], s["url"], p["id"]))
    p = gitprojects.get(db, p["id"])
    try:
        if repo or p["status"].get("head"):       # schon geklont: nur den Stand holen
            if not gitprojects.busy(db, p):
                gitprojects.start(db, p, "git_status", user)
        else:
            prepare(db, s, p, user, settings)
    except ValueError:
        if row:                                   # nichts Halbes zurücklassen
            db.execute("UPDATE git_projects SET set_id = NULL WHERE id = ?", (p["id"],))
        else:
            db.execute("DELETE FROM git_projects WHERE id = ?", (p["id"],))
        raise


def _check_setup(db: Database, s: dict, host: dict) -> None:
    from .scheduling import update_lock_reason
    if git_missing(db, host["id"]):
        lock = update_lock_reason(host, "install", explicit=True)
        if lock:
            raise ValueError(f"Git ist nicht installiert, und Paketänderungen sind gesperrt ({lock})")


def prepare(db: Database, s: dict, p: dict, user: str, settings=None, clone: bool = False, git_ok: bool = False) -> int:
    """Nächster Schritt, damit die Maschine das Projekt bekommt (siehe oben). clone=True: die Deploy-Keys sind
    eingetragen. -> Job-Nummer"""
    host = db.get_host(p["host_id"]) or {}
    if not git_ok and git_missing(db, host["id"]) and not _git_installed_since(db, host):
        _check_setup(db, s, host)
        old = db.one("SELECT id FROM jobs WHERE host_id = ? AND type = 'install' AND status IN ('pending', 'running') "
                     "AND params_json LIKE ? ORDER BY id LIMIT 1", (host["id"], '%"git"%'))   # für ein anderes Projekt
        job_id = old["id"] if old else db.create_job(host["id"], "install", {"packages": ["git"]}, created_by=user,
                                                     immediate=True)
        db.execute("UPDATE git_projects SET wait_job_id = ?, last_job_id = ? WHERE id = ?", (job_id, job_id, p["id"]))
        db.audit(user, "job.install", f"{host['hostname']}: git (für {s['name']})")
        return job_id
    roots = _roots(db, host["id"])
    if not any(p["path"] == r or p["path"].startswith(r.rstrip("/") + "/") for r in roots):
        gitprojects.set_roots(db, host, gitprojects.validate_roots(roots + [_root_for(p["path"])]), user, settings)
    if s["public"] or clone:
        return gitprojects.start(db, p, "git_clone", user, {"url": s["url"], "branch": s["branch"]})
    return gitprojects.start(db, p, "git_keygen", user)


def _git_installed_since(db: Database, host: dict) -> bool:
    """Git über syschecker installiert, das nächste Inventar steht aber noch aus."""
    return db.one("SELECT 1 AS x FROM jobs WHERE host_id = ? AND type = 'install' AND status = 'success' AND "
                  "params_json LIKE ? AND finished_at >= ? LIMIT 1", (host["id"], '%"git"%', host.get("last_report") or 0)) is not None


def update(db: Database, s: dict, body: dict, user: str) -> dict:
    """Einstellungen für alle Maschinen ändern (Adresse und Verzeichnis nicht – das wäre ein anderes Projekt)."""
    data = clean(body, partial=True)
    if data:
        db.execute(f"UPDATE git_sets SET {', '.join(f'{k} = ?' for k in data)} WHERE id = ?", (*data.values(), s["id"]))
        shared = {k: v for k, v in data.items() if k in FIELDS}
        if shared:
            db.execute(f"UPDATE git_projects SET {', '.join(f'{k} = ?' for k in shared)} WHERE set_id = ?",
                       (*shared.values(), s["id"]))
        db.audit(user, "git.set_edit", s["name"] + (" (Startskript als root)" if data.get("script_root") else ""))
    return get(db, s["id"])


def detach(db: Database, p: dict, user: str) -> None:
    """Eine Maschine aus dem gemeinsamen Projekt lösen: Das Projekt bleibt dort einzeln bestehen."""
    db.execute("UPDATE git_projects SET set_id = NULL WHERE id = ?", (p["id"],))
    db.audit(user, "git.set_detach", f"{p['hostname']}: {p['path']}")


def delete(db: Database, s: dict, user: str, projects: bool = False) -> None:
    """Gemeinsames Projekt auflösen. projects=True: die Projekte auch einzeln nicht mehr verwalten. Auf den Maschinen
    bleibt in jedem Fall alles, wie es ist."""
    if s["roll"].get("state") == "running":
        stop(db, s, user)
    if projects:
        db.execute("DELETE FROM git_projects WHERE set_id = ?", (s["id"],))
    else:
        db.execute("UPDATE git_projects SET set_id = NULL WHERE set_id = ?", (s["id"],))
    db.execute("DELETE FROM git_sets WHERE id = ?", (s["id"],))
    db.audit(user, "git.set_delete", s["name"] + (" (Projekte nicht mehr verwaltet)" if projects else
                                                  " (Projekte bleiben einzeln)"))


# --------------------------------------------------------------------------
# Aktionen
# --------------------------------------------------------------------------

def clone_missing(db: Database, s: dict, user: str, settings=None, only: int | None = None) -> tuple[int, list[str]]:
    """Auf allen Maschinen klonen, auf denen das Projekt noch fehlt (nach dem Eintragen der Deploy-Keys oder nach einem
    Fehler). Wo noch kein Schlüssel liegt, wird er zuerst angelegt. -> (gestartet, übersprungen)"""
    started, skipped = 0, []
    for p in members(db, s["id"]):
        if p["state"] != "uncloned" or (only and p["id"] != only):
            continue
        if p["busy"]:
            skipped.append(f"{p['hostname']}: {p['busy']['label']}")
            continue
        blocked = gitprojects.make_room(db, p, user)
        if blocked:
            skipped.append(f"{p['hostname']}: {blocked}")
            continue
        try:
            prepare(db, s, p, user, settings, clone=bool(p["status"].get("deploy_key")))
            started += 1
        except ValueError as e:
            skipped.append(f"{p['hostname']}: {e}")
    return started, skipped


def run(db: Database, s: dict, action: str, user: str, allowed=None) -> tuple[int, list[str]]:
    """check, run-script oder pull auf allen Maschinen gleichzeitig. -> (gestartet, übersprungen)"""
    if s["roll"].get("state") == "running" and action != "check":
        raise ValueError("Das Projekt wird gerade nacheinander aktualisiert – erst abwarten oder anhalten")
    ids = [p["id"] for p in members(db, s["id"]) if p["state"] != "uncloned"]
    if not ids:
        raise ValueError("Das Projekt ist noch auf keiner Maschine geklont")
    started, skipped = gitprojects.bulk_start(db, ids, action, user, allowed)
    db.audit(user, "git.set_run", f"{s['name']}: {action}, {started} gestartet, {len(skipped)} übersprungen")
    return started, skipped


# --------------------------------------------------------------------------
# Eine Maschine nach der anderen aktualisieren
# --------------------------------------------------------------------------

def _save(db: Database, sid: int, roll: dict) -> None:
    db.execute("UPDATE git_sets SET roll_json = ? WHERE id = ?", (json.dumps(roll), sid))


def _sha(p: dict) -> str:
    return (p["status"].get("head") or {}).get("sha", "")


def start_roll(db: Database, s: dict, user: str, notifier=None, allowed=None, target: str = "") -> None:
    """Durchgang starten. target: bekannter neuer Commit (automatisch); leer = die erste Maschine holt den neuesten
    Stand, alle weiteren bekommen genau diesen."""
    if s["roll"].get("state") == "running":
        raise ValueError("Das Projekt wird gerade schon aktualisiert")
    items = [p for p in members(db, s["id"]) if p["state"] != "uncloned"]
    if not items:
        raise ValueError("Das Projekt ist noch auf keiner Maschine geklont")
    skipped = [{"host": p["hostname"], "why": "keine Berechtigung"} for p in items
               if allowed and not allowed(p["host_id"])]
    items = [p for p in items if not allowed or allowed(p["host_id"])]
    if not items:
        raise ValueError("Keine dieser Maschinen gehört zu deinen Gruppen")
    # zuerst die Maschine, auf der es zuletzt gescheitert ist (sonst käme ein kaputter Stand auf die übrigen), dann die,
    # auf denen Neues wartet
    failed = s["roll"].get("failed") if s["roll"].get("state") == "halted" else ""
    items.sort(key=lambda p: (p["hostname"] != failed, p["state"] != "behind", p["hostname"].lower()))
    retry = items[0]["id"] if failed and items[0]["hostname"] == failed else None
    _save(db, s["id"], {"state": "running", "queue": [p["id"] for p in items], "current": None, "job_id": None,
                        "target": target, "retry": retry, "done": [], "skipped": skipped, "by": user, "started": now(), "error": ""})
    db.audit(user, "git.set_roll", f"{s['name']}: nacheinander auf {pl_count(len(items), 'Maschine|Maschinen')}")
    advance(db, s["id"], notifier)


def stop(db: Database, s: dict, user: str) -> None:
    """Nach der laufenden Maschine nicht weitermachen (ein nur wartender Auftrag wird verworfen)."""
    roll = s["roll"]
    if roll.get("state") != "running":
        raise ValueError("Es läuft gerade nichts nacheinander")
    if roll.get("job_id"):
        db.cancel_job(roll["job_id"], by=user)
    _recheck(db, [i for i in roll.get("queue") or []], user)
    roll.update(state="cancelled", finished=now(), error=f"angehalten von {user}")
    _save(db, s["id"], {k: v for k, v in roll.items() if k not in ("current_host", "queue_hosts")})
    db.audit(user, "git.set_stop", s["name"])


def advance(db: Database, sid: int, notifier=None) -> None:
    """Laufenden Durchgang weiterschalten – nach jedem Job-Ergebnis und in jedem Takt des Schedulers."""
    row = db.one("SELECT roll_json FROM git_sets WHERE id = ?", (sid,))
    if not row or json.loads(row["roll_json"] or "{}").get("state") != "running" or not _locks.add(db, sid):
        return
    try:
        s = get(db, sid)
        while s and s["roll"].get("state") == "running" and _step(db, s, s["roll"], notifier):
            _save(db, sid, s["roll"])
        if s and s["roll"]:
            fresh = get(db, sid)                  # inzwischen angehalten? dann nicht überschreiben
            if fresh and fresh["roll"].get("state") == "running":
                _save(db, sid, s["roll"])
    finally:
        _locks.discard(db, sid)


def _offline(db: Database, host_id: str) -> bool:
    host = db.get_host(host_id) or {}
    return now() - (host.get("last_seen") or 0) > OFFLINE


def _step(db: Database, s: dict, roll: dict, notifier) -> bool:
    """Ein Schritt. True = gleich weiter, False = auf etwas warten oder fertig."""
    if roll.get("current"):
        return _check_current(db, s, roll, notifier)
    if not roll["queue"]:
        roll.update(state="done", finished=now(), job_id=None)
        return False
    pid = roll["queue"][0]
    p = gitprojects.get(db, pid)
    if not p or p.get("set_id") != s["id"] or p["state"] == "uncloned":
        roll["queue"].pop(0)
        return True
    why = "nicht erreichbar" if _offline(db, p["host_id"]) else "lokale Änderungen" if p["state"] == "dirty" else ""
    if why:
        roll["queue"].pop(0)
        roll["skipped"].append({"host": p["hostname"], "why": why})
        return True
    same = bool(roll["target"]) and _sha(p) == roll["target"]
    if same and not (p["script"] and p["script_always"]):
        roll["queue"].pop(0)
        roll["done"].append(p["hostname"])
        return True
    if gitprojects.make_room(db, p, roll["by"]):
        return False                              # ein anderer Git-Job läuft dort noch: im nächsten Takt wieder
    try:
        if same:                                  # Stand passt schon, das Skript soll aber immer laufen
            job_id = gitprojects.start(db, p, "git_script", roll["by"])
        elif roll["target"]:
            job_id = gitprojects.start(db, p, "git_pull", roll["by"], {"target": roll["target"]})
        else:                                     # nach einem Fehler: Skript auch ohne neuen Stand noch einmal prüfen
            job_id = gitprojects.start(db, p, "git_pull", roll["by"],
                                       {"script_always": True} if pid == roll.get("retry") and p["script"] else None)
    except ValueError as e:
        _halt(db, s, roll, p, str(e), notifier)
        return False
    roll["queue"].pop(0)
    roll.update(current=pid, job_id=job_id)
    return False


def _check_current(db: Database, s: dict, roll: dict, notifier) -> bool:
    from . import updateguard
    p, job = gitprojects.get(db, roll["current"]), db.get_job(roll["job_id"]) if roll.get("job_id") else None
    if not p:                                     # Maschine inzwischen entfernt
        roll.update(current=None, job_id=None)
        return True
    if not job or job["status"] == "cancelled":
        _halt(db, s, roll, p, "Auftrag abgebrochen", notifier)
        return False
    if job["status"] in ("pending", "running", "draft"):
        if job["status"] == "pending" and now() - job["created_at"] > PENDING_LIMIT and _offline(db, p["host_id"]):
            db.cancel_job(job["id"], by="syschecker")
            roll["skipped"].append({"host": p["hostname"], "why": "nicht erreichbar"})
            roll.update(current=None, job_id=None)
            return True
        return False
    newer = "ist nicht neuer als der aktuelle Stand" in (job.get("output") or "")   # dort schon weiter: kein Fehler
    if job["status"] != "success" and not newer:
        _halt(db, s, roll, p, gitprojects._job_error(job.get("output")), notifier)
        return False
    g = updateguard.for_job(db, job["id"])
    if g and g["state"] in ("rolled_back", "failed") and not newer:
        _halt(db, s, roll, p, g["message"] or g["state_label"], notifier)
        return False
    if g and g["state"] not in ("ok", "cancelled", "rolled_back", "failed"):
        return False                              # Funktionsprüfung läuft noch
    if not roll["target"]:
        roll["target"] = _sha(p)
    roll["done"].append(p["hostname"])
    roll.update(current=None, job_id=None)
    return True


def _recheck(db: Database, pids: list[int], user: str) -> None:
    """Übrig gebliebene Maschinen abgleichen: Ihr Stand gilt sonst noch bis zum nächsten Abgleich als aktuell."""
    for pid in pids:
        p = gitprojects.get(db, pid)
        if p and p["state"] != "uncloned" and not gitprojects.busy(db, p):
            gitprojects.start(db, p, "git_status", user)


def _halt(db: Database, s: dict, roll: dict, p: dict, why: str, notifier) -> None:
    """Fehler auf einer Maschine: nicht weitermachen, die übrigen behalten den alten Stand."""
    left = [m for m in members(db, s["id"]) if m["id"] in roll["queue"] and m["id"] != p["id"]]
    rest = sorted(m["hostname"] for m in left)
    block = roll["target"] or (p["status"].get("remote_head") or {}).get("sha", "") or _sha(p)
    roll.update(state="halted", finished=now(), current=None, failed=p["hostname"], error=why[:300], block=block,
                queue=[])
    if notifier and rest:
        notifier.emit("git_failed", f"{s['name']}: Aktualisieren angehalten",
                      f"Auf {p['hostname']} fehlgeschlagen: {why[:300]}\n\nBleiben auf dem alten Stand: "
                      f"{', '.join(rest)}", db.get_host(p["host_id"]))
    roll["rest"] = rest
    _save(db, s["id"], roll)
    db.execute("UPDATE git_sets SET notified_sha = ? WHERE id = ?", (block, s["id"]))    # ist schon gemeldet
    _recheck(db, [m["id"] for m in left], roll["by"])


def after_check(db: Database, notifier, host: dict, p: dict, remote: str) -> bool:
    """Abgleich auf einer Maschine hat einen neuen Stand gefunden. True = hier erledigt (eine Meldung für alle bzw.
    nacheinander aktualisieren), False = wie bei einem einzelnen Projekt."""
    s = get(db, p["set_id"])
    if not s:
        return False
    items = members(db, s["id"])
    if s["action"] == "pull":
        if not s["rolling"]:
            return False
        roll = s["roll"]
        if roll.get("state") == "running" or (roll.get("state") == "halted" and roll.get("block") == remote):
            return True                           # läuft schon, bzw. dieser Stand ist auf einer Maschine gescheitert
        if any(m.get("guard_block_sha") == remote for m in items) or p["status"].get("dirty"):
            return True
        start_roll(db, s, "automatisch", notifier, target=remote)
        return True
    if s["action"] == "notify" and notifier and s["notified_sha"] != remote:
        db.execute("UPDATE git_sets SET notified_sha = ? WHERE id = ?", (remote, s["id"]))
        st = p["status"]
        notifier.emit("git_update", f"{s['name']}: neuer Stand für {pl_count(len(items), 'Maschine|Maschinen')}",
                      f"{pl_count(st['behind'], 'Commit|Commits')} auf {st.get('upstream') or 'dem Server'}: "
                      f"{(st.get('remote_head') or {}).get('subject', '')}\n"
                      f"{', '.join(m['hostname'] for m in items)}", host)
    return True


def proceed(db: Database, notifier=None, host_id: str = "") -> None:
    """Durchgänge weiterschalten; Maschinen, auf denen Git erst installiert werden musste, weiter einrichten. Mit host_id
    nur, was auf diese Maschine wartet (gleich nach einem Job-Ergebnis statt erst im nächsten Takt)."""
    if host_id:
        rolls = db.query("SELECT DISTINCT s.id FROM git_sets s JOIN git_projects g ON g.set_id = s.id "
                         "WHERE g.host_id = ? AND s.roll_json LIKE ?", (host_id, '%"running"%'))
    else:
        rolls = db.query("SELECT id FROM git_sets WHERE roll_json LIKE ?", ('%"running"%',))
    for r in rolls:
        advance(db, r["id"], notifier)
    for r in db.query("SELECT g.id, g.set_id, j.status, j.created_by FROM git_projects g LEFT JOIN jobs j "
                      "ON j.id = g.wait_job_id WHERE g.wait_job_id IS NOT NULL" + (" AND g.host_id = ?" if host_id else ""),
                      (host_id,) if host_id else ()):
        if r["status"] in ("pending", "running"):
            continue
        if not db.execute("UPDATE git_projects SET wait_job_id = NULL WHERE id = ? AND wait_job_id IS NOT NULL",
                          (r["id"],)).rowcount:
            continue                              # hat gerade ein anderer Prozess übernommen
        s, p = get(db, r["set_id"]) if r["set_id"] else None, gitprojects.get(db, r["id"])
        if r["status"] == "success" and s and p and p["state"] == "uncloned" and not gitprojects.busy(db, p):
            try:
                prepare(db, s, p, r["created_by"] or "syschecker", git_ok=True)
            except ValueError:
                continue                          # steht als „noch nicht geklont“ in der Liste, Knopf „Jetzt klonen“


def scheduled_task(db: Database, notifier=None):
    def tick(now_ts: float) -> None:
        proceed(db, notifier)
    return tick
