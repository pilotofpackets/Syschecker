"""REST-API für Git-Projekte auf Servern (siehe gitprojects.py, docs/git.md)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Body, Depends, HTTPException, Request

from . import gitprojects, gitsets, i18n
from .db import Database
from .deps import api_role, get_db
from .permissions import require_host

router = APIRouter(prefix="/api/v1", tags=["git"])


def _project(db: Database, pid: int) -> dict:
    p = gitprojects.get(db, pid)
    if not p:
        raise HTTPException(status_code=404, detail="Git-Projekt nicht gefunden")
    return p


def _host(db: Database, host_id: str) -> dict:
    h = db.get_host(host_id)
    if not h:
        raise HTTPException(status_code=404, detail="Host nicht gefunden")
    if (h.get("os_id") or "") in ("windows", "macos"):
        raise HTTPException(status_code=400, detail="Git-Projekte gibt es nur auf Linux-Hosts")
    return h


def _bad(e: Exception):
    raise HTTPException(status_code=400, detail=str(e))


@router.get("/git-projects")
def projects_all(user: str = Depends(api_role("viewer")), db: Database = Depends(get_db)):
    """Alle Git-Projekte aller Hosts mit Stand (state: current, behind, ahead, dirty, detached = kein Branch ausgecheckt, error, unknown), laufendem Job (busy: job_id, type, status, label; sonst null) und Zählern."""
    return gitprojects.overview(db)


@router.get("/hosts/{host_id}/git-projects")
def projects_of_host(host_id: str, user: str = Depends(api_role("viewer")), db: Database = Depends(get_db)):
    """Gebundene Projekte eines Hosts und die vom Agent unter git_roots gefundenen Repositories."""
    _host(db, host_id)
    return {"projects": gitprojects.list_projects(db, host_id), "found": gitprojects.found(db, host_id),
            "actions": i18n.labels(gitprojects.ACTIONS), "intervals": i18n.labels(gitprojects.INTERVALS)}


@router.put("/hosts/{host_id}/git-roots")
def roots_set(host_id: str, request: Request, body: dict[str, Any] = Body(...), user: str = Depends(api_role("admin")),
              db: Database = Depends(get_db)):
    """Freigegebene Verzeichnisse für Git-Projekte setzen: {"roots": ["/srv", "/opt/apps"]} (leer = sperren).
    Der Agent (ab 0.11.1) schreibt sie als git_roots in seine agent.conf und meldet danach die gefundenen
    Repositories. Nur, wenn git_roots_set auf dem Host erlaubt ist (allowed_jobs)."""
    h = _host(db, host_id)
    try:
        roots = gitprojects.validate_roots(body.get("roots"))
    except ValueError as e:
        _bad(e)
    try:
        return {"job_id": gitprojects.set_roots(db, h, roots, user, request.app.state.settings), "roots": roots}
    except ValueError as e:
        _bad(e)


@router.post("/hosts/{host_id}/git-projects", status_code=201)
def project_add(host_id: str, body: dict[str, Any] = Body(...), user: str = Depends(api_role("admin")),
                db: Database = Depends(get_db)):
    """Vorhandenes Repository binden: {"path": "/srv/app", "name", "run_as" (leer = Besitzer), "branch",
    "script" (relativ, eingecheckt, ausführbar), "script_always", "script_timeout", "script_root" (Startskript als
    root, Agent ab 0.11.2), "interval_min" (0/5/15/60/360/1440),
    "action" (off | notify | pull), "checks" (Funktionsprüfung nach dem Update, Zeilen wie
    "url https://localhost/health", "service nginx", "port 443", "container app-1")}. Gleicht danach sofort ab."""
    h = _host(db, host_id)
    try:
        p = gitprojects.create(db, h, body, user)
    except ValueError as e:
        _bad(e)
    gitprojects.start(db, p, "git_status", user)
    return gitprojects.get(db, p["id"])


@router.post("/hosts/{host_id}/git-projects/clone", status_code=201)
def project_clone(host_id: str, body: dict[str, Any] = Body(...), user: str = Depends(api_role("admin")),
                  db: Database = Depends(get_db)):
    """Neues Projekt beziehen: wie „binden“ plus {"url": "git@github.com:firma/app.git"}; das Verzeichnis darf noch
    nicht existieren (fehlende Verzeichnisse unter git_roots legt der Agent an). Ohne "path" = erste Freigabe + Name
    des Repositorys (z. B. /srv/app). "script_clone": true startet das Startskript gleich nach dem Klonen. Mit {"keygen": true} legt der Agent zuerst den Deploy-Key an – dann den
    Schlüssel bei GitHub eintragen und POST /git-projects/{id}/clone aufrufen."""
    h = _host(db, host_id)
    if not str(body.get("path") or "").strip() and body.get("url"):
        body = dict(body, path=gitprojects.default_target(gitprojects.found(db, host_id)["roots"], body["url"]))
    try:
        gitprojects.validate_params("git_clone", {"path": body.get("path"), "url": body.get("url"),
                                                  "branch": body.get("branch")})
        p = gitprojects.create(db, h, body, user)
    except ValueError as e:
        _bad(e)
    db.execute("UPDATE git_projects SET clone_url = ? WHERE id = ?", (str(body["url"]).strip(), p["id"]))
    if body.get("keygen"):
        gitprojects.start(db, p, "git_keygen", user)
    else:
        gitprojects.start(db, p, "git_clone", user, {"url": str(body["url"]).strip(), "branch": p["branch"]})
    return gitprojects.get(db, p["id"])


@router.get("/git-projects/{pid}")
def project_get(pid: int, user: str = Depends(api_role("viewer")), db: Database = Depends(get_db)):
    return _project(db, pid)


@router.put("/git-projects/{pid}")
def project_update(pid: int, body: dict[str, Any] = Body(...), user: str = Depends(api_role("admin")),
                   db: Database = Depends(get_db)):
    """Name, Benutzer, Branch, Startskript (auch script_root = als root), Abgleich-Intervall, Aktion und checks
    (Funktionsprüfung nach dem Update) ändern (Pfad nicht). 400, wenn es zu einem gemeinsamen Projekt gehört
    (set_id) – dann PUT /git-sets/{id} oder zuerst POST /git-projects/{id}/detach."""
    try:
        return gitprojects.update(db, _project(db, pid), body, user)
    except ValueError as e:
        _bad(e)


@router.delete("/git-projects/{pid}")
def project_delete(pid: int, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    """Projekt nicht mehr verwalten – auf dem Host bleibt alles unverändert. Gehört es zu einem gemeinsamen Projekt,
    fällt nur diese Maschine heraus."""
    gitprojects.delete(db, _project(db, pid), user)
    return {"ok": True}


@router.post("/git-projects/bulk")
def projects_bulk(body: dict[str, Any] = Body(...), user: str = Depends(api_role("operator")),
                  db: Database = Depends(get_db)):
    """Massenaktion: {"ids": [1, 2], "action": "pull" | "run-script" | "check"}. pull = git pull und Startskript wie
    eingestellt; run-script = nur Startskript auf dem aktuellen Stand (holt nichts). Projekte mit laufendem
    Git-Job, ohne Startskript (bei run-script) oder ohne Berechtigung werden übersprungen."""
    from .permissions import may_operate
    ids = body.get("ids") if isinstance(body.get("ids"), list) else []
    try:
        started, skipped = gitprojects.bulk_start(db, [int(i) for i in ids], str(body.get("action") or ""), user,
                                                  lambda hid: may_operate(db, user, hid))
    except (TypeError, ValueError) as e:
        _bad(e)
    db.audit(user, "git.bulk", f"{body.get('action')}: {started} gestartet, {len(skipped)} übersprungen")
    return {"started": started, "skipped": skipped}


def _action(db: Database, pid: int, user: str, jtype: str, extra: dict | None = None, force: bool = False) -> dict:
    p = _project(db, pid)
    require_host(db, user, p["host_id"])
    if jtype == "git_status":                      # läuft/wartet schon ein Abgleich: derselbe Job, kein Fehler
        same, note = gitprojects.already_checking(db, p)
        if same:
            return {"job_id": same["id"], "queued": False, "waiting_for": "", "already": True, "detail": note}
    blocked = gitprojects.make_room(db, p, user)
    if blocked:
        raise HTTPException(status_code=409, detail=blocked)
    try:
        job_id = gitprojects.start(db, p, jtype, user, extra, force=force)
    except ValueError as e:
        _bad(e)
    busy = gitprojects.waiting_for(db, job_id)
    return {"job_id": job_id, "queued": bool(busy), "waiting_for": busy}


@router.post("/git-projects/{pid}/check")
def project_check(pid: int, user: str = Depends(api_role("operator")), db: Database = Depends(get_db)):
    """Jetzt abgleichen (git fetch): Branch, Stand, wie viele Commits voraus/zurück, lokale Änderungen. Läuft oder
    wartet schon ein Abgleich, kommt dessen ``job_id`` mit ``already: true`` zurück (kein neuer Job, kein Fehler)."""
    return _action(db, pid, user, "git_status")


@router.post("/git-projects/{pid}/pull")
def project_pull(pid: int, body: dict[str, Any] = Body({}), user: str = Depends(api_role("operator")),
                 db: Database = Depends(get_db)):
    """git pull --ff-only und – bei neuem Stand oder script_always – das Startskript. Bei lokalen Änderungen oder
    falschem Branch wird nichts verändert. {"target": "<commit>"} aktualisiert nur bis einschließlich dieses Commits
    (Fast-Forward; er muss auf dem Server-Branch liegen – die neuen Commits stehen in status.incoming).
    Ist das Projekt syschecker selbst und laufen gerade Sicherungen, Wiederherstellungen oder Umzüge, wird der Job
    eingereiht (``queued: true``, ``waiting_for``: was läuft) und startet automatisch danach – ein Neustart jetzt bräche
    sie ab; ``{"force": true}`` startet sofort."""
    target = str((body or {}).get("target") or "").strip()
    return _action(db, pid, user, "git_pull", {"target": target} if target else None,
                   force=bool((body or {}).get("force")))


@router.post("/git-projects/{pid}/run-script")
def project_run_script(pid: int, user: str = Depends(api_role("operator")), db: Database = Depends(get_db)):
    """Startskript jetzt auf dem aktuellen Stand ausführen – holt nichts (neue Commits bleiben draußen).
    400, wenn kein Startskript eingestellt ist."""
    if not _project(db, pid).get("script"):
        raise HTTPException(status_code=400, detail="Für dieses Projekt ist kein Startskript eingestellt")
    return _action(db, pid, user, "git_script")


@router.post("/git-projects/{pid}/keygen")
def project_keygen(pid: int, body: dict[str, Any] = Body({}), user: str = Depends(api_role("admin")),
                   db: Database = Depends(get_db)):
    """Deploy-Key auf dem Host anlegen (bzw. vorhandenen zeigen) und im Repository hinterlegen; {"ssh_remote": true}
    stellt eine https-Adresse von GitHub/GitLab auf SSH um. Den öffentlichen Schlüssel bei GitHub unter
    Settings → Deploy keys eintragen."""
    return _action(db, pid, user, "git_keygen", {"ssh_remote": bool(body.get("ssh_remote"))})


@router.post("/git-projects/{pid}/clone")
def project_clone_now(pid: int, body: dict[str, Any] = Body({}), user: str = Depends(api_role("admin")),
                      db: Database = Depends(get_db)):
    """Klonen (nach dem Eintragen des Deploy-Keys bei GitHub). {"url": "…"} trägt die Repository-Adresse nach bzw.
    ändert sie (z. B. Projekt gebunden, bevor es das Verzeichnis gab). Fehlende Verzeichnisse unter git_roots legt
    der Agent an."""
    p = _project(db, pid)
    url = str((body or {}).get("url") or "").strip()
    if url and url != p.get("clone_url"):
        try:
            gitprojects.validate_params("git_clone", {"path": p["path"], "url": url, "branch": p["branch"]})
        except ValueError as e:
            _bad(e)
        db.execute("UPDATE git_projects SET clone_url = ? WHERE id = ?", (url, pid))
        db.audit(user, "git.clone_url", f"{p['hostname']}: {p['path']} ← {url}")
        p["clone_url"] = url
    if not p.get("clone_url"):
        raise HTTPException(status_code=400, detail="Für dieses Projekt ist keine Repository-Adresse hinterlegt")
    return _action(db, pid, user, "git_clone", {"url": p["clone_url"], "branch": p["branch"]})


# --------------------------------------------------------------------------
# Gemeinsame Projekte: dasselbe Repository auf mehreren Maschinen (gitsets.py)
# --------------------------------------------------------------------------

def _set(db: Database, sid: int) -> dict:
    s = gitsets.get(db, sid)
    if not s:
        raise HTTPException(status_code=404, detail="Gemeinsames Projekt nicht gefunden")
    return s


def _host_ids(db: Database, body: dict) -> list[str]:
    """host_ids (IDs oder Hostnamen) und groups (Namen von Hostgruppen)."""
    from . import groups
    ids = body.get("host_ids") if isinstance(body.get("host_ids"), list) else []
    by_name = {h["hostname"]: h["id"] for h in db.list_hosts()}
    out = [by_name.get(str(i), str(i)) for i in ids]
    names = [str(g) for g in body.get("groups")] if isinstance(body.get("groups"), list) else []
    for n in names:
        if not groups.get_group(db, n):
            raise HTTPException(status_code=400, detail=f"Gruppe „{n}“ gibt es nicht")
    return out + sorted(groups.member_ids(db, names) if names else [])


@router.get("/git-sets")
def sets_all(user: str = Depends(api_role("viewer")), db: Database = Depends(get_db)):
    """Gemeinsame Projekte (dasselbe Repository auf mehreren Maschinen): Einstellungen, summary (state: current, mixed,
    behind, dirty, setup, error, unknown, empty; Zahl der Maschinen), roll (Aktualisieren nacheinander: state running,
    done, halted, cancelled; current_host, queue_hosts, done, skipped, error) und projects (ein Git-Projekt je
    Maschine; outdated = eine andere Maschine hat schon einen neueren Commit)."""
    return gitsets.list_sets(db)


@router.post("/git-sets", status_code=201)
def set_add(request: Request, body: dict[str, Any] = Body(...), user: str = Depends(api_role("admin")),
            db: Database = Depends(get_db)):
    """Repository auf mehreren Maschinen gleich einrichten: {"url": "https://github.com/firma/shop.git", "host_ids":
    ["…"] (IDs oder Hostnamen) und/oder "groups": ["Webserver"], "path" (leer = /srv/<Name des Repositorys>), "rolling"
    (true = eine Maschine nach der anderen aktualisieren)} plus die Einstellungen eines Git-Projekts (name, run_as, branch,
    script, script_always, script_clone (Startskript gleich nach dem Klonen), script_timeout, script_root,
    interval_min, action, checks). Je Maschine richtet syschecker ein, was fehlt: Git installieren, Verzeichnis freigeben, klonen. Bei einer SSH-Adresse entsteht zuerst je Maschine ein
    Deploy-Key (projects[].status.deploy_key) – alle eintragen, dann POST /git-sets/{id}/clone. Liegt das Repository dort
    schon, wird es übernommen. skipped nennt Maschinen, auf denen es nicht geht, mit Grund."""
    try:
        s, skipped = gitsets.create(db, body, _host_ids(db, body), user, request.app.state.settings)
    except ValueError as e:
        _bad(e)
    return dict(gitsets.full(db, s), skipped=skipped)


@router.get("/git-sets/{sid}")
def set_get(sid: int, user: str = Depends(api_role("viewer")), db: Database = Depends(get_db)):
    return gitsets.full(db, _set(db, sid))


@router.put("/git-sets/{sid}")
def set_update(sid: int, body: dict[str, Any] = Body(...), user: str = Depends(api_role("admin")),
               db: Database = Depends(get_db)):
    """Einstellungen für alle Maschinen auf einmal ändern (nicht url und path)."""
    try:
        return gitsets.full(db, gitsets.update(db, _set(db, sid), body, user))
    except ValueError as e:
        _bad(e)


@router.delete("/git-sets/{sid}")
def set_delete(sid: int, projects: bool = False, user: str = Depends(api_role("admin")),
               db: Database = Depends(get_db)):
    """Gemeinsames Projekt auflösen: Die Projekte bleiben einzeln bestehen, mit ?projects=true werden auch sie nicht mehr
    verwaltet. Auf den Maschinen bleibt alles unverändert."""
    gitsets.delete(db, _set(db, sid), user, projects=projects)
    return {"ok": True}


@router.post("/git-sets/{sid}/hosts")
def set_hosts_add(sid: int, request: Request, body: dict[str, Any] = Body(...), user: str = Depends(api_role("admin")),
                  db: Database = Depends(get_db)):
    """Weitere Maschinen dazunehmen: {"host_ids": […], "groups": […]} – sie werden genauso eingerichtet."""
    s = _set(db, sid)
    added, skipped = gitsets.add_hosts(db, s, _host_ids(db, body), user, request.app.state.settings)
    if added:
        db.audit(user, "git.set_hosts", f"{s['name']}: {', '.join(added)}")
    return {"added": added, "skipped": skipped}


@router.post("/git-sets/{sid}/clone")
def set_clone(sid: int, request: Request, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    """Auf allen Maschinen klonen, auf denen das Projekt noch fehlt – nach dem Eintragen der Deploy-Keys oder nach einem
    Fehler."""
    started, skipped = gitsets.clone_missing(db, _set(db, sid), user, request.app.state.settings)
    return {"started": started, "skipped": skipped}


@router.post("/git-sets/{sid}/{action}")
def set_run(sid: int, action: str, request: Request, body: dict[str, Any] = Body({}),
            user: str = Depends(api_role("operator")), db: Database = Depends(get_db)):
    """action: check (abgleichen), pull (aktualisieren), run-script (nur Startskript) oder stop (Aktualisieren anhalten).
    pull geht nach der Einstellung rolling: nacheinander – die erste Maschine holt den neuesten Stand, alle weiteren
    genau diesen Commit; beim ersten Fehler bleiben die übrigen auf dem alten Stand – oder auf allen gleichzeitig.
    {"rolling": true | false} entscheidet nur für diesen Aufruf."""
    from .permissions import may_operate
    s = _set(db, sid)
    allowed = lambda hid: may_operate(db, user, hid)  # noqa: E731
    try:
        if action == "stop":
            if not all(allowed(p["host_id"]) for p in gitsets.members(db, sid)):
                raise HTTPException(status_code=403, detail="Dieser Host gehört zu keiner deiner Gruppen")
            gitsets.stop(db, s, user)
            return gitsets.full(db, _set(db, sid))
        if action == "pull" and bool((body or {}).get("rolling", s["rolling"])):
            gitsets.start_roll(db, s, user, request.app.state.notifier, allowed)
            return gitsets.full(db, _set(db, sid))
        if action not in gitprojects.BULK_ACTIONS:
            raise HTTPException(status_code=404, detail="Aktion: check, pull, run-script, stop oder clone")
        started, skipped = gitsets.run(db, s, action, user, allowed)
    except ValueError as e:
        _bad(e)
    return {"started": started, "skipped": skipped}


@router.post("/git-projects/{pid}/detach")
def project_detach(pid: int, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    """Projekt aus dem gemeinsamen Projekt lösen: Es bleibt auf dieser Maschine einzeln bestehen, mit denselben
    Einstellungen."""
    p = _project(db, pid)
    if not p.get("set_id"):
        raise HTTPException(status_code=400, detail="Das Projekt gehört zu keinem gemeinsamen Projekt")
    gitsets.detach(db, p, user)
    return gitprojects.get(db, pid)
