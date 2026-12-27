"""Weboberfläche für Git-Projekte: Übersicht aller Server und Aktionen (Reiter „Git“ der Host-Seite)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse

from . import gitprojects, gitsets
from .db import Database, has_role
from .deps import current_user, get_db, require_web_user, web_role
from .permissions import may_operate
from .web import redirect, render
from .plural import count as pl_count

router = APIRouter(include_in_schema=False)


def _back(p: dict) -> str:
    return f"/hosts/{p['host_id']}?tab=git#git-{p['id']}"


def _project(db: Database, pid: int) -> dict:
    p = gitprojects.get(db, pid)
    if not p:
        raise HTTPException(status_code=404)
    return p


async def _form(request: Request) -> dict:
    form = await request.form()
    return {k: form.get(k) for k in ("path", "name", "run_as", "branch", "script", "script_always", "script_clone", "script_timeout",
                                     "script_root", "interval_min", "action", "checks", "url")}


NEW_SET = {"url": "", "path": "", "name": "", "run_as": "", "branch": "", "script": "", "script_always": 0,
           "script_clone": 0,
           "script_root": 0, "script_timeout": 600, "interval_min": 15, "action": "notify", "checks": "", "rolling": 1}


def _overview(request: Request, db: Database, flt: str = "", new: dict | None = None, picked: list[str] | None = None,
              form_error: str = "", details: bool = False) -> HTMLResponse:
    """Seite „Git-Projekte“; mit ``new`` das Fenster „Projekt auf mehreren Maschinen“ (Eingaben bleiben bei Fehlern)."""
    data = gitprojects.overview(db, flt if flt in ("current", "behind", "dirty", "detached", "error", "unknown", "uncloned")
                                else "")
    ctx: dict = {}
    if new is not None:
        ctx = dict(_pick(db), g=new, picked=picked or [], form_error=form_error, details=details)
    return render(request, "git.html", **data, sets=gitsets.list_sets(db, None if flt else data["projects"]),
                  new_set=new is not None, GIT_ACTIONS=gitprojects.ACTIONS, GIT_INTERVALS=gitprojects.INTERVALS, **ctx)


def _pick(db: Database, taken: set[str] = frozenset()) -> dict:
    """Auswahl der Maschinen: Liste und Gruppen (ein Klick hakt alle Mitglieder an)."""
    hosts = gitsets.candidates(db, taken)
    return {"host_opts": [(h["id"], f"{h['hostname']} · {h['os']}".rstrip(" ·")) for h in hosts],
            "group_opts": gitsets.group_choices(db, {h["id"] for h in hosts}),
            "no_git": [h["hostname"] for h in hosts if h["git_missing"]]}


async def _set_form(request: Request) -> tuple[dict, list[str]]:
    form = await request.form()
    data = await _form(request)
    for k in ("script_always", "script_clone", "script_root"):
        data[k] = data.get(k) or ""
    data["rolling"] = form.get("rolling") != "0"
    return data, [str(x) for x in form.getlist("host_ids")]


def _shown(base: dict, data: dict) -> dict:
    """Eingaben wieder ins Formular (nach einem Fehler)."""
    out = dict(base, **{k: v for k, v in data.items() if v is not None})
    out["interval_min"] = int(out["interval_min"]) if str(out["interval_min"]).isdigit() else 15
    out["rolling"] = 1 if data.get("rolling") else 0
    return out


@router.get("/git", response_class=HTMLResponse)
def git_overview(request: Request, filter: str = "", new: str = "", copy: int = 0, user: str = Depends(require_web_user),
                 db: Database = Depends(get_db)):
    if not new or not has_role((current_user(request) or {}).get("role"), "admin"):
        return _overview(request, db, filter)
    p = gitprojects.get(db, copy) if copy else None        # „Auf weitere Maschinen …“: Einstellungen übernehmen
    if not p:
        return _overview(request, db, new=dict(NEW_SET))
    g = {k: p[k] for k in NEW_SET if k in p}
    g.update(url=p["status"].get("remote") or p.get("clone_url") or "", rolling=1)
    return _overview(request, db, new=g, picked=[p["host_id"]], details=True)


def _skipped(msg: str, skipped: list[str]) -> str:
    return msg + (" – übersprungen: " + "; ".join(skipped[:5]) + (" …" if len(skipped) > 5 else "") if skipped else "")


def _set(db: Database, sid: int) -> dict:
    s = gitsets.get(db, sid)
    if not s:
        raise HTTPException(status_code=404)
    return s


def _set_page(request: Request, db: Database, s: dict, g: dict | None = None, form_error: str = "") -> HTMLResponse:
    full = gitsets.full(db, s)
    return render(request, "git_set.html", s=full, g=g or s, form_error=form_error, picked=[],
                  **_pick(db, {p["host_id"] for p in full["projects"]}), GIT_ACTIONS=gitprojects.ACTIONS,
                  GIT_INTERVALS=gitprojects.INTERVALS)


@router.post("/git/sets")
async def git_set_add(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    data, host_ids = await _set_form(request)
    try:
        s, skipped = gitsets.create(db, data, host_ids, user, request.app.state.settings)
    except ValueError as e:
        return _overview(request, db, new=_shown(NEW_SET, data), picked=host_ids, form_error=str(e), details=True)
    n = len(gitsets.members(db, s["id"]))
    return redirect(f"/git/sets/{s['id']}", msg=_skipped(
        f"{s['name']} wird auf {pl_count(n, 'Maschine|Maschinen')} eingerichtet", skipped))


@router.get("/git/sets/{sid}", response_class=HTMLResponse)
def git_set_page(request: Request, sid: int, user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    return _set_page(request, db, _set(db, sid))


@router.post("/git/sets/{sid}/settings")
async def git_set_edit(request: Request, sid: int, user: str = Depends(web_role("admin")),
                       db: Database = Depends(get_db)):
    s = _set(db, sid)
    data, _ = await _set_form(request)
    try:
        gitsets.update(db, s, {k: v for k, v in data.items() if v is not None}, user)
    except ValueError as e:
        return _set_page(request, db, s, _shown(s, data), str(e))
    return redirect(f"/git/sets/{sid}", msg="Gespeichert – gilt für alle Maschinen")


@router.post("/git/sets/{sid}/hosts")
async def git_set_hosts(request: Request, sid: int, user: str = Depends(web_role("admin")),
                        db: Database = Depends(get_db)):
    s = _set(db, sid)
    host_ids = [str(x) for x in (await request.form()).getlist("host_ids")]
    if not host_ids:
        return redirect(f"/git/sets/{sid}", err="Keine Maschine ausgewählt")
    added, skipped = gitsets.add_hosts(db, s, host_ids, user, request.app.state.settings)
    if not added:
        return redirect(f"/git/sets/{sid}", err="Nicht möglich – " + "; ".join(skipped[:5]))
    db.audit(user, "git.set_hosts", f"{s['name']}: {', '.join(added)}")
    return redirect(f"/git/sets/{sid}", msg=_skipped(f"{', '.join(added)} wird eingerichtet" if len(added) == 1 else
                                                     f"{', '.join(added)} werden eingerichtet", skipped))


@router.post("/git/sets/{sid}/clone")
async def git_set_clone(request: Request, sid: int, user: str = Depends(web_role("admin")),
                        db: Database = Depends(get_db)):
    only = str((await request.form()).get("pid") or "")
    started, skipped = gitsets.clone_missing(db, _set(db, sid), user, request.app.state.settings,
                                             int(only) if only.isdigit() else None)
    if not started:
        return redirect(f"/git/sets/{sid}", err=_skipped("Nichts zu tun", skipped))
    return redirect(f"/git/sets/{sid}", msg=_skipped(f"{pl_count(started, 'Maschine|Maschinen')} gestartet", skipped))


@router.post("/git/sets/{sid}/delete")
async def git_set_delete(request: Request, sid: int, user: str = Depends(web_role("admin")),
                         db: Database = Depends(get_db)):
    s = _set(db, sid)
    gitsets.delete(db, s, user, projects=(await request.form()).get("projects") == "1")
    return redirect("/git", msg=f"{s['name']} aufgelöst – auf den Maschinen bleibt alles, wie es ist")


@router.post("/git/sets/{sid}/run/{action}")
def git_set_run(request: Request, sid: int, action: str, user: str = Depends(web_role("operator")),
                db: Database = Depends(get_db)):
    """check, pull (alle gleichzeitig), roll (nacheinander), run-script, stop"""
    s, back = _set(db, sid), f"/git/sets/{sid}"
    allowed = lambda hid: may_operate(db, user, hid)  # noqa: E731
    try:
        if action == "roll":
            gitsets.start_roll(db, s, user, request.app.state.notifier, allowed)
            return redirect(back, msg=f"{s['name']} wird nacheinander aktualisiert")
        if action == "stop":
            if not all(allowed(p["host_id"]) for p in gitsets.members(db, sid)):
                raise HTTPException(status_code=403, detail="Dieser Host gehört zu keiner deiner Gruppen")
            gitsets.stop(db, s, user)
            return redirect(back, msg="Angehalten – die übrigen Maschinen bleiben auf ihrem Stand")
        if action not in gitprojects.BULK_ACTIONS:
            raise HTTPException(status_code=404)
        started, skipped = gitsets.run(db, s, action, user, allowed)
    except ValueError as e:
        return redirect(back, err=str(e))
    return redirect(back, msg=_skipped(f"{gitprojects.BULK_ACTIONS[action]}: {pl_count(started, 'Maschine|Maschinen')} "
                                       "gestartet", skipped))


@router.post("/git/{pid}/detach")
def git_detach(pid: int, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    """Aus dem gemeinsamen Projekt lösen – bleibt auf dieser Maschine einzeln bestehen."""
    p = _project(db, pid)
    sid = p.get("set_id")
    if sid:
        gitsets.detach(db, p, user)
    return redirect(f"/git/sets/{sid}" if sid else _back(p),
                    msg=f"{p['hostname']} gehört nicht mehr dazu – das Projekt bleibt dort einzeln bestehen")


@router.post("/git/bulk")
async def git_bulk(request: Request, user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    """Massenaktion: ausgewählte Projekte aktualisieren (+ Startskript), nur Startskript oder abgleichen."""
    form = await request.form()
    back = "/git?filter=" + str(form.get("filter") or "") if form.get("filter") else "/git"
    try:
        pids = [int(x) for x in form.getlist("pid")]
    except ValueError:
        return redirect(back, err="Ungültige Auswahl")
    if not pids:
        return redirect(back, err="Keine Projekte ausgewählt")
    try:
        started, skipped = gitprojects.bulk_start(db, pids, str(form.get("action") or ""), user,
                                                  lambda hid: may_operate(db, user, hid))
    except ValueError as e:
        return redirect(back, err=str(e))
    db.audit(user, "git.bulk", f"{form.get('action')}: {started} gestartet, {len(skipped)} übersprungen")
    msg = f"{pl_count(started, 'Projekt|Projekte')} gestartet"
    return redirect(back, msg=msg + (" – übersprungen: " + "; ".join(skipped[:5]) if skipped else ""))


def _bind(db: Database, host: dict, data: dict, user: str):
    try:
        p = gitprojects.create(db, host, data, user)
    except ValueError as e:
        return redirect(f"/hosts/{host['id']}?tab=git", err=str(e))
    gitprojects.start(db, p, "git_status", user)
    return redirect(_back(p), msg=f"{p['name']} gebunden – Abgleich läuft")


@router.post("/hosts/{host_id}/git")
async def git_bind(request: Request, host_id: str, user: str = Depends(web_role("admin")),
                   db: Database = Depends(get_db)):
    host = db.get_host(host_id)
    if not host:
        raise HTTPException(status_code=404)
    return _bind(db, host, await _form(request), user)


@router.post("/hosts/{host_id}/git/add")
async def git_add(request: Request, host_id: str, user: str = Depends(web_role("admin")),
                  db: Database = Depends(get_db)):
    """Fenster „Projekt hinzufügen“: mode=clone (neu klonen) oder bind (liegt schon auf der Maschine)."""
    host = db.get_host(host_id)
    if not host:
        raise HTTPException(status_code=404)
    data = await _form(request)
    if (await request.form()).get("mode") == "bind":
        return _bind(db, host, data, user)
    return _clone(db, host, data, user)


@router.post("/hosts/{host_id}/git/roots")
async def git_roots(request: Request, host_id: str, user: str = Depends(web_role("admin")),
                    db: Database = Depends(get_db)):
    host = db.get_host(host_id)
    if not host:
        raise HTTPException(status_code=404)
    try:
        roots = gitprojects.validate_roots(" ".join((await request.form()).getlist("roots")))   # ein Feld je Verzeichnis
    except ValueError as e:
        return redirect(f"/hosts/{host_id}?tab=git", err=str(e))
    try:
        gitprojects.set_roots(db, host, roots, user, request.app.state.settings)
    except ValueError as e:
        return redirect(f"/hosts/{host_id}?tab=git", err=str(e))
    return redirect(f"/hosts/{host_id}?tab=git", msg="Agent übernimmt die Verzeichnisse – die gefundenen Repositories "
                                                     "erscheinen gleich hier" if roots else "Git-Projekte werden gesperrt")


@router.post("/hosts/{host_id}/git/clone")
async def git_clone(request: Request, host_id: str, user: str = Depends(web_role("admin")),
                    db: Database = Depends(get_db)):
    host = db.get_host(host_id)
    if not host:
        raise HTTPException(status_code=404)
    return _clone(db, host, await _form(request), user)


def _clone(db: Database, host: dict, data: dict, user: str):
    host_id = host["id"]
    data.update(interval_min=data.get("interval_min") or 15, action=data.get("action") or "notify")
    if not str(data.get("path") or "").strip() and data.get("url"):
        data["path"] = gitprojects.default_target(gitprojects.found(db, host_id)["roots"], data["url"])
    try:
        gitprojects.validate_params("git_clone", {"path": data["path"], "url": data["url"], "branch": data["branch"]})
        p = gitprojects.create(db, host, data, user)
    except ValueError as e:
        return redirect(f"/hosts/{host_id}?tab=git", err=str(e))
    url = str(data["url"]).strip()
    db.execute("UPDATE git_projects SET clone_url = ? WHERE id = ?", (url, p["id"]))
    if url.startswith("https://"):                    # öffentlich: kein Schlüssel nötig, gleich klonen
        gitprojects.start(db, p, "git_clone", user, {"url": url, "branch": p["branch"]})
        return redirect(_back(p), msg=f"{p['path']} wird geklont")
    gitprojects.start(db, p, "git_keygen", user)
    return redirect(_back(p), msg="Deploy-Key wird angelegt – er steht gleich hier auf der Karte")


@router.post("/git/{pid}")
async def git_edit(request: Request, pid: int, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    p = _project(db, pid)
    data = await _form(request)
    data["script_always"] = data.get("script_always") or ""
    data["script_root"] = data.get("script_root") or ""
    if p["state"] != "uncloned":                      # danach steht der Haken nicht mehr im Formular
        data.pop("script_clone")
    try:
        gitprojects.update(db, p, {k: v for k, v in data.items() if k not in ("path", "url")}, user)
    except ValueError as e:
        return redirect(_back(p), err=str(e))
    return redirect(_back(p), msg="Gespeichert")


@router.post("/git/{pid}/delete")
def git_delete(pid: int, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    p = _project(db, pid)
    gitprojects.delete(db, p, user)
    return redirect(f"/git/sets/{p['set_id']}" if p.get("set_id") else f"/hosts/{p['host_id']}?tab=git", msg=f"{p['name']} wird nicht mehr verwaltet")


def _run(db: Database, pid: int, user: str, jtype: str, extra: dict | None = None, back: str = ""):
    p = _project(db, pid)
    if not may_operate(db, user, p["host_id"]):
        raise HTTPException(status_code=403, detail="Dieser Host gehört zu keiner deiner Gruppen")
    target = back if back == "/git" else _back(p)
    if jtype == "git_status":
        same, note = gitprojects.already_checking(db, p)
        if same:
            return redirect(target, msg=note)
    blocked = gitprojects.make_room(db, p, user)
    if blocked:
        return redirect(target, err=blocked)
    try:
        job_id = gitprojects.start(db, p, jtype, user, extra)
    except ValueError as e:
        return redirect(target, err=str(e))
    labels = {"git_status": "Abgleich", "git_pull": "Aktualisieren", "git_script": "Startskript", "git_keygen": "Deploy-Key",
              "git_clone": "Klonen"}
    busy = gitprojects.waiting_for(db, job_id)
    if busy:          # syschecker selbst: ein Neustart bräche ab, was läuft – eingereiht, startet danach
        return redirect(target, msg=f"{labels[jtype]} für {p['name']} eingereiht – startet automatisch, sobald fertig "
                                    f"ist: {busy} (ein Neustart jetzt bräche das ab). Unter Jobs als „geplant“.")
    return redirect(target, msg=f"{labels[jtype]} für {p['name']} gestartet")


@router.post("/git/{pid}/check")
async def git_check(request: Request, pid: int, user: str = Depends(web_role("operator")),
                    db: Database = Depends(get_db)):
    return _run(db, pid, user, "git_status", back=(await request.form()).get("back") or "")


@router.post("/git/{pid}/pull")
async def git_pull(request: Request, pid: int, user: str = Depends(web_role("operator")),
                   db: Database = Depends(get_db)):
    form = await request.form()
    target = str(form.get("target") or "").strip()            # nur bis zu diesem Commit
    return _run(db, pid, user, "git_pull", {"target": target} if target else None, back=form.get("back") or "")


@router.post("/git/{pid}/run-script")
async def git_run_script(request: Request, pid: int, user: str = Depends(web_role("operator")),
                         db: Database = Depends(get_db)):
    """Startskript jetzt ausführen, auch ohne neuen Stand – holt nichts (neue Commits bleiben draußen)."""
    p = _project(db, pid)
    if not p.get("script"):
        return redirect(_back(p), err="Kein Startskript eingestellt (Einstellungen → Startskript)")
    return _run(db, pid, user, "git_script", back=(await request.form()).get("back") or "")


@router.post("/git/{pid}/keygen")
def git_keygen(pid: int, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    """Deploy-Key anlegen. Ein Schlüssel wirkt nur über SSH: Eine https-Adresse wird deshalb gleich mit umgestellt."""
    p = _project(db, pid)
    if p["state"] == "uncloned" and not p.get("set_id"):
        ssh = gitprojects.ssh_url(p.get("clone_url") or "")
        if ssh:
            db.execute("UPDATE git_projects SET clone_url = ? WHERE id = ?", (ssh, pid))
            db.audit(user, "git.clone_url", f"{p['hostname']}: {p['path']} ← {ssh}")
    return _run(db, pid, user, "git_keygen", {"ssh_remote": True})


@router.post("/git/{pid}/clone")
async def git_clone_now(request: Request, pid: int, user: str = Depends(web_role("admin")),
                        db: Database = Depends(get_db)):
    p = _project(db, pid)
    url = str((await request.form()).get("url") or "").strip()
    if url and url != p.get("clone_url"):
        # Adresse nachtragen/ändern (z. B. Projekt wurde gebunden, bevor es das Verzeichnis gab)
        try:
            gitprojects.validate_params("git_clone", {"path": p["path"], "url": url, "branch": p["branch"]})
        except ValueError as e:
            return redirect(_back(p), err=str(e))
        db.execute("UPDATE git_projects SET clone_url = ? WHERE id = ?", (url, pid))
        db.audit(user, "git.clone_url", f"{p['hostname']}: {p['path']} ← {url}")
        p["clone_url"] = url
    if not p.get("clone_url"):
        return redirect(_back(p), err="Keine Repository-Adresse hinterlegt")
    return _run(db, pid, user, "git_clone", {"url": p["clone_url"], "branch": p["branch"]})
