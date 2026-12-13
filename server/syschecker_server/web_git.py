"""Weboberfläche für Git-Projekte: Übersicht aller Server und Aktionen (Reiter „Git“ der Host-Seite)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse

from . import gitprojects
from .db import Database
from .deps import get_db, require_web_user, web_role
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
    return {k: form.get(k) for k in ("path", "name", "run_as", "branch", "script", "script_always", "script_timeout",
                                     "script_root", "interval_min", "action", "checks", "url", "ssh_remote")}


@router.get("/git", response_class=HTMLResponse)
def git_overview(request: Request, filter: str = "", user: str = Depends(require_web_user),
                 db: Database = Depends(get_db)):
    data = gitprojects.overview(db, filter if filter in ("current", "behind", "dirty", "error", "unknown",
                                                         "uncloned") else "")
    return render(request, "git.html", **data, GIT_ACTIONS=gitprojects.ACTIONS, GIT_INTERVALS=gitprojects.INTERVALS)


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


@router.post("/hosts/{host_id}/git")
async def git_bind(request: Request, host_id: str, user: str = Depends(web_role("admin")),
                   db: Database = Depends(get_db)):
    host = db.get_host(host_id)
    if not host:
        raise HTTPException(status_code=404)
    try:
        p = gitprojects.create(db, host, await _form(request), user)
    except ValueError as e:
        return redirect(f"/hosts/{host_id}?tab=git", err=str(e))
    gitprojects.start(db, p, "git_status", user)
    return redirect(_back(p), msg=f"{p['name']} gebunden – Abgleich läuft")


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
    data = await _form(request)
    data.update(interval_min=15, action="notify")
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
    return redirect(_back(p), msg="Deploy-Key wird angelegt – gleich unter „Zugang zu GitHub“ eintragen, dann "
                                  "„Jetzt klonen“")


@router.post("/git/{pid}")
async def git_edit(request: Request, pid: int, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    p = _project(db, pid)
    data = await _form(request)
    data["script_always"] = data.get("script_always") or ""
    data["script_root"] = data.get("script_root") or ""
    try:
        gitprojects.update(db, p, {k: v for k, v in data.items() if k not in ("path", "url", "ssh_remote")}, user)
    except ValueError as e:
        return redirect(_back(p), err=str(e))
    return redirect(_back(p), msg="Gespeichert")


@router.post("/git/{pid}/delete")
def git_delete(pid: int, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    p = _project(db, pid)
    gitprojects.delete(db, p, user)
    return redirect(f"/hosts/{p['host_id']}?tab=git", msg=f"{p['name']} wird nicht mehr verwaltet")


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
async def git_keygen(request: Request, pid: int, user: str = Depends(web_role("admin")),
                     db: Database = Depends(get_db)):
    return _run(db, pid, user, "git_keygen", {"ssh_remote": bool((await request.form()).get("ssh_remote"))})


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
