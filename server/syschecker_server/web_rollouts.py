"""Web-Oberfläche: Rollouts (Jobs in Wellen)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse

from . import groups, rollouts, scheduling, signing, verify
from .db import JOB_TYPES, Database
from .deps import get_db, get_settings, require_web_user, web_role
from .web import redirect, render

router = APIRouter(include_in_schema=False)
ROLLOUT_JOBS = ("upgrade", "full_upgrade", "install", "remove", "autoremove", "reboot", "update_cache",
                "agent_update", "image_prune")


@router.get("/rollouts", response_class=HTMLResponse)
def rollouts_page(request: Request, new: str = "", user: str = Depends(require_web_user),
                  db: Database = Depends(get_db)):
    return render(request, "rollouts.html", rollouts_=rollouts.list_rollouts(db), new=new, STATES=rollouts.STATES,
                  JOB_TYPES=JOB_TYPES, ROLLOUT_JOBS=ROLLOUT_JOBS, targets=scheduling.TARGETS,
                  profiles=db.list_profiles(), host_groups=groups.list_groups(db))


@router.get("/rollouts/{rid}", response_class=HTMLResponse)
def rollout_page(request: Request, rid: int, user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    r = rollouts.get(db, rid)
    if not r:
        raise HTTPException(status_code=404)
    return render(request, "rollout.html", r=r, STATES=rollouts.STATES, JOB_TYPES=JOB_TYPES,
                  checks_text=verify.format_checks(r["checks"] or {}))


@router.post("/rollouts")
async def rollout_create(request: Request, user: str = Depends(web_role("operator")), db: Database = Depends(get_db),
                         settings=Depends(get_settings)):
    from .api import select_hosts, validate_job
    form = await request.form()
    jtype = form.get("job_type") or ""
    try:
        if jtype not in ROLLOUT_JOBS:
            raise ValueError("Diese Aktion geht nicht als Rollout")
        params = validate_job(jtype, {"packages": (" ".join(form.getlist("pkg_pick")) if jtype == "install"
                                                   else form.get("packages") or ""),
                                      "security_only": bool(form.get("security_only")),
                                      "delay_minutes": form.get("delay_minutes") or 1}, db)
        target = form.get("target") or "all"
        release = signing.agent_release(settings) if target == "agent_outdated" else None
        hosts = select_hosts(db, target, (form.get("group_name") if target == "group" else form.get("profile"))
                             or None, release)
        from .permissions import allowed_hosts
        hosts = allowed_hosts(db, user, hosts)
        waves = rollouts.parse_waves(str(form.get("waves") or ""), {g["name"] for g in groups.list_groups(db)})
        if not waves:
            raise ValueError("Mindestens eine Welle angeben")
        if not hosts:
            raise ValueError("Keine Hosts in der Auswahl")
        checks = verify.from_form(form)
    except ValueError as e:
        return redirect(f"/rollouts?new={jtype}", err=str(e))
    name = str(form.get("name") or "").strip()[:100] or JOB_TYPES[jtype]
    rid = rollouts.start(db, name, jtype, params, hosts, waves, user, checks=checks)
    rollouts.advance(db, rid)
    db.audit(user, "rollout.start", f"#{rid} {name}: {len(hosts)} Host(s), {len(waves)} Welle(n)")
    return redirect(f"/rollouts/{rid}", msg="Rollout gestartet")


@router.post("/rollouts/{rid}/{action}")
def rollout_action(rid: int, action: str, user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    r = rollouts.get(db, rid)
    if not r or action not in ("resume", "cancel"):
        raise HTTPException(status_code=404)
    if action == "resume":
        rollouts.resume(db, rid, user)
    else:
        rollouts.cancel(db, rid, user)
    db.audit(user, f"rollout.{action}", f"#{rid} {r['name']}")
    return redirect(f"/rollouts/{rid}", msg="fortgesetzt" if action == "resume" else "abgebrochen")
