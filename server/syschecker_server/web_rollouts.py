"""Web-Oberfläche: Rollouts (Jobs in Wellen)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse

from . import groups, rollouts, scheduling, verify
from .db import JOB_TYPES, Database
from .deps import get_db, get_settings, require_web_user, web_role
from .permissions import require_rollout
from .web import redirect, render
from .plural import count as pl_count

router = APIRouter(include_in_schema=False)
ROLLOUT_JOBS = rollouts.ROLLOUT_JOBS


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
    form = await request.form()
    jtype = form.get("job_type") or ""
    data = {k: form.get(k) for k in form.keys()}
    data["packages"] = " ".join(form.getlist("pkg_pick")) if jtype == "install" else form.get("packages") or ""
    try:
        rid, info = rollouts.create(db, settings, user, data)
    except ValueError as e:
        return redirect(f"/rollouts?new={jtype}", err=str(e))
    db.audit(user, "rollout.start", f"#{rid} {info['name']}: {pl_count(info['hosts'], 'Host|Hosts')}, {pl_count(info['waves'], 'Welle|Wellen')}")
    return redirect(f"/rollouts/{rid}", msg="Rollout gestartet")


@router.post("/rollouts/{rid}/{action}")
def rollout_action(rid: int, action: str, user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    r = rollouts.get(db, rid)
    if not r or action not in ("resume", "cancel"):
        raise HTTPException(status_code=404)
    require_rollout(db, user, rid)
    if action == "resume":
        rollouts.resume(db, rid, user)
    else:
        rollouts.cancel(db, rid, user)
    db.audit(user, f"rollout.{action}", f"#{rid} {r['name']}")
    return redirect(f"/rollouts/{rid}", msg="fortgesetzt" if action == "resume" else "abgebrochen")
