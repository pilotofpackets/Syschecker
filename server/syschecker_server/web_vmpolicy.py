"""Web-Oberfläche: VM-Sicherungspläne (Bereitstellen → VM-Sicherung)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse

from . import groups, proxmox, vmpolicy
from .db import Database
from .deps import get_db, require_web_user, web_role
from .web import redirect, render

router = APIRouter(include_in_schema=False)


def _storages(db: Database) -> list[str]:
    """Bekannte Backup-Storages aus den gelesenen Backups (Vorschläge für das Formular)."""
    import json
    names = set()
    for r in db.query("SELECT backups_json FROM proxmox_vms WHERE backups_json IS NOT NULL"):
        names |= {b.get("storage") for b in json.loads(r["backups_json"] or "[]") if b.get("storage")}
    return sorted(names)


@router.get("/vm-policies", response_class=HTMLResponse)
def policies_page(request: Request, edit: str = "", user: str = Depends(require_web_user),
                  db: Database = Depends(get_db)):
    items = vmpolicy.policies(db)
    for p in items:
        p["target_text"] = vmpolicy.describe_target(db, p["target"])
        p["vm_count"] = len(vmpolicy.vms_for(db, p["target"]))
    current = next((p for p in items if str(p["id"]) == edit), None)
    runs = db.query("SELECT r.*, p.name AS policy FROM vm_policy_runs r JOIN vm_policies p ON p.id = r.policy_id "
                    "ORDER BY r.id DESC LIMIT 100")
    return render(request, "vm_policies.html", items=items, edit=edit, p=current or {}, runs=runs,
                  KINDS=vmpolicy.KINDS, DAY_NAMES=vmpolicy.DAY_NAMES, clusters=proxmox.list_clusters(db),
                  host_groups=groups.list_groups(db), storages=_storages(db))


@router.post("/vm-policies")
async def policy_save(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    form = await request.form()
    pid = int(form.get("id") or 0) or None
    try:
        data = vmpolicy.clean(form)
    except ValueError as e:
        return redirect(f"/vm-policies?edit={pid or 'new'}", err=str(e))
    pid = vmpolicy.save(db, data, pid)
    db.audit(user, "vm_policy.save", f"#{pid} {data['name']}")
    return redirect("/vm-policies", msg=f"Plan „{data['name']}“ gespeichert")


@router.post("/vm-policies/{pid}/run")
def policy_run(pid: int, user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    p = db.one("SELECT * FROM vm_policies WHERE id = ?", (pid,))
    if not p:
        raise HTTPException(status_code=404)
    if not vmpolicy.start(db, p):
        return redirect("/vm-policies", err="Plan läuft bereits")
    db.audit(user, "vm_policy.run", p["name"])
    return redirect("/vm-policies", msg=f"Plan „{p['name']}“ läuft – Ergebnis unten")


@router.post("/vm-policies/{pid}/delete")
def policy_delete(pid: int, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    db.execute("DELETE FROM vm_policies WHERE id = ?", (pid,))
    db.audit(user, "vm_policy.delete", str(pid))
    return redirect("/vm-policies", msg="Plan gelöscht (vorhandene Backups/Snapshots bleiben)")
