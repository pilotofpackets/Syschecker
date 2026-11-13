"""Web-Oberfläche: VM-Sicherungspläne (Proxmox → Sicherung)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse

from . import backupcover, backuptargets, groups, offsite, proxmox, restoretest, vmpolicy
from .db import Database
from .deps import get_db, require_web_user, web_role
from .web import redirect, render

router = APIRouter(include_in_schema=False)


def _storages(db: Database) -> list[str]:
    """Bekannte Backup-Storages (Vorschläge für das Formular „Sicherungsziel“)."""
    import json
    names = set()
    for r in db.query("SELECT backups_json FROM proxmox_vms WHERE backups_json IS NOT NULL"):
        names |= {b.get("storage") for b in json.loads(r["backups_json"] or "[]") if b.get("storage")}
    for c in proxmox.list_clusters(db):
        try:
            client = proxmox.ProxmoxClient(c, timeout=5)
            for node in client.nodes()[:3]:
                names |= {s["storage"] for s in client.backup_storages(node)}
        except Exception:  # noqa: BLE001 – nur Vorschläge
            continue
    return sorted(n for n in names if n)


@router.get("/vm-policies", response_class=HTMLResponse)
def policies_page(request: Request, edit: str = "", target: str = "", user: str = Depends(require_web_user),
                  db: Database = Depends(get_db)):
    return _page(request, db, edit, target)


def _page(request: Request, db: Database, edit: str = "", target: str = "", form=None, **ctx) -> HTMLResponse:
    """Seite VM-Sicherung. Mit ``form`` (abgeschicktes Ziel-Formular): das Panel kommt mit allen Eingaben zurück –
    auch Zugangsdaten, die der Browser nicht zwischenspeichern darf –, damit bei einem Fehler nichts verloren geht."""
    items = vmpolicy.policies(db)
    tmap = {t["id"]: t for t in backuptargets.targets(db)}
    for t in tmap.values():
        t["text"] = backuptargets.describe(t)
        t["users"] = backuptargets.used_by(db, t["id"])
        t["check"] = backuptargets.last_check(db, t["id"]) if t["type"] != "pve" else None
    for p in items:
        p["target_text"] = vmpolicy.describe_target(db, p["target"])
        p["vm_count"] = len(vmpolicy.vms_for(db, p["target"]))
        p["t1"], p["t2"] = tmap.get(p["target1_id"]), tmap.get(p["target2_id"])
    current = next((p for p in items if str(p["id"]) == edit), None)
    ctarget = tmap.get(int(target)) if target.isdigit() else None
    runs = db.query("SELECT r.*, p.name AS policy FROM vm_policy_runs r JOIN vm_policies p ON p.id = r.policy_id "
                    "ORDER BY r.id DESC LIMIT 100")
    tests = sorted(restoretest.last_tests(db).values(), key=lambda r: (r["ok"], -r["ts"]))
    t, tcfg, tin = ctarget or {}, backuptargets.masked(ctarget), {}
    if form is not None:
        t, tcfg, tin = backuptargets.form_state(ctarget, form)
        ctx.setdefault("replace_url", f"/vm-policies?target={target}")
    return render(request, "vm_policies.html", items=items, edit=edit, p=current or {}, runs=runs, tests=tests,
                  KINDS=vmpolicy.KINDS, DAY_NAMES=vmpolicy.DAY_NAMES, clusters=proxmox.list_clusters(db),
                  host_groups=groups.list_groups(db), targets=list(tmap.values()), TTYPES=backuptargets.TYPES,
                  target_edit=target, t=t, tcfg=tcfg, tin=tin,
                  storages=_storages(db) if target else [], **ctx)


@router.post("/vm-backup-targets")
async def target_save(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    form = await request.form()
    tid = int(form.get("id") or 0) or None
    back = str(tid or "new")
    # Bei Fehlern und beim Abrufen des Server-Schlüssels kein Redirect: die Seite kommt direkt mit allen Eingaben
    # zurück (auch Passwörter und Schlüssel), nichts muss neu eingetippt werden.
    if form.get("action") == "hostkey":
        typ = str(form.get("type") or "sftp")
        try:
            key = offsite.sftp_host_keys(*backuptargets.ssh_target(typ, form))
        except (offsite.OffsiteError, ValueError) as e:
            return _page(request, db, target=back, form=form, error=f"Server-Schlüssel: {e}")
        field = {"borg": "borg_known_host", "restic": "restic_known_host"}.get(typ, "sftp_known_host")
        form = {**{k: form.get(k) for k in form.keys()}, field: key}
        prints = " · ".join(offsite.fingerprint(k) for k in key.split("\n"))
        return _page(request, db, target=back, form=form,
                     flash="Server-Schlüssel abgerufen und eingetragen – bitte die Fingerabdrücke mit dem Anbieter "
                           f"vergleichen (z. B. Hetzner-Dokumentation), dann speichern: {prints}")
    try:
        data = backuptargets.clean(db, form, tid)
    except ValueError as e:
        return _page(request, db, target=back, form=form, error=str(e))
    tid = backuptargets.save(db, data, tid)
    db.audit(user, "vm_backup_target.save", f"#{tid} {data['name']} ({data['type']})")
    if data["type"] in backuptargets.REMOTE:
        return redirect(f"/vm-backup-targets/{tid}/setup", msg=f"Ziel „{data['name']}“ gespeichert – jetzt auf den "
                        "Proxmox-Nodes einrichten")
    return redirect("/vm-policies", msg=f"Ziel „{data['name']}“ gespeichert")


@router.get("/vm-backup-targets/{tid}/setup", response_class=HTMLResponse)
def target_setup(request: Request, tid: int, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    t = backuptargets.get(db, tid)
    if not t or t["type"] not in backuptargets.REMOTE:
        raise HTTPException(status_code=404)
    db.audit(user, "vm_backup_target.setup_shown", t["name"])
    return render(request, "vm_target_setup.html", t=t, text=backuptargets.describe(t),
                  key_warning=backuptargets.missing_key_types(t),
                  script=backuptargets.install_script(t), uninstall=backuptargets.uninstall_script(t))


@router.get("/vm-backup-targets/{tid}/restore", response_class=HTMLResponse)
def target_restore(request: Request, tid: int, vmid: str = "", user: str = Depends(web_role("admin")),
                   db: Database = Depends(get_db)):
    """Was am externen Ziel liegt (vom Node nach jedem Sicherungslauf gemeldet) – je Stand die Befehle zum
    Zurückholen auf einen Proxmox-Node."""
    t = backuptargets.get(db, tid)
    if not t or t["type"] not in backuptargets.REMOTE:
        raise HTTPException(status_code=404)
    inv = backuptargets.inventory(db, tid)
    items = (inv or {}).get("items") or []
    if vmid.strip().isdigit():
        items = [i for i in items if i.get("vmid") == int(vmid)]
    groups: dict = {}
    for it in items:
        groups.setdefault(it.get("vmid"), []).append(it)
    vms = {}
    for r in db.query("SELECT cluster_id, vmid, name FROM proxmox_vms"):
        vms.setdefault(r["vmid"], r)                       # gleiche VMID in mehreren Umgebungen: erste
    return render(request, "vm_target_restore.html", t=t, text=backuptargets.describe(t), inv=inv,
                  groups=sorted(groups.items(), key=lambda g: (g[0] is None, g[0] or 0)), vms=vms,
                  vmid=vmid.strip(), commands=lambda it: backuptargets.restore_commands(t, it))


@router.post("/vm-backup-targets/{tid}/delete")
def target_delete(tid: int, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    t = backuptargets.get(db, tid)
    if not t:
        raise HTTPException(status_code=404)
    try:
        backuptargets.delete(db, tid)
    except ValueError as e:
        return redirect("/vm-policies", err=str(e))
    db.audit(user, "vm_backup_target.delete", t["name"])
    return redirect("/vm-policies", msg=f"Ziel „{t['name']}“ gelöscht (vorhandene Sicherungen bleiben)")


@router.post("/vm-policies")
async def policy_save(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    form = await request.form()
    pid = int(form.get("id") or 0) or None
    try:
        data = vmpolicy.clean(form, db)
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


@router.get("/backups", response_class=HTMLResponse)
def backups_page(request: Request, show: str = "", q: str = "", user: str = Depends(require_web_user),
                 db: Database = Depends(get_db)):
    """Sicherungs-Übersicht: jede VM nach der 3-2-1-Regel bewertet."""
    data = backupcover.overview(db)
    rows = data["vms"]
    if show in backupcover.STATUS:
        rows = [r for r in rows if r["state"] == show]
    if q:
        ql = q.lower()
        rows = [r for r in rows if ql in r["name"].lower() or ql == str(r["vmid"]) or ql in r["cluster"].lower()]
    return render(request, "backups.html", data=data, rows=rows, show=show, q=q, STATUS=backupcover.STATUS,
                  clusters=proxmox.list_clusters(db))
