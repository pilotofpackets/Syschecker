"""Web-Oberfläche: VM-Sicherungspläne (Proxmox → Sicherung)."""

from __future__ import annotations

import threading

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse

from . import (backupcover, backuptargets, groups, offsite, proxmox, pvenodes, restoretest, staging, storagebox, targetspace,
               vmpolicy)
from .db import Database, now
from .deps import get_db, require_web_user, web_role
from .web import redirect, render
from .permissions import require_vm_policy
from .plural import count as pl_count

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


def _page(request: Request, db: Database, edit: str = "", target: str = "", form=None, plan_draft=None,
          picked_draft=None, **ctx) -> HTMLResponse:
    """Seite VM-Sicherung. Mit ``form`` (abgeschicktes Ziel-Formular): das Panel kommt mit allen Eingaben zurück –
    auch Zugangsdaten, die der Browser nicht zwischenspeichern darf –, damit bei einem Fehler nichts verloren geht."""
    items = vmpolicy.policies(db)
    tmap = {t["id"]: t for t in backuptargets.targets(db)}
    for t in tmap.values():
        t["text"] = backuptargets.describe(t)
        t["users"] = backuptargets.used_by(db, t["id"])
        t["check"] = backuptargets.last_check(db, t["id"]) if t["type"] != "pve" else None
        t["nodes"] = pvenodes.status(db, t) if t["type"] in backuptargets.REMOTE else []
        t["staging"] = staging.state(db, t["id"]) if staging.usable(t) else None
        t["is_box"] = storagebox.is_box(t)
        t["space"] = targetspace.state(db, t["id"]) if t["type"] in backuptargets.REMOTE else None
    for p in items:
        p["target_text"] = vmpolicy.describe_target(db, p["target"])
        p["vm_count"] = len(vmpolicy.vms_for(db, p["target"]))
        p["t1"], p["t2"] = tmap.get(p["target1_id"]), tmap.get(p["target2_id"])
    current = plan_draft or next((p for p in items if str(p["id"]) == edit), None)
    ctarget = tmap.get(int(target)) if target.isdigit() else None
    runs = db.query("SELECT r.*, p.name AS policy FROM vm_policy_runs r JOIN vm_policies p ON p.id = r.policy_id "
                    "ORDER BY r.id DESC LIMIT 100")
    # einmalige Sicherungen („Jetzt sichern“ auf der VM-Seite) gehören mit in „Letzte Läufe“
    once = db.query("SELECT * FROM vm_backup_now ORDER BY id DESC LIMIT 50")
    runs = sorted(runs + [{"policy": f"Jetzt sichern ({o['by_user']})", "vm": o["vm"], "ok": o["state"] == "ok",
                           "running": o["state"] == "running" and o["started_at"] > now() - vmpolicy.RUN_STALE,
                           "message": o["message"] or ("läuft …" if o["state"] == "running" else ""),
                           "ts": o["finished_at"] or o["started_at"],
                           "duration": o["finished_at"] - o["started_at"] if o["finished_at"] else None, "task_id": o.get("task_id")} for o in once],
                  key=lambda r: -r["ts"])[:100]
    from .proxmox import fix_mojibake               # ältere Ergebnisse: Umlaute aus dem Proxmox-Protokoll
    for r in runs:
        r["message"] = fix_mojibake(r.get("message") or "")
    running = [p for p in items if (p.get("last_result") or "").startswith("läuft")
               and (p.get("last_run") or 0) > now() - vmpolicy.RUN_STALE]
    running_once = [r for r in runs if r.get("running")]
    vm_opts = [(f"{v['cluster_id']}/{v['vmid']}", f"{v['cluster']} · {v['vmid']} {v['name'] or ''}".strip())
               for v in vmpolicy.vms_for(db, "all")] if edit else []
    picked = picked_draft if picked_draft is not None else \
        [x.strip() for x in current["target"][4:].split(",")] if current and current["target"].startswith("vms:") else []
    tests = sorted(restoretest.last_tests(db).values(), key=lambda r: (r["ok"], -r["ts"]))
    have_nodes = bool(pvenodes.nodes(db))
    sources = {p["id"]: p.get("restore_source") for p in items}
    for r in tests:                    # direkt behebbar: Ziel fehlt auf den Nodes bzw. Agent fehlt auf dem Node
        tid = sources.get(r.get("policy_id"))
        if not r["ok"] and tid and "Kein Proxmox-Node mit syschecker-Agent" in str(r.get("message") or ""):
            r["fix"] = _restore_fix(db, tmap.get(tid), tid, have_nodes, r)
    t, tcfg, tin = ctarget or {}, backuptargets.masked(ctarget), {}
    if form is not None:
        t, tcfg, tin = backuptargets.form_state(ctarget, form)
        ctx.setdefault("replace_url", f"/vm-policies?target={target}")
    return render(request, "vm_policies.html", items=items, edit=edit, p=current or {}, runs=runs, tests=tests,
                  transfer_mode=backuptargets.transfer_mode,
                  KINDS=vmpolicy.KINDS, DAY_NAMES=vmpolicy.DAY_NAMES, clusters=proxmox.list_clusters(db),
                  host_groups=groups.list_groups(db), targets=list(tmap.values()), TTYPES=backuptargets.TYPES,
                  target_edit=target, t=t, tcfg=tcfg, tin=tin, running=running, running_once=running_once,
                  vm_opts=vm_opts, picked=picked,
                  storages=_storages(db) if target else [], **ctx)


def _restore_fix(db: Database, t: dict | None, tid: int, have_nodes: bool, test: dict) -> dict:
    """Was gegen „kein Node mit dem Ziel“ hilft – nach dem aktuellen Stand, nicht nach der alten Meldung:
    eingerichtet (seit dem Test) → Test wiederholen; Einrichtung läuft → abwarten; fehlgeschlagen → Fehler zeigen."""
    fix = {"target_id": tid, "setup": have_nodes, "state": "", "nodes": [], "jobs": [], "error": ""}
    if not t or not have_nodes:
        return fix
    from . import pvenodes
    st = pvenodes.status(db, t)
    ok = [n["hostname"] for n in st if n["state"] == "ok"]
    running = [n for n in st if n["state"] == "running"]
    failed = [n for n in st if n["state"] == "failed"]
    if ok:
        fix.update(state="ready", nodes=ok)
    elif running:
        fix.update(state="running", nodes=[n["hostname"] for n in running], jobs=[n["job_id"] for n in running])
    elif failed:
        fix.update(state="failed", nodes=[n["hostname"] for n in failed], jobs=[n["job_id"] for n in failed],
                   error=failed[0]["message"])
    return fix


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
    saved = backuptargets.get(db, tid)
    if saved and storagebox.is_box(saved) and saved["cfg"].get("hetzner_token"):    # gleich abfragen (im Hintergrund)
        threading.Thread(target=storagebox.refresh, args=(db, saved), kwargs={"by": user},
                         name=f"storagebox-{tid}", daemon=True).start()
    elif saved:
        storagebox.refresh(db, saved)                # ohne Token: alten Stand der Hetzner-API verwerfen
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
    from . import pvenodes
    nodes = pvenodes.status(db, t)
    return render(request, "vm_target_setup.html", t=t, text=backuptargets.describe(t),
                  key_warning=backuptargets.missing_key_types(t), nodes=nodes,
                  nodes_running=any(n["state"] == "running" for n in nodes),
                  script=backuptargets.install_script(t), uninstall=backuptargets.uninstall_script(t))


@router.post("/vm-backup-targets/{tid}/nodes")
def target_nodes(tid: int, host_id: str = Form(""), user: str = Depends(web_role("admin")),
                 db: Database = Depends(get_db)):
    """Ziel per syschecker-Agent auf den Proxmox-Nodes einrichten (ausdrücklich vom Admin ausgelöst)."""
    from . import pvenodes
    t = backuptargets.get(db, tid)
    if not t or t["type"] not in backuptargets.REMOTE:
        raise HTTPException(status_code=404)
    try:
        ids = pvenodes.apply(db, t, user, [host_id] if host_id else None)
    except ValueError as e:
        return redirect(f"/vm-backup-targets/{tid}/setup", err=str(e))
    return redirect(f"/vm-backup-targets/{tid}/setup", msg=f"Einrichtung auf {pl_count(len(ids), 'Node|Nodes')} gestartet – "
                    "Ergebnis erscheint hier und unter Jobs")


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
    t["is_box"] = storagebox.is_box(t)
    return render(request, "vm_target_restore.html", t=t, text=backuptargets.describe(t), inv=inv,
                  groups=sorted(groups.items(), key=lambda g: (g[0] is None, g[0] or 0)), vms=vms,
                  vmid=vmid.strip(), commands=lambda it: backuptargets.restore_commands(t, it),
                  space=targetspace.state(db, tid), space_hist=list(reversed(targetspace.history(db, tid, 90))),
                  per_vm=targetspace.per_vm(db, tid))


@router.post("/vm-backup-targets/{tid}/storagebox")
def target_storagebox(tid: int, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    """Storage Box jetzt bei der Hetzner-API abfragen (sonst alle 30 Minuten)."""
    t = backuptargets.get(db, tid)
    if not t or not storagebox.is_box(t) or not t["cfg"].get("hetzner_token"):
        raise HTTPException(status_code=404)
    db.audit(user, "vm_backup_target.storagebox", t["name"])
    st = storagebox.refresh(db, t, by=user) or {}
    if st.get("error"):
        return redirect(f"/vm-backup-targets/{tid}/restore#platz", err=st["error"])
    return redirect(f"/vm-backup-targets/{tid}/restore#platz", msg="Storage Box abgefragt")


@router.post("/vm-backup-targets/{tid}/hetzner-token")
def target_hetzner_token(tid: int, hetzner_token: str = Form(""), next: str = Form(""),
                         user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    """Hetzner-API-Token hinterlegen (eigenes Fenster) und die Storage Box gleich damit abfragen."""
    t = backuptargets.get(db, tid)
    if not t or not storagebox.is_box(t):
        raise HTTPException(status_code=404)
    back = f"/vm-backup-targets/{tid}/restore#platz" if "/restore" in next else "/vm-policies#ziele"
    try:
        storagebox.set_token(db, t, hetzner_token)
    except ValueError as e:
        return redirect(back, err=str(e))
    db.audit(user, "vm_backup_target.hetzner_token", t["name"])
    st = storagebox.refresh(db, backuptargets.get(db, tid), by=user) or {}
    if st.get("error"):
        return redirect(back, err=f"Token gespeichert, aber die Abfrage scheitert – {st['error']}")
    return redirect(back, msg="Token gespeichert, Storage Box abgefragt")


@router.post("/vm-backup-targets/{tid}/staging/clear")
def target_staging_clear(tid: int, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    """„Zwischenablage leeren“: was dort noch liegt, auf allen Nodes löschen (Protokoll unter Jobs)."""
    t = backuptargets.get(db, tid)
    if not t or not staging.usable(t):
        raise HTTPException(status_code=404)
    try:
        ok, msg = staging.empty(db, t, user)
    except ValueError as e:
        return redirect("/vm-policies#ziele", err=str(e))
    db.audit(user, "vm_backup_target.staging_clear", f"{t['name']}: {msg}")
    return redirect("/vm-policies#ziele", **{"msg" if ok else "err": f"Zwischenablage {t['cfg']['via_storage']}: {msg}"})


@router.post("/vm-backup-targets/{tid}/delete")
def target_delete(tid: int, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    t = backuptargets.get(db, tid)
    if not t:
        raise HTTPException(status_code=404)
    try:
        backuptargets.delete(db, tid)
    except ValueError as e:
        return redirect("/vm-policies", err=str(e))
    _remove_from_nodes(db, t, user)
    db.audit(user, "vm_backup_target.delete", t["name"])
    return redirect("/vm-policies", msg=f"Ziel „{t['name']}“ gelöscht (vorhandene Sicherungen bleiben)")


@router.post("/vm-policies")
async def policy_save(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    form = await request.form()
    pid = int(form.get("id") or 0) or None
    try:
        data = vmpolicy.clean(form, db)
    except ValueError as e:
        # Eingaben bleiben: Panel mit allem, was eingegeben war, erneut zeigen
        num = lambda k: int(form.get(k)) if str(form.get(k) or "").isdigit() else None  # noqa: E731
        draft = {"id": pid, "name": form.get("name") or "", "enabled": 1 if form.get("enabled") else 0,
                 "kind": form.get("kind") or "backup", "target": form.get("target") or "all",
                 "target1_id": num("target1_id"), "target2_id": num("target2_id"), "keep": num("keep") or 7,
                 "keep2": num("keep2") or 7, "time": form.get("time") or "01:30", "days": "".join(form.getlist("days")),
                 "restore_storage": form.get("restore_storage") or "", "restore_count": num("restore_count") or 1,
                 "restore_timeout": num("restore_timeout") or 300, "custom": form.get("target_custom") or ""}
        return _page(request, db, edit=str(pid or "new"), plan_draft=draft, picked_draft=form.getlist("vm_pick"),
                     error=str(e), replace_url=f"/vm-policies?edit={pid or 'new'}")
    pid = vmpolicy.save(db, data, pid)
    db.audit(user, "vm_policy.save", f"#{pid} {data['name']}")
    return redirect("/vm-policies", msg=f"Plan „{data['name']}“ gespeichert")


@router.post("/vm-policies/{pid}/run")
def policy_run(pid: int, user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    p = db.one("SELECT * FROM vm_policies WHERE id = ?", (pid,))
    if not p:
        raise HTTPException(status_code=404)
    require_vm_policy(db, user, p)
    if not vmpolicy.start(db, p, by=user):
        return redirect("/vm-policies", err="Plan läuft bereits")
    db.audit(user, "vm_policy.run", p["name"])
    return redirect("/vm-policies#laeufe", msg=f"Plan „{p['name']}“ läuft – Fortschritt und Ergebnis je VM unter "
                                               "„Letzte Läufe“")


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


def _remove_from_nodes(db: Database, t: dict, user: str) -> None:
    """Wurde das Ziel per Agent eingerichtet, dort auch wieder entfernen (Konfiguration und Zugangsdaten)."""
    from . import pvenodes
    hosts = pvenodes.installed_on(db, t["id"])
    if hosts and t["type"] in backuptargets.REMOTE:
        try:
            pvenodes.apply(db, t, user, hosts, action="remove")
        except ValueError:
            pass
