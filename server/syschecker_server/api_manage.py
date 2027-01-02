"""REST-API für Verwaltungsfunktionen, die bisher nur in der Weboberfläche gingen:
Paketkatalog, Windows-Programmkatalog, Sicherungsziele und VM-Sicherungspläne, Änderungen, Baupläne.

Rollen wie in der Weboberfläche: Lesen ab viewer, Ausführen ab operator, Einrichten (Kataloge, Ziele, Pläne) admin.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Body, Depends, HTTPException
from pydantic import BaseModel, Field

from . import backuptargets, changes, hostplan, pkgcatalog, pkgsearch, usertz, vmpolicy, windows
from .api import redact, select_hosts
from .db import Database
from .deps import api_role, api_user, get_db
from .permissions import allowed_hosts, require_plan, require_vm_policy
from .plural import count as pl_count

router = APIRouter(prefix="/api/v1")
viewer = Depends(api_role("viewer"))


def _bad(e: Exception):
    raise HTTPException(status_code=400, detail=str(e))


# --------------------------------------------------------------------------
# Paketkatalog
# --------------------------------------------------------------------------

@router.get("/package-catalog", tags=["catalog"], dependencies=[viewer])
def catalog_list(db: Database = Depends(get_db)):
    """Freigegebene Pakete; `only` = Installationen nur aus dem Katalog (gilt, sobald der Katalog Einträge hat)."""
    return {"only": (db.get_setting("pkg_catalog_only") or "1") == "1", "enforced": pkgcatalog.enforced(db),
            "entries": pkgcatalog.entries(db)}


class CatalogEntry(BaseModel):
    label: str = ""
    category: str = ""
    rpm_name: str = ""
    description: str = ""


@router.put("/package-catalog/{name}", tags=["catalog"])
def catalog_put(name: str, entry: CatalogEntry, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    try:
        clean = pkgcatalog.clean({"name": name, **entry.model_dump()})
    except ValueError as e:
        _bad(e)
    pkgcatalog.save(db, clean)
    db.audit(user, "pkgcatalog.save", name)
    return clean


@router.delete("/package-catalog/{name}", tags=["catalog"])
def catalog_delete(name: str, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    pkgcatalog.delete(db, name)
    db.audit(user, "pkgcatalog.delete", name)
    return {"ok": True}


@router.get("/package-catalog-suggestions", tags=["catalog"], dependencies=[viewer])
def catalog_suggestions(q: str = "", db: Database = Depends(get_db)):
    """Auf den Hosts installierte Pakete, die noch nicht im Katalog stehen (mit Anzahl Hosts)."""
    return pkgcatalog.suggestions(db, q)


class CatalogImport(BaseModel):
    names: list[str]
    category: str = ""


@router.post("/package-catalog-import", tags=["catalog"])
def catalog_import(req: CatalogImport, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    """Mehrere Pakete auf einmal freigeben (z. B. aus den Vorschlägen); ungültige Namen werden übersprungen."""
    added, skipped = [], []
    for name in req.names[:1000]:
        try:
            pkgcatalog.save(db, pkgcatalog.clean({"name": name, "category": req.category or pkgcatalog.CATEGORY_DEFAULT}))
            added.append(name)
        except ValueError:
            skipped.append(name)
    db.audit(user, "pkgcatalog.import", ", ".join(added)[:500])
    return {"added": added, "skipped": skipped}


class CatalogSettings(BaseModel):
    only: bool


@router.post("/package-catalog-settings", tags=["catalog"])
def catalog_settings(req: CatalogSettings, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    db.set_setting("pkg_catalog_only", "1" if req.only else "0")
    db.audit(user, "pkgcatalog.only", str(req.only))
    return {"ok": True, "only": req.only}


class CatalogSearch(BaseModel):
    host_id: str = Field(description="Referenzhost (GET /package-catalog/search/hosts)")
    query: str = Field(description="Suchbegriff, 2–64 Zeichen: Buchstaben, Ziffern, + . _ -")


@router.get("/package-catalog/search/hosts", tags=["catalog"], dependencies=[viewer])
def catalog_search_hosts(db: Database = Depends(get_db)):
    """Hosts, auf denen die Paketsuche laufen darf: Linux (apt, dnf, zypper, pacman) und Windows (winget) – ohne
    Proxmox-Nodes und macOS; ``kind`` linux|windows, ``manager``, zuletzt benutzter zuerst."""
    return pkgsearch.reference_hosts(db)


@router.post("/package-catalog/search", tags=["catalog"])
def catalog_search(req: CatalogSearch, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    """Paketquellen eines Referenzhosts durchsuchen (Auftrag ``pkg_search``, nur lesen, steht unter Jobs).
    Linux fragt apt/dnf/zypper/pacman, Windows winget. Ergebnis: ``GET /package-catalog/search/{job_id}``."""
    try:
        return {"job_id": pkgsearch.start(db, req.host_id, req.query, user)}
    except ValueError as e:
        _bad(e)


@router.get("/package-catalog/search/{job_id}", tags=["catalog"], dependencies=[viewer])
def catalog_search_result(job_id: int, db: Database = Depends(get_db)):
    """Stand und Treffer einer Paketsuche: ``status`` (pending, running, success, failed), ``manager``, ``items``
    (name, version, summary; bei winget name = Paket-ID, label = Programmname) mit ``in_catalog``."""
    job = pkgsearch.job_for(db, job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Suche nicht gefunden")
    res = pkgsearch.results(db, job)
    return {"job_id": job_id, "status": job["status"], "host_id": job["host_id"], "hostname": job["hostname"],
            "query": job["params"].get("query"), "manager": res["manager"], "note": res["note"],
            "items": res["items"], "error": (job.get("output") or "")[-500:] if job["status"] == "failed" else ""}


@router.post("/package-catalog/search/{job_id}/add", tags=["catalog"])
def catalog_search_add(job_id: int, req: CatalogImport, user: str = Depends(api_role("admin")),
                       db: Database = Depends(get_db)):
    """Treffer einer Paketsuche aufnehmen: Linux in den Paketkatalog (mit Beschreibung), winget in den
    Windows-Programmkatalog. Schon vorhandene und unbekannte Namen werden übersprungen."""
    job = pkgsearch.job_for(db, job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Suche nicht gefunden")
    added = pkgsearch.add(db, job, req.names[:500], req.category, user)
    return {"added": added, "skipped": [n for n in req.names if n not in added]}


# --------------------------------------------------------------------------
# Windows-Programmkatalog
# --------------------------------------------------------------------------

@router.get("/windows/programs", tags=["catalog"], dependencies=[viewer])
def win_programs(db: Database = Depends(get_db)):
    return [dict(p, key=windows.program_key(p)) for p in windows.programs(db)]


class WinProgram(BaseModel):
    manager: str                  # winget | choco
    package_id: str
    label: str = ""
    category: str = ""


@router.post("/windows/programs", tags=["catalog"])
def win_program_save(req: WinProgram, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    try:
        key = windows.save_program(db, req.model_dump())
    except windows.WindowsError as e:
        _bad(e)
    db.audit(user, "wincatalog.save", key)
    return {"key": key}


@router.delete("/windows/programs/{manager}/{package_id}", tags=["catalog"])
def win_program_delete(manager: str, package_id: str, user: str = Depends(api_role("admin")),
                       db: Database = Depends(get_db)):
    windows.delete_program(db, f"{manager}:{package_id}")
    db.audit(user, "wincatalog.delete", f"{manager}:{package_id}")
    return {"ok": True}


# --------------------------------------------------------------------------
# Sicherungsziele und VM-Sicherungspläne
# --------------------------------------------------------------------------

def _target_out(t: dict, db: Database | None = None) -> dict:
    out = {"id": t["id"], "name": t["name"], "type": t["type"], "description": backuptargets.describe(t),
           "config": backuptargets.masked(t), "used_by": t.get("used_by", []),
           "transfer": backuptargets.transfer_mode(t),
           # Bandbreite (Mbit/s, 0 = unbegrenzt) und Upload-Zeitfenster für geplante Läufe ("" = jederzeit)
           "limits": backuptargets.limits_text(t)}
    if db is not None and t["type"] in backuptargets.REMOTE:
        from . import pvenodes                     # Stand auf den Proxmox-Nodes mit Agent (Zusammenfassung)
        nodes = pvenodes.status(db, t)
        out["nodes_total"] = len(nodes)
        out["nodes_ok"] = sum(1 for n in nodes if n["state"] == "ok")
        out["nodes_failed"] = sum(1 for n in nodes if n["state"] == "failed")
        from . import targetspace                  # Platz am Ziel (Zusammenfassung), Einzelheiten unter …/space
        out["space"] = targetspace.state(db, t["id"])
        from . import staging                      # was in der Zwischenablage noch liegt (null = noch nicht geprüft)
        out["staging"] = staging.state(db, t["id"]) if staging.usable(t) else None
    return out


@router.get("/vm-backup-targets", tags=["vm-backup"])
def targets_list(user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    """Sicherungsziele (Zugangsdaten nur als gesetzt/nicht gesetzt), mit „transfer“ (was je Lauf übertragen wird),
    „limits“ (Bandbreite, Upload-Zeitfenster) und bei externen Zielen dem Stand auf den Proxmox-Nodes mit Agent
    (nodes_total, nodes_ok, nodes_failed). „staging“: was in der Zwischenablage noch liegt (ts, count, bytes, items),
    null = noch nicht geprüft oder zugleich Sicherungsziel. In ``config``: bwlimit (Mbit/s, 0 = unbegrenzt), window ("22:00-06:00")."""
    return [_target_out(dict(t, used_by=backuptargets.used_by(db, t["id"])), db) for t in backuptargets.targets(db)]


@router.post("/vm-backup-targets", tags=["vm-backup"])
def target_create(body: dict[str, Any] = Body(...), user: str = Depends(api_role("admin")),
                  db: Database = Depends(get_db)):
    """Felder wie im Formular, z. B. {"name": "PBS", "type": "pve", "storage": "pbs"},
    {"name": "Wasabi", "type": "s3", "via_storage": "offsite", "keep": 14, "s3_bucket": …} oder Restic auf einer
    Storage Box mit Passwort: {"type": "restic", "restic_repo": "sftp://u1@u1.your-storagebox.de:23//home/restic",
    "restic_sftp_pass": …, "restic_known_host": "ssh-ed25519 …", "encrypt_pass": …} (statt Passwort: restic_key).
    Borg/Restic: "raw": true sichert VM-Platten als Rohabbilder (bessere Deduplizierung, Agent ab 0.11.30)."""
    try:
        data = backuptargets.clean(db, body)
    except ValueError as e:
        _bad(e)
    tid = backuptargets.save(db, data)
    db.audit(user, "vm_backup_target.save", f"#{tid} {data['name']} ({data['type']})")
    return _target_out(backuptargets.get(db, tid))


@router.put("/vm-backup-targets/{tid}", tags=["vm-backup"])
def target_update(tid: int, body: dict[str, Any] = Body(...), user: str = Depends(api_role("admin")),
                  db: Database = Depends(get_db)):
    """Leere Geheimnisse behalten ihren bisherigen Wert."""
    if not backuptargets.get(db, tid):
        raise HTTPException(status_code=404, detail="Ziel nicht gefunden")
    try:
        data = backuptargets.clean(db, body, tid)
    except ValueError as e:
        _bad(e)
    backuptargets.save(db, data, tid)
    db.audit(user, "vm_backup_target.save", f"#{tid} {data['name']}")
    return _target_out(backuptargets.get(db, tid))


@router.get("/vm-backup-targets/{tid}/items", tags=["vm-backup"])
def target_items(tid: int, vmid: int | None = None, user: str = Depends(api_role("admin")),
                 db: Database = Depends(get_db)):
    """Was am externen Ziel liegt (vom Proxmox-Node nach jedem Sicherungslauf gemeldet): {"ts": Stand, "items":
    [{vmid, id, ts, name, size, raw, restore_commands}]}, neueste zuerst (raw: Rohabbilder – restore_commands setzt sie
    wieder zu einer .vma-Datei zusammen); optional nur eine VM. restore_commands holt den
    Stand auf einem Node (als root) in die Zwischenablage – danach POST /proxmox/vms/{cluster}/{vmid}/restore.
    "ts": null, solange das Ziel noch nichts gemeldet hat."""
    t = backuptargets.get(db, tid)
    if not t or t["type"] not in backuptargets.REMOTE:
        raise HTTPException(status_code=404, detail="Externes Ziel nicht gefunden")
    inv = backuptargets.inventory(db, tid) or {"ts": None, "items": []}
    items = [i for i in inv["items"] if vmid is None or i.get("vmid") == vmid]
    return {"ts": inv["ts"], "items": [dict(i, restore_commands=backuptargets.restore_commands(t, i)) for i in items]}


@router.get("/vm-backup-targets/{tid}/space", tags=["vm-backup"])
def target_space(tid: int, days: int = 90, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    """Platz am externen Ziel (vom Proxmox-Node nach jedem Sicherungslauf gemeldet, Agent ab 0.11.24): ``state``
    mit used (von den Sicherungen belegt), total/free (null, wenn das Ziel es nicht meldet, z. B. S3), pct,
    forecast_days, level (ok | warn | crit) und reason; ``history`` je Tag; ``per_vm`` mit Ständen, Größe der
    letzten Sicherung und Summe (ursprüngliche Größen). state ist null, solange nichts gemeldet wurde."""
    from . import targetspace
    t = backuptargets.get(db, tid)
    if not t or t["type"] not in backuptargets.REMOTE:
        raise HTTPException(status_code=404, detail="Externes Ziel nicht gefunden")
    return {"state": targetspace.state(db, tid), "history": targetspace.history(db, tid, max(1, min(days, 400))),
            "per_vm": targetspace.per_vm(db, tid)}


@router.get("/vm-backup-targets/{tid}/setup", tags=["vm-backup"])
def target_setup(tid: int, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    """Befehle zum Einrichten des Upload-Hooks auf den Proxmox-Nodes (enthalten Zugangsdaten)."""
    t = backuptargets.get(db, tid)
    if not t or t["type"] not in backuptargets.REMOTE:
        raise HTTPException(status_code=404, detail="Kein externes Ziel")
    db.audit(user, "vm_backup_target.setup_shown", t["name"])
    from . import pvenodes
    return {"install": backuptargets.install_script(t), "uninstall": backuptargets.uninstall_script(t),
            "nodes": pvenodes.status(db, t)}


@router.post("/vm-backup-targets/{tid}/staging/clear", tags=["vm-backup"])
def target_staging_clear(tid: int, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    """Zwischenablage eines externen Ziels leeren: löscht alle Sicherungen dort auf allen Nodes, auch von Hand
    zurückgeholte; am Ziel bleibt alles. 409, solange auf Proxmox eine Sicherung oder Wiederherstellung läuft.
    -> {ok, message, staging}. Protokoll als Server-Aufgabe „Zwischenablage leeren“ unter /tasks."""
    from . import staging
    t = backuptargets.get(db, tid)
    if not t or t["type"] not in backuptargets.REMOTE:
        raise HTTPException(status_code=404, detail="Externes Ziel nicht gefunden")
    try:
        ok, msg = staging.empty(db, t, user)
    except ValueError as e:
        raise HTTPException(status_code=409, detail=str(e))
    db.audit(user, "vm_backup_target.staging_clear", f"{t['name']}: {msg}")
    return {"ok": ok, "message": msg, "staging": staging.state(db, tid)}


class HetznerTokenIn(BaseModel):
    token: str = Field(..., description="API-Token aus der Hetzner Console (Leserecht genügt)")


@router.put("/vm-backup-targets/{tid}/hetzner-token", tags=["vm-backup"])
def target_hetzner_token(tid: int, body: HetznerTokenIn, user: str = Depends(api_role("admin")),
                         db: Database = Depends(get_db)):
    """Hetzner-API-Token für ein Ziel auf einer Storage Box hinterlegen und die Box gleich abfragen.
    -> {"ok", "error"} (ok=false: gespeichert, aber die Abfrage scheitert)."""
    from . import storagebox
    t = backuptargets.get(db, tid)
    if not t or not storagebox.is_box(t):
        raise HTTPException(status_code=404, detail="Kein Ziel auf einer Hetzner Storage Box")
    try:
        storagebox.set_token(db, t, body.token)
    except ValueError as e:
        _bad(e)
    db.audit(user, "vm_backup_target.hetzner_token", t["name"])
    st = storagebox.refresh(db, backuptargets.get(db, tid), by=user) or {}
    return {"ok": not st.get("error"), "error": st.get("error") or ""}


class NodeSetupIn(BaseModel):
    host_ids: list[str] | None = Field(None, description="nur diese Proxmox-Nodes (Host-IDs); leer = alle mit Agent")


@router.post("/vm-backup-targets/{tid}/nodes", tags=["vm-backup"])
def target_nodes(tid: int, body: NodeSetupIn = Body(NodeSetupIn()), user: str = Depends(api_role("admin")),
                 db: Database = Depends(get_db)):
    """Ziel per syschecker-Agent auf den Proxmox-Nodes einrichten – statt den Befehl zu kopieren. Je Node ein Job
    „Sicherungsziel auf dem Proxmox-Node einrichten“ (installiert höchstens rclone/restic/borgbackup, nie Updates).
    Stand je Node: GET …/setup → nodes (ok, running, failed, outdated, never)."""
    from . import pvenodes
    t = backuptargets.get(db, tid)
    if not t or t["type"] not in backuptargets.REMOTE:
        raise HTTPException(status_code=404, detail="Kein externes Ziel")
    try:
        ids = pvenodes.apply(db, t, user, body.host_ids)
    except ValueError as e:
        raise HTTPException(status_code=409, detail=str(e))
    return {"job_ids": ids}


@router.delete("/vm-backup-targets/{tid}", tags=["vm-backup"])
def target_delete(tid: int, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    t = backuptargets.get(db, tid)
    if not t:
        raise HTTPException(status_code=404, detail="Ziel nicht gefunden")
    try:
        backuptargets.delete(db, tid)
    except ValueError as e:
        raise HTTPException(status_code=409, detail=str(e))
    from .web_vmpolicy import _remove_from_nodes
    _remove_from_nodes(db, t, user)
    db.audit(user, "vm_backup_target.delete", t["name"])
    return {"ok": True}


def _policy_out(db: Database, p: dict) -> dict:
    return {**{k: p[k] for k in ("id", "name", "enabled", "kind", "target", "target1_id", "keep", "target2_id",
                                 "keep2", "time", "days", "last_run", "last_result", "restore_storage",
                                 "restore_count", "restore_timeout", "restore_source")},
            "target_text": vmpolicy.describe_target(db, p["target"]),
            "vm_count": len(vmpolicy.vms_for(db, p["target"])),
            # läuft gerade? Fortschritt in Prozent (Sicherung bzw. Upload), sonst null
            "running": vmpolicy.is_running(p),
            "progress_percent": vmpolicy.progress_percent(p.get("last_result")) if vmpolicy.is_running(p) else None,
            # geplanter Lauf wartet auf das Upload-Zeitfenster eines Ziels (Text in last_result)
            "waiting": bool(p.get("waiting_since"))}


@router.get("/backups/coverage", tags=["vm-backup"], dependencies=[viewer])
def backup_coverage(db: Database = Depends(get_db)):
    """Sicherungs-Übersicht: jede VM nach der 3-2-1-Regel – state ok | warn | crit | exempt | unknown, die einzelnen
    Prüfungen (plan, fresh, places, offsite, verified, restored) mit Begründung, Lücken als Text und Summen."""
    from . import backupcover
    return backupcover.overview(db)


@router.get("/vm-policies", tags=["vm-backup"], dependencies=[viewer])
def policies_list(db: Database = Depends(get_db)):
    return [_policy_out(db, p) for p in vmpolicy.policies(db)]


@router.get("/vm-restore-tests", tags=["vm-backup"], dependencies=[viewer])
def restore_tests(cluster_id: int | None = None, vmid: int | None = None, limit: int = 200,
                  db: Database = Depends(get_db)):
    """Wiederherstellungstests (neueste zuerst), optional für eine VM: ok, Backup (volid, Zeit), Dauer, Ergebnis."""
    sql, params = "SELECT * FROM vm_restore_tests WHERE 1 = 1", []
    if cluster_id is not None:
        sql += " AND cluster_id = ?"
        params.append(cluster_id)
    if vmid is not None:
        sql += " AND vmid = ?"
        params.append(vmid)
    return db.query(sql + " ORDER BY id DESC LIMIT ?", tuple(params) + (max(1, min(limit, 2000)),))


@router.get("/vm-policies/{pid}/runs", tags=["vm-backup"], dependencies=[viewer])
def policy_runs(pid: int, limit: int = 100, db: Database = Depends(get_db)):
    """Letzte Läufe je VM, neueste zuerst: ok, Ergebnis, duration (Sekunden), uploaded und total (Byte bei externen
    Zielen: hochgeladen bzw. Größe der Sicherung; null = unbekannt)."""
    return db.query("SELECT ts, vm, ok, message, duration, uploaded, total FROM vm_policy_runs WHERE policy_id = ? ORDER BY id DESC LIMIT ?",
                    (pid, max(1, min(limit, 1000))))


class PolicyRequest(BaseModel):
    name: str
    kind: str = "backup"              # backup | snapshot | restore_test
    target: str = "all"               # all | cluster:<id> | group:<name> | tag:<tag> | vms:<cid>/<vmid>,…
    target1_id: int | None = None     # Sicherungsziel (Proxmox-Storage oder extern, z. B. Restic), nur bei backup
    target2_id: int | None = None     # zweiter Ort (optional)
    keep: int = 7
    keep2: int = 7
    time: str = "01:30"
    days: list[str] = ["1", "2", "3", "4", "5", "6", "7"]
    enabled: bool = True
    restore_storage: str = ""         # nur restore_test: Storage für die Test-VM (leer = wie im Backup)
    restore_count: int = 1            # nur restore_test: VMs je Lauf (rollierend, 1–20; 0 = alle gesicherten)
    restore_timeout: int = 300        # nur restore_test: Wartezeit auf das Gastsystem in Sekunden (60–3600)
    restore_source: int = 0           # nur restore_test: 0 = Proxmox-Backups, sonst ID eines externen Ziels (Agent 0.11.23)


def _policy_form(req: PolicyRequest) -> dict:
    d = req.model_dump()
    d["enabled"] = "1" if req.enabled else ""
    return d


@router.post("/vm-policies", tags=["vm-backup"])
def policy_create(req: PolicyRequest, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    try:
        data = vmpolicy.clean(_policy_form(req), db)
    except ValueError as e:
        _bad(e)
    pid = vmpolicy.save(db, data)
    db.audit(user, "vm_policy.save", f"#{pid} {data['name']}")
    return _policy_out(db, db.one("SELECT * FROM vm_policies WHERE id = ?", (pid,)))


@router.put("/vm-policies/{pid}", tags=["vm-backup"])
def policy_update(pid: int, req: PolicyRequest, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    if not db.one("SELECT id FROM vm_policies WHERE id = ?", (pid,)):
        raise HTTPException(status_code=404, detail="Plan nicht gefunden")
    try:
        data = vmpolicy.clean(_policy_form(req), db)
    except ValueError as e:
        _bad(e)
    vmpolicy.save(db, data, pid)
    db.audit(user, "vm_policy.save", f"#{pid} {data['name']}")
    return _policy_out(db, db.one("SELECT * FROM vm_policies WHERE id = ?", (pid,)))


@router.post("/vm-policies/{pid}/run", tags=["vm-backup"])
def policy_run(pid: int, user: str = Depends(api_role("operator")), db: Database = Depends(get_db)):
    """Plan jetzt im Hintergrund ausführen; Ergebnis unter GET /vm-policies/{id}/runs."""
    p = db.one("SELECT * FROM vm_policies WHERE id = ?", (pid,))
    if not p:
        raise HTTPException(status_code=404, detail="Plan nicht gefunden")
    require_vm_policy(db, user, p)
    if not vmpolicy.start(db, p, by=user):
        raise HTTPException(status_code=409, detail="Plan läuft bereits")
    db.audit(user, "vm_policy.run", p["name"])
    return {"ok": True, "started": True}


@router.delete("/vm-policies/{pid}", tags=["vm-backup"])
def policy_delete(pid: int, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    db.execute("DELETE FROM vm_policies WHERE id = ?", (pid,))
    db.audit(user, "vm_policy.delete", str(pid))
    return {"ok": True}


# --------------------------------------------------------------------------
# Änderungen (NTP/Zeitzone, DNS, Benutzer auf mehreren Hosts, mit Protokoll)
# --------------------------------------------------------------------------

@router.get("/changes", tags=["changes"], dependencies=[viewer])
def changes_list(limit: int = 200, db: Database = Depends(get_db)):
    return changes.list_changes(db, max(1, min(limit, 1000)))


@router.get("/changes/{cid}", tags=["changes"], dependencies=[viewer])
def change_get(cid: int, db: Database = Depends(get_db)):
    c = changes.get(db, cid)
    if not c:
        raise HTTPException(status_code=404, detail="Änderung nicht gefunden")
    return {**c, "report_markdown": changes.report(c)}


class ChangeRequest(BaseModel):
    title: str = ""
    note: str = ""
    host_ids: list[str] = []
    target: str | None = None          # statt host_ids: all | profile | group | outdated … (wie /jobs/bulk)
    profile: str | None = None         # Profil- bzw. Gruppenname zu target
    role: str = ""                     # zusätzlich nur server oder client
    time: dict[str, Any] | None = None  # {"ntp_servers": "0.de.pool.ntp.org", "timezone": "Europe/Berlin"}
    dns: dict[str, Any] | None = None   # {"dns": "10.0.0.53", "search": "firma.lan"}
    users: list[dict[str, Any]] | None = None   # wie user_edit/user_remove: {"name", "action": edit|lock|unlock|delete, …}
    save_desired: bool = False         # auch im Soll-Zustand (Bauplan) hinterlegen


@router.post("/changes", tags=["changes"])
def change_create(req: ChangeRequest, user: str = Depends(api_role("operator")), db: Database = Depends(get_db)):
    try:
        if req.host_ids:
            hosts = [h for h in (db.get_host(i) for i in req.host_ids) if h]
        elif req.target:
            hosts = select_hosts(db, req.target, req.profile, role=req.role)
        else:
            raise ValueError("host_ids oder target angeben")
        hosts = allowed_hosts(db, user, hosts)
        if not hosts:
            raise ValueError("Keine (erlaubten) Hosts ausgewählt")
        form: dict[str, Any] = {"save_desired": req.save_desired}
        if req.time is not None:
            form.update(do_time="1", ntp_servers=req.time.get("ntp_servers") or req.time.get("servers") or "",
                        timezone=req.time.get("timezone") or "")
        if req.dns is not None:
            form.update(do_dns="1", dns=req.dns.get("dns") or "", search=req.dns.get("search") or "")
        if req.users is not None:
            form["do_users"] = "1"
        actions = changes.parse_actions(form, req.users or [])
    except (ValueError, hostplan.PlanError) as e:
        _bad(e)
    title = req.title.strip()[:120] or ", ".join(
        changes.ACTIONS[k] for k in ("time", "dns", "users") if k in actions) + " ändern"
    cid = changes.start(db, title, req.note.strip()[:2000], actions, hosts, user)
    db.audit(user, "change.start", f"#{cid} {title}: {pl_count(len(hosts), 'Host|Hosts')} (API)")
    return {"change_id": cid, "hosts": [h["hostname"] for h in hosts]}


# --------------------------------------------------------------------------
# Baupläne (alle Wege: Proxmox, PXE, USB/ISO, bestehender Host)
# --------------------------------------------------------------------------

def _plan_out(row: dict, role: str) -> dict:
    out = {k: row.get(k) for k in ("id", "hostname", "method", "status", "host_id", "created_by", "created_at",
                                   "updated_at")}
    out["plan"] = row["plan"] if role == "admin" else redact(row["plan"])
    out["log"] = usertz.log_text(row.get("log"), row.get("created_at"))   # Uhrzeiten in der Zeitzone des Kontos
    return out


def _with_team(db: Database, out: dict) -> dict:
    """Name des Teams aus „Verantwortlich“ (im Bauplan steht nur die ID)."""
    team = ((out.get("plan") or {}).get("owner") or {}).get("team")
    if team:
        from .teams import get_team
        t = get_team(db, team)
        out["owner_team"] = t["name"] if t else ""
    return out


@router.get("/plans", tags=["plans"], dependencies=[viewer])
def plans_list(db: Database = Depends(get_db), user: dict = Depends(api_user)):
    return [_with_team(db, _plan_out(dict(r, plan=db.get_plan(r["id"])["plan"]), user["role"])) for r in db.list_plans()]


@router.get("/plans/{plan_id}", tags=["plans"], dependencies=[viewer])
def plan_get(plan_id: int, db: Database = Depends(get_db), user: dict = Depends(api_user)):
    row = db.get_plan(plan_id)
    if not row:
        raise HTTPException(status_code=404, detail="Bauplan nicht gefunden")
    return _with_team(db, _plan_out(row, user["role"]))


def _plan_rights(check, ident: dict, new: dict, old: dict | None) -> None:
    try:
        check(ident["role"] == "admin", new, old)
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))


@router.post("/plans", tags=["plans"])
def plan_create(body: dict[str, Any] = Body(...), user: str = Depends(api_role("operator")),
                ident: dict = Depends(api_user), db: Database = Depends(get_db)):
    """Bauplan anlegen und starten – Aufbau wie im Formular (docs/bauplan.md), z. B.
    {"hostname": "web01", "method": "proxmox", "profile": "ubuntu-24.04", "network": {"ipv4": {"mode": "dhcp"}},
     "proxmox": {"template": 9000, "node": "pve1"}}. Windows: "os": "windows", "windows": {…}.
    Serie statt Hostname: "series": {"prefix": "lx", "name": "ws", "digits": 2, "count": 3, "ip_end": "10.0.10.49"}
    -> lxws01, lxws02 … (nächste freie Nummern; bei fester IPv4 ist network.ipv4.address der Anfang des Bereichs);
    Antwort dann zusätzlich "plans": [{plan_id, hostname, ip, status}]. Verantwortlich für jede Maschine:
    "owner": {"team": "Web" (Name oder ID), "contact", "location", "notes"}. Dienstzugänge (nur Admins):
    "service_access": Liste mit den Feldern aus POST /hosts/{id}/service-access, zusätzlich "packages"."""
    from .web_plans import _start, check_access_rights, create_series, prepare_plan
    _plan_rights(check_access_rights, ident, body, None)
    if body.get("series"):
        try:
            created = create_series(db, dict(body), user)
        except (hostplan.PlanError, ValueError) as e:
            _bad(e)
        return _series_out(db, created, user)
    try:
        plan = prepare_plan(db, dict(body))
    except (hostplan.PlanError, ValueError) as e:
        _bad(e)
    host_id = body.get("host_id") if plan["method"] == "agent" else None
    if host_id and not db.get_host(host_id):
        raise HTTPException(status_code=400, detail="host_id unbekannt")
    require_plan(db, user, None, host_id)
    plan_id = db.save_plan(plan, user, None, host_id=host_id)
    from .web_plans import owner_to_host
    owner_to_host(db, plan_id, plan, host_id)
    db.audit(user, "plan.save", f"{plan['hostname']} ({plan['method']}, API)")
    _start(None, db, plan_id, plan, user)
    row = db.get_plan(plan_id)
    return {"plan_id": plan_id, "status": row["status"], "enroll_token": row["enroll_token"]
            if plan["method"] in ("pxe", "iso", "agent") else ""}


def _series_out(db: Database, created: list, user: str) -> dict:
    from .web_plans import _start
    out = []
    for pid, plan in created:
        _start(None, db, pid, plan, user)
        row = db.get_plan(pid)
        v4 = (plan.get("network") or {}).get("ipv4") or {}
        out.append({"plan_id": pid, "hostname": plan["hostname"], "status": row["status"],
                    "ip": str(v4.get("address") or "").split("/")[0] if v4.get("mode") == "static" else "",
                    "enroll_token": row["enroll_token"] if plan["method"] in ("pxe", "iso", "agent") else ""})
    first = out[0]
    return {**first, "plans": out}


@router.get("/plans/series/preview", tags=["plans"], dependencies=[viewer])
def plan_series_preview(prefix: str = "lx", name: str = "", digits: int = 2, count: int = 1, start: int = 0,
                        ip_start: str = "", ip_end: str = "", method: str = "proxmox", os: str = "linux", db: Database = Depends(get_db)):
    """Welche Hostnamen und IPs eine Serie bekäme (nächste freie Nummern, wahlweise ab `start`, und
    Adressen) – legt nichts an."""
    from . import series
    try:
        ser = series.normalize({"prefix": prefix, "name": name, "digits": digits, "count": count, "start": start,
                                "ip_end": ip_end},
                               method, os)
        if not ser:
            raise hostplan.PlanError("Serie: Name angeben")
        return series.preview(db, ser, ip_start if ip_end else "")
    except hostplan.PlanError as e:
        _bad(e)


@router.post("/plans/{plan_id}/more", tags=["plans"])
def plan_more(plan_id: int, body: dict[str, Any] = Body(default={}), user: str = Depends(api_role("operator")),
              db: Database = Depends(get_db)):
    """Weitere Hosts derselben Serie anlegen und starten: {"count": 2} – gleicher Bauplan, nächste Nummern und IPs."""
    from . import series
    from .web_plans import create_series
    row = db.get_plan(plan_id)
    if not row:
        raise HTTPException(status_code=404, detail="Bauplan nicht gefunden")
    ser = series.from_plan(row["plan"])
    if not ser:
        raise HTTPException(status_code=400, detail="Dieser Bauplan gehört zu keiner Serie")
    raw = series.clone_raw(row["plan"])
    raw["series"] = dict(ser, count=body.get("count") or 1)
    try:
        created = create_series(db, raw, user)
    except (hostplan.PlanError, ValueError) as e:
        _bad(e)
    return _series_out(db, created, user)


@router.put("/plans/{plan_id}", tags=["plans"])
def plan_update(plan_id: int, body: dict[str, Any] = Body(...), user: str = Depends(api_role("operator")),
                ident: dict = Depends(api_user), db: Database = Depends(get_db)):
    """Bauplan ändern wie im Formular „Bauplan bearbeiten“ (Aufbau wie POST /plans bzw. GET /plans/{id}).
    Nichts wird neu installiert (dafür …/rebuild bzw. …/reinstall). Passwörter: ohne neues `password` bleibt der
    bisherige Hash (auch bei „***“ aus GET), `password_clear: true` entfernt ihn. Bei bestehender Proxmox-VM
    bleiben Umgebung, Node, Template und VMID unverändert."""
    from .web_plans import check_access_rights, prepare_plan
    old = db.get_plan(plan_id)
    if not old:
        raise HTTPException(status_code=404, detail="Bauplan nicht gefunden")
    require_plan(db, user, old)
    raw = dict(body)
    before = old["plan"].get("service_access") or []
    if "service_access" not in raw or ident["role"] != "admin" and raw["service_access"] == redact(before):
        raw["service_access"] = before             # fehlt oder maskiert zurückgeschickt: unverändert
    elif isinstance(raw["service_access"], list):
        from .serviceaccess import unmask
        raw["service_access"] = unmask(raw["service_access"], before)
    _plan_rights(check_access_rights, ident, raw, old["plan"])
    old_hashes = {u.get("name"): u.get("password_hash") for u in old["plan"].get("users") or []}
    users = []
    for u in raw.get("users") or []:
        u = dict(u)
        clear = u.pop("password_clear", False)
        if clear:
            u["password_hash"] = ""
        elif not u.get("password") and (not u.get("password_hash") or u.get("password_hash") == "***"):
            u["password_hash"] = old_hashes.get(u.get("name")) or ""
        users.append(u)
    raw["users"] = users
    if isinstance(raw.get("root"), dict):
        root = dict(raw["root"])
        clear = root.pop("password_clear", False)
        if clear:
            root["password_hash"] = ""
        elif not root.get("password") and (not root.get("password_hash") or root.get("password_hash") == "***"):
            root["password_hash"] = (old["plan"].get("root") or {}).get("password_hash") or ""
        raw["root"] = root
    try:
        plan = prepare_plan(db, raw)
    except (hostplan.PlanError, ValueError) as e:
        _bad(e)
    from .web_plans import keep_vm_location
    keep_vm_location(db, old, plan)
    for key in ("reference", "order_template", "series"):   # Bestelldaten und Serie behalten
        if old["plan"].get(key) is not None:
            plan[key] = old["plan"][key]
    db.save_plan(plan, user, plan_id, host_id=old["host_id"])
    from .web_plans import owner_to_host
    owner_to_host(db, plan_id, plan, old["host_id"])
    db.audit(user, "plan.save", f"{plan['hostname']} ({plan['method']}, API)")
    return plan_get(plan_id, db, ident)


@router.delete("/plans/{plan_id}", tags=["plans"])
def plan_delete(plan_id: int, user: str = Depends(api_role("operator")), db: Database = Depends(get_db)):
    """Nur den Bauplan löschen – VM/Maschine bleiben unverändert (VM löschen: DELETE /vms/{id})."""
    row = db.get_plan(plan_id)
    if not row:
        raise HTTPException(status_code=404, detail="Bauplan nicht gefunden")
    require_plan(db, user, row)
    db.execute("DELETE FROM host_plans WHERE id = ?", (plan_id,))
    db.audit(user, "plan.delete", f"{plan_id} (API)")
    return {"ok": True}

