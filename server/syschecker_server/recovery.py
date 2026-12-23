"""Aufräumen nach abgebrochenen Server-Aufgaben – damit kein Datenmüll liegen bleibt.

Was eine Aufgabe auf Proxmox anlegt und am Ende selbst wieder entfernt (Test-VMs des Wiederherstellungstests, vom
externen Ziel geholte Dateien), merkt sie sich vorher in ``cleanup_items``. Klappt das Entfernen, wird der Eintrag
gelöscht – erst nachdem nachgeprüft ist, dass VM bzw. Datei wirklich weg sind.

Bleibt ein Eintrag stehen – weil syschecker mitten im Lauf neu gestartet wurde oder das Löschen fehlschlug –,
räumt ``sweep`` ihn auf, sobald die Aufgabe nicht mehr lebt (Lebenszeichen per runlock, siehe tasks.py):

- Test-VM: nur mit dem Tag ``syschecker-restoretest`` oder – wenn das Zurückspielen vor dem Markieren abbrach – mit
  genau der Nummer, die syschecker dafür reserviert hatte, und dem Namen der Original-VM. Läuft das Zurückspielen
  auf Proxmox noch (Sperre ``create``), wird gewartet. Alles andere wird nicht angefasst, sondern gemeldet.
- geholte Datei: nur Dateien mit dem Test-Namen (Datum 1970-01-01, vom Agent ab 0.11.29) – nie eine echte
  Sicherung. Holt der Node noch, wird gewartet.

Außerdem markiert ``sweep`` Aufgaben ohne Lebenszeichen als „abgebrochen (syschecker wurde neu gestartet)“ und
schreibt ins Protokoll, was aufgeräumt wurde und wie es um gestartete Proxmox-Sicherungen steht (die laufen auf
dem Node weiter).
"""

from __future__ import annotations

import logging
import time
from urllib.parse import quote

from . import proxmox, tasks
from .db import Database, now

log = logging.getLogger("syschecker.recovery")

GRACE = 120                     # so lange nach dem Start gilt eine Aufgabe ohne Lebenszeichen noch nicht als tot
ORPHAN_AGE = 86400              # Einträge ohne Aufgabe: nach einem Tag aufräumen
TEST_MARK = "1970_01_01-00_00_00"


TEST_VM_TAG = "syschecker-restoretest"           # = restoretest.MARK


def test_vm_ids(db: Database, cluster_id) -> set[int]:
    """VMIDs, die gerade Test-VMs eines Wiederherstellungstests sind – vom Reservieren der Nummer bis zum
    nachgeprüften Löschen (auch während Proxmox noch zurückspielt und die VM weder Namen noch Tag hat)."""
    return {int(r["vmid"]) for r in db.query("SELECT vmid FROM cleanup_items WHERE kind = 'test_vm' AND cluster_id = ? "
                                             "AND vmid IS NOT NULL", (cluster_id,))}


def is_test_vm(resource: dict, ids: set[int]) -> bool:
    """Gehört die VM (Eintrag aus /cluster/resources oder dem Inventar) zu einem Wiederherstellungstest?"""
    tags = {t.strip().lower() for t in str(resource.get("tags") or "").replace(",", ";").split(";")}
    return int(resource["vmid"]) in ids or TEST_VM_TAG in tags


def remember(db: Database | None, kind: str, **fields) -> int | None:
    if db is None:
        return None
    cols = ["task_id", "kind", "created_at"] + list(fields)
    vals = [tasks.current_id(), kind, now()] + list(fields.values())
    return int(db.execute(f"INSERT INTO cleanup_items({', '.join(cols)}) VALUES({', '.join('?' * len(cols))})",
                          tuple(vals)).lastrowid)


def note_volid(db: Database, item_id: int | None, volid: str) -> None:
    if item_id:
        db.execute("UPDATE cleanup_items SET volid = ? WHERE id = ?", (volid, item_id))


def forget(db: Database | None, item_id: int | None) -> None:
    if db is not None and item_id:
        db.execute("DELETE FROM cleanup_items WHERE id = ?", (item_id,))


def vm_gone(client, node: str, vmid: int) -> bool:
    """Gibt es die VM wirklich nicht mehr? (Proxmox antwortet auf die Konfiguration mit „does not exist“)"""
    try:
        client.vm_config(node, vmid)
        return False
    except proxmox.ProxmoxError as e:
        return "does not exist" in str(e) or "HTTP 404" in str(e)      # „nicht erreichbar“ zählt nicht als weg


def volume_present(client, node: str, storage: str, volid: str) -> bool:
    items = client.request("GET", f"/nodes/{quote(node)}/storage/{quote(storage)}/content?content=backup") or []
    return any(i.get("volid") == volid for i in items)


def delete_volume(client, node: str, storage: str, volid: str) -> str:
    """Datei löschen und nachprüfen. -> Fehlertext oder '' (weg)."""
    try:
        if volume_present(client, node, storage, volid):
            upid = client.request("DELETE", f"/nodes/{quote(node)}/storage/{quote(storage)}/content/"
                                            f"{quote(volid, safe='')}")
            if str(upid or "").startswith("UPID:"):       # Proxmox löscht im Hintergrund: abwarten, dann nachprüfen
                client.wait_task(node, upid, timeout=600)
        if volume_present(client, node, storage, volid):
            return "liegt nach dem Löschen noch da"
    except proxmox.ProxmoxError as e:
        return str(e).splitlines()[0][:300]
    return ""


def _client(db: Database, cluster_id):
    cluster = proxmox.get_cluster(db, cluster_id)
    if not cluster:
        raise proxmox.ProxmoxError("Proxmox-Umgebung gibt es nicht mehr")
    return proxmox.ProxmoxClient(cluster, timeout=60)


def _clean_test_vm(db: Database, item: dict) -> tuple[bool, str]:
    """-> (erledigt, Text fürs Protokoll). erledigt=False: später noch einmal versuchen."""
    from .restoretest import MARK, _cleanup
    client = _client(db, item["cluster_id"])
    node, vmid = item["node"], int(item["vmid"])
    if vm_gone(client, node, vmid):
        return True, f"Test-VM {vmid}: gibt es nicht mehr – nichts zu tun"
    cfg = client.vm_config(node, vmid)
    if cfg.get("lock") == "create":
        return False, f"Test-VM {vmid}: Proxmox spielt sie noch zurück – aufgeräumt wird danach"
    tagged = MARK in str(cfg.get("tags") or "")
    ours = tagged or (item.get("source_name") and cfg.get("name") == item["source_name"]
                      and vmid != item.get("source_vmid"))
    if not ours:
        return True, (f"Test-VM {vmid}: trägt weder den Test-Tag noch den Namen der Original-VM – NICHT gelöscht, "
                      "bitte in Proxmox prüfen")
    if not tagged:                     # Zurückspielen brach vor dem Markieren ab: erst markieren, dann wie sonst löschen
        client.request("POST", f"/nodes/{quote(node)}/qemu/{vmid}/config", {"tags": MARK})
    err = _cleanup(client, node, vmid)
    if err or not vm_gone(client, node, vmid):
        return False, f"Test-VM {vmid}: Löschen fehlgeschlagen ({err or 'noch vorhanden'}) – neuer Versuch später"
    return True, f"Test-VM {vmid} (Kopie von VM {item.get('source_vmid')}) gelöscht – nachgeprüft, weg"


def _clean_file(db: Database, item: dict) -> tuple[bool, str]:
    job = db.get_job(item["job_id"]) if item.get("job_id") else None
    if job and job["status"] in ("pending", "running", "draft"):
        return False, f"Holen (Job #{job['id']}) läuft noch – aufgeräumt wird danach"
    volid = item.get("volid") or ""
    if not volid and job:
        from .restoretest import FETCH_OK
        line = next((x for x in (job.get("output") or "").splitlines() if FETCH_OK in x), "")
        name = line.split(FETCH_OK, 1)[1].split()[0] if line else ""
        volid = f"{item['storage']}:backup/{name}" if name else ""
    if not volid:
        return True, "geholte Datei: es wurde nichts geholt – nichts zu tun"
    if TEST_MARK not in volid:         # ältere Agents: echte lokale Sicherung – nie löschen
        return True, f"{volid}: keine Test-Datei – nicht gelöscht"
    client = _client(db, item["cluster_id"])
    err = delete_volume(client, item["node"], item["storage"], volid)
    if err:
        return False, f"{volid}: Löschen fehlgeschlagen ({err}) – neuer Versuch später"
    return True, f"geholte Datei {volid} gelöscht – nachgeprüft, weg"


def _upid_states(db: Database, params: dict) -> list[str]:
    out = []
    for u in params.get("upids") or []:
        try:
            client = _client(db, u.get("cluster_id"))
            st = client.request("GET", f"/nodes/{quote(u['node'])}/tasks/{quote(u['upid'], safe='')}/status") or {}
        except (proxmox.ProxmoxError, KeyError) as e:
            out.append(f"{u.get('what') or u.get('upid')}: Stand unbekannt ({str(e)[:120]})")
            continue
        if st.get("status") == "running":
            out.append(f"{u.get('what') or 'Proxmox-Aufgabe'}: läuft auf Proxmox weiter – Ergebnis unter Node → "
                       "Task History; die Sicherung ist danach normal vorhanden")
        else:
            out.append(f"{u.get('what') or 'Proxmox-Aufgabe'}: auf Proxmox beendet – {st.get('exitstatus') or '?'}")
    return out


def sweep(db: Database, at: float | None = None) -> int:
    """Abgebrochene Aufgaben abschließen und ihre Reste aufräumen. -> Anzahl erledigter Einträge."""
    at = at or time.time()
    import json
    dead: dict[int, list[str]] = {}
    for t in db.query("SELECT id, kind, params_json FROM tasks WHERE status = 'running' AND started_at < ?",
                      (int(at - GRACE),)):
        if tasks.alive(db, t["id"]):
            continue
        params = json.loads(t["params_json"] or "{}")
        lines = ["Abgebrochen: syschecker wurde während der Aufgabe neu gestartet"] + _upid_states(db, params)
        dead[t["id"]] = lines
        if params.get("policy_id"):
            db.execute("UPDATE vm_policies SET last_result = ? WHERE id = ? AND last_result LIKE 'läuft%'",
                       ("abgebrochen (syschecker wurde neu gestartet)", params["policy_id"]))
        db.execute("UPDATE vm_backup_now SET state = 'failed', message = ?, finished_at = ? "
                   "WHERE task_id = ? AND state = 'running'", ("abgebrochen (syschecker wurde neu gestartet)",
                                                               int(at), t["id"]))
    done = 0
    for item in db.query("SELECT * FROM cleanup_items ORDER BY id"):
        tid = item.get("task_id")
        if tid and tid not in dead and tasks.alive(db, tid):
            continue                                       # Aufgabe läuft noch und räumt selbst auf
        if tid and tid not in dead:
            row = db.one("SELECT status FROM tasks WHERE id = ?", (tid,))
            if row and row["status"] == "running" and item["created_at"] > at - GRACE:
                continue
        if not tid and item["created_at"] > at - ORPHAN_AGE:
            continue
        try:
            ok, text = (_clean_test_vm if item["kind"] == "test_vm" else _clean_file)(db, item)
        except proxmox.ProxmoxError as e:
            ok, text = False, f"{item['kind']} {item.get('vmid') or item.get('volid') or ''}: {str(e)[:200]} – " \
                              "neuer Versuch später"
        if tid:
            dead.setdefault(tid, []).append("Aufräumen: " + text)
        log.info("Aufräumen: %s", text)
        if ok:
            forget(db, item["id"])
            done += 1
    for tid, lines in dead.items():
        for line in lines:
            tasks.log_line(db, tid, line)
        row = db.one("SELECT status FROM tasks WHERE id = ?", (tid,))
        if row and row["status"] == "running":
            tasks.finish(db, tid, False, "abgebrochen (syschecker wurde neu gestartet) – Reste siehe Protokoll",
                         status="cancelled")
    return done


def pending(db: Database) -> list[dict]:
    """Noch nicht aufgeräumte Reste (für Anzeige/API)."""
    return db.query("SELECT * FROM cleanup_items ORDER BY id")


def scheduled_task(db: Database):
    state = {"last": 0.0}

    def tick(at: float) -> None:
        if at - state["last"] >= 120:
            state["last"] = at
            try:
                sweep(db, at)
            except Exception:  # noqa: BLE001 – nächster Versuch in zwei Minuten
                log.exception("Aufräumen nach abgebrochenen Aufgaben")
    return tick
