"""VM-Sicherungspläne: automatische Backups (vzdump, auch an einen zweiten Ort) und rollierende Snapshots.

Backups gehen an vorher definierte Sicherungsziele (backuptargets.py): Ziel 1 ist ein Proxmox-Storage (z. B. PBS),
der optionale zweite Ort ein weiterer Proxmox-Storage oder ein externes Ziel (S3, SFTP, FTP – Upload per Hook auf
den Nodes). Vor jeder Sicherung wird der Platz geprüft, danach die Zwischenablage geleert (staging.py).
Aufbewahrung: Proxmox-Storages per prune-backups keep-last=N, externe Ziele behalten die letzten N je VM.
Snapshots heißen auto<Plan>_<Zeit>, ältere über N werden gelöscht. Wiederherstellungstests: restoretest.py.
"""

from __future__ import annotations

import logging
import re
import threading
import time
from datetime import datetime
from urllib.parse import quote

from . import backupstats, backuptargets, proxmox, restoretest, runlock, staging, storagebox, targetspace, tasks
from .db import Database, now
from .plural import count as pl_count

log = logging.getLogger("syschecker.vmpolicy")
KINDS = {"backup": "Backup (vzdump)", "snapshot": "Snapshot (rollierend)", "restore_test": "Wiederherstellungstest"}
DAYS = "1234567"
DAY_NAMES = {"1": "Mo", "2": "Di", "3": "Mi", "4": "Do", "5": "Fr", "6": "Sa", "7": "So"}
TARGET_RE = re.compile(r"^(all|cluster:\d+|group:[^\n]{1,80}|tag:[A-Za-z0-9_.-]{1,40}|vms:[\d/,\s]{1,2000})$")
notifier = None                       # wird in main.py gesetzt


def clean(form, db: Database | None = None) -> dict:
    from .scheduling import parse_time
    name = str(form.get("name") or "").strip()[:80]
    if not name:
        raise ValueError("Name fehlt")
    kind = form.get("kind") or "backup"
    if kind not in KINDS:
        raise ValueError("Art: Backup, Snapshot oder Wiederherstellungstest")
    picked = [v for v in (form.getlist("vm_pick") if hasattr(form, "getlist") else form.get("vm_pick") or [])
              if re.fullmatch(r"\d+/\d+", str(v))]
    target = (f"vms:{','.join(picked)}" if picked else "") or str(form.get("target_custom") or "").strip() \
        or str(form.get("target") or "all").strip()
    if target == "pick":
        raise ValueError("Einzelne VMs: mindestens eine VM in der Liste auswählen")
    if not TARGET_RE.match(target):
        raise ValueError("Ungültige Auswahl der VMs")
    t1 = t2 = None
    if kind == "backup":
        t1 = backuptargets.get(db, form.get("target1_id") or 0) if db else None
        if not t1:
            raise ValueError("Backup-Ziel wählen (vorher unter „Ziele“ anlegen)")
        if form.get("target2_id"):
            t2 = backuptargets.get(db, form.get("target2_id"))
            if not t2:
                raise ValueError("Zweiter Ort: unbekanntes Sicherungsziel")
            if t2["id"] == t1["id"]:
                raise ValueError("Zweiter Ort muss ein anderes Ziel sein")
    h, m = parse_time(str(form.get("time") or "01:30"))
    days = "".join(d for d in DAYS if d in (form.getlist("days") if hasattr(form, "getlist") else form.get("days") or ""))
    if not days:
        raise ValueError("Mindestens einen Wochentag wählen")
    keep, keep2 = int(form.get("keep") or 7), int(form.get("keep2") or 7)
    if not (1 <= keep <= 365 and 1 <= keep2 <= 365):
        raise ValueError("Aufbewahrung: 1–365")
    restore_storage = str(form.get("restore_storage") or "").strip()
    if restore_storage and not restoretest.STORAGE_RE.match(restore_storage):
        raise ValueError("Test-Storage: ungültiger Name")
    try:
        count, wait = int(form.get("restore_count") or 1), int(form.get("restore_timeout") or 300)
    except ValueError:
        raise ValueError("Wiederherstellungstest: Zahl erwartet") from None
    if not (0 <= count <= 20 and 60 <= wait <= 3600):      # 0 = alle gesicherten VMs der Auswahl in jedem Lauf
        raise ValueError("Wiederherstellungstest: 1–20 VMs je Lauf oder alle (0), Wartezeit 60–3600 s")
    source = 0
    if kind == "restore_test" and str(form.get("restore_source") or "0") not in ("", "0"):
        src = backuptargets.get(db, form.get("restore_source")) if db else None
        if not src or src["type"] not in backuptargets.REMOTE:
            raise ValueError("Wiederherstellungstest: Quelle muss ein externes Sicherungsziel sein")
        source = src["id"]
    return {"restore_storage": restore_storage, "restore_count": count, "restore_timeout": wait,
            "restore_source": source, "name": name, "enabled": 1 if form.get("enabled") else 0, "kind": kind, "target": target,
            "target1_id": t1["id"] if t1 else None, "keep": keep,
            "target2_id": t2["id"] if t2 else None, "keep2": keep2,
            "time": f"{h:02d}:{m:02d}", "days": days}


def save(db: Database, p: dict, pid: int | None = None) -> int:
    cols = ("name", "enabled", "kind", "target", "target1_id", "keep", "target2_id", "keep2", "time", "days",
            "restore_storage", "restore_count", "restore_timeout", "restore_source")
    if pid:
        db.execute(f"UPDATE vm_policies SET {', '.join(c + ' = ?' for c in cols)} WHERE id = ?",
                   tuple(p[c] for c in cols) + (pid,))
        return pid
    return int(db.execute(f"INSERT INTO vm_policies({', '.join(cols)}, created_at) VALUES({', '.join('?' * len(cols))}, ?)",
                          tuple(p[c] for c in cols) + (now(),)).lastrowid)


def policies(db: Database) -> list[dict]:
    backuptargets.migrate(db)
    return db.query("SELECT * FROM vm_policies ORDER BY name")


def vms_for(db: Database, target: str) -> list[dict]:
    """VMs (keine Templates) für die Auswahl eines Plans."""
    rows = db.query("SELECT v.*, c.name AS cluster FROM proxmox_vms v JOIN proxmox_clusters c ON c.id = v.cluster_id "
                    "WHERE v.template = 0 ORDER BY c.name, v.vmid")
    if target == "all":
        return rows
    kind, _, value = target.partition(":")
    if kind == "cluster":
        return [r for r in rows if str(r["cluster_id"]) == value]
    if kind == "tag":
        return [r for r in rows if value.lower() in {t.strip().lower() for t in
                                                     (r["tags"] or "").replace(",", ";").split(";")}]
    if kind == "group":
        from . import groups
        g = groups.get_group(db, value)
        ids = {h["id"] for h in groups.members(db, g)} if g else set()
        return [r for r in rows if r["host_id"] in ids]
    if kind == "vms":
        wanted = {tuple(x.strip().split("/")) for x in value.split(",") if "/" in x}
        return [r for r in rows if (str(r["cluster_id"]), str(r["vmid"])) in wanted]
    return []


def due(db: Database, p: dict, at: float) -> bool:
    from .scheduling import CATCH_UP, timezone
    if not p["enabled"]:
        return False
    local = datetime.fromtimestamp(at, timezone(db))
    if str(local.isoweekday()) not in p["days"]:
        return False
    h, m = (int(x) for x in p["time"].split(":"))
    slot = local.replace(hour=h, minute=m, second=0, microsecond=0).timestamp()
    return slot <= at and p["last_run"] < slot and at - slot <= CATCH_UP


class Skip(Exception):
    """VM wird übersprungen (kein Fehler): gibt es nicht mehr, ist eine Vorlage oder eine Test-VM."""


def live_check(db: Database, client, vm: dict) -> None:
    """Direkt vor der Aktion bei Proxmox nachsehen, ob die VM noch eine echte VM ist – das Inventar ist bis zu einer
    Minute alt. Ist Proxmox nicht erreichbar, entscheidet die Aktion selbst (und meldet den Fehler)."""
    from . import recovery
    try:
        res = client.resources()
    except proxmox.ProxmoxError:
        return
    r = next((r for r in res if r.get("vmid") is not None and int(r["vmid"]) == int(vm["vmid"])), None)
    if r is None:
        raise Skip("gibt es in Proxmox nicht mehr")
    if r.get("template"):
        raise Skip("ist eine Vorlage (Template)")
    if recovery.is_test_vm(r, recovery.test_vm_ids(db, vm.get("cluster_id"))):
        raise Skip("ist eine Test-VM des Wiederherstellungstests")


def _is_running(client, vm: dict) -> bool | None:
    """Läuft die VM gerade? None, wenn Proxmox es nicht sagt."""
    try:
        st = client.request("GET", f"/nodes/{quote(vm['node'])}/{vm.get('kind') or 'qemu'}/{int(vm['vmid'])}/status/current")
    except proxmox.ProxmoxError:
        return None
    return str((st or {}).get("status")) == "running"


def _record(db: Database, pid: int, vm: dict, ok: bool, message: str, seconds: float | None = None,
            sizes: dict | None = None) -> None:
    db.execute("INSERT INTO vm_policy_runs(policy_id, ts, vm, ok, message, duration, uploaded, total) "
               "VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
               (pid, now(), f"{vm['cluster']}/{vm['vmid']} {vm['name'] or ''}".strip(), 1 if ok else 0, message[:500],
                None if seconds is None else round(seconds), (sizes or {}).get("uploaded"), (sizes or {}).get("total")))


TASK_KINDS = {"backup": "vm_backup_plan", "snapshot": "vm_snapshot_plan", "restore_test": "vm_restore_test"}


def run(db: Database, p: dict, client_for=None, by: str = "") -> tuple[int, int]:
    """Plan einmal ausführen (blockierend). -> (erfolgreich, fehlgeschlagen). Der Lauf ist eine Server-Aufgabe
    (tasks.py) mit Protokoll je VM – zu finden unter Jobs."""
    tid = tasks.start(db, TASK_KINDS.get(p["kind"], "vm_backup_plan"), f"Plan „{p['name']}“", by or "Zeitplan",
                      describe_target(db, p["target"]), "/vm-policies#plaene", {"policy_id": p["id"]})
    db.execute("UPDATE vm_policies SET last_task_id = ? WHERE id = ?", (tid, p["id"]))
    numbers: list[str] = []                       # Dauer und Upload für die Jobliste
    try:
        with tasks.bound(db, tid):
            ok, bad = _run(db, p, client_for, tid, numbers)
    except Exception as e:
        tasks.log_line(db, tid, f"Abgebrochen: {e}")
        tasks.finish(db, tid, False, f"Abgebrochen: {e}")
        raise
    tasks.finish(db, tid, not bad, " – ".join([f"{ok} ok" + (f", {bad} fehlgeschlagen" if bad else ""), *numbers]))
    return ok, bad


def _run(db: Database, p: dict, client_for, tid: int, numbers: list[str]) -> tuple[int, int]:
    from .vms import _client_for
    client_for = client_for or (lambda vm: _client_for(db, vm, timeout=60))
    if p["kind"] == "restore_test":
        tasks.log_line(db, tid, "Wiederherstellungstest beginnt")
        ok, bad = restoretest.run(db, p, client_for, log=lambda m: tasks.log_line(db, tid, m))
        for r in db.query("SELECT vmid, name, ok, message, duration FROM vm_restore_tests WHERE ts >= ? ORDER BY id",
                          (int(db.one("SELECT started_at FROM tasks WHERE id = ?", (tid,))["started_at"]),)):
            tasks.log_line(db, tid, f"Ergebnis VM {r['vmid']} {r['name'] or ''}: "
                                    f"{'Test bestanden' if r['ok'] else 'Test FEHLGESCHLAGEN'} – {r['message'] or ''}"
                                    + (f" · Dauer {restoretest._dur(r['duration'])}" if r.get("duration") else ""))
        db.execute("UPDATE vm_policies SET last_result = ? WHERE id = ?",
                   (f"{ok} ok" + (f", {bad} fehlgeschlagen" if bad else "") + f" ({datetime.now():%d.%m.%Y %H:%M})",
                    p["id"]))
        return ok, bad
    ok = bad = 0
    lines: list[str] = []                         # Ergebnis je VM (für die Meldung)
    failed: list[str] = []                        # nur die Fehlschläge – stehen in der Meldung zuerst
    ok_ids: list[str] = []
    skipped: list[str] = []                       # gab es nicht mehr / Test-VM – weder ok noch Fehler
    stamp = datetime.now().strftime("%Y%m%d%H%M%S")
    todo = vms_for(db, p["target"])
    tasks.log_line(db, tid, f"{pl_count(len(todo), 'VM|VMs')}: " + (", ".join(f"{v['vmid']} {v.get('name') or ''}".strip()
                                                             for v in todo) or "keine – Auswahl des Plans prüfen"))
    # Dauer und Upload schätzen (aus den letzten Läufen, sonst nach Plattengröße ab der zweiten VM)
    forecast = backupstats.Forecast(todo, backupstats.history(db, p["id"])) if p["kind"] == "backup" and todo else None
    if forecast:
        tasks.log_line(db, tid, forecast.intro())
    loop_start, sent = time.time(), 0
    done: list[dict] = []                         # erfolgreiche VMs mit Dauer und Upload
    free: dict = {}                               # in diesem Lauf gemessener freier Platz je Ziel
    for i, vm in enumerate(todo, 1):
        if tasks.cancel_requested(db, tid):
            tasks.log_line(db, tid, f"Abgebrochen – {pl_count(len(todo) - i + 1, 'VM|VMs')} nicht mehr bearbeitet: "
                                    + ", ".join(str(v["vmid"]) for v in todo[i - 1:]))
            break
        began, sizes = time.time(), {}

        def progress(text="", i=i, vm=vm, began=began, sent=sent):
            left = forecast.remaining(i - 1, time.time() - began) if forecast else None
            info = [f"noch ca. {backupstats.about(left)}"] if left is not None else []
            info += [f"bisher {backuptargets._human(sent)} hochgeladen"] if sent else []
            db.execute("UPDATE vm_policies SET last_result = ? WHERE id = ?",
                       (f"läuft … VM {i} von {len(todo)}: {vm['vmid']} {vm.get('name') or ''}".strip()
                        + (f" ({', '.join(info)})" if info else "") + (f" – {text}" if text else ""), p["id"]))
        progress()
        tasks.log_line(db, tid, f"VM {vm['vmid']} {vm.get('name') or ''} ({i}/{len(todo)}) beginnt"
                                + (forecast.vm_text(i - 1) if forecast else ""))
        try:
            client = client_for(vm)
            live_check(db, client, vm)
            proxmox.locate(db, vm, client)
            was_running = _is_running(client, vm)
            if p["kind"] == "backup":
                msg = "gesichert auf " + " und ".join(_backup(db, client, vm, p, progress=progress, free=free,
                                                                 sizes=sizes))
            else:
                prefix = f"auto{p['id']}_"
                existing = {s["name"] for s in client.snapshots(vm["node"], vm["vmid"], vm.get("kind") or "qemu")}
                name, n = prefix + stamp, 1
                while name in existing:                        # zweimal in derselben Sekunde
                    n += 1
                    name = f"{prefix}{stamp}_{n}"
                upid = client.snapshot_create(vm["node"], vm["vmid"], name, f"syschecker-Plan {p['name']}",
                                              vm.get("kind") or "qemu")
                client.wait_task(vm["node"], upid, timeout=1800)
                own = [s for s in client.snapshots(vm["node"], vm["vmid"], vm.get("kind") or "qemu")
                       if s["name"].startswith(prefix)]
                removed = []
                for s in sorted(own, key=lambda s: s["time"])[:-p["keep"]] if len(own) > p["keep"] else []:
                    upid = client.snapshot_delete(vm["node"], vm["vmid"], s["name"], vm.get("kind") or "qemu")
                    client.wait_task(vm["node"], upid, timeout=1800)
                    removed.append(s["name"])
                msg = f"Snapshot {name}" + (f", {len(removed)} alte entfernt" if removed else "")
            if was_running and _is_running(client, vm) is False:
                tasks.log_line(db, tid, f"VM {vm['vmid']}: WARNUNG – lief vorher und ist jetzt aus. Hat sie niemand "
                                        "ausgeschaltet, meldet syschecker das in Kürze.")
            seconds = time.time() - began
            _record(db, p["id"], vm, True, msg, seconds, sizes)
            tasks.log_line(db, tid, f"VM {vm['vmid']}: OK nach {backupstats.took(seconds)} – {msg}")
            done.append({"name": f"{vm['vmid']} {vm.get('name') or ''}".strip(), "seconds": seconds, **sizes})
            sent += sizes.get("uploaded") or 0
            if forecast:
                forecast.done(i - 1, seconds)
                left = forecast.remaining(i) if i < len(todo) else None
                if left is not None:
                    tasks.log_line(db, tid, backupstats.left_text(len(todo) - i, left, sent))
            lines.append(f"✓ {vm['vmid']} {vm.get('name') or ''}: {msg}")
            ok_ids.append(str(vm["vmid"]))
            ok += 1
        except Skip as e:
            tasks.log_line(db, tid, f"VM {vm['vmid']}: übersprungen – {e}")
            lines.append(f"– {vm['vmid']} {vm.get('name') or ''}: übersprungen ({e})")
            skipped.append(str(vm["vmid"]))
        except (proxmox.ProxmoxError, OSError, ValueError) as e:
            _record(db, p["id"], vm, False, str(e), time.time() - began, sizes)
            tasks.log_line(db, tid, f"VM {vm['vmid']}: FEHLER – {e}")
            lines.append(f"✕ {vm['vmid']} {vm.get('name') or ''}: {str(e).splitlines()[0][:300]}")
            failed.append(lines[-1])
            bad += 1
    if forecast and done:
        seconds = time.time() - loop_start
        for line in backupstats.summary(done, seconds, forecast):
            tasks.log_line(db, tid, line)
        numbers.append(backupstats.short(done, seconds))
    result = f"{ok} ok" + (f", {bad} fehlgeschlagen" if bad else "") \
        + (f", {len(skipped)} übersprungen" if skipped else "") + "".join(f" – {n}" for n in numbers) + f" ({datetime.now():%d.%m.%Y %H:%M})" \
        if todo else f"keine VMs ausgewählt ({datetime.now():%d.%m.%Y %H:%M})"
    db.execute("UPDATE vm_policies SET last_result = ? WHERE id = ?", (result, p["id"]))
    if bad and notifier:
        # Fehlschläge zuerst und die erfolgreichen nur als Nummern – sonst schneidet eine SMS genau den Fehler ab
        body = "\n".join(failed)
        if ok_ids:
            body += f"\nOhne Fehler: {', '.join(ok_ids)}"
        if skipped:
            body += f"\nÜbersprungen (gibt es nicht mehr, Vorlage oder Test-VM): {', '.join(skipped)}"
        notifier.emit("backup_failed", f"VM-Sicherungsplan „{p['name']}“: {pl_count(bad, 'VM|VMs')} fehlgeschlagen",
                      body + f"\n\nDetails und Protokoll: Jobs → Server-Aufgabe #{tid}")
    elif ok and notifier and p["kind"] == "backup":
        notifier.emit("backup_ok", f"VM-Sicherungsplan „{p['name']}“: {pl_count(ok, 'VM|VMs')} gesichert", "\n".join([*numbers, *lines]))
    db.execute("DELETE FROM vm_policy_runs WHERE ts < ?", (now() - 90 * 86400,))
    db.execute("DELETE FROM vm_backup_now WHERE started_at < ?", (now() - 90 * 86400,))
    return ok, bad


def progress_percent(text) -> int | None:
    """„… Upload 15 %“ -> 15 (für Fortschrittsbalken in Web, API und App), sonst None."""
    m = re.search(r"(\d{1,3}) ?%", str(text or ""))
    return min(100, int(m.group(1))) if m else None


def is_running(p: dict) -> bool:
    return (p.get("last_result") or "").startswith("läuft") and (p.get("last_run") or 0) > now() - RUN_STALE


def _staging_prune(db: Database, via: str) -> str:
    """Aufbewahrung auf der Zwischenablage: nur die neueste Sicherung je VM (als Netz – gelöscht wird sie nach dem
    Upload) – außer der Storage ist selbst ein Sicherungsziel (dann bleiben dessen Sicherungen unangetastet)."""
    return "keep-all=1" if backuptargets.keep_local(db, via) else "keep-last=1"


class DumpFailed(proxmox.ProxmoxError):
    """Proxmox-Sicherung fehlgeschlagen – ``log`` ist das vollständige Protokoll (Platz und Stände am Ziel stehen
    auch dann darin)."""

    def __init__(self, message: str, log: list[str]):
        super().__init__(message)
        self.log = log


def _task_done(client, node: str, upid: str) -> bool:
    """Ist die Proxmox-Aufgabe beendet? Unbekannt zählt als „läuft noch“ (dann räumt später staging.sweep auf)."""
    from urllib.parse import quote
    for _ in range(15):                                 # nach „Abbrechen“ räumt vzdump noch kurz selbst auf
        try:
            st = client.request("GET", f"/nodes/{quote(node)}/tasks/{quote(upid, safe='')}/status") or {}
        except proxmox.ProxmoxError:
            return False
        if st.get("status") == "stopped":
            return True
        time.sleep(1)
    return False


def _box_hint(t: dict) -> str:
    return " (bei einer Storage Box zählen auch deren Snapshots mit)" if storagebox.is_box(t) else ""


def _backup(db: Database, client, vm: dict, p: dict, one_off: bool = False, progress=None,
            free: dict | None = None, sizes: dict | None = None) -> list[str]:
    """Eine VM an Ziel 1 und optional den zweiten Ort sichern. Jedes Ziel kann ein Proxmox-Storage oder ein externes
    Ziel sein (S3, SFTP, FTP, Borg, Restic, Rclone – über die Zwischenablage). one_off: einmalige Sicherung, auf
    Proxmox-Storages wird dabei nichts aufgeräumt. ``free``: in diesem Lauf gemessener freier Platz je Ziel – ist
    eins voll, werden die übrigen VMs dafür gar nicht erst gesichert. Vor jeder Sicherung wird der Platz geprüft,
    danach die Zwischenablage geleert (staging.py). ``sizes``: hier landen die hochgeladenen Mengen."""
    free = free if free is not None else {}
    t1, t2 = backuptargets.get(db, p.get("target1_id")), backuptargets.get(db, p.get("target2_id"))
    if not t1:
        raise ValueError("Plan hat kein Backup-Ziel (Sicherungsziel gelöscht?)")
    storages = {s["storage"]: s for s in client.backup_storages(vm["node"])}
    dumped: dict[str, list[str]] = {}

    def dump(storage: str, prune: str, compress: str = "zstd", t: dict | None = None) -> list[str]:
        """``t``: externes Ziel, für das der Storage nur Zwischenablage ist (danach wird er geleert)."""
        st = storages.get(storage)
        if not st:
            raise proxmox.ProxmoxError(f"Storage {storage} auf Node {vm['node']} nicht gefunden "
                                       "(Inhaltstyp „VZDump backup file“ oder PBS)")
        tid, wipe = tasks.current_id(), bool(t) and not t.get("keep_local")
        items = staging.contents(client, vm["node"], storage) if st["type"] != "pbs" else []
        if wipe:                       # Rest eines früheren Laufs zuerst weg – er zählt sonst beim Platz mit
            old = staging.clean_after(client, vm["node"], storage, vm["vmid"])
            for line in old:
                tasks.log_line(db, tid, f"VM {vm['vmid']}: {line}")
            if old:
                st = next((s for s in client.backup_storages(vm["node"]) if s["storage"] == storage), st)
        staging.check_room(st, staging.expected_size(db, t, int(vm["vmid"]), items), bool(t), vm["node"])
        upid = client.vzdump(vm["node"], vm["vmid"], storage, f"syschecker-Plan {p['name']}",
                             pbs=st["type"] == "pbs", prune=prune, compress=compress)
        tasks.add_param(db, tasks.current_id(), "upids", {"cluster_id": vm["cluster_id"], "node": vm["node"],
                                                          "upid": upid, "what": f"Sicherung VM {vm['vmid']} → {storage}"})
        try:
            client.wait_task(vm["node"], upid, timeout=6 * 3600, on_progress=progress, stoppable=True)
            dumped[storage] = client.task_log(vm["node"], upid)
            return dumped[storage]
        except proxmox.ProxmoxError as e:
            try:
                raise DumpFailed(str(e), client.task_log(vm["node"], upid)) from e
            except proxmox.ProxmoxError as e2:
                raise (e2 if isinstance(e2, DumpFailed) else e) from None
        finally:
            if wipe and _task_done(client, vm["node"], upid):
                for line in staging.clean_after(client, vm["node"], storage, vm["vmid"]):
                    tasks.log_line(db, tid, f"VM {vm['vmid']}: {line}")

    def send(t: dict, keep: int) -> str:
        if t["type"] == "pve":
            st = t["cfg"]["storage"]
            dump(st, "keep-all=1" if one_off else f"keep-last={keep}")
            return st if one_off else f"{st} (letzte {keep})"
        via = t["cfg"]["via_storage"]
        if storages.get(via, {}).get("type") == "pbs":
            raise ValueError(f"Zwischenablage {via} ist ein PBS – für externe Ziele einen Verzeichnis-Storage nehmen")
        # Liegt die Sicherung schon auf der Zwischenablage (Ziel 1), hat der Hook dabei hochgeladen.
        # Borg/Restic deduplizieren nur unkomprimierte Sicherungen gut: dann belegt jeder Lauf nur die Änderungen
        dedup = t["type"] in backuptargets.NATIVE_CRYPT
        log, failed = dumped.get(via), None
        if not log:
            if free.get(t["id"]) is not None and free[t["id"]] < staging.GIB and not t.get("keep_local"):
                raise ValueError(f"{t['name']}: Ziel voll – frei {staging.human(free[t['id']])}, nicht gesichert{_box_hint(t)}")
            try:
                log = dump(via, _staging_prune(db, via), "0" if dedup else "zstd", t)
            except DumpFailed as e:                     # Platz und Stände trotzdem auswerten – dort steht oft der Grund
                log, failed = e.log, e
        items = backuptargets.parse_inventory(log)      # was am Ziel liegt (Seite „Zurückholen“)
        if items or (items is not None and not failed):
            backuptargets.save_inventory(db, t["id"], items)
        checked = backuptargets.check_result(log)       # gründliche Prüfung am Ziel (alle paar Tage im Hook)
        if checked:
            backuptargets.record_check(db, t, *checked, notifier=notifier)
        space = targetspace.parse(log)                   # Platz am Ziel (belegt, gesamt, frei)
        if space:
            targetspace.record(db, t, space, notifier=notifier)
            free[t["id"]] = space.get("free")
        reported = any(m in line for line in log for m in backuptargets.FAIL_MARKS)
        if failed and not reported:                     # schon die Sicherung selbst scheiterte, nicht der Upload
            raise failed
        err = backuptargets.check_upload(log)
        if failed or err:
            full = "Ziel voll" not in err and free.get(t["id"]) is not None and free[t["id"]] < staging.GIB
            raise ValueError(f"{t['name']}: {err or 'Upload fehlgeschlagen'}"
                             + (f" – Ziel voll (frei {staging.human(free[t['id']])})" if full else "")
                             + (_box_hint(t) if full or "Ziel voll" in err else "") + (f"\n\n{failed}" if failed else ""))
        if sizes is not None:
            backupstats.add(sizes, log)
        stats = backuptargets.upload_stats(log)       # nur Änderungen bzw. ganze Sicherung, mit Menge
        return f"{t['name']} (letzte {t['cfg']['keep']}" + (f"; {stats}" if stats else "") + ")"

    done = [send(t1, int(p.get("keep") or 7))]
    if t2:
        done.append(send(t2, int(p.get("keep2") or 7)))
    return done


def backup_once(db: Database, vm: dict, target1_id: int, target2_id: int | None, user: str,
                client_for=None) -> int:
    """Eine VM jetzt einmalig sichern – an ein beliebiges Ziel (auch extern, z. B. Restic/Storage Box) und optional
    zusätzlich an einen zweiten Ort. Läuft im Hintergrund; Stand in vm_backup_now (für Web, API und App)."""
    t1 = backuptargets.get(db, target1_id)
    if not t1:
        raise ValueError("Sicherungsziel unbekannt")
    t2 = backuptargets.get(db, target2_id) if target2_id else None
    if target2_id and not t2:
        raise ValueError("Zweiter Ort: unbekanntes Sicherungsziel")
    if t2 and t2["id"] == t1["id"]:
        raise ValueError("Zweiter Ort muss ein anderes Ziel sein")
    if running_once(db, vm["cluster_id"], vm["vmid"]):
        raise ValueError("Für diese VM läuft bereits eine Sicherung")
    rid = db.execute("INSERT INTO vm_backup_now(cluster_id, vmid, vm, target1_id, target2_id, state, message, "
                     "by_user, started_at) VALUES(?, ?, ?, ?, ?, 'running', '', ?, ?)",
                     (vm["cluster_id"], vm["vmid"], f"{vm.get('cluster') or vm['cluster_id']}/{vm['vmid']} "
                      f"{vm.get('name') or ''}".strip(), t1["id"], t2["id"] if t2 else None, user, now())).lastrowid
    p = {"name": f"einmalig ({user})", "target1_id": t1["id"], "target2_id": t2["id"] if t2 else None,
         "keep": 1, "keep2": 1}
    tid = tasks.start(db, "vm_backup", f"VM {vm['vmid']} {vm.get('name') or ''} sichern".replace("  ", " "), user,
                      f"{vm.get('cluster') or vm['cluster_id']}/{vm['vmid']}", f"/vms/{vm['cluster_id']}/{vm['vmid']}",
                      {"target1_id": t1["id"], "target2_id": t2["id"] if t2 else None})
    db.execute("UPDATE vm_backup_now SET task_id = ? WHERE id = ?", (tid, rid))
    tasks.log_line(db, tid, f"Ziel: {t1['name']}" + (f", zweiter Ort: {t2['name']}" if t2 else ""))

    def go():
        with tasks.bound(db, tid):
            _go()

    def _go():
        from .vms import _client_for, refresh_backups
        try:
            client = (client_for or (lambda v: _client_for(db, v, timeout=60)))(vm)
            proxmox.locate(db, vm, client)
            msg = "gesichert auf " + " und ".join(_backup(
                db, client, vm, p, one_off=True,
                progress=lambda text: db.execute("UPDATE vm_backup_now SET message = ? WHERE id = ?", (text, rid))))
            db.execute("UPDATE vm_backup_now SET state = 'ok', message = ?, finished_at = ? WHERE id = ?",
                       (msg, now(), rid))
            tasks.log_line(db, tid, msg)
            tasks.finish(db, tid, True, msg)
            if notifier:
                notifier.emit("backup_ok", f"VM {vm['vmid']} {vm.get('name') or ''} gesichert", msg,
                              vm=(vm["cluster_id"], vm["vmid"]))
            try:
                refresh_backups(db, vm)
            except proxmox.ProxmoxError:
                pass
        except Exception as e:  # noqa: BLE001 - jeder Fehler gehört ins Ergebnis
            db.execute("UPDATE vm_backup_now SET state = 'failed', message = ?, finished_at = ? WHERE id = ?",
                       (str(e)[:500], now(), rid))
            tasks.log_line(db, tid, f"FEHLER – {e}")
            tasks.finish(db, tid, False, str(e).splitlines()[0][:300])
            if notifier:
                notifier.emit("backup_failed", f"Sicherung von VM {vm['vmid']} {vm.get('name') or ''} fehlgeschlagen",
                              str(e)[:300], vm=(vm["cluster_id"], vm["vmid"]))
    threading.Thread(target=go, name=f"vm-backup-once-{vm['cluster_id']}-{vm['vmid']}", daemon=True).start()
    return rid


RUN_STALE = 7 * 3600                 # länger „läuft“ = Prozess wurde neu gestartet


def running_once(db: Database, cluster_id: int, vmid: int) -> dict | None:
    return db.one("SELECT * FROM vm_backup_now WHERE cluster_id = ? AND vmid = ? AND state = 'running' AND "
                  "started_at > ? ORDER BY id DESC LIMIT 1", (cluster_id, vmid, now() - RUN_STALE))


def last_once(db: Database, cluster_id: int, vmid: int) -> dict | None:
    row = db.one("SELECT * FROM vm_backup_now WHERE cluster_id = ? AND vmid = ? ORDER BY id DESC LIMIT 1",
                 (cluster_id, vmid))
    if row and row["state"] == "running" and row["started_at"] <= now() - RUN_STALE:
        row["state"], row["message"] = "failed", "abgebrochen (syschecker wurde während der Sicherung neu gestartet)"
    return row


def window_closed(db: Database, p: dict, at: float) -> str:
    """Hat ein externes Ziel des Plans ein Upload-Zeitfenster, das gerade zu ist? -> „22:00–06:00“, sonst leer.
    Nur für geplante Sicherungen; von Hand gestartete laufen sofort."""
    from .scheduling import timezone
    if p.get("kind") != "backup":
        return ""
    local = datetime.fromtimestamp(at, timezone(db))
    for tid in (p.get("target1_id"), p.get("target2_id")):
        t = backuptargets.get(db, tid) if tid else None
        if t and not backuptargets.window_open(t, local):
            return t["cfg"]["window"].replace("-", "–")
    return ""


def start(db: Database, p: dict, by: str = "") -> bool:
    """Im Hintergrund ausführen; False, wenn der Plan gerade läuft."""
    if not runlock.acquire(db, f"policy:{p['id']}"):
        return False
    db.execute("UPDATE vm_policies SET last_run = ?, last_result = 'läuft …', waiting_since = 0 WHERE id = ?",
               (now(), p["id"]))

    def go():
        try:
            run(db, p, by=by)
        except Exception:  # noqa: BLE001
            log.exception("VM-Sicherungsplan %s", p["name"])
        finally:
            runlock.release(db, f"policy:{p['id']}")
    threading.Thread(target=go, name=f"vm-policy-{p['id']}", daemon=True).start()
    return True


def scheduled_task(db: Database):
    def tick(at: float) -> None:
        for p in policies(db):
            waiting = bool(p.get("waiting_since"))
            if waiting and not p["enabled"]:
                db.execute("UPDATE vm_policies SET waiting_since = 0, last_result = '' WHERE id = ?", (p["id"],))
                continue
            if not (waiting or due(db, p, at)):
                continue
            closed = window_closed(db, p, at)
            if closed:                         # geplanter Lauf wartet, bis das Upload-Zeitfenster offen ist
                if not waiting:
                    db.execute("UPDATE vm_policies SET waiting_since = ?, last_result = ? WHERE id = ?",
                               (int(at), f"wartet auf das Upload-Zeitfenster ({closed} Uhr)", p["id"]))
                continue
            start(db, p)
    return tick


def describe_target(db: Database, target: str) -> str:
    if target == "all":
        return "alle VMs"
    kind, _, value = target.partition(":")
    if kind == "cluster":
        c = proxmox.get_cluster(db, int(value)) or {}
        return f"Umgebung {c.get('name', value)}"
    return {"group": "Gruppe ", "tag": "Proxmox-Tag "}.get(kind, "VMs ") + value

