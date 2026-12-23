"""Sicherungs-Übersicht: Ist jede VM wirklich gesichert?

Führt zusammen, was syschecker schon weiß – Sicherungspläne, die Backups in Proxmox, den Prüf-Status auf dem
Proxmox Backup Server, die Läufe an den zweiten Ort und die Wiederherstellungstests – und bewertet jede VM nach der
3-2-1-Regel (3 Kopien: das Original und zwei Sicherungen, auf 2 verschiedenen Speichern, 1 davon außer Haus):

1. ``plan``     – in einem aktiven Sicherungsplan (sonst sichert sie niemand verlässlich)
2. ``fresh``    – letzte Sicherung nicht älter als die Grenzwerte unter Zustand → Grenzwerte (VM-Backups)
3. ``places``   – Sicherungen an mindestens zwei Orten (zwei Storages bzw. Storage und zweiter Ort)
4. ``offsite``  – Kopie außer Haus (externes Ziel eines Plans – Ziel 1 oder zweiter Ort –, „Jetzt sichern“ oder was
                   der Node vom Ziel meldet) mit erfolgreichem Lauf
5. ``verified`` – auf dem PBS geprüft (Verify); fehlgeschlagen = kritisch
6. ``restored`` – Wiederherstellung getestet (Plan „Wiederherstellungstest“) in den letzten 90 Tagen

Punkte 1–4 entscheiden über grün/gelb/rot, 5 und 6 nur, wenn sie fehlgeschlagen sind (sonst Hinweis).
VMs mit Proxmox-Tag ``no-backup`` (u. ä.) oder einem Ausnahme-Muster gelten als bewusst ausgenommen.
"""

from __future__ import annotations

import fnmatch
import json
import re
import time

from . import backuptargets, health, pbs, restoretest, vmbackup, vmpolicy
from .db import Database

DAY = 86400
TEST_DAYS = 90               # Wiederherstellungstest gilt so lange als aktuell
OFFSITE_SLACK = 2            # Lauf an den zweiten Ort darf so viele Tage älter sein als die Frist für die Sicherung
LABELS = {"plan": "Plan", "fresh": "Aktuell", "places": "2 Orte", "offsite": "Außer Haus", "verified": "Geprüft",
          "restored": "Wiederherstellung getestet"}
STATUS = {"ok": "vollständig", "warn": "mit Lücken", "crit": "ungesichert / kritisch", "exempt": "ausgenommen",
          "unknown": "noch unbekannt"}


def _tags(vm: dict) -> set[str]:
    return {t.strip().lower() for t in (vm.get("tags") or "").replace(",", ";").split(";") if t.strip()}


def _days(ts, at) -> float | None:
    return (at - ts) / DAY if ts else None


def overview(db: Database, at: float | None = None) -> dict:
    at = at or time.time()
    cfg = health.config(db)
    warn = cfg.get("vm_backup_days") or 2
    crit = cfg.get("vm_backup_crit") or max(warn * 3, 7)
    ignore = vmbackup._patterns(cfg.get("vm_backup_ignore", ""))
    targets = {t["id"]: t for t in backuptargets.targets(db)}
    # Zwischenablagen externer Ziele (Dump vor dem Upload, z. B. „cloud-backup“): kein eigener Sicherungsort
    staging = backuptargets.staging_only(db)
    plans = [p for p in vmpolicy.policies(db) if p["enabled"]]
    covered: dict[tuple, list] = {}
    tested_by: dict[tuple, list] = {}
    for p in plans:
        for v in vmpolicy.vms_for(db, p["target"]):
            key = (v["cluster_id"], v["vmid"])
            if p["kind"] == "backup":
                covered.setdefault(key, []).append(p)
            elif p["kind"] == "restore_test":
                tested_by.setdefault(key, []).append(p)
    runs: dict[tuple, int] = {}                 # (Plan, "Umgebung/VMID") -> letzter erfolgreicher Lauf
    for r in db.query("SELECT policy_id, vm, MAX(ts) AS ts FROM vm_policy_runs WHERE ok = 1 GROUP BY policy_id, vm"):
        m = re.match(r"^(.*?/\d+)(?: |$)", r["vm"])            # „Umgebung/VMID Name“ – Umgebung darf Leerzeichen haben
        if m:
            k = (r["policy_id"], m.group(1))
            runs[k] = max(runs.get(k, 0), r["ts"])
    tests = restoretest.last_tests(db)
    checks = {tid: backuptargets.last_check(db, tid) for tid, t in targets.items() if t["type"] != "pve"}
    # Externe Ziele: was dort je VM liegt (meldet der Node nach jedem Lauf) – bei Restic/Borg wird die Datei in der
    # Zwischenablage nach dem Upload gelöscht, Proxmox kennt die Sicherung dann nicht mehr
    stored: dict[tuple, int] = {}               # (Ziel, VMID) -> neuester Stand am Ziel
    sizes: dict[tuple, int] = {}
    for tid, t in targets.items():
        if t["type"] in backuptargets.REMOTE:
            for it in (backuptargets.inventory(db, tid) or {}).get("items") or []:
                if it.get("vmid") is not None and it.get("ts"):
                    k = (tid, int(it["vmid"]))
                    if int(it["ts"]) > stored.get(k, 0):
                        stored[k], sizes[k] = int(it["ts"]), it.get("size")
    once: dict[tuple, list] = {}                # „Jetzt sichern“ (einmalig) an ein Ziel
    for o in db.query("SELECT cluster_id, vmid, target1_id, target2_id, MAX(finished_at) AS ts FROM vm_backup_now "
                      "WHERE state = 'ok' GROUP BY cluster_id, vmid, target1_id, target2_id"):
        once.setdefault((o["cluster_id"], o["vmid"]), []).append(o)
    rows = db.query("SELECT v.cluster_id, v.vmid, v.name, v.node, v.status, v.tags, v.backups_json, v.details_at, "
                    "v.host_id, v.kind, c.name AS cluster FROM proxmox_vms v JOIN proxmox_clusters c "
                    "ON c.id = v.cluster_id WHERE v.template = 0 ORDER BY c.name, v.vmid")
    out = []
    for vm in rows:
        key = (vm["cluster_id"], vm["vmid"])
        backups = sorted(json.loads(vm["backups_json"] or "[]"), key=lambda b: b.get("time") or 0)
        final = [b for b in backups if b.get("storage") not in staging]
        last = final[-1] if final else None
        # neuer als alles am Ziel: Upload läuft noch oder ist gescheitert
        waiting = max((b for b in backups if b.get("storage") in staging), key=lambda b: b.get("time") or 0, default=None)
        storages = sorted({b.get("storage") for b in backups if b.get("storage")})
        my_plans = covered.get(key, [])
        # Kopien außer Haus: jedes externe Ziel (Ziel 1 oder zweiter Ort) eines Plans bzw. von „Jetzt sichern“
        found: dict[int, dict] = {}

        def external(t, plan_name, ts, second=False):
            # zweiter Ort zählt immer (wie bisher); Ziel 1 und „Jetzt sichern“ nur, wenn extern
            if not t or (t["type"] not in backuptargets.REMOTE and not second):
                return
            ts = max(ts or 0, stored.get((t["id"], vm["vmid"]), 0)) or None
            cur = found.get(t["id"])
            if cur:
                cur["last"] = max(cur["last"] or 0, ts or 0) or None
                return
            chk = checks.get(t["id"])
            found[t["id"]] = {"id": t["id"], "plan": plan_name, "target": t["name"], "type": t["type"], "last": ts,
                              "encrypted": t["type"] != "pve" and backuptargets.encrypted(t),
                              "check": {"ts": chk["ts"], "ok": bool(chk["ok"]), "message": chk["message"]}
                              if chk else None}
        for p in my_plans:
            ts = runs.get((p["id"], f"{vm['cluster']}/{vm['vmid']}"))
            external(targets.get(p.get("target1_id")), p["name"], ts)
            external(targets.get(p.get("target2_id")), p["name"], ts, second=True)
        for o in once.get(key, []):
            for tid in (o["target1_id"], o["target2_id"]):
                external(targets.get(tid), "Jetzt sichern", o["ts"])
        for (tid, vmid), ts in stored.items():          # auch ohne Plan (z. B. Proxmox-eigener Job über den Hook)
            if vmid == vm["vmid"]:
                external(targets.get(tid), "", ts)
        offsite = list(found.values())
        newest_ext = max(offsite, key=lambda o: o["last"] or 0, default=None)
        pbs_state = pbs.vm_backup_state(db, vm["vmid"])
        newest_pbs = max(pbs_state, key=lambda p: p["last"] or 0, default=None)
        if newest_pbs and newest_pbs["last"] and newest_pbs["last"] > ((last or {}).get("time") or 0):
            last = {"time": newest_pbs["last"], "storage": f"{newest_pbs['server']} / {newest_pbs['store']}"}
        if newest_ext and newest_ext["last"] and newest_ext["last"] > ((last or {}).get("time") or 0):
            last = {"time": newest_ext["last"], "storage": newest_ext["target"],
                    "size": sizes.get((newest_ext["id"], vm["vmid"]))}
        if waiting and (waiting.get("time") or 0) <= ((last or {}).get("time") or 0) + 6 * 3600:
            waiting = None
        test = tests.get(key)
        row = {"cluster_id": vm["cluster_id"], "cluster": vm["cluster"], "vmid": vm["vmid"], "kind": vm["kind"],
               "name": vm["name"] or f"VM {vm['vmid']}", "node": vm["node"], "status": vm["status"],
               "host_id": vm["host_id"], "plans": [p["name"] for p in my_plans],
               "last": (last or {}).get("time"), "last_storage": (last or {}).get("storage") or "",
               "last_size": (last or {}).get("size"), "storages": [x for x in storages if x not in staging],
               "staging": [x for x in storages if x in staging], "count": len(final),
               "waiting": {"time": waiting["time"], "storage": waiting["storage"]} if waiting else None,
               "offsite": offsite, "pbs": pbs_state,
               "test": {"ts": test["ts"], "ok": bool(test["ok"]), "message": test["message"]} if test else None,
               "test_planned": bool(tested_by.get(key))}
        if _tags(vm) & set(vmbackup.SKIP_TAGS) or any(fnmatch.fnmatch(vm["name"] or "", p) for p in ignore):
            row.update(state="exempt", checks=[], gaps=["bewusst ausgenommen (Tag no-backup oder Ausnahme-Muster)"])
        elif not vm["details_at"]:
            row.update(state="unknown", checks=[], gaps=["Backups noch nicht gelesen – nächster Abgleich"])
        else:
            row.update(_rate(row, at, warn, crit))
        out.append(row)
    order = {"crit": 0, "warn": 1, "unknown": 2, "ok": 3, "exempt": 4}
    out.sort(key=lambda r: (order[r["state"]], r["cluster"], r["vmid"]))
    counts = {k: sum(1 for r in out if r["state"] == k) for k in order}
    counts["all"] = len(out)
    rated = [r for r in out if r["state"] in ("ok", "warn", "crit")]
    counts["offsite"] = sum(1 for r in rated if _check(r, "offsite") == "ok")
    counts["verified"] = sum(1 for r in rated if _check(r, "verified") == "ok")
    counts["restored"] = sum(1 for r in rated if _check(r, "restored") == "ok")
    counts["rated"] = len(rated)
    return {"vms": out, "counts": counts, "warn_days": warn, "crit_days": crit, "checked_at": int(at)}


def _check(row: dict, key: str) -> str:
    return next((c["state"] for c in row.get("checks") or [] if c["key"] == key), "")


def _rate(row: dict, at: float, warn: float, crit: float) -> dict:
    checks = []

    def add(key, state, detail):
        checks.append({"key": key, "label": LABELS[key], "state": state, "detail": detail})
    age = _days(row["last"], at)
    if row["plans"]:
        add("plan", "ok", ", ".join(row["plans"]))
    elif age is not None and age <= warn:
        add("plan", "warn", "in keinem Plan von syschecker – nur Proxmox-eigene Sicherungen")
    else:
        add("plan", "crit", "in keinem Sicherungsplan")
    if age is None:
        add("fresh", "crit", "noch nie gesichert" + (" – die Sicherung liegt nur in der Zwischenablage "
            f"{row['waiting']['storage']}, am Ziel ist nichts angekommen" if row["waiting"] else ""))
    elif age <= warn and row["waiting"]:
        add("fresh", "warn", f"die Sicherung von vor {_ago(_days(row['waiting']['time'], at))} ist nicht am Ziel angekommen "
            f"(liegt nur in der Zwischenablage {row['waiting']['storage']}); letzte gültige vor {_ago(age)}")
    elif age <= warn:
        add("fresh", "ok", f"vor {_ago(age)}")
    else:
        add("fresh", "crit" if age >= crit else "warn", f"letzte Sicherung vor {_ago(age)}")
    good_offsite = [o for o in row["offsite"] if o["last"] and _days(o["last"], at) <= warn + OFFSITE_SLACK]
    # gezählt: eigene Backup-Storages (PBS, NAS …) und das externe Ziel – die Zwischenablage vor dem Upload nicht,
    # sie ist nur eine Durchgangsstation auf dem Node
    places = len(set(row["storages"])) + (1 if good_offsite else 0)
    names = ", ".join(dict.fromkeys(row["storages"] + [o["target"] for o in good_offsite]))
    add("places", "ok" if places >= 2 else "warn", "keine aktuelle Sicherung" if not places else
        f"bisher nur an einem ({names})" if places == 1 else names)
    bad_check = next((o for o in row["offsite"] if o["check"] and not o["check"]["ok"]), None)
    if bad_check:
        add("offsite", "crit", f"{bad_check['target']}: Prüfung am Ziel fehlgeschlagen – {bad_check['check']['message'][:120]}")
    elif good_offsite:
        o = good_offsite[0]
        add("offsite", "ok", f"{o['target']} vor {_ago(_days(o['last'], at))}" + (" · verschlüsselt" if o["encrypted"] else "")
            + (f" · am Ziel geprüft vor {_ago(_days(o['check']['ts'], at))}" if o["check"] else ""))
    elif row["offsite"]:
        o = row["offsite"][0]
        add("offsite", "warn", f"{o['target']}: " + (f"letzter erfolgreicher Lauf vor {_ago(_days(o['last'], at))}"
                                                      if o["last"] else "noch kein erfolgreicher Lauf"))
    else:
        add("offsite", "warn", "keine Kopie außer Haus (kein externes Ziel im Plan)")
    if row["pbs"]:
        newest = max(row["pbs"], key=lambda p: p["last"] or 0)
        state = {"ok": "ok", "failed": "crit"}.get(newest["last_state"], "")
        add("verified", state, f"{newest['server']} / {newest['store']}: " +
            {"ok": "geprüft", "failed": "Prüfung fehlgeschlagen"}.get(newest["last_state"], "noch nicht geprüft"))
    else:
        add("verified", "", "nicht auf einem angebundenen Backup Server")
    t = row["test"]
    if t and not t["ok"]:
        add("restored", "crit", f"Test vor {_ago(_days(t['ts'], at))} fehlgeschlagen: {t['message'][:120]}")
    elif t and _days(t["ts"], at) <= TEST_DAYS:
        add("restored", "ok", f"vor {_ago(_days(t['ts'], at))} erfolgreich")
    else:
        add("restored", "", f"letzter Test vor {_ago(_days(t['ts'], at))}" if t else
            ("geplant, noch nicht getestet" if row["test_planned"] else "nie getestet"))
    states = [c["state"] for c in checks]
    state = "crit" if "crit" in states else "warn" if "warn" in states else "ok"
    return {"state": state, "checks": checks,
            "gaps": [f"{c['label']}: {c['detail']}" for c in checks if c["state"] in ("warn", "crit")]}


def _ago(days: float | None) -> str:
    if days is None:
        return "–"
    if days < 1:
        h = max(1, int(days * 24))
        return f"{h} Std." if h != 1 else "1 Std."
    d = int(days)          # abgerundet wie „vor … d“ auf den Seiten
    return f"{d} Tag" if d == 1 else f"{d} Tagen"
