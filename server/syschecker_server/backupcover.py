"""Sicherungs-Übersicht: Ist jede VM wirklich gesichert?

Führt zusammen, was syschecker schon weiß – Sicherungspläne, die Backups in Proxmox, den Prüf-Status auf dem
Proxmox Backup Server, die Läufe an den zweiten Ort und die Wiederherstellungstests – und bewertet jede VM nach der
3-2-1-Regel (3 Kopien: das Original und zwei Sicherungen, auf 2 verschiedenen Speichern, 1 davon außer Haus):

1. ``plan``     – in einem aktiven Sicherungsplan (sonst sichert sie niemand verlässlich)
2. ``fresh``    – letzte Sicherung nicht älter als die Grenzwerte unter Zustand → Grenzwerte (VM-Backups)
3. ``places``   – Sicherungen an mindestens zwei Orten (zwei Storages bzw. Storage und zweiter Ort)
4. ``offsite``  – Kopie außer Haus (zweiter Ort eines Plans) mit erfolgreichem Lauf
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
    rows = db.query("SELECT v.cluster_id, v.vmid, v.name, v.node, v.status, v.tags, v.backups_json, v.details_at, "
                    "v.host_id, v.kind, c.name AS cluster FROM proxmox_vms v JOIN proxmox_clusters c "
                    "ON c.id = v.cluster_id WHERE v.template = 0 ORDER BY c.name, v.vmid")
    out = []
    for vm in rows:
        key = (vm["cluster_id"], vm["vmid"])
        backups = sorted(json.loads(vm["backups_json"] or "[]"), key=lambda b: b.get("time") or 0)
        last = backups[-1] if backups else None
        storages = sorted({b.get("storage") for b in backups if b.get("storage")})
        my_plans = covered.get(key, [])
        offsite = []
        for p in my_plans:
            t2 = targets.get(p.get("target2_id"))
            if t2:
                ts = runs.get((p["id"], f"{vm['cluster']}/{vm['vmid']}"))
                chk = checks.get(t2["id"])
                offsite.append({"plan": p["name"], "target": t2["name"], "type": t2["type"], "last": ts,
                                "encrypted": t2["type"] != "pve" and backuptargets.encrypted(t2),
                                "check": {"ts": chk["ts"], "ok": bool(chk["ok"]), "message": chk["message"]}
                                if chk else None})
        pbs_state = pbs.vm_backup_state(db, vm["vmid"])
        newest_pbs = max(pbs_state, key=lambda p: p["last"] or 0, default=None)
        if newest_pbs and newest_pbs["last"] and newest_pbs["last"] > ((last or {}).get("time") or 0):
            last = {"time": newest_pbs["last"], "storage": f"{newest_pbs['server']} / {newest_pbs['store']}"}
        test = tests.get(key)
        row = {"cluster_id": vm["cluster_id"], "cluster": vm["cluster"], "vmid": vm["vmid"], "kind": vm["kind"],
               "name": vm["name"] or f"VM {vm['vmid']}", "node": vm["node"], "status": vm["status"],
               "host_id": vm["host_id"], "plans": [p["name"] for p in my_plans],
               "last": (last or {}).get("time"), "last_storage": (last or {}).get("storage") or "",
               "last_size": (last or {}).get("size"), "storages": storages, "count": len(backups),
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
        add("fresh", "crit", "noch nie gesichert")
    elif age <= warn:
        add("fresh", "ok", f"vor {_ago(age)}")
    else:
        add("fresh", "crit" if age >= crit else "warn", f"letzte Sicherung vor {_ago(age)}")
    good_offsite = [o for o in row["offsite"] if o["last"] and _days(o["last"], at) <= warn + OFFSITE_SLACK]
    places = len(set(row["storages"])) + (1 if good_offsite else 0)
    add("places", "ok" if places >= 2 else "warn",
        f"{places} Ort(e): " + ", ".join(row["storages"] + [o["target"] for o in good_offsite]) if places
        else "keine Sicherung vorhanden")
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
        add("offsite", "warn", "keine Kopie außer Haus (im Plan keinen zweiten Ort gewählt)")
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
        h = max(1, round(days * 24))
        return f"{h} Std." if h != 1 else "1 Std."
    d = round(days)
    return f"{d} Tag" if d == 1 else f"{d} Tagen"
