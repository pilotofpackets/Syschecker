"""Verläufe: CPU, Arbeitsspeicher, Platte und Antwortzeit je Host bzw. fremder VM als Zeitreihe.

Gesammelt wird alle 5 Minuten aus dem, was ohnehin da ist – keine zusätzliche Last auf den Maschinen:

* **Hosts mit Agent:** CPU-Auslastung (Linux-Agent ab 0.11.20 misst sie zwischen zwei Berichten aus ``/proc/stat``,
  der Windows-Agent meldet sie direkt), Systemlast je Kern, belegter Arbeitsspeicher, am vollsten belegtes Laufwerk.
  Ein Wert wird nur übernommen, wenn seit der letzten Messung ein neuer Bericht kam – ein abgeschalteter Host bekommt
  eine Lücke, keine erfundene Linie.
* **Fremde VMs** (ohne Agent, nur Proxmox): CPU und Arbeitsspeicher aus dem Proxmox-Inventar, bei Containern (LXC)
  auch die Platte. Keine Anmeldung an der Maschine.
* **Antwortzeit** aus dem Ping von syschecker; „keine Antwort“ zählt in die Erreichbarkeit.

* **Minutenwerte vom Agent** (Linux ab 0.11.26, Windows ab 0.14.0-win, macOS ab 0.2.2-mac): der Agent misst alle
  10 s (Windows/macOS 30 s), fasst je Minute Mittel und Spitze zusammen (CPU, Arbeitsspeicher, Last) und liefert sie
  mit dem Bericht – auch nachträglich, wenn der Server eine Weile nicht erreichbar war (bis 24 h). Kurze Spitzen,
  die im 5-Minuten-Mittel verschwinden, bleiben so sichtbar (``cpu_max``/``mem_max``).

Rohwerte bleiben 14 Tage (Minutenwerte 2 Tage), stündliche Mittel- und Spitzenwerte 400 Tage (``cleanup``). Abgefragt
wird je Zeitraum in festen Abschnitten (6 Stunden → 1 min, 1 Tag → 5 min … 1 Jahr → 1 Tag), höchstens rund 370 Punkte
je Kurve.
"""

from __future__ import annotations

import json
import logging

from .db import Database, now

log = logging.getLogger("syschecker.trends")

SAMPLE_EVERY = 300
RAW_DAYS = 14
FINE_DAYS = 2               # Minutenwerte vom Agent
FINE_BACKFILL = 26 * 3600   # so alt dürfen nachgelieferte Minutenwerte sein
HOURLY_DAYS = 400
PING_FRESH = 180            # Ping-Ergebnis zählt, wenn es höchstens 3 min alt ist
PVE_FRESH = 900             # Proxmox-Inventar höchstens 15 min alt
RANGES = {                  # Zeitraum: (Spanne, Abschnitt)
    "6h": (6 * 3600, 60),
    "1d": (86400, 300),
    "7d": (7 * 86400, 1800),
    "30d": (30 * 86400, 7200),
    "90d": (90 * 86400, 21600),
    "1y": (365 * 86400, 86400),
}
METRICS = ("cpu", "load", "mem", "disk", "ping")


def vm_subject(cluster_id: int, vmid: int) -> str:
    return f"vm:{int(cluster_id)}:{int(vmid)}"


def vm_series_subject(vm: dict) -> str:
    """Eine VM mit Agent hat ihre Werte beim Host; eine fremde VM unter ``vm:…``."""
    return vm["host_id"] if vm.get("host_id") else vm_subject(vm["cluster_id"], vm["vmid"])


def _pct(part, whole) -> float | None:
    try:
        part, whole = float(part), float(whole)
    except (TypeError, ValueError):
        return None
    if whole <= 0 or part < 0:
        return None
    return round(min(100.0, 100.0 * part / whole), 1)


def host_values(facts: dict, os_id: str = "") -> dict:
    """Messwerte aus dem letzten Bericht eines Hosts."""
    res = facts.get("resources") if isinstance(facts.get("resources"), dict) else {}
    cores = res.get("cores") or 0
    load = res.get("load") if isinstance(res.get("load"), list) else []
    out = {"cpu": None, "load": None, "mem": None, "disk": None}
    if isinstance(res.get("cpu_pct"), (int, float)):
        out["cpu"] = round(max(0.0, min(100.0, float(res["cpu_pct"]))), 1)
    elif os_id == "windows" and load and cores:
        out["cpu"] = _pct(load[0], cores)           # Windows: Last = LoadPercentage × Kerne / 100
    if load and cores and os_id != "windows":
        out["load"] = round(float(load[0]) / float(cores), 2)
    if res.get("mem_total_kb") and res.get("mem_available_kb") is not None:
        out["mem"] = _pct(res["mem_total_kb"] - res["mem_available_kb"], res["mem_total_kb"])
    disks = [_pct(d.get("used") or 0, (d.get("used") or 0) + (d.get("free") or 0))
             for d in facts.get("disks") or [] if isinstance(d, dict)]
    disks = [d for d in disks if d is not None]
    out["disk"] = max(disks) if disks else None
    return out


def vm_values(vm: dict) -> dict:
    """Messwerte einer fremden VM aus dem Proxmox-Inventar (cpu ist dort ein Anteil 0…1 aller vCPUs)."""
    cpu = vm.get("cpu")
    return {"cpu": round(max(0.0, min(100.0, float(cpu) * 100)), 1) if isinstance(cpu, (int, float)) else None,
            "load": None,
            "mem": _pct(vm.get("mem"), vm.get("maxmem")),
            "disk": _pct(vm.get("disk"), vm.get("maxdisk")) if vm.get("kind") == "lxc" and vm.get("disk") else None}


def _ping(row: dict, at: int) -> tuple[float | None, int | None]:
    checked = row.get("ping_checked_at") or 0
    if at - checked > PING_FRESH:
        return None, None
    if row.get("ping_ms") is None:
        return None, 0
    return round(float(row["ping_ms"]), 2), 1


def _num(v, hi: float) -> float | None:
    if isinstance(v, bool) or not isinstance(v, (int, float)) or v != v:
        return None
    return round(max(0.0, min(hi, float(v))), 2)


def ingest(db: Database, host_id: str, metrics, at: int | None = None) -> int:
    """Minutenwerte aus dem Bericht übernehmen: [{ts, cpu, cpu_max, mem, mem_max, load}] (ts = Minutenbeginn).
    Zu alte, zukünftige und unplausible Einträge fallen weg; höchstens 1500 je Bericht."""
    if not isinstance(metrics, list) or not metrics:
        return 0
    at = int(at or now())
    rows = []
    for m in metrics[-1500:]:
        if not isinstance(m, dict) or isinstance(m.get("ts"), bool) or not isinstance(m.get("ts"), (int, float)):
            continue
        ts = int(m["ts"]) // 60 * 60
        if ts < at - FINE_BACKFILL or ts > at + 120:
            continue
        cpu, mem = _num(m.get("cpu"), 100), _num(m.get("mem"), 100)
        cpu_max, mem_max = _num(m.get("cpu_max"), 100), _num(m.get("mem_max"), 100)
        load = _num(m.get("load"), 1000)
        if cpu is None and mem is None and load is None:
            continue
        rows.append((host_id, ts, cpu, max(cpu, cpu_max or 0) if cpu is not None else cpu_max, load, mem,
                     max(mem, mem_max or 0) if mem is not None else mem_max))
    if rows:
        with db.tx() as c:
            for r in rows:
                # Upsert: fällt eine Minute auf dieselbe Sekunde wie eine 5-Minuten-Messung (Ping), bleibt deren Rest
                c.execute("INSERT INTO metric_samples(subject, ts, cpu, cpu_max, load, mem, mem_max) "
                          "VALUES(?, ?, ?, ?, ?, ?, ?) ON CONFLICT(subject, ts) DO UPDATE SET cpu = excluded.cpu, "
                          "cpu_max = excluded.cpu_max, load = excluded.load, mem = excluded.mem, "
                          "mem_max = excluded.mem_max", r)
    return len(rows)


def sample(db: Database, at: int | None = None, seen: dict | None = None) -> int:
    """Eine Messung für alle Hosts und fremden VMs. ``seen`` merkt sich je Host den zuletzt übernommenen Bericht."""
    at = int(at or now())
    seen = seen if seen is not None else {}
    rows = []
    for h in db.query("SELECT id, os_id, last_report, facts_json, ping_ms, ping_checked_at FROM hosts"):
        vals = {"cpu": None, "load": None, "mem": None, "disk": None}
        report = int(h.get("last_report") or 0)
        if report and report > seen.get(h["id"], 0) and at - report <= 2 * 3600:
            try:
                vals = host_values(json.loads(h.get("facts_json") or "{}"), h.get("os_id") or "")
            except ValueError:
                pass
            seen[h["id"]] = report
        ping, up = _ping(h, at)
        if any(v is not None for v in vals.values()) or up is not None:
            rows.append((h["id"], at, vals["cpu"], vals["load"], vals["mem"], vals["disk"], ping, up))
    for vm in db.query("SELECT cluster_id, vmid, kind, status, cpu, mem, maxmem, disk, maxdisk, updated_at, ping_ms, "
                       "ping_checked_at FROM proxmox_vms WHERE template = 0 AND host_id IS NULL"):
        vals = vm_values(vm) if vm.get("status") == "running" and at - int(vm.get("updated_at") or 0) <= PVE_FRESH \
            else {"cpu": None, "load": None, "mem": None, "disk": None}
        ping, up = _ping(vm, at)
        if any(v is not None for v in vals.values()) or up is not None:
            rows.append((vm_subject(vm["cluster_id"], vm["vmid"]), at, vals["cpu"], None, vals["mem"], vals["disk"],
                         ping, up))
    with db.tx() as c:
        for r in rows:
            c.execute("INSERT INTO metric_samples(subject, ts, cpu, load, mem, disk, ping, up) "
                      "VALUES(?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(subject, ts) DO UPDATE SET "
                      "cpu = COALESCE(excluded.cpu, metric_samples.cpu), load = COALESCE(excluded.load, "
                      "metric_samples.load), mem = COALESCE(excluded.mem, metric_samples.mem), disk = excluded.disk, "
                      "ping = excluded.ping, up = excluded.up", r)
    return len(rows)


def rollup(db: Database, at: int | None = None) -> int:
    """Abgeschlossene Stunden verdichten (Mittel und Spitze). Läuft stündlich; holt Verpasstes nach."""
    at = int(at or now())
    upto = at // 3600 * 3600                                    # Beginn der laufenden Stunde
    done = int(db.get_setting("trends_rollup_until") or 0)
    start = max(done, upto - RAW_DAYS * 86400)
    if start >= upto:
        return 0
    cur = db.execute(
        "INSERT OR REPLACE INTO metric_hourly(subject, hour, cpu, cpu_max, load, mem, mem_max, disk, ping, ping_max, "
        "up, n) SELECT subject, (ts / 3600) * 3600, AVG(cpu), MAX(COALESCE(cpu_max, cpu)), AVG(load), AVG(mem), "
        "MAX(COALESCE(mem_max, mem)), MAX(disk), "
        "AVG(ping), MAX(ping), AVG(up), COUNT(*) FROM metric_samples WHERE ts >= ? AND ts < ? "
        "GROUP BY subject, (ts / 3600)", (start, upto))
    db.set_setting("trends_rollup_until", str(upto))
    return cur.rowcount


def prune(db: Database, at: int | None = None) -> int:
    at = int(at or now())
    n = db.execute("DELETE FROM metric_samples WHERE ts < ?", (at - RAW_DAYS * 86400,)).rowcount
    # Minutenwerte nur 2 Tage – danach tragen die 5-Minuten-Werte und die Stundenwerte (mit Spitzen) den Verlauf
    n += db.execute("DELETE FROM metric_samples WHERE ts < ? AND (cpu_max IS NOT NULL OR mem_max IS NOT NULL)",
                    (at - FINE_DAYS * 86400,)).rowcount
    n += db.execute("DELETE FROM metric_hourly WHERE hour < ?", (at - HOURLY_DAYS * 86400,)).rowcount
    # gelöschte Hosts und VMs
    for table in ("metric_samples", "metric_hourly"):
        n += db.execute(f"DELETE FROM {table} WHERE subject NOT LIKE 'vm:%' AND subject NOT IN (SELECT id FROM hosts)"
                        ).rowcount
        n += db.execute(f"DELETE FROM {table} WHERE subject LIKE 'vm:%' AND subject NOT IN "
                        "(SELECT 'vm:' || cluster_id || ':' || vmid FROM proxmox_vms)").rowcount
    return n


def _r(v, digits=1):
    return None if v is None else round(float(v), digits)


def series(db: Database, subject: str, range_: str = "1d", at: int | None = None) -> dict:
    """Verlauf eines Hosts bzw. einer VM für einen Zeitraum – für Oberfläche, API und App."""
    if range_ not in RANGES:
        raise ValueError(f"Zeitraum {range_!r} unbekannt – möglich: {', '.join(RANGES)}")
    at = int(at or now())
    span, bucket = RANGES[range_]
    since = at - span
    if span <= RAW_DAYS * 86400 // 2:
        rows = db.query(
            "SELECT (ts / ?) * ? AS t, AVG(cpu) AS cpu, MAX(COALESCE(cpu_max, cpu)) AS cpu_max, AVG(load) AS load, "
            "AVG(mem) AS mem, MAX(COALESCE(mem_max, mem)) AS mem_max, MAX(disk) AS disk, AVG(ping) AS ping, MAX(ping) AS ping_max, AVG(up) AS up, "
            "COUNT(*) AS n FROM metric_samples WHERE subject = ? AND ts >= ? GROUP BY t ORDER BY t",
            (bucket, bucket, subject, since))
    else:
        rows = db.query(
            "SELECT (hour / ?) * ? AS t, AVG(cpu) AS cpu, MAX(cpu_max) AS cpu_max, AVG(load) AS load, AVG(mem) AS mem, "
            "MAX(mem_max) AS mem_max, MAX(disk) AS disk, AVG(ping) AS ping, MAX(ping_max) AS ping_max, AVG(up) AS up, "
            "SUM(n) AS n FROM metric_hourly WHERE subject = ? AND hour >= ? GROUP BY t ORDER BY t",
            (bucket, bucket, subject, since))
    points = [{"ts": int(r["t"]), "cpu": _r(r["cpu"]), "cpu_max": _r(r["cpu_max"]), "load": _r(r["load"], 2),
               "mem": _r(r["mem"]), "mem_max": _r(r["mem_max"]), "disk": _r(r["disk"]), "ping": _r(r["ping"], 2),
               "ping_max": _r(r["ping_max"], 2), "up": _r(None if r["up"] is None else 100 * r["up"])}
              for r in rows]
    summary = {}
    for k in METRICS:
        vals = [p[k] for p in points if p[k] is not None]
        if vals:
            peak = [p.get(k + "_max") or p[k] for p in points if p[k] is not None]
            summary[k] = {"avg": _r(sum(vals) / len(vals), 2 if k in ("load", "ping") else 1),
                          "max": _r(max(peak), 2 if k in ("load", "ping") else 1), "last": vals[-1]}
    ups = [(p["up"], 1) for p in points if p["up"] is not None]
    if ups:
        summary["availability"] = _r(sum(u for u, _ in ups) / len(ups), 2)
    return {"subject": subject, "range": range_, "from": since, "to": at, "bucket": bucket,
            "ranges": list(RANGES), "points": points, "summary": summary,
            "has": {k: k in summary for k in METRICS}}


def scheduled_task(db: Database):
    """Für den Scheduler: alle 5 min messen, stündlich verdichten."""
    state = {"last": 0, "rolled": 0, "seen": {}}

    def tick(now_ts: float) -> None:
        if now_ts - state["last"] < SAMPLE_EVERY:
            return
        state["last"] = now_ts
        try:
            sample(db, int(now_ts), state["seen"])
        except Exception:  # noqa: BLE001
            log.exception("Verläufe: Messung fehlgeschlagen")
        if now_ts - state["rolled"] >= 3600:
            state["rolled"] = now_ts
            try:
                rollup(db, int(now_ts))
            except Exception:  # noqa: BLE001
                log.exception("Verläufe: Verdichten fehlgeschlagen")
    return tick
