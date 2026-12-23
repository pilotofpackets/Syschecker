"""Platz am Sicherungsziel: belegt, gesamt und frei, Verlauf, Prognose „voll in ~N Tagen“, Warnung, Bedarf je VM.

Der Upload-Hook auf dem Proxmox-Node meldet am Ende jedes Laufs (``job-end``) eine Zeile
``syschecker-space: used=<Bytes> total=<Bytes> free=<Bytes>`` (``-`` = unbekannt):

- **used** – was die Sicherungen am Ziel belegen: Borg ``unique_csize`` (dedupliziert, komprimiert), Restic
  ``stats --mode raw-data``, sonst ``rclone size`` des Ziel-Ordners.
- **total/free** – nur wenn das Ziel es verrät (``rclone about``: SFTP, viele Cloud-Speicher; S3 nicht).
- **src** – Herkunft von total/free: ``df`` (Hetzner Storage Box, ``df`` über SSH), ``about`` (rclone about).

Hetzner Storage Box: Größe und frei gelten nur aus der Hetzner-API (storagebox.py, mit Snapshots) oder aus ``df`` über
SSH. Die SFTP-Abfrage (``rclone about`` bzw. ältere Stände ohne Herkunft) kennt die gebuchte Größe nicht – solche
Werte werden für Storage Boxen nicht angezeigt (lieber keine Zahl als eine falsche).

syschecker speichert je Ziel und Tag den letzten Stand (400 Tage), rechnet mit derselben robusten Prognose wie bei
Festplatten (forecast.py) und warnt mit den Grenzwerten der Proxmox-Überwachung (Belegung in %, Tage bis voll).
"""

from __future__ import annotations

from . import forecast
from .db import Database, now

MARK = "syschecker-space:"
KEEP_DAYS = 400


def parse(log_lines: list[str]) -> dict | None:
    """Letzte ``syschecker-space``-Zeile -> {used, total, free} (None = unbekannt) oder None."""
    found = None
    for line in log_lines:
        if MARK in line:
            found = line.split(MARK, 1)[1]
    if found is None:
        return None
    vals = {}
    for part in found.split():
        k, _, v = part.partition("=")
        if k in ("used", "total", "free"):
            vals[k] = int(v) if v.isdigit() else None
        elif k == "src" and v in ("df", "about"):
            vals["source"] = v
    out = {k: vals.get(k) for k in ("used", "total", "free")}
    if out["total"] is not None and out["free"] is not None and out["free"] > out["total"]:
        out["total"] = out["free"] = None                  # unplausibel
    if not any(v is not None for v in out.values()):
        return None
    out["source"] = vals.get("source", "") if out["total"] is not None else ""
    return out


def _target(db: Database, tid: int) -> dict | None:
    from . import backuptargets
    return backuptargets.get(db, tid)


def _trusted(t: dict | None, source: str) -> bool:
    """Darf ein gespeichertes total/free dieser Herkunft angezeigt werden?"""
    from . import storagebox
    if t and storagebox.is_box(t):
        return source in ("api", "df")
    return True


def _clean(t: dict | None, rows: list[dict]) -> list[dict]:
    for r in rows:
        if r.get("total") is not None and not _trusted(t, r.get("source") or ""):
            r["total"] = r["free"] = None
    return rows


def _limits(db: Database) -> dict:
    from . import pvemon
    c = pvemon.config(db)
    return {"warn": float(c.get("storage_warn") or 85), "crit": float(c.get("storage_crit") or 95),
            "days": float(c.get("forecast_days") or 14)}


def history(db: Database, tid: int, days: int = 90) -> list[dict]:
    return _clean(_target(db, tid), db.query("SELECT ts, used, total, free, source FROM backup_target_space "
                                             "WHERE target_id = ? AND ts >= ? ORDER BY ts",
                                             (tid, now() - days * 86400)))


def state(db: Database, tid: int) -> dict | None:
    """Letzter Stand mit Prozent, Prognose und Bewertung (ok | warn | crit) – oder None (noch nichts gemeldet)."""
    rows = history(db, tid, 45)
    if not rows:
        last = db.one("SELECT ts, used, total, free, source FROM backup_target_space WHERE target_id = ? "
                      "ORDER BY ts DESC LIMIT 1", (tid,))
        if not last:
            return None
        rows = _clean(_target(db, tid), [last])
    cur = dict(rows[-1])
    t = _target(db, tid)
    from . import storagebox
    cur["box"] = storagebox.state(db, tid) if t and storagebox.is_box(t) and t["cfg"].get("hetzner_token") else None
    cur["is_box"] = bool(t and storagebox.is_box(t))
    if cur["box"] is not None:
        # Hetzner-API ist die genaue Quelle; ohne frischen Stand lieber keine Größe als eine veraltete
        if cur["box"]["fresh"]:
            cur["total"], cur["free"], cur["source"] = cur["box"]["total"], cur["box"]["free"], "api"
        elif cur["source"] == "api":                   # alter API-Stand – „df“ vom letzten Lauf bleibt gültig
            cur["total"] = cur["free"] = None
            cur["source"] = ""
    lim = _limits(db)
    cur["pct"] = round((cur["total"] - cur["free"]) / cur["total"] * 100, 1) \
        if cur["total"] and cur["free"] is not None else None
    # was am Ziel sonst noch Platz belegt (Snapshots der Storage Box, Dateien außerhalb des Repositorys …) –
    # erklärt, warum „belegt“ deutlich über dem liegt, was die Sicherungen brauchen
    cur["other"] = None
    if cur["source"] != "api" and cur["total"] and cur["free"] is not None and cur["used"] is not None:
        rest = cur["total"] - cur["free"] - cur["used"]
        if rest > max(1 << 30, cur["total"] * 0.02):
            cur["other"] = rest
    fc = forecast.forecast([(r["ts"], r["total"] - r["free"], r["total"]) for r in rows
                            if r["total"] and r["free"] is not None])
    cur["forecast_days"] = round(fc["days"], 1) if fc and fc.get("days") is not None else None
    cur["level"], cur["reason"] = "ok", ""
    if cur["pct"] is not None and cur["pct"] >= lim["crit"]:
        cur["level"], cur["reason"] = "crit", f"zu {cur['pct']:.0f} % belegt"
    elif cur["pct"] is not None and cur["pct"] >= lim["warn"]:
        cur["level"], cur["reason"] = "warn", f"zu {cur['pct']:.0f} % belegt"
    elif cur["forecast_days"] is not None and cur["forecast_days"] <= lim["days"]:
        cur["level"], cur["reason"] = "warn", f"voraussichtlich voll in ~{cur['forecast_days']:.0f} Tagen"
    return cur


def record(db: Database, t: dict, values: dict, notifier=None, at: float | None = None) -> dict | None:
    """Stand speichern (je Ziel und Tag der letzte), alte Werte entfernen, bei Verschlechterung melden."""
    ts = int(at or now())
    values = dict(values)
    source = values.get("source") or ""
    if source != "api":
        from . import storagebox
        box = storagebox.state(db, t["id"]) if t["cfg"].get("hetzner_token") and storagebox.is_box(t) else None
        if box and box["fresh"]:                       # genaue Werte der Hetzner-API statt der vom Node
            values.update(total=box["total"], free=box["free"])
            source = "api"
        elif not _trusted(t, source):
            values.update(total=None, free=None)
            source = ""
    if values.get("used") is None:                     # Abfrage der API: belegt von den Sicherungen behalten
        prev = db.one("SELECT used FROM backup_target_space WHERE target_id = ? AND day = ?", (t["id"], ts // 86400))
        if prev:
            values["used"] = prev["used"]
    db.execute("INSERT INTO backup_target_space(target_id, day, ts, used, total, free, source) "
               "VALUES(?, ?, ?, ?, ?, ?, ?) "
               "ON CONFLICT(target_id, day) DO UPDATE SET ts = excluded.ts, used = excluded.used, "
               "total = excluded.total, free = excluded.free, source = excluded.source",
               (t["id"], ts // 86400, ts, values.get("used"), values.get("total"), values.get("free"), source))
    db.execute("DELETE FROM backup_target_space WHERE target_id = ? AND ts < ?", (t["id"], ts - KEEP_DAYS * 86400))
    st = state(db, t["id"])
    key = f"target_space_level:{t['id']}"
    prev = db.get_setting(key) or "ok"
    level = (st or {}).get("level") or "ok"
    order = {"ok": 0, "warn": 1, "crit": 2}
    if notifier and order.get(level, 0) > order.get(prev, 0):
        notifier.emit("target_space", f"Sicherungsziel „{t['name']}“ wird voll", st["reason"]
                      + (f" – frei {_h(st['free'])} von {_h(st['total'])}" if st.get("total") else ""))
    if level != prev:
        db.set_setting(key, level)
    return st


def per_vm(db: Database, tid: int) -> list[dict]:
    """Bedarf je VM aus der zuletzt gemeldeten Liste am Ziel: Stände, letzte Größe, Summe (ursprüngliche Größen)."""
    from . import backuptargets
    inv = backuptargets.inventory(db, tid) or {}
    out: dict = {}
    for i in inv.get("items") or []:
        if i.get("vmid") is None:
            continue
        v = out.setdefault(i["vmid"], {"vmid": i["vmid"], "count": 0, "last_size": None, "last_ts": 0, "sum": 0})
        v["count"] += 1
        size = i.get("size") if isinstance(i.get("size"), int) else None
        if size is not None:
            v["sum"] += size
        if (i.get("ts") or 0) >= v["last_ts"]:
            v["last_ts"], v["last_size"] = i.get("ts") or 0, size
    names = {r["vmid"]: r["name"] for r in db.query("SELECT vmid, name FROM proxmox_vms WHERE template = 0")}
    rows = [dict(v, name=names.get(v["vmid"]) or "", sum=v["sum"] or None) for v in out.values()]
    return sorted(rows, key=lambda v: -(v["sum"] or v["last_size"] or 0))


def delete(db: Database, tid: int) -> None:
    db.execute("DELETE FROM backup_target_space WHERE target_id = ?", (tid,))
    db.execute("DELETE FROM settings WHERE key = ?", (f"target_space_level:{tid}",))
    db.execute("DELETE FROM settings WHERE key = ?", (f"storagebox:{tid}",))
    db.execute("DELETE FROM settings WHERE key = ?", (f"staging:{tid}",))


def _h(b) -> str:
    if b is None:
        return "?"
    b, units = float(b), ["B", "KiB", "MiB", "GiB", "TiB", "PiB"]
    i = 0
    while b >= 1024 and i < len(units) - 1:
        b, i = b / 1024, i + 1
    return f"{b:.1f} {units[i]}".replace(".0 ", " ")
