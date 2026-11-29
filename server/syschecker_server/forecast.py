"""Festplatten-Prognose: „/var ist in etwa 12 Tagen voll“.

Verfahren (robust gegen Ausreißer und Aufräum-Zyklen, ohne Zusatzpakete):
1. Belegung je Mount wird stündlich mitgeschrieben (``disk_samples``, 45 Tage).
2. Pro Tag zählt das **Tagesmaximum** – so stören Logrotation, nächtliches Aufräumen oder temporäre Dateien nicht.
3. Nach einem großen Einbruch (> 5 % der Kapazität an einem Tag, z. B. Daten gelöscht) zählt nur die Zeit danach –
   ebenso nach einem Sprung nach oben um mehr als 20 % an einem Tag oder einer geänderten Kapazität (anderes Volume
   unter demselben Namen, z. B. macOS: Daten-Volume statt System-Volume als „/“, Platte vergrößert). Ein echtes
   plötzliches Volllaufen meldet die Schwelle „Platte voll“, nicht die Prognose.
4. Trend per **Theil-Sen-Schätzer** (Median aller paarweisen Steigungen) – ein robustes Verfahren aus der Statistik,
   das einzelne Ausreißer ignoriert. Die Spanne (25./75. Perzentil der Steigungen) ergibt „zwischen … und … Tagen“.
5. Gerechnet wird erst ab 3 Tagen Daten; sinkt oder stagniert die Belegung, gibt es keine Prognose.
"""

from __future__ import annotations

import statistics
import time

from .db import Database, now

SAMPLE_EVERY = 3300           # ~ stündlich
KEEP_DAYS = 45
WINDOW_DAYS = 30
MIN_DAYS = 3
DROP = 0.05                   # Einbruch > 5 % der Kapazität = Neubeginn
JUMP = 0.20                   # Sprung nach oben > 20 % der Kapazität an einem Tag = Neubeginn (Umbau, anderes Volume)
CAP_CHANGE = 0.05             # Kapazität um > 5 % geändert = Neubeginn


def record(db: Database, host_id: str, disks: list[dict], at: float | None = None) -> None:
    ts = int(at or now())
    last = {r["mount"]: r["ts"] for r in db.query(
        "SELECT mount, MAX(ts) AS ts FROM disk_samples WHERE host_id = ? GROUP BY mount", (host_id,))}
    rows = []
    for d in disks:
        try:
            mount, used, free = str(d["mount"]), int(d.get("used") or 0), int(d.get("free") or 0)
        except (TypeError, KeyError, ValueError, AttributeError):
            continue
        if used + free > 0 and ts - (last.get(mount) or 0) >= SAMPLE_EVERY:
            rows.append((host_id, mount, ts, used, used + free))
    for r in rows:
        db.execute("INSERT OR REPLACE INTO disk_samples(host_id, mount, ts, used, capacity) VALUES(?, ?, ?, ?, ?)", r)


def daily_max(samples: list[tuple[int, int, int]]) -> list[tuple[float, int, int]]:
    """[(ts, used, capacity)] -> [(tag_seit_beginn, max_used, capacity)]"""
    days: dict[int, tuple[int, int]] = {}
    for ts, used, cap in samples:
        d = int(ts // 86400)
        if d not in days or used > days[d][0]:
            days[d] = (used, cap)
    if not days:
        return []
    first = min(days)
    return [(float(d - first), u, c) for d, (u, c) in sorted(days.items())]


def theil_sen(points: list[tuple[float, float]]) -> tuple[float, float, float, float]:
    """(Steigung, Achsenabschnitt, Steigung 25 %, Steigung 75 %)"""
    slopes = sorted((y2 - y1) / (x2 - x1) for i, (x1, y1) in enumerate(points) for x2, y2 in points[i + 1:]
                    if x2 != x1)
    if not slopes:
        return 0.0, points[0][1] if points else 0.0, 0.0, 0.0
    m = statistics.median(slopes)
    b = statistics.median(y - m * x for x, y in points)
    q = statistics.quantiles(slopes, n=4) if len(slopes) >= 4 else [slopes[0], m, slopes[-1]]
    return m, b, q[0], q[2]


def forecast(samples: list[tuple[int, int, int]]) -> dict | None:
    """Prognose aus Messwerten [(ts, used, capacity)] -> {days, low, high, per_day, since_days} oder None."""
    pts = daily_max(samples)
    if not pts:
        return None
    # nach einem großen Einbruch neu beginnen
    for i in range(len(pts) - 1, 0, -1):
        prev, cur = pts[i - 1], pts[i]
        if prev[1] - cur[1] > DROP * cur[2] or cur[1] - prev[1] > JUMP * cur[2] \
                or abs(cur[2] - prev[2]) > CAP_CHANGE * max(cur[2], prev[2], 1):
            pts = [(x - pts[i][0], u, c) for x, u, c in pts[i:]]
            break
    if len(pts) < MIN_DAYS or pts[-1][0] - pts[0][0] < MIN_DAYS - 1:
        return None
    slope, intercept, low_slope, high_slope = theil_sen([(x, float(u)) for x, u, _ in pts])
    cap = pts[-1][2]
    current = max(pts[-1][1], intercept + slope * pts[-1][0])
    if slope <= cap * 0.0005:                  # < 0,05 % pro Tag: praktisch stabil
        return {"days": None, "per_day": slope, "since_days": int(pts[-1][0] - pts[0][0]) + 1}
    days = (cap - current) / slope

    def bound(s: float) -> float | None:
        return (cap - current) / s if s > 0 else None
    return {"days": max(0.0, days), "low": bound(high_slope), "high": bound(low_slope), "per_day": slope,
            "since_days": int(pts[-1][0] - pts[0][0]) + 1}


def for_host(db: Database, host_id: str, at: float | None = None) -> dict[str, dict]:
    since = int((at or time.time()) - WINDOW_DAYS * 86400)
    by_mount: dict[str, list] = {}
    for r in db.query("SELECT mount, ts, used, capacity FROM disk_samples WHERE host_id = ? AND ts >= ? ORDER BY ts",
                      (host_id, since)):
        by_mount.setdefault(r["mount"], []).append((r["ts"], r["used"], r["capacity"]))
    out = {}
    recent = int((at or time.time()) - 2 * 86400)
    for mount, samples in by_mount.items():
        if samples[-1][0] < recent:                # nicht mehr gemeldet (Volume weg oder ausgeblendet): keine Prognose
            continue
        f = forecast(samples)
        if f:
            f["series"] = [u / c * 100 for _, u, c in daily_max(samples)][-WINDOW_DAYS:]
            out[mount] = f
    return out


def prune(db: Database, at: float | None = None) -> int:
    return db.execute("DELETE FROM disk_samples WHERE ts < ?", (int((at or time.time()) - KEEP_DAYS * 86400),)).rowcount
