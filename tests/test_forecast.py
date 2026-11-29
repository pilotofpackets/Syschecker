"""Festplatten-Prognose (Theil-Sen auf Tagesmaxima)."""

import time

from conftest import enroll, make_report
from fastapi.testclient import TestClient

from syschecker_server import forecast, health

GiB = 1 << 30
DAY = 86400
T0 = 1_780_000_000 // DAY * DAY


def series(per_day, days, start=10, cap=100, noise=None, per_hour=False):
    out = []
    for d in range(days):
        hours = range(0, 24, 6) if per_hour else (12,)
        for h in hours:
            used = start + per_day * d + (noise(d, h) if noise else 0)
            out.append((T0 + d * DAY + h * 3600, int(used * GiB), cap * GiB))
    return out


def test_linear_growth():
    f = forecast.forecast(series(2, 10))                     # 10 % -> 28 %, +2 GiB/Tag
    assert abs(f["days"] - 36) < 0.5 and f["since_days"] == 10
    assert f["low"] <= f["days"] <= f["high"]


def test_sawtooth_uses_daily_max_and_ignores_outlier():
    # tagsüber +3 GiB temporär, nachts wieder weg; ein Tag mit einem einzelnen Ausreißer
    noise = lambda d, h: (3 if h == 12 else 0) + (40 if d == 4 and h == 18 else 0)  # noqa: E731
    f = forecast.forecast(series(1, 14, per_hour=True, noise=noise))
    assert 70 < f["days"] < 80                               # 13+3+1*13 = 29 % -> ~71..74 Tage


def test_cleanup_restarts_trend():
    before = series(5, 6)                                    # starkes Wachstum, dann Daten gelöscht
    after = [(ts + 6 * DAY, int(GiB * (20 + 0.01 * i)), 100 * GiB) for i, (ts, _, _) in enumerate(series(0, 5))]
    f = forecast.forecast(before + after)
    assert f["days"] is None and f["since_days"] == 5        # nur noch die Zeit nach dem Aufräumen zählt


def test_jump_or_other_volume_restarts_trend():
    # macOS: erst das kleine System-Volume als „/“, dann das Daten-Volume (gleicher Name, viel mehr belegt)
    before = series(0.1, 6, start=10, cap=495)
    after = [(ts + 6 * DAY, int(GiB * (460 + 0.01 * i)), 495 * GiB) for i, (ts, _, _) in enumerate(series(0, 5))]
    f = forecast.forecast(before + after)
    assert f["days"] is None and f["since_days"] == 5        # kein „in 0 Tagen voll“ durch den Sprung
    # Kapazität geändert (Platte vergrößert): auch Neubeginn
    grown = [(ts + 6 * DAY, int(GiB * (30 + 0.5 * i)), 200 * GiB) for i, (ts, _, _) in enumerate(series(0, 2))]
    assert forecast.forecast(series(2, 6) + grown) is None   # danach erst 2 Tage: noch keine Prognose


def test_too_little_data_and_shrinking():
    assert forecast.forecast(series(5, 2)) is None
    assert forecast.forecast([]) is None
    assert forecast.forecast(series(-1, 10, start=50))["days"] is None


def test_record_samples_hourly_and_prunes(app, client):
    db = app.state.db
    hid = enroll(client, "h1")["host_id"]
    disks = [{"mount": "/", "used": GiB, "free": GiB}, "kaputt", {"mount": "/x", "used": 0, "free": 0},
             {"mount": "/y", "used": "abc", "free": 1}]
    forecast.record(db, hid, disks, at=T0)
    forecast.record(db, hid, disks, at=T0 + 600)              # zu früh
    forecast.record(db, hid, disks, at=T0 + 3600)
    assert [r["ts"] for r in db.query("SELECT ts FROM disk_samples ORDER BY ts")] == [T0, T0 + 3600]
    assert forecast.prune(db, at=T0 + 3600 + forecast.KEEP_DAYS * DAY - 1) == 1


def test_health_issue_and_page(app, client, web):
    db = app.state.db
    creds = enroll(client, "fs01")
    hid = creds["host_id"]
    now = time.time()
    for d in range(10):                                       # 80 % -> 98 %: noch ~1 Tag
        forecast.record(db, hid, [{"mount": "/var", "used": int((80 + 2 * d) * GiB), "free": int((20 - 2 * d) * GiB)}],
                        at=now - (9 - d) * DAY)
    issues = health.host_level_issues(db, hid, health.config(db), now)
    issue = next(i for i in issues if i["key"] == "forecast:/var")
    assert issue["severity"] == "critical" and "in etwa 1 Tag(en) voll" in issue["message"]
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    rep = make_report("fs01")
    rep["disks"] = [{"device": "/dev/sda1", "mount": "/var", "fstype": "ext4", "total": 100 * GiB,
                     "used": 98 * GiB, "free": 2 * GiB}]
    a.post("/api/v1/agent/report", json=rep)
    assert db.one("SELECT severity FROM host_health WHERE host_id = ? AND key = 'forecast:/var'", (hid,))
    page = web.get(f"/hosts/{hid}?tab=health").text
    assert "voll in ~" in page and "<svg" in page
    # abschalten
    cfg = health.config(db)
    cfg["forecast_warn"] = 0
    assert not [i for i in health.host_level_issues(db, hid, cfg, now) if i["key"].startswith("forecast")]
