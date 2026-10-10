"""Zeitumstellung: Zeitpläne und Backups dürfen in der übersprungenen Stunde nicht mehrfach laufen."""

from datetime import datetime
from zoneinfo import ZoneInfo

from syschecker_server import backup, scheduling


class FakeDb:
    def __init__(self):
        self.settings = {"timezone": "Europe/Berlin", "backup_time": "02:30"}

    def get_setting(self, key):
        return self.settings.get(key)

    def set_setting(self, key, value):
        self.settings[key] = value


def _ticks(day: str):
    tz = ZoneInfo("Europe/Berlin")
    start = datetime.fromisoformat(f"{day}T00:00").replace(tzinfo=tz).timestamp()
    return [start + i * 30 for i in range(int(6 * 3600 / 30))]


def test_schedule_runs_once_on_spring_and_autumn_change():
    db = FakeDb()
    for day in ("2026-03-29", "2026-10-25", "2026-06-01"):
        sched = {"enabled": 1, "days": "0,1,2,3,4,5,6", "time": "02:30", "last_run": 0, "created_at": 0}
        runs = 0
        for now in _ticks(day):
            if scheduling.due(sched, db, now):
                runs += 1
                sched["last_run"] = int(now)
        assert runs == 1, (day, runs)


def test_backup_runs_once_on_spring_change():
    db = FakeDb()
    runs = 0
    for now in _ticks("2026-03-29"):
        if backup.due(db, now):
            runs += 1
            db.set_setting("backup_last", str(int(now)))
    assert runs == 1
