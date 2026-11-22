"""Alle Hintergrund-Aufgaben des Zeitplans einmal ausführen – fängt Fehler wie falsche Aufrufe nach Umbauten."""

import time


def test_every_scheduled_task_runs(app, monkeypatch):
    sched = app.state.scheduler
    from syschecker_server import vulns
    monkeypatch.setattr(vulns, "start_background", lambda *a, **k: True)   # kein Netz
    failures = []
    now = time.time()
    for task in list(sched.tasks):
        try:
            task(now)
        except Exception as e:  # noqa: BLE001
            failures.append(f"{getattr(task, '__qualname__', task)}: {type(e).__name__}: {e}")
    assert not failures, failures
