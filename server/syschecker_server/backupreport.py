"""Monatlicher Sicherungsbericht (PDF, Ansicht, JSON) – Nachweis für Audits und die Geschäftsführung.

Enthält den Stand bei Erstellung aus der Sicherungs-Übersicht (jede VM nach der 3-2-1-Regel) und was im Monat
passiert ist: Sicherungsläufe der Pläne (erfolgreich/fehlgeschlagen), Prüfungen der Kopien außer Haus und
Wiederherstellungstests. Versand einmal im Monat über die Zeitplan-Aktion „backup_report“ (wie der Patch-Bericht).
"""

from __future__ import annotations

import json
import re
import time
from datetime import datetime

from . import backupcover, i18n
from .db import Database
from .export import month_bounds, previous_month

STATE_COLOR = {"ok": "ok", "warn": "warn", "crit": "crit", "exempt": "muted", "unknown": "muted"}


def report(db: Database, month: str, tz, at: float | None = None) -> dict:
    at = at or time.time()
    start, end, label = month_bounds(month, tz)
    cover = backupcover.overview(db, at)
    runs: dict[str, dict] = {}
    for r in db.query("SELECT vm, ok, COUNT(*) AS n FROM vm_policy_runs WHERE ts >= ? AND ts < ? GROUP BY vm, ok",
                      (start, end)):
        m = re.match(r"^(.*?/\d+)(?: |$)", r["vm"])
        if m:
            d = runs.setdefault(m.group(1), {"ok": 0, "failed": 0})
            d["ok" if r["ok"] else "failed"] += r["n"]
    tests = db.query("SELECT ok, COUNT(*) AS n FROM vm_restore_tests WHERE ts >= ? AND ts < ? GROUP BY ok", (start, end))
    checks = db.query("SELECT ok, COUNT(*) AS n FROM backup_target_checks WHERE ts >= ? AND ts < ? GROUP BY ok",
                      (start, end))
    failed_tests = db.query("SELECT name, vmid, ts, message FROM vm_restore_tests WHERE ts >= ? AND ts < ? AND ok = 0 "
                            "ORDER BY ts", (start, end))
    failed_checks = db.query("SELECT t.name, c.ts, c.message FROM backup_target_checks c JOIN vm_backup_targets t "
                             "ON t.id = c.target_id WHERE c.ts >= ? AND c.ts < ? AND c.ok = 0 ORDER BY c.ts",
                             (start, end))
    rows = []
    for v in cover["vms"]:
        r = runs.get(f"{v['cluster']}/{v['vmid']}", {"ok": 0, "failed": 0})
        ch = {c["key"]: c for c in v.get("checks") or []}
        rows.append({"name": v["name"], "vmid": v["vmid"], "cluster": v["cluster"], "state": v["state"],
                     "last": v["last"], "plans": v["plans"], "runs_ok": r["ok"], "runs_failed": r["failed"],
                     "offsite": (ch.get("offsite") or {}).get("state", ""), "verified": (ch.get("verified") or {}).get("state", ""),
                     "restored": (ch.get("restored") or {}).get("state", ""), "gaps": v["gaps"]})
    sum_ok = lambda rows_, ok: sum(x["n"] for x in rows_ if bool(x["ok"]) == ok)  # noqa: E731
    c = cover["counts"]
    summary = {"vms": c["all"], "rated": c["rated"], "ok": c["ok"], "warn": c["warn"], "crit": c["crit"],
               "exempt": c["exempt"], "offsite": c["offsite"], "verified": c["verified"], "restored": c["restored"],
               "coverage": round(c["ok"] / c["rated"] * 100) if c["rated"] else None,
               "runs_ok": sum(r["runs_ok"] for r in rows), "runs_failed": sum(r["runs_failed"] for r in rows),
               "tests_ok": sum_ok(tests, True), "tests_failed": sum_ok(tests, False),
               "checks_ok": sum_ok(checks, True), "checks_failed": sum_ok(checks, False)}
    return {"month": month, "label": label, "partial": end > at,
            "created": datetime.fromtimestamp(at, tz).strftime("%d.%m.%Y %H:%M"),
            "warn_days": cover["warn_days"], "crit_days": cover["crit_days"], "summary": summary, "rows": rows,
            "failed_tests": failed_tests, "failed_checks": failed_checks}


def title(rep: dict) -> str:
    return i18n.t(f"Sicherungsbericht {rep['label']}")


def pdf(rep: dict, tz=None) -> bytes:
    from .pdf import PDF
    s = rep["summary"]
    t = title(rep)
    doc = PDF(title=t, landscape=True, footer=f"syschecker · {t} · erstellt {rep['created']}")
    doc.heading(t, 18)
    day = "%Y-%m-%d" if i18n.current() == "en" else "%d.%m.%Y"
    running = i18n.t(" (Monat läuft noch)") if rep["partial"] else ""
    doc.paragraph(f"Erstellt am {rep['created']}. Läufe, Prüfungen und Tests beziehen sich auf {rep['label']}{running}; "
                  f"die Bewertung je VM zeigt den Stand bei Erstellung – nach der 3-2-1-Regel: 3 Kopien auf 2 verschiedenen "
                  f"Speichern, 1 davon außer Haus. Aktuell = letzte Sicherung jünger als {rep['warn_days']} Tage.",
                  8.5, (0.4, 0.4, 0.4))
    cov = s["coverage"]
    doc.tiles([
        (f"{cov} %" if cov is not None else "–", "VMs vollständig gesichert",
         "muted" if cov is None else "ok" if cov >= 90 else "warn" if cov >= 60 else "crit"),
        (str(s["vms"]), "VMs im Bericht", "text"),
        (str(s["crit"]), "ungesichert oder kritisch", "crit" if s["crit"] else "ok"),
        (str(s["warn"]), "mit Lücken", "warn" if s["warn"] else "ok"),
        (f"{s['offsite']} / {s['rated']}", "mit Kopie außer Haus", "ok" if s["offsite"] == s["rated"] else "warn"),
        (f"{s['verified']} / {s['rated']}", "auf dem PBS geprüft", "text"),
        (f"{s['restored']} / {s['rated']}", "Wiederherstellung getestet (90 Tage)", "text"),
        (f"{s['runs_ok']} / {s['runs_failed']}", "Sicherungsläufe erfolgreich / fehlgeschlagen",
         "crit" if s["runs_failed"] else "ok"),
        (f"{s['tests_ok']} / {s['tests_failed']}", "Wiederherstellungstests ok / fehlgeschlagen",
         "crit" if s["tests_failed"] else "text"),
        (f"{s['checks_ok']} / {s['checks_failed']}", "Prüfungen am Ziel ok / fehlgeschlagen",
         "crit" if s["checks_failed"] else "text"),
        (str(s["exempt"]), "bewusst ausgenommen", "muted"),
    ])
    mark = {"ok": "ja", "warn": "Lücke", "crit": "FEHLER", "": "–"}
    doc.heading("VMs", 12)
    rows, colors = [], []
    for r in rep["rows"]:
        rows.append([f"{r['name']} ({r['vmid']})", r["cluster"], backupcover.STATUS[r["state"]],
                     datetime.fromtimestamp(r["last"], tz).strftime(day) if r["last"] else "nie",
                     ", ".join(r["plans"]) or "–", f"{r['runs_ok']} / {r['runs_failed']}", mark[r["offsite"]],
                     mark[r["verified"]], mark[r["restored"]], "; ".join(r["gaps"])[:140]])
        colors.append([None, None, STATE_COLOR[r["state"]], None, None, "crit" if r["runs_failed"] else None,
                       STATE_COLOR.get(r["offsite"]), STATE_COLOR.get(r["verified"]), STATE_COLOR.get(r["restored"]),
                       None])
    doc.table(["VM", "Umgebung", "Bewertung", "letzte Sicherung", "Plan", "Läufe ok/Fehler", "außer Haus",
               "geprüft", "getestet", "Lücken"], rows, [13, 8, 9, 8, 10, 7, 6, 6, 6, 27], colors=colors,
              align=["l", "l", "l", "l", "l", "r", "l", "l", "l", "l"])
    if not rows:
        doc.paragraph("Keine VMs – Proxmox ist nicht eingerichtet oder noch nicht abgeglichen.")
    if rep["failed_tests"] or rep["failed_checks"]:
        doc.heading("Fehlgeschlagen im Monat", 12)
        for x in rep["failed_tests"]:
            doc.paragraph(f"{datetime.fromtimestamp(x['ts'], tz):{day}} Wiederherstellungstest {x['name']} "
                          f"({x['vmid']}): {x['message']}", 8.5)
        for x in rep["failed_checks"]:
            doc.paragraph(f"{datetime.fromtimestamp(x['ts'], tz):{day}} Prüfung am Ziel „{x['name']}“: "
                          f"{x['message']}", 8.5)
    return doc.output()


def send_monthly(db: Database, sched: dict, notifier, at: float, force: bool = False) -> str:
    """Bericht des Vormonats einmal pro Monat per E-Mail (PDF, je Empfänger in seiner Sprache) und Slack."""
    from . import notify
    from .scheduling import timezone
    tz = timezone(db)
    month = previous_month(at, tz)
    key = f"backup_report_sent:{sched['id']}"
    state = json.loads(db.get_setting(key) or "{}")
    if state.get("month") == month and state.get("complete") and not force:
        return f"Bericht {month} wurde bereits versendet"
    done = set(state.get("channels") or []) if state.get("month") == month and not force else set()
    cfg = notify.load_config(db)
    channels = [c for c in ("email", "slack") if cfg[c]["enabled"]]
    if not channels or notifier is None:
        return "nicht versendet – E-Mail/Slack unter Verwaltung → Benachrichtigungen einrichten"
    url = (cfg.get("public_url") or "").rstrip("/")
    link = f"{url}/reports/backup?month={month}" if url else ""

    def compose():
        rep = report(db, month, tz, at)
        s = rep["summary"]
        cov = f"{s['coverage']} %" if s["coverage"] is not None else "–"
        text = i18n.t(f"{s['vms']} VMs, {cov} vollständig gesichert, {s['crit']} ungesichert oder kritisch, "
                      f"{s['warn']} mit Lücken. Sicherungsläufe {s['runs_ok']} ok / {s['runs_failed']} fehlgeschlagen, "
                      f"Wiederherstellungstests {s['tests_ok']} ok / {s['tests_failed']} fehlgeschlagen.")
        return rep, "[syschecker] " + title(rep), text

    errors, label = [], month
    for ch in channels:
        if ch in done:
            continue
        try:
            if ch == "email":
                rcpts = notifier._recipients(cfg)
                for lang, group_rcpts in (notifier._by_language(rcpts) or {i18n.default_language(db): rcpts}).items():
                    with i18n.using(lang):
                        rep, subject, text = compose()
                        body = text + "\n\n" + i18n.t("Details im angehängten PDF.") + (f"\n{link}" if link else "")
                        name = f"{'backup-report' if lang == 'en' else 'sicherungsbericht'}-{month}.pdf"
                        notifier.email_transport(cfg["email"], group_rcpts, subject, body,
                                                 attachments=[(name, pdf(rep, tz), "application/pdf")])
            else:
                with i18n.using(i18n.default_language(db)):
                    rep, subject, text = compose()
                notifier.slack_transport(cfg["slack"]["webhook_url"], f"*{subject}*\n{text}" + (f"\n{link}" if link else ""))
            label = rep["label"]
            done.add(ch)
        except Exception as e:  # noqa: BLE001 - nächster Lauf versucht es erneut
            errors.append(f"{'E-Mail' if ch == 'email' else 'Slack'}: {e}")
    complete = all(c in done for c in channels)
    db.set_setting(key, json.dumps({"month": month, "channels": sorted(done), "complete": complete}))
    if errors:
        return f"Bericht {month} teilweise fehlgeschlagen ({'; '.join(errors)[:300]}) – nächster Lauf versucht es erneut"
    return f"Bericht {label} versendet ({', '.join('E-Mail mit PDF' if c == 'email' else 'Slack' for c in channels)})"
