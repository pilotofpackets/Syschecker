"""Zahlen zu den Läufen eines Sicherungsplans: vorher Dauer und Upload schätzen, unterwegs die Restzeit, am Ende die
Bilanz. Grundlage sind die letzten erfolgreichen Sicherungen derselben VM im selben Plan (vm_policy_runs)."""

from __future__ import annotations

import json
import re
from statistics import median

from . import backuptargets
from .db import Database
from .plural import count as pl_count
from .restoretest import _dur as took        # „42 s“, „24 min 04 s“, „3 h 56 min“

LAST = 3                             # so viele Läufe je VM zählen für die Schätzung
_U = r"B|KiB|MiB|GiB|TiB"
_KEY_RE = re.compile(r".*?/\d+(?= |$)|.*")             # „Umgebung/VMID Name“ – auch Umgebungen haben Leerzeichen im Namen
_OLD_RE = re.compile(rf"([\d.]+) ({_U}) von ([\d.]+) ({_U})")


def about(seconds: float) -> str:
    """Geschätzte Dauer, auf Minuten gerundet: „25 min“, „1 h 10 min“."""
    m = max(1, round(seconds / 60))
    return f"{m // 60} h {m % 60} min" if m >= 60 else f"{m} min"


def _typical(values: list) -> float | None:
    """Neueste zuerst. Ab drei Läufen der mittlere Wert (ein Ausreißer zählt nicht), vorher der jüngste."""
    values = [v for v in values if v is not None]
    return (median(values) if len(values) >= LAST else values[0]) if values else None


def _sizes(message: str) -> int | None:
    """Hochgeladene Menge aus dem Ergebnistext – für Läufe, bei denen sie noch nicht als Zahl gespeichert wurde."""
    found = _OLD_RE.findall(message or "")
    return round(sum(float(a) * backuptargets._UNITS[u] for a, u, _, _ in found)) if found else None


def history(db: Database, pid: int) -> dict[str, dict]:
    """{„Umgebung/VMID“: {seconds, uploaded}} – typische Werte je VM (None = unbekannt)."""
    rows = db.query("SELECT ts, vm, ok, message, duration, uploaded FROM vm_policy_runs WHERE policy_id = ? "
                    "ORDER BY id DESC LIMIT 2000", (pid,))
    # Läufe ohne gespeicherte Dauer: Die VMs laufen nacheinander – Beginn = Ende der vorigen VM bzw. Start des Laufs
    starts = [t["started_at"] for t in db.query("SELECT started_at, params_json FROM tasks WHERE kind = 'vm_backup_plan' "
                                                "AND finished_at IS NOT NULL ORDER BY id DESC LIMIT 200")
              if json.loads(t["params_json"] or "{}").get("policy_id") == pid] \
        if any(r["duration"] is None for r in rows) else []
    seen: dict[str, list] = {}
    for i, r in enumerate(rows):
        vals = seen.setdefault(_KEY_RE.match(r["vm"]).group(), [])
        if not r["ok"] or len(vals) >= LAST:
            continue
        secs = r["duration"]
        if secs is None:
            start = max((s for s in starts if s <= r["ts"]), default=None)
            if start is not None:
                secs = r["ts"] - max(start, rows[i + 1]["ts"] if i + 1 < len(rows) else 0)
        vals.append((secs, r["uploaded"] if r["uploaded"] is not None else _sizes(r["message"])))
    return {vm: {"seconds": _typical([v[0] for v in vals]), "uploaded": _typical([v[1] for v in vals])}
            for vm, vals in seen.items() if vals}


class Forecast:
    """Schätzung für einen Lauf. VMs ohne frühere Sicherung zählen nach Plattengröße; gibt es noch gar keine, kommt
    die Restzeit nach der ersten VM. Läuft es schneller oder langsamer als sonst, passt sich der Rest an."""

    def __init__(self, vms: list[dict], hist: dict[str, dict]):
        h = [hist.get(f"{v.get('cluster')}/{v['vmid']}") or {} for v in vms]
        weights = [max(int(v.get("maxdisk") or 0), 1 << 30) for v in vms]
        secs = [x.get("seconds") for x in h]
        known = [(s, w) for s, w in zip(secs, weights, strict=True) if s]
        self.known = bool(known)
        rate = sum(s for s, _ in known) / sum(w for _, w in known) if known else 1.0
        self.expected = [s or w * rate for s, w in zip(secs, weights, strict=True)]
        self.uploads = [x.get("uploaded") for x in h]
        self.disks = sum(weights)
        self.took = self.planned = 0.0           # erfolgreiche VMs dieses Laufs: gemessen und erwartet

    def seconds(self, i: int) -> float | None:
        return self.expected[i] if self.known else None

    def done(self, i: int, seconds: float) -> None:
        self.took += seconds
        self.planned += self.expected[i]

    def remaining(self, first: int, elapsed: float = 0) -> float | None:
        """Sekunden ab VM ``first``; ``elapsed``: so lange läuft diese VM schon. None = noch nicht schätzbar."""
        if not (self.known or self.planned):
            return None
        factor = self.took / self.planned if self.planned else 1.0
        return max(0.0, self.expected[first] * factor - elapsed) + sum(self.expected[first + 1:]) * factor

    def upload(self) -> tuple[int, int]:
        """-> (geschätzte Menge, VMs ohne Schätzung); (0, n) = nichts bekannt (z. B. nur Proxmox-Storages)."""
        vals = [u for u in self.uploads if u is not None]
        return round(sum(vals)), len(self.uploads) - len(vals)

    def intro(self) -> str:
        """Erste Zeilen im Protokoll."""
        if not self.known:
            return f"Platten zusammen {backuptargets._human(self.disks)} – die Restzeit wird nach der ersten VM geschätzt"
        out = f"Voraussichtliche Dauer: ca. {about(sum(self.expected))} (geschätzt nach den letzten Läufen)"
        size, missing = self.upload()
        if size and missing:
            out += f"\nVoraussichtlicher Upload: ca. {backuptargets._human(size)}, ohne {pl_count(missing, 'neue VM|neue VMs')}"
        elif size:
            out += f"\nVoraussichtlicher Upload: ca. {backuptargets._human(size)}"
        return out

    def vm_text(self, i: int) -> str:
        """„ – voraussichtlich 24 min, Upload 10.0 GiB“ oder leer."""
        if not self.known:
            return ""
        up, dur = self.uploads[i], about(self.expected[i])
        return f" – voraussichtlich {dur}, Upload {backuptargets._human(up)}" if up else f" – voraussichtlich {dur}"


def add(sizes: dict, log: list[str]) -> None:
    """Mengen eines Uploads (Protokoll des Hooks) zu ``sizes`` {uploaded, total} zählen."""
    new, total = backuptargets.upload_numbers(log)
    if new is not None:
        sizes["uploaded"] = sizes.get("uploaded", 0) + new
        sizes["total"] = sizes.get("total", 0) + total


def left_text(vms: int, seconds: float, sent: int) -> str:
    """Zeile nach jeder VM: „Noch 11 VMs, ca. 3 h 28 min – bisher 12.2 GiB hochgeladen“."""
    n, t = pl_count(vms, "VM|VMs"), about(seconds)
    return f"Noch {n}, ca. {t} – bisher {backuptargets._human(sent)} hochgeladen" if sent else f"Noch {n}, ca. {t}"


def summary(done: list[dict], seconds: float, forecast: Forecast) -> list[str]:
    """Bilanz am Ende des Laufs. ``done``: erfolgreiche VMs {name, seconds, uploaded, total}."""
    out = [f"Dauer: {took(seconds)}" + (f" (geschätzt: {about(sum(forecast.expected))})" if forecast.known else "")]
    up = [d for d in done if d.get("uploaded") is not None]
    if up:
        new, total = sum(d["uploaded"] for d in up), sum(d["total"] for d in up)
        human = backuptargets._human
        guess, _ = forecast.upload()
        out.append(f"Hochgeladen: {human(new)}" + (f" (geschätzt: {human(guess)})" if guess else ""))
        if new < total:
            out.append(f"Größe der Sicherungen: {human(total)} – {round((1 - new / total) * 100)} % lagen schon am Ziel")
    if len(done) > 3:
        top = sorted(done, key=lambda d: -d["seconds"])[:3]
        out.append("Am längsten: " + ", ".join(f"{d['name']} ({took(d['seconds'])})" for d in top))
    return out


def short(done: list[dict], seconds: float) -> str:
    """„3 h 56 min, 97.6 GiB hochgeladen“ – für Plan-Karte, Jobliste und Meldung."""
    up = [d["uploaded"] for d in done if d.get("uploaded") is not None]
    return took(seconds) + (f", {backuptargets._human(sum(up))} hochgeladen" if up else "")
