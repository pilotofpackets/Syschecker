"""Job-Ausgaben verständlich machen: Warum hat ein Update-/Paket-Job nichts geändert oder ist gescheitert?

Wertet die Ausgabe von apt/dnf/unattended-upgrades aus (gilt auch für ältere Agents) und liefert kurze Hinweise,
bei Bedarf mit einem passenden Folge-Job als Knopf."""

from __future__ import annotations

import re
from .plural import count as pl_count

PKG_JOBS = ("upgrade", "full_upgrade", "install", "remove", "autoremove", "update_cache")
_SUMMARY = re.compile(r"(\d+) upgraded, (\d+) newly installed, (\d+) to remove and (\d+) not upgraded")


def _block(output: str, marker: str) -> list[str]:
    """Paketnamen der eingerückten Zeilen nach einer apt-Überschrift (z. B. „…kept back:“)."""
    names, inside = [], False
    for line in output.splitlines():
        if marker in line.lower():
            inside = True
            continue
        if inside and line.startswith("  "):
            names += [n.split(":", 1)[0] for n in line.split()]
        elif inside:
            inside = False
    return list(dict.fromkeys(names))


def _short(names: list[str], n: int = 6) -> str:
    return ", ".join(names[:n]) + (f" und {len(names) - n} weitere" if len(names) > n else "")


def explain(job: dict) -> list[dict]:
    """-> [{"text": …, "level": info|warn|crit, "action": {"type", "params", "label"} | None}]"""
    if str(job.get("type") or "").startswith("git_") and job.get("status") == "failed":
        from .gitprojects import explain_error
        why = explain_error(job.get("output") or "")
        return [{"text": why, "level": "crit", "action": None}] if why else []
    if job.get("type") not in PKG_JOBS or job.get("status") not in ("success", "failed"):
        return []
    out = job.get("output") or ""
    hints: list[dict] = []

    def add(text, level="info", action=None):
        hints.append({"text": text, "level": level, "action": action})

    phased = _block(out, "deferred due to phasing")
    kept = _block(out, "have been kept back")
    m = _SUMMARY.search(out)
    nothing = bool(m) and m.group(1) == m.group(2) == m.group(3) == "0"
    if nothing:
        add("Es wurde nichts geändert – kein Paket installiert, aktualisiert oder entfernt.", "warn")
    if phased:
        add(f"{pl_count(len(phased), 'Update|Updates')} hält Ubuntu noch zurück (gestaffelte Verteilung, „Phasing“): {_short(phased)}. "
            "Ubuntu gibt manche Updates erst nach und nach für alle Rechner frei, um Fehler früh zu erkennen. "
            "Sie kommen in den nächsten Tagen von selbst – oder jetzt sofort mit dem Knopf.", "info",
            {"type": "upgrade", "params": {"include_phased": True}, "label": "Zurückgehaltene trotzdem installieren"})
    if kept:
        add(f"{pl_count(len(kept), 'Update|Updates')} zurückgehalten, weil sie neue Pakete brauchen oder alte entfernen: {_short(kept)}. "
            "„Updates installieren“ (apt upgrade) macht das nie – dafür gibt es das vollständige Upgrade.", "info",
            {"type": "full_upgrade", "params": {}, "label": "Vollständiges Upgrade (dist-upgrade)"})
    if job.get("type") == "autoremove" and m and m.group(3) == "0":
        add("Nichts zu entfernen. apt behält den laufenden Kernel und den Vorgänger-Kernel absichtlich als "
            "Rückfallebene; ältere Kernel mit gemeldeten Lücken entfernt der Reiter „Lücken“ gezielt "
            "(„Alten Kernel entfernen“).")
    if "No packages found that can be upgraded unattended" in out:
        add("unattended-upgrades hat nichts gefunden, was es installieren darf – es nimmt nur Updates aus den "
            "freigegebenen Quellen (meist nur *-security). Normale Updates installiert „Updates installieren“ "
            "ohne „nur Sicherheitsupdates“.", "warn")
    if "Keine Sicherheitsupdates verfügbar" in out:
        add("Es gab keine Sicherheitsupdates – die übrigen Updates sind normale Fehlerbehebungen.")
    newest = re.findall(r"^(\S+) is already the newest version", out, re.M)
    if newest:
        add(f"Schon aktuell: {_short(newest)}.")
    missing = re.findall(r"Package '([^']+)' is not installed, so not removed", out)
    if missing:
        add(f"Nicht installiert (nichts zu tun): {_short(missing)}.")
    unknown = re.findall(r"Unable to locate package (\S+)", out)
    lists_failed = "Paketlisten nicht vollständig aktualisiert" in out
    if unknown and lists_failed:
        add(f"Paket nicht gefunden: {_short(unknown)} – die Paketlisten ließen sich vorher nicht laden. "
            "Der Name kann also richtig sein: Ursache unten beheben, dann erneut ausführen.", "crit")
    elif unknown:
        add(f"Paket in den Paketquellen nicht gefunden: {_short(unknown)} – Name prüfen oder Paketquelle fehlt.",
            "crit")
    if re.search(r"Could not get lock|is held by process|Waiting for cache lock", out):
        add("Die Paketverwaltung war belegt (z. B. laufen gerade automatische Updates) – später erneut ausführen.",
            "warn")
    if re.search(r"Temporary failure resolving|Could not resolve|Failed to fetch|Network is unreachable", out):
        add("Paketquellen nicht erreichbar – DNS, Internetzugang oder Proxy/Firewall des Hosts prüfen.", "crit")
    if re.search(r"is not valid yet|not valid yet \(invalid for another", out):
        add("Die Uhrzeit des Hosts stimmt nicht – Paketquellen werden dann abgelehnt. Zeit/NTP setzen und erneut "
            "ausführen.", "crit")
    if "dpkg was interrupted" in out:
        add("Eine frühere Installation wurde unterbrochen – auf dem Host „dpkg --configure -a“ ausführen.", "crit")
    if re.search(r"No space left on device", out):
        add("Kein Speicherplatz mehr frei – Platte aufräumen (z. B. alte Kernel, Logs) und erneut ausführen.", "crit")
    if "Ergebnis nicht angekommen" in out and job.get("type") in ("install", "upgrade", "full_upgrade"):
        add("Wahrscheinlich hat das Update den Agent selbst neu gestartet (needrestart unter Ubuntu) – die Pakete können "
            "trotzdem installiert sein. Agents ab 0.11.37 passiert das nicht mehr. Einfach erneut ausführen: Schon "
            "Installiertes wird übersprungen.", "warn")
    if "Pakete des laufenden Kernels" in out:
        add("Pakete des gerade laufenden Kernels werden nie entfernt – erst neu starten, dann erneut ausführen.",
            "warn")
    return hints
