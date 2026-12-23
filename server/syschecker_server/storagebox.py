"""Hetzner Storage Box über die Hetzner-API: gebuchte Größe, Belegung (Daten und Snapshots), Liste der Snapshots.

Warum: Über SFTP (statvfs) meldet die Storage Box nicht die gebuchte Größe, und Snapshots der Box belegen Platz,
den man an den Sicherungen nicht sieht. Die Hetzner-API (https://api.hetzner.com/v1, Token aus der Hetzner Console,
Leserecht genügt) kennt beides genau:

- ``GET /storage_boxes`` – je Box ``username``, ``storage_box_type.size`` (gebuchte Größe, Byte) und ``stats`` mit
  ``size`` (belegt gesamt), ``size_data`` (Dateien) und ``size_snapshots`` (Snapshots), alles in Byte.
- ``GET /storage_boxes/{id}/snapshots`` – je Snapshot ``name``, ``created``, ``is_automatic`` und ``stats.size``
  (Platz, den nur dieser Snapshot belegt).

Die Box wird über den Benutzernamen aus der Ziel-Adresse gefunden (``u123456`` bzw. ``u123456-sub1`` → ``u123456``).
Angezeigt werden die Werte nur, solange sie frisch sind (``FRESH``) – sonst steht dort der Fehler, nie ein alter
Stand, der wie ein aktueller aussieht. Das Token bleibt auf dem Server (wird nicht auf die Proxmox-Nodes kopiert).
"""

from __future__ import annotations

import json
import logging
import re
import threading
import urllib.error
import urllib.request

from .db import Database, now

log = logging.getLogger("syschecker.storagebox")

API = "https://api.hetzner.com/v1"
HOST_SUFFIX = ".your-storagebox.de"
TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{20,200}$")
REFRESH = 30 * 60            # so oft im Hintergrund abfragen
FRESH = 3 * 3600             # älter als das: nicht mehr anzeigen (sondern den Fehler bzw. „veraltet“)
_lock = threading.Lock()
_last = {"run": 0.0}


def login(t: dict) -> tuple[str, str] | None:
    """(Benutzer, Host) der Storage Box, auf die das Ziel zeigt – oder None (kein Storage-Box-Ziel)."""
    c = t.get("cfg") or {}
    user = host = ""
    if t.get("type") == "restic":
        m = re.match(r"^sftp:(?://)?([A-Za-z0-9._-]+)@([A-Za-z0-9.-]+)", c.get("restic_repo") or "")
        if m:
            user, host = m.group(1), m.group(2)
    elif t.get("type") in ("borg", "sftp"):
        p = t["type"]
        user, host = str(c.get(f"{p}_user") or ""), str(c.get(f"{p}_host") or "")
    if not host.lower().endswith(HOST_SUFFIX) or not user:
        return None
    return user, host.lower()


def is_box(t: dict) -> bool:
    return login(t) is not None


def main_user(user: str) -> str:
    """Unterkonten (u123456-sub1) gehören zur Box des Hauptkontos (u123456)."""
    return re.sub(r"-sub\d+$", "", user)


def _get(token: str, path: str, timeout: int = 20) -> dict:
    req = urllib.request.Request(API + path, headers={"Authorization": f"Bearer {token}",
                                                      "Accept": "application/json",
                                                      "User-Agent": "syschecker"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:      # noqa: S310 (feste https-Adresse)
            return json.loads(r.read().decode("utf-8") or "{}")
    except urllib.error.HTTPError as e:
        if e.code == 401:
            raise ValueError("Hetzner-API: Token ungültig oder abgelaufen (Hetzner Console → Sicherheit → "
                             "API-Tokens)") from None
        if e.code == 403:
            raise ValueError("Hetzner-API: Token ohne Zugriff auf Storage Boxen (Token im Projekt der Storage Box "
                             "anlegen, Leserecht genügt)") from None
        if e.code == 429:
            raise ValueError("Hetzner-API: zu viele Anfragen – nächster Versuch später") from None
        raise ValueError(f"Hetzner-API: HTTP {e.code}") from None
    except (urllib.error.URLError, OSError, TimeoutError) as e:
        raise ValueError(f"Hetzner-API nicht erreichbar ({getattr(e, 'reason', e)})") from None
    except json.JSONDecodeError:
        raise ValueError("Hetzner-API: unerwartete Antwort") from None


def _ts(v) -> int | None:
    """ISO-Zeit der API (UTC, z. B. 2026-12-20T03:00:00+00:00 oder …Z) -> Unix-Zeit."""
    from datetime import datetime
    try:
        return int(datetime.fromisoformat(str(v).replace("Z", "+00:00")).timestamp())
    except (TypeError, ValueError):
        return None


def _int(v) -> int | None:
    try:
        return int(v) if v is not None else None
    except (TypeError, ValueError):
        return None


def fetch(token: str, user: str) -> dict:
    """Box zum Benutzer suchen und Größe, Belegung und Snapshots holen. ValueError mit lesbarer Meldung."""
    want, box, page = main_user(user), None, 1
    while box is None and page <= 20:
        data = _get(token, f"/storage_boxes?page={page}&per_page=50")
        for b in data.get("storage_boxes") or []:
            if str(b.get("username") or "") == want:
                box = b
                break
        nxt = ((data.get("meta") or {}).get("pagination") or {}).get("next_page")
        if not nxt:
            break
        page = int(nxt)
    if box is None:
        raise ValueError(f"Hetzner-API: keine Storage Box „{want}“ in diesem Projekt (Token aus dem Projekt der Box?)")
    stats = box.get("stats") or {}
    total = _int((box.get("storage_box_type") or {}).get("size"))
    size, data_, snaps = _int(stats.get("size")), _int(stats.get("size_data")), _int(stats.get("size_snapshots"))
    if not total or size is None:
        raise ValueError("Hetzner-API: Größe oder Belegung der Storage Box fehlt in der Antwort")
    items = []
    for s in _get(token, f"/storage_boxes/{int(box['id'])}/snapshots").get("snapshots") or []:
        items.append({"name": str(s.get("name") or ""), "created": _ts(s.get("created")),
                      "automatic": bool(s.get("is_automatic")), "description": str(s.get("description") or ""),
                      "size": _int((s.get("stats") or {}).get("size"))})
    items.sort(key=lambda s: s["created"] or 0)
    plan = box.get("snapshot_plan") or None
    return {"box_id": int(box["id"]), "box_name": str(box.get("name") or ""), "username": want,
            "type": str((box.get("storage_box_type") or {}).get("name") or ""),
            "total": total, "size": size, "size_data": data_, "size_snapshots": snaps,
            "free": max(0, total - size), "snapshots": items,
            "plan_max": _int(plan.get("max_snapshots")) if isinstance(plan, dict) else None}


def _gb(b) -> str:
    return "?" if b is None else f"{b / 1024 ** 3:.1f} GB"         # wie auf den Seiten (Filter „bytes“)


def _key(tid: int) -> str:
    return f"storagebox:{int(tid)}"


def set_token(db: Database, t: dict, token: str) -> None:
    """Token am Ziel speichern (die übrigen Einstellungen bleiben). ValueError bei falschem Format."""
    token = (token or "").strip()
    if not TOKEN_RE.match(token):
        raise ValueError("Hetzner-API-Token: so einfügen, wie die Hetzner Console es anzeigt (ohne Leerzeichen)")
    cfg = dict(t["cfg"], hetzner_token=token)
    db.execute("UPDATE vm_backup_targets SET config = ? WHERE id = ?", (json.dumps(cfg), t["id"]))


def refresh(db: Database, t: dict, notifier=None, by: str = "") -> dict | None:
    """Für ein Ziel mit Token abfragen und speichern. -> gespeicherter Stand (mit ``error`` bei Fehler) oder None.
    Von Hand (``by`` gesetzt) als Aufgabe unter Jobs – die Abfrage alle 30 Minuten nicht (wie beim IPAM-Abgleich)."""
    from . import tasks
    lg, token = login(t), str((t.get("cfg") or {}).get("hetzner_token") or "")
    if not lg or not token:
        db.set_setting(_key(t["id"]), "")
        return None
    tid = tasks.start(db, "storagebox", f"Storage Box {main_user(lg[0])} abfragen (Ziel „{t['name']}“)", by,
                      target=lg[1], target_url=f"/vm-backup-targets/{t['id']}/restore#platz") if by else None
    prev = _load(db, t["id"]) or {}
    try:
        st = fetch(token, lg[0])
        st.update(ts=now(), ok_ts=now(), error="")
    except ValueError as e:
        st = {k: v for k, v in prev.items() if k not in ("error",)}
        st.update(ts=now(), error=str(e))
        log.info("Storage Box für Ziel %s: %s", t.get("name"), e)
    db.set_setting(_key(t["id"]), json.dumps(st))
    if st.get("error"):
        tasks.log_line(db, tid, f"Fehler: {st['error']}")
        tasks.finish(db, tid, False, st["error"][:300])
    else:
        msg = (f"gebucht {_gb(st['total'])}, belegt {_gb(st['size'])} (Dateien {_gb(st['size_data'])}, "
               f"Snapshots {_gb(st['size_snapshots'])}), frei {_gb(st['free'])}, {len(st['snapshots'])} Snapshots")
        tasks.log_line(db, tid, f"Hetzner-API: Storage Box {st['username']} ({st['type'] or '?'}): {msg}")
        tasks.finish(db, tid, True, msg)
    if not st.get("error"):
        from . import targetspace
        last = db.one("SELECT used FROM backup_target_space WHERE target_id = ? ORDER BY ts DESC LIMIT 1", (t["id"],))
        targetspace.record(db, t, {"used": last["used"] if last else None, "total": st["total"], "free": st["free"],
                                   "source": "api"}, notifier=notifier)
    return st


def _load(db: Database, tid: int) -> dict | None:
    raw = db.get_setting(_key(tid)) or ""
    try:
        return json.loads(raw) if raw else None
    except json.JSONDecodeError:
        return None


def state(db: Database, tid: int) -> dict | None:
    """Letzter Stand zur Anzeige: ``fresh`` nur, wenn die letzte erfolgreiche Abfrage jünger als FRESH ist –
    sonst sind die Zahlen nicht für die Anzeige gedacht (``error`` sagt, warum)."""
    st = _load(db, tid)
    if not st:
        return None
    st["fresh"] = bool(st.get("ok_ts")) and now() - int(st["ok_ts"]) <= FRESH
    if not st["fresh"] and not st.get("error"):
        st["error"] = "letzte Abfrage zu alt"
    return st


def refresh_all(db: Database, notifier=None) -> None:
    from . import backuptargets
    for t in backuptargets.targets(db):
        if (t["cfg"] or {}).get("hetzner_token") and is_box(t):
            refresh(db, t, notifier)


def scheduled_task(db: Database, notifier=None):
    def tick(now_ts: float) -> None:
        if now_ts - _last["run"] < REFRESH:
            return
        _last["run"] = now_ts

        def run():
            if not _lock.acquire(blocking=False):
                return
            try:
                refresh_all(db, notifier)
            except Exception:  # noqa: BLE001
                log.exception("Storage-Box-Abfrage")
            finally:
                _lock.release()
        threading.Thread(target=run, name="storagebox", daemon=True).start()
    return tick
