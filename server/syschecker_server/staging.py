"""Zwischenablage externer Sicherungsziele – vorher Platz prüfen, nach jeder Sicherung leeren, Reste finden.

Proxmox kann nicht direkt zu S3, einer Storage Box usw. sichern: die Sicherung liegt kurz in einem Verzeichnis-Storage
des Nodes („Zwischenablage“, oft auf der Systemplatte) und wird von dort hochgeladen. Danach darf nichts liegen bleiben,
auch wenn der Upload scheitert – sonst läuft die Platte des Nodes voll. Dafür sorgen drei Stellen:

1. der Upload-Hook auf dem Node (backuptargets.HOOK_SCRIPT) löscht die Datei nach jedem Upload,
2. ``clean_after`` löscht nach jeder Sicherung über die Proxmox-API, was davon noch daliegt (auch bei älterem Hook),
3. ``sweep`` räumt stündlich weg, was ein Neustart oder Stromausfall übrig gelassen hat.

Nie angefasst werden: Storages, die zugleich selbst ein Sicherungsziel sind, fremde Sicherungen (ohne die Notiz
„syschecker-Plan …“, z. B. von Hand zurückgeholte Stände) und die Dateien der Wiederherstellungstests (recovery.py).
"""

from __future__ import annotations

import json
import logging
from urllib.parse import quote

from . import backuptargets, proxmox, recovery, tasks
from .db import Database, now
from .plural import count as pl_count

log = logging.getLogger("syschecker.staging")

NOTE = "syschecker-Plan"
GIB = 1 << 30
RESERVE_MIN, RESERVE_MAX = 5 * GIB, 20 * GIB          # bleibt auf der Platte der Zwischenablage immer frei (10 %)
BUSY = {"vzdump", "qmrestore", "vzrestore"}            # läuft so etwas, wird nichts gelöscht


def human(b) -> str:
    return backuptargets._human(float(b or 0))


# -- vorher: reicht der Platz? ------------------------------------------------

def expected_size(db: Database, t: dict | None, vmid: int, items: list[dict]) -> int | None:
    """So groß wird die Sicherung etwa: wie die letzte dieser VM (am Ziel bzw. auf dem Storage). None = unbekannt."""
    inv = (backuptargets.inventory(db, t["id"]) or {}) if t and t["type"] in backuptargets.REMOTE else {}
    for i in inv.get("items") or []:                                                      # neueste zuerst
        if i.get("vmid") == vmid and isinstance(i.get("size"), int) and i["size"] > 0:
            return i["size"]
    own = [i for i in items if i.get("vmid") is not None and int(i["vmid"]) == vmid and i.get("size")]
    return int(max(own, key=lambda i: i.get("ctime") or 0)["size"]) if own else None


def check_room(storage: dict, size: int | None, staging: bool, node: str) -> None:
    """Vor der Sicherung: genug Platz auf dem Storage? Sonst ValueError – dann wird gar nicht erst gesichert."""
    avail = storage.get("avail")
    if not isinstance(avail, int):                      # Proxmox nennt keine Zahl: nicht raten
        return
    reserve = min(RESERVE_MAX, max(RESERVE_MIN, int(storage.get("total") or 0) // 10)) if staging else GIB
    need = (0 if storage.get("type") == "pbs" else int(size or 0)) + reserve
    if avail < need:
        what = "Zwischenablage" if staging else "Storage"
        raise ValueError(f"{what} {storage['storage']} auf Node {node} hat zu wenig Platz: frei {human(avail)}, gebraucht "
                         f"werden etwa {human(need)} (davon {human(reserve)} Reserve) – nicht gesichert")


# -- nachher: leeren ----------------------------------------------------------

def contents(client, node: str, storage: str) -> list[dict]:
    return client.request("GET", f"/nodes/{quote(node)}/storage/{quote(storage)}/content?content=backup") or []


def _test_file(volid: str) -> bool:
    return recovery.TEST_MARK in volid


def ours(item: dict) -> bool:
    """Von einem syschecker-Plan (oder „Jetzt sichern“) erzeugt? Zurückgeholte Stände tragen diese Notiz nicht."""
    return str(item.get("notes") or "").startswith(NOTE) and not _test_file(str(item.get("volid") or ""))


def clean_after(client, node: str, storage: str, vmid: int) -> list[str]:
    """Eigene Sicherungen dieser VM in der Zwischenablage löschen (nachgeprüft). -> Zeilen fürs Protokoll."""
    out = []
    try:
        items = contents(client, node, storage)
    except proxmox.ProxmoxError as e:
        return [f"WARNUNG: Zwischenablage {storage} nicht lesbar ({str(e).splitlines()[0][:200]}) – wird später aufgeräumt"]
    for i in items:
        volid = str(i.get("volid") or "")
        if i.get("vmid") is None or int(i["vmid"]) != int(vmid) or not ours(i):
            continue
        err = recovery.delete_volume(client, node, storage, volid)
        name = volid.rsplit("/", 1)[-1]
        out.append(f"WARNUNG: {name} ließ sich nicht aus der Zwischenablage löschen ({err}) – neuer Versuch später" if err
                   else f"Zwischenablage geleert: {name} gelöscht ({human(i.get('size'))})")
    return out


# -- Stand und Reste ----------------------------------------------------------

def _key(tid: int) -> str:
    return f"staging:{tid}"


def state(db: Database, tid: int) -> dict | None:
    """Letzter bekannter Inhalt: {"ts", "count", "bytes", "items": [{node, volid, vmid, size}]} oder None."""
    raw = db.get_setting(_key(tid))
    return json.loads(raw) if raw else None


def _save(db: Database, tid: int, left: list[dict]) -> dict:
    st = {"ts": now(), "count": len(left), "bytes": sum(int(i["size"] or 0) for i in left), "items": left[:200]}
    db.set_setting(_key(tid), json.dumps(st))
    return st


def forget(db: Database, tid: int) -> None:
    db.execute("DELETE FROM settings WHERE key = ?", (_key(tid),))


def _busy(client, nodes: list[str]) -> bool:
    for n in nodes:
        for x in client.request("GET", f"/nodes/{quote(n)}/tasks?source=active") or []:
            if x.get("type") in BUSY:
                return True
    return False


def _process(db: Database, t: dict, everything: bool) -> tuple[list[str], list[str], list[dict], bool]:
    """Zwischenablage auf allen Nodes durchgehen. -> (gelöscht, Fehler, was noch liegt, gefunden?).
    everything=False: nur eigene Sicherungen, deren VM am Ziel einen Stand hat."""
    via = t["cfg"]["via_storage"]
    at_target = {i.get("vmid") for i in (backuptargets.inventory(db, t["id"]) or {}).get("items") or []}
    gone, errors, left, found = [], [], [], False
    for c in proxmox.list_clusters(db):
        if not proxmox.configured(c):
            continue
        client = proxmox.ProxmoxClient(proxmox.get_cluster(db, c["id"]), timeout=30)
        try:
            nodes = [str(n["node"]) for n in client.request("GET", "/nodes") or [] if n.get("status", "online") == "online"]
            busy, seen = _busy(client, nodes), set()
            for node in nodes:
                st = next((s for s in client.backup_storages(node) if s["storage"] == via), None)
                if not st or st["type"] == "pbs":
                    continue
                found = True
                for i in contents(client, node, via):
                    volid = str(i.get("volid") or "")
                    if _test_file(volid) or (st.get("shared") and volid in seen):
                        continue
                    seen.add(volid)
                    vmid = int(i["vmid"]) if i.get("vmid") is not None else None
                    item = {"node": node, "volid": volid, "vmid": vmid, "size": int(i.get("size") or 0)}
                    mine = ours(i) and vmid in at_target
                    if busy or not (everything or mine):
                        if busy and everything:
                            raise ValueError("Auf Proxmox läuft gerade eine Sicherung oder Wiederherstellung – "
                                             "danach noch einmal versuchen")
                        left.append(item)
                        continue
                    err = recovery.delete_volume(client, node, via, volid)
                    if err:
                        errors.append(f"{volid} auf {node}: {err}")
                        left.append(item)
                    else:
                        gone.append(f"{volid} auf {node} gelöscht ({human(item['size'])})")
        except proxmox.ProxmoxError as e:
            errors.append(f"{c['name']}: {str(e).splitlines()[0][:200]}")
    return gone, errors, left, found


def usable(t: dict | None) -> bool:
    return bool(t) and t["type"] in backuptargets.REMOTE and bool(t["cfg"].get("via_storage")) and not t.get("keep_local")


def sweep(db: Database) -> int:
    """Reste abgebrochener Läufe entfernen und den Stand merken. -> Anzahl gelöschter Dateien."""
    n = 0
    for t in backuptargets.targets(db):
        if not usable(t):
            forget(db, t["id"])
            continue
        gone, errors, left, found = _process(db, t, everything=False)
        if found:
            _save(db, t["id"], left)
        if gone:                                         # nur melden, wenn wirklich etwas zu tun war
            n += len(gone)
            tasks.record(db, "staging_clean", f"Zwischenablage {t['cfg']['via_storage']}", not errors,
                         f"{pl_count(len(gone), 'Rest|Reste')} gelöscht" + (f", {len(errors)} Fehler" if errors else ""),
                         target=t["name"], target_url="/vm-policies#ziele", output="\n".join(gone + errors))
    return n


def empty(db: Database, t: dict, by: str) -> tuple[bool, str]:
    """„Zwischenablage leeren“: alle Sicherungen dort löschen (auch zurückgeholte) – ausdrücklich vom Admin."""
    if not usable(t):
        raise ValueError("Diese Zwischenablage ist zugleich ein Sicherungsziel – dort wird nichts gelöscht")
    gone, errors, left, found = _process(db, t, everything=True)
    if found:
        _save(db, t["id"], left)
    ok = found and not errors
    msg = (f"{pl_count(len(gone), 'Sicherung|Sicherungen')} gelöscht" if gone else "war schon leer") if found else \
        "Zwischenablage auf keinem Node gefunden"
    if errors:
        msg += " – " + errors[0]
    tasks.record(db, "staging_clean", f"Zwischenablage {t['cfg']['via_storage']}", ok, msg, by=by, target=t["name"],
                 target_url="/vm-policies#ziele", output="\n".join(gone + errors) or msg)
    return ok, msg


def scheduled_task(db: Database):
    state_ = {"last": 0.0}

    def tick(at: float) -> None:
        if at - state_["last"] >= 3600:
            state_["last"] = at
            try:
                sweep(db)
            except Exception:  # noqa: BLE001 – nächster Versuch in einer Stunde
                log.exception("Zwischenablagen aufräumen")
    return tick
