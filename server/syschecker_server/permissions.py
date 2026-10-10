"""Rechte pro Hostgruppe: Benutzer mit Gruppen dürfen nur Hosts dieser Gruppen steuern (Jobs, Aktionen).

Leere Gruppenliste = alle Hosts (wie bisher). Admins sind nie eingeschränkt. Lesen bleibt für alle möglich –
die Einschränkung betrifft das Steuern.
"""

from __future__ import annotations

from fastapi import HTTPException

from .db import Database


def user_groups(db: Database, username: str) -> list[str]:
    row = db.one("SELECT role, host_groups FROM users WHERE username = ?", (username,))
    if not row or row["role"] == "admin":
        return []
    return [g for g in (row["host_groups"] or "").split(",") if g]


def allowed_ids(db: Database, username: str) -> set | None:
    """None = alle Hosts erlaubt; sonst die erlaubten Host-IDs."""
    names = user_groups(db, username)
    if not names:
        return None
    from .groups import member_ids
    return member_ids(db, names)


def allowed_hosts(db: Database, username: str, hosts: list[dict]) -> list[dict]:
    ids = allowed_ids(db, username)
    return hosts if ids is None else [h for h in hosts if h["id"] in ids]


def may_operate(db: Database, username: str, host_id: str) -> bool:
    ids = allowed_ids(db, username)
    return ids is None or host_id in ids


def require_host(db: Database, username: str, host_id: str) -> None:
    if not may_operate(db, username, host_id):
        raise HTTPException(status_code=403, detail="Dieser Host gehört zu keiner deiner Gruppen")
