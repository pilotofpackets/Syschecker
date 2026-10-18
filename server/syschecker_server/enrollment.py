"""Registrierungs-Tokens: globales Token (rotierbar), Client-Token (GPO-Skript, SSH-Push) und Einmal-Tokens.

Das Client-Token registriert einen Host als Client. Freigegeben wird er automatisch, wenn er aktiviert im AD steht
und aus einem Client-Netz kommt (abschaltbar) – sonst wartet er auf einen Admin. Einmal-Tokens mit Rolle „client“
erzeugt der SSH-Push; sie gelten wie alle Einmal-Tokens als freigegeben.

Nach der Registrierung hat jeder Host sein eigenes Token. Registrierungs-Tokens werden danach nicht mehr
gebraucht – ein Wechsel betrifft nur zukünftige Installationen.
"""

from __future__ import annotations

import hmac

from .db import Database, now
from .security import hash_token, new_token


def global_enroll_enabled(db: Database) -> bool:
    return (db.get_setting("global_enroll_enabled") or "1") == "1"


def approval_required(db: Database) -> bool:
    """Neue Hosts (globales Token) erst nach Freigabe durch einen Admin aufnehmen."""
    return db.get_setting("host_approval") == "1"


def is_global(db: Database, token: str) -> bool:
    expected = db.get_setting("enroll_token") or ""
    return bool(token) and hmac.compare_digest(token, expected)


def client_token(db: Database) -> str:
    """Client-Token (wird beim ersten Abruf erzeugt)."""
    token = db.get_setting("client_enroll_token") or ""
    if not token:
        token = "ct_" + new_token(24)
        db.set_setting("client_enroll_token", token)
    return token


def is_client(db: Database, token: str) -> bool:
    expected = db.get_setting("client_enroll_token") or ""
    return bool(token and expected) and hmac.compare_digest(token, expected)


def rotate_client(db: Database, user: str) -> str:
    token = "ct_" + new_token(24)
    db.set_setting("client_enroll_token", token)
    db.audit(user, "enroll_token.rotate_client", "Client-Token neu erzeugt (GPO-Skript neu verteilen)")
    return token


def token_role(db: Database, token: str) -> str:
    """'client' für Client-Token und Einmal-Tokens mit Rolle client, sonst ''."""
    if is_client(db, token):
        return "client"
    row = find_one_time(db, token)
    return (row or {}).get("role") or ""


def create(db: Database, label: str, profile: str | None, uses: int, hours: int, user: str, role: str = "") -> str:
    token = "ot_" + new_token(18)
    db.execute("INSERT INTO enroll_tokens(token_hash, label, profile, uses_left, expires_at, created_by, created_at, "
               "role) VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
               (hash_token(token), label[:100], profile or None, max(1, min(uses, 1000)),
                now() + max(1, min(hours, 24 * 90)) * 3600, user, now(), role))
    db.audit(user, "enroll_token.create", f"{label or '–'} ({uses}×, {hours} h)")
    return token


def find_one_time(db: Database, token: str) -> dict | None:
    if not token or not token.startswith("ot_"):
        return None
    row = db.one("SELECT * FROM enroll_tokens WHERE token_hash = ?", (hash_token(token),))
    if not row or row["uses_left"] <= 0 or row["expires_at"] < now():
        return None
    return row


def accept(db: Database, token: str, hostname: str) -> tuple[bool, str | None]:
    """Prüft ein Token bei der Registrierung. Liefert (gültig, Profil-Vorgabe) und verbraucht Einmal-Tokens."""
    if is_global(db, token):
        return global_enroll_enabled(db), None
    if is_client(db, token):
        return True, None
    row = find_one_time(db, token)
    if not row:
        return False, None
    cur = db.execute("UPDATE enroll_tokens SET uses_left = uses_left - 1, last_used = ?, "
                     "used_by = TRIM(used_by || ' ' || ?) WHERE id = ? AND uses_left > 0",
                     (now(), hostname[:64], row["id"]))
    return cur.rowcount > 0, row["profile"]


def valid_for_install(db: Database, token: str) -> bool:
    """install.sh darf mit globalem oder gültigem Einmal-Token geladen werden (ohne es zu verbrauchen)."""
    return (is_global(db, token) and global_enroll_enabled(db)) or is_client(db, token) \
        or find_one_time(db, token) is not None


def rotate_global(db: Database, user: str) -> str:
    token = new_token(24)
    db.set_setting("enroll_token", token)
    db.audit(user, "enroll_token.rotate", "globales Registrierungs-Token neu erzeugt")
    return token


def list_tokens(db: Database) -> list[dict]:
    return db.query("SELECT id, label, profile, uses_left, expires_at, created_by, created_at, last_used, used_by "
                    "FROM enroll_tokens ORDER BY id DESC LIMIT 200")


def revoke(db: Database, token_id: int, user: str) -> None:
    db.execute("UPDATE enroll_tokens SET uses_left = 0 WHERE id = ?", (token_id,))
    db.audit(user, "enroll_token.revoke", str(token_id))
