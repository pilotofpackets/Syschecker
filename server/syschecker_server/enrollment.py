"""Registrierungs-Tokens: globales Token (rotierbar) und Einmal-Tokens pro Onboarding.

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


def create(db: Database, label: str, profile: str | None, uses: int, hours: int, user: str) -> str:
    token = "ot_" + new_token(18)
    db.execute("INSERT INTO enroll_tokens(token_hash, label, profile, uses_left, expires_at, created_by, created_at) "
               "VALUES(?, ?, ?, ?, ?, ?, ?)",
               (hash_token(token), label[:100], profile or None, max(1, min(uses, 1000)),
                now() + max(1, min(hours, 24 * 90)) * 3600, user, now()))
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
    row = find_one_time(db, token)
    if not row:
        return False, None
    cur = db.execute("UPDATE enroll_tokens SET uses_left = uses_left - 1, last_used = ?, "
                     "used_by = TRIM(used_by || ' ' || ?) WHERE id = ? AND uses_left > 0",
                     (now(), hostname[:64], row["id"]))
    return cur.rowcount > 0, row["profile"]


def valid_for_install(db: Database, token: str) -> bool:
    """install.sh darf mit globalem oder gültigem Einmal-Token geladen werden (ohne es zu verbrauchen)."""
    return (is_global(db, token) and global_enroll_enabled(db)) or find_one_time(db, token) is not None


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
