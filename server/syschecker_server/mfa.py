"""Zwei-Faktor-Anmeldung: TOTP (RFC 6238), Codes per E-Mail und Wiederherstellungscodes."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote

from .db import Database, has_role, now
from .security import hash_token

TOTP_STEP = 30
TOTP_DIGITS = 6
EMAIL_CODE_TTL = 600
MAX_ATTEMPTS = 5


# -- TOTP -------------------------------------------------------------------------

def new_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def totp_at(secret: str, counter: int) -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** TOTP_DIGITS)
    return str(code).zfill(TOTP_DIGITS)


def verify_totp(secret: str, code: str, last_counter: int | None = None, at: float | None = None,
                window: int = 1) -> int | None:
    """Prüft einen Code (±window Zeitschritte). Liefert den Zähler oder None.
    Bereits benutzte Zähler (<= last_counter) werden abgelehnt (Schutz gegen Wiederverwendung)."""
    code = (code or "").strip().replace(" ", "")
    if not code.isdigit() or len(code) != TOTP_DIGITS:
        return None
    current = int((at if at is not None else time.time()) // TOTP_STEP)
    for counter in range(current - window, current + window + 1):
        if last_counter is not None and counter <= last_counter:
            continue
        if hmac.compare_digest(totp_at(secret, counter), code):
            return counter
    return None


def otpauth_uri(secret: str, username: str, issuer: str = "syschecker") -> str:
    return (f"otpauth://totp/{quote(issuer)}:{quote(username)}?secret={secret}&issuer={quote(issuer)}"
            f"&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_STEP}")


def qr_svg(data: str) -> str:
    try:
        import segno
    except ImportError:  # QR-Code ist optional, das Secret wird auch als Text angezeigt
        return ""
    return segno.make(data, error="m").svg_inline(scale=5, dark="#1d2330", light="#ffffff")


# -- Wiederherstellungscodes --------------------------------------------------------

def new_recovery_codes(n: int = 10) -> list[str]:
    alphabet = "abcdefghjkmnpqrstuvwxyz23456789"
    return ["-".join("".join(secrets.choice(alphabet) for _ in range(4)) for _ in range(3)) for _ in range(n)]


def store_recovery_codes(db: Database, username: str, codes: list[str]) -> None:
    with db.tx() as c:
        c.execute("DELETE FROM mfa_recovery WHERE username = ?", (username,))
        c.executemany("INSERT INTO mfa_recovery(username, code_hash) VALUES(?, ?)",
                      [(username, hash_token(code)) for code in codes])


def use_recovery_code(db: Database, username: str, code: str) -> bool:
    code = (code or "").strip().lower()
    cur = db.execute("DELETE FROM mfa_recovery WHERE username = ? AND code_hash = ?", (username, hash_token(code)))
    return cur.rowcount > 0


def recovery_codes_left(db: Database, username: str) -> int:
    return db.one("SELECT COUNT(*) AS n FROM mfa_recovery WHERE username = ?", (username,))["n"]


# -- E-Mail-Codes --------------------------------------------------------------------

def issue_email_code(db: Database, username: str) -> str:
    code = str(secrets.randbelow(10 ** 6)).zfill(6)
    db.execute("UPDATE users SET mfa_email_code = ?, mfa_email_expires = ?, mfa_attempts = 0 WHERE username = ?",
               (hash_token(code), now() + EMAIL_CODE_TTL, username))
    return code


def verify_email_code(db: Database, username: str, code: str) -> bool:
    row = db.get_user(username)
    if not row or not row["mfa_email_code"] or (row["mfa_email_expires"] or 0) < now():
        return False
    if row["mfa_attempts"] >= MAX_ATTEMPTS:
        return False
    if hmac.compare_digest(hash_token((code or "").strip()), row["mfa_email_code"]):
        db.execute("UPDATE users SET mfa_email_code = NULL, mfa_attempts = 0 WHERE username = ?", (username,))
        return True
    db.execute("UPDATE users SET mfa_attempts = mfa_attempts + 1 WHERE username = ?", (username,))
    return False


# -- Gesamtprüfung -------------------------------------------------------------------

def verify_second_factor(db: Database, username: str, code: str) -> bool:
    """Prüft TOTP bzw. E-Mail-Code; Wiederherstellungscodes funktionieren immer."""
    row = db.get_user(username)
    if not row:
        return False
    code = (code or "").strip()
    if "-" in code and use_recovery_code(db, username, code):
        db.audit(username, "mfa.recovery_code", f"{recovery_codes_left(db, username)} übrig")
        return True
    if row["mfa_method"] == "totp" and row["totp_secret"]:
        if row["mfa_attempts"] >= MAX_ATTEMPTS * 2:
            return False
        counter = verify_totp(row["totp_secret"], code, row["totp_last_counter"])
        if counter is not None:
            db.execute("UPDATE users SET totp_last_counter = ?, mfa_attempts = 0 WHERE username = ?",
                       (counter, username))
            return True
        db.execute("UPDATE users SET mfa_attempts = mfa_attempts + 1 WHERE username = ?", (username,))
        return False
    if row["mfa_method"] == "email":
        return verify_email_code(db, username, code)
    return False


def required_for(db: Database, role: str) -> bool:
    """Ist 2FA für diese Rolle Pflicht? Einstellung 'mfa_required_role': '' | viewer | operator | admin."""
    req = db.get_setting("mfa_required_role") or ""
    return bool(req) and has_role(role, req)
