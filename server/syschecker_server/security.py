"""Token-Erzeugung, Passwort-Hashing und signierte Session-Cookies."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import time


def new_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


FAIL_DELAY = 1.0                 # Sekunden Pause nach einer fehlgeschlagenen Anmeldung: bremst Raten
PBKDF2_ROUNDS = 600_000          # OWASP-Empfehlung für PBKDF2-HMAC-SHA256
OLD_ROUNDS = 200_000             # Hashes ohne Rundenzahl (bis 0.14.0): "pbkdf2$<salt>$<hash>"


def _pbkdf2(password: str, salt: str, rounds: int) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), rounds).hex()


def hash_password(password: str) -> str:
    """"pbkdf2$<runden>$<salt>$<hash>" – die Rundenzahl steht dabei, damit sie später steigen kann."""
    salt = secrets.token_hex(16)
    return f"pbkdf2${PBKDF2_ROUNDS}${salt}${_pbkdf2(password, salt, PBKDF2_ROUNDS)}"


def _parts(stored: str) -> tuple[int, str, str] | None:
    parts = (stored or "").split("$")
    if parts[0] != "pbkdf2":
        return None
    if len(parts) == 3:
        return OLD_ROUNDS, parts[1], parts[2]
    if len(parts) == 4 and parts[1].isdigit() and int(parts[1]) > 0:
        return int(parts[1]), parts[2], parts[3]
    return None


def same(a: str, b: str) -> bool:
    """Zwei Geheimnisse in gleichbleibender Zeit vergleichen. compare_digest lehnt Zeichen außerhalb von ASCII mit einem
    Fehler ab – ein solches Token im Header ergab einen Serverfehler statt „ungültig“."""
    return hmac.compare_digest(a.encode("utf-8", "replace"), b.encode("utf-8", "replace"))


def verify_password(password: str, stored: str) -> bool:
    parts = _parts(stored)
    if not parts:
        return False
    rounds, salt, digest = parts
    return hmac.compare_digest(_pbkdf2(password, salt, rounds), digest)


def needs_rehash(stored: str) -> bool:
    """Mit weniger Runden gespeichert als heute üblich – beim nächsten Anmelden neu speichern."""
    parts = _parts(stored)
    return bool(parts) and parts[0] < PBKDF2_ROUNDS


def slow_down() -> None:
    time.sleep(FAIL_DELAY)


def burn_password_time(password: str) -> None:
    """Gleich lange rechnen wie bei einem echten Konto: sonst verrät die Antwortzeit, welche Benutzer es gibt."""
    _pbkdf2(password, "0" * 32, PBKDF2_ROUNDS)


def local_path(target: str | None, fallback: str = "/") -> str:
    """Rücksprung-Adresse aus einer Anfrage: nur Pfade auf diesem Server. Browser lesen "/\\" wie "//" und
    überspringen Tabulator und Zeilenumbruch – beides würde auf eine fremde Seite führen."""
    target = target or ""
    if not target.startswith("/") or target.startswith("//") or "\\" in target \
            or any(ord(c) < 32 or ord(c) == 127 for c in target):
        return fallback
    return target


def sign_session(user: str, secret: str, ttl: int = 12 * 3600) -> str:
    """Signiert `user` (bei syschecker: "<benutzer>:<session_gen>") mit Ablaufzeit."""
    expires = int(time.time()) + ttl
    payload = f"{user}|{expires}"
    sig = hmac.new(secret.encode(), payload.encode(), hashlib.sha256).hexdigest()
    return base64.urlsafe_b64encode(f"{payload}|{sig}".encode()).decode()


def verify_session(cookie: str, secret: str) -> str | None:
    try:
        user, expires, sig = base64.urlsafe_b64decode(cookie.encode()).decode().rsplit("|", 2)
    except Exception:
        return None
    expected = hmac.new(secret.encode(), f"{user}|{expires}".encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected) or int(expires) < time.time():
        return None
    return user
