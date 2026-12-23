"""Ablaufdatum für syschecker-Konten: zu Tag und Uhrzeit deaktivieren oder löschen.

Ab dem Zeitpunkt gilt das Konto sofort nicht mehr – Anmeldung, laufende Sitzungen, API-Tokens und App prüfen
``Database.user_active``. Der Zeitplaner führt die gewählte Aktion innerhalb von 30 s aus und hält sie unter „Jobs“
und im Audit-Log fest. Es bleibt immer ein Admin ohne Ablaufdatum; Verzeichniskonten (LDAP/SSO) werden nur
deaktiviert, denn ein gelöschtes entstünde bei der nächsten Anmeldung neu.
"""

from __future__ import annotations

from datetime import datetime, tzinfo

from . import tasks, usertz
from .db import Database, now

ACTIONS = {"disable": "deaktivieren", "delete": "löschen"}
LABELS = {"disable": "Konto deaktivieren", "delete": "Konto löschen"}
NEVER = (None, "")
KEEP = None                          # Bearbeiten: Ablaufdatum unverändert lassen
LATEST = 4102444800                  # 1.1.2100
LAST_ADMIN = "Mindestens ein aktiver Admin muss ohne Ablaufdatum bleiben – sonst käme irgendwann niemand mehr hinein"


def of(row: dict) -> tuple[int | None, str]:
    return (row["expires_at"], row["expires_action"]) if row.get("expires_at") else NEVER


def from_form(action: str, when: str, tz: tzinfo) -> tuple[int | None, str]:
    """Felder „Läuft ab“ (leer, disable, delete) und Datum mit Uhrzeit in der Zeitzone des Benutzers."""
    if not action:
        return NEVER
    try:
        return int(datetime.fromisoformat(when.strip()).replace(tzinfo=tz).timestamp()), action
    except (ValueError, OverflowError):
        raise ValueError("Ablaufdatum: Tag und Uhrzeit angeben") from None


def from_api(body: dict, row: dict | None = None):
    """expires_at (Unix-Sekunden, null = nie) und expires_action; beim Ändern bleiben fehlende Felder unverändert."""
    if "expires_at" not in body and "expires_action" not in body:
        return KEEP if row else NEVER
    old_ts, old_action = of(row or {})
    ts = body.get("expires_at", old_ts)
    if ts in (None, 0, ""):
        if body.get("expires_action"):
            raise ValueError("expires_at fehlt (Unix-Sekunden)")
        return NEVER
    if isinstance(ts, bool) or not isinstance(ts, int):
        raise ValueError("expires_at: Unix-Sekunden als Zahl erwartet")
    return ts, body.get("expires_action") or old_action or "disable"


def check(expiry: tuple[int | None, str]) -> tuple[int | None, str]:
    ts, action = expiry
    if ts is None:
        return NEVER
    if action not in ACTIONS:
        raise ValueError("Aktion beim Ablauf: deaktivieren (disable) oder löschen (delete)")
    if ts <= now():
        raise ValueError("Das Ablaufdatum liegt in der Vergangenheit")
    if ts >= LATEST:
        raise ValueError("Das Ablaufdatum liegt zu weit in der Zukunft")
    return ts, action


def for_update(db: Database, actor: str, target: dict, role: str, disabled: bool,
               expiry: tuple[int | None, str] | None) -> tuple[int | None, str]:
    """Prüft das Ablaufdatum beim Bearbeiten eines Kontos und liefert den neuen Stand."""
    from .adminops import Conflict
    old = of(target)
    if expiry is not KEEP and expiry[0] and old[0] and (expiry[0] // 60, expiry[1]) == (old[0] // 60, old[1]):
        expiry = old                                    # Formulare kennen keine Sekunden
    if expiry is KEEP or expiry == old:
        if old[0] and old[0] <= now() and target["disabled"] and not disabled:
            raise ValueError("Das Konto ist abgelaufen – zum Reaktivieren ein neues Ablaufdatum setzen oder „nie“ wählen")
        return old
    if target["username"] == actor:
        raise Conflict("Dein eigenes Ablaufdatum kannst du nicht ändern – das muss ein anderer Admin machen")
    expiry = check(expiry)
    if expiry[1] == "delete" and (target.get("source") or "local") != "local":
        raise ValueError("Konten aus LDAP oder SSO lassen sich zum Ablauf nur deaktivieren – gelöscht entstünden sie "
                         "beim nächsten Anmelden neu")
    if expiry[0] and role == "admin" and not disabled and not db.other_admins(target["username"], permanent=True):
        raise Conflict(LAST_ADMIN)
    return expiry


def store(db: Database, username: str, expiry: tuple[int | None, str]) -> None:
    db.execute("UPDATE users SET expires_at = ?, expires_action = ? WHERE username = ?", (*expiry, username))


def clear_past(db: Database, username: str) -> None:
    """Notfallzugang (reset-password): ein überschrittenes Ablaufdatum darf das Konto nicht weiter sperren."""
    db.execute("UPDATE users SET expires_at = NULL, expires_action = '' WHERE username = ? AND expires_at <= ?",
               (username, now()))


def describe(db: Database, expiry: tuple[int | None, str], changed: bool = False) -> str:
    """Zusatz fürs Audit-Log."""
    if not expiry[0]:
        return ", Ablaufdatum entfernt" if changed else ""
    return f", läuft ab am {usertz.fmt(expiry[0], tz=usertz.server_zone(db))} ({ACTIONS[expiry[1]]})"


def _mentions(db: Database, username: str) -> list[str]:
    """Wo das Konto noch eingetragen ist – dort erreicht ab jetzt niemand mehr diese Person."""
    from . import oncall
    out = ["Steht noch im Bereitschaftsplan – bitte dort austragen"] if username in oncall.config(db)["members"] else []
    for t in db.query("SELECT name, member_users FROM teams ORDER BY name"):
        if username in (t["member_users"] or "").split(","):
            out.append(f"Ist noch Mitglied im Team {t['name']} – bitte dort austragen")
    return out


def run_due(db: Database, at: int | None = None) -> int:
    """Abgelaufene Konten deaktivieren bzw. löschen. Liefert die Anzahl."""
    done = 0
    for u in db.query("SELECT username, role, disabled, expires_at, expires_action FROM users WHERE expires_at <= ? "
                      "AND (disabled = 0 OR expires_action = 'delete') ORDER BY username", (at or now(),)):
        name = u["username"]
        if u["role"] == "admin" and not u["disabled"] and not db.other_admins(name):
            store(db, name, NEVER)
            db.audit("system", "user.expiry_skipped", f"{name}: letzter aktiver Admin")
            tasks.record(db, "user_expiry", name, False, "Letzter aktiver Admin – Konto bleibt aktiv, Ablaufdatum entfernt",
                         target_url="/users")
            continue
        same = "WHERE username = ? AND expires_at = ?"         # gerade verlängert? Dann nichts tun
        if u["expires_action"] == "delete":
            sql, text = f"DELETE FROM users {same}", "Konto gelöscht"
        else:
            sql, text = f"UPDATE users SET disabled = 1, session_gen = session_gen + 1 {same}", "Konto deaktiviert"
        if not db.execute(sql, (name, u["expires_at"])).rowcount:
            continue
        done += 1
        db.audit("system", "user.expired", f"{name}: {text}")
        tasks.record(db, "user_expiry", name, True, text, target_url="/users",
                     output="\n".join([f"Ablaufdatum erreicht: {text}", *_mentions(db, name)]))
    return done


def scheduled_task(db: Database):
    def expire_users(now_ts: float) -> None:
        run_due(db, int(now_ts))
    return expire_users
