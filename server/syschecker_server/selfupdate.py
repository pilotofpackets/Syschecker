"""syschecker selbst aktualisieren: Releases (Git-Tags ``vX.Y.Z``) anzeigen und auf Knopfdruck installieren.

Der Server kann sich nicht selbst neu bauen (er läuft im Container bzw. als Dienst ohne Root-Rechte). Das übernimmt
der **Updater** auf dem syschecker-Host (``tools/syschecker-updater.py``, systemd-Timer, eingerichtet mit
``tools/install-updater.sh``): Er holt jede Minute die Tags aus dem Git-Repository der Installation, meldet aktuelle
und verfügbare Versionen samt Changelog an syschecker (``POST /api/v1/updater/status``) und fragt, ob ein Update
angefordert ist (``GET /api/v1/updater/poll``). Ein Update: Datenbank sichern, Tag auschecken, neu bauen/starten,
auf ``/healthz`` warten – schlägt etwas fehl, zurück auf die vorige Version.

Der Updater meldet sich mit einem eigenen Token (``upd_…``, gehasht gespeichert), das ein Admin unter
*Verwaltung → syschecker aktualisieren* erzeugt – es darf nur diese drei Pfade.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import secrets

from . import __version__
from .db import Database, now

VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")
OFFLINE_AFTER = 300                    # Updater seit 5 min still: Hinweis in der Oberfläche
RUN_TIMEOUT = 1800                     # Update ohne Abschluss nach 30 min: als fehlgeschlagen zeigen
STATES = {"idle": "bereit", "requested": "angefordert", "running": "läuft", "ok": "erfolgreich",
          "failed": "fehlgeschlagen", "rolled_back": "zurückgerollt"}


def version_tuple(v: str) -> tuple:
    try:
        return tuple(int(x) for x in str(v).lstrip("v").split("."))
    except ValueError:
        return (0,)


def new_token(db: Database) -> str:
    """Neues Updater-Token (ersetzt ein altes). Nur einmal im Klartext sichtbar."""
    token = "upd_" + secrets.token_urlsafe(32)
    db.set_setting("updater_token_hash", hashlib.sha256(token.encode()).hexdigest())
    return token


def check_token(db: Database, token: str) -> bool:
    want = db.get_setting("updater_token_hash") or ""
    return bool(want) and bool(token) and secrets.compare_digest(want, hashlib.sha256(token.encode()).hexdigest())


# --------------------------------------------------------------------------
# Release-Signaturen: öffentliche Schlüssel, denen der Updater vertraut
# --------------------------------------------------------------------------

KEY_TYPES = ("ssh-ed25519", "sk-ssh-ed25519@openssh.com", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384",
             "ecdsa-sha2-nistp521", "sk-ecdsa-sha2-nistp256@openssh.com", "ssh-rsa")
FP_RE = re.compile(r"^SHA256:[A-Za-z0-9+/]{43}$")
REPO_RE = re.compile(r"^https://[A-Za-z0-9.-]+(?::\d+)?/[A-Za-z0-9._~/-]+$")


def fingerprint(key: str) -> str:
    """„SHA256:…“ wie bei ssh-keygen -l."""
    blob = base64.b64decode(key.split()[1])
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def parse_signers(text: str) -> list[str]:
    """Öffentliche SSH-Schlüssel, je Zeile einer, als „Typ Base64“ (Kommentar und Optionen fallen weg)."""
    if "PRIVATE KEY" in text:
        raise ValueError("Das ist der private Schlüssel – er bleibt auf deinem Rechner. Hierher gehört nur der "
                         "öffentliche (Datei mit der Endung .pub)")
    keys: list[str] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        words = line.split()
        at = next((i for i, w in enumerate(words) if w in KEY_TYPES), None)
        try:
            kind, data = words[at], words[at + 1]
            blob = base64.b64decode(data, validate=True)
            size = int.from_bytes(blob[:4], "big")
            if blob[4:4 + size].decode("ascii") != kind or len(blob) < size + 36:
                raise ValueError
        except (TypeError, IndexError, ValueError, binascii.Error):
            raise ValueError("Kein gültiger öffentlicher SSH-Schlüssel – erwartet wird eine Zeile wie "
                             "„ssh-ed25519 AAAA…“") from None
        if f"{kind} {data}" not in keys:
            keys.append(f"{kind} {data}")
    if not keys:
        raise ValueError("Bitte den öffentlichen Schlüssel einfügen")
    if len(keys) > 10:
        raise ValueError("Höchstens 10 Schlüssel")
    return keys


def signers(db: Database) -> list[str]:
    return json.loads(db.get_setting("updater_signers") or "[]")


def set_signers(db: Database, text: str, user: str) -> list[str]:
    """Schlüssel speichern. Der Updater übernimmt sie beim nächsten Lauf – aber nur, solange er noch keine hat:
    Danach lassen sie sich nur auf dem Host ändern, ein übernommener Server kann sie also nicht austauschen."""
    keys = parse_signers(text)
    db.set_setting("updater_signers", json.dumps(keys))
    db.audit(user, "system.release_signers", ", ".join(fingerprint(k) for k in keys))
    return keys


def _signature_state(db: Database, st: dict) -> dict:
    """active: Host prüft · pending: Schlüssel gespeichert, Updater übernimmt ihn · mismatch: Host hat andere
    Schlüssel als hier gespeichert · problem: Host kann nicht prüfen · missing: noch nicht eingerichtet."""
    want = [fingerprint(k) for k in signers(db)]
    have = [str(f) for f in st.get("signer_fps") or []]
    problem = str(st.get("signature_problem") or "")
    if st.get("signatures"):
        state = "mismatch" if want and have and set(want) != set(have) else "active"
    elif problem and want:
        state = "problem"
    else:
        state = "pending" if want else "missing"
    return {"signature_state": state, "signature_problem": problem, "signer_keys": have or want,
            "signer_keys_saved": want}


def status(db: Database) -> dict:
    """Was der Updater zuletzt gemeldet hat, plus angefordertes Update – für Oberfläche, API und App."""
    st = json.loads(db.get_setting("updater_status") or "{}")
    req = json.loads(db.get_setting("updater_request") or "{}")
    seen = int(st.get("seen_at") or 0)
    available = [a for a in st.get("available") or [] if VERSION_RE.match(str(a.get("version", "")))]
    newer = [a for a in available if version_tuple(a["version"]) > version_tuple(__version__)]
    newer.sort(key=lambda a: version_tuple(a["version"]), reverse=True)
    state = st.get("state") or "idle"
    if req.get("version") and state not in ("running",) and int(req.get("at") or 0) >= int(st.get("finished_at") or 0):
        state = "requested"
    if state == "running" and now() - int(st.get("started_at") or now()) > RUN_TIMEOUT:
        state = "failed"
    return {
        "version": __version__,
        "configured": bool(db.get_setting("updater_token_hash")),
        "connected": bool(seen) and now() - seen <= OFFLINE_AFTER,
        "seen_at": seen or None,
        "mode": st.get("mode") or "",
        "signatures": bool(st.get("signatures")),           # Updater installiert nur signierte Releases
        **_signature_state(db, st),
        "unsigned": [v for v in st.get("unsigned") or [] if version_tuple(v) > version_tuple(__version__)],
        "repo": st.get("repo") or "",
        "notice": st.get("notice") or "",
        "available": newer,
        "latest": newer[0]["version"] if newer else None,
        "state": state, "state_label": STATES.get(state, state),
        "target": req.get("version") if state in ("requested", "running") else st.get("target"),
        "requested_by": req.get("by") or "",
        "waiting_for": _waiting(db, state, req),
        # angefordert, aber noch nicht begonnen: Protokoll und Meldung wären die vom vorigen Update
        "log": "" if state == "requested" else st.get("log") or "",
        "message": "" if state == "requested" else st.get("message") or "",
        "finished_at": st.get("finished_at"),
    }


def live_key(st: dict) -> str:
    """Ändert sich dieser Wert (neue Version, anderer Stand), lädt die offene Seite neu."""
    return f"{st['version']} {st['state']} {st['waiting_for']}".strip()


def _waiting(db: Database, state: str, req: dict) -> str:
    """Angefordertes Update, das noch auf laufende Sicherungen/Wiederherstellungen wartet: was läuft."""
    if state != "requested" or req.get("force"):
        return ""
    from . import tasks
    return tasks.guarded_text(tasks.running_guarded(db))


def request_update(db: Database, version: str, user: str, force: bool = False) -> None:
    st = status(db)
    if not st["configured"]:
        raise ValueError("Der Updater ist noch nicht eingerichtet (Verwaltung → syschecker aktualisieren)")
    if not st["connected"]:
        raise ValueError("Der Updater auf dem syschecker-Host meldet sich nicht – läuft der Timer? "
                         "(systemctl status syschecker-updater.timer)")
    if st["state"] in ("requested", "running"):
        raise ValueError("Ein Update ist schon angefordert oder läuft")
    if version not in {a["version"] for a in st["available"]}:
        raise ValueError(f"Version {version} ist nicht als neueres Release verfügbar")
    db.set_setting("updater_request", json.dumps({"version": version, "by": user, "at": now(), "force": bool(force)}))
    db.audit(user, "system.update_request", f"{__version__} → {version}")


def poll(db: Database) -> dict:
    """Für den Updater: angefordertes Update (und Merker „gesehen“), dazu die Release-Schlüssel, falls hinterlegt."""
    out = _poll(db)
    keys = signers(db)
    return {**out, "signers": keys} if keys else out


def _poll(db: Database) -> dict:
    st = json.loads(db.get_setting("updater_status") or "{}")
    st["seen_at"] = now()
    db.set_setting("updater_status", json.dumps(st))
    req = json.loads(db.get_setting("updater_request") or "{}")
    if req.get("version") and int(req.get("at") or 0) >= int(st.get("finished_at") or 0) \
            and st.get("state") != "running":
        # laufen Sicherungen, Wiederherstellungen oder Umzüge, wartet das Update – der Neustart bräche sie ab
        from . import tasks
        busy = [] if req.get("force") else tasks.running_guarded(db)
        if busy:
            return {"update": None, "current": __version__, "waiting": tasks.guarded_text(busy)}
        return {"update": req["version"], "current": __version__}
    return {"update": None, "current": __version__}


def _list(value) -> list:
    return value if isinstance(value, list) else []


def report(db: Database, body: dict, notifier=None) -> None:
    """Meldung des Updaters: Modus, verfügbare Versionen (mit Changelog), Zustand eines laufenden Updates."""
    st = json.loads(db.get_setting("updater_status") or "{}")
    before_latest = status(db)["latest"]
    st["seen_at"] = now()
    st["mode"] = str(body.get("mode") or st.get("mode") or "")[:20]
    if "signatures" in body:
        st["signatures"] = bool(body.get("signatures"))
        st["signer_fps"] = [f for f in map(str, _list(body.get("signer_fps"))) if FP_RE.match(f)][:10]
        st["signature_problem"] = str(body.get("signature_problem") or "")[:300]
        st["unsigned"] = [v for v in map(str, _list(body.get("unsigned"))) if VERSION_RE.match(v)][:10]
        repo = str(body.get("repo") or "")
        st["repo"] = repo if len(repo) <= 200 and REPO_RE.match(repo) else ""
    if "available" in body and not body.get("state"):           # regelmäßige Meldung: Hinweis ersetzen (oder leeren)
        st["notice"] = str(body.get("message") or "")[:500]    # z. B. git fetch fehlgeschlagen, unsignierte Tags
    if isinstance(body.get("available"), list):
        st["available"] = [{"version": str(a.get("version", ""))[:20], "date": str(a.get("date") or "")[:32],
                            "notes": str(a.get("notes") or "")[:20000],
                            "signed": a.get("signed") if isinstance(a.get("signed"), bool) else None}
                           for a in body["available"][:30] if isinstance(a, dict)
                           and VERSION_RE.match(str(a.get("version", "")))]
    state = str(body.get("state") or "")
    from . import tasks
    if state in ("running", "ok", "failed", "rolled_back"):
        if state == "running" and st.get("state") != "running":
            st["started_at"] = now()
            st["log"] = ""
            req = json.loads(db.get_setting("updater_request") or "{}")
            st["task_id"] = tasks.start(db, "system_update", f"syschecker auf {body.get('target') or '?'} aktualisieren",
                                        req.get("by") or "Updater", "syschecker", "/settings/update")
        if body.get("log"):
            tasks.log_line(db, st.get("task_id"), str(body["log"]).rstrip("\n"))
        st["state"] = state
        st["target"] = str(body.get("target") or st.get("target") or "")[:20]
        st["message"] = str(body.get("message") or "")[:2000]
        if body.get("log"):
            st["log"] = (str(st.get("log") or "") + str(body["log"]))[-20000:]
        if state != "running":
            st["finished_at"] = now()
            tasks.finish(db, st.pop("task_id", None), state == "ok", str(body.get("message") or "")[:500],
                         None if state in ("ok", "failed") else "failed")
            db.set_setting("updater_request", "{}")
            db.audit("updater", "system.update", f"{st['target']}: {state} {st['message'][:200]}")
            if notifier:
                ev = "system_update_ok" if state == "ok" else "system_update_failed"
                notifier.emit(ev, f"syschecker {st['target']}: {STATES.get(state, state)}", st["message"])
    db.set_setting("updater_status", json.dumps(st))
    latest = status(db)["latest"]
    if notifier and latest and latest != before_latest:
        notifier.emit("system_update_available", f"syschecker {latest} ist verfügbar",
                      f"Installiert ist {__version__}. Verwaltung → syschecker aktualisieren.")
