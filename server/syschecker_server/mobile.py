"""iPhone und iPad: Gerätemodus der syschecker-App.

Auf iOS/iPadOS erlaubt Apple keinen Agent wie auf Linux, Windows oder macOS – eine App kann weder Updates installieren
noch andere Apps oder Systemdienste sehen und läuft im Hintergrund nur, wenn iOS es zulässt. Die syschecker-App hat
deshalb einen **Gerätemodus**: Sie meldet ein paar Eckdaten, und syschecker prüft daraus, ob das Gerät in Ordnung ist.

Anmeldung: Ein Admin oder Operator erzeugt unter *Maschinen aufnehmen → iPhone und iPad* einen QR-Code (Einmal-Token,
Rolle Client, 7 Tage gültig). Die App scannt ihn und registriert sich über ``/api/v1/agent/enroll``; danach meldet sie
über ``/api/v1/agent/report`` – beim Öffnen, im Hintergrund (wenn iOS es zulässt) und per Kurzbefehl-Automation.

Gemeldet wird nur: Modell, iOS-Version, Code-Sperre ja/nein, Face ID/Touch ID, Speicher, Akku, Stromsparmodus und ein
Push-Token für Erinnerungen. Kein Standort, keine App-Liste, keine Inhalte.

Prüfpunkte (Zustand → „iPhone/iPad“, Meldungen wie bei anderen Hosts):

- **iOS veraltet** – Vergleich mit der neuesten Version derselben Hauptversion aus einem öffentlichen Feed (Standard: SOFA
  von Mac Admins, Adresse einstellbar); ohne Feed mit der neuesten Version, die eure eigenen Geräte melden.
- **iOS ohne Sicherheitsupdates** – die Hauptversion steht nicht mehr im Feed.
- **Keine Code-Sperre**.
- **Meldet sich nicht** – länger als N Tage (Standard 7).
- Speicher fast voll – über die normale Plattenprüfung.

Eine **Erinnerung** schickt syschecker per Apple Push an das Gerät – ohne Inhalt: „Für dieses Gerät gibt es offene
Punkte“; was zu tun ist, zeigt die App selbst.
"""

from __future__ import annotations

import json
import logging
import re
import time
import urllib.request

from .db import Database, now

log = logging.getLogger("syschecker.mobile")
notifier = None                          # wird in main.py gesetzt

OS_IDS = ("ios", "ipados")
FEED_URL = "https://sofafeed.macadmins.io/v1/ios_data_feed.json"
FEED_EVERY = 12 * 3600
STALE_DAYS = 7
ENROLL_HOURS = 7 * 24
APP_VERSION_RE = re.compile(r"^[\w.+-]{1,30}$")


def enroll_qr(db: Database, settings, base_url: str, user: str, label: str = "") -> dict:
    """QR-Code für ein iPhone/iPad: Kopplungsdaten wie bei der App (Adresse, CA-Fingerabdruck) plus Einmal-Token
    (Rolle Client, 7 Tage, eine Verwendung) – ein so aufgenommenes Gerät gilt als freigegeben."""
    from . import appdevices, enrollment
    token = enrollment.create(db, label or "iPhone/iPad", None, 1, ENROLL_HOURS, user, role="client")
    data = {k: v for k, v in appdevices.pairing(settings, base_url).items() if k != "payload"}
    data["device_token"] = token
    if label.strip():
        data["device_name"] = label.strip()[:80]       # Name des Geräts in syschecker (sonst „iPhone-XXXX“)
    return {"payload": json.dumps(data, separators=(",", ":")), "token": token, "url": data["url"],
            "expires_at": now() + ENROLL_HOURS * 3600}


def is_mobile(host: dict | None) -> bool:
    return (host or {}).get("os_id") in OS_IDS


def _ver(v) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", str(v or ""))[:4])


def config(db: Database) -> dict:
    try:
        cfg = json.loads(db.get_setting("mobile_config") or "{}")
    except ValueError:
        cfg = {}
    return {"feed_url": str(cfg.get("feed_url") or FEED_URL), "stale_days": int(cfg.get("stale_days") or STALE_DAYS)}


def save_config(db: Database, feed_url: str, stale_days: int) -> dict:
    feed_url = (feed_url or "").strip()
    if feed_url and not re.match(r"^https?://[^\s'\"]+$", feed_url):
        raise ValueError("Feed-Adresse: http(s)://…")
    if not 1 <= int(stale_days) <= 365:
        raise ValueError("„Meldet sich nicht“: 1–365 Tage")
    db.set_setting("mobile_config", json.dumps({"feed_url": feed_url or FEED_URL, "stale_days": int(stale_days)}))
    return config(db)


# --------------------------------------------------------------------------
# Aktuelle iOS-Versionen
# --------------------------------------------------------------------------

def parse_feed(data) -> dict:
    """SOFA-Feed (bzw. gleich aufgebauter Spiegel) -> {"latest": {"18": "18.3.1", …}, "newest": "18.3.1"}.
    Tolerant: die Hauptversion kommt aus Latest.ProductVersion, egal wie OSVersion geschrieben ist."""
    latest: dict[str, str] = {}
    for entry in (data or {}).get("OSVersions") or [] if isinstance(data, dict) else []:
        if not isinstance(entry, dict):
            continue
        pv = str(((entry.get("Latest") or {}) if isinstance(entry.get("Latest"), dict) else {}).get("ProductVersion")
                 or "")
        if not re.match(r"^\d+(\.\d+){0,3}$", pv):
            continue
        major = pv.split(".")[0]
        if major not in latest or _ver(pv) > _ver(latest[major]):
            latest[major] = pv
    newest = max(latest.values(), key=_ver) if latest else ""
    return {"latest": latest, "newest": newest}


def _fetch(url: str) -> bytes:
    from . import tlsctx
    req = urllib.request.Request(url, headers={"User-Agent": "syschecker"})
    with urllib.request.urlopen(req, timeout=30, context=tlsctx.context()) as r:   # noqa: S310 - Admin-URL
        return r.read(5 * 1024 * 1024)


def refresh_feed(db: Database, fetch=None) -> dict:
    """Feed laden und merken. Bei einem Fehler bleibt der letzte Stand, der Fehler steht dabei."""
    cfg = config(db)
    state = feed(db)
    try:
        parsed = parse_feed(json.loads((fetch or _fetch)(cfg["feed_url"]).decode("utf-8", "replace")))
        if not parsed["latest"]:
            raise ValueError("keine Versionen im Feed")
        state = dict(parsed, fetched_at=now(), error="")
    except Exception as e:  # noqa: BLE001 - Netz, JSON, Format: alles nur ein Hinweis
        state = dict(state, error=f"{type(e).__name__}: {e}"[:300], tried_at=now())
    db.set_setting("mobile_os_feed", json.dumps(state))
    return state


def feed(db: Database) -> dict:
    try:
        st = json.loads(db.get_setting("mobile_os_feed") or "{}")
    except ValueError:
        st = {}
    return {"latest": st.get("latest") or {}, "newest": st.get("newest") or "", "fetched_at": st.get("fetched_at"),
            "error": st.get("error") or "", "tried_at": st.get("tried_at")}


def fleet_newest(db: Database) -> str:
    rows = db.query("SELECT os_version FROM hosts WHERE os_id IN ('ios', 'ipados') AND os_version IS NOT NULL")
    vs = [r["os_version"] for r in rows if _ver(r["os_version"])]
    return max(vs, key=_ver) if vs else ""


def version_state(db: Database, version: str, fd: dict | None = None) -> dict:
    """-> {state: current | outdated | unsupported | unknown, target, source}. target = empfohlene Version."""
    fd = fd if fd is not None else feed(db)
    v = _ver(version)
    if not v:
        return {"state": "unknown", "target": "", "source": ""}
    latest = fd.get("latest") or {}
    if latest:
        same = latest.get(str(v[0]))
        if same:
            return {"state": "outdated" if v < _ver(same) else "current", "target": same, "source": "feed"}
        newest_major = max(int(k) for k in latest)
        if v[0] < newest_major:
            return {"state": "unsupported", "target": fd.get("newest") or "", "source": "feed"}
        return {"state": "current", "target": "", "source": "feed"}      # neuer als der Feed (Beta)
    best = fleet_newest(db)
    if best and _ver(best)[:1] == v[:1] and v < _ver(best):
        return {"state": "outdated", "target": best, "source": "fleet"}
    return {"state": "current" if best else "unknown", "target": "", "source": "fleet"}


# --------------------------------------------------------------------------
# Prüfpunkte (fließen über health.host_level_issues in Zustand und Meldungen)
# --------------------------------------------------------------------------

def issues(db: Database, host_id: str, at: float | None = None) -> list[dict]:
    h = db.one("SELECT os_id, os_version, os_pretty, last_report, facts_json FROM hosts WHERE id = ?", (host_id,))
    if not h or h["os_id"] not in OS_IDS:
        return []
    at = at or time.time()
    name = "iPadOS" if h["os_id"] == "ipados" else "iOS"
    out = []
    vs = version_state(db, h["os_version"])
    where = "Einstellungen → Allgemein → Softwareupdate"
    if vs["state"] == "outdated":
        out.append({"key": "mobile:os", "kind": "mobile", "severity": "warning",
                    "message": f"{name} {h['os_version']} ist veraltet – {vs['target']} installieren ({where})"})
    elif vs["state"] == "unsupported":
        out.append({"key": "mobile:os", "kind": "mobile", "severity": "critical",
                    "message": f"{name} {h['os_version']} bekommt keine Sicherheitsupdates mehr – auf "
                               f"{vs['target'] or 'die aktuelle Version'} aktualisieren ({where})"})
    try:
        m = (json.loads(h["facts_json"] or "{}") or {}).get("mobile") or {}
    except ValueError:
        m = {}
    if m.get("passcode") is False:
        out.append({"key": "mobile:passcode", "kind": "mobile", "severity": "critical",
                    "message": "Keine Code-Sperre – Einstellungen → Face ID & Code bzw. Touch ID & Code → Code "
                               "aktivieren"})
    days = config(db)["stale_days"]
    if h["last_report"] and at - h["last_report"] > days * 86400:
        out.append({"key": "mobile:stale", "kind": "mobile", "severity": "warning",
                    "message": f"Meldet sich seit {int((at - h['last_report']) // 86400)} Tagen nicht – "
                               "syschecker-App auf dem Gerät öffnen"})
    return out


def device_status(db: Database, host_id: str) -> dict:
    """Für die App im Gerätemodus: offene Punkte (Text wie im Zustand) und iOS-Stand."""
    from . import health
    h = db.get_host(host_id) or {}
    items = [{"severity": i["severity"], "message": i["message"]} for i in health.host_issues(db, host_id)]
    return {"ok": not items, "issues": items, "os": version_state(db, h.get("os_version")),
            "hostname": h.get("hostname") or ""}


# --------------------------------------------------------------------------
# Bericht der App -> Fakten
# --------------------------------------------------------------------------

def clean_report(report: dict) -> dict:
    """Bericht der App prüfen und auf das Erwartete beschränken (vor store_report). Das Push-Token kommt nicht in die
    Fakten (die API zeigt Fakten an), sondern wird getrennt gespeichert (``take_push``)."""
    m = report.get("mobile") if isinstance(report.get("mobile"), dict) else {}

    def num(key, high):
        v = m.get(key)
        return v if isinstance(v, (int, float)) and not isinstance(v, bool) and 0 <= v <= high else None

    def text(key, n=60):
        v = m.get(key)
        return str(v)[:n] if isinstance(v, str) and v.strip() else None

    clean = {"model": text("model"), "model_name": text("model_name"), "device_name": text("device_name", 80),
             "passcode": m.get("passcode") if isinstance(m.get("passcode"), bool) else None,
             "biometry": text("biometry", 20), "battery_level": num("battery_level", 1),
             "battery_state": text("battery_state", 20),
             "low_power": m.get("low_power") if isinstance(m.get("low_power"), bool) else None,
             "app_version": text("app_version", 30) if APP_VERSION_RE.match(str(m.get("app_version") or "")) else None,
             "via": text("via", 20)}
    out = dict(report)
    out["mobile"] = {k: v for k, v in clean.items() if v is not None}
    out.pop("disks", None)        # freier Speicher: Apple erlaubt das Versenden nicht (siehe docs/ios.md)
    out.setdefault("packages", [])
    out.setdefault("updates", [])
    out["mobile_push"] = {"token": text("push_token", 200), "env": text("push_env", 20)}
    return out


def take_push(db: Database, host_id: str, report: dict) -> None:
    push = report.get("mobile_push") or {}
    token = str(push.get("token") or "")
    if token and re.match(r"^[0-9a-fA-F]{32,200}$", token):
        env = "sandbox" if push.get("env") == "sandbox" else "production"
        db.set_setting(f"mobile_push:{host_id}", json.dumps({"token": token, "env": env}))


def push_target(db: Database, host_id: str) -> dict | None:
    try:
        p = json.loads(db.get_setting(f"mobile_push:{host_id}") or "null")
    except ValueError:
        p = None
    return p if isinstance(p, dict) and p.get("token") else None


def remind(db: Database, host: dict, user: str) -> str:
    """Erinnerung per Apple Push ans Gerät – ohne Inhalt (die App zeigt die offenen Punkte). -> "" oder Fehler."""
    from . import apppush
    target = push_target(db, host["id"])
    if not target:
        return "Das Gerät hat noch kein Push-Token gemeldet (App einmal öffnen und Mitteilungen erlauben)"
    cfg = apppush.load(db)
    if not apppush.active(cfg):
        return "Apple Push ist nicht eingerichtet (Verwaltung → App-Geräte → Apple Push)"
    body = {"aps": {"alert": {"title-loc-key": "DEVICE_REMIND_TITLE", "loc-key": "DEVICE_REMIND_BODY"},
                    "sound": "default", "thread-id": "syschecker-device"}, "sc": {"device": 1}}
    url = f"{apppush.HOSTS.get(target['env'], apppush.HOSTS['production'])}/3/device/{target['token']}"
    headers = {"authorization": f"bearer {apppush.provider_token(cfg)}", "apns-topic": cfg["bundle_id"],
               "apns-push-type": "alert", "apns-priority": "10"}
    try:
        status, reason = apppush.transport(url, headers, json.dumps(body, separators=(",", ":")).encode())
    except Exception as e:  # noqa: BLE001
        status, reason = 0, f"nicht erreichbar: {e}"
    if reason in apppush.GONE:
        db.execute("DELETE FROM settings WHERE key = ?", (f"mobile_push:{host['id']}",))
    db.audit(user, "mobile.remind", host.get("hostname") or host["id"])
    return "" if status == 200 else f"Apple Push: {status} {reason}".strip()


def scheduled_task(db: Database):
    """Feed alle 12 h auffrischen; Geräte, die sich nicht melden, regelmäßig neu bewerten (sonst fiele das nie auf)."""
    last = {"eval": 0.0}

    def mobile_tick(at: float) -> None:
        if not db.one("SELECT 1 AS x FROM hosts WHERE os_id IN ('ios', 'ipados') LIMIT 1"):
            return
        fd = feed(db)
        if at - max(fd.get("fetched_at") or 0, fd.get("tried_at") or 0) >= FEED_EVERY:
            refresh_feed(db)
        if at - last["eval"] < 3600:
            return
        last["eval"] = at
        from . import health
        for h in db.query("SELECT id, hostname, facts_json FROM hosts WHERE os_id IN ('ios', 'ipados') "
                          "AND last_report IS NOT NULL"):
            try:
                health.update(db, {"id": h["id"], "hostname": h["hostname"]}, json.loads(h["facts_json"] or "{}"),
                              notifier, at)
            except (TypeError, KeyError, ValueError, AttributeError):
                continue
    return mobile_tick
