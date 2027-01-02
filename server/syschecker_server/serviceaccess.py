"""Dienstzugang: ein eingeschränktes Linux-Konto, mit dem ein anderes System per SSH genau einen Befehl ausführt.

Der Server verwaltet nur einzelne, geprüfte Felder; Schlüsselzeile und sudo-Regel baut der Agent selbst und prüft
dort alles noch einmal (agent: access_spec). Der Ablauf auf einem Host: prüfen (Job „check“, liest nur) -> Vorschau ->
anwenden, und zwar nur, wenn sich der Stand seit der Vorschau nicht geändert hat.

Der Inhalt eines Skripts steht nie in einem Job: Er liegt bei der Prüfung (höchstens einen Tag) bzw. im Profil oder
Bauplan und wird erst bei der Übergabe an den Agent eingesetzt (expand).
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import re

from .db import PVE_REASON, Database, _num, _str, now
from .hostactions import ActionError
from .hostplan import PACKAGE_RE, RESERVED_USERS, PlanError, ssh_fingerprint
from .plural import count as pl_count

MIN_AGENT = "0.11.39"
HEAD = "#syschecker-service-access 1 "           # Ergebniszeile des Agents (JSON), siehe agent: ACCESS_HEAD
FORMAT, VERSION = "syschecker-service-access", 1  # Vorlage, siehe docs/dienstzugang.md
SCRIPT_MAX = 64 * 1024
TEMPLATE_MAX = 256 * 1024
MAX_ENTRIES = 20
NAME_RE = re.compile(r"[a-z_][a-z0-9_-]{0,31}")
PATH_RE = re.compile(r"/usr/local/(sbin|bin)/[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
FROM_RE = re.compile(r"[0-9A-Fa-f:.]{2,45}(/[0-9]{1,3})?")
KEY_RE = re.compile(r"(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com|"
                    r"sk-ecdsa-sha2-nistp256@openssh\.com)[ \t]+([A-Za-z0-9+/=]{20,12000})(?:[ \t]+(.*))?")
FIELDS = ("name", "comment", "ssh_keys", "from", "path", "sudo", "pass_original_command", "sha256", "script")
# Abweichungen, die der Agent meldet und die mehr erlauben als gewollt
OPEN_CODES = ("key_open", "script_open", "group")


# --------------------------------------------------------------------------
# Prüfen der Angaben (dieselben Regeln wie im Agent, tests/test_service_access.py vergleicht beide)
# --------------------------------------------------------------------------

def _printable(value, label: str, limit: int) -> str:
    text = str(value or "").strip()
    if len(text) > limit or not text.isprintable():
        raise PlanError(f"{label}: höchstens {limit} Zeichen, eine Zeile, keine Steuerzeichen")
    return text


def _key(raw) -> str:
    m = KEY_RE.fullmatch(raw.strip(" \t")) if isinstance(raw, str) else None
    try:
        blob = base64.b64decode(m.group(2), validate=True) if m else b""
    except ValueError:
        blob = b""
    kind = m.group(1).encode() if m else b""
    if not m or blob[:4 + len(kind)] != len(kind).to_bytes(4, "big") + kind:
        raise PlanError(f"Ungültiger SSH-Schlüssel (nur „Typ Schlüssel Kommentar“, ohne Optionen): {str(raw)[:40]!r}")
    note = _printable(m.group(3), "Kommentar am SSH-Schlüssel", 100)
    return " ".join(x for x in (m.group(1), base64.b64encode(blob).decode(), note) if x)


def _sender(raw) -> str:
    if not isinstance(raw, str) or not FROM_RE.fullmatch(raw):
        raise PlanError(f"Ungültiger Absender: {raw!r}")
    try:
        net = ipaddress.ip_network(raw)
    except ValueError:
        raise PlanError(f"Ungültiger Absender: {raw} (Adresse oder Netz, z. B. 192.0.2.10 oder 192.0.2.0/24)")
    if net.prefixlen == 0:
        raise PlanError(f"Absender {raw} erlaubt jede Adresse – dann das Feld leer lassen")
    return str(net.network_address) if net.num_addresses == 1 else str(net)


def normalize(raw) -> dict:
    """Angaben eines Dienstzugangs prüfen und in eine feste Form bringen. Wirft PlanError."""
    if not isinstance(raw, dict):
        raise PlanError("Dienstzugang: Angaben fehlen")
    unknown = sorted(str(k) for k in raw if k not in FIELDS)
    if unknown:
        raise PlanError(f"Dienstzugang: unbekannte Felder: {', '.join(unknown)[:200]}")
    name = raw.get("name")
    if not isinstance(name, str) or not NAME_RE.fullmatch(name):
        raise PlanError(f"Ungültiger Kontoname: {name!r}")
    if name in RESERVED_USERS:
        raise PlanError(f"{name} ist ein Systemkonto und kann nicht verwaltet werden")
    path = raw.get("path")
    if not isinstance(path, str) or not PATH_RE.fullmatch(path) or ".." in path:
        raise PlanError("Befehl: nur ein Pfad direkt unter /usr/local/sbin oder /usr/local/bin, ohne Argumente")
    if path.rsplit("/", 1)[1].startswith("syschecker"):
        raise PlanError("Befehl: Programme von syschecker selbst sind nicht erlaubt")
    for flag in ("sudo", "pass_original_command"):
        if not isinstance(raw.get(flag, False), bool):
            raise PlanError(f"{flag}: nur true oder false")
    keys = raw.get("ssh_keys")
    if not isinstance(keys, list) or not 1 <= len(keys) <= 10:
        raise PlanError("1 bis 10 SSH-Schlüssel angeben")
    unique: dict[str, str] = {}
    for k in map(_key, keys):
        unique.setdefault(k.split()[1], k)
    senders = raw.get("from") or []
    if not isinstance(senders, list) or len(senders) > 20:
        raise PlanError("Absender: Liste mit höchstens 20 Einträgen")
    sha = raw.get("sha256") or ""
    if not isinstance(sha, str) or (sha and not re.fullmatch(r"[0-9a-f]{64}", sha)):
        raise PlanError("SHA-256: 64 Zeichen 0-9 und a-f")
    script = raw.get("script") or ""
    if script:
        try:
            data = script.encode("utf-8") if isinstance(script, str) else b""
        except UnicodeEncodeError:
            data = b""
        if not data.startswith(b"#!/") or b"\0" in data or b"\r" in data or len(data) > SCRIPT_MAX:
            raise PlanError(f"Skript: Text mit „#!/…“ in der ersten Zeile, Zeilenenden wie unter Linux, höchstens "
                            f"{SCRIPT_MAX // 1024} KB")
        if not sha or hashlib.sha256(data).hexdigest() != sha:
            raise PlanError("Skript: SHA-256 fehlt oder passt nicht zum Inhalt")
    spec = {"name": name, "comment": _printable(raw.get("comment"), "Kommentar", 100),
            "ssh_keys": list(unique.values()), "from": list(dict.fromkeys(_sender(f) for f in senders)),
            "path": path, "sudo": raw.get("sudo", False),
            "pass_original_command": raw.get("pass_original_command", False), "sha256": sha, "script": script}
    if sum(len(f) + 1 for f in spec["from"]) + max(len(k) for k in spec["ssh_keys"]) + len(path) > 7900:
        raise PlanError("Schlüsselzeile zu lang für sshd – weniger Absender oder einen kürzeren Schlüssel verwenden")
    return spec


def _packages(value) -> list[str]:
    pkgs = value or []
    if not isinstance(pkgs, list) or len(pkgs) > 20 or \
            any(not isinstance(p, str) or not PACKAGE_RE.fullmatch(p) or len(p) > 128 for p in pkgs):
        raise PlanError("Pakete: Liste mit höchstens 20 Paketnamen")
    return list(dict.fromkeys(pkgs))


def normalize_entry(raw) -> dict:
    """Eintrag in Profil oder Bauplan: Angaben plus Pakete, die das Skript braucht."""
    raw = dict(raw) if isinstance(raw, dict) else raw
    pkgs = _packages(raw.pop("packages", None)) if isinstance(raw, dict) else []
    return dict(normalize(raw), packages=pkgs)


def unmask(entries: list, old) -> list:
    """Ein maskiert zurückgeschicktes Skript („***“) behält seinen Inhalt, solange die SHA-256 dieselbe ist."""
    before = {e.get("name"): e for e in old or []}
    out = []
    for raw in entries:
        if isinstance(raw, dict) and raw.get("script") == "***":
            kept = before.get(raw.get("name")) or {}
            raw = dict(raw, script=kept.get("script", "") if kept.get("sha256") == raw.get("sha256") else "")
        out.append(raw)
    return out


def normalize_entries(entries, users=(), old=()) -> list[dict]:
    """Liste in Profil oder Bauplan. ``users`` = Namen normaler Benutzer dort; ``old`` = bisheriger Stand (unmask)."""
    if entries in (None, ""):
        return []
    if not isinstance(entries, list) or len(entries) > MAX_ENTRIES:
        raise PlanError(f"Dienstzugänge: Liste mit höchstens {MAX_ENTRIES} Einträgen")
    out = [normalize_entry(e) for e in unmask(entries, old)]
    names = [e["name"] for e in out]
    if len(names) != len(set(names)):
        raise PlanError("Dienstzugänge: Jeder Kontoname darf nur einmal vorkommen")
    both = sorted(set(names) & set(users))
    if both:
        raise PlanError(f"{', '.join(both)} ist schon ein normaler Benutzer – für den Dienstzugang einen anderen Namen "
                        "wählen")
    return out


def _unique_object(pairs):
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise PlanError("Vorlage: Ein Feld kommt doppelt vor")
    return dict(pairs)


def parse_template(data) -> dict:
    """Vorlage (JSON-Text oder Objekt) streng prüfen -> {"spec", "packages", "files"}. Speichert nichts.
    „files“ zeigt syschecker nur an; angelegt werden sie nicht."""
    if isinstance(data, str):
        if len(data) > TEMPLATE_MAX:
            raise PlanError(f"Vorlage: höchstens {TEMPLATE_MAX // 1024} KB")
        try:
            data = json.loads(data, object_pairs_hook=_unique_object)
        except PlanError:
            raise
        except (ValueError, RecursionError):
            raise PlanError("Vorlage: kein gültiges JSON – vollständig kopiert?")
    if not isinstance(data, dict) or data.get("format") != FORMAT:
        raise PlanError(f"Vorlage: kein Dienstzugang (erwartet „format“: „{FORMAT}“)")
    if data.get("version") != VERSION or isinstance(data.get("version"), bool):
        raise PlanError(f"Vorlage: Version {str(data.get('version'))[:20]} kennt dieser Server nicht (erwartet {VERSION})")

    def fields(obj, allowed: tuple, where: str) -> dict:
        if not isinstance(obj, dict):
            raise PlanError(f"Vorlage: {where} fehlt oder hat einen falschen Aufbau")
        unknown = sorted(str(k)[:40] for k in obj if k not in allowed)
        if unknown:
            raise PlanError(f"Vorlage: unbekanntes Feld in {where}: {', '.join(unknown)[:200]}")
        return obj
    fields(data, ("format", "version", "name", "comment", "packages", "ssh_keys", "from", "command", "files"), "Vorlage")
    cmd = fields(data.get("command"), ("path", "sudo", "pass_original_command", "sha256", "script"), "command")
    if not isinstance(data.get("comment") or "", str):
        raise PlanError("Vorlage: comment ist kein Text")
    for key in ("ssh_keys", "from", "packages", "files"):
        if not isinstance(data.get(key, []), list):
            raise PlanError(f"Vorlage: {key} muss eine Liste sein")
    spec = normalize({**{k: data[k] for k in ("name", "comment", "ssh_keys", "from") if k in data}, **cmd})
    files = []
    for f in data.get("files") or []:
        fields(f, ("path", "content", "only_if_missing"), "files")
        path, content = f.get("path"), f.get("content", "")
        if not isinstance(path, str) or not path.startswith("/") or len(path) > 300 or not path.isprintable() \
                or not isinstance(content, str) or len(content) > SCRIPT_MAX \
                or not isinstance(f.get("only_if_missing", True), bool):
            raise PlanError("Vorlage: files braucht je Eintrag path (absoluter Pfad) und content (Text)")
        files.append({"path": path, "content": content, "only_if_missing": f.get("only_if_missing", True)})
    if len(files) > MAX_ENTRIES:
        raise PlanError(f"Vorlage: höchstens {MAX_ENTRIES} Dateien")
    return {"spec": spec, "packages": _packages(data.get("packages")), "files": files}


def install_command(spec: dict) -> str:
    """Befehl, den jemand einmal als root auf dem Host ausführt, um das Skript abzulegen."""
    put = "install -o root -g root -m 0755"
    if not spec.get("script"):
        return f"{put} {spec['path'].rsplit('/', 1)[1]} {spec['path']}"
    text = base64.encodebytes(spec["script"].encode()).decode()       # 76 Zeichen je Zeile: passt in jedes Terminal
    return f"base64 -d <<'ENDE' | {put} /dev/stdin {spec['path']}\n{text}ENDE\nsha256sum {spec['path']}"


def without_script(spec: dict) -> dict:
    return {k: v for k, v in spec.items() if k not in ("script", "packages")}


def audit_text(spec: dict) -> str:
    """Für das Audit-Log: was erlaubt wird, aber nie der Inhalt des Skripts."""
    return (f"{spec['name']}: {'sudo ' if spec['sudo'] else ''}{spec['path']}, {pl_count(len(spec['ssh_keys']), 'SSH-Key|SSH-Keys')}"
            + (f", von {', '.join(spec['from'])}" if spec["from"] else "")
            + (f", SHA-256 {spec['sha256']}" if spec["sha256"] else ""))


# --------------------------------------------------------------------------
# Meldungen des Agents
# --------------------------------------------------------------------------

def _texts(value, limit: int = 50, size: int = 500) -> list[str]:
    return [_str(v, size) for v in (value if isinstance(value, list) else []) if isinstance(v, str)][:limit]


def clean_inventory(report: dict) -> dict:
    """Gemeldete Dienstzugänge typgerecht übernehmen. None = der Agent kennt die Funktion noch nicht."""
    raw = report.get("service_access")
    if not isinstance(raw, list):
        return {"service_access": None, "service_scripts": None}
    out = []
    for e in raw[:200]:
        if not isinstance(e, dict) or not isinstance(e.get("name"), str) or not isinstance(e.get("path"), str):
            continue
        out.append({"name": _str(e["name"], 40), "comment": _str(e.get("comment"), 100), "path": _str(e["path"], 200),
                    "sudo": e.get("sudo") is True, "pass_original_command": e.get("pass_original_command") is True,
                    "from": _texts(e.get("from"), 20, 60), "ssh_keys": _texts(e.get("ssh_keys"), 10, 12500),
                    "fingerprints": _texts(e.get("fingerprints"), 10, 100), "sha256": _str(e.get("sha256"), 64),
                    "confirmed_sha256": _str(e.get("confirmed_sha256"), 64),
                    "script_installed": e.get("script_installed") is True, "fix": _str(e.get("fix"), 500),
                    "problems": [{"code": _str(p.get("code"), 30), "text": _str(p.get("text"), 500)}
                                 for p in (e.get("problems") if isinstance(e.get("problems"), list) else [])
                                 if isinstance(p, dict)][:20]})
    return {"service_access": out, "service_scripts": report.get("service_scripts") is True}


def _clean_result(raw) -> dict | None:
    if not isinstance(raw, dict) or not isinstance(raw.get("name"), str):
        return None
    script = raw.get("script") if isinstance(raw.get("script"), dict) else {}
    return {
        **{k: _str(raw.get(k), 300) for k in ("name", "home", "gecos", "sudo_file", "sudo_rule", "waiting", "expect",
                                              "action")},
        "managed": raw.get("managed") is True, "ok": raw.get("ok") is True, "uid": _num(raw.get("uid")),
        "key_lines": _texts(raw.get("key_lines"), 10, 9000),
        "remove_keys": [{**{k: _str(r.get(k), 300) for k in ("file", "type", "fingerprint", "comment", "options")},
                         "same": r.get("same") is True}
                        for r in (raw.get("remove_keys") if isinstance(raw.get("remove_keys"), list) else [])
                        if isinstance(r, dict)][:50],
        "script": {**{k: _str(script.get(k), 500) for k in ("sha256", "problem", "fix", "action")},
                   "exists": script.get("exists") is True, "allowed": script.get("allowed") is True,
                   "diff": _str(script.get("diff"), 21000)},
        **{k: _texts(raw.get(k)) for k in ("blockers", "confirm", "warnings", "changes")}}


def take_result(db: Database, host_id: str, job_id: int, output: str) -> str:
    """Ergebniszeile des Agents aus der Ausgabe nehmen und bei der Prüfung ablegen. -> Ausgabe ohne diese Zeile
    (sie enthält den Unterschied zum alten Skript, den nur Admins sehen sollen)."""
    lines, result = [], None
    for line in (output or "").split("\n"):
        if line.startswith(HEAD):
            try:
                result = _clean_result(json.loads(line[len(HEAD):]))
            except (ValueError, RecursionError):
                result = None
        else:
            lines.append(line)
    job = db.one("SELECT params_json FROM jobs WHERE id = ? AND host_id = ? AND type = 'service_access'", (job_id, host_id))
    params = json.loads(job["params_json"] or "{}") if job else {}
    if params.get("check") and result:
        row = db.one("SELECT spec_json FROM service_access_checks WHERE id = ? AND host_id = ?", (params["check"], host_id))
        if row and params.get("action") == "check":
            db.execute("UPDATE service_access_checks SET result_json = ? WHERE id = ?", (json.dumps(result), params["check"]))
        elif row and result["ok"]:                          # erledigt: Skript und Unterschied nicht länger aufheben
            db.execute("UPDATE service_access_checks SET spec_json = ?, result_json = ? WHERE id = ?",
                       (json.dumps(without_script(json.loads(row["spec_json"]))),
                        json.dumps(dict(result, script=dict(result["script"], diff=""))), params["check"]))
    return "\n".join(lines)


def expand(db: Database, host: dict, job: dict) -> dict:
    """Bei der Übergabe an den Agent das Skript einsetzen – im Job selbst steht nur die SHA-256."""
    p = job.get("params") or {}
    if job.get("type") != "service_access" or not p.get("script_from"):
        return job
    spec, script = p.get("spec") or {}, ""
    if p["script_from"] == "check":
        row = db.one("SELECT spec_json FROM service_access_checks WHERE id = ? AND host_id = ?", (p.get("check"), host["id"]))
        script = json.loads(row["spec_json"]).get("script", "") if row else ""
    else:
        for e in host_desired(db, host):
            if e["name"] == spec.get("name") and e["sha256"] == spec.get("sha256"):
                script = e["script"]
    return dict(job, params=dict(p, spec=dict(spec, script=script))) if script else job


def reported(host: dict) -> list[dict]:
    facts = host.get("facts") if isinstance(host.get("facts"), dict) else {}
    return facts.get("service_access") or []


def everywhere(db: Database) -> dict[tuple, str]:
    """(Host, Konto) -> Befehl, für alle gemeldeten Dienstzugänge (Kontenübersicht)."""
    out = {}
    for r in db.query("SELECT id, facts_json FROM hosts WHERE facts_json LIKE ?", ('%"service_access": [{%',)):
        for e in reported({"facts": json.loads(r["facts_json"])}):
            out[(r["id"], e["name"])] = e["path"]
    return out


def names(host: dict) -> set[str]:
    return {e["name"] for e in reported(host)}


def supported(host: dict) -> str:
    """Leer = geht; sonst der Grund, warum es diesen Baustein auf dem Host nicht gibt."""
    from .signing import version_tuple
    if host.get("pve_node"):
        return PVE_REASON
    if host.get("os_id") in ("windows", "macos"):
        return "Dienstzugänge gibt es nur unter Linux"
    if version_tuple(host.get("agent_version") or "") < version_tuple(MIN_AGENT):
        return f"Dafür braucht der Host den Agent ab Version {MIN_AGENT} (hat {host.get('agent_version') or '?'})"
    return ""


# --------------------------------------------------------------------------
# Auf einem Host: prüfen, anwenden, entfernen
# --------------------------------------------------------------------------

def _require(host: dict) -> None:
    reason = supported(host)
    if reason:
        raise ActionError(reason, 409)


def _job(db: Database, host: dict, params: dict, user: str) -> int:
    return db.create_job(host["id"], "service_access", dict(params, min_agent=MIN_AGENT), created_by=user, immediate=True)


def _store(db: Database, host: dict, spec: dict, packages: list[str], user: str) -> int:
    return int(db.execute("INSERT INTO service_access_checks(host_id, spec_json, packages_json, result_json, created_by, "
                          "created_at) VALUES(?, ?, ?, '', ?, ?)",
                          (host["id"], json.dumps(spec), json.dumps(packages), user, now())).lastrowid)


def _params(action: str, cid: int, spec: dict, **extra) -> dict:
    return {"action": action, "check": cid, "spec": without_script(spec),
            **({"script_from": "check"} if spec.get("script") else {}), **extra}


def start_check(db: Database, host: dict, raw: dict, user: str, packages=None) -> dict:
    """Prüfung starten (ändert nichts auf dem Host). -> {"check", "job_id"}"""
    _require(host)
    spec, pkgs = normalize(raw), _packages(packages)
    cid = _store(db, host, spec, pkgs, user)
    job_id = _job(db, host, _params("check", cid, spec), user)
    db.execute("UPDATE service_access_checks SET job_id = ? WHERE id = ?", (job_id, cid))
    db.audit(user, "service_access.check", f"{host['hostname']}: {audit_text(spec)}")
    return {"check": cid, "job_id": job_id}


def get_check(db: Database, host: dict, cid: int) -> dict:
    """Stand einer Prüfung: state = running | failed | ready | blocked | waiting | applied."""
    row = db.one("SELECT * FROM service_access_checks WHERE id = ? AND host_id = ?", (cid, host["id"]))
    if not row:
        raise ActionError("Diese Prüfung gibt es nicht mehr (sie gilt einen Tag) – bitte neu prüfen", 404)
    spec = json.loads(row["spec_json"])
    result = json.loads(row["result_json"]) if row["result_json"] else None
    job = db.get_job(row["job_id"]) if row["job_id"] else None
    applied = db.get_job(row["apply_job_id"]) if row["apply_job_id"] else None
    if applied and applied["status"] != "cancelled":
        state = "applied"
    elif result:
        state = "blocked" if result["blockers"] else "waiting" if result["waiting"] else "ready"
    else:
        state = "running" if job and job["status"] in ("pending", "running") else "failed"
    pkgs = json.loads(row["packages_json"] or "[]")
    fix = result["script"]["fix"] if result else ""
    return {"id": cid, "state": state, "spec": spec, "packages": pkgs, "missing_packages": _missing(db, host, pkgs),
            "result": result, "job_id": row["job_id"], "job_status": job["status"] if job else "",
            "job_output": (job.get("output") or "")[-2000:] if job and state == "failed" else "",
            "apply_job_id": row["apply_job_id"], "apply_status": applied["status"] if applied else "",
            "apply_output": (applied.get("output") or "")[-2000:] if applied and applied["status"] == "failed" else "",
            "command": install_command(spec) if state == "waiting" else fix, "created_at": row["created_at"]}


def _missing(db: Database, host: dict, pkgs: list[str]) -> list[str]:
    if not pkgs:
        return []
    from .pkgcatalog import resolve
    have = {r["name"] for r in db.query("SELECT name FROM packages WHERE host_id = ?", (host["id"],))}
    return [p for p in pkgs if resolve(db, host.get("pkg_manager"), [p])[0] not in have]


def recheck(db: Database, host: dict, cid: int, user: str, install: bool = False) -> dict:
    """Mit denselben Angaben neu prüfen; install=True installiert vorher die fehlenden Pakete."""
    old, job_id = get_check(db, host, cid), None
    if install and old["missing_packages"]:
        from .api import validate_job
        from .scheduling import update_lock_reason
        reason = update_lock_reason(host, "install", explicit=True)
        if reason:
            raise ActionError(f"Paketänderungen gesperrt: {reason}", 409)
        params = validate_job("install", {"packages": old["missing_packages"]}, db)
        _require(host)
        job_id = db.create_job(host["id"], "install", params, created_by=user, immediate=True)
        db.audit(user, "job.create", f"#{job_id} install auf {host['hostname']}")
    return dict(start_check(db, host, old["spec"], user, old["packages"]), install_job_id=job_id)


def apply_check(db: Database, host: dict, cid: int, user: str) -> dict:
    """Geprüften Stand anwenden. Der Agent lehnt ab, wenn sich seit der Prüfung etwas geändert hat."""
    _require(host)
    c = get_check(db, host, cid)
    if c["state"] != "ready":
        raise ActionError({"running": "Die Prüfung läuft noch", "waiting": "Das Skript fehlt noch auf dem Host",
                           "applied": "Diese Prüfung wurde schon angewendet – bitte neu prüfen",
                           "blocked": "So geht es nicht – erst die Hinweise aus der Prüfung beheben",
                           "failed": "Die Prüfung ist fehlgeschlagen – bitte neu prüfen"}[c["state"]], 409)
    job_id = _job(db, host, _params("apply", cid, c["spec"], expect=c["result"]["expect"]), user)
    db.execute("UPDATE service_access_checks SET apply_job_id = ? WHERE id = ?", (job_id, cid))
    db.audit(user, "service_access.apply", f"{host['hostname']}: {audit_text(c['spec'])} (#{job_id})")
    return {"check": cid, "job_id": job_id}


def apply_direct(db: Database, host: dict, raw: dict, user: str) -> dict:
    """Ohne Vorschau anwenden (API): Der Agent ersetzt dabei nichts Fremdes und meldet stattdessen, was zu klären ist."""
    _require(host)
    spec = normalize(raw)
    cid = _store(db, host, spec, [], user)
    job_id = _job(db, host, _params("apply", cid, spec), user)
    db.execute("UPDATE service_access_checks SET job_id = ?, apply_job_id = ? WHERE id = ?", (job_id, job_id, cid))
    db.audit(user, "service_access.apply", f"{host['hostname']}: {audit_text(spec)} (#{job_id})")
    return {"check": cid, "job_id": job_id}


def remove(db: Database, host: dict, name: str, remove_script: bool, user: str) -> int:
    _require(host)
    if not isinstance(name, str) or not NAME_RE.fullmatch(name):
        raise PlanError(f"Ungültiger Kontoname: {name!r}")
    if name not in names(host):
        raise ActionError(f"Einen Dienstzugang {name} gibt es auf diesem Host nicht", 404)
    job_id = _job(db, host, {"action": "remove", "name": name, **({"remove_script": True} if remove_script else {})}, user)
    db.audit(user, "service_access.remove", f"{host['hostname']}: {name}{' mit Skript' if remove_script else ''} (#{job_id})")
    return job_id


# --------------------------------------------------------------------------
# Profil und Bauplan
# --------------------------------------------------------------------------

def desired(profile: dict | None, plan: dict | None) -> list[dict]:
    """Dienstzugänge aus dem Profil, ergänzt um die aus dem Bauplan (gleicher Name: das Profil gilt)."""
    merged: dict[str, dict] = {}
    for source, entries in (("Profil", ((profile or {}).get("install") or {}).get("service_access")),
                            ("Bauplan", (plan or {}).get("service_access"))):
        for raw in entries if isinstance(entries, list) else []:
            try:
                e = normalize_entry(raw)
            except PlanError:
                continue
            merged.setdefault(e["name"], dict(e, source=source))
    return list(merged.values())


def host_desired(db: Database, host: dict) -> list[dict]:
    row = db.plan_for_host(host["id"])
    plan = row["plan"] if row else None
    return desired(db.get_profile(host.get("profile") or (plan or {}).get("profile") or ""), plan)


def desired_job(entry: dict) -> dict:
    """Job-Angaben für Profil und Bauplan: Fehlt nur das Skript, wartet der Zugang, der Rest läuft weiter."""
    return {"action": "apply", "spec": {k: v for k, v in without_script(entry).items() if k in FIELDS}, "wait": True,
            "min_agent": MIN_AGENT, **({"script_from": "desired"} if entry.get("script") else {})}


def _same_keys(a: list[str], b: list[str]) -> bool:
    return {ssh_fingerprint(k) for k in a} == {ssh_fingerprint(k) for k in b}


def compare(db: Database, host: dict, entries: list[dict]) -> list[dict]:
    """Soll-Ist-Vergleich je Dienstzugang: {name, path, source, ok, problems, waiting, command}"""
    if not entries:
        return []
    have, reason, out = {e["name"]: e for e in reported(host)}, supported(host), []
    waiting = _waiting(db, host) if not reason else set()
    for e in entries:
        ist, problems, wait = have.get(e["name"]), [], False
        if reason:
            problems.append(reason)
        elif not ist:
            wait = e["name"] in waiting
            problems.append("wartet auf das Skript" if wait else "fehlt")
        else:
            for key, label in (("path", "anderer Befehl"), ("sudo", "sudo weicht ab"),
                               ("pass_original_command", "Weitergabe der Anfrage weicht ab")):
                if ist[key] != e[key]:
                    problems.append(label)
            if set(ist["from"]) != set(e["from"]):
                problems.append("andere Absender")
            if not _same_keys(ist["ssh_keys"], e["ssh_keys"]):
                problems.append("andere SSH-Schlüssel")
            if e["sha256"] and ist["sha256"] and ist["sha256"] != e["sha256"]:
                problems.append("das Skript hat einen anderen Inhalt")
            problems += [p["text"] for p in ist["problems"]]
        out.append({"name": e["name"], "path": e["path"], "source": e["source"], "ok": not problems,
                    "problems": problems, "waiting": wait, "command": install_command(e) if wait else ""})
    return out


def _waiting(db: Database, host: dict) -> set[str]:
    """Zugänge, deren letzter Auftrag nur am fehlenden Skript hing (der Agent meldet das im Text des Jobs)."""
    last: dict[str, bool] = {}
    for r in db.query("SELECT params_json, output FROM jobs WHERE host_id = ? AND type = 'service_access' AND "
                      "status IN ('success', 'failed') ORDER BY id DESC LIMIT 100", (host["id"],)):
        p = json.loads(r["params_json"] or "{}")
        name = (p.get("spec") or {}).get("name") or p.get("name")
        if name and p.get("action") != "check":
            last.setdefault(name, (r["output"] or "").startswith(f"Dienstzugang {name} wartet auf das Skript"))
    return {n for n, w in last.items() if w}


def apply_desired(db: Database, host: dict, cmp: list[dict], user: str) -> list[int]:
    """Abweichende Dienstzugänge aus Profil und Bauplan einrichten."""
    _require(host)
    todo = {c["name"] for c in cmp if not c["ok"]}
    out = []
    for e in host_desired(db, host):
        if e["name"] in todo:
            out.append(db.create_job(host["id"], "service_access", desired_job(e), created_by=user, immediate=True))
            db.audit(user, "service_access.apply", f"{host['hostname']}: {audit_text(e)} (#{out[-1]}, {e['source']})")
    return out
