"""Proxmox-VE-Anbindung: VMs aus einem Cloud-Init-Template klonen, konfigurieren und starten.

Authentifizierung per API-Token (Datacenter → Permissions → API Tokens). Benötigte Rechte auf dem Pfad
/ (bzw. Pool/Storage): VM.Allocate, VM.Clone, VM.Config.*, VM.PowerMgmt, Datastore.AllocateSpace,
Datastore.Audit, SDN.Use (bei SDN), Sys.Audit.

TLS: Proxmox nutzt meist ein selbst signiertes Zertifikat. Unterstützt werden: Prüfung gegen eine CA,
Fingerprint-Pinning (SHA-256 des Server-Zertifikats) oder – nicht empfohlen – keine Prüfung.

Cluster: Eine Umgebung kann mehrere Node-Adressen haben (``url`` + ``fallback_urls``). Ist eine nicht erreichbar,
wird die nächste versucht; die zuletzt erreichbare wird zuerst genommen. Im Cluster passt dazu der CA-Modus mit der
Cluster-CA (/etc/pve/pve-root-ca.pem), die alle Node-Zertifikate signiert hat – beim Fingerprint-Pinning braucht
jeder Node seinen eigenen Fingerprint (mehrere Fingerprints sind erlaubt).
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import logging
import re
import secrets
import ssl
import threading
import time
from urllib.parse import quote, urlencode, urlsplit

from . import hostplan, runlock, tlsctx
from .db import Database

log = logging.getLogger("syschecker.proxmox")

DEFAULT_CONFIG = {"url": "", "fallback_urls": "", "token_id": "", "token_secret": "", "tls_mode": "fingerprint", "fingerprint": "",
                  "ca_pem": "", "node": "", "storage": "", "bridge": "vmbr0", "snippet_storage": "local",
                  "snippet_name": "syschecker-firstboot.yaml",
                  "backup_storage": "",   # leer = erster Backup-Storage des Nodes
                  "stage": "prod",        # Zweck der Umgebung: prod | test | dev
                  "node_stages": ""}      # abweichende Nodes, je Zeile „pve-test = test“

STAGES = {"prod": "Produktion", "test": "Test", "dev": "Entwicklung"}


UNREACHABLE_GRACE = 300       # so lange darf Proxmox beim Warten auf eine Aufgabe kurz weg sein


class ProxmoxError(Exception):
    pass


# --------------------------------------------------------------------------
# Proxmox-Umgebungen (mehrere Cluster/Standorte)
# --------------------------------------------------------------------------

def _migrate(db: Database) -> None:
    """Einzelne Konfiguration aus Version 0.5/0.6 als Umgebung „Standard“ übernehmen."""
    raw = db.get_setting("proxmox_config")
    if raw and not db.one("SELECT id FROM proxmox_clusters LIMIT 1"):
        db.execute("INSERT INTO proxmox_clusters(name, config_json, created_at) VALUES('Standard', ?, ?)",
                   (raw, int(time.time())))
    if raw:
        db.execute("DELETE FROM settings WHERE key = 'proxmox_config'")


def _row(r: dict) -> dict:
    cfg = dict(DEFAULT_CONFIG)
    cfg.update(json.loads(r["config_json"] or "{}"))
    cfg.update(id=r["id"], name=r["name"])
    return cfg


def list_clusters(db: Database) -> list[dict]:
    _migrate(db)
    return [_row(r) for r in db.query("SELECT * FROM proxmox_clusters ORDER BY name")]


def get_cluster(db: Database, cluster_id: int | None = None) -> dict | None:
    """Umgebung nach ID; ohne ID die erste (Standard)."""
    clusters = list_clusters(db)
    if cluster_id:
        return next((c for c in clusters if c["id"] == int(cluster_id)), None)
    return clusters[0] if clusters else None


def save_cluster(db: Database, cfg: dict, cluster_id: int | None = None) -> int:
    data = {k: cfg.get(k, v) for k, v in DEFAULT_CONFIG.items()}
    name = (cfg.get("name") or "").strip()[:60] or "Standard"
    if cluster_id:
        db.execute("UPDATE proxmox_clusters SET name = ?, config_json = ? WHERE id = ?",
                   (name, json.dumps(data), cluster_id))
        return int(cluster_id)
    cur = db.execute("INSERT INTO proxmox_clusters(name, config_json, created_at) VALUES(?, ?, ?)",
                     (name, json.dumps(data), int(time.time())))
    return int(cur.lastrowid)


def delete_cluster(db: Database, cluster_id: int) -> None:
    db.execute("DELETE FROM proxmox_clusters WHERE id = ?", (cluster_id,))
    # an Profile gebundene Templates dieser Umgebung entfernen (eine neue Umgebung könnte die ID wieder bekommen)
    for p in db.list_profiles():
        tpls = (p.get("install") or {}).get("pve_templates") or {}
        if str(cluster_id) in tpls:
            tpls.pop(str(cluster_id))
            db.save_profile(p)


def load_config(db: Database, cluster_id: int | None = None) -> dict:
    """Konfiguration einer Umgebung (Standard: erste); leere Vorgabe, wenn noch keine existiert."""
    return get_cluster(db, cluster_id) or dict(DEFAULT_CONFIG, id=None, name="")


def configured(cfg: dict) -> bool:
    return bool(cfg.get("url") and cfg.get("token_id") and cfg.get("token_secret"))


class ClusterNameTaken(ValueError):
    pass


CLUSTER_NAME_RE = re.compile(r"^[\w .\-()äöüÄÖÜß]{1,60}$")
CLUSTER_FIELDS = ("url", "fallback_urls", "stage", "node_stages", "token_id", "tls_mode", "node", "storage", "bridge", "snippet_storage", "snippet_name",
                  "backup_storage")


def cluster_from_form(db: Database, form, cluster_id: int | None = None) -> dict:
    """Eingaben (Weboberfläche oder API) prüfen und mit der gespeicherten Umgebung zusammenführen – speichert nicht.

    Nur übergebene Felder ändern sich; ein leeres token_secret behält das gespeicherte. ValueError bei ungültigen
    Eingaben (ClusterNameTaken bei vergebenem Namen), ProxmoxError, wenn der angeforderte Fingerprint
    (fetch_fingerprint = "1") nicht abrufbar ist."""
    cfg = (get_cluster(db, cluster_id) if cluster_id else None) or dict(DEFAULT_CONFIG)
    name = str(form.get("name") or "").strip()
    if not name or not CLUSTER_NAME_RE.match(name):
        raise ValueError("Name der Umgebung fehlt oder enthält ungültige Zeichen (z. B. „Standort A“)")
    if any(c["name"] == name and c["id"] != cluster_id for c in list_clusters(db)):
        raise ClusterNameTaken("Name ist bereits vergeben")
    cfg["name"] = name
    for key in CLUSTER_FIELDS:
        if key in form:
            cfg[key] = str(form.get(key) or "").strip()
    if form.get("token_secret"):
        cfg["token_secret"] = str(form.get("token_secret")).strip()
    if "fingerprint" in form:
        cfg["fingerprint"] = "\n".join(fingerprints(form.get("fingerprint")))
    cfg["fallback_urls"] = "\n".join(u for u in re.split(r"[\s,]+", cfg.get("fallback_urls") or "")
                                     if u and u.rstrip("/") != cfg["url"].rstrip("/"))
    if "ca_pem" in form:
        cfg["ca_pem"] = str(form.get("ca_pem") or "").strip()
    if cfg["url"] and not cfg["url"].startswith("https://"):
        raise ValueError("URL muss mit https:// beginnen, z. B. https://pve.lan:8006")
    for u in cfg["fallback_urls"].split():
        if not re.match(r"^https://[^/\s]+/?$", u):
            raise ValueError(f"Weitere Node-Adresse „{u}“: https://name-oder-ip:8006 (eine je Zeile)")
    if cfg["token_id"] and not re.match(r"^[^@\s]+@[^!\s]+![A-Za-z0-9_.-]+$", cfg["token_id"]):
        raise ValueError("Token-ID im Format benutzer@realm!tokenname (z. B. root@pam!syschecker)")
    if cfg.get("stage") not in STAGES:
        cfg["stage"] = "prod"
    cfg["node_stages"] = "\n".join(f"{n} = {st}" for n, st in parse_node_stages(cfg.get("node_stages")).items())
    if cfg["tls_mode"] not in ("fingerprint", "ca", "none"):
        cfg["tls_mode"] = "fingerprint"
    if form.get("fetch_fingerprint") == "1" and cfg["url"]:
        found, errors = ProxmoxClient(cfg, timeout=10).peer_fingerprints()
        if not found:
            raise ProxmoxError("Fingerprint nicht abrufbar: " + "; ".join(errors))
        cfg["fingerprint"] = "\n".join(dict.fromkeys(found.values()))
        cfg["_fingerprint_errors"] = errors
    return cfg


def parse_node_stages(text) -> dict[str, str]:
    """„pve-test“ (= Test), „pve-dev = dev“ oder „pve9: Entwicklung“ je Zeile -> {Node: prod|test|dev}."""
    names = {v.lower(): k for k, v in STAGES.items()}
    out = {}
    for line in str(text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = re.split(r"\s*[=:]\s*|\s+", line, maxsplit=1)
        node, st = parts[0], (parts[1] if len(parts) > 1 else "").strip().lower() or "test"
        st = names.get(st, st)
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,62}", node) or st not in STAGES:
            raise ValueError(f"Zeile „{line}“: Node-Name und test, dev oder prod, z. B. „pve-test = test“")
        out[node] = st
    return out


def stage_of(cfg: dict, node: str = "") -> str:
    """Zweck eines Nodes: eigener Eintrag in node_stages, sonst der der Umgebung."""
    try:
        own = parse_node_stages(cfg.get("node_stages")).get(node or "")
    except ValueError:
        own = None
    return own or (cfg.get("stage") if cfg.get("stage") in STAGES else "prod")


def fingerprints(text) -> list[str]:
    """Fingerprints aus einem Eingabefeld (einer je Zeile, auch mit Komma/Leerzeichen getrennt), normiert AB:CD:…"""
    out = []
    for item in re.split(r"[\s,;]+", str(text or "").upper()):
        hexed = item.replace(":", "")
        if re.fullmatch(r"[0-9A-F]{64}", hexed):
            out.append(":".join(hexed[i:i + 2] for i in range(0, 64, 2)))
        elif item:
            out.append(item)          # unvollständig: bleibt stehen, passt dann aber zu keinem Zertifikat
    return list(dict.fromkeys(out))


def endpoints(cfg: dict) -> list[str]:
    """Alle Node-Adressen einer Umgebung in Konfigurationsreihenfolge (Haupt-URL zuerst)."""
    urls = [cfg.get("url") or ""] + re.split(r"[\s,]+", cfg.get("fallback_urls") or "")
    return list(dict.fromkeys(u.rstrip("/") for u in urls if u))


# zuletzt erreichbare Adresse je Umgebung – wird beim nächsten Aufruf zuerst versucht
_preferred: dict[str, str] = {}
_preferred_lock = threading.Lock()


def check_connection(db: Database, cfg: dict) -> tuple[dict, str]:
    """Verbindungstest einer gespeicherten Umgebung: Auswahllisten samt Prüfungen und Proxmox-Version."""
    info = choices(db, cfg["id"], checks=True)
    info["endpoints"] = endpoint_status(cfg)
    version = ""
    if not info["error"]:
        try:
            version = ProxmoxClient(cfg, timeout=10).version().get("version", "")
        except ProxmoxError as e:
            info["error"] = str(e)
    return info, version


def endpoint_status(cfg: dict) -> list[dict]:
    """Jede Node-Adresse einzeln prüfen (TLS und Token). -> [{url, ok, error}]"""
    out = []
    for url in endpoints(cfg):
        single = dict(cfg, url=url, fallback_urls="", id=f"test:{url}")
        try:
            ProxmoxClient(single, timeout=8).version()
            out.append({"url": url, "ok": True, "error": ""})
        except ProxmoxError as e:
            out.append({"url": url, "ok": False, "error": str(e)})
    return out


def choices(db: Database, cluster_id: int | None = None, checks: bool = False) -> dict:
    """Auswahllisten (Nodes, Templates, Bridges, Storages) einer Umgebung für Formulare."""
    cfg = load_config(db, cluster_id)
    out = {"configured": configured(cfg), "nodes": [], "templates": [], "bridges": [], "storages": [],
           "snippet_problems": [], "error": "", "cfg": cfg, "stage": stage_of(cfg), "node_stages": {},
           "clusters": [{"id": c["id"], "name": c["name"], "stage": stage_of(c)} for c in list_clusters(db)]}
    if not out["configured"]:
        return out
    try:
        client = ProxmoxClient(cfg, timeout=10)
        out["nodes"] = client.nodes()
        out["node_stages"] = {n: stage_of(cfg, n) for n in out["nodes"]}
        node = cfg.get("node") or (out["nodes"][0] if out["nodes"] else "")
        if node:
            out["templates"] = cluster_templates(client)
            out["bridges"] = client.bridges(node)
            out["storages"] = client.storages(node)
            from .pvemon import template_problems    # ohne Prüfung: Stand der letzten Überwachung (kein API-Aufruf)
            known = {} if checks else template_problems(db, cfg.get("id"))
            for t in out["templates"]:
                t["problem"] = check_template(client, t["node"], t["vmid"]) if checks else known.get(t["vmid"])
        if checks:
            out["snippet_problems"] = [p for p in (check_snippet(client, n, cfg) for n in out["nodes"]) if p]
    except ProxmoxError as e:
        out["error"] = str(e)
    return out


def random_mac() -> str:
    """Lokal administrierte Unicast-MAC (02:xx:...), damit syschecker die VM wiedererkennt."""
    return "02:" + ":".join(f"{b:02x}" for b in secrets.token_bytes(5))


SETUP_HINT = ("Lösung: einmal VM-Sicherung → Ziele → „Nodes einrichten“ öffnen und den Befehl auf jedem Proxmox-Node "
              "als root ausführen – danach installiert der Node fehlende Programme selbst nach.")


def fix_mojibake(text: str) -> str:
    """Proxmox liefert Protokollzeilen mit Umlauten doppelt kodiert (UTF-8-Bytes als Latin-1 gelesen: „geprÃ¼ft“).
    Lässt sich der Text so zurückverwandeln, ist er repariert – sonst bleibt er unverändert."""
    if not text or not any("\u0080" <= ch <= "\u00ff" for ch in text):
        return text
    try:
        return text.encode("latin-1").decode("utf-8")
    except (UnicodeEncodeError, UnicodeDecodeError):
        return text


_DUMP_PCT = re.compile(r"INFO:\s+(\d{1,3})% \(([^)]*)\)")
_HOOK_PROGRESS = re.compile(r"syschecker-progress: (.+)$")


_PHASES = [            # ohne Prozentzeilen (Container, älteres Upload-Skript): wenigstens die Phase
    (re.compile(r"archive file size: (\S+)"), "Sicherung fertig ({0}) – Upload läuft"),
    (re.compile(r"Total bytes written: \d+ \(([^,)]+)"), "Sicherung fertig ({0}) – Upload läuft"),
    (re.compile(r"(?:starting first sync|starting final sync|creating vzdump archive|creating archive)"),
     "Sicherung läuft (Archiv wird geschrieben)"),
    (re.compile(r"(?:create storage snapshot|suspend vm|backup mode: snapshot|starting kvm to execute backup)"),
     "Sicherung beginnt"),
]


def progress_text(lines: list[str]) -> str:
    """Letzter Stand aus dem vzdump-Protokoll: „Sicherung 45 % (2.0 GiB von 4.5 GiB)“, vom Upload-Hook
    „Upload 15 %“ – sonst die Phase („Sicherung fertig (4.5GB) – Upload läuft“)."""
    for line in reversed(lines or []):
        m = _HOOK_PROGRESS.search(line)
        if m:
            return m.group(1).strip()[:120]
        m = _DUMP_PCT.search(line)
        if m:
            return f"Sicherung {m.group(1)} % ({m.group(2).replace(' of ', ' von ')})"[:120]
        for rx, text in _PHASES:
            m = rx.search(line)
            if m:
                return text.format(*m.groups())[:120]
    return ""


def explain_failure(log_text: str, node: str = "") -> str:
    """Verständliche Erklärung zu bekannten Fehlern im Proxmox-Protokoll (Sicherung, Upload ans externe Ziel)."""
    t = log_text or ""
    on = f" „{node}“" if node else ""
    m = (re.search(r'exec: "(\w+)": executable file not found', t)
         or re.search(r"syschecker-upload: FEHLER (\w+) fehlt auf Node", t, re.I)
         or re.search(r"\b(rclone|restic|borg): (?:command )?not found", t))
    if m:
        return f"Auf dem Proxmox-Node{on} fehlt das Programm {m.group(1)}. {SETUP_HINT}"
    if re.search(r"wrong password or no key found|Wrong password|passphrase supplied.*incorrect", t, re.I):
        return ("Das Passwort der Verschlüsselung passt nicht zum Repository am Ziel – im Ziel das richtige "
                "Passwort eintragen, dann die Einrichtung auf den Nodes erneut ausführen.")
    if re.search(r"Permission denied|unable to authenticate|ssh: handshake failed|Login incorrect|"
                 r"AccessDenied|SignatureDoesNotMatch|InvalidAccessKeyId", t, re.I):
        return ("Das externe Ziel lehnt die Anmeldung ab – Benutzer, Passwort bzw. Schlüssel im Ziel prüfen, "
                "dann die Einrichtung auf den Nodes erneut ausführen.")
    if "syschecker-upload: FEHLER Ziel voll" in t:
        return ("Das Sicherungsziel ist voll – dort Platz schaffen oder weniger Stände aufheben. "
                "Bei einer Storage Box zählen auch deren Snapshots mit.")
    if re.search(r"No space left on device|disk quota exceeded|QuotaExceeded|insufficient space", t, re.I):
        return "Kein Platz mehr – am Ziel oder auf dem Proxmox-Storage der Zwischenablage aufräumen bzw. erweitern."
    if re.search(r"host key|knownhosts|REMOTE HOST IDENTIFICATION HAS CHANGED", t, re.I):
        return ("Der Server-Schlüssel des Ziels passt nicht zum hinterlegten – im Ziel „Server-Schlüssel abrufen“ "
                "und die Einrichtung auf den Nodes erneut ausführen.")
    if "syschecker-upload: FEHLER" in t:
        return ("Das Hochladen zum externen Ziel ist fehlgeschlagen (Einzelheiten unten im Protokoll). Die Datei in der "
                "Zwischenablage wird gelöscht, damit die Platte des Nodes nicht vollläuft.")
    return ""


class ProxmoxClient:
    DEFAULT_PORT = 8006

    def __init__(self, cfg: dict, timeout: int = 30):
        self.cfg = cfg
        self.endpoints = []
        for url in endpoints(cfg) or [""]:
            parts = urlsplit(url)
            if parts.scheme != "https" or not parts.hostname:
                raise ProxmoxError("Proxmox-URL muss mit https:// beginnen")
            self.endpoints.append((url, parts.hostname, parts.port or self.DEFAULT_PORT))
        self.url, self.host, self.port = self.endpoints[0]
        self.timeout = timeout
        self._key = f"{cfg.get('id')}|{self.endpoints[0][0]}"

    def _ordered(self) -> list[tuple[str, str, int]]:
        with _preferred_lock:
            pref = _preferred.get(self._key)
        return sorted(self.endpoints, key=lambda e: e[0] != pref)

    def _connect(self) -> http.client.HTTPSConnection:
        """Verbindung zur ersten erreichbaren Node-Adresse (TLS geprüft). Gewechselt wird nur, solange noch nichts
        gesendet wurde – eine Aufgabe startet also nie doppelt."""
        errors = []
        for url, host, port in self._ordered():
            conn = http.client.HTTPSConnection(host, port, timeout=self.timeout, context=self._context())
            try:
                conn.connect()
                if (self.cfg.get("tls_mode") or "fingerprint") == "fingerprint":
                    self._check_fingerprint(conn)
            except ProxmoxError as e:
                conn.close()
                errors.append((url, str(e)))
                continue
            except (OSError, ssl.SSLError, http.client.HTTPException) as e:
                conn.close()
                errors.append((url, f"Proxmox nicht erreichbar: {e}"))
                continue
            with _preferred_lock:
                if _preferred.get(self._key) != url:
                    if self._key in _preferred or url != self.endpoints[0][0]:
                        log.warning("Proxmox %s: verwende %s", self.cfg.get("name") or self.url, url)
                    _preferred[self._key] = url
            self.url, self.host, self.port = url, host, port
            return conn
        if len(errors) == 1:
            raise ProxmoxError(errors[0][1])
        raise ProxmoxError("Keine Node-Adresse erreichbar – " + "; ".join(f"{u}: {m}" for u, m in errors))

    def _check_fingerprint(self, conn) -> None:
        want = {f.replace(":", "") for f in re.split(r"[\s,;]+", (self.cfg.get("fingerprint") or "").upper()) if f}
        if not want:
            raise ProxmoxError("Kein Zertifikats-Fingerprint hinterlegt – bitte 'Fingerprint übernehmen'")
        if hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest().upper() not in want:
            raise ProxmoxError("Zertifikats-Fingerprint von Proxmox stimmt nicht überein")

    def _context(self) -> ssl.SSLContext:
        mode = self.cfg.get("tls_mode") or "fingerprint"
        if mode == "ca":
            # CA der Umgebung, sonst interne CA (SYSCHECKER_CA_FILE) bzw. System-CAs
            return tlsctx.context(self.cfg.get("ca_pem") or "")
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)     # ohne CAs: die lädt create_default_context je Anfrage neu
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE   # Fingerprint wird nach dem Handshake selbst geprüft
        return ctx

    def peer_fingerprint(self, host: str | None = None, port: int | None = None) -> str:
        conn = http.client.HTTPSConnection(host or self.host, port or self.port, timeout=self.timeout,
                                           context=self._context())
        try:
            conn.connect()
            der = conn.sock.getpeercert(binary_form=True)
        finally:
            conn.close()
        digest = hashlib.sha256(der).hexdigest().upper()
        return ":".join(digest[i:i + 2] for i in range(0, len(digest), 2))

    def endpoint(self) -> tuple[str, int, str]:
        """Erreichbare Adresse samt Fingerprint ihres Zertifikats – aus derselben, schon geprüften Verbindung.
        Für die Remote-Migration, bei der der Quell-Cluster das Ziel selbst anspricht. -> (Host, Port, Fingerprint)"""
        conn = self._connect()
        try:
            digest = hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest().upper()
        finally:
            conn.close()
        return self.host, self.port, ":".join(digest[i:i + 2] for i in range(0, 64, 2))

    def peer_fingerprints(self) -> tuple[dict[str, str], list[str]]:
        """Fingerprints aller Node-Adressen. -> ({url: fingerprint}, [Fehler nicht erreichbarer Adressen])"""
        found, errors = {}, []
        for url, host, port in self.endpoints:
            try:
                found[url] = self.peer_fingerprint(host, port)
            except (OSError, ssl.SSLError) as e:
                errors.append(f"{url}: {e}")
        return found, errors

    def _auth(self) -> str:
        return f"PVEAPIToken={self.cfg['token_id']}={self.cfg['token_secret']}"

    def request(self, method: str, path: str, data: dict | None = None):
        conn = self._connect()
        try:
            headers = {"Authorization": self._auth(), "Accept": "application/json"}
            body = None
            if data is not None:
                body = urlencode({k: v for k, v in data.items() if v is not None})
                headers["Content-Type"] = "application/x-www-form-urlencoded"
            conn.request(method, "/api2/json" + path, body=body, headers=headers)
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8", "replace")
        except (OSError, ssl.SSLError, http.client.HTTPException) as e:
            raise ProxmoxError(f"Proxmox nicht erreichbar: {e}")
        finally:
            conn.close()
        if resp.status >= 400:
            try:
                detail = json.loads(raw).get("errors") or json.loads(raw).get("message") or raw
            except ValueError:
                detail = raw or resp.reason
            raise ProxmoxError(f"Proxmox {method} {path}: HTTP {resp.status} {detail}")
        try:
            return json.loads(raw).get("data")
        except ValueError:
            raise ProxmoxError("Ungültige Antwort von Proxmox")

    # -- Abfragen --------------------------------------------------------------

    def version(self) -> dict:
        return self.request("GET", "/version") or {}

    def nodes(self) -> list[str]:
        return sorted(n["node"] for n in self.request("GET", "/nodes") or [])

    def templates(self, node: str) -> list[dict]:
        vms = self.request("GET", f"/nodes/{quote(node)}/qemu") or []
        return sorted(({"vmid": int(v["vmid"]), "name": v.get("name", "")} for v in vms if v.get("template")),
                      key=lambda v: v["vmid"])

    def bridges(self, node: str) -> list[str]:
        nets = self.request("GET", f"/nodes/{quote(node)}/network?type=any_bridge") or []
        return sorted(n["iface"] for n in nets)

    def storages(self, node: str) -> list[str]:
        st = self.request("GET", f"/nodes/{quote(node)}/storage?content=images&enabled=1") or []
        return sorted(s["storage"] for s in st)

    def resources(self) -> list[dict]:
        """Alle VMs und Container des Clusters mit Status, CPU, RAM, Disk (ein Aufruf)."""
        return [r for r in self.request("GET", "/cluster/resources?type=vm") or [] if r.get("vmid") is not None]

    def vm_config(self, node: str, vmid: int, kind: str = "qemu") -> dict:
        return self.request("GET", f"/nodes/{quote(node)}/{kind}/{int(vmid)}/config") or {}

    def _agent(self, node: str, vmid: int, cmd: str):
        data = self.request("GET", f"/nodes/{quote(node)}/qemu/{int(vmid)}/agent/{cmd}") or {}
        return data.get("result") if isinstance(data, dict) and "result" in data else data

    def guest_info(self, node: str, vmid: int) -> dict:
        """Nur lesend vom QEMU-Guest-Agent: Betriebssystem, Name, Netzwerkkarten, Laufwerke, angemeldete Benutzer,
        Zeitzone. Läuft kein Agent in der VM, steht der Grund in „error“. Proxmox-Recht: VM.Monitor (PVE 8) bzw.
        VM.GuestAgent.Audit (PVE 9) – beide in der Rolle PVEVMAdmin."""
        try:
            nics = self._agent(node, vmid, "network-get-interfaces") or []
        except ProxmoxError as e:
            return {"error": str(e)[:200], "at": int(time.time())}
        info: dict = {"at": int(time.time()), "interfaces": []}
        for iface in nics if isinstance(nics, list) else []:
            if iface.get("name") in ("lo", "Loopback Pseudo-Interface 1"):
                continue
            info["interfaces"].append({
                "name": str(iface.get("name") or "")[:80], "mac": str(iface.get("hardware-address") or "")[:20],
                "ips": [f"{a.get('ip-address')}/{a.get('prefix')}" for a in iface.get("ip-addresses") or []
                        if a.get("ip-address")][:16]})
        for cmd, key in (("get-osinfo", "os"), ("get-host-name", "hostname"), ("get-fsinfo", "disks"),
                         ("get-users", "users"), ("get-timezone", "timezone")):
            try:
                info[key] = self._agent(node, vmid, cmd)
            except ProxmoxError:
                info[key] = None
        os_ = info.get("os") if isinstance(info.get("os"), dict) else {}
        info["os"] = {k: str(os_.get(k) or "")[:120] for k in ("pretty-name", "name", "version", "kernel-release",
                                                               "id", "machine")}
        info["hostname"] = str((info.get("hostname") or {}).get("host-name") or "")[:255] \
            if isinstance(info.get("hostname"), dict) else ""
        info["disks"] = [{"mount": str(d.get("mountpoint") or "")[:120], "type": str(d.get("type") or "")[:20],
                          "total": int(d.get("total-bytes") or 0), "used": int(d.get("used-bytes") or 0)}
                         for d in info.get("disks") or [] if isinstance(d, dict) and d.get("total-bytes")][:20]
        info["users"] = [{"user": str(u.get("user") or "")[:80], "domain": str(u.get("domain") or "")[:80],
                          "since": int(float(u.get("login-time") or 0))}
                         for u in info.get("users") or [] if isinstance(u, dict)][:20]
        tz = info.get("timezone") if isinstance(info.get("timezone"), dict) else {}
        info["timezone"] = str(tz.get("zone") or "")[:80]
        return info

    def lxc_interfaces(self, node: str, vmid: int) -> dict:
        """Nur lesend: Netzwerkkarten und Adressen eines laufenden Containers (Proxmox liest sie aus dem
        Container, kein Agent nötig). Gleiche Form wie guest_info, Fehler in „error“."""
        try:
            nics = self.request("GET", f"/nodes/{quote(node)}/lxc/{int(vmid)}/interfaces") or []
        except ProxmoxError as e:
            return {"error": str(e)[:200], "at": int(time.time())}
        info: dict = {"at": int(time.time()), "interfaces": []}
        for iface in nics if isinstance(nics, list) else []:
            if not isinstance(iface, dict) or iface.get("name") == "lo":
                continue
            ips = [str(iface.get(k)) for k in ("inet", "inet6") if iface.get(k)]
            if isinstance(iface.get("ip-addresses"), list):
                ips = [f"{a.get('ip-address')}/{a.get('prefix')}" for a in iface["ip-addresses"]
                       if isinstance(a, dict) and a.get("ip-address")]
            info["interfaces"].append({"name": str(iface.get("name") or "")[:80],
                                       "mac": str(iface.get("hwaddr") or iface.get("hardware-address") or "")[:20],
                                       "ips": ips[:16]})
        return info

    @staticmethod
    def first_ipv4(info: dict) -> str:
        for iface in (info or {}).get("interfaces") or []:
            for ip in iface.get("ips") or []:
                addr = ip.split("/")[0]
                if re.match(r"^\d+\.\d+\.\d+\.\d+$", addr) and not addr.startswith(("127.", "169.254.")):
                    return addr
        return ""

    def guest_ipv4(self, node: str, vmid: int) -> str:
        """Erste brauchbare IPv4 laut QEMU-Guest-Agent (leer, wenn kein Agent in der VM läuft)."""
        return self.first_ipv4(self.guest_info(node, vmid))

    def snapshots(self, node: str, vmid: int, kind: str = "qemu") -> list[dict]:
        snaps = self.request("GET", f"/nodes/{quote(node)}/{kind}/{int(vmid)}/snapshot") or []
        return sorted(({"name": s.get("name"), "time": s.get("snaptime") or 0, "description": s.get("description", "")}
                       for s in snaps if s.get("name") != "current"), key=lambda s: s["time"])

    def backups(self, node: str) -> list[dict]:
        """Sicherungen (vzdump/PBS) auf allen Backup-Storages eines Nodes."""
        out = []
        for st in self.request("GET", f"/nodes/{quote(node)}/storage?content=backup&enabled=1") or []:
            for b in self.request("GET", f"/nodes/{quote(node)}/storage/{quote(st['storage'])}/content"
                                         f"?content=backup") or []:
                if b.get("vmid") is not None:
                    out.append({"vmid": int(b["vmid"]), "time": b.get("ctime") or 0, "size": b.get("size") or 0,
                                "storage": st["storage"], "volid": b.get("volid", "")})
        return out

    def backup_storages(self, node: str) -> list[dict]:
        return [{"storage": st["storage"], "type": st.get("type", ""), "avail": st.get("avail"),
                 "total": st.get("total"), "shared": bool(st.get("shared"))}
                for st in self.request("GET", f"/nodes/{quote(node)}/storage?content=backup&enabled=1") or []]

    def snapshot_create(self, node: str, vmid: int, name: str, description: str = "", kind: str = "qemu",
                        vmstate: bool = False) -> str:
        data = {"snapname": name, "description": description}
        if vmstate and kind == "qemu":
            data["vmstate"] = 1
        return self.request("POST", f"/nodes/{quote(node)}/{kind}/{int(vmid)}/snapshot", data)

    def snapshot_rollback(self, node: str, vmid: int, name: str, kind: str = "qemu", start: bool = False) -> str:
        return self.request("POST", f"/nodes/{quote(node)}/{kind}/{int(vmid)}/snapshot/{quote(name)}/rollback",
                            {"start": 1} if start else {})

    def snapshot_delete(self, node: str, vmid: int, name: str, kind: str = "qemu") -> str:
        return self.request("DELETE", f"/nodes/{quote(node)}/{kind}/{int(vmid)}/snapshot/{quote(name)}")

    def vzdump(self, node: str, vmid: int, storage: str, notes: str = "", pbs: bool = False,
               prune: str = "keep-all=1", compress: str = "zstd") -> str:
        """Sicherung. Standard prune-backups=keep-all (einmalig, die Aufbewahrung des Storages löscht nichts);
        Sicherungspläne geben keep-last=N mit. compress="0": unkomprimiert – für Borg/Restic, die nur so gut
        deduplizieren (sie komprimieren selbst)."""
        data = {"vmid": str(int(vmid)), "storage": storage, "mode": "snapshot", "prune-backups": prune}
        if not pbs:
            data["compress"] = compress
        if notes:
            data["notes-template"] = notes
        return self.request("POST", f"/nodes/{quote(node)}/vzdump", data)

    def vm_action(self, node: str, vmid: int, action: str, kind: str = "qemu") -> str:
        if action not in ("start", "shutdown", "stop", "reboot"):
            raise ProxmoxError(f"Unbekannte Aktion {action}")
        return self.request("POST", f"/nodes/{quote(node)}/{kind}/{int(vmid)}/status/{action}", {})

    def vm_delete(self, node: str, vmid: int, kind: str = "qemu") -> str:
        q = "?purge=1&destroy-unreferenced-disks=1" if kind == "qemu" else "?purge=1"
        return self.request("DELETE", f"/nodes/{quote(node)}/{kind}/{int(vmid)}{q}")

    def next_vmid(self) -> int:
        return int(self.request("GET", "/cluster/nextid"))

    def task_log(self, node: str, upid: str, limit: int = 5000) -> list[str]:
        rows = self.request("GET", f"/nodes/{quote(node)}/tasks/{quote(upid, safe='')}/log?limit={int(limit)}") or []
        return [fix_mojibake(str(r.get("t", ""))) for r in rows]

    def wait_task(self, node: str, upid: str, timeout: int = 600, on_progress=None, stoppable: bool = False) -> None:
        """Auf eine Proxmox-Aufgabe warten. on_progress(text): Fortschritt aus dem Protokoll (Sicherung 45 %,
        Upload 15 % …), höchstens alle 8 s. ``stoppable``: klickt jemand bei der syschecker-Aufgabe „Abbrechen“,
        wird die Proxmox-Aufgabe gestoppt (nur für Sicherungen – vzdump räumt dabei selbst auf)."""
        from . import tasks
        deadline = time.time() + timeout
        shown, last_poll, last_check, lost_since = "", 0.0, 0.0, 0.0
        while time.time() < deadline:
            if stoppable and time.time() - last_check >= 4:
                last_check = time.time()
                if tasks.stop_requested():
                    try:
                        self.request("DELETE", f"/nodes/{quote(node)}/tasks/{quote(upid, safe='')}")
                    except ProxmoxError as e:
                        raise ProxmoxError(f"Abbrechen: Proxmox-Aufgabe ließ sich nicht stoppen ({e})") from e
                    raise ProxmoxError("abgebrochen – Proxmox-Sicherung gestoppt")
            if on_progress and time.time() - last_poll >= 8:
                last_poll = time.time()
                try:
                    text = progress_text(self.task_log(node, upid, limit=5000))
                    if text and text != shown:
                        shown = text
                        on_progress(text)
                except Exception:  # noqa: BLE001 – Fortschritt ist nur eine Anzeige
                    pass
            try:
                st = self.request("GET", f"/nodes/{quote(node)}/tasks/{quote(upid, safe='')}/status") or {}
                lost_since = 0.0
            except ProxmoxError as e:
                # kurz weg (Firewall-State gelöscht, Neustart des API-Dienstes …): die Aufgabe läuft auf dem Node
                # weiter – bis UNREACHABLE_GRACE geduldig nachfragen, dann mit klarer Meldung aufgeben
                if not str(e).startswith("Proxmox nicht erreichbar"):
                    raise
                lost_since = lost_since or time.time()
                if time.time() - lost_since >= UNREACHABLE_GRACE:
                    raise ProxmoxError(f"Proxmox seit {UNREACHABLE_GRACE // 60} min nicht erreichbar – die Aufgabe "
                                       f"{upid} läuft dort womöglich weiter (Node → Task History): {e}") from e
                time.sleep(5)
                continue
            if st.get("status") == "stopped":
                if st.get("exitstatus") != "OK":
                    tail = ""
                    try:                     # letzte Zeilen des Proxmox-Protokolls: dort steht der eigentliche Grund
                        # die Liste der Stände am Ziel (lange JSON-Zeilen des Hooks) gehört nicht in die Meldung
                        lines = [x for x in self.task_log(node, upid) if x.strip() and "syschecker-list" not in x]
                        tail = "\n" + "\n".join(lines[-15:]) if lines else ""
                    except ProxmoxError:
                        pass
                    hint = explain_failure(tail, node)
                    raise ProxmoxError((hint + "\n\n" if hint else "")
                                       + f"Proxmox-Aufgabe fehlgeschlagen: {st.get('exitstatus')}{tail}")
                return
            time.sleep(2)
        raise ProxmoxError("Zeitüberschreitung bei Proxmox-Aufgabe")


def locate(db: Database, vm: dict, client: "ProxmoxClient") -> dict:
    """Aktuellen Node einer VM direkt vor einer Aktion bei Proxmox nachfragen – im Cluster kann sie seit dem letzten
    Abgleich (jede Minute) verschoben worden sein (HA, Wartung). Ändert vm["node"] und das Inventar; ist Proxmox nicht
    erreichbar, bleibt alles, wie es ist (die Aktion selbst meldet dann den Fehler)."""
    try:
        current = next((r.get("node") for r in client.resources() if int(r["vmid"]) == int(vm["vmid"])), None)
    except ProxmoxError:
        return vm
    if current and current != vm.get("node"):
        log.info("VM %s ist von Node %s nach %s umgezogen", vm["vmid"], vm.get("node"), current)
        db.execute("UPDATE proxmox_vms SET node = ? WHERE cluster_id = ? AND vmid = ?",
                   (current, vm["cluster_id"], vm["vmid"]))
        vm["node"] = current
    return vm


# --------------------------------------------------------------------------
# VM erstellen
# --------------------------------------------------------------------------

FIRSTBOOT_VERSION = 2
FIRSTBOOT_SCRIPT = r"""#!/bin/sh
# syschecker: erster Start einer von syschecker erstellten VM (Fassung @VERSION@). Installiert den Agent mit dem
# Einmal-Token des Bauplans (SMBIOS-Seriennummer, nur für root lesbar) und meldet den Fortschritt an syschecker –
# scheitert etwas, steht die Ausgabe dieses Skripts im Protokoll des Bauplans. Ist syschecker nicht erreichbar
# (VLAN/Gateway noch nicht eingerichtet, Firewall …), wartet es ohne Zeitlimit – auch über Neustarts hinweg
# (systemd-Dienst syschecker-firstboot) – und macht weiter, sobald das Netz steht.
# Protokoll in der VM: /var/log/syschecker-firstboot.log
U='@URL@'
LOG=/var/log/syschecker-firstboot.log
DONE=/var/lib/syschecker/firstboot.done
T=$(tr -d ' \n' < /sys/class/dmi/id/product_serial 2>/dev/null)
report() {   # $1 = Schritt, $2 = Datei mit Details
  curl -fsS --connect-timeout 10 --max-time 30 -X POST -H 'Content-Type: text/plain' --data-binary "@$2" \
    "$U/provision/firstboot?token=$T&step=$1" >/dev/null 2>&1 || true
}
finish() { mkdir -p /var/lib/syschecker; touch "$DONE"; systemctl disable syschecker-firstboot.service >/dev/null 2>&1 || true; }
main() {
  [ -f "$DONE" ] && return 0
  echo "$(date '+%F %T') syschecker-firstboot: Start (Server $U)"
  begin=$(date +%s); n=0; pause=5
  # auf syschecker warten – ohne Zeitlimit; curl fehlt in manchen Images und kommt erst mit dem Netz
  while :; do
    command -v curl >/dev/null 2>&1 || { apt-get -qq update && apt-get -qq install -y curl; } >/dev/null 2>&1 \
      || dnf -q -y install curl >/dev/null 2>&1 || zypper -q -n install curl >/dev/null 2>&1 || true
    err=$(curl -sS --connect-timeout 10 --max-time 20 -o /dev/null "$U/healthz" 2>&1) && break
    n=$((n + 1))
    if [ "$n" -le 3 ] || [ $((n % 20)) = 0 ]; then
      echo "$(date '+%F %T') syschecker nicht erreichbar ($err) – Netzwerk prüfen: Adresse, Gateway, VLAN, DNS, Firewall."
      ip -br addr 2>/dev/null | grep -v '^lo'; ip route 2>/dev/null
      echo "  versuche es weiter (Versuch $n) – die Einrichtung läuft von selbst weiter, sobald das Netz steht"
    fi
    sleep "$pause"; [ "$pause" -lt 60 ] && pause=$((pause * 2)); [ "$pause" -gt 60 ] && pause=60
  done
  IF=$(ip route show default 2>/dev/null | awk '{print $5; exit}')
  MAC=$(cat "/sys/class/net/$IF/address" 2>/dev/null)
  waited=$(( ($(date +%s) - begin) / 60 ))
  { echo "syschecker-firstboot @VERSION@"; [ "$waited" -gt 0 ] && echo "syschecker-wait $waited";
    ip -br addr 2>/dev/null || ip addr; ip route; grep -E '^nameserver' /etc/resolv.conf; } > /run/syschecker-net.txt 2>&1
  report start /run/syschecker-net.txt
  for try in 1 2 3; do
    if curl -fsSL --connect-timeout 10 --max-time 120 -o /run/syschecker-install.sh "$U/install.sh?token=$T&mac=$MAC" \
        && sh /run/syschecker-install.sh; then
      echo "$(date '+%F %T') syschecker-firstboot: Agent installiert"; finish; break
    fi
    if [ "$try" = 3 ]; then
      echo "$(date '+%F %T') syschecker-firstboot: FEHLER – Agent nicht installiert"
      tail -c 60000 "$LOG" > /run/syschecker-fail.txt; report failed /run/syschecker-fail.txt; finish
    else
      echo "$(date '+%F %T') Installation fehlgeschlagen (Versuch $try/3) – neuer Versuch in 2 min"; sleep 120
    fi
  done
  # QEMU-Guest-Agent aus den Paketquellen (für IP-Anzeige und Diagnose in Proxmox); ohne Paketquelle nach 5 min Schluss
  command -v qemu-ga >/dev/null 2>&1 || timeout 300 sh -c 'if command -v apt-get >/dev/null; then apt-get -qq update && apt-get -qq install -y qemu-guest-agent; elif command -v dnf >/dev/null; then dnf -q -y install qemu-guest-agent; elif command -v zypper >/dev/null; then zypper -q -n install qemu-guest-agent; fi'
  systemctl enable --now qemu-guest-agent 2>/dev/null || true
}
main >>"$LOG" 2>&1
""".replace("@VERSION@", f"v{FIRSTBOOT_VERSION}")

FIRSTBOOT_UNIT = """[Unit]
Description=syschecker: Einrichtung beim ersten Start (wartet, bis syschecker erreichbar ist)
After=network-online.target
Wants=network-online.target
ConditionPathExists=!/var/lib/syschecker/firstboot.done

[Service]
Type=simple
ExecStart=/bin/sh /usr/local/sbin/syschecker-firstboot

[Install]
WantedBy=multi-user.target
"""


def firstboot_snippet(public_url: str, ca_pem: str = "") -> str:
    """Generisches Cloud-Init-Vendor-Snippet für alle von syschecker erstellten VMs. Enthält kein Geheimnis:
    Das Einmal-Token des Bauplans steht in der SMBIOS-Seriennummer der VM (nur für root lesbar). Das Skript meldet
    „erster Start erreicht“ (mit Netzwerkdaten) und bei einem Fehler seine Ausgabe an syschecker."""
    url = re.sub(r"[^A-Za-z0-9:/._\-\[\]%@]", "", public_url.rstrip("/"))   # landet in einfachen Anführungszeichen
    lines = ["#cloud-config", "# syschecker: installiert beim ersten Start den Agent mit dem Einmal-Token des Bauplans"]
    if ca_pem:
        lines += ["ca_certs:", "  trusted:", "    - |"] + ["      " + l for l in ca_pem.strip().splitlines()]
    lines += ["write_files:", "  - path: /usr/local/sbin/syschecker-firstboot", "    permissions: '0700'",
              "    content: |"]
    lines += ["      " + l if l else "" for l in FIRSTBOOT_SCRIPT.replace("@URL@", url).splitlines()]
    lines += ["  - path: /etc/systemd/system/syschecker-firstboot.service", "    permissions: '0644'",
              "    content: |"]
    lines += ["      " + l if l else "" for l in FIRSTBOOT_UNIT.splitlines()]
    # Als eigener systemd-Dienst: blockiert Cloud-Init nicht, läuft nach einem Neustart weiter, bis die Einrichtung
    # geschafft ist (dann schaltet er sich ab); ohne systemd im Hintergrund
    lines += ["runcmd:", "  - [sh, -c, " + json.dumps(
        "{ systemctl daemon-reload && systemctl enable syschecker-firstboot.service "
        "&& systemctl start --no-block syschecker-firstboot.service; } >/dev/null 2>&1 "
        "|| nohup sh /usr/local/sbin/syschecker-firstboot </dev/null >/dev/null 2>&1 &") + "]"]
    return "\n".join(lines) + "\n"


def cluster_templates(client: "ProxmoxClient") -> list[dict]:
    """Alle Templates des Clusters mit ihrem Node (ein Template liegt in Proxmox immer auf genau einem Node)."""
    return sorted(({"vmid": int(r["vmid"]), "name": r.get("name", ""), "node": r.get("node", "")}
                   for r in client.resources() if r.get("template")), key=lambda t: t["vmid"])


DISK_KEY_RE = re.compile(r"^(scsi|virtio|sata|ide)\d+$|^(efidisk|tpmstate)0$")


def resolve_template(client: "ProxmoxClient", node: str, template) -> tuple[int, str, str]:
    """Welches Template auf welchem Node klonen, damit die VM auf ``node`` landet. -> (Template-ID, Quell-Node, Hinweis)

    1. Template liegt auf dem Ziel-Node → direkt.
    2. Auf dem Ziel-Node gibt es ein Template mit demselben Namen (eine Kopie je Node) → das nehmen.
    3. Alle Platten des Templates liegen auf gemeinsamem Storage (Ceph, NFS …) → auf dem Node des Templates klonen,
       Ziel ist ``node``.
    Sonst ProxmoxError mit Lösungsweg. Ist der Cluster nicht abfragbar, bleibt es bei (template, node)."""
    template = int(template)
    try:
        tpls = cluster_templates(client)
    except ProxmoxError:
        return template, node, ""
    t = next((x for x in tpls if x["vmid"] == template), None)
    if not t or not t["node"] or t["node"] == node:
        return template, node, ""
    same = next((x for x in tpls if x["node"] == node and x["name"] and x["name"] == t["name"]), None)
    if same:
        return same["vmid"], node, (f"Template {template} liegt auf {t['node']} – nehme die gleichnamige Kopie "
                                    f"{same['vmid']} ({same['name']}) auf {node}")
    tcfg = client.vm_config(t["node"], template)
    volumes = [str(v).split(",")[0] for k, v in tcfg.items() if DISK_KEY_RE.match(k)
               and ("media=cdrom" not in str(v) or "cloudinit" in str(v)) and ":" in str(v).split(",")[0]]
    stores = sorted({v.split(":", 1)[0] for v in volumes})
    shared = {r.get("storage") for r in client.request("GET", "/cluster/resources?type=storage") or []
              if r.get("shared")}
    local = [st for st in stores if st not in shared]
    if not local:
        return template, t["node"], (f"Template {template} liegt auf {t['node']} (gemeinsamer Storage "
                                     f"{', '.join(stores) or '–'}) – klone dort mit Ziel-Node {node}")
    raise ProxmoxError(
        f"Template {template} ({t['name']}) liegt auf Node {t['node']} mit lokalem Storage ({', '.join(local)}) – "
        f"Proxmox kann es nicht auf {node} klonen. Entweder auf {node} ein Template mit demselben Namen anlegen "
        f"(in Proxmox: Template → Clone → Ziel-Node {node}, danach „Convert to template“) oder das Template auf "
        f"gemeinsamen Storage (Ceph, NFS) legen. Oder im Bauplan Node {t['node']} wählen.")


def template_problem(template, tcfg: dict) -> str | None:
    """Was an einem Template fehlt, damit eine VM daraus bootet und ihren Agent bekommt (None = in Ordnung).
    Ohne Systemplatte bootet nichts; ohne Cloud-Init-Laufwerk läuft das Firstboot-Snippet nie (Windows-Templates
    bekommen keinen Agent über das Snippet – dort zählt nur die Platte)."""
    disks = [k for k, v in tcfg.items() if re.fullmatch(r"(scsi|virtio|sata|ide)\d+", k)
             and "cloudinit" not in str(v) and "media=cdrom" not in str(v) and str(v) != "none"]
    if not disks:
        return (f"Template {template} hat keine Systemplatte – eine VM daraus bootet nicht und meldet sich nie. Meist "
                "ist beim Anlegen das Herunterladen oder Einbinden des Cloud-Images gescheitert. Template in Proxmox "
                "löschen (qm destroy) und mit den Befehlen unter Verwaltung → Proxmox-Umgebungen → Einrichtung in "
                "Proxmox, Abschnitt „Cloud-Image-Template“, neu anlegen.")
    if str(tcfg.get("ostype") or "").startswith("win"):
        return None
    if not any("cloudinit" in str(v) for v in tcfg.values()):
        return (f"Template {template} hat kein Cloud-Init-Laufwerk – so wird der Agent nie installiert. Das Template "
                "muss aus einem Cloud-Image entstehen (z. B. ubuntu-24.04-server-cloudimg), nicht aus einer normal "
                "installierten VM. Anleitung mit fertigen Befehlen: Verwaltung → Proxmox-Umgebungen → Einrichtung in Proxmox, "
                "Abschnitt „Cloud-Image-Template“.")
    return None


def check_template(client: "ProxmoxClient", node: str, template) -> str | None:
    """Vor dem Klonen: Template lesen und prüfen (siehe template_problem)."""
    try:
        tcfg = client.request("GET", f"/nodes/{quote(node)}/qemu/{int(template)}/config") or {}
    except ProxmoxError as e:
        return f"Template {template} auf Node {node} nicht lesbar: {e}"
    return template_problem(template, tcfg)


def _snippet_cmd(client: "ProxmoxClient", storage: str) -> str:
    """Shell-Befehl, der „snippets“ ergänzt und die vorhandenen Inhaltstypen behält (sonst gingen z. B. „import“
    oder „images“ verloren)."""
    try:
        current = [c for c in str((client.request("GET", f"/storage/{quote(storage)}") or {}).get("content", ""))
                   .split(",") if c]
    except ProxmoxError:
        current = []
    if current:
        return f"oder in der Shell des Nodes: pvesm set {storage} --content {','.join(current + ['snippets'])}"
    return (f"oder in der Shell des Nodes: in /etc/pve/storage.cfg bei „{storage}“ die Zeile „content“ ansehen und "
            f"pvesm set {storage} --content <diese Einträge>,snippets ausführen – keine vorhandenen Einträge weglassen")


def check_snippet(client: "ProxmoxClient", node: str, cfg: dict) -> str | None:
    """Das Firstboot-Snippet muss auf jedem Node liegen (Proxmox erlaubt kein Hochladen per API)."""
    storage = cfg.get("snippet_storage") or "local"
    name = cfg.get("snippet_name") or "syschecker-firstboot.yaml"
    enable = (f"Datacenter → Storage → {storage} → Bearbeiten (Edit) → bei „Inhalt“ (Content) zusätzlich „Snippets“ "
              f"auswählen → OK ({_snippet_cmd(client, storage)})")
    try:
        # Ohne Inhaltstyp „Snippets“ ignoriert Proxmox den Ordner snippets/ ganz – die Datei kann dann zwar
        # existieren, ist für Proxmox aber unsichtbar (und eine VM damit startet nicht)
        allowed = [st.get("storage") for st in
                   client.request("GET", f"/nodes/{quote(node)}/storage?content=snippets") or []]
    except ProxmoxError:
        allowed = None
    if allowed is not None and storage not in allowed:
        return (f"Storage „{storage}“ auf Node {node} erlaubt keine Snippets – die Datei {name} wird von Proxmox "
                f"deshalb nicht gefunden, auch wenn sie unter /var/lib/vz/snippets/ liegt. Snippets anhaken: {enable}.")
    try:
        items = client.request("GET", f"/nodes/{quote(node)}/storage/{quote(storage)}/content?content=snippets") or []
    except ProxmoxError as e:
        return (f"Snippets auf Storage „{storage}“ (Node {node}) nicht lesbar: {e}. Der Storage muss den Inhaltstyp "
                f"„Snippets“ erlauben – Snippets anhaken: {enable}. Nutzt das API-Token „Privilege Separation“, "
                "braucht es außerdem die Rolle PVEDatastoreUser.")
    if not any(str(i.get("volid", "")).endswith(f"snippets/{name}") for i in items):
        return (f"Firstboot-Snippet „{name}“ fehlt auf Node {node} (Storage „{storage}“) – ohne Snippet startet die VM, "
                "installiert aber keinen Agent. Den Befehl aus Verwaltung → Proxmox-Umgebungen → Einrichtung in Proxmox "
                "(Abschnitt „Firstboot-Snippet“) einmalig auf diesem Node ausführen.")
    return None


def preflight(client: "ProxmoxClient", node: str, template, cfg: dict, windows: bool = False,
              template_node: str | None = None) -> list[str]:
    """Vor dem Klonen: kann die VM ihren Agent überhaupt bekommen? Liefert Probleme (leer = alles gut).
    Windows-VMs bekommen keinen Agent – dort muss nur das Template lesbar sein. ``template_node``: Node des
    Templates, wenn es auf einem anderen Node liegt als die neue VM (das Snippet muss auf dem Ziel-Node liegen)."""
    tnode = template_node or node
    if windows:
        try:
            client.request("GET", f"/nodes/{quote(tnode)}/qemu/{int(template)}/config")
            return []
        except ProxmoxError as e:
            return [f"Template {template} auf Node {tnode} nicht lesbar: {e}"]
    return [p for p in (check_template(client, tnode, template), check_snippet(client, node, cfg)) if p]


def gateway_answers(address: str) -> bool | None:
    """Ping vom syschecker-Server: True/False, None = Ping hier nicht möglich."""
    from . import pinger
    method = pinger.detect_method()
    if not method:
        return None
    return any(pinger.ping(address, method, timeout=1.0) is not None for _ in range(2))


def gateway_warning(plan: dict) -> str:
    """Antwortet das Gateway einer festen IPv4 vom syschecker-Server aus? Sonst Warnung (VLAN/Netz noch nicht
    eingerichtet?). Kein Abbruch: Firewalls blocken Ping manchmal, und die VM wartet ohnehin, bis das Netz steht."""
    v4 = (plan.get("network") or {}).get("ipv4") or {}
    gw = str(v4.get("gateway") or "").strip()
    if v4.get("mode") != "static" or not gw:
        return ""
    if gateway_answers(gw) is not False:
        return ""
    vlan = (plan.get("network") or {}).get("vlan")
    return (f"Gateway {gw} antwortet nicht auf Ping vom syschecker-Server – ist das Netz{f' (VLAN {vlan})' if vlan else ''}"
            " auf Switch/Router schon eingerichtet? Die VM wird trotzdem gebaut und wartet, bis sie syschecker "
            "erreicht; danach läuft die Einrichtung von selbst weiter.")


def smbios1(existing: str, token: str) -> str:
    """SMBIOS-Typ-1 mit dem Bauplan-Token als Seriennummer; die UUID des Klons bleibt erhalten."""
    uuid = next((p.split("=", 1)[1] for p in (existing or "").split(",") if p.startswith("uuid=")), "")
    serial = base64.b64encode(token.encode()).decode()
    return ",".join(([f"uuid={uuid}"] if uuid else []) + [f"serial={serial}", "base64=1"])


def nic_device(nic: dict, default_bridge: str) -> str:
    dev = f"virtio={nic['mac']},bridge={nic.get('bridge') or default_bridge}"
    if nic.get("vlan"):
        dev += f",tag={nic['vlan']}"
    if (nic.get("net") or {}).get("mtu"):
        dev += f",mtu={nic['net']['mtu']}"
    return dev


def vm_config_params(plan: dict, cfg: dict, mac: str, profile: dict | None = None) -> dict:
    px = plan["proxmox"]
    net = plan["network"]
    net0 = f"virtio={mac},bridge={px.get('bridge') or cfg.get('bridge') or 'vmbr0'}"
    if net.get("vlan"):
        net0 += f",tag={net['vlan']}"
    if net.get("mtu"):
        net0 += f",mtu={net['mtu']}"
    params = {
        "cores": px["cores"], "memory": px["memory"], "net0": net0,
        **({"cpu": px["cpu"]} if px.get("cpu") else {}),
        "ipconfig0": hostplan.proxmox_ipconfig(net),
        "nameserver": " ".join(net.get("dns") or []) or None,
        "searchdomain": " ".join(net.get("search") or []) or None,
        # Windows: kein Linux-Firstboot-Snippet; IP/DNS/Name liest cloudbase-init (falls im Template) aus Cloud-Init
        "cicustom": None if plan.get("os") == "windows" else
        f"vendor={cfg.get('snippet_storage') or 'local'}:snippets/{cfg.get('snippet_name')}",
        "agent": "enabled=1",
        "onboot": 1,
        "description": f"Erstellt von syschecker (Bauplan {plan['hostname']})",
    }
    for i, nic in enumerate(plan.get("extra_nics") or [], start=1):
        params[f"net{i}"] = nic_device(nic, px.get("bridge") or cfg.get("bridge") or "vmbr0")
        params[f"ipconfig{i}"] = hostplan.proxmox_ipconfig(nic["net"])
    # Erster Benutzer aus Bauplan oder Profil: Cloud-Init legt ihn statt des Standardkontos des Images an (ohne
    # ciuser entstünde „ubuntu“/„debian“ … mit sudo ohne Passwort). Windows: Konten über das sysprep-Template.
    first = (hostplan.desired_users(profile, plan) + [None])[0]        # Profil zuerst (Vorrang)
    if first and plan.get("os") != "windows":
        params["ciuser"] = first["name"]
        if first.get("ssh_keys"):
            # Proxmox erwartet die Keys URL-kodiert
            params["sshkeys"] = quote("\n".join(first["ssh_keys"]), safe="")
        if first.get("password_hash"):
            params["cipassword"] = first["password_hash"]
    return params


_vmid_lock = threading.Lock()
_vmid_reserved: dict = {}            # (Umgebung, VMID) -> (Zeitpunkt, Auftrag) – nur ohne Datenbank (Tests, Werkzeuge)
VMID_RESERVE = 900
_building = runlock.Guard("plan-build", ttl=1800)      # Baupläne, deren VM gerade entsteht


def _owner(owner) -> str:
    return "vmid-owner:" + "/".join(str(x) for x in (owner if isinstance(owner, tuple) else (owner,)))


def allocate_vmid(client: "ProxmoxClient", cluster_id, owner=None, db: Database | None = None,
                  prefer: tuple[int, int] | None = None) -> int:
    """Nächste freie VMID – auch wenn gerade mehrere VMs parallel entstehen: Proxmox' nextid kennt eine VMID erst,
    wenn ihr Klon angelegt ist; bis dahin bleibt sie reserviert (freigegeben mit release_vmids(owner), spätestens
    nach VMID_RESERVE Sekunden). Mit ``db`` gilt die Reservierung für alle Prozesse und Server (runlock).
    ``prefer`` (von, bis): die erste freie Nummer in diesem Bereich (z. B. Test-VMs weit oben, abseits der echten
    VMs); ist dort alles belegt, wie sonst die nächste freie."""
    if prefer:
        with _vmid_lock:
            now_ = time.time()
            reserved = {v for (c, v), (t, _) in _vmid_reserved.items() if c == cluster_id and now_ - t <= VMID_RESERVE}
            used = {int(r["vmid"]) for r in client.resources() if r.get("vmid") is not None} | reserved
            for vmid in range(int(prefer[0]), int(prefer[1]) + 1):
                if vmid in used:
                    continue
                if db is not None and not runlock.acquire(db, f"vmid:{cluster_id}:{vmid}", VMID_RESERVE, _owner(owner)):
                    continue                    # gerade von einem anderen Prozess reserviert
                if db is None:
                    _vmid_reserved[(cluster_id, vmid)] = (now_, owner)
                return vmid
    with _vmid_lock:
        vmid = client.next_vmid()
        if db is not None:
            prefix = f"vmid:{cluster_id}:"
            mine = {int(n[len(prefix):]) for n in runlock.names(db, prefix)} | {
                v for (c, v), (t, _) in _vmid_reserved.items() if c == cluster_id and time.time() - t <= VMID_RESERVE}
            used = None
            while True:
                if vmid in mine or (used is not None and vmid in used):
                    if used is None:
                        used = {int(r["vmid"]) for r in client.resources() if r.get("vmid") is not None} | mine
                    vmid += 1
                    continue
                if runlock.acquire(db, f"{prefix}{vmid}", VMID_RESERVE, _owner(owner)):
                    return vmid
                mine.add(vmid)                  # gerade von einem anderen Prozess reserviert
        now_ = time.time()
        for key in [k for k, (t, _) in _vmid_reserved.items() if now_ - t > VMID_RESERVE]:
            _vmid_reserved.pop(key, None)
        mine = {v for (c, v) in _vmid_reserved if c == cluster_id}
        if vmid in mine:
            used = {int(r["vmid"]) for r in client.resources() if r.get("vmid") is not None} | mine
            while vmid in used:
                vmid += 1
        _vmid_reserved[(cluster_id, vmid)] = (now_, owner)
        return vmid


def release_vmids(owner, db: Database | None = None) -> None:
    """Reservierungen eines Auftrags freigeben – der Klon existiert jetzt in Proxmox (oder es gibt keinen)."""
    if db is not None:
        runlock.release_owner(db, _owner(owner))
    with _vmid_lock:
        for key in [k for k, (_, o) in _vmid_reserved.items() if o == owner]:
            _vmid_reserved.pop(key, None)


def claim_build(db: Database, plan_id: int) -> bool:
    """Pro Bauplan läuft höchstens ein Erstellen/Neu-Aufsetzen (sonst entstehen doppelte VMs)."""
    return _building.add(db, plan_id)


def release_build(db: Database, plan_id: int) -> None:
    _building.discard(db, plan_id)


def is_building(db: Database, plan_id: int) -> bool:
    return _building.has(db, plan_id)


def build_vm(db: Database, plan_id: int, client: ProxmoxClient | None = None, claimed: bool = False) -> None:
    """Klont, konfiguriert und startet die VM. Protokolliert in host_plans.log."""
    if not claimed and not claim_build(db, plan_id):
        db.plan_log(plan_id, "Erstellen läuft bereits – zweiter Auftrag verworfen")
        return
    try:
        _build_vm(db, plan_id, client)
    finally:
        release_vmids(('plan', plan_id), db)
        release_build(db, plan_id)


def _build_vm(db: Database, plan_id: int, client: ProxmoxClient | None = None) -> None:
    row = db.get_plan(plan_id)
    plan = row["plan"]
    px = plan["proxmox"]
    cfg = load_config(db, px.get("cluster"))
    node = px.get("node") or cfg.get("node")
    try:
        if not configured(cfg):
            raise ProxmoxError("Proxmox-Umgebung nicht gefunden oder nicht eingerichtet")
        client = client or ProxmoxClient(cfg)
        if not node:
            raise ProxmoxError("Kein Proxmox-Node gewählt")
        template, tnode, note = resolve_template(client, node, px["template"])
        if note:
            db.plan_log(plan_id, note)
        problems = preflight(client, node, template, cfg, windows=plan.get("os") == "windows", template_node=tnode)
        gw = gateway_warning(plan)
        if gw:
            db.plan_log(plan_id, f"Warnung: {gw}")
        if problems:
            for p in problems:
                db.plan_log(plan_id, f"Vorab-Prüfung: {p}")
            raise ProxmoxError("Vorab-Prüfung fehlgeschlagen – es wurde keine VM angelegt (Details oben)")
        mac = plan.get("mac") or random_mac()
        plan["mac"] = mac
        for nic in plan.get("extra_nics") or []:
            nic["mac"] = nic.get("mac") or random_mac()
        db.execute("UPDATE host_plans SET plan_json = ? WHERE id = ?", (json.dumps(plan), plan_id))
        from . import ipam                    # IPAM: Konflikt → keine VM; „im IPAM eintragen“ → eintragen
        try:
            ipam.before_build(db, plan_id, plan, lambda msg: db.plan_log(plan_id, msg))
        except ipam.IpamConflict as e:
            db.plan_log(plan_id, f"Vorab-Prüfung: {e}")
            raise ProxmoxError("Vorab-Prüfung fehlgeschlagen – es wurde keine VM angelegt (Details oben)") from None
        vmid = allocate_vmid(client, cfg["id"], ("plan", plan_id), db)
        db.plan_log(plan_id, f"Klone Template {template} auf {node} als VM {vmid} ({plan['hostname']})",
                    "wird erstellt")
        clone = {"newid": vmid, "name": plan["hostname"], "full": 1}
        if tnode != node:
            clone["target"] = node
        storage = px.get("storage") or cfg.get("storage")
        if storage:
            clone["storage"] = storage
        upid = client.request("POST", f"/nodes/{quote(tnode)}/qemu/{template}/clone", clone)
        # VMID sofort merken: schlägt ein späterer Schritt fehl, findet „Neu aufsetzen“/„Löschen“ die VM trotzdem;
        # built_template = woraus die VM wirklich entstanden ist (Anzeige, wenn das Template später geändert wird)
        plan["proxmox"].update(vmid=vmid, node=node, cluster=cfg["id"], built_template=px["template"])
        db.execute("UPDATE host_plans SET plan_json = ? WHERE id = ?", (json.dumps(plan), plan_id))
        client.wait_task(tnode, upid)
        db.plan_log(plan_id, "Klon fertig – setze Hardware, Netzwerk und Cloud-Init")
        vmcfg = client.request("GET", f"/nodes/{quote(node)}/qemu/{vmid}/config") or {}
        params = vm_config_params(plan, cfg, mac, db.get_profile(plan.get("profile") or ""))
        token = (db.get_plan(plan_id) or {}).get("enroll_token") or ""
        if not token:
            raise ProxmoxError("Bauplan hat kein gültiges Einmal-Token (bereits verbunden?)")
        params["smbios1"] = smbios1(vmcfg.get("smbios1", ""), token)
        if not vmcfg.get("ostype"):          # Cloud-Image-Templates haben oft keinen „OS-Typ“ – sonst „unbekannt“
            params["ostype"] = "win11" if plan.get("os") == "windows" else "l26"
        if plan.get("os") != "windows" and ("serial0" in vmcfg or str(vmcfg.get("vga", "")).startswith("serial")):
            # Serielle Konsole (serial0 + vga=serial0, oft in Cloud-Image-Anleitungen): Cloud-Init und Kernel schreiben
            # dorthin, und der erste Start bleibt hängen, bis jemand die Konsole öffnet. Normale Grafik reicht.
            params["vga"] = "std"
            if "serial0" in vmcfg:
                params["delete"] = "serial0"
            db.plan_log(plan_id, "Serielle Konsole aus dem Template entfernt (normale Grafik) – sonst wartet der erste "
                                 "Start, bis jemand die Konsole öffnet")
        # POST config und resize laufen je nach Proxmox-Version als eigene Aufgabe (UPID) – erst abwarten, sonst hält
        # sie noch die Sperre der VM und der Start scheitert („start worker failed“)
        wait_upid(client, node, client.request("POST", f"/nodes/{quote(node)}/qemu/{vmid}/config", params))
        disk = next((d for d in ("scsi0", "virtio0", "sata0", "ide0") if d in vmcfg), None)
        if disk and px.get("disk"):
            try:
                wait_upid(client, node, client.request("PUT", f"/nodes/{quote(node)}/qemu/{vmid}/resize",
                                                       {"disk": disk, "size": px["disk"]}))
            except ProxmoxError as e:
                db.plan_log(plan_id, f"Hinweis: Festplatte nicht vergrößert ({e})")
        start_vm(client, node, vmid, lambda msg: db.plan_log(plan_id, msg))
        waiting = ("Windows-VM ohne Agent – Überwachung per Ping, Snapshots und Backups über Proxmox"
                   if plan.get("os") == "windows" else
                   "warte auf die Grundinstallation (ohne Agent)" if plan.get("managed") is False else "warte auf den Agent")
        db.plan_log(plan_id, f"VM {vmid} gestartet (MAC {mac}) – {waiting}", "installiert")
    except (ProxmoxError, ValueError, KeyError) as e:
        db.plan_log(plan_id, f"Fehler: {e}", "fehlgeschlagen")


def wait_upid(client: "ProxmoxClient", node: str, result, timeout: int = 600) -> None:
    """Antwort einer Proxmox-Anfrage: ist es eine Aufgabe (UPID), auf ihr Ende warten."""
    if isinstance(result, str) and result.startswith("UPID:"):
        client.wait_task(node, result, timeout=timeout)


START_RETRY = (3, 5, 10, 15, 20)        # Sekunden zwischen den Versuchen (zusammen knapp eine Minute)
START_BUSY = ("start worker failed", "got no worker upid", "locked", "can't lock file", "timeout")


def start_vm(client: "ProxmoxClient", node: str, vmid: int, note=None, kind: str = "qemu",
             sleep=time.sleep) -> None:
    """VM starten – direkt nach Klonen/Konfigurieren ist sie oft noch kurz gesperrt (Sperre „clone“/„config“,
    Platte wird noch vergrößert, viele VMs gleichzeitig). Dann wartet syschecker auf das Ende der Sperre und versucht
    es erneut, statt den Bauplan scheitern zu lassen."""
    for attempt in range(len(START_RETRY) + 1):
        try:
            cfg = client.request("GET", f"/nodes/{quote(node)}/{kind}/{int(vmid)}/config") or {}
            if cfg.get("lock") and attempt < len(START_RETRY):
                if note:
                    note(f"VM {vmid} ist noch gesperrt ({cfg['lock']}) – warte {START_RETRY[attempt]} s")
                sleep(START_RETRY[attempt])
                continue
            upid = client.request("POST", f"/nodes/{quote(node)}/{kind}/{int(vmid)}/status/start", {})
            client.wait_task(node, upid, timeout=120)
            return
        except ProxmoxError as e:
            busy = any(k in str(e).lower() for k in START_BUSY)
            if not busy or attempt >= len(START_RETRY):
                raise
            try:                              # Start doch angekommen (nur das Warten scheiterte)? Dann fertig.
                st = client.request("GET", f"/nodes/{quote(node)}/{kind}/{int(vmid)}/status/current") or {}
                if st.get("status") == "running":
                    return
            except ProxmoxError:
                pass
            if note:
                note(f"Start noch nicht möglich ({str(e)[:160]}) – neuer Versuch in {START_RETRY[attempt]} s")
            sleep(START_RETRY[attempt])


def build_vm_async(db: Database, plan_id: int) -> bool:
    """False, wenn für den Bauplan schon ein Erstellen läuft."""
    if not claim_build(db, plan_id):
        return False
    threading.Thread(target=build_vm, args=(db, plan_id, None, True), name=f"proxmox-build-{plan_id}",
                     daemon=True).start()
    return True
