"""Proxmox-VE-Anbindung: VMs aus einem Cloud-Init-Template klonen, konfigurieren und starten.

Authentifizierung per API-Token (Datacenter → Permissions → API Tokens). Benötigte Rechte auf dem Pfad
/ (bzw. Pool/Storage): VM.Allocate, VM.Clone, VM.Config.*, VM.PowerMgmt, Datastore.AllocateSpace,
Datastore.Audit, SDN.Use (bei SDN), Sys.Audit.

TLS: Proxmox nutzt meist ein selbst signiertes Zertifikat. Unterstützt werden: Prüfung gegen eine CA,
Fingerprint-Pinning (SHA-256 des Server-Zertifikats) oder – nicht empfohlen – keine Prüfung.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import re
import secrets
import ssl
import threading
import time
from urllib.parse import quote, urlencode, urlsplit

from . import hostplan, tlsctx
from .db import Database

DEFAULT_CONFIG = {"url": "", "token_id": "", "token_secret": "", "tls_mode": "fingerprint", "fingerprint": "",
                  "ca_pem": "", "node": "", "storage": "", "bridge": "vmbr0", "snippet_storage": "local",
                  "snippet_name": "syschecker-firstboot.yaml",
                  "backup_storage": ""}   # leer = erster Backup-Storage des Nodes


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


def load_config(db: Database, cluster_id: int | None = None) -> dict:
    """Konfiguration einer Umgebung (Standard: erste); leere Vorgabe, wenn noch keine existiert."""
    return get_cluster(db, cluster_id) or dict(DEFAULT_CONFIG, id=None, name="")


def configured(cfg: dict) -> bool:
    return bool(cfg.get("url") and cfg.get("token_id") and cfg.get("token_secret"))


class ClusterNameTaken(ValueError):
    pass


CLUSTER_NAME_RE = re.compile(r"^[\w .\-()äöüÄÖÜß]{1,60}$")
CLUSTER_FIELDS = ("url", "token_id", "tls_mode", "node", "storage", "bridge", "snippet_storage", "snippet_name",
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
        cfg["fingerprint"] = str(form.get("fingerprint") or "").strip().upper()
    if "ca_pem" in form:
        cfg["ca_pem"] = str(form.get("ca_pem") or "").strip()
    if cfg["url"] and not cfg["url"].startswith("https://"):
        raise ValueError("URL muss mit https:// beginnen, z. B. https://pve.lan:8006")
    if cfg["token_id"] and not re.match(r"^[^@\s]+@[^!\s]+![A-Za-z0-9_.-]+$", cfg["token_id"]):
        raise ValueError("Token-ID im Format benutzer@realm!tokenname (z. B. root@pam!syschecker)")
    if cfg["tls_mode"] not in ("fingerprint", "ca", "none"):
        cfg["tls_mode"] = "fingerprint"
    if form.get("fetch_fingerprint") == "1" and cfg["url"]:
        try:
            cfg["fingerprint"] = ProxmoxClient(cfg, timeout=10).peer_fingerprint()
        except (ProxmoxError, OSError) as e:
            raise ProxmoxError(f"Fingerprint nicht abrufbar: {e}")
    return cfg


def check_connection(db: Database, cfg: dict) -> tuple[dict, str]:
    """Verbindungstest einer gespeicherten Umgebung: Auswahllisten samt Prüfungen und Proxmox-Version."""
    info = choices(db, cfg["id"], checks=True)
    version = ""
    if not info["error"]:
        try:
            version = ProxmoxClient(cfg, timeout=10).version().get("version", "")
        except ProxmoxError as e:
            info["error"] = str(e)
    return info, version


def choices(db: Database, cluster_id: int | None = None, checks: bool = False) -> dict:
    """Auswahllisten (Nodes, Templates, Bridges, Storages) einer Umgebung für Formulare."""
    cfg = load_config(db, cluster_id)
    out = {"configured": configured(cfg), "nodes": [], "templates": [], "bridges": [], "storages": [],
           "snippet_problems": [], "error": "", "cfg": cfg, "clusters": [{"id": c["id"], "name": c["name"]} for c in list_clusters(db)]}
    if not out["configured"]:
        return out
    try:
        client = ProxmoxClient(cfg, timeout=10)
        out["nodes"] = client.nodes()
        node = cfg.get("node") or (out["nodes"][0] if out["nodes"] else "")
        if node:
            out["templates"] = client.templates(node)
            out["bridges"] = client.bridges(node)
            out["storages"] = client.storages(node)
            for t in out["templates"]:
                t["problem"] = check_template(client, node, t["vmid"]) if checks else None
        if checks:
            out["snippet_problems"] = [p for p in (check_snippet(client, n, cfg) for n in out["nodes"]) if p]
    except ProxmoxError as e:
        out["error"] = str(e)
    return out


def random_mac() -> str:
    """Lokal administrierte Unicast-MAC (02:xx:...), damit syschecker die VM wiedererkennt."""
    return "02:" + ":".join(f"{b:02x}" for b in secrets.token_bytes(5))


class ProxmoxClient:
    def __init__(self, cfg: dict, timeout: int = 30):
        self.cfg = cfg
        parts = urlsplit(cfg["url"].rstrip("/"))
        if parts.scheme != "https":
            raise ProxmoxError("Proxmox-URL muss mit https:// beginnen")
        self.host = parts.hostname
        self.port = parts.port or 8006
        self.timeout = timeout

    def _context(self) -> ssl.SSLContext:
        mode = self.cfg.get("tls_mode") or "fingerprint"
        if mode == "ca":
            # CA der Umgebung, sonst interne CA (SYSCHECKER_CA_FILE) bzw. System-CAs
            return tlsctx.context(self.cfg.get("ca_pem") or "")
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE   # Fingerprint wird nach dem Handshake selbst geprüft
        return ctx

    def peer_fingerprint(self) -> str:
        conn = http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout, context=self._context())
        try:
            conn.connect()
            der = conn.sock.getpeercert(binary_form=True)
        finally:
            conn.close()
        digest = hashlib.sha256(der).hexdigest().upper()
        return ":".join(digest[i:i + 2] for i in range(0, len(digest), 2))

    def request(self, method: str, path: str, data: dict | None = None):
        conn = http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout, context=self._context())
        try:
            conn.connect()
            if (self.cfg.get("tls_mode") or "fingerprint") == "fingerprint":
                der = conn.sock.getpeercert(binary_form=True)
                fp = hashlib.sha256(der).hexdigest().upper()
                want = (self.cfg.get("fingerprint") or "").replace(":", "").upper()
                if not want:
                    raise ProxmoxError("Kein Zertifikats-Fingerprint hinterlegt – bitte 'Fingerprint übernehmen'")
                if fp != want:
                    raise ProxmoxError("Zertifikats-Fingerprint von Proxmox stimmt nicht überein")
            headers = {"Authorization": f"PVEAPIToken={self.cfg['token_id']}={self.cfg['token_secret']}",
                       "Accept": "application/json"}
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
        return [{"storage": st["storage"], "type": st.get("type", "")}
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
               prune: str = "keep-all=1") -> str:
        """Sicherung. Standard prune-backups=keep-all (einmalig, die Aufbewahrung des Storages löscht nichts);
        Sicherungspläne geben keep-last=N mit."""
        data = {"vmid": str(int(vmid)), "storage": storage, "mode": "snapshot", "prune-backups": prune}
        if not pbs:
            data["compress"] = "zstd"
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

    def task_log(self, node: str, upid: str, limit: int = 1000) -> list[str]:
        rows = self.request("GET", f"/nodes/{quote(node)}/tasks/{quote(upid, safe='')}/log?limit={int(limit)}") or []
        return [str(r.get("t", "")) for r in rows]

    def wait_task(self, node: str, upid: str, timeout: int = 600) -> None:
        deadline = time.time() + timeout
        while time.time() < deadline:
            st = self.request("GET", f"/nodes/{quote(node)}/tasks/{quote(upid, safe='')}/status") or {}
            if st.get("status") == "stopped":
                if st.get("exitstatus") != "OK":
                    raise ProxmoxError(f"Proxmox-Aufgabe fehlgeschlagen: {st.get('exitstatus')}")
                return
            time.sleep(2)
        raise ProxmoxError("Zeitüberschreitung bei Proxmox-Aufgabe")


# --------------------------------------------------------------------------
# VM erstellen
# --------------------------------------------------------------------------

def firstboot_snippet(public_url: str, ca_pem: str = "") -> str:
    """Generisches Cloud-Init-Vendor-Snippet für alle von syschecker erstellten VMs. Enthält kein Geheimnis:
    Das Einmal-Token des Bauplans steht in der SMBIOS-Seriennummer der VM (nur für root lesbar)."""
    lines = ["#cloud-config", "# syschecker: installiert beim ersten Start den Agent mit dem Einmal-Token des Bauplans"]
    if ca_pem:
        lines += ["ca_certs:", "  trusted:", "    - |"] + ["      " + l for l in ca_pem.strip().splitlines()]
    cmd = ("T=$(cat /sys/class/dmi/id/product_serial); "
           "IF=$(ip route show default | awk '{print $5; exit}'); MAC=$(cat /sys/class/net/$IF/address); "
           f"curl -fsSL \"{public_url}/install.sh?token=$T&mac=$MAC\" | sh")
    lines += ["packages: [curl, qemu-guest-agent]", "runcmd:",
              "  - [sh, -c, 'systemctl enable --now qemu-guest-agent || true']",
              f"  - [sh, -c, {json.dumps(cmd)}]"]
    return "\n".join(lines) + "\n"


def check_template(client: "ProxmoxClient", node: str, template) -> str | None:
    """Ohne Cloud-Init-Laufwerk läuft das Firstboot-Snippet nie – dann kommt kein Agent."""
    try:
        tcfg = client.request("GET", f"/nodes/{quote(node)}/qemu/{int(template)}/config") or {}
    except ProxmoxError as e:
        return f"Template {template} auf Node {node} nicht lesbar: {e}"
    if not any("cloudinit" in str(v) for v in tcfg.values()):
        return (f"Template {template} hat kein Cloud-Init-Laufwerk – so wird der Agent nie installiert. Das Template "
                "muss aus einem Cloud-Image entstehen (z. B. ubuntu-24.04-server-cloudimg), nicht aus einer normal "
                "installierten VM. Anleitung: Proxmox-Seite in syschecker, Abschnitt „3 · Cloud-Image-Template“.")
    return None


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
                "installiert aber keinen Agent. Den Befehl von der Proxmox-Seite in syschecker (Abschnitt "
                "„2 · Firstboot-Snippet“) einmalig auf diesem Node ausführen.")
    return None


def preflight(client: "ProxmoxClient", node: str, template, cfg: dict, windows: bool = False) -> list[str]:
    """Vor dem Klonen: kann die VM ihren Agent überhaupt bekommen? Liefert Probleme (leer = alles gut).
    Windows-VMs bekommen keinen Agent – dort muss nur das Template lesbar sein."""
    if windows:
        try:
            client.request("GET", f"/nodes/{quote(node)}/qemu/{int(template)}/config")
            return []
        except ProxmoxError as e:
            return [f"Template {template} auf Node {node} nicht lesbar: {e}"]
    return [p for p in (check_template(client, node, template), check_snippet(client, node, cfg)) if p]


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


def vm_config_params(plan: dict, cfg: dict, mac: str) -> dict:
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
    first = (plan.get("users") or [None])[0]
    if first and plan.get("os") != "windows":    # Windows: Konten/Passwort über das sysprep-Template (unattend.xml)
        params["ciuser"] = first["name"]
        if first.get("ssh_keys"):
            # Proxmox erwartet die Keys URL-kodiert
            params["sshkeys"] = quote("\n".join(first["ssh_keys"]), safe="")
        if first.get("password_hash"):
            params["cipassword"] = first["password_hash"]
    return params


_building: set = set()
_building_lock = threading.Lock()


def claim_build(db: Database, plan_id: int) -> bool:
    """Pro Bauplan läuft höchstens ein Erstellen/Neu-Aufsetzen (sonst entstehen doppelte VMs)."""
    with _building_lock:
        if (id(db), plan_id) in _building:
            return False
        _building.add((id(db), plan_id))
        return True


def release_build(db: Database, plan_id: int) -> None:
    with _building_lock:
        _building.discard((id(db), plan_id))


def is_building(db: Database, plan_id: int) -> bool:
    return (id(db), plan_id) in _building


def build_vm(db: Database, plan_id: int, client: ProxmoxClient | None = None, claimed: bool = False) -> None:
    """Klont, konfiguriert und startet die VM. Protokolliert in host_plans.log."""
    if not claimed and not claim_build(db, plan_id):
        db.plan_log(plan_id, "Erstellen läuft bereits – zweiter Auftrag verworfen")
        return
    try:
        _build_vm(db, plan_id, client)
    finally:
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
        problems = preflight(client, node, px["template"], cfg, windows=plan.get("os") == "windows")
        if problems:
            for p in problems:
                db.plan_log(plan_id, f"Vorab-Prüfung: {p}")
            raise ProxmoxError("Vorab-Prüfung fehlgeschlagen – es wurde keine VM angelegt (Details oben)")
        mac = plan.get("mac") or random_mac()
        plan["mac"] = mac
        for nic in plan.get("extra_nics") or []:
            nic["mac"] = nic.get("mac") or random_mac()
        db.execute("UPDATE host_plans SET plan_json = ? WHERE id = ?", (json.dumps(plan), plan_id))
        vmid = client.next_vmid()
        db.plan_log(plan_id, f"Klone Template {px['template']} auf {node} als VM {vmid} ({plan['hostname']})",
                    "wird erstellt")
        clone = {"newid": vmid, "name": plan["hostname"], "full": 1}
        storage = px.get("storage") or cfg.get("storage")
        if storage:
            clone["storage"] = storage
        upid = client.request("POST", f"/nodes/{quote(node)}/qemu/{px['template']}/clone", clone)
        # VMID sofort merken: schlägt ein späterer Schritt fehl, findet „Neu aufsetzen“/„Löschen“ die VM trotzdem
        plan["proxmox"].update(vmid=vmid, node=node, cluster=cfg["id"])
        db.execute("UPDATE host_plans SET plan_json = ? WHERE id = ?", (json.dumps(plan), plan_id))
        client.wait_task(node, upid)
        db.plan_log(plan_id, "Klon fertig – setze Hardware, Netzwerk und Cloud-Init")
        vmcfg = client.request("GET", f"/nodes/{quote(node)}/qemu/{vmid}/config") or {}
        params = vm_config_params(plan, cfg, mac)
        token = (db.get_plan(plan_id) or {}).get("enroll_token") or ""
        if not token:
            raise ProxmoxError("Bauplan hat kein gültiges Einmal-Token (bereits verbunden?)")
        params["smbios1"] = smbios1(vmcfg.get("smbios1", ""), token)
        client.request("POST", f"/nodes/{quote(node)}/qemu/{vmid}/config", params)
        disk = next((d for d in ("scsi0", "virtio0", "sata0", "ide0") if d in vmcfg), None)
        if disk and px.get("disk"):
            try:
                client.request("PUT", f"/nodes/{quote(node)}/qemu/{vmid}/resize", {"disk": disk, "size": px["disk"]})
            except ProxmoxError as e:
                db.plan_log(plan_id, f"Hinweis: Festplatte nicht vergrößert ({e})")
        upid = client.request("POST", f"/nodes/{quote(node)}/qemu/{vmid}/status/start", {})
        client.wait_task(node, upid, timeout=120)
        waiting = ("Windows-VM ohne Agent – Überwachung per Ping, Snapshots und Backups über Proxmox"
                   if plan.get("os") == "windows" else
                   "warte auf die Grundinstallation (ohne Agent)" if plan.get("managed") is False else "warte auf den Agent")
        db.plan_log(plan_id, f"VM {vmid} gestartet (MAC {mac}) – {waiting}", "installiert")
    except (ProxmoxError, ValueError, KeyError) as e:
        db.plan_log(plan_id, f"Fehler: {e}", "fehlgeschlagen")


def build_vm_async(db: Database, plan_id: int) -> bool:
    """False, wenn für den Bauplan schon ein Erstellen läuft."""
    if not claim_build(db, plan_id):
        return False
    threading.Thread(target=build_vm, args=(db, plan_id, None, True), name=f"proxmox-build-{plan_id}",
                     daemon=True).start()
    return True
