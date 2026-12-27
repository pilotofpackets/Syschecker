"""Nachgebaute Proxmox-API (HTTPS, selbst signiert) mit VM-Zustand für Tests."""

import json
import ssl
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

UUID = "uuid=6f1c0f6e-8a7b-4c3d-9e2f-0a1b2c3d4e5f"


class FakePve:
    def __init__(self, tmp_path):
        self.calls = []
        self.fail = set()        # z. B. {"snapshot", "vzdump"}: Aufgabe schlägt fehl
        self.start_busy = 0      # so oft antwortet „start“ wie ein gerade gesperrter VM-Start (HTTP 500)
        self.config_upid = False  # POST config liefert eine Aufgabe (UPID) wie neuere Proxmox-Versionen
        self.tasks = {}          # UPID -> exitstatus
        self.hold = set()        # z. B. {"vzdump"}: Aufgabe läuft, bis sie gestoppt wird (DELETE …/tasks/UPID)
        self.running = set()     # UPIDs, die gerade „laufen“
        self.stopped = []        # per API gestoppte UPIDs
        self.task_list = []      # Aufgabenliste des Nodes: {id, type, user, starttime}
        self.task_logs = {}      # UPID -> Zeilen
        self.guest = {}          # vmid -> {Befehl: Ergebnis} des QEMU-Guest-Agents
        self.restores = []      # Formulare der Wiederherstellungen (qmrestore)
        self.upload_hook = set()  # Storages, für die der syschecker-Upload-Hook „eingerichtet“ ist
        self.deleted_volumes = []  # DELETE /nodes/…/storage/…/content/<volid>
        self.volumes = {}          # Storage -> [volid] weiterer Dateien (z. B. vom Agent geholt)
        self.staging_space = {}    # avail/total von nas-b (leer: Proxmox nennt keine Zahl)
        self.active_tasks = []     # laufende Aufgaben des Nodes ([{type}])
        self.storage_backups = {}  # Storage -> [{volid, size}] für content?content=backup der Zustandsüberwachung
        self.target_listing = {}  # Storage -> Zeilen, die der Hook bei job-end ausgibt (Inhalt am Ziel)
        self.rolled_back = []
        self.vm_config = {}
        self.next_id = 123
        self.snippets = ["local:snippets/syschecker-firstboot.yaml"]   # liegt auf dem Node
        self.clock = int(time.time())             # Zeitstempel neuer Snapshots (aktuelle Zeit: Höchstalter-Prüfung)
        self.nodes = ["pve1"]    # Cluster: weitere Nodes anhängen; VMs mit "node" (Standard pve1)
        self.migrations = []     # (vmid, von, nach, Formular)
        self.remote_peer = None  # anderer FakePve: Ziel von remote_migrate
        self.remote_calls = []
        self.fingerprint = ""    # SHA-256 des eigenen Zertifikats (AA:BB:…)
        self.vms = {
            9000: {"name": "ubuntu-2404", "template": 1, "status": "stopped",
                   "config": {"scsi0": "local-lvm:base", "ide2": "local-lvm:vm-9000-cloudinit,media=cdrom"}},
            100: {"name": "fremd01", "template": 0, "status": "running", "uptime": 3600, "cpu": 0.25, "maxcpu": 2,
                  "mem": 1 << 30, "maxmem": 2 << 30, "maxdisk": 20 << 30,
                  "config": {"net0": "virtio=BC:24:11:AA:00:64,bridge=vmbr0", "scsi0": "local-lvm:vm-100-disk-0"},
                  "snapshots": [{"name": "vor-update", "snaptime": 1760000000}]},
        }
        # Zustand für die Proxmox-Überwachung (pvemon)
        self.node_status = {"node": "pve1", "status": "online", "cpu": 0.1, "maxcpu": 8, "mem": 8 << 30,
                            "maxmem": 32 << 30, "uptime": 86400}
        self.swap = {"used": 0, "total": 8 << 30}
        self.loadavg = ["0.50", "0.40", "0.30"]
        self.apt_updates = [{"Package": "pve-manager"}]
        self.certs = [{"filename": "pve-ssl.pem", "subject": "/CN=pve1", "notafter": 1760000000 + 86400 * 3650}]
        self.zfs = [{"name": "rpool", "health": "ONLINE", "size": 100 << 30, "alloc": 20 << 30}]
        self.storages = [{"storage": "local-lvm", "node": "pve1", "plugintype": "lvmthin", "shared": 0,
                          "status": "available", "disk": 40 << 30, "maxdisk": 100 << 30},
                         {"storage": "pbs", "node": "pve1", "plugintype": "pbs", "shared": 1,
                          "status": "available", "disk": 300 << 30, "maxdisk": 1000 << 30}]
        self.disks = [{"devpath": "/dev/nvme0n1", "model": "Samsung SSD 980 PRO 1TB", "serial": "S5GXNX0R", "size": 1000 << 30,
                       "type": "nvme", "health": "PASSED", "wearout": 97, "used": "ZFS"},
                      {"devpath": "/dev/sda", "model": "WDC WD40EFRX", "serial": "WD-WCC7K", "size": 4000 << 30,
                       "type": "hdd", "health": "PASSED", "wearout": "N/A"}]
        self.ceph = None          # z. B. {"health": {"status": "HEALTH_WARN", "checks": {...}}}
        self.quorate = 1
        self.backups = [{"volid": "pbs:backup/vm/100/2026-10-08T02:00:00Z", "vmid": 100, "ctime": 1759888800,
                         "size": 5 << 30}]
        cert, key = tmp_path / "pve.crt", tmp_path / "pve.key"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "2", "-subj", "/CN=pve",
                        "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _reply(self, data, status=200):
                body = json.dumps({"data": data} if status < 400 else {"data": None, "errors": data}).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def handle_one(self, method):
                if self.headers.get("Authorization") != "PVEAPIToken=root@pam!syschecker=geheim":
                    return self._reply(None, 401)
                length = int(self.headers.get("Content-Length") or 0)
                form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode()).items()} if length else {}
                url = urlsplit(self.path)
                path = url.path.removeprefix("/api2/json")
                query = {k: v[0] for k, v in parse_qs(url.query).items()}
                fake.calls.append((method, path, form))
                parts = path.strip("/").split("/")
                node = "pve1"
                if len(parts) >= 2 and parts[0] == "nodes" and parts[1] in fake.nodes:
                    node = parts[1]               # alle Nodes verhalten sich wie pve1, VMs aber nur auf ihrem Node
                    parts[1] = "pve1"
                    path = "/" + "/".join(parts)
                with fake_lock:
                    return self._route(method, path, parts, query, form, node)

            def _route(self, method, path, parts, query, form, node="pve1"):
                vms = fake.vms
                if method == "GET" and len(parts) == 6 and parts[2] == "qemu" and parts[4] == "agent":
                    g = fake.guest.get(int(parts[3]))
                    if g is None:
                        return self._reply("QEMU guest agent is not running", 500)
                    return self._reply({"result": g.get(parts[5], {})})
                if path.startswith("/nodes/pve1/tasks/") and path.endswith("/log"):
                    upid = unquote(parts[3])
                    return self._reply([{"n": i + 1, "t": t} for i, t in enumerate(fake.task_logs.get(upid, []))])
                if method == "DELETE" and path.startswith("/nodes/pve1/tasks/"):
                    upid = unquote(parts[3])
                    fake.running.discard(upid)
                    fake.tasks[upid] = "interrupted by signal"
                    fake.stopped.append(upid)
                    return self._reply(None)
                if (method, path) == ("GET", "/nodes/pve1/tasks"):
                    if query.get("vmid"):
                        return self._reply([t for t in fake.task_list if str(t.get("id")) == query["vmid"]])
                    return self._reply(fake.active_tasks)
                if path.startswith("/nodes/pve1/tasks/"):
                    upid = unquote(parts[3])
                    if upid in fake.running:
                        return self._reply({"status": "running"})
                    return self._reply({"status": "stopped", "exitstatus": fake.tasks.get(upid, "OK")})
                if (method, path) == ("POST", "/nodes/pve1/vzdump"):
                    vmid = int(form["vmid"])
                    upid = f"UPID:pve1:vzdump{vmid}:{form['storage']}"
                    fake.task_logs[upid] = [f"INFO: starting new backup job: vzdump {vmid} --storage {form['storage']}"]
                    if form["storage"] in fake.upload_hook:
                        fake.task_logs[upid].append("syschecker-upload: OK vzdump-qemu-100-x.vma.zst -> syschecker1:b")
                        fake.task_logs[upid] += fake.target_listing.get(form["storage"], [])
                    if "vzdump" in fake.hold:
                        fake.running.add(upid)
                    if "vzdump" in fake.fail:
                        fake.tasks[upid] = "job errors"
                        fake.task_logs[upid].append(f"ERROR: Backup of VM {vmid} failed - no space left on device")
                    elif "upload" in fake.fail:                    # Sicherung da, Upload gescheitert, Datei bleibt liegen
                        fake.tasks[upid] = "job errors"
                        fake.task_logs[upid] = [x for x in fake.task_logs[upid] if "upload: OK" not in x]
                        fake.task_logs[upid].append("syschecker-upload: FEHLER Restic-Sicherung nach rclone:x")
                        fake.backups.append({"volid": f"{form['storage']}:backup/vm/{vmid}/new", "vmid": vmid,
                                             "ctime": 1760000000, "size": 1 << 30, "notes": form.get("notes-template", "")})
                    else:
                        fake.tasks[upid] = "OK"
                        fake.backups.append({"volid": f"{form['storage']}:backup/vm/{vmid}/new", "vmid": vmid,
                                             "ctime": 1760000000, "size": 1 << 30, "notes": form.get("notes-template", "")})
                    return self._reply(upid)
                if method == "DELETE" and path.startswith("/nodes/pve1/storage/") and "/content/" in path:
                    vol = unquote(path.split("/content/", 1)[1])
                    fake.deleted_volumes.append(vol)
                    fake.backups = [b for b in fake.backups if b["volid"] != vol]
                    for lst in fake.volumes.values():
                        if vol in lst:
                            lst.remove(vol)
                    return self._reply("UPID:pve1:imgdel")
                if method == "GET" and path.startswith("/nodes/pve1/storage/") and path.endswith("/content") \
                        and path.split("/")[4] in fake.storage_backups and query.get("content") == "backup":
                    return self._reply([dict(b, content="backup") for b in fake.storage_backups[path.split("/")[4]]])
                if method == "GET" and path.startswith("/nodes/pve1/storage/") and path.endswith("/content") \
                        and path.split("/")[4] in fake.volumes:
                    return self._reply([{"volid": v, "content": "backup"} for v in fake.volumes[path.split("/")[4]]])
                if (method, path) == ("GET", "/storage/local"):
                    return self._reply({"storage": "local", "content": "iso,vztmpl,backup,import"})
                if (method, path) == ("GET", "/version"):
                    return self._reply({"version": "8.2.4"})
                if (method, path) == ("GET", "/nodes"):
                    return self._reply([fake.node_status] + [dict(fake.node_status, node=n) for n in fake.nodes[1:]])
                if (method, path) == ("GET", "/nodes/pve1/status"):
                    return self._reply({"loadavg": fake.loadavg, "pveversion": "pve-manager/8.2.4/faa83925c9641325",
                                        "kversion": "Linux 6.8.12-1-pve #1 SMP PREEMPT_DYNAMIC",
                                        "swap": fake.swap,
                                        "memory": {"used": fake.node_status["mem"],
                                                   "total": fake.node_status["maxmem"]}})
                if (method, path) == ("GET", "/nodes/pve1/apt/update"):
                    return self._reply(fake.apt_updates)
                if method == "GET" and len(parts) == 4 and parts[0] == "nodes" and parts[2:] == ["disks", "list"]:
                    return self._reply(fake.disks)
                if (method, path) == ("GET", "/nodes/pve1/certificates/info"):
                    return self._reply(fake.certs)
                if (method, path) == ("GET", "/nodes/pve1/disks/zfs"):
                    return self._reply(fake.zfs)
                if (method, path) == ("GET", "/cluster/ceph/status"):
                    if fake.ceph is None:
                        return self._reply("binary not installed: /usr/bin/ceph-mon", 500)
                    return self._reply(fake.ceph)
                if (method, path) == ("GET", "/cluster/status"):
                    return self._reply([{"type": "cluster", "name": "lab", "quorate": fake.quorate, "nodes": 1},
                                        {"type": "node", "name": fake.nodes[0], "online": 1, "local": 1}]
                                       + [{"type": "node", "name": n, "online": 1, "local": 0}
                                          for n in fake.nodes[1:]])
                if (method, path) == ("GET", "/nodes/pve1/network"):
                    return self._reply([{"iface": "vmbr0"}, {"iface": "vmbr1"}])
                if (method, path) == ("GET", "/nodes/pve1/storage"):
                    if query.get("content") == "snippets":          # nur Storages mit Inhaltstyp „Snippets“
                        return self._reply([] if fake.snippets is None else [{"storage": "local"}])
                    if query.get("content") == "backup":
                        return self._reply([{"storage": "pbs", "type": "pbs"},
                                            dict({"storage": "nas-b", "type": "dir"}, **fake.staging_space)])
                    return self._reply([{"storage": "local-lvm"}])
                if (method, path) == ("GET", "/nodes/pve1/storage/local/content") and query.get("content") == "snippets":
                    if fake.snippets is None:
                        return self._reply("storage 'local' does not support content-type 'snippets'", 500)
                    return self._reply([{"volid": v, "content": "snippets"} for v in fake.snippets])
                if (method, path) == ("GET", "/nodes/pve1/storage/pbs/content"):
                    return self._reply([b for b in fake.backups if not b["volid"].startswith("nas-b:")])
                if (method, path) == ("GET", "/nodes/pve1/storage/nas-b/content"):
                    return self._reply([b for b in fake.backups if b["volid"].startswith("nas-b:")])
                if (method, path) == ("GET", "/cluster/nextid"):
                    return self._reply(str(fake.next_id))
                if (method, path) == ("GET", "/cluster/resources") and query.get("type") == "storage":
                    return self._reply([dict(st, type="storage", id=f"storage/{st['node']}/{st['storage']}")
                                        for st in fake.storages])
                if (method, path) == ("GET", "/cluster/resources"):
                    return self._reply([{"vmid": i, "type": "qemu", "node": v.get("node", "pve1"), "name": v["name"],
                                         "status": v["status"], "template": v.get("template", 0),
                                         **({"tags": v["tags"]} if v.get("tags") else {}),
                                         "cpu": v.get("cpu", 0) if v["status"] == "running" else 0,
                                         "maxcpu": v.get("maxcpu", 1), "mem": v.get("mem", 0) if v["status"] == "running"
                                         else 0, "maxmem": v.get("maxmem", 1 << 30), "disk": 0,
                                         "maxdisk": v.get("maxdisk", 10 << 30),
                                         "uptime": v.get("uptime", 0) if v["status"] == "running" else 0}
                                        for i, v in sorted(vms.items())])
                if (method, path) == ("POST", "/nodes/pve1/qemu") and form.get("archive"):   # qmrestore
                    import re as _re
                    new = int(form["vmid"])
                    src = int(_re.search(r"/vm/(\d+)/|vzdump-(?:qemu|lxc)-(\d+)-", form["archive"]).group(1) or
                              _re.search(r"vzdump-(?:qemu|lxc)-(\d+)-", form["archive"]).group(1))
                    upid = f"UPID:pve1:qmrestore{new}"
                    fake.restores.append(dict(form))
                    if "restore" in fake.fail:
                        fake.tasks[upid] = "unable to restore VM - no space left"
                        return self._reply(upid)
                    cfg = dict(vms.get(src, {}).get("config") or {})
                    vms[new] = {"name": vms.get(src, {}).get("name", "x"), "template": 0, "status": "stopped",
                                "config": cfg}
                    fake.next_id = new + 1
                    fake.tasks[upid] = "OK"
                    return self._reply(upid)
                if (method, path) == ("GET", "/nodes/pve1/qemu"):
                    return self._reply([{"vmid": i, "name": v["name"], "template": v.get("template", 0),
                                         "status": v["status"]} for i, v in sorted(vms.items())
                                        if v.get("node", "pve1") == node])
                if len(parts) >= 4 and parts[:3] == ["nodes", "pve1", "qemu"] and parts[3].isdigit():
                    vmid = int(parts[3])
                    rest = parts[4:]
                    if vmid not in vms:
                        return self._reply(f"VM {vmid} existiert nicht", 404)
                    vm = vms[vmid]
                    if vm.get("node", "pve1") != node:
                        return self._reply(f"Configuration file 'nodes/{node}/qemu-server/{vmid}.conf' does not exist",
                                           500)
                    if method == "POST" and rest == ["clone"]:
                        new = int(form["newid"])
                        target = form.get("target") or node
                        if target != node:
                            disk_st = str(vm["config"].get("scsi0", "")).split(":", 1)[0]
                            if not any(st["storage"] == disk_st and st.get("shared") for st in fake.storages):
                                return self._reply(f"can't clone VM to node '{target}' (VM uses local storage)", 500)
                        vms[new] = {"name": form.get("name", ""), "template": 0, "status": "stopped", "node": target,
                                    "config": {"scsi0": f"local-lvm:vm-{new}-disk-0,size=3G", "smbios1": UUID,
                                               **{k: v for k, v in vm["config"].items() if k in ("serial0", "vga")}}}
                        fake.next_id = new + 1
                        return self._reply(f"UPID:{node}:clone{new}")
                    if method == "POST" and rest == ["remote_migrate"]:
                        fake.remote_calls.append(dict(form))
                        ep = dict(x.split("=", 1) for x in form["target-endpoint"].split(","))
                        peer = fake.remote_peer
                        upid = f"UPID:{node}:remotemigrate{vmid}"
                        if not peer or f"https://{ep['host']}:{ep['port']}" != peer.url \
                                or ep.get("fingerprint") != peer.fingerprint \
                                or ep["apitoken"] != "PVEAPIToken=root@pam!syschecker=geheim":
                            fake.tasks[upid] = "remote migration failed: target unreachable or auth failed"
                            return self._reply(upid)
                        new = int(form["target-vmid"])
                        peer.vms[new] = dict(vm, node=peer.nodes[0], config=dict(vm["config"]),
                                             status="running" if form.get("online") == "1" else "stopped")
                        if form.get("delete") == "1":
                            del vms[vmid]
                        else:
                            vm["status"] = "stopped"
                        fake.tasks[upid] = "OK"
                        return self._reply(upid)
                    if method == "POST" and rest == ["migrate"]:
                        fake.migrations.append((vmid, node, form["target"], dict(form)))
                        vm["node"] = form["target"]
                        return self._reply(f"UPID:{node}:migrate{vmid}")
                    if rest == ["config"] and method == "GET":
                        return self._reply(vm["config"])
                    if rest == ["config"] and method == "POST":
                        fake.vm_config = form
                        vm["config"].update(form)
                        if fake.config_upid:
                            upid = f"UPID:pve1:qmconfig{vmid}"
                            fake.tasks[upid] = "OK"
                            return self._reply(upid)
                        return self._reply(None)
                    if rest == ["status", "current"] and method == "GET":
                        return self._reply({"status": "stopped" if "crash" in fake.fail else vm["status"]})
                    if rest == ["agent", "ping"] and method == "POST":
                        if vmid in fake.guest and vm["status"] == "running":
                            return self._reply({})
                        return self._reply("QEMU guest agent is not running", 500)
                    if rest == ["resize"] and method == "PUT":
                        return self._reply(None)
                    if rest == ["snapshot"] and method == "GET":
                        return self._reply([{"name": "current"}] + vm.get("snapshots", []))
                    if rest == ["snapshot"] and method == "POST":
                        upid = f"UPID:pve1:snap{vmid}{form['snapname']}"
                        if "snapshot" in fake.fail:
                            fake.tasks[upid] = "snapshot feature is not available"
                        else:
                            fake.tasks[upid] = "OK"
                            vm.setdefault("snapshots", []).append({"name": form["snapname"], "snaptime": fake.clock,
                                                                   "description": form.get("description", "")})
                            fake.clock += 60
                        return self._reply(upid)
                    if len(rest) == 3 and rest[0] == "snapshot" and rest[2] == "rollback" and method == "POST":
                        fake.rolled_back.append((vmid, rest[1], form.get("start")))
                        if form.get("start"):
                            vm["status"] = "running"
                        return self._reply(f"UPID:pve1:rollback{vmid}")
                    if len(rest) == 2 and rest[0] == "snapshot" and method == "DELETE":
                        vm["snapshots"] = [s for s in vm.get("snapshots", []) if s["name"] != rest[1]]
                        return self._reply(f"UPID:pve1:delsnap{vmid}")
                    if len(rest) == 2 and rest[0] == "status" and method == "POST" and rest[1] == "start" \
                            and fake.start_busy:
                        fake.start_busy -= 1
                        return self._reply("got no worker upid - start worker failed", 500)
                    if len(rest) == 2 and rest[0] == "status" and method == "POST":
                        vm["status"] = {"start": "running", "stop": "stopped", "shutdown": "stopped",
                                        "reboot": "running"}[rest[1]]
                        return self._reply(f"UPID:pve1:{rest[1]}{vmid}")
                    if not rest and method == "DELETE":
                        if vm["status"] == "running":
                            return self._reply("VM is running - destroy failed", 500)
                        del vms[vmid]
                        return self._reply(f"UPID:pve1:destroy{vmid}")
                return self._reply(None, 404)

            def do_GET(self):
                self.handle_one("GET")

            def do_POST(self):
                self.handle_one("POST")

            def do_PUT(self):
                self.handle_one("PUT")

            def do_DELETE(self):
                self.handle_one("DELETE")

        fake_lock = threading.Lock()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(cert), str(key))
        self.server.socket = ctx.wrap_socket(self.server.socket, server_side=True)
        self.url = f"https://127.0.0.1:{self.server.server_address[1]}"
        der = ssl.PEM_cert_to_DER_cert(cert.read_text())
        import hashlib
        digest = hashlib.sha256(der).hexdigest().upper()
        self.fingerprint = ":".join(digest[i:i + 2] for i in range(0, 64, 2))
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
