"""Nachgebaute Proxmox-API (HTTPS, selbst signiert) für Tests."""

import json
import ssl
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit


class FakePve:
    def __init__(self, tmp_path):
        self.calls = []
        self.vm_config = {}
        cert, key = tmp_path / "pve.crt", tmp_path / "pve.key"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=pve",
                        "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _reply(self, data, status=200):
                body = json.dumps({"data": data}).encode()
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
                path = urlsplit(self.path).path.removeprefix("/api2/json")
                fake.calls.append((method, path, form))
                routes = {
                    ("GET", "/version"): {"version": "8.2.4"},
                    ("GET", "/nodes"): [{"node": "pve1"}],
                    ("GET", "/nodes/pve1/qemu"): [{"vmid": 9000, "name": "ubuntu-2404", "template": 1},
                                                  {"vmid": 100, "name": "vm"}],
                    ("GET", "/nodes/pve1/network"): [{"iface": "vmbr0"}, {"iface": "vmbr1"}],
                    ("GET", "/nodes/pve1/storage"): [{"storage": "local-lvm"}],
                    ("GET", "/cluster/nextid"): "123",
                    ("POST", "/nodes/pve1/qemu/9000/clone"): "UPID:pve1:clone",
                    ("GET", "/nodes/pve1/qemu/123/config"): {"scsi0": "local-lvm:vm-123-disk-0,size=3G",
                                                              "smbios1": "uuid=6f1c0f6e-8a7b-4c3d-9e2f-0a1b2c3d4e5f"},
                    ("PUT", "/nodes/pve1/qemu/123/resize"): None,
                    ("POST", "/nodes/pve1/qemu/123/status/start"): "UPID:pve1:start",
                }
                if (method, path) == ("POST", "/nodes/pve1/qemu/123/config"):
                    fake.vm_config = form
                    return self._reply(None)
                if path.startswith("/nodes/pve1/tasks/"):
                    return self._reply({"status": "stopped", "exitstatus": "OK"})
                if (method, path) in routes:
                    return self._reply(routes[(method, path)])
                return self._reply(None, 404)

            def do_GET(self):
                self.handle_one("GET")

            def do_POST(self):
                self.handle_one("POST")

            def do_PUT(self):
                self.handle_one("PUT")

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(cert), str(key))
        self.server.socket = ctx.wrap_socket(self.server.socket, server_side=True)
        self.url = f"https://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()


