"""Nachgebaute API eines Proxmox Backup Servers (HTTPS, selbst signiert) für Tests."""

import hashlib
import json
import ssl
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

TOKEN = "PBSAPIToken=root@pam!syschecker:1b9a6c3e-0c1d-4a5b-9e8f-112233445566"
GIB = 1 << 30


class FakePbs:
    def __init__(self, tmp_path):
        now = int(time.time())
        self.calls = []
        self.usage = [{"store": "main", "total": 1000 * GIB, "used": 870 * GIB, "avail": 130 * GIB,
                       "estimated-full-date": now + 10 * 86400}]
        self.namespaces = {"main": [{"ns": ""}, {"ns": "standort-b"}]}
        self.snapshots = {
            ("main", ""): [
                {"backup-type": "vm", "backup-id": "100", "backup-time": now - 3600, "size": 5 * GIB,
                 "verification": {"state": "ok"}},
                {"backup-type": "vm", "backup-id": "100", "backup-time": now - 86400 - 3600, "size": 5 * GIB,
                 "verification": {"state": "failed"}},
                {"backup-type": "vm", "backup-id": "101", "backup-time": now - 5 * 86400, "size": 2 * GIB},
                {"backup-type": "ct", "backup-id": "200", "backup-time": now - 60 * 86400, "size": GIB},
            ],
            ("main", "standort-b"): [
                {"backup-type": "host", "backup-id": "fileserver", "backup-time": now - 7200, "size": GIB,
                 "verification": {"state": "ok"}},
            ],
        }
        self.verify = [{"id": "v-main", "store": "main", "schedule": "daily", "last-run-state": "ok",
                        "last-run-endtime": now - 7200, "next-run": now + 79200}]
        self.gc = [{"store": "main", "last-run-state": "ok", "last-run-endtime": now - 86400,
                    "pending-bytes": 3 * GIB, "removed-bytes": GIB}]
        self.sync = [{"id": "s-offsite", "store": "main", "remote": "pbs-b", "remote-store": "copy",
                      "schedule": "hourly", "last-run-state": "TASK ERROR: connection refused",
                      "last-run-endtime": now - 600}]
        cert, key = tmp_path / "pbs.crt", tmp_path / "pbs.key"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "2", "-subj", "/CN=pbs",
                        "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _reply(self, data, status=200):
                body = json.dumps({"data": data} if status < 400 else {"data": None, "message": data}).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                if self.headers.get("Authorization") != TOKEN:
                    return self._reply("authentication failure", 401)
                url = urlsplit(self.path)
                path = url.path.removeprefix("/api2/json")
                query = {k: v[0] for k, v in parse_qs(url.query).items()}
                fake.calls.append(("GET", path, query))
                parts = path.strip("/").split("/")
                if path == "/version":
                    return self._reply({"version": "3.2", "release": "7", "repoid": "x"})
                if path == "/nodes/localhost/status":
                    return self._reply({"cpu": 0.05, "memory": {"used": 4 * GIB, "total": 16 * GIB},
                                        "root": {"used": 10 * GIB, "total": 50 * GIB}, "uptime": 86400,
                                        "loadavg": [0.3, 0.2, 0.1]})
                if path == "/status/datastore-usage":
                    return self._reply(fake.usage)
                if path == "/admin/verify":
                    return self._reply(fake.verify)
                if path == "/admin/gc":
                    return self._reply(fake.gc)
                if path == "/admin/sync":
                    return self._reply(fake.sync)
                if len(parts) == 4 and parts[:2] == ["admin", "datastore"] and parts[3] == "namespace":
                    return self._reply(fake.namespaces.get(parts[2], [{"ns": ""}]))
                if len(parts) == 4 and parts[:2] == ["admin", "datastore"] and parts[3] == "snapshots":
                    return self._reply(fake.snapshots.get((parts[2], query.get("ns", "")), []))
                return self._reply("not found", 404)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(cert), str(key))
        self.server.socket = ctx.wrap_socket(self.server.socket, server_side=True)
        self.url = f"https://127.0.0.1:{self.server.server_address[1]}"
        digest = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest().upper()
        self.fingerprint = ":".join(digest[i:i + 2] for i in range(0, 64, 2))
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
