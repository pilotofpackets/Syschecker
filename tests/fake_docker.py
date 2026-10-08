"""Minimaler Fake der Docker-Engine-API auf einem Unix-Socket (für Tests)."""

import json
import socketserver
import threading
from http.server import BaseHTTPRequestHandler

OLD = "sha256:" + "a" * 64
NEW = "sha256:" + "b" * 64

CONTAINERS = [
    {"Id": "1" * 64, "Names": ["/frigate"], "Image": "ghcr.io/blakeblackshear/frigate:stable", "ImageID": OLD,
     "State": "running", "Status": "Up 3 days (healthy)", "Created": 1700000000,
     "Labels": {"com.docker.compose.project": "nvr", "com.docker.compose.service": "frigate",
                "com.docker.compose.project.working_dir": "/opt/nvr",
                "com.docker.compose.project.config_files": "/opt/nvr/compose.yaml"},
     "Ports": [{"IP": "0.0.0.0", "PrivatePort": 5000, "PublicPort": 5000, "Type": "tcp"}]},
    {"Id": "2" * 64, "Names": ["/mosquitto"], "Image": "eclipse-mosquitto:2", "ImageID": NEW,
     "State": "exited", "Status": "Exited (1) 2 hours ago", "Created": 1700000000, "Labels": {}, "Ports": []},
]
INSPECT = {
    "1" * 64: {"Image": OLD, "RestartCount": 0, "Config": {"Image": "ghcr.io/blakeblackshear/frigate:stable"},
               "State": {"Status": "running", "ExitCode": 0, "StartedAt": "2026-10-05T10:00:00Z",
                         "Health": {"Status": "healthy"}},
               "HostConfig": {"RestartPolicy": {"Name": "unless-stopped"}}},
    "2" * 64: {"Image": NEW, "RestartCount": 7, "Config": {"Image": "eclipse-mosquitto:2"},
               "State": {"Status": "exited", "ExitCode": 1, "StartedAt": "2026-10-08T10:00:00Z"},
               "HostConfig": {"RestartPolicy": {"Name": "on-failure"}}},
}
IMAGES = [
    {"Id": OLD, "RepoTags": [], "Created": 1690000000,
     "RepoDigests": ["ghcr.io/blakeblackshear/frigate@sha256:" + "1" * 64]},
    {"Id": "sha256:" + "c" * 64, "RepoTags": ["ghcr.io/blakeblackshear/frigate:stable"], "Created": 1700000000,
     "RepoDigests": ["ghcr.io/blakeblackshear/frigate@sha256:" + "3" * 64]},
    {"Id": NEW, "RepoTags": ["eclipse-mosquitto:2"], "Created": 1700000000,
     "RepoDigests": ["eclipse-mosquitto@sha256:" + "2" * 64]},
]
REMOTE = {"ghcr.io/blakeblackshear/frigate:stable": "sha256:" + "3" * 64,
          "eclipse-mosquitto:2": "sha256:" + "2" * 64}


class Handler(BaseHTTPRequestHandler):
    calls = []

    def log_message(self, *args):
        pass

    def _send(self, status, data=None):
        body = json.dumps(data).encode() if data is not None else b""
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        Handler.calls.append(("GET", self.path))
        path = self.path.split("?")[0]
        if path == "/version":
            return self._send(200, {"Version": "27.3.1", "ApiVersion": "1.47"})
        if path == "/containers/json":
            return self._send(200, CONTAINERS)
        if path == "/images/json":
            return self._send(200, IMAGES)
        if path.startswith("/containers/") and path.endswith("/json"):
            return self._send(200, INSPECT[path.split("/")[2]])
        if path.startswith("/distribution/"):
            ref = path[len("/distribution/"):-len("/json")]
            return self._send(200, {"Descriptor": {"digest": REMOTE[ref]}})
        self._send(404, {"message": "not found"})

    def do_POST(self):
        Handler.calls.append(("POST", self.path))
        if self.path == "/containers/mosquitto/restart":
            return self._send(204)
        self._send(404, {"message": "No such container"})


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


class FakeHandler(Handler):
    # UnixStreamServer liefert client_address als String; BaseHTTPRequestHandler erwartet ein Tupel
    def address_string(self):
        return "unix"


def start(path):
    srv = Server(path, FakeHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv
