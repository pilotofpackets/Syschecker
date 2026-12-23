"""Ausgehende TLS-Verbindungen vertrauen der internen CA (SYSCHECKER_CA_FILE) zusätzlich zu den System-CAs."""

import http.server
import json
import shutil
import ssl
import subprocess
import threading
import urllib.error

import pytest

from syschecker_server import proxmox, tlsctx, vulns


@pytest.fixture
def internal_ca_server(tmp_path):
    if not shutil.which("openssl"):
        pytest.skip("openssl fehlt")

    def ossl(*args):
        subprocess.run(["openssl", *args], check=True, capture_output=True, cwd=tmp_path)
    # interne CA wie in vielen Firmen: Root-CA, Serverzertifikat für den Namen/die IP
    ossl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "30", "-subj", "/CN=Firmen-Root-CA",
         "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
         "-keyout", "ca.key", "-out", "ca.crt")
    ossl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-subj", "/CN=intern.lan", "-keyout", "srv.key", "-out", "srv.csr")
    (tmp_path / "ext.cnf").write_text("subjectAltName=DNS:localhost,IP:127.0.0.1\n")
    ossl("x509", "-req", "-in", "srv.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial", "-days", "10",
         "-extfile", "ext.cnf", "-out", "srv.crt")

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            body = json.dumps({"data": {"version": "8.2.4"}}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(tmp_path / "srv.crt"), str(tmp_path / "srv.key"))
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield tmp_path / "ca.crt", f"https://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    tlsctx.configure("")


def test_outgoing_https_trusts_internal_ca(internal_ca_server):
    ca, url = internal_ca_server
    tlsctx.configure("")
    with pytest.raises(urllib.error.URLError):
        vulns._http_get(url + "/x")                                   # ohne interne CA: nicht vertrauenswürdig
    tlsctx.configure(str(ca))
    assert json.loads(vulns._http_get(url + "/x"))["data"]["version"] == "8.2.4"
    # System-CAs bleiben zusätzlich erhalten
    assert len(tlsctx.context().get_ca_certs()) >= 1


def test_proxmox_ca_mode_uses_internal_ca(internal_ca_server):
    ca, url = internal_ca_server
    cfg = dict(proxmox.DEFAULT_CONFIG, url=url, token_id="root@pam!x", token_secret="s", tls_mode="ca")
    tlsctx.configure("")
    with pytest.raises(proxmox.ProxmoxError):
        proxmox.ProxmoxClient(cfg, timeout=5).version()
    tlsctx.configure(str(ca))
    assert proxmox.ProxmoxClient(cfg, timeout=5).version()["version"] == "8.2.4"
    # CA direkt an der Umgebung hinterlegt geht weiterhin
    tlsctx.configure("")
    cfg["ca_pem"] = ca.read_text()
    assert proxmox.ProxmoxClient(cfg, timeout=5).version()["version"] == "8.2.4"


def test_broken_ca_file_is_ignored(tmp_path):
    bad = tmp_path / "ca.crt"
    bad.write_text("-----BEGIN CERTIFICATE-----\nkaputt\n-----END CERTIFICATE-----\n")
    tlsctx.configure(str(bad))
    try:
        assert tlsctx.context().verify_mode == ssl.CERT_REQUIRED       # kein Absturz, System-CAs gelten weiter
    finally:
        tlsctx.configure("")
