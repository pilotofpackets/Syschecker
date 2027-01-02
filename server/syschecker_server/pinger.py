"""ICMP-Ping der Hosts vom Server aus (IPv4).

Reihenfolge der Methoden: unprivilegierter ICMP-Socket (net.ipv4.ping_group_range), Raw-Socket
(root/CAP_NET_RAW), `ping`-Programm. Ist nichts davon möglich, bleibt der Ping abgeschaltet.
"""

from __future__ import annotations

import logging
import os
import re
import select
import shutil
import socket
import struct
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from . import expected, standby
from .db import Database

log = logging.getLogger("syschecker.ping")
_seq_lock = threading.Lock()
_seq = 0


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def _next_seq() -> int:
    global _seq
    with _seq_lock:
        _seq = (_seq + 1) & 0xFFFF
        return _seq


def _packet(ident: int, seq: int) -> bytes:
    payload = struct.pack("!d", time.time()) + b"syschecker"
    header = struct.pack("!BBHHH", 8, 0, 0, ident, seq)
    csum = _checksum(header + payload)
    return struct.pack("!BBHHH", 8, 0, csum, ident, seq) + payload


def _ping_socket(address: str, timeout: float, kind: int) -> float | None:
    sock = socket.socket(socket.AF_INET, kind, socket.IPPROTO_ICMP)
    try:
        waiter = select.poll()                  # nicht select(): das scheitert, sobald 1024 Dateien/Verbindungen offen sind
        waiter.register(sock, select.POLLIN)
        ident, seq = os.getpid() & 0xFFFF, _next_seq()
        start = time.monotonic()
        sock.sendto(_packet(ident, seq), (address, 0))
        deadline = start + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            if not waiter.poll(max(1, remaining * 1000)):
                return None
            data, src = sock.recvfrom(1024)
            if kind == socket.SOCK_RAW:
                data = data[(data[0] & 0x0F) * 4:]   # IP-Header überspringen
            if len(data) < 8 or src[0] != address:
                continue
            icmp_type, _, _, _, rseq = struct.unpack("!BBHHH", data[:8])
            # Bei SOCK_DGRAM setzt der Kernel die ID selbst; die Sequenznummer bleibt erhalten
            if icmp_type == 0 and rseq == seq:
                return (time.monotonic() - start) * 1000
    finally:
        sock.close()


def _ping_binary(address: str, timeout: float) -> float | None:
    proc = subprocess.run(["ping", "-n", "-c", "1", "-W", str(max(1, int(timeout))), address],
                          capture_output=True, text=True, timeout=timeout + 2)
    if proc.returncode != 0:
        return None
    m = re.search(r"time[=<]([\d.]+)\s*ms", proc.stdout)
    return float(m.group(1)) if m else 0.0


def detect_method() -> str | None:
    for name, kind in (("icmp-dgram", socket.SOCK_DGRAM), ("icmp-raw", socket.SOCK_RAW)):
        try:
            socket.socket(socket.AF_INET, kind, socket.IPPROTO_ICMP).close()
            return name
        except OSError:
            continue
    return "ping" if shutil.which("ping") else None


def ping(address: str, method: str, timeout: float = 1.0) -> float | None:
    """Antwortzeit in ms oder None."""
    try:
        if method == "icmp-dgram":
            return _ping_socket(address, timeout, socket.SOCK_DGRAM)
        if method == "icmp-raw":
            return _ping_socket(address, timeout, socket.SOCK_RAW)
        if method == "ping":
            return _ping_binary(address, timeout)
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
    return None


def reach(address: str, method: str) -> float | None:
    """Wie ``ping``, fragt aber ein zweites Mal nach: ein einzelnes verlorenes Paket heißt nicht „keine Antwort“."""
    rtt = ping(address, method)
    return ping(address, method) if rtt is None else rtt


VM_DOWN_AFTER = 60       # Sekunden ohne Ping-Antwort, bis eine VM ohne Agent als nicht erreichbar gemeldet wird


class Pinger:
    def __init__(self, db: Database, interval: int = 10):
        self.db = db
        self.interval = interval
        self.method = detect_method()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.pool = ThreadPoolExecutor(max_workers=32, thread_name_prefix="syschecker-ping")
        self.notifier = None                       # wird in main.py gesetzt
        self.active_since = 0.0                    # seit wann dieser Server pingt (Start, Übernahme als Standby)

    def targets(self) -> list[dict]:
        return self.db.query("SELECT id, primary_ip FROM hosts WHERE primary_ip IS NOT NULL AND primary_ip != '' "
                             "AND primary_ip NOT LIKE '%:%' AND role != 'client'")     # Clients: kein Ping

    def vm_targets(self) -> list[dict]:
        """VMs ohne Agent (z. B. Windows, fremde VMs): IP fest eingetragen oder vom Guest-Agent/Cloud-Init."""
        rows = self.db.query("SELECT cluster_id, vmid, name, status, ping_ok_at, ping_alert, "
                             "COALESCE(NULLIF(ip_manual, ''), ip_guest) AS ip FROM proxmox_vms "
                             "WHERE template = 0 AND host_id IS NULL AND status = 'running'")
        return [r for r in rows if r["ip"] and ":" not in r["ip"]]

    def run_vms(self, now: int | None = None) -> int:
        now = now or int(time.time())
        vms = self.vm_targets()
        results = list(self.pool.map(lambda v: (v, reach(v["ip"], self.method)), vms))
        for vm, rtt in results:
            key = (vm["cluster_id"], vm["vmid"])
            if rtt is None:
                self.db.execute("UPDATE proxmox_vms SET ping_checked_at = ?, ping_ms = NULL WHERE cluster_id = ? "
                                "AND vmid = ?", (now, *key))
                # erst melden, wenn sie schon einmal geantwortet hat (Windows sperrt Ping von Haus aus); die Zeit, in
                # der syschecker selbst weg war (Neustart, Update), zählt nicht
                if vm["ping_ok_at"] and now - max(vm["ping_ok_at"], self.active_since) > VM_DOWN_AFTER \
                        and not vm["ping_alert"] and not expected.vm_reason(self.db, *key, now):
                    self.db.execute("UPDATE proxmox_vms SET ping_alert = 1 WHERE cluster_id = ? AND vmid = ?", key)
                    if self.notifier:
                        self.notifier.emit("vm_unreachable", f"VM {vm['name'] or vm['vmid']} ({vm['ip']}) antwortet "
                                                             "nicht mehr auf Ping", "läuft laut Proxmox, ohne Agent", vm=key)
            else:
                self.db.execute("UPDATE proxmox_vms SET ping_checked_at = ?, ping_ms = ?, ping_ok_at = ?, "
                                "ping_alert = 0 WHERE cluster_id = ? AND vmid = ?", (now, round(rtt, 2), now, *key))
                if vm["ping_alert"] and self.notifier:
                    self.notifier.emit("vm_reachable", f"VM {vm['name'] or vm['vmid']} ({vm['ip']}) wieder erreichbar",
                                       vm=key)
        return len(results)

    def run_once(self) -> int:
        if not self.method or (self.db.get_setting("ping_enabled") or "1") != "1":
            return 0
        try:
            self.run_vms()
        except Exception:  # noqa: BLE001 - Host-Ping soll weiterlaufen
            log.exception("Fehler beim Ping der VMs")
        hosts = self.targets()
        now = int(time.time())
        results = list(self.pool.map(lambda h: (h["id"], reach(h["primary_ip"], self.method)), hosts))
        with self.db.tx() as c:
            for host_id, rtt in results:
                if rtt is None:
                    c.execute("UPDATE hosts SET ping_checked_at = ?, ping_ms = NULL WHERE id = ?", (now, host_id))
                else:
                    c.execute("UPDATE hosts SET ping_checked_at = ?, ping_ms = ?, ping_ok_at = ? WHERE id = ?",
                              (now, round(rtt, 2), now, host_id))
        return len(results)

    def start(self) -> None:
        if self._thread or not self.method:
            if not self.method:
                log.warning("Ping nicht möglich (kein ICMP-Socket und kein ping-Programm) – nur HTTPS-Lebenszeichen")
            return
        self.active_since = time.time()

        def loop():
            was_active = True
            while not self._stop.wait(self.interval):
                try:
                    if standby.active():
                        if not was_active:
                            self.active_since = time.time()
                        was_active = True
                        self.run_once()
                    else:
                        was_active = False
                except Exception:  # noqa: BLE001 - Thread darf nicht sterben
                    log.exception("Fehler beim Ping")

        self._thread = threading.Thread(target=loop, name="syschecker-pinger", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)
            self._thread = None
        self.pool.shutdown(wait=False)
