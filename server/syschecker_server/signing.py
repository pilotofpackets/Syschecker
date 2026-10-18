"""Signierte Agent-Updates (Ed25519, RFC 8032, reines Python – der Agent prüft mit derselben Mathematik).

Zwei Betriebsarten:

- **Server-Schlüssel** (Standard): Der Server erzeugt beim ersten Start einen Schlüssel
  (`agent-signing.key` neben der Datenbank) und signiert die Agent-Datei selbst. Schützt gegen
  manipulierte Dateien und Übertragungsfehler, aber nicht gegen eine Übernahme des Servers.
- **Offline-Schlüssel** (`SYSCHECKER_AGENT_PUBKEY` gesetzt): Der private Schlüssel liegt nicht auf dem
  Server. Der Admin signiert jede Agent-Version auf einem anderen Rechner
  (`syschecker-server sign-agent --key …`) und legt `syschecker_agent.py.sig` neben die Agent-Datei.
  Ein übernommener Server kann dann keine eigene Agent-Version an die Hosts verteilen.

Die Hosts merken sich den öffentlichen Schlüssel bei der Installation (`update_pubkey` in agent.conf) und
installieren nur Updates mit gültiger Signatur.
"""

from __future__ import annotations

import base64
import hashlib
import os
import re
import secrets
from pathlib import Path

# --------------------------------------------------------------------------
# Ed25519 (RFC 8032, Abschnitt 5.1 / Referenzimplementierung Abschnitt 6)
# --------------------------------------------------------------------------

_P = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)


def _inv(x: int) -> int:
    return pow(x, _P - 2, _P)


def _add(p, q):
    a = (p[1] - p[0]) * (q[1] - q[0]) % _P
    b = (p[1] + p[0]) * (q[1] + q[0]) % _P
    c = 2 * p[3] * q[3] * _D % _P
    d = 2 * p[2] * q[2] % _P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _mul(s: int, p):
    q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            q = _add(q, p)
        p = _add(p, p)
        s >>= 1
    return q


def _equal(p, q) -> bool:
    return (p[0] * q[2] - q[0] * p[2]) % _P == 0 and (p[1] * q[2] - q[1] * p[2]) % _P == 0


def _recover_x(y: int, sign: int):
    if y >= _P:
        return None
    x2 = (y * y - 1) * _inv(_D * y * y + 1)
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = x * _SQRT_M1 % _P
    if (x * x - x2) % _P != 0:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


_GY = 4 * _inv(5) % _P
_GX = _recover_x(_GY, 0)
_G = (_GX, _GY, 1, _GX * _GY % _P)


def _compress(p) -> bytes:
    zinv = _inv(p[2])
    x, y = p[0] * zinv % _P, p[1] * zinv % _P
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def _decompress(s: bytes):
    if len(s) != 32:
        return None
    y = int.from_bytes(s, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % _P)


def _h(*parts: bytes) -> int:
    return int.from_bytes(hashlib.sha512(b"".join(parts)).digest(), "little")


def _expand(seed: bytes) -> tuple[int, bytes]:
    if len(seed) != 32:
        raise ValueError("Ed25519-Schlüssel muss 32 Byte lang sein")
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def public_key(seed: bytes) -> bytes:
    a, _ = _expand(seed)
    return _compress(_mul(a, _G))


def sign(seed: bytes, msg: bytes) -> bytes:
    a, prefix = _expand(seed)
    pub = _compress(_mul(a, _G))
    r = _h(prefix, msg) % _L
    rs = _compress(_mul(r, _G))
    s = (r + _h(rs, pub, msg) * a) % _L
    return rs + int.to_bytes(s, 32, "little")


def verify(pub: bytes, msg: bytes, sig: bytes) -> bool:
    if len(pub) != 32 or len(sig) != 64:
        return False
    a = _decompress(pub)
    r = _decompress(sig[:32])
    if a is None or r is None:
        return False
    s = int.from_bytes(sig[32:], "little")
    if s >= _L:
        return False
    h = _h(sig[:32], pub, msg) % _L
    return _equal(_mul(s, _G), _add(r, _mul(h, a)))


# --------------------------------------------------------------------------
# Schlüssel und Agent-Signatur
# --------------------------------------------------------------------------

AGENT_FILE = "syschecker_agent.py"
WIN_AGENT_FILE = "syschecker-agent.ps1"            # Windows-Agent (PowerShell), gleicher Schlüssel
VERSION_RE = re.compile(rb'^AGENT_VERSION = "([^"]+)"', re.M)
WIN_VERSION_RE = re.compile(rb"^\$AgentVersion = '([^']+)'", re.M)
MAC_AGENT_FILE = "syschecker-agent-macos.js"       # macOS-Agent (JavaScript for Automation), gleicher Schlüssel
MAC_VERSION_RE = re.compile(rb"^const AGENT_VERSION = '([^']+)'", re.M)


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def load_or_create_key(path: str) -> bytes:
    p = Path(path)
    if p.is_file():
        seed = base64.b64decode(p.read_text().strip())
        if len(seed) != 32:
            raise ValueError(f"{path}: ungültiger Schlüssel")
        return seed
    p.parent.mkdir(parents=True, exist_ok=True)
    seed = secrets.token_bytes(32)
    fd = os.open(str(p), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(b64(seed) + "\n")
    return seed


def agent_version(code: bytes) -> str:
    m = VERSION_RE.search(code) or WIN_VERSION_RE.search(code) or MAC_VERSION_RE.search(code)
    return m.group(1).decode() if m else ""


_cache: dict = {}


def agent_release(settings, filename: str = AGENT_FILE) -> dict:
    """Aktuelle Agent-Datei mit Signatur: {version, sha256, pubkey, sig, mode, error}.
    filename: syschecker_agent.py (Linux) oder syschecker-agent.ps1 (Windows) – beide mit demselben Schlüssel."""
    path = Path(settings.agent_dir) / filename
    try:
        st = path.stat()
    except OSError:
        return {"version": "", "pubkey": "", "sig": "", "mode": "", "error": "Agent-Datei nicht gefunden"}
    sig_path = path.with_name(filename + ".sig")
    sig_mtime = sig_path.stat().st_mtime if sig_path.is_file() else 0
    key = (str(path), st.st_mtime, st.st_size, sig_mtime, settings.agent_pubkey, settings.agent_signing_key)
    if _cache.get(filename, {}).get("key") == key:
        return _cache[filename]["value"]
    code = path.read_bytes()
    out = {"version": agent_version(code), "sha256": hashlib.sha256(code).hexdigest(), "pubkey": "", "sig": "",
           "mode": "offline" if settings.agent_pubkey else "server", "error": ""}
    if settings.agent_pubkey:
        out["pubkey"] = settings.agent_pubkey
        try:
            pub = base64.b64decode(settings.agent_pubkey)
            sig = base64.b64decode(sig_path.read_text().strip()) if sig_path.is_file() else b""
        except ValueError:
            pub, sig = b"", b""
        if not sig:
            out["error"] = f"{sig_path.name} fehlt – Agent mit dem Offline-Schlüssel signieren"
        elif not verify(pub, code, sig):
            out["error"] = f"{sig_path.name} passt nicht zur Agent-Datei oder zum öffentlichen Schlüssel"
        else:
            out["sig"] = b64(sig)
    else:
        seed = load_or_create_key(settings.agent_signing_key)
        out["pubkey"] = b64(public_key(seed))
        out["sig"] = b64(sign(seed, code))
    _cache[filename] = {"key": key, "value": out}
    return out


def windows_release(settings) -> dict:
    return agent_release(settings, WIN_AGENT_FILE)


def macos_release(settings) -> dict:
    return agent_release(settings, MAC_AGENT_FILE)


def releases(settings) -> dict:
    """Linux-Ausgabe mit Windows und macOS unter „windows“/„macos“ – für die Hostauswahl „Agent veraltet“."""
    return {**agent_release(settings), "windows": windows_release(settings), "macos": macos_release(settings)}


def release_for(settings, host: dict) -> dict:
    """Passende Agent-Ausgabe für einen Host (Windows, macOS oder Linux)."""
    os_id = (host or {}).get("os_id")
    return windows_release(settings) if os_id == "windows" else macos_release(settings) if os_id == "macos" \
        else agent_release(settings)


def key_fingerprint(pubkey_b64: str) -> str:
    """Kurzer Fingerprint wie ihn der Agent meldet (agent_update_key)."""
    return hashlib.sha256(pubkey_b64.strip().encode()).hexdigest()[:16] if pubkey_b64 else ""


def update_state(host: dict, release: dict) -> str:
    """ok | outdated (per Knopf) | reinstall (Agent zu alt oder anderer Schlüssel) | unknown"""
    have = host.get("agent_version") or ""
    if not have or not release.get("version"):
        return "unknown"
    if version_tuple(have) >= version_tuple(release["version"]):
        return "ok"
    key = ((host.get("facts") or {}).get("agent_update_key")) or ""
    return "outdated" if key and key == key_fingerprint(release.get("pubkey", "")) and release.get("sig") \
        else "reinstall"


def version_tuple(v: str) -> tuple:
    return tuple(int(x) if x.isdigit() else 0 for x in re.split(r"[.\-+]", v or "0"))


def cli_keygen(out: str) -> int:
    seed = load_or_create_key(out)
    print(f"Privater Schlüssel: {out} (sicher verwahren, nicht auf den Server kopieren)")
    print(f"SYSCHECKER_AGENT_PUBKEY={b64(public_key(seed))}")
    return 0


def cli_sign(key: str, agent: str) -> int:
    seed = load_or_create_key(key) if Path(key).is_file() else None
    if seed is None:
        print(f"Schlüssel {key} nicht gefunden (erst: syschecker-server agent-keygen {key})")
        return 1
    code = Path(agent).read_bytes()
    sig_path = agent + ".sig"
    Path(sig_path).write_text(b64(sign(seed, code)) + "\n")
    print(f"Signiert: {agent} (Version {agent_version(code) or '?'}) -> {sig_path}")
    return 0
