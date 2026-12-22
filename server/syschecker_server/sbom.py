"""Software-Stückliste (SBOM) im Format CycloneDX 1.5 (JSON).

Erfasst, was **in dieser Installation tatsächlich läuft** – nicht, was in pyproject.toml steht:

* alle Python-Pakete der Umgebung, in der der Server läuft (Name, Version, Lizenz, purl ``pkg:pypi/…``),
* die Betriebssystem-Pakete, wenn ``dpkg-query`` vorhanden ist (im Docker-Image: Debian; purl ``pkg:deb/…``),
* die ausgelieferten Agents (Linux, Windows, macOS) mit Version und SHA-256 der Datei,
* syschecker selbst als Hauptkomponente.

Abrufbar über ``syschecker-server sbom`` (Kommandozeile, auch im Container), ``GET /api/v1/system/sbom`` (Admin),
*Über syschecker → SBOM herunterladen* und je Release als ``dist/syschecker-X.Y.Z.cdx.json`` (tools/release.sh).
Scanner wie Grype, Trivy oder Dependency-Track lesen das Format direkt.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
import uuid
from datetime import datetime, timezone
from importlib import metadata
from pathlib import Path
from urllib.parse import quote

from . import __version__

AGENTS = (("syschecker_agent.py", "syschecker-agent-linux", r'^AGENT_VERSION = "([^"]+)"'),
          ("syschecker-agent.ps1", "syschecker-agent-windows", r"^\$AgentVersion = '([^']+)'"),
          ("syschecker-agent-macos.js", "syschecker-agent-macos", r"""(?:AGENT_VERSION|agentVersion)\s*=\s*['"]([^'"]+)['"]"""))


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _license(meta) -> list[dict]:
    expr = (meta.get("License-Expression") or "").strip()
    if expr:
        return [{"expression": expr}]
    lic = (meta.get("License") or "").strip()
    if lic and len(lic) < 80 and "\n" not in lic and lic.upper() != "UNKNOWN":
        return [{"license": {"name": lic}}]
    names = [c.split("::")[-1].strip() for c in meta.get_all("Classifier") or [] if c.startswith("License ::")]
    return [{"license": {"name": n}} for n in names if n and n != "OSI Approved"]


def python_components() -> list[dict]:
    out, seen = [], set()
    for dist in metadata.distributions():
        name = dist.metadata.get("Name")
        if not name or _norm(name) in seen or _norm(name) == "syschecker-server":
            continue
        seen.add(_norm(name))
        version = dist.version
        comp = {"type": "library", "bom-ref": f"pkg:pypi/{_norm(name)}@{version}", "name": name, "version": version,
                "purl": f"pkg:pypi/{_norm(name)}@{quote(version)}"}
        lic = _license(dist.metadata)
        if lic:
            comp["licenses"] = lic
        home = dist.metadata.get("Home-page") or ""
        if home.startswith("http"):
            comp["externalReferences"] = [{"type": "website", "url": home}]
        out.append(comp)
    return sorted(out, key=lambda c: c["name"].lower())


def os_components(runner=subprocess.run) -> list[dict]:
    """Debian/Ubuntu-Pakete (im Docker-Image); leer, wenn es kein dpkg gibt."""
    if not shutil.which("dpkg-query") and runner is subprocess.run:
        return []
    try:
        res = runner(["dpkg-query", "-W", "-f", "${Package}\t${Version}\t${Architecture}\n"],
                     capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return []
    distro = "debian"
    try:
        ids = dict(line.split("=", 1) for line in Path("/etc/os-release").read_text().splitlines() if "=" in line)
        distro = ids.get("ID", "debian").strip('"') or "debian"
    except OSError:
        pass
    out = []
    for line in (res.stdout or "").splitlines():
        parts = line.split("\t")
        if len(parts) != 3 or not parts[0]:
            continue
        name, version, arch = parts
        out.append({"type": "library", "bom-ref": f"pkg:deb/{distro}/{name}@{version}?arch={arch}",
                    "name": name, "version": version,
                    "purl": f"pkg:deb/{distro}/{quote(name)}@{quote(version)}?arch={arch}"})
    return out


def agent_components(agent_dir: str | None) -> list[dict]:
    out = []
    base = Path(agent_dir or Path(__file__).resolve().parents[2] / "agent")
    for file, name, pattern in AGENTS:
        p = base / file
        if not p.is_file():
            continue
        data = p.read_bytes()
        m = re.search(pattern, data.decode("utf-8", "replace"), re.M)
        out.append({"type": "application", "bom-ref": name, "name": name, "version": m.group(1) if m else "",
                    "hashes": [{"alg": "SHA-256", "content": hashlib.sha256(data).hexdigest()}],
                    "properties": [{"name": "syschecker:file", "value": file}]})
    return out


# Mitgelieferte Fremd-Dateien (lokal statt vom CDN, siehe main.py /api/docs)
VENDORED = [{"type": "library", "bom-ref": "pkg:npm/swagger-ui-dist@5.36.0", "name": "swagger-ui-dist",
             "version": "5.36.0", "purl": "pkg:npm/swagger-ui-dist@5.36.0",
             "licenses": [{"license": {"id": "Apache-2.0"}}],
             "description": "API-Doku /api/docs – static/swagger/ (Lizenz: static/swagger/LICENSE)"}]


def build(agent_dir: str | None = None, include_os: bool = True, runner=subprocess.run) -> dict:
    components = python_components() + VENDORED + agent_components(agent_dir) + \
        (os_components(runner) if include_os else [])
    main = {"type": "application", "bom-ref": "syschecker-server", "name": "syschecker-server",
            "version": __version__, "purl": f"pkg:generic/syschecker-server@{__version__}",
            "licenses": [{"license": {"id": "AGPL-3.0-only"}}],
            "externalReferences": [{"type": "vcs", "url": "https://github.com/pilotofpackets/syschecker"}]}
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": {"timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                     "tools": {"components": [{"type": "application", "name": "syschecker-sbom",
                                               "version": __version__}]},
                     "component": main},
        "components": components,
        "dependencies": [{"ref": "syschecker-server", "dependsOn": [c["bom-ref"] for c in components]}],
    }


def cli(argv: list[str]) -> int:
    """syschecker-server sbom [--no-os] [--out DATEI]"""
    from .config import Settings
    doc = build(Settings().agent_dir, include_os="--no-os" not in argv)
    text = json.dumps(doc, indent=2, ensure_ascii=False)
    if "--out" in argv and argv.index("--out") + 1 < len(argv):
        Path(argv[argv.index("--out") + 1]).write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    import sys
    raise SystemExit(cli(sys.argv[1:]))
