"""Paketkatalog: Pakete, die installiert werden dürfen, vorher anlegen und dann aus einer Liste wählen.

Ist der Katalog nicht leer und „nur aus dem Katalog“ eingeschaltet (Standard), lehnt der Server Installationen
anderer Pakete ab (Profil, Bauplan, VM-Vorlage, Bestell-API, Jobs, Zeitpläne, Rollouts). Pakete, die auf
RPM-Systemen anders heißen, bekommen einen eigenen RPM-Namen – der Job bekommt dann je Host den richtigen Namen.
"""

from __future__ import annotations

import re

from .db import Database, now

PACKAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._:-]{0,127}$")
CATEGORY_DEFAULT = "Allgemein"
RPM_MANAGERS = ("dnf", "yum", "zypper")


def entries(db: Database) -> list[dict]:
    return db.query("SELECT * FROM package_catalog ORDER BY category COLLATE NOCASE, name")


def grouped(db: Database) -> list[tuple[str, list[dict]]]:
    out: dict[str, list[dict]] = {}
    for e in entries(db):
        out.setdefault(e["category"] or CATEGORY_DEFAULT, []).append(e)
    return list(out.items())


def names(db: Database) -> set[str]:
    return {r["name"] for r in db.query("SELECT name FROM package_catalog")}


def enforced(db: Database) -> bool:
    return (db.get_setting("pkg_catalog_only") or "1") == "1" and bool(names(db))


def check(db: Database, pkgs, what: str = "Installation") -> None:
    """ValueError, wenn Pakete nicht im Katalog stehen (nur bei eingeschalteter Beschränkung)."""
    if not pkgs or not enforced(db):
        return
    known = names(db)
    unknown = [p for p in pkgs if p.split("=")[0].split(">")[0].split("<")[0] not in known]
    if unknown:
        raise ValueError(f"{what}: nicht im Paketkatalog freigegeben: {', '.join(unknown[:10])}. "
                         "Ein Admin kann sie unter Bereitstellen → Paketkatalog aufnehmen "
                         "(auf der Host-Seite unter „Abweichungen“ mit einem Klick) – oder dort die Beschränkung "
                         "„Installationen nur aus dem Katalog“ abschalten.")


def unlisted(db: Database, pkgs) -> list[str]:
    """Pakete, die wegen fehlendem Katalogeintrag nicht installiert werden dürfen (leer, wenn frei)."""
    if not pkgs or not enforced(db):
        return []
    known = names(db)
    return [p for p in pkgs if p not in known]


def resolve(db: Database, pkg_manager: str | None, pkgs: list[str]) -> list[str]:
    """Paketnamen für den Paketmanager des Hosts (RPM-Systeme: hinterlegter RPM-Name)."""
    if (pkg_manager or "") not in RPM_MANAGERS:
        return list(pkgs)
    alt = {r["name"]: r["rpm_name"] for r in db.query("SELECT name, rpm_name FROM package_catalog "
                                                         "WHERE rpm_name != ''")}
    return [alt.get(p, p) for p in pkgs]


def clean(form) -> dict:
    name = str(form.get("name") or "").strip()
    if not PACKAGE_RE.match(name):
        raise ValueError("Ungültiger Paketname")
    rpm = str(form.get("rpm_name") or "").strip()
    if rpm and not PACKAGE_RE.match(rpm):
        raise ValueError("Ungültiger RPM-Name")
    return {"name": name, "label": str(form.get("label") or "").strip()[:100],
            "category": str(form.get("category") or "").strip()[:60] or CATEGORY_DEFAULT,
            "rpm_name": rpm, "description": str(form.get("description") or "").strip()[:300]}


def save(db: Database, e: dict) -> None:
    db.execute("INSERT INTO package_catalog(name, label, category, rpm_name, description, created_at) "
               "VALUES(?, ?, ?, ?, ?, ?) ON CONFLICT(name) DO UPDATE SET label = excluded.label, "
               "category = excluded.category, rpm_name = excluded.rpm_name, description = excluded.description",
               (e["name"], e["label"], e["category"], e["rpm_name"], e["description"], now()))


def delete(db: Database, name: str) -> None:
    db.execute("DELETE FROM package_catalog WHERE name = ?", (name,))


def suggestions(db: Database, q: str = "", limit: int = 100) -> list[dict]:
    """Auf den Hosts installierte Pakete, die noch nicht im Katalog stehen (am weitesten verbreitete zuerst).
    Grundpakete, die praktisch überall sind, kommen nicht in Frage – Filter über die Suche."""
    return db.query("SELECT p.name, COUNT(DISTINCT p.host_id) AS hosts FROM packages p "
                    "WHERE p.name LIKE ? AND p.name NOT IN (SELECT name FROM package_catalog) "
                    "GROUP BY p.name ORDER BY hosts DESC, p.name LIMIT ?", (f"%{q}%", limit))
