"""Nichts darf breiter als der Bildschirm werden: Tabellen werden zu Karten, Menüs brechen um (siehe CHANGELOG 0.14.0)."""

from pathlib import Path

from conftest import script_of

CSS = (Path(__file__).resolve().parents[1] / "server" / "syschecker_server" / "static" / "style.css").read_text(encoding="utf-8")


def test_pages_carry_table_fitting(web):
    page = script_of(web, web.get("/").text)
    assert "SC.fitTables = fit" in page                 # Tabellen, die nicht passen, bekommen .stack bzw. .cards-on
    assert '"dropdown"' in page                          # Aufklappmenüs öffnen zur freien Seite


def test_css_rules_against_side_scrolling():
    for rule in ("table.stack > tbody > tr", "table.cards-sm.cards-on tbody tr",
                 ".secnav, .month-strip { flex-wrap: wrap; overflow-x: visible; }",
                 ".help code { white-space: normal; overflow-wrap: anywhere; }", "select { max-width: 100%; }"):
        assert rule in CSS, rule
    # die mobile Einspaltigkeit gilt auch für Formulare in den Einstellungen (dort sonst 230px + Rest)
    assert ".form-grid, .settings-main .form-grid { grid-template-columns: minmax(0, 1fr); }" in CSS
