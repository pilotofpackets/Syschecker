"""Datum: TT.MM.JJJJ in Anzeige und Eingabe, JJJJ-MM-TT in Datenbank und API; Händler im Inventar."""

import pytest

from syschecker_server import dates
from test_inventory_list import setup


@pytest.mark.parametrize("text, iso", [("01.03.2024", "2024-03-01"), ("1.3.2024", "2024-03-01"),
                                       (" 2024-03-01 ", "2024-03-01"), ("29.02.2024", "2024-02-29")])
def test_parse_day(text, iso):
    assert dates.parse_day(text) == iso


@pytest.mark.parametrize("text", ["", "31.02.2024", "03/01/2024", "01.03.24", "2024-13-01", "01.03.2024 10:00", "morgen"])
def test_parse_day_refuses(text):
    with pytest.raises(ValueError):
        dates.parse_day(text)


def test_parse_moment():
    a = dates.parse_moment("01.03.2024 18:30")
    assert a == dates.parse_moment("2024-03-01T18:30") == dates.parse_moment("2024-03-01 18:30")
    assert (a.day, a.month, a.hour, a.minute) == (1, 3, 18, 30)
    for bad in ("01.03.2024", "01.03.2024 25:00", ""):
        with pytest.raises(ValueError):
            dates.parse_moment(bad)


def test_day_leaves_other_text_alone():
    assert [dates.day(v) for v in ("2024-03-01T10:00Z", "", None, "bald")] == ["01.03.2024", "", "", "bald"]


def test_supplier_and_dates_in_the_inventory(app, client, api, web):
    ids = setup(app, client)
    web.post(f"/inventory/{ids['srv01']}/asset", data={"supplier": "Muster IT GmbH", "purchase_date": "01.03.2024",
                                                       "warranty_until": "01.03.2031"})
    h = app.state.db.get_host(ids["srv01"])
    assert (h["supplier"], h["purchase_date"], h["warranty_until"]) == ("Muster IT GmbH", "2024-03-01", "2031-03-01")
    page = web.get("/inventory").text
    assert "Händler: Muster IT GmbH" in page and "Anschaffung: 01.03.2024" in page and ">01.03.2031<" in page
    assert '<option value="Muster IT GmbH">' in page and "2031-03-01" not in page and 'type="date" name' not in page
    assert "srv01" in web.get("/inventory?q=muster+it").text and "srv01" in web.get("/inventory?q=01.03.2024").text
    # Excel-Tabelle der Seite: TT.MM.JJJJ; API für andere Programme: JJJJ-MM-TT
    head, *lines = web.get("/inventory.csv").content.decode("utf-8-sig").splitlines()
    assert "Inventarnummer;Händler;Anschaffung;Garantie bis" in head
    assert any("Muster IT GmbH;01.03.2024;01.03.2031" in x for x in lines)
    assert "Muster IT GmbH;2024-03-01;2031-03-01" in api.get("/api/v1/inventory?format=csv").text
    row = next(r for r in api.get("/api/v1/inventory").json()["items"] if r["hostname"] == "srv01")
    assert (row["supplier"], row["purchase_date"]) == ("Muster IT GmbH", "2024-03-01")
    # der eigene Export lässt sich wieder einlesen; weggelassene Felder bleiben
    text = web.get("/inventory.csv").content.decode("utf-8-sig").replace("Muster IT GmbH", "Beispiel AG")
    assert api.post("/api/v1/inventory/import", json={"csv": text}).json()["errors"] == []
    api.patch(f"/api/v1/hosts/{ids['srv01']}/asset", json={"location": "RZ"})
    h = app.state.db.get_host(ids["srv01"])
    assert (h["supplier"], h["warranty_until"]) == ("Beispiel AG", "2031-03-01")
    r = web.post(f"/inventory/{ids['srv01']}/asset", data={"purchase_date": "31.02.2024"})
    assert "gibt es nicht" in r.text and app.state.db.get_host(ids["srv01"])["supplier"] == "Beispiel AG"


def test_date_fields_accept_the_german_form(app, web):
    r = web.post("/oncall/overrides", data={"username": "admin", "starts": "01.12.2030 10:00",
                                            "ends": "02.12.2030 10:00"}, follow_redirects=False)
    assert r.status_code == 303 or "Datum" not in r.text
    assert 'type="datetime-local" class="picker"' in web.get("/users").text


def test_no_other_date_format_in_the_code():
    """Neue Stellen fallen hier auf: kurze Formen ohne Jahr und eigene Formate gibt es nicht mehr."""
    import pathlib
    import re
    root = pathlib.Path(dates.__file__).parent
    short = re.compile(r"%d\.%m\.(?!%Y)|%m/%d|%d/%m|%m/%Y")
    for f in [*root.glob("*.py"), *root.glob("templates/*.html")]:
        for n, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1):
            if f.name == "discovery.py" and "%Y/%m/%d" in line:
                continue                                              # liest DHCP-Leases ein
            assert not short.search(line), f"{f.name}:{n}: Datum als TT.MM.JJJJ (dates.py): {line.strip()}"
            assert 'type="date' not in line or "class=\"picker\"" in line, f"{f.name}:{n}: Makro m.datefield nehmen"


def test_http_and_iso_stamps():
    assert dates.unix("Tue, 10 Nov 2026 10:00:00 GMT") == dates.unix("2026-11-10T10:00:00") == 1794304800
    assert dates.unix("–") is None and dates.unix(None) is None


def test_end_of_support_accepts_the_german_form(web, api):
    web.post("/settings/eol", data={"overrides": "ubuntu 20.04 = 30.04.2030\nwindows-10 22h2 = 2026-10-13"})
    assert api.get("/api/v1/settings/eol").json()["overrides"] == {"ubuntu 20.04": "2030-04-30",
                                                                   "windows-10 22h2": "2026-10-13"}
    assert "ubuntu 20.04 = 30.04.2030" in web.get("/settings/health").text


def test_dates_inside_messages():
    assert dates.in_text("gesperrt seit 2026-12-17 03:05:12, vor 2 min") == "gesperrt seit 17.12.2026 03:05:12, vor 2 min"
    assert dates.in_text("backup/vm/100/2026-10-08T02:00:00Z log-2026-10-08.txt") == \
        "backup/vm/100/2026-10-08T02:00:00Z log-2026-10-08.txt"
