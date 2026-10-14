"""Paketkatalog: Pakete vorher anlegen, dann aus einer Liste wählen; Installationen nur aus dem Katalog."""

from fastapi.testclient import TestClient

from conftest import enroll, make_report
from test_plans import plan_form


def add(web, **kw):
    return web.post("/package-catalog", data=kw)


def test_catalog_page_add_import_delete(app, client, web):
    db = app.state.db
    creds = enroll(client, "web01")
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    rep = make_report("web01", packages=[{"name": "htop", "version": "3.3", "arch": "amd64"},
                                         {"name": "nginx", "version": "1.24", "arch": "amd64"}])
    a.post("/api/v1/agent/report", json=rep)
    page = web.get("/package-catalog").text
    assert "Noch leer" in page and "htop" in page                     # Vorschläge aus dem Bestand
    assert "Ungültiger Paketname" in add(web, name="rm -rf").text
    r = add(web, name="vim", label="Editor", category="Werkzeuge", rpm_name="vim-enhanced")
    assert "vim im Katalog" in r.text
    web.post("/package-catalog/import", data={"names": ["htop", "nginx"], "category": "Werkzeuge"})
    names = {r["name"] for r in db.query("SELECT name FROM package_catalog")}
    assert names == {"vim", "htop", "nginx"}
    web.post("/package-catalog/nginx/delete")
    assert "nginx" not in {r["name"] for r in db.query("SELECT name FROM package_catalog")}
    assert ">Paketkatalog<" in web.get("/dashboard").text                # im Menü


def test_only_catalog_packages_and_rpm_names(app, client, web, api):
    db = app.state.db
    add(web, name="htop")
    add(web, name="vim", rpm_name="vim-enhanced")
    # Bauplan: Auswahl statt Freitext, unbekannte Pakete abgelehnt
    page = web.get("/plans/new").text
    assert 'name="packages" value="htop"' in page and 'name="packages" value="vim"' in page
    r = web.post("/plans", data=plan_form(hostname="cat01", packages=["htop", "nginx"]))
    assert "nicht im Paketkatalog freigegeben: nginx" in r.text
    r = web.post("/plans", data=plan_form(hostname="cat01", packages=["htop"]), follow_redirects=False)
    assert r.status_code == 303
    # Host-Job: Freitext-Installation abgelehnt, Auswahl aus dem Katalog erlaubt; RPM-Host bekommt RPM-Namen
    creds = enroll(client, "rocky01")
    hid = creds["host_id"]
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    rep = make_report("rocky01")
    rep["package_manager"] = "dnf"
    a.post("/api/v1/agent/report", json=rep)
    assert "nicht im Paketkatalog" in web.post(f"/hosts/{hid}/jobs", data={"type": "install", "packages": "nginx"}).text
    web.post(f"/hosts/{hid}/jobs", data={"type": "install", "pkg_pick": ["vim", "htop"]})
    job = db.query("SELECT params_json FROM jobs WHERE host_id = ? AND type = 'install'", (hid,))[0]
    assert '"packages": ["vim-enhanced", "htop"]' in job["params_json"]
    assert api.post(f"/api/v1/hosts/{hid}/jobs", json={"type": "install", "params": {"packages": ["nginx"]}}) \
        .status_code == 400
    # Beschränkung ausschalten -> wieder frei
    web.post("/package-catalog/settings", data={})
    assert api.post(f"/api/v1/hosts/{hid}/jobs", json={"type": "install", "params": {"packages": ["nginx"]}}) \
        .status_code in (200, 201)


def test_profile_picker_marks_unknown(app, web):
    db = app.state.db
    prof = db.get_profile("ubuntu-24.04")
    prof["install"]["extra_packages"] = ["altes-paket"]
    db.save_profile(prof)
    add(web, name="htop")
    page = web.get("/profiles/ubuntu-24.04").text
    assert 'name="extra_packages" value="htop"' in page and "altes-paket" in page and "nicht im Katalog" in page


def test_pickers_render_everywhere(app, client, web):
    add(web, name="htop")
    enroll(client, "web01")                            # Massenaktion erscheint erst mit Hosts
    for url in ("/", "/rollouts", "/schedules", "/vm-templates?edit=new"):
        page = web.get(url).text
        assert 'value="htop"' in page, url


def test_hint_for_required_packages_not_in_catalog(app, client, web):
    db = app.state.db
    add(web, name="htop")
    prof = db.get_profile("ubuntu-24.04")
    prof["required_packages"] = "nginx\nhtop"
    db.save_profile(prof)
    creds = enroll(client, "web05")
    hid = creds["host_id"]
    db.update_host_meta(hid, profile="ubuntu-24.04", tags="")
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    a.post("/api/v1/agent/report", json=make_report("web05"))
    page = web.get(f"/hosts/{hid}?tab=drift").text
    assert "Nicht im" in page and "nginx" in page and "In den Katalog aufnehmen" in page
    r = web.post(f"/hosts/{hid}/apply/packages")
    assert "nicht im Paketkatalog freigegeben: nginx" in r.text and "Paketkatalog aufnehmen" in r.text
    r = web.post("/package-catalog/import", data={"names": ["nginx"], "back": f"/hosts/{hid}?tab=drift"},
                 follow_redirects=False)
    assert r.headers["location"].startswith(f"/hosts/{hid}?tab=drift")
    assert "In den Katalog aufnehmen" not in web.get(f"/hosts/{hid}?tab=drift").text
    page = web.get(f"/hosts/{hid}?tab=desired").text                  # Soll-Zustand: auch Profil-Pakete
    assert "chrony" in page and "In den Katalog aufnehmen" in page
    web.post("/package-catalog/import", data={"names": ["chrony", "unattended-upgrades"]})
    r = web.post(f"/hosts/{hid}/apply/packages")
    assert "Installiere" in r.text
