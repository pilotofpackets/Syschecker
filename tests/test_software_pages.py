"""Software-Bereich: Kategorien-Karten mit Versions-Streuung, Paketfilter, Paket-Detail, Kernel, Container, Cron."""

from fastapi.testclient import TestClient

from conftest import enroll, make_report, script_of


def report(app, client, name, nginx, kernel="6.8.0-45-generic", updates=None, docker=None):
    creds = enroll(client, name)
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    r = make_report(name, kernel=kernel, reboot=kernel.endswith("47-generic"), packages=[
        {"name": "openssl", "version": "3.0.13-0ubuntu3.1", "arch": "amd64"},
        {"name": "nginx", "version": nginx, "arch": "amd64"}], updates=updates or [])
    r["cron"] = [{"id": "c1", "kind": "crontab", "source": "/etc/cron.d/certbot", "line": 1, "schedule": "0 */12 * * *",
                  "user": "root", "command": "certbot -q renew", "enabled": name != "web02"}]
    if docker:
        r["docker"] = docker
    assert a.post("/api/v1/agent/report", json=r).status_code == 200
    return creds["host_id"]


SEC = [{"name": "openssl", "current_version": "3.0.13-0ubuntu3.1", "new_version": "3.0.13-0ubuntu3.4", "arch": "amd64",
        "source": "noble-security", "security": True},
       {"name": "linux-image-generic", "current_version": "6.8.0.45.45", "new_version": "6.8.0.48.48", "arch": "amd64",
        "source": "noble-security", "security": True}]
DOCKER = {"available": True, "engine": "docker", "containers": [
    {"id": "1", "name": "grafana", "image": "grafana/grafana:11", "image_digest": "sha256:" + "a" * 64, "state": "running",
     "health": "healthy", "update_available": True, "compose_project": "monitoring"},
    {"id": "2", "name": "kuma", "image": "louislam/uptime-kuma:1", "image_digest": "", "state": "exited", "exit_code": 1,
     "restart_policy": "unless-stopped"}]}


def test_software_pages(app, client, web):
    h1 = report(app, client, "web01", "1.24.0-2ubuntu7", updates=SEC)
    report(app, client, "web02", "1.24.0-2ubuntu7.1", kernel="6.8.0-47-generic")
    report(app, client, "web03", "1.24.0-2ubuntu7.1", kernel="6.8.0-47-generic", docker=DOCKER)

    # Kategorien: Karte mit Streuungsbalken, abweichender Host markiert; Je Host als Chips statt Matrix
    sw = web.get("/software").text
    assert "Webserver / Proxy" in sw and 'class="spread"' in sw and "2 Versionen" in sw
    assert 'class="hchip warn" href="/hosts/%s?tab=software"' % h1 in sw
    assert "Ohne Treffer:" in sw
    per_host = web.get("/software?view=hosts").text
    assert "web03" in per_host and "nginx" in per_host
    edit = web.get("/software?view=edit").text
    assert 'id="dlg-cat-new"' in edit and 'formaction="/software/categories/delete"' in edit

    # Pakete: Filter als Segmente mit Zählern, Sicherheitsfilter und Sprung zur gezielten Aktualisierung
    pk = web.get("/packages").text
    assert 'class="seg"' in pk and "veraltet auf 1" in pk
    sec = web.get("/packages?show=security").text
    assert "openssl" in sec and "nginx" not in sec and "/jobs/package-update?packages=openssl&amp;security_only=1" in sec
    assert "openssl" in web.get("/packages?only_updates=1").text            # alter Parameter geht weiter

    # Paket-Detail: häufigste Version zuerst, Kennzahlen, Aktualisieren-Knopf
    d = web.get("/packages/nginx").text
    assert d.index("1.24.0-2ubuntu7.1") < d.index(">1.24.0-2ubuntu7<")
    assert "Installiert auf 3 von 3 Hosts." in d
    od = web.get("/packages/openssl").text
    assert "Auf 1 Host aktualisieren" in od and "Sicherheitsupdate offen" in od

    # Kernel: Kennzahlen, Update bereit, Neustart als Seitenaktion
    k = web.get("/kernels").text
    assert "verschiedene Kernel" in k and "6.8.0.48.48" in k and "Alle 2 neu starten" in k

    # Container: je Host gruppiert, Kennzahlen als Filter, deutscher Status, Images als eigener Reiter
    c = web.get("/containers").text
    assert '<h2><a href="/hosts/' in c and "beendet" in c and "Update verfügbar" in c
    assert 'href="/containers?filter=problems"' in c and 'id="images"' in c
    assert "</span>kuma</div>" in c and "</span>kuma</div>" not in web.get("/containers?filter=updates").text

    # Cron: lesbarer Zeitplan, deaktivierter Host durchgestrichen
    cr = web.get("/cron").text
    assert "alle 12 Stunden zur Minute 0" in cr and 'class="hchip off"' in cr


def test_form_drafts_survive_errors(web):
    """Formulare verlieren bei einem Fehler nie die Eingaben: _app_js.html sichert sie beim Absenden und setzt sie
    nach einer Fehlermeldung wieder ein; dynamische Zeilen (Benutzer, Netzwerkkarten) werden dafür neu angelegt."""
    page = web.get("/profiles/_new").text
    page += script_of(web, page)
    assert "syschecker-draft" in page and "main > .flash.error" in page
    assert '<template id="user-template" data-into="users" data-counter="nextUser">' in page
    assert "password" in page.split("var SKIP =", 1)[1].split(";", 1)[0]          # Passwörter werden nie gespeichert
    r = web.post("/profiles/_new", data={"new_name": "web", "u0_name": "deploy"}, follow_redirects=False)
    assert r.status_code in (302, 303) and "err=" in r.headers["location"]       # Fehler -> zurück aufs Formular
    assert "/profiles/_new" in r.headers["location"]


def test_forms_survive_reload(web):
    """Neuladen: Der Browser setzt nichts selbst ein (autocomplete="off" an jedem Formular, sonst landen Werte nach Position
    im falschen Feld); das übernimmt SC.forms in _app_js.html. Die Anmeldung bleibt für Passwortmanager offen."""
    import re
    for path in ("/plans/new", "/profiles/_new", "/users", "/schedules", "/settings/health", "/changes"):
        page = web.get(path).text
        tags = re.findall(r"<form[^>]*>", page)
        assert tags and all('autocomplete="' in t for t in tags), path
    js = script_of(web, page)
    assert 'nav !== "reload"' in js and 'addEventListener("pagehide", save)' in js and "SC.forms.grab" in js
    secret = js.split("SECRET =", 1)[1].split(";", 1)[0]
    assert all(x in secret for x in ("private", "secret", "passphrase", "token", "confirm_name"))
    web.cookies.clear()
    login = re.findall(r'<form[^>]*action="/login"[^>]*>', web.get("/login").text)
    assert login and "autocomplete" not in login[0]
