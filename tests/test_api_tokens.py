"""Persönliche API-Tokens."""

import re
import time

from fastapi.testclient import TestClient

from conftest import enroll
from test_users import login, make_user


def create_token(c, name="skript", role="viewer", days=30):
    r = c.post("/account/tokens", data={"name": name, "role": role, "days": str(days)})
    m = re.search(r"(sc_[A-Za-z0-9_\-]+)", r.text)
    return m.group(1) if m else None


def bearer(app, token):
    c = TestClient(app)
    c.headers["Authorization"] = f"Bearer {token}"
    return c


def test_token_role_capped_by_user(app, client, web):
    hid = enroll(client, "web01")["host_id"]
    make_user(web, "otto", "operator")
    o = login(app, "otto", "langes-passwort-1")
    assert create_token(o, role="admin") is None                       # höher als eigene Rolle
    ro = create_token(o, "lesen", "viewer")
    rw = create_token(o, "jobs", "operator")
    assert ro and rw and ro not in o.get("/account").text                # nur einmal angezeigt
    assert bearer(app, ro).get("/api/v1/hosts").status_code == 200
    assert bearer(app, ro).post(f"/api/v1/hosts/{hid}/jobs", json={"type": "refresh"}).status_code == 403
    assert bearer(app, rw).post(f"/api/v1/hosts/{hid}/jobs", json={"type": "refresh"}).status_code == 200
    # Audit zeigt den Benutzer statt "api"
    job = app.state.db.list_jobs(hid)[0]
    assert job["created_by"] == "otto"
    # Rolle des Benutzers sinkt -> Token sinkt mit
    web.post("/users/otto", data={"role": "viewer", "email": ""})
    assert bearer(app, rw).post(f"/api/v1/hosts/{hid}/jobs", json={"type": "refresh"}).status_code == 403
    # deaktiviertes Konto -> Token ungültig
    web.post("/users/otto", data={"role": "viewer", "email": "", "disabled": "1"})
    assert bearer(app, ro).get("/api/v1/hosts").status_code == 401


def test_expiry_revoke_and_admin_overview(app, web):
    db = app.state.db
    tok = create_token(web, "kurz", "admin", 1)
    assert bearer(app, tok).get("/api/v1/hosts").status_code == 200
    page = web.get("/users").text
    assert "kurz" in page and tok[:10] in page and tok not in page
    db.execute("UPDATE api_tokens SET expires_at = ?", (int(time.time()) - 1,))
    assert bearer(app, tok).get("/api/v1/hosts").status_code == 401
    tok2 = create_token(web, "zweites", "viewer")
    tid = db.list_api_tokens("admin")[0]["id"]
    web.post(f"/users/tokens/{tid}/revoke")
    assert bearer(app, tok2).get("/api/v1/hosts").status_code == 401
    assert bearer(app, "sc_ausgedacht").get("/api/v1/hosts").status_code == 401


def test_global_token_can_be_disabled(app, web, api):
    assert api.get("/api/v1/hosts").status_code == 200
    web.post("/users/settings/api-token", data={})
    assert api.get("/api/v1/hosts").status_code == 401
    web.post("/users/settings/api-token", data={"enabled": "1"})
    assert api.get("/api/v1/hosts").status_code == 200


def test_cannot_revoke_foreign_token_via_account(app, web):
    make_user(web, "otto", "operator")
    create_token(web, "admin-token", "admin")
    tid = app.state.db.list_api_tokens("admin")[0]["id"]
    o = login(app, "otto", "langes-passwort-1")
    assert o.post(f"/account/tokens/{tid}/revoke").status_code == 404
    assert o.post(f"/users/tokens/{tid}/revoke").status_code == 403
