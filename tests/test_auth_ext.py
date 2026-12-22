"""Anmeldung über LDAP (echter OpenLDAP) und SSO/OpenID Connect (simulierter Identity Provider)."""

import base64
import hashlib
import json
import time
import urllib.parse

import pytest
from fastapi.testclient import TestClient

from syschecker_server import auth_ext

BASE = "dc=firma,dc=lan"


def ldap_form(slapd, **kw):
    form = {"ldap_enabled": "1", "ldap_urls": f"ldaps://localhost:{slapd['sport']}", "ldap_ca": slapd["ca"],
            "ldap_bind_dn": f"cn=syschecker,ou=dienste,{BASE}", "ldap_bind_password": "dienst-pw",
            "ldap_user_base": f"ou=people,{BASE}", "ldap_user_filter": "(&(objectClass=inetOrgPerson)(uid={username}))",
            "ldap_username_attr": "uid", "ldap_mail_attr": "mail", "ldap_group_base": f"ou=groups,{BASE}",
            "ldap_group_filter": "(|(member={dn})(memberUid={username}))",
            "admin_groups": "linux-admins", "operator_groups": "team-proxy", "viewer_groups": "",
            "group_map": "team-proxy | Proxys\nTeam Web, Intern | Web", "oidc_label": "SSO", "oidc_scopes": "openid",
            "oidc_username_claim": "preferred_username", "oidc_groups_claim": "groups"}
    form.update(kw)
    return form


def login(app, user, pw):
    c = TestClient(app)
    r = c.post("/login", data={"username": user, "password": pw, "next": "/"}, follow_redirects=False)
    return c, r


@pytest.fixture
def ldap_app(app, web, slapd):
    r = web.post("/settings/auth", data=ldap_form(slapd))
    assert "Gespeichert" in r.text, r.text[:2000]
    return app


def test_config_validation(app, web, slapd):
    r = web.post("/settings/auth", data=ldap_form(slapd, ldap_urls=f"ldap://ldap.firma.lan:{slapd['port']}"))
    assert "Unverschlüsseltes LDAP" in r.text
    r = web.post("/settings/auth", data=ldap_form(slapd, ldap_user_filter="(uid=x)"))
    assert "{username}" in r.text
    r = web.post("/settings/auth", data=ldap_form(slapd, oidc_issuer="http://idp"))
    assert "https://" in r.text
    r = web.post("/settings/auth", data=ldap_form(slapd, group_map="ohne trenner"))
    assert "Format" in r.text
    web.post("/settings/auth", data=ldap_form(slapd, preset="ad"))
    cfg = auth_ext.config(app.state.db)
    assert "sAMAccountName" in cfg["ldap_user_filter"] and cfg["ldap_bind_password"] == "dienst-pw"
    web.post("/settings/auth", data=ldap_form(slapd, ldap_bind_password=""))          # leer = unverändert
    assert auth_ext.config(app.state.db)["ldap_bind_password"] == "dienst-pw"
    page = web.get("/settings/auth").text
    assert "dienst-pw" not in page and "gespeichert" in page


def test_ldap_login_roles_and_groups(ldap_app):
    app, db = ldap_app, ldap_app.state.db
    c, r = login(app, "otto", "otto-pw")
    assert r.status_code == 303, r.text[:500]
    row = db.get_user("otto")
    assert (row["source"], row["role"], row["host_groups"], row["email"]) == ("ldap", "operator", "Proxys,Web",
                                                                                "otto@firma.lan")
    assert row["password_hash"] == "!"
    assert c.get("/account").status_code == 200 and "Firmenkonto" in c.get("/account").text
    # Großschreibung bei der Eingabe
    assert login(app, "Anna", "anna-pw")[1].status_code == 303
    assert db.get_user("anna")["role"] == "admin" and db.get_user("anna")["host_groups"] == ""
    # falsches Passwort zählt als Fehlversuch
    _, r = login(app, "otto", "falsch")
    assert "Benutzername oder Passwort falsch" in r.text and db.get_user("otto")["failed_logins"] == 1
    # kein Zugang ohne Gruppe – es wird kein Konto angelegt
    _, r = login(app, "fritz", "fritz-pw")
    assert "keiner für syschecker freigegebenen Gruppe" in r.text and db.get_user("fritz") is None
    # unbekannt
    assert "falsch" in login(app, "niemand", "x")[1].text
    # Filter-Injection: wird escaped, kein Treffer
    assert "falsch" in login(app, "*", "otto-pw")[1].text and "falsch" in login(app, "ott*", "otto-pw")[1].text


def test_ldap_sync_and_admin_limits(ldap_app, web, slapd):
    app, db = ldap_app, ldap_app.state.db
    login(app, "anna", "anna-pw")
    login(app, "otto", "otto-pw")
    # Gruppen im Verzeichnis gelten bei jeder Anmeldung neu: Admin-Gruppe nur noch Betrachter, Proxy-Team -> alle Hosts
    web.post("/settings/auth", data=ldap_form(slapd, admin_groups="", viewer_groups="cn=linux-admins,ou=groups," + BASE,
                                              group_map="team-proxy | *"))
    login(app, "anna", "anna-pw")
    login(app, "otto", "otto-pw")
    assert db.get_user("anna")["role"] == "viewer" and db.get_user("otto")["host_groups"] == ""
    assert db.one("SELECT COUNT(*) AS n FROM audit_log WHERE action = 'user.sync'")["n"] >= 2
    # Admin kann Rolle/Gruppen/Passwort von Verzeichniskonten nicht überschreiben, aber deaktivieren
    web.post("/users/otto", data={"role": "admin", "password": "ganz-neues-passwort", "groups_set": "1",
                                  "host_groups": ["x"], "email": "o@x", "disabled": "1"})
    row = db.get_user("otto")
    assert (row["role"], row["password_hash"], row["disabled"]) == ("operator", "!", 1)
    assert "falsch" in login(app, "otto", "otto-pw")[1].text            # deaktiviert
    users = web.get("/users").text
    assert "LDAP" in users and "im Verzeichnis" in users


def test_local_account_wins_and_ldap_down(ldap_app, web, slapd):
    app, db = ldap_app, ldap_app.state.db
    # „admin“ gibt es lokal und im LDAP: nur das lokale Passwort gilt (Notfallzugang, keine Übernahme)
    assert "falsch" in login(app, "admin", "ldap-admin-pw")[1].text
    assert login(app, "admin", "secret")[1].status_code == 303
    assert db.get_user("admin")["source"] == "local"
    # Verzeichnis nicht erreichbar: klare Meldung, kein Fehlversuch, lokale Admins kommen weiter rein
    web.post("/settings/auth", data=ldap_form(slapd, ldap_urls="ldaps://localhost:1"))
    login(app, "otto", "otto-pw")
    _, r = login(app, "otto", "otto-pw")
    assert "gerade nicht möglich" in r.text
    assert login(app, "admin", "secret")[1].status_code == 303
    # Ausfallserver: der zweite antwortet
    web.post("/settings/auth", data=ldap_form(slapd, ldap_urls=f"ldaps://localhost:1 ldaps://localhost:{slapd['sport']}"))
    assert login(app, "otto", "otto-pw")[1].status_code == 303
    # TLS wird geprüft: ohne passende CA keine Verbindung
    web.post("/settings/auth", data=ldap_form(slapd, ldap_ca=""))
    assert "CERTIFICATE_VERIFY_FAILED" in login(app, "otto", "otto-pw")[1].text
    # StartTLS auf ldap://
    web.post("/settings/auth", data=ldap_form(slapd, ldap_urls=f"ldap://localhost:{slapd['port']}", ldap_starttls="1"))
    assert login(app, "otto", "otto-pw")[1].status_code == 303


def test_ldap_account_confirmation_and_test_button(ldap_app, web, slapd):
    app, db = ldap_app, ldap_app.state.db
    c, _ = login(app, "otto", "otto-pw")
    r = c.post("/account", data={"current_password": "falsch", "email": "neu@firma.lan"})
    assert "falsch" in r.text
    r = c.post("/account", data={"current_password": "otto-pw", "email": "neu@firma.lan", "new_password": "x" * 12})
    assert "Gespeichert" in r.text and db.get_user("otto")["password_hash"] == "!"
    r = web.post("/settings/auth/test", data={"what": "ldap", "username": "otto", "password": "otto-pw"})
    assert "Dienstkonto angemeldet" in r.text and "Rolle Operator" in r.text and "Proxys,Web" in r.text
    r = web.post("/settings/auth/test", data={"what": "ldap", "username": "fritz", "password": "fritz-pw"})
    assert "kein Zugang" in r.text and "posix-ops" in r.text
    # Dienstkonto falsch
    web.post("/settings/auth", data=ldap_form(slapd, ldap_bind_password="nope"))
    r = web.post("/settings/auth/test", data={"what": "ldap"})
    assert "Dienstkonto abgelehnt" in r.text


def test_group_mapping_unit():
    cfg = dict(auth_ext.DEFAULTS, admin_groups="cn=admins,ou=a,dc=x", operator_groups="ops", group_map="ops | A\nweb | B")
    assert auth_ext.map_access(cfg, ["CN=Admins, OU=a,DC=x"]) == ("admin", "")
    assert auth_ext.map_access(cfg, ["cn=admins,ou=b,dc=x"]) is None           # anderer DN mit gleichem CN
    assert auth_ext.map_access(cfg, ["ops", "web"]) == ("operator", "A,B")
    assert auth_ext.map_access(dict(cfg, default_role="viewer"), ["sonst"]) == ("viewer", auth_ext.NO_HOSTS)
    assert auth_ext.map_access(dict(cfg, group_map=""), ["ops"]) == ("operator", "")
    assert "müller,team" in auth_ext.group_names(["cn=M\\C3\\BCller\\2C Team,ou=g"])
    assert auth_ext.map_access(dict(cfg, operator_groups="Müller, Team"), ["cn=M\\C3\\BCller\\2C Team,ou=g"])


# --------------------------------------------------------------------------
# SSO / OpenID Connect
# --------------------------------------------------------------------------

ISSUER = "https://idp.firma.lan/realms/firma"


def jwt(claims):
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()  # noqa: E731
    return f"{enc({'alg': 'RS256'})}.{enc(claims)}.c2ln"


class FakeIdP:
    def __init__(self):
        self.calls, self.claims, self.userinfo, self.nonce = [], {}, {}, None
        self.challenge = None

    def __call__(self, url, data=None, headers=None):
        self.calls.append((url, data, headers))
        if url.endswith("/.well-known/openid-configuration"):
            return {"issuer": ISSUER, "authorization_endpoint": f"{ISSUER}/auth", "token_endpoint": f"{ISSUER}/token",
                    "userinfo_endpoint": f"{ISSUER}/userinfo"}
        if url.endswith("/token"):
            assert data["code"] == "code-123" and data["grant_type"] == "authorization_code"
            digest = base64.urlsafe_b64encode(hashlib.sha256(data["code_verifier"].encode()).digest()).rstrip(b"=")
            assert digest.decode() == self.challenge                       # PKCE
            claims = {"iss": ISSUER, "aud": "syschecker", "sub": "u-1", "exp": time.time() + 300,
                      "iat": time.time(), "nonce": self.nonce, "preferred_username": "Maria"}
            claims.update(self.claims)
            return {"id_token": jwt(claims), "access_token": "at-1"}
        if url.endswith("/userinfo"):
            assert headers["Authorization"] == "Bearer at-1"
            return {"sub": "u-1", "email": "maria@firma.lan", "groups": ["team-proxy"], **self.userinfo}
        raise AssertionError(url)


@pytest.fixture
def idp(app, web, monkeypatch):
    fake = FakeIdP()
    monkeypatch.setattr(auth_ext, "http_json", fake)
    auth_ext._discovery.clear()
    r = web.post("/settings/auth", data={"oidc_enabled": "1", "oidc_issuer": ISSUER, "oidc_client_id": "syschecker",
                                         "oidc_client_secret": "geheim", "oidc_scopes": "openid profile email groups",
                                         "oidc_username_claim": "preferred_username", "oidc_groups_claim": "groups",
                                         "oidc_label": "Mit Firmenkonto anmelden", "operator_groups": "team-proxy",
                                         "ldap_user_filter": "(uid={username})"})
    assert "Gespeichert" in r.text, r.text[:1000]
    return fake


def sso(app, idp, state=None):
    c = TestClient(app, base_url="http://checker.test")
    assert "Mit Firmenkonto anmelden" in c.get("/login").text
    r = c.get("/login/sso?next=/vulns", follow_redirects=False)
    assert r.status_code == 303
    q = urllib.parse.parse_qs(urllib.parse.urlsplit(r.headers["location"]).query)
    assert r.headers["location"].startswith(f"{ISSUER}/auth?")
    assert q["redirect_uri"] == ["http://checker.test/login/sso/callback"] and q["code_challenge_method"] == ["S256"]
    idp.nonce, idp.challenge = q["nonce"][0], q["code_challenge"][0]
    r = c.get(f"/login/sso/callback?code=code-123&state={state or q['state'][0]}", follow_redirects=False)
    return c, r


def test_sso_login(app, idp):
    db = app.state.db
    c, r = sso(app, idp)
    assert r.status_code == 200 and 'url=/vulns' in r.text, r.text[:500]
    row = db.get_user("maria")
    assert (row["source"], row["role"], row["email"]) == ("oidc", "operator", "maria@firma.lan")
    assert c.get("/vulns", follow_redirects=False).status_code == 200
    token_call = next(x for x in idp.calls if x[0].endswith("/token"))
    assert token_call[2]["Authorization"] == "Basic " + base64.b64encode(b"syschecker:geheim").decode()
    page = c.get("/account").text
    assert "Identity Provider" in page and "current_password" not in page and "Zwei-Faktor" not in page
    # 2FA-Pflicht gilt nicht für SSO (zweiter Faktor beim IdP)
    db.set_setting("mfa_required_role", "viewer")
    assert c.get("/vulns", follow_redirects=False).status_code == 200


@pytest.mark.parametrize("change,msg", [
    ({"aud": "anderer-client"}, "Zielgruppe"),
    ({"iss": "https://boese.example"}, "Aussteller"),
    ({"exp": 1000}, "abgelaufen"),
    ({"nonce": "falsch"}, "nonce"),
])
def test_sso_token_checks(app, idp, change, msg):
    idp.claims = change
    _, r = sso(app, idp)
    assert msg in r.text and app.state.db.get_user("maria") is None


def test_sso_state_groups_and_collisions(app, idp):
    db = app.state.db
    _, r = sso(app, idp, state="gefaelscht")
    assert "abgelaufen oder ungültig" in r.text
    r = TestClient(app).get("/login/sso/callback?code=x&state=y")
    assert "abgelaufen oder ungültig" in r.text                           # ohne Zwischen-Cookie
    idp.userinfo = {"groups": ["sonstwer"]}
    assert "keiner für syschecker freigegebenen Gruppe" in sso(app, idp)[1].text
    idp.userinfo = {"sub": "jemand-anders"}
    assert "anderen Benutzer" in sso(app, idp)[1].text
    idp.userinfo, idp.claims = {}, {"preferred_username": "admin"}          # lokales Konto wird nicht übernommen
    assert "bereits ein lokales Konto" in sso(app, idp)[1].text
    assert db.get_user("admin")["source"] == "local"
    idp.claims = {"preferred_username": "a:b"}
    assert "nicht unterstützt" in sso(app, idp)[1].text
    r = TestClient(app).get("/login/sso/callback?error=access_denied&error_description=abgelehnt")
    assert "Cookie" not in r.text and ("abgebrochen" in r.text or "ungültig" in r.text)


def test_sso_disabled_user_and_off(app, idp, web):
    db = app.state.db
    sso(app, idp)
    db.update_user("maria", disabled=True)
    assert "deaktiviert" in sso(app, idp)[1].text
    web.post("/settings/auth", data={"oidc_issuer": ISSUER, "oidc_client_id": "syschecker",
                                     "ldap_user_filter": "(uid={username})"})
    assert TestClient(app).get("/login/sso", follow_redirects=False).headers["location"] == "/login"
    assert "Mit Firmenkonto" not in TestClient(app).get("/login").text


def test_sso_test_button(app, idp, web):
    r = web.post("/settings/auth/test", data={"what": "oidc"})
    assert f"{ISSUER}/token" in r.text and "/login/sso/callback" in r.text


def test_ldap_does_not_follow_referrals(monkeypatch):
    """Verweise des Verzeichnisses auf andere Server: ldap3 schickte sonst das Dienstkonto-Passwort dorthin."""
    import ldap3
    from syschecker_server import auth_ext
    seen = {}

    class FakeConnection:
        def __init__(self, server, **kw):
            seen.update(kw)

        def open(self):
            pass

        def bind(self):
            return True

    monkeypatch.setattr(ldap3, "Connection", FakeConnection)
    auth_ext._connect({"ldap_urls": "ldaps://dc1.firma.lan"}, "cn=dienst", "geheim")
    assert seen["auto_referrals"] is False


def test_sso_return_address_stays_on_server(app, idp):
    c = TestClient(app)
    r = c.get("/login/sso", params={"next": "/\\evil.test"}, follow_redirects=False)
    assert r.status_code == 303
    from syschecker_server import auth_ext as ax
    from syschecker_server.security import verify_session
    flow = ax.decode_flow(verify_session(c.cookies["syschecker_sso"], app.state.session_secret))
    assert flow["next"] == "/"
