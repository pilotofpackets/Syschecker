"""Anmeldung über LDAP / Active Directory und SSO (OpenID Connect).

- **LDAP**: Suche mit Dienstkonto (oder anonym) → Bind als gefundener Benutzer mit seinem Passwort → Gruppen aus
  ``memberOf`` und/oder einer Gruppensuche. TLS (ldaps:// oder StartTLS) prüft gegen System-CAs + interne CA.
- **OIDC**: Authorization Code Flow mit PKCE, ``state`` und ``nonce``. Das ID-Token kommt direkt vom Token-Endpunkt
  über geprüftes TLS; geprüft werden Aussteller, Zielgruppe, Ablauf und nonce (OpenID Connect Core 3.1.3.7, Punkt 6).
  Gruppen aus dem ID-Token bzw. dem Userinfo-Endpunkt.

Rolle und Hostgruppen ergeben sich bei **jeder** Anmeldung neu aus den Gruppen im Verzeichnis. Lokale Konten bleiben
als Notfallzugang (Break-Glass) erhalten: Existiert ein lokales Konto mit dem Namen, gilt nur dessen Passwort.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import re
import secrets
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from . import tlsctx
from .db import ROLES, Database

log = logging.getLogger("syschecker.auth")

DEFAULTS = {
    "ldap_enabled": False,
    "ldap_urls": "",                      # ldaps://dc1.firma.lan ldaps://dc2.firma.lan (Ausfallserver)
    "ldap_starttls": False,
    "ldap_ca": "",                         # zusätzliche CA (PEM), sonst System-CAs + interne CA
    "ldap_bind_dn": "",
    "ldap_bind_password": "",
    "ldap_user_base": "",
    "ldap_user_filter": "(&(objectClass=person)(uid={username}))",
    "ldap_username_attr": "uid",
    "ldap_mail_attr": "mail",
    "ldap_group_base": "",                 # leer = nur memberOf am Benutzer
    "ldap_group_filter": "(|(member={dn})(uniqueMember={dn})(memberUid={username}))",
    "oidc_enabled": False,
    "oidc_issuer": "",
    "oidc_client_id": "",
    "oidc_client_secret": "",
    "oidc_scopes": "openid profile email",
    "oidc_username_claim": "preferred_username",
    "oidc_groups_claim": "groups",
    "oidc_label": "Mit Firmenkonto anmelden (SSO)",
    "admin_groups": "",
    "operator_groups": "",
    "viewer_groups": "",
    "default_role": "",                    # leer = ohne passende Gruppe kein Zugang
    "group_map": "",                       # je Zeile: Verzeichnisgruppe | Hostgruppe (oder *)
}
SECRETS = ("ldap_bind_password", "oidc_client_secret")
PRESETS = {
    "openldap": {"ldap_user_filter": "(&(objectClass=inetOrgPerson)(uid={username}))", "ldap_username_attr": "uid",
                 "ldap_group_filter": "(|(member={dn})(uniqueMember={dn})(memberUid={username}))"},
    "ad": {"ldap_user_filter": "(&(objectCategory=person)(objectClass=user)(sAMAccountName={username})"
                               "(!(userAccountControl:1.2.840.113556.1.4.803:=2)))",
           "ldap_username_attr": "sAMAccountName",
           "ldap_group_filter": "(member:1.2.840.113556.1.4.1941:={dn})"},      # inkl. verschachtelter Gruppen
}
LOGIN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$")
USER_RE = re.compile(r"^[a-z0-9][a-z0-9._@-]{1,63}$")
NO_HOSTS = "-"                             # Gruppenliste, die auf keine Hostgruppe passt
SOURCES = {"local": "lokal", "ldap": "LDAP", "oidc": "SSO"}


class AuthError(Exception):
    """Verzeichnis/IdP nicht erreichbar oder falsch eingerichtet (kein falsches Passwort)."""


# --------------------------------------------------------------------------
# Einstellungen
# --------------------------------------------------------------------------

def config(db: Database) -> dict:
    cfg = dict(DEFAULTS)
    try:
        cfg.update(json.loads(db.get_setting("auth_config") or "{}"))
    except ValueError:
        pass
    return cfg


def save_config(db: Database, form: dict) -> dict:
    cfg = config(db)
    for key, default in DEFAULTS.items():
        if key in SECRETS:
            if str(form.get(key) or "").strip():
                cfg[key] = str(form[key]).strip()
            elif form.get(f"{key}_clear"):
                cfg[key] = ""
            continue
        if isinstance(default, bool):
            cfg[key] = bool(form.get(key))
        elif key in form:
            cfg[key] = str(form.get(key) or "").strip().replace("\r\n", "\n")
    preset = form.get("preset")
    if preset in PRESETS:
        cfg.update(PRESETS[preset])
    if cfg["default_role"] not in ("", *ROLES):
        raise ValueError("Unbekannte Standardrolle")
    for url in cfg["ldap_urls"].split():
        if not re.match(r"^ldaps?://[A-Za-z0-9.\-\[\]:]+(:\d+)?/?$", url):
            raise ValueError(f"LDAP-Adresse ungültig: {url} (z. B. ldaps://dc1.firma.lan)")
        if url.startswith("ldap://") and not cfg["ldap_starttls"] and not url.startswith("ldap://127.0.0.1"):
            raise ValueError("Unverschlüsseltes LDAP ist nicht erlaubt – ldaps:// verwenden oder StartTLS einschalten")
    if cfg["ldap_enabled"] and not (cfg["ldap_urls"] and cfg["ldap_user_base"]):
        raise ValueError("Für LDAP mindestens Server und Suchbasis angeben")
    if "{username}" not in cfg["ldap_user_filter"]:
        raise ValueError("Der Benutzerfilter muss {username} enthalten")
    if cfg["ldap_ca"] and "BEGIN CERTIFICATE" not in cfg["ldap_ca"]:
        raise ValueError("CA-Zertifikat im PEM-Format einfügen")
    if cfg["oidc_issuer"] and not cfg["oidc_issuer"].startswith("https://"):
        raise ValueError("Der SSO-Aussteller (Issuer) muss mit https:// beginnen")
    if cfg["oidc_enabled"] and not (cfg["oidc_issuer"] and cfg["oidc_client_id"]):
        raise ValueError("Für SSO mindestens Aussteller und Client-ID angeben")
    for line in _lines(cfg["group_map"]):
        if "|" not in line:
            raise ValueError(f"Gruppenzuordnung „{line}“: Format „Verzeichnisgruppe | Hostgruppe“")
    db.set_setting("auth_config", json.dumps(cfg))
    _discovery.clear()
    return cfg


def masked(cfg: dict) -> dict:
    return {k: (bool(v) if k in SECRETS else v) for k, v in cfg.items()}


# --------------------------------------------------------------------------
# Gruppen -> Rolle und Hostgruppen
# --------------------------------------------------------------------------

def _lines(text: str) -> list[str]:
    return [ln.strip() for ln in (text or "").splitlines() if ln.strip() and not ln.strip().startswith("#")]


_SPECIAL = ',+"\\<>;='


def _canon_hex(m: re.Match) -> str:
    text = bytes.fromhex(m.group(0).replace("\\", "")).decode("utf-8", "replace")
    return "".join("\\" + c if c in _SPECIAL else c for c in text)


def _norm(name: str) -> str:
    """DN/Gruppenname vergleichbar machen: \\2C -> \\, (AD/OpenLDAP schreiben Sonderzeichen unterschiedlich),
    keine Leerzeichen um , und =, Kleinschreibung."""
    name = re.sub(r"(?:\\[0-9a-fA-F]{2})+", _canon_hex, str(name).strip())
    return re.sub(r"\s*([,=])\s*", r"\1", name).lower()


def group_names(groups: list[str]) -> set[str]:
    """Vergleichswerte je Gruppe: vollständiger DN und der CN daraus (ohne Groß/Klein, Leerzeichen um , und =)."""
    out = set()
    for g in groups:
        g = _norm(g)
        if not g:
            continue
        out.add(g)
        m = re.match(r"^cn=((?:\\.|[^,])+)", g)
        if m:
            out.add(re.sub(r"\\(.)", r"\1", m.group(1)))
    return out


def _member(configured: str, have: set[str]) -> bool:
    """Eingetragen als Name (CN) passt auf den CN, eingetragen als DN nur auf genau diesen DN."""
    return _norm(configured) in have


def map_access(cfg: dict, groups: list[str]) -> tuple[str, str] | None:
    """(Rolle, Hostgruppen für users.host_groups) oder None = kein Zugang."""
    have = group_names(groups)
    role = next((r for r in ("admin", "operator", "viewer")
                 if any(_member(g, have) for g in _lines(cfg.get(f"{r}_groups", "")))), None) \
        or cfg.get("default_role") or None
    if role not in ROLES:
        return None
    if role == "admin":
        return role, ""
    mapping = [tuple(p.strip() for p in ln.rsplit("|", 1)) for ln in _lines(cfg.get("group_map", "")) if "|" in ln]
    if not mapping:
        return role, ""                        # keine Zuordnung eingerichtet: wie lokale Konten, alle Hosts
    targets = [hg for g, hg in mapping if _member(g, have)]
    if "*" in targets:
        return role, ""
    return role, ",".join(dict.fromkeys(targets)) or NO_HOSTS


def provision(db: Database, source: str, username: str, email: str, access: tuple[str, str]) -> dict:
    """Legt das Konto beim ersten Anmelden an bzw. aktualisiert Rolle, Hostgruppen und E-Mail."""
    if not USER_RE.match(username):
        raise AuthError(f"Benutzername „{username}“ wird nicht unterstützt (a–z, 0–9, . _ - @)")
    role, host_groups = access
    row = db.get_user(username)
    if row and (row.get("source") or "local") != source:
        raise AuthError(f"Es gibt bereits ein {SOURCES.get(row.get('source') or 'local')}es Konto „{username}“ – "
                        "ein Admin muss es zuerst löschen")
    if not row:
        db.create_user(username, "!", role, email or "")
        db.execute("UPDATE users SET source = ?, host_groups = ? WHERE username = ?", (source, host_groups, username))
        db.audit(username, "user.create", f"{SOURCES[source]}: {role}")
    else:
        if (row["role"], row.get("host_groups") or "") != (role, host_groups):
            db.audit(username, "user.sync", f"{SOURCES[source]}: Rolle {row['role']} → {role}, "
                                            f"Gruppen „{row.get('host_groups') or 'alle'}“ → „{host_groups or 'alle'}“")
        db.execute("UPDATE users SET role = ?, host_groups = ?, email = CASE WHEN ? != '' THEN ? ELSE email END "
                   "WHERE username = ?", (role, host_groups, email or "", email or "", username))
    return db.get_user(username)


# --------------------------------------------------------------------------
# LDAP
# --------------------------------------------------------------------------

def _ldap3():
    try:
        import ldap3
        return ldap3
    except ImportError:
        raise AuthError("Python-Paket ldap3 fehlt (pip install ldap3)") from None


def _tls_class(ldap3):
    class _Tls(ldap3.Tls):
        """TLS mit derselben Prüfung wie überall in syschecker (System-CAs + interne CA, Hostname)."""

        def __init__(self, extra_pem: str = ""):
            super().__init__(validate=ssl.CERT_REQUIRED)
            self._extra = extra_pem

        def wrap_socket(self, connection, do_handshake=False):
            ctx = tlsctx.context(self._extra)
            connection.socket = ctx.wrap_socket(connection.socket, server_side=False,
                                                do_handshake_on_connect=do_handshake,
                                                server_hostname=connection.server.host)
    return _Tls


def _servers(cfg: dict):
    ldap3 = _ldap3()
    tls = _tls_class(ldap3)(cfg.get("ldap_ca") or "")
    out = []
    for url in cfg["ldap_urls"].split():
        u = urllib.parse.urlsplit(url)
        out.append(ldap3.Server(u.hostname, port=u.port or (636 if u.scheme == "ldaps" else 389),
                                use_ssl=u.scheme == "ldaps", tls=tls, get_info=ldap3.NONE, connect_timeout=5))
    if not out:
        raise AuthError("Kein LDAP-Server eingetragen")
    return out


def _connect(cfg: dict, user: str | None, password: str | None):
    """Verbindung zum ersten erreichbaren Server; liefert (Verbindung, gebunden?)."""
    ldap3 = _ldap3()
    from ldap3.core.exceptions import LDAPException
    errors = []
    for server in _servers(cfg):
        conn = ldap3.Connection(server, user=user, password=password, auto_bind=ldap3.AUTO_BIND_NONE,
                                receive_timeout=10, read_only=True, raise_exceptions=False,
                                # Verweise (Referrals) nicht verfolgen: ldap3 würde sich sonst mit denselben
                                # Zugangsdaten an jedem Server anmelden, den das Verzeichnis nennt
                                auto_referrals=False)
        try:
            conn.open()
            if cfg.get("ldap_starttls") and not server.ssl and not conn.start_tls():
                raise AuthError(f"StartTLS an {server.host} fehlgeschlagen")
            return conn, conn.bind()
        except (LDAPException, OSError, ssl.SSLError) as e:
            errors.append(f"{server.host}: {e}")
            try:
                conn.unbind()
            except Exception:  # noqa: BLE001
                pass
    raise AuthError("Verzeichnis nicht erreichbar – " + "; ".join(errors)[:300])


def _search(conn, base: str, flt: str, attrs: list[str], limit: int = 0) -> list[dict]:
    import ldap3
    conn.search(base, flt, ldap3.SUBTREE, attributes=attrs, size_limit=limit)
    if conn.result.get("result") not in (0, 4):           # 4 = Größenlimit erreicht
        raise AuthError(f"Suche fehlgeschlagen: {conn.result.get('description')} {conn.result.get('message') or ''}")
    return [e for e in conn.response or [] if e.get("type") == "searchResEntry"]


def _first(value) -> str:
    if isinstance(value, (list, tuple)):
        value = value[0] if value else ""
    return str(value or "")


def ldap_authenticate(cfg: dict, username: str, password: str) -> dict | None:
    """Prüft Benutzer und Passwort. None = unbekannt oder falsches Passwort; AuthError = Verzeichnisproblem."""
    from ldap3.utils.conv import escape_filter_chars
    if not password or not LOGIN_RE.match(username or ""):
        return None
    conn, ok = _connect(cfg, cfg.get("ldap_bind_dn") or None, cfg.get("ldap_bind_password") or None)
    try:
        if not ok:
            raise AuthError("Dienstkonto: Anmeldung am Verzeichnis fehlgeschlagen "
                            f"({conn.result.get('description')})")
        flt = cfg["ldap_user_filter"].replace("{username}", escape_filter_chars(username))
        uattr, mattr = cfg.get("ldap_username_attr") or "uid", cfg.get("ldap_mail_attr") or "mail"
        found = _search(conn, cfg["ldap_user_base"], flt, [uattr, mattr, "memberOf"], 2)
        if len(found) != 1:
            if len(found) > 1:
                log.warning("LDAP: Filter liefert mehrere Einträge für %s", username)
            return None
        entry = found[0]
        dn, attrs = entry["dn"], entry.get("attributes") or {}
        groups = [str(g) for g in attrs.get("memberOf") or []]
        if cfg.get("ldap_group_base"):
            gflt = cfg["ldap_group_filter"].replace("{dn}", escape_filter_chars(dn)).replace(
                "{username}", escape_filter_chars(_first(attrs.get(uattr)) or username))
            groups += [g["dn"] for g in _search(conn, cfg["ldap_group_base"], gflt, ["cn"])]
        groups = list({_norm(g): g for g in reversed(groups)}.values())[::-1]       # doppelte entfernen
    finally:
        conn.unbind()
    uconn, ok = _connect(cfg, dn, password)              # Passwort prüfen: Bind als der Benutzer selbst
    uconn.unbind()
    if not ok:
        return None
    return {"username": (_first(attrs.get(uattr)) or username).lower(), "email": _first(attrs.get(mattr)),
            "groups": groups, "dn": dn}


def ldap_test(cfg: dict, username: str = "", password: str = "") -> list[str]:
    """Für den Knopf „Verbindung testen“: Schritte als Text."""
    out = []
    conn, ok = _connect(cfg, cfg.get("ldap_bind_dn") or None, cfg.get("ldap_bind_password") or None)
    try:
        out.append(f"Verbunden mit {conn.server.host}:{conn.server.port}"
                   f"{' (TLS)' if conn.server.ssl or cfg.get('ldap_starttls') else ''}")
        if not ok:
            raise AuthError(f"Dienstkonto abgelehnt: {conn.result.get('description')}")
        out.append("Dienstkonto angemeldet" if cfg.get("ldap_bind_dn") else "Anonym angemeldet")
    finally:
        conn.unbind()
    if username:
        info = ldap_authenticate(cfg, username, password)
        if not info:
            out.append(f"„{username}“: nicht gefunden oder Passwort falsch")
        else:
            access = map_access(cfg, info["groups"])
            out.append(f"„{username}“ → {info['dn']}, E-Mail {info['email'] or '–'}")
            out.append(f"Gruppen: {', '.join(info['groups']) or 'keine'}")
            out.append("Ergebnis: " + (f"Rolle {ROLES[access[0]]}, Hostgruppen "
                                       f"{'alle' if not access[1] else 'keine' if access[1] == NO_HOSTS else access[1]}"
                                       if access else "kein Zugang (keine passende Gruppe)"))
    return out


# --------------------------------------------------------------------------
# OpenID Connect
# --------------------------------------------------------------------------

_discovery: dict[str, tuple[float, dict]] = {}


def _http_json(url: str, data: dict | None = None, headers: dict | None = None) -> dict:
    body = urllib.parse.urlencode(data).encode() if data is not None else None
    req = urllib.request.Request(url, data=body, headers={"Accept": "application/json", "User-Agent": "syschecker",
                                                          **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=15, context=tlsctx.context()) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as e:
        detail = e.read()[:300].decode("utf-8", "replace")
        raise AuthError(f"{urllib.parse.urlsplit(url).netloc} antwortet mit HTTP {e.code}: {detail}") from None
    except (OSError, ValueError) as e:
        raise AuthError(f"{urllib.parse.urlsplit(url).netloc}: {e}") from None


http_json = _http_json                      # austauschbar für Tests


def discover(cfg: dict) -> dict:
    issuer = cfg["oidc_issuer"].rstrip("/")
    cached = _discovery.get(issuer)
    if cached and cached[0] > time.time():
        return cached[1]
    meta = http_json(f"{issuer}/.well-known/openid-configuration")
    for key in ("authorization_endpoint", "token_endpoint"):
        if not str(meta.get(key) or "").startswith("https://"):
            raise AuthError(f"Discovery: {key} fehlt oder ist nicht https")
    if str(meta.get("issuer") or "").rstrip("/") != issuer:
        raise AuthError(f"Discovery: Aussteller {meta.get('issuer')} passt nicht zu {issuer}")
    _discovery[issuer] = (time.time() + 3600, meta)
    return meta


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def oidc_start(cfg: dict, redirect_uri: str) -> tuple[str, dict]:
    """(URL zum IdP, Zustand für das Zwischen-Cookie)"""
    meta = discover(cfg)
    state, nonce, verifier = secrets.token_urlsafe(24), secrets.token_urlsafe(24), secrets.token_urlsafe(48)
    params = {"response_type": "code", "client_id": cfg["oidc_client_id"], "redirect_uri": redirect_uri,
              "scope": cfg.get("oidc_scopes") or "openid", "state": state, "nonce": nonce,
              "code_challenge": _b64(hashlib.sha256(verifier.encode()).digest()), "code_challenge_method": "S256"}
    sep = "&" if "?" in meta["authorization_endpoint"] else "?"
    return meta["authorization_endpoint"] + sep + urllib.parse.urlencode(params), \
        {"state": state, "nonce": nonce, "verifier": verifier}


def _jwt_claims(token: str) -> dict:
    try:
        payload = token.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except (IndexError, ValueError) as e:
        raise AuthError(f"ID-Token unlesbar: {e}") from None


def oidc_finish(cfg: dict, redirect_uri: str, code: str, flow: dict) -> dict:
    """Code gegen Token tauschen, ID-Token prüfen -> {"username", "email", "groups"}."""
    meta = discover(cfg)
    data = {"grant_type": "authorization_code", "code": code, "redirect_uri": redirect_uri,
            "code_verifier": flow["verifier"]}
    headers = {}
    methods = meta.get("token_endpoint_auth_methods_supported") or ["client_secret_basic"]
    if cfg.get("oidc_client_secret") and "client_secret_basic" in methods:
        cred = f"{urllib.parse.quote(cfg['oidc_client_id'], safe='')}:{urllib.parse.quote(cfg['oidc_client_secret'], safe='')}"
        headers["Authorization"] = "Basic " + base64.b64encode(cred.encode()).decode()
    else:
        data["client_id"] = cfg["oidc_client_id"]
        if cfg.get("oidc_client_secret"):
            data["client_secret"] = cfg["oidc_client_secret"]
    tok = http_json(meta["token_endpoint"], data, headers)
    if not tok.get("id_token"):
        raise AuthError(f"Kein ID-Token erhalten: {tok.get('error') or ''} {tok.get('error_description') or ''}")
    claims = _jwt_claims(tok["id_token"])
    now = time.time()
    aud = claims.get("aud")
    auds = aud if isinstance(aud, list) else [aud]
    if str(claims.get("iss") or "").rstrip("/") != cfg["oidc_issuer"].rstrip("/"):
        raise AuthError("ID-Token: falscher Aussteller")
    if cfg["oidc_client_id"] not in auds or (len(auds) > 1 and claims.get("azp") not in (None, cfg["oidc_client_id"])):
        raise AuthError("ID-Token: falsche Zielgruppe (aud)")
    if not isinstance(claims.get("exp"), (int, float)) or claims["exp"] < now - 60:
        raise AuthError("ID-Token abgelaufen")
    if not secrets.compare_digest(str(claims.get("nonce") or ""), flow["nonce"]):
        raise AuthError("ID-Token: nonce passt nicht")
    if meta.get("userinfo_endpoint") and tok.get("access_token"):
        info = http_json(meta["userinfo_endpoint"], headers={"Authorization": f"Bearer {tok['access_token']}"})
        if info.get("sub") != claims.get("sub"):
            raise AuthError("Userinfo gehört zu einem anderen Benutzer (sub)")
        claims = {**info, **{k: v for k, v in claims.items() if k not in info}}
    username = str(claims.get(cfg.get("oidc_username_claim") or "preferred_username") or "").strip().lower()
    if not username:
        raise AuthError(f"Anspruch „{cfg.get('oidc_username_claim')}“ fehlt im Token – Einstellung prüfen")
    groups = claims.get(cfg.get("oidc_groups_claim") or "groups") or []
    if isinstance(groups, str):
        groups = [groups]
    return {"username": username, "email": str(claims.get("email") or ""),
            "groups": [str(g) for g in groups if g], "sub": claims.get("sub")}


def encode_flow(flow: dict) -> str:
    return _b64(json.dumps(flow).encode())


def decode_flow(text: str) -> dict | None:
    try:
        flow = json.loads(base64.urlsafe_b64decode(text + "=" * (-len(text) % 4)))
        return flow if isinstance(flow, dict) and {"state", "nonce", "verifier"} <= set(flow) else None
    except (ValueError, TypeError):
        return None
