"""Echter OpenLDAP-Server (slapd) für Tests: ldap:// und ldaps:// mit eigener Test-CA, memberOf-Overlay."""

import shutil
import socket
import subprocess
import time
from pathlib import Path

import pytest

BASE = "dc=firma,dc=lan"
SCHEMAS = ("core", "cosine", "inetorgperson", "nis")


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _openssl(*args, cwd):
    subprocess.run(["openssl", *args], cwd=cwd, check=True, capture_output=True)


def make_ca(d: Path):
    _openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "2",
             "-subj", "/CN=Test-CA", "-addext", "basicConstraints=critical,CA:TRUE",
             "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-keyout", "ca.key", "-out", "ca.crt", cwd=d)
    _openssl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-subj", "/CN=localhost",
             "-keyout", "srv.key", "-out", "srv.csr", cwd=d)
    (d / "ext.cnf").write_text("subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n"
                               "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\n")
    _openssl("x509", "-req", "-in", "srv.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial", "-days", "2",
             "-extfile", "ext.cnf", "-out", "srv.crt", cwd=d)


LDIF = f"""dn: {BASE}
objectClass: dcObject
objectClass: organization
o: Firma
dc: firma

dn: ou=people,{BASE}
objectClass: organizationalUnit
ou: people

dn: ou=groups,{BASE}
objectClass: organizationalUnit
ou: groups

dn: ou=dienste,{BASE}
objectClass: organizationalUnit
ou: dienste

dn: cn=syschecker,ou=dienste,{BASE}
objectClass: inetOrgPerson
cn: syschecker
sn: Dienst
userPassword: dienst-pw

dn: uid=anna,ou=people,{BASE}
objectClass: inetOrgPerson
uid: anna
cn: Anna Admin
sn: Admin
mail: anna@firma.lan
userPassword: anna-pw

dn: uid=otto,ou=people,{BASE}
objectClass: inetOrgPerson
uid: otto
cn: Otto Operator
sn: Operator
mail: otto@firma.lan
userPassword: otto-pw

dn: uid=fritz,ou=people,{BASE}
objectClass: inetOrgPerson
uid: fritz
cn: Fritz Fremd
sn: Fremd
userPassword: fritz-pw

dn: uid=admin,ou=people,{BASE}
objectClass: inetOrgPerson
uid: admin
cn: Doppelter Admin
sn: Admin
userPassword: ldap-admin-pw

dn: cn=linux-admins,ou=groups,{BASE}
objectClass: groupOfNames
cn: linux-admins
member: uid=anna,ou=people,{BASE}
member: uid=admin,ou=people,{BASE}

dn: cn=team-proxy,ou=groups,{BASE}
objectClass: groupOfNames
cn: team-proxy
member: uid=otto,ou=people,{BASE}

dn: cn=Team Web\\, Intern,ou=groups,{BASE}
objectClass: groupOfNames
cn: Team Web, Intern
member: uid=otto,ou=people,{BASE}

dn: cn=posix-ops,ou=groups,{BASE}
objectClass: posixGroup
cn: posix-ops
gidNumber: 5000
memberUid: fritz
"""


@pytest.fixture(scope="session")
def slapd(tmp_path_factory):
    if not shutil.which("slapd") or not shutil.which("ldapadd") or not shutil.which("openssl"):
        pytest.skip("slapd/ldap-utils/openssl fehlen")
    d = tmp_path_factory.mktemp("ldap")
    make_ca(d)
    (d / "db").mkdir()
    port, sport = _free_port(), _free_port()
    conf = "\n".join([f"include /etc/ldap/schema/{s}.schema" for s in SCHEMAS] + [
        "modulepath /usr/lib/ldap", "moduleload back_mdb", "moduleload memberof",
        f"pidfile {d}/slapd.pid", f"TLSCACertificateFile {d}/ca.crt", f"TLSCertificateFile {d}/srv.crt",
        f"TLSCertificateKeyFile {d}/srv.key",
        "database mdb", f'suffix "{BASE}"', f'rootdn "cn=root,{BASE}"', "rootpw root-pw", f"directory {d}/db",
        "overlay memberof",
        "access to attrs=userPassword by self write by anonymous auth by * none",
        f'access to * by dn.exact="cn=syschecker,ou=dienste,{BASE}" read by self read by anonymous auth by * none',
    ]) + "\n"
    (d / "slapd.conf").write_text(conf)
    proc = subprocess.Popen(["slapd", "-f", str(d / "slapd.conf"), "-h",
                             f"ldap://127.0.0.1:{port}/ ldaps://localhost:{sport}/", "-d", "0"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            break
        except OSError:
            if proc.poll() is not None:
                pytest.skip(f"slapd startet nicht: {proc.stderr.read()[-500:]!r}")
            time.sleep(0.1)
    (d / "data.ldif").write_text(LDIF)
    r = subprocess.run(["ldapadd", "-x", "-H", f"ldap://127.0.0.1:{port}", "-D", f"cn=root,{BASE}", "-w", "root-pw",
                        "-f", str(d / "data.ldif")], capture_output=True, text=True)
    if r.returncode:
        proc.terminate()
        pytest.fail(f"ldapadd: {r.stderr}")
    yield {"port": port, "sport": sport, "ca": (d / "ca.crt").read_text(), "base": BASE}
    proc.terminate()
    proc.wait(5)
