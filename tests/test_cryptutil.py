import shutil
import subprocess

import pytest

from syschecker_server.cryptutil import sha512_crypt

# Referenzwerte aus `openssl passwd -6` bzw. glibc crypt(3)
KNOWN = [
    ("secret", "saltsalt",
     "$6$saltsalt$TVLlQcbpFVof5W3Yz4DTP6gRstiNuHwwTt6GLc1E5n0U0aDehy0S5knV8wiOQSpT0Y77vwPZN.Pq.H91p5hVO1"),
    ("", "AbCdEfGh12345678",
     "$6$AbCdEfGh12345678$RhbValsImQxoNdGmt709u2j.Fy4bgCizV4PqvjR54VYUXrj1wTPGk1NDPvGRO61SHfp2KZu2Jv5guGC.1yYIJ1"),
]


@pytest.mark.parametrize("password,salt,expected", KNOWN)
def test_known_vectors(password, salt, expected):
    assert sha512_crypt(password, salt) == expected


@pytest.mark.skipif(not shutil.which("openssl"), reason="openssl nicht installiert")
@pytest.mark.parametrize("password", ["a", "Pässwört!", "x" * 80, "correct horse battery staple"])
def test_matches_openssl(password):
    salt = "AbCdEfGh12345678"
    ref = subprocess.run(["openssl", "passwd", "-6", "-salt", salt, password],
                         capture_output=True, text=True, check=True).stdout.strip()
    assert sha512_crypt(password, salt) == ref


def test_random_salt():
    h = sha512_crypt("pw")
    assert h.startswith("$6$") and len(h.split("$")[2]) == 16
