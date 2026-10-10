"""SHA-512-crypt ($6$) für Linux-Passwort-Hashes (Autoinstall/cloud-init).

Eigene Implementierung, da das `crypt`-Modul ab Python 3.13 entfernt wurde.
Kompatibel mit `openssl passwd -6` bzw. `mkpasswd -m sha-512`.
"""

from __future__ import annotations

import hashlib
import re
import secrets

_ITOA64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
_PERM = ((0, 21, 42), (22, 43, 1), (44, 2, 23), (3, 24, 45), (25, 46, 4), (47, 5, 26), (6, 27, 48),
         (28, 49, 7), (50, 8, 29), (9, 30, 51), (31, 52, 10), (53, 11, 32), (12, 33, 54), (34, 55, 13),
         (56, 14, 35), (15, 36, 57), (37, 58, 16), (59, 17, 38), (18, 39, 60), (40, 61, 19), (62, 20, 41))


def _b64(b2: int, b1: int, b0: int, n: int) -> str:
    w = (b2 << 16) | (b1 << 8) | b0
    out = []
    for _ in range(n):
        out.append(_ITOA64[w & 0x3F])
        w >>= 6
    return "".join(out)


def sha512_crypt(password: str, salt: str | None = None, rounds: int = 5000) -> str:
    if salt is None:
        salt = "".join(secrets.choice(_ITOA64) for _ in range(16))
    p = password.encode("utf-8")
    s = salt.encode("ascii")[:16]
    rounds = max(1000, min(rounds, 999_999_999))

    b = hashlib.sha512(p + s + p).digest()
    a = hashlib.sha512(p + s)
    n = len(p)
    while n > 64:
        a.update(b)
        n -= 64
    a.update(b[:n])
    n = len(p)
    while n:
        a.update(b if n & 1 else p)
        n >>= 1
    c = a.digest()

    dp = hashlib.sha512(p * len(p)).digest()
    pseq = (dp * (len(p) // 64 + 1))[:len(p)]
    ds = hashlib.sha512(s * (16 + c[0])).digest()
    sseq = (ds * (len(s) // 64 + 1))[:len(s)]

    for i in range(rounds):
        h = hashlib.sha512(pseq if i & 1 else c)
        if i % 3:
            h.update(sseq)
        if i % 7:
            h.update(pseq)
        h.update(c if i & 1 else pseq)
        c = h.digest()

    encoded = "".join(_b64(c[x], c[y], c[z], 4) for x, y, z in _PERM) + _b64(0, 0, c[63], 2)
    prefix = "$6$" if rounds == 5000 else f"$6$rounds={rounds}$"
    return f"{prefix}{s.decode()}${encoded}"


CRYPT_RE = re.compile(r"^\$(1|5|6|y|2b|7)\$[./A-Za-z0-9$=,]+$")


def is_crypt_hash(value: str) -> bool:
    """crypt(3)-Hash ($6$…, $y$… usw.); nur die dafür erlaubten Zeichen – keine Zeilenumbrüche, Leerzeichen."""
    return bool(CRYPT_RE.fullmatch(value))
