"""Versionsvergleich nach Debian- (dpkg) und RPM-Regeln."""

from __future__ import annotations

import re
from functools import cmp_to_key


# -- Debian -----------------------------------------------------------------

def _deb_order(ch: str) -> int:
    if ch == "~":
        return -1
    if ch.isdigit():
        return 0
    if not ch:
        return 0
    if ch.isalpha():
        return ord(ch)
    return ord(ch) + 256


def _deb_cmp_part(a: str, b: str) -> int:
    i = j = 0
    while i < len(a) or j < len(b):
        first_diff = 0
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ac = _deb_order(a[i]) if i < len(a) else 0
            bc = _deb_order(b[j]) if j < len(b) else 0
            if ac != bc:
                return -1 if ac < bc else 1
            i += 1
            j += 1
        while i < len(a) and a[i] == "0":
            i += 1
        while j < len(b) and b[j] == "0":
            j += 1
        while i < len(a) and a[i].isdigit() and j < len(b) and b[j].isdigit():
            if not first_diff:
                first_diff = ord(a[i]) - ord(b[j])
            i += 1
            j += 1
        if i < len(a) and a[i].isdigit():
            return 1
        if j < len(b) and b[j].isdigit():
            return -1
        if first_diff:
            return -1 if first_diff < 0 else 1
    return 0


def _deb_split(v: str) -> tuple[int, str, str]:
    epoch = 0
    if ":" in v:
        e, v = v.split(":", 1)
        epoch = int(e) if e.isdigit() else 0
    if "-" in v:
        upstream, revision = v.rsplit("-", 1)
    else:
        upstream, revision = v, ""
    return epoch, upstream, revision


def compare_deb(a: str, b: str) -> int:
    ea, ua, ra = _deb_split(a)
    eb, ub, rb = _deb_split(b)
    if ea != eb:
        return -1 if ea < eb else 1
    return _deb_cmp_part(ua, ub) or _deb_cmp_part(ra, rb)


# -- RPM --------------------------------------------------------------------

_RPM_SEG = re.compile(r"(~|\^|[0-9]+|[a-zA-Z]+)")


def _rpmvercmp(a: str, b: str) -> int:
    if a == b:
        return 0
    sa, sb = _RPM_SEG.findall(a), _RPM_SEG.findall(b)
    while sa or sb:
        x = sa.pop(0) if sa else None
        y = sb.pop(0) if sb else None
        if x == "~" or y == "~":
            if x != "~":
                return 1
            if y != "~":
                return -1
            continue
        if x == "^" or y == "^":
            if x is None:
                return -1
            if y is None:
                return 1
            if x != "^":
                return 1
            if y != "^":
                return -1
            continue
        if x is None:
            return -1
        if y is None:
            return 1
        if x.isdigit() and y.isdigit():
            xi, yi = int(x), int(y)
            if xi != yi:
                return -1 if xi < yi else 1
        elif x.isdigit():
            return 1
        elif y.isdigit():
            return -1
        elif x != y:
            return -1 if x < y else 1
    return 0


def _rpm_split(v: str) -> tuple[int, str, str]:
    epoch = 0
    if ":" in v:
        e, v = v.split(":", 1)
        epoch = int(e) if e.isdigit() else 0
    version, _, release = v.partition("-")
    return epoch, version, release


def compare_rpm(a: str, b: str) -> int:
    ea, va, ra = _rpm_split(a)
    eb, vb, rb = _rpm_split(b)
    if ea != eb:
        return -1 if ea < eb else 1
    return _rpmvercmp(va, vb) or _rpmvercmp(ra, rb)


# -- Allgemein --------------------------------------------------------------

# -- Arch Linux (libalpm vercmp.c) -----------------------------------------
# Wie rpmvercmp, aber: unterschiedlich lange Trennzeichen entscheiden, und ein übrig bleibender
# Buchstabenteil ist ÄLTER ("1.0a" < "1.0", Vorabversionen).

def _alpm_rpmvercmp(a: str, b: str) -> int:
    if a == b:
        return 0
    i = j = 0          # aktuelle Position
    pi = pj = 0        # Ende des vorigen Segments
    while i < len(a) and j < len(b):
        while i < len(a) and not a[i].isalnum():
            i += 1
        while j < len(b) and not b[j].isalnum():
            j += 1
        if i >= len(a) or j >= len(b):
            break
        if (i - pi) != (j - pj):
            return -1 if (i - pi) < (j - pj) else 1
        pi, pj = i, j
        isnum = a[pi].isdigit()
        test = str.isdigit if isnum else str.isalpha
        while pi < len(a) and test(a[pi]):
            pi += 1
        while pj < len(b) and test(b[pj]):
            pj += 1
        seg_a, seg_b = a[i:pi], b[j:pj]
        if not seg_a:
            return -1
        if not seg_b:
            return 1 if isnum else -1
        if isnum:
            seg_a, seg_b = seg_a.lstrip("0"), seg_b.lstrip("0")
            if len(seg_a) != len(seg_b):
                return 1 if len(seg_a) > len(seg_b) else -1
        if seg_a != seg_b:
            return -1 if seg_a < seg_b else 1
        i, j = pi, pj
    if i >= len(a) and j >= len(b):
        return 0
    if (i >= len(a) and not (j < len(b) and b[j].isalpha())) or (i < len(a) and a[i].isalpha()):
        return -1
    return 1


def _alpm_split(v: str) -> tuple[str, str, str | None]:
    epoch, rest = "0", v
    m = re.match(r"^(\d+):(.*)$", v)
    if m:
        epoch, rest = m.group(1), m.group(2)
    if "-" in rest:
        ver, rel = rest.rsplit("-", 1)
        return epoch, ver, rel
    return epoch, rest, None


def compare_alpm(a: str, b: str) -> int:
    if a == b:
        return 0
    ea, va, ra = _alpm_split(a)
    eb, vb, rb = _alpm_split(b)
    r = _alpm_rpmvercmp(ea, eb) or _alpm_rpmvercmp(va, vb)
    if r == 0 and ra is not None and rb is not None:
        r = _alpm_rpmvercmp(ra, rb)
    return r


RPM_LIKE = ("rpm", "dnf", "yum", "zypper")


def flavor_for(pkg_manager: str | None) -> str:
    if pkg_manager == "pacman":
        return "pacman"
    return "rpm" if (pkg_manager or "") in RPM_LIKE else "deb"


def compare(a: str, b: str, flavor: str = "deb") -> int:
    if flavor == "pacman":
        return compare_alpm(a, b)
    return compare_rpm(a, b) if flavor in RPM_LIKE else compare_deb(a, b)


def sort_versions(versions, flavor: str = "deb", reverse: bool = False) -> list[str]:
    return sorted(versions, key=cmp_to_key(lambda x, y: compare(x, y, flavor)), reverse=reverse)


def satisfies(installed: str, op: str, wanted: str, flavor: str = "deb") -> bool:
    c = compare(installed, wanted, flavor)
    return {
        "=": c == 0, "==": c == 0, ">=": c >= 0, "<=": c <= 0, ">": c > 0, "<": c < 0, "!=": c != 0,
    }.get(op, False)
