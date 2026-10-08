import pytest

from syschecker_server import versions


@pytest.mark.parametrize("a,b,expected", [
    ("1.0", "1.0", 0),
    ("1.0", "1.1", -1),
    ("1.10", "1.9", 1),
    ("1.0~rc1", "1.0", -1),
    ("1:1.0", "2.0", 1),
    ("3.0.13-0ubuntu3.4", "3.0.13-0ubuntu3.1", 1),
    ("2:9.1.0016-1ubuntu7.3", "2:9.1.0016-1ubuntu7.10", -1),
    ("1.0+dfsg-1", "1.0-1", 1),
    ("1.0a", "1.0", 1),
    ("6.8.0-45.45", "6.8.0-101.101", -1),
])
def test_compare_deb(a, b, expected):
    assert versions.compare_deb(a, b) == expected
    assert versions.compare_deb(b, a) == -expected


@pytest.mark.parametrize("a,b,expected", [
    ("1.0-1.el9", "1.0-1.el9", 0),
    ("5.14.0-427.el9", "5.14.0-70.el9", 1),
    ("1:3.0.7-27.el9", "3.0.8-1.el9", 1),
    ("1.0~rc1-1", "1.0-1", -1),
    ("1.0a-1", "1.0-1", 1),
    ("1.0^git1-1", "1.0-1", 1),
])
def test_compare_rpm(a, b, expected):
    assert versions.compare_rpm(a, b) == expected
    assert versions.compare_rpm(b, a) == -expected


def test_sort_and_satisfies():
    assert versions.sort_versions(["1.10", "1.2", "1.9~beta"], reverse=True) == ["1.10", "1.9~beta", "1.2"]
    assert versions.satisfies("1.24.0-2", ">=", "1.24")
    assert not versions.satisfies("1.22", ">=", "1.24")
    assert versions.satisfies("1.0", "=", "1.0")
