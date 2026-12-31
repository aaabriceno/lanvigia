import pytest

from lanmon.discovery import vendors


@pytest.fixture
def table(monkeypatch):
    data = {"AABBCC": "Grande", "AABBCC1": "Mediana", "AABBCC123": "Pequeña"}
    monkeypatch.setattr(vendors, "_load", lambda: data)


@pytest.mark.parametrize("mac, expected", [
    ("aa:bb:cc:12:34:56", "Pequeña"),
    ("AA-BB-CC-1F-00-00", "Mediana"),
    ("aa:bb:cc:ff:00:00", "Grande"),
    ("00:11:22:00:00:01", None),
])
def test_most_specific_block_wins(table, mac, expected):
    assert vendors.find_vendor(mac) == expected


def test_random_mac_without_vendor(monkeypatch):
    monkeypatch.setattr(vendors, "_load", dict)
    assert vendors.find_vendor("aa:bb:cc:00:00:01") == vendors.RANDOM_MAC


def test_bundled_list():
    assert len(vendors._load()) > 40_000
    assert vendors.find_vendor("00:16:3e:00:00:01").startswith("Xensource")


def test_missing_list_is_not_fatal(monkeypatch, tmp_path):
    monkeypatch.setattr(vendors, "DATA", tmp_path / "no-existe")
    vendors._load.cache_clear()
    try:
        assert vendors.find_vendor("00:16:3e:00:00:01") is None
    finally:
        vendors._load.cache_clear()
