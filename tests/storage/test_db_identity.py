import json

import pytest
import sqlcipher3

from lanmon.storage.db import Database

MAC = "aa:bb:cc:dd:ee:ff"
SNAPSHOT = {"mac": MAC, "ip": "192.168.1.10", "hostname": "laptop", "open_ports": (22,), "last_seen": 1000.0}


@pytest.fixture
def db():
    database = Database(":memory:", key="clave-de-prueba")
    database.save_snapshot([SNAPSHOT])
    yield database
    database.close()


def _row(database):
    return database.get_last_known_devices()[0]


def test_previous_schema_is_migrated_without_losing_rows(tmp_path):
    path = str(tmp_path / "old.db")
    conn = sqlcipher3.connect(path)
    conn.execute("PRAGMA key = 'clave'")
    conn.execute("CREATE TABLE devices (mac TEXT PRIMARY KEY, ip TEXT, hostname TEXT, vendor TEXT, last_seen REAL)")
    conn.execute("INSERT INTO devices VALUES (?, '192.168.1.10', 'laptop', 'Dell', 5)", (MAC,))
    conn.commit()
    conn.close()

    database = Database(path, key="clave")
    row = _row(database)
    database.close()
    assert row["hostname"] == "laptop"
    assert row["alias"] is None
    assert row["is_known"] == 0


def test_scan_never_overwrites_user_or_identity_data(db):
    db.set_device_label(MAC, "PC de Ana", True)
    db.save_identity(MAC, "PC-ANA", "netbios", "XPS 13", "Dell")
    db.save_port_scan(MAC, [22, 80], 2000.0)
    db.save_snapshot([{**SNAPSHOT, "ip": "192.168.1.99", "open_ports": (), "last_seen": 3000.0}])
    row = _row(db)
    assert (row["alias"], row["is_known"]) == ("PC de Ana", 1)
    assert (row["discovered_name"], row["name_source"]) == ("PC-ANA", "netbios")
    assert (row["model"], row["manufacturer"]) == ("XPS 13", "Dell")
    assert (json.loads(row["scanned_ports"]), row["scanned_at"]) == ([22, 80], 2000.0)


def test_label_unknown_mac_returns_false(db):
    assert db.set_device_label("00:00:00:00:00:00", "x", True) is False
    assert db.set_device_label(MAC, None, False) is True


def test_identity_none_keeps_previous_value(db):
    db.save_identity(MAC, "PC-ANA", "netbios", None, None)
    db.save_identity(MAC, None, None, "XPS 13", None)
    row = _row(db)
    assert (row["discovered_name"], row["name_source"], row["model"]) == ("PC-ANA", "netbios", "XPS 13")


def test_empty_port_scan_is_recorded_as_done(db):
    db.save_port_scan(MAC, [], 2000.0)
    row = _row(db)
    assert (row["scanned_ports"], row["scanned_at"]) == ("[]", 2000.0)
