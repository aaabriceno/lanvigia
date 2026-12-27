from lanmon.storage.db import Database


def _log(db, key=None, ts=1.0, text="a", kind="port_scan"):
    db.log_anomaly(kind, "high", "192.0.2.1", None, text, ts, {"n": ts}, alert_key=key)


def test_same_alert_key_updates_the_row():
    db = Database(":memory:", key="clave")
    _log(db, "escaneo-1", 1.0, "primera")
    _log(db, "escaneo-1", 9.0, "final")
    [row] = db.get_anomalies()
    assert (row["description"], row["timestamp"]) == ("final", 9.0)


def test_alerts_without_key_are_separate():
    db = Database(":memory:", key="clave")
    _log(db)
    _log(db)
    assert len(db.get_anomalies()) == 2


def test_counts_are_not_limited_and_respect_hidden_types():
    db = Database(":memory:", key="clave")
    for i in range(75):
        _log(db, f"k{i}")
        db.log_event("joined", "aa:bb:cc:00:00:01", "192.0.2.1", float(i))
    _log(db, "b", kind="beaconing")
    assert db.count_anomalies() == 76
    assert db.count_anomalies(exclude_types=("beaconing",)) == 75
    assert db.count_events() == 75


def test_database_from_010_gains_the_alert_key(tmp_path):
    path = str(tmp_path / "vieja.db")
    db = Database(path, key="clave")
    _log(db, text="vieja")
    db._conn.execute("DROP INDEX idx_anomalies_key")
    db._conn.execute("ALTER TABLE anomalies DROP COLUMN alert_key")
    db._conn.commit()
    db.close()

    db = Database(path, key="clave")
    _log(db, "nueva")
    assert len(db.get_anomalies()) == 2
