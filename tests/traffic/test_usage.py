import time

import pytest

from lanmon.core.engine import LanMonitorEngine
from lanmon.discovery.scanner import Device, Scanner
from lanmon.storage.db import Database
from lanmon.tracker.tracker import Tracker
from lanmon.traffic.analyzer import TrafficAnalyzer
from lanmon.traffic.sniffer import Sniffer, TrafficStats
from lanmon.traffic.usage import UsageMonitor

CAMERA, OTHER = "aa:bb:cc:00:00:20", "aa:bb:cc:00:00:30"
IP = "192.168.1.20"
MB = 1024 * 1024
# Mediodía local: así ningún cálculo cae en un cambio de día.
NOON = time.mktime((2026, 6, 15, 12, 0, 0, 0, 0, -1))
DAY = 86400


def _learned(days=6, tx=5 * MB, hours=(12,)):
    """Un equipo que cada día sube `tx` a esas horas."""
    monitor = UsageMonitor()
    monitor.load(
        (CAMERA, int((NOON - day * DAY) // 3600) + hour - 12, tx, tx) for day in range(1, days + 1) for hour in hours
    )
    return monitor


@pytest.mark.parametrize("days, usual, current, expected", [
    (6, 5 * MB, 2048 * MB, "upload"),
    (6, 5 * MB, 90 * MB, None),  # poco para preocuparse
    (6, 200 * MB, 500 * MB, None),  # no llega al triple
    (6, 200 * MB, 700 * MB, "upload"),
    (4, 5 * MB, 2048 * MB, None),  # todavía aprende
])
def test_unusual_upload(days, usual, current, expected):
    monitor = _learned(days, usual)
    monitor.add(CAMERA, 0, current // 2, NOON)
    monitor.add(CAMERA, 0, current - current // 2, NOON + 60)
    found = monitor.check(CAMERA, NOON + 60)
    assert (found.kind if found else None) == expected
    if found:
        assert (found.current, found.usual) == (current, usual)


def test_what_happened_becomes_usual():
    monitor = _learned()
    monitor.add(CAMERA, 0, 2048 * MB, NOON)
    assert monitor.check(CAMERA, NOON)
    monitor.add(CAMERA, 0, 2048 * MB, NOON + 3600)
    assert monitor.check(CAMERA, NOON + 3600) is None


def test_activity_at_an_odd_hour():
    at_night = NOON - 9 * 3600  # las tres de la madrugada
    monitor = _learned()
    monitor.add(CAMERA, 80 * MB, 0, at_night)
    assert monitor.check(CAMERA, at_night) is None  # el monitor nunca estuvo encendido a esa hora

    monitor = _learned()
    for day in range(1, 7):
        monitor.add(OTHER, 1, 1, at_night - day * DAY)
    monitor.add(CAMERA, 80 * MB, 0, at_night)
    assert monitor.check(CAMERA, at_night).kind == "hour"
    monitor.add(OTHER, 80 * MB, 0, at_night)
    assert monitor.check(OTHER, at_night).kind == "hour"


def test_profile_and_old_data():
    monitor = _learned(days=3)
    assert monitor.profile(CAMERA, NOON) == {"days": 3, "days_needed": 5, "max_upload": 5 * MB}
    assert monitor.profile(OTHER, NOON)["days"] == 0
    monitor.add(OTHER, 1, 1, NOON + 60 * DAY)
    assert monitor.profile(CAMERA, NOON + 60 * DAY)["days"] == 0


def test_alert_names_the_device_and_is_updated():
    analyzer = TrafficAnalyzer()
    analyzer.load_usage([(CAMERA, int((NOON - day * DAY) // 3600), 1, 100) for day in range(1, 7)])
    stat = TrafficStats(tx_bytes=300 * MB, peers={"203.0.113.5": 300 * MB, "192.168.1.1": 5})
    for minute in range(5):
        analyzer.observe_usage(CAMERA, IP, stat, timestamp=NOON + minute * 60)
    [alert] = analyzer.get_recent_alerts()
    assert (alert.alert_type, alert.severity, alert.source_mac) == ("unusual_activity", "high", CAMERA)
    assert "1.5 GB" in alert.description and "menos de 1 MB" in alert.description
    assert "203.0.113.5" in alert.description


class _Scan(Scanner):
    def __init__(self):
        self.devices = [Device(ip=IP, mac=CAMERA)]

    def scan(self):
        return self.devices


def _engine(db, scanner):
    analyzer = TrafficAnalyzer()
    return LanMonitorEngine(
        scanner=scanner, tracker=Tracker(db=db), sniffer=Sniffer(analyzer=analyzer), analyzer=analyzer, db=db
    )


def test_engine_learns_by_device_and_remembers():
    db, scanner, now = Database(":memory:", key="clave"), _Scan(), time.time()
    engine = _engine(db, scanner)

    def cycle(ip, tx):
        engine.sniffer._stats[ip] = TrafficStats(tx_bytes=tx)
        engine.run_once(now)

    cycle(IP, 100)
    scanner.devices = [Device(ip="192.168.1.21", mac=CAMERA)]  # cambió de IP: sigue siendo el mismo
    cycle("192.168.1.21", 50)
    cycle("192.168.1.99", 7)  # desconocido
    scanner.devices = [Device(ip="192.168.1.21", mac=CAMERA), Device(ip="192.168.1.21", mac=OTHER)]
    cycle("192.168.1.21", 1000)  # no se sabe de cuál es
    [row] = db.get_traffic_hours(since=now - DAY)
    assert row == (CAMERA, int(now // 3600), 0, 150)

    scanner.devices = [Device(ip=IP, mac=CAMERA)]
    engine = _engine(db, scanner)  # al abrir otra vez la app
    cycle(IP, 1)
    assert db.get_traffic_hours(since=now - DAY)[0][3] == 151

    engine.purge_history()
    assert db.get_traffic_hours(since=0) == []
    cycle(IP, 5)
    assert db.get_traffic_hours(since=0)[0][3] == 5
    db.close()


def test_old_samples_are_used_only_if_the_owner_is_clear(tmp_path):
    path = str(tmp_path / "x.db")
    db = Database(path, key="clave")
    db.save_snapshot([
        {"mac": CAMERA, "ip": IP, "last_seen": 1.0}, {"mac": OTHER, "ip": "192.168.1.30", "last_seen": 1.0},
    ])
    db.log_event("ip_changed", CAMERA, IP, 1.0, previous_ip="192.168.1.30")  # esa IP tuvo dos dueños
    for ip in (IP, IP, "192.168.1.30"):
        db.save_traffic_sample(ip=ip, bytes_count=3, packet_count=1, timestamp=7300.0, rx_bytes=1, tx_bytes=2)
    db._conn.execute("DROP TABLE traffic_hours")
    db.close()
    for _ in range(2):  # la segunda vez no se vuelve a sumar
        db = Database(path, key="clave")
        assert db.get_traffic_hours(since=0) == [(CAMERA, 2, 2, 4)]
        db.close()
