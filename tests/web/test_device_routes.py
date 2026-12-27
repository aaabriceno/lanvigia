import threading

import pytest
from fastapi.testclient import TestClient

from lanmon.core import identity_service
from lanmon.core.engine import LanMonitorEngine
from lanmon.discovery.identity import DeviceIdentity
from lanmon.discovery.scanner import Device, Scanner
from lanmon.security.audit_log import AuditLogger
from lanmon.security.keyring_store import KeyManager
from lanmon.storage.db import Database
from lanmon.tracker.tracker import Tracker
from lanmon.traffic.analyzer import TrafficAnalyzer
from lanmon.traffic.sniffer import Sniffer
from lanmon.web.server import LanMonitorSessionManager, WebAppConfig, create_app

MAC = "3c:22:fb:11:22:33"
OUTSIDE = "3c:22:fb:99:99:99"
HEADERS = {"X-Lanmon-Token": "tok-123456"}


class _Scanner(Scanner):
    def __init__(self):
        self.devices = [
            Device(ip="192.168.1.20", mac=MAC, vendor="Apple, Inc.", subnet="192.168.1.0/24", open_ports=(22,)),
            Device(ip="10.9.9.9", mac=OUTSIDE, subnet="10.9.9.0/24"),
        ]

    def scan(self):
        return list(self.devices)


class _Sniffer(Sniffer):
    def start(self):
        return None

    def stop(self):
        return None


class _Env:
    def __init__(self, tmp_path):
        self.scanner = _Scanner()
        self.engine = None
        cfg = WebAppConfig(
            db_path=str(tmp_path / "x.db"),
            audit_log_path=str(tmp_path / "a.log"),
            subnets=["192.168.1.0/24"],
            interval=3600.0,
            session_token="tok-123456",
        )

        def factory(app_cfg, key, bus):
            db, audit = Database(app_cfg.db_path, key=key), AuditLogger(app_cfg.audit_log_path)
            analyzer = TrafficAnalyzer(event_bus=bus)
            self.engine = LanMonitorEngine(
                scanner=self.scanner,
                tracker=Tracker(db=db, event_bus=bus, offline_grace_scans=1),
                sniffer=_Sniffer(audit_logger=audit, analyzer=analyzer, event_bus=bus),
                analyzer=analyzer,
                db=db,
                audit_logger=audit,
                event_bus=bus,
            )
            self.engine.run_once()
            return self.engine, "l3_unprivileged"

        km = KeyManager(service_name="lanmon-test-unused", account_name="unused")
        app, self.manager = create_app(cfg, LanMonitorSessionManager(cfg, key_manager=km, engine_factory=factory))
        self.client = TestClient(app, base_url="http://127.0.0.1")

    def post(self, path, headers=HEADERS, **body):
        return self.client.post(path, json=body, headers=headers)

    def device(self, mac=MAC):
        state = self.client.get("/api/state", headers=HEADERS).json()
        return next(d for d in state["devices"] if d["mac"] == mac)


@pytest.fixture
def env(tmp_path):
    environment = _Env(tmp_path)
    environment.manager.unlock("clave-de-prueba")
    yield environment
    environment.manager.stop()


def test_errors_are_explicit(env):
    assert env.post("/api/devices/analyze", headers={}, mac=MAC).status_code == 401
    assert env.post("/api/devices/label", headers={}, mac=MAC, alias="x", is_known=True).status_code == 401
    assert env.post("/api/devices/analyze", mac="00:00:00:00:00:00").status_code == 404
    assert env.post("/api/devices/label", mac="00:00:00:00:00:00", alias="x", is_known=True).status_code == 404
    assert env.post("/api/devices/analyze", mac=OUTSIDE).status_code == 409
    assert env.post("/api/devices/label", mac=MAC, alias="x" * 61, is_known=True).status_code == 422
    env.scanner.devices = env.scanner.devices[1:]
    env.engine.run_once()
    assert env.post("/api/devices/analyze", mac=MAC).status_code == 409


def test_locked_engine_is_rejected(tmp_path):
    locked = _Env(tmp_path)
    assert locked.post("/api/devices/analyze", mac=MAC).status_code == 409
    assert locked.post("/api/devices/label", mac=MAC, alias="x", is_known=True).status_code == 409


def test_analysis_uses_the_current_ip(tmp_path, monkeypatch):
    scanned = []
    monkeypatch.setattr(identity_service, "scan_ports", lambda ip: scanned.append(ip) or [80, 9100])
    env = _Env(tmp_path)
    env.manager.unlock("clave-de-prueba")
    try:
        env.scanner.devices = [
            Device(ip="192.168.1.77", mac=MAC, vendor="Apple, Inc.", subnet="192.168.1.0/24", open_ports=(22,))
        ]
        env.engine.run_once()
        result = env.post("/api/devices/analyze", mac=MAC.upper())
        assert result.status_code == 200
        assert scanned == ["192.168.1.77"]
        assert result.json()["services"] == [
            {"port": 80, "service": "Página web (HTTP)"},
            {"port": 9100, "service": "Impresora (JetDirect)"},
        ]
        device = env.device()
        assert device["open_ports"] == [22, 80, 9100]
        assert [s["port"] for s in device["services"]] == [22, 80, 9100]
        assert device["scanned_at"] == result.json()["scanned_at"]
    finally:
        env.manager.stop()


def test_parallel_analysis_is_rejected_without_blocking_the_app(tmp_path, monkeypatch):
    entered, release = threading.Event(), threading.Event()
    monkeypatch.setattr(identity_service, "scan_ports", lambda ip: entered.set() or release.wait(5) and [])
    env = _Env(tmp_path)
    env.manager.unlock("clave-de-prueba")
    results = []
    worker = threading.Thread(target=lambda: results.append(env.post("/api/devices/analyze", mac=MAC).status_code))
    try:
        worker.start()
        assert entered.wait(3)
        assert env.client.get("/api/status", headers=HEADERS).status_code == 200
        assert env.post("/api/devices/analyze", mac=MAC).status_code == 409
    finally:
        release.set()
        worker.join(5)
        env.manager.stop()
    assert results == [200]


def test_display_name_priority_and_topology(env):
    db = env.engine.db

    def name():
        return env.device()["display_name"]

    assert name() == "Apple, Inc."
    assert env.device(OUTSIDE)["display_name"] == "10.9.9.9"
    db.save_identity(MAC, None, None, "MacBookPro18,3", None)
    assert name() == "MacBookPro18,3"
    db.save_identity(MAC, "MacBook-Ana", "mdns", None, None)
    assert name() == "MacBook-Ana"
    env.scanner.devices[0] = Device(ip="192.168.1.20", mac=MAC, hostname="ana.lan", subnet="192.168.1.0/24")
    env.engine.run_once()
    assert name() == "ana.lan"

    assert env.post("/api/devices/label", mac=MAC, alias="  Laptop de Ana ", is_known=True).status_code == 200
    device = env.device()
    assert (device["display_name"], device["alias"], device["is_known"]) == ("Laptop de Ana", "Laptop de Ana", True)
    state = env.client.get("/api/state", headers=HEADERS).json()
    assert "Laptop de Ana" in [n["label"] for n in state["topology"]["nodes"]]

    env.post("/api/devices/label", mac=MAC, alias="   ", is_known=False)
    assert (env.device()["alias"], name()) == (None, "ana.lan")


def test_background_identification_reaches_the_state(tmp_path, monkeypatch):
    done = threading.Event()
    monkeypatch.setattr(identity_service, "identify_device", lambda ip: DeviceIdentity("PC-SALA", "netbios"))
    env = _Env(tmp_path)
    env.manager._broadcast_ws = lambda m: done.set() if m["type"] == "device.identified" else None
    env.manager.unlock("clave-de-prueba")
    try:
        assert done.wait(3)
        assert env.device()["name_source"] == "netbios"
    finally:
        env.manager.stop()


def test_two_ips_with_the_same_mac_analyze_the_chosen_one(tmp_path, monkeypatch):
    scanned = []
    monkeypatch.setattr(identity_service, "scan_ports", lambda ip: scanned.append(ip) or [])
    env = _Env(tmp_path)
    env.scanner.devices = [
        Device(ip=ip, mac=MAC, subnet="192.168.1.0/24") for ip in ("192.168.1.40", "192.168.1.77")
    ]
    env.manager.unlock("clave-de-prueba")
    try:
        assert env.post("/api/devices/analyze", mac=MAC, ip="192.168.1.40").json()["ip"] == "192.168.1.40"
        # Una IP que ese equipo no tiene nunca se usa.
        env.post("/api/devices/analyze", mac=MAC, ip="192.168.1.200")
        assert scanned[0] == "192.168.1.40" and "192.168.1.200" not in scanned
    finally:
        env.manager.stop()


def test_config_change_during_a_scan_leaves_one_loop(tmp_path):
    env = _Env(tmp_path)
    env.manager.unlock("clave-de-prueba")
    entered, release = threading.Event(), threading.Event()
    original = env.scanner.scan

    def slow_scan():
        # Solo se detiene el hilo del motor; la fábrica también escanea al crearse.
        if threading.current_thread().name == "lanmon-engine-loop" and not release.is_set():
            entered.set()
            release.wait(5)
        return original()

    env.scanner.scan = slow_scan
    old_worker = env.manager._worker_thread
    try:
        env.manager.trigger_scan_now()
        assert entered.wait(3)
        change = threading.Thread(target=lambda: env.manager.update_config(profile_ports=True))
        change.start()
        # Mientras se espera el fin del escaneo la aplicación sigue respondiendo.
        status = []
        reader = threading.Thread(target=lambda: status.append(env.manager.get_status()))
        reader.start()
        reader.join(1)
        assert status
        release.set()
        change.join(5)
        old_worker.join(2)
        assert not old_worker.is_alive()
        assert env.manager._worker_thread.is_alive()
        assert env.manager.get_status()["config"]["profile_ports"] is True
    finally:
        release.set()
        env.manager.stop()
