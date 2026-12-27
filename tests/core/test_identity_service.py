import threading
import time

import pytest

from lanmon.core import identity_service
from lanmon.core.event_bus import EventBus
from lanmon.core.identity_service import AnalysisInProgress, IdentityService
from lanmon.discovery.identity import DeviceIdentity
from lanmon.discovery.scanner import Device
from lanmon.storage.db import Database


def _device(n: int) -> Device:
    return Device(ip=f"192.168.1.{n}", mac=f"aa:bb:cc:dd:ee:{n:02x}")


class _Audit:
    def __init__(self):
        self.events = []

    def log(self, event, **fields):
        self.events.append((event, fields))


@pytest.fixture
def db():
    database = Database(":memory:", key="clave-de-prueba")
    database.save_snapshot([{"mac": _device(n).mac, "ip": _device(n).ip, "last_seen": 1.0} for n in (1, 2)])
    yield database
    database.close()


def _wait(condition):
    deadline = time.monotonic() + 3
    while not condition():
        assert time.monotonic() < deadline, "tiempo agotado"
        time.sleep(0.01)


def test_each_device_is_identified_once_until_retry(db):
    calls, bus, published = [], EventBus(), []
    bus.subscribe("device.identified", lambda m: published.append(m.payload["mac"]))

    def identify(ip):
        calls.append(ip)
        return DeviceIdentity("PC-1", "netbios") if ip.endswith(".1") else DeviceIdentity()

    service = IdentityService(db, bus, identify=identify, scan=lambda ip: [])
    service.start()
    try:
        for _ in range(3):
            service.submit([_device(1), _device(2)])
        _wait(lambda: len(calls) == 2 and published)
        time.sleep(0.05)
        assert calls == ["192.168.1.1", "192.168.1.2"]
        assert published == [_device(1).mac]
    finally:
        service.stop()
    assert {r["mac"]: r["discovered_name"] for r in db.get_last_known_devices()}[_device(1).mac] == "PC-1"


def test_retry_after_elapsed_identifies_again(db):
    calls = []
    service = IdentityService(
        db, EventBus(), identify=lambda ip: calls.append(ip) or DeviceIdentity(), scan=lambda ip: [], retry_after=0.0
    )
    service.start()
    try:
        service.submit([_device(1)])
        _wait(lambda: len(calls) == 1)
        _wait(lambda: service.submit([_device(1)]) or len(calls) >= 2)
    finally:
        service.stop()


def test_failure_is_logged_and_next_device_continues(db):
    audit, calls = _Audit(), []

    def identify(ip):
        calls.append(ip)
        if ip.endswith(".1"):
            raise RuntimeError("fallo")
        return DeviceIdentity()

    service = IdentityService(db, EventBus(), audit_logger=audit, identify=identify, scan=lambda ip: [])
    service.start()
    try:
        service.submit([_device(1), _device(2)])
        _wait(lambda: len(calls) == 2)
    finally:
        service.stop()
    assert audit.events[0][0] == "identity_failed"


def test_stop_is_quick_with_pending_work(db):
    calls = []

    def slow(ip):
        calls.append(ip)
        time.sleep(0.2)
        return DeviceIdentity()

    service = IdentityService(db, EventBus(), identify=slow, scan=lambda ip: [])
    service.start()
    service.submit([_device(n) for n in range(1, 100)])
    _wait(lambda: calls)
    start = time.monotonic()
    service.stop()
    assert time.monotonic() - start < 3
    assert len(calls) < 5


def test_analyze_saves_result_and_rejects_parallel_run(db):
    entered, release, audit = threading.Event(), threading.Event(), _Audit()

    def scan(ip):
        entered.set()
        assert release.wait(3)
        return [22, 8080]

    service = IdentityService(
        db, EventBus(), audit_logger=audit, identify=lambda ip: DeviceIdentity(model="XPS"), scan=scan
    )
    mac, results = _device(1).mac, []
    worker = threading.Thread(target=lambda: results.append(service.analyze(mac, "192.168.1.1")))
    worker.start()
    assert entered.wait(3)
    with pytest.raises(AnalysisInProgress):
        service.analyze(mac, "192.168.1.1")
    release.set()
    worker.join(3)
    assert results[0]["services"][0] == {"port": 22, "service": "SSH"}
    assert results[0]["identity"]["model"] == "XPS"
    row = next(r for r in db.get_last_known_devices() if r["mac"] == mac)
    assert (row["scanned_ports"], row["model"]) == ("[22, 8080]", "XPS")
    assert audit.events[0][0] == "device_analyzed"
    service.analyze(mac, "192.168.1.1")  # al terminar se puede repetir


def test_silent_device_is_retried_sooner(db, monkeypatch):
    monkeypatch.setattr(identity_service, "_EMPTY_RETRY", 0.0)
    calls = []
    service = IdentityService(
        db, EventBus(), identify=lambda ip: calls.append(ip) or DeviceIdentity(), scan=lambda ip: []
    )
    service.start()
    try:
        _wait(lambda: service.submit([_device(1)]) or len(calls) >= 2)
    finally:
        service.stop()
