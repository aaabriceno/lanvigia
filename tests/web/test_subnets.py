import pytest

from lanmon.core import subnet_service
from lanmon.discovery.scanner import Device
from lanmon.discovery.subnets import parse_windows_routes
from lanmon.storage.db import Database
from lanmon.tracker.tracker import Tracker
from lanmon.web.subnet_view import subnet_state

from .test_device_routes import HEADERS, _Env

ROUTES = """
          0.0.0.0          0.0.0.0      192.168.1.1    192.168.1.50     35
      192.168.1.0    255.255.255.0       On-link      192.168.1.50    291
        10.9.9.0    255.255.255.0      192.168.1.1    192.168.1.50     36
"""


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(subnet_service, "read_routes", lambda: parse_windows_routes(ROUTES))
    environment = _Env(tmp_path)
    environment.manager.unlock("clave-de-prueba")
    environment.manager._subnets.refresh()
    yield environment
    environment.manager.stop()


def flat(nodes):
    for node in nodes:
        yield node
        yield from flat(node["children"])


def subnet(env, cidr):
    data = env.client.get("/api/state", headers=HEADERS).json()["subnets"]
    return next((n for n in flat(data["tree"]) if n.get("cidr") == cidr), None), data["found"]


def test_found_subnet_waits_for_a_decision(env):
    node, found = subnet(env, "10.9.9.0/24")
    assert (node["status"], found) == ("found", 1)
    assert env.manager.config.l3_subnets == []
    main, _ = subnet(env, "192.168.1.0/24")
    assert (main["status"], main["automatic"]) == ("scanned", True)


def test_scan_ignore_and_stop(env):
    assert env.post("/api/subnets", cidr="10.9.9.0/24", action="ignore").status_code == 200
    assert subnet(env, "10.9.9.0/24")[0]["status"] == "ignored"
    env.manager._subnets.refresh()  # volver a encontrarla no la recupera
    assert subnet(env, "10.9.9.0/24")[0]["status"] == "ignored"
    assert env.post("/api/subnets", cidr="10.9.9.0/24", action="scan").status_code == 200
    assert env.manager.settings.load()["l3_subnets"] == ["10.9.9.0/24"]
    assert subnet(env, "10.9.9.0/24")[0]["status"] == "scanned"
    assert env.post("/api/subnets", cidr="10.9.9.0/24", action="stop").status_code == 200
    assert env.manager.config.l3_subnets == []


def test_only_known_subnets_can_be_scanned(env):
    assert env.post("/api/subnets", cidr="10.77.0.0/24", action="scan").status_code == 404
    assert env.post("/api/subnets", cidr="10.9.9.0/24", action="borrar").status_code == 422


def row(cidr, source="route", last_seen=1000.0, **extra):
    return {"cidr": cidr, "source": source, "last_seen": last_seen, **extra}


def state(rows, **options):
    args = {"approved": [], "automatic": [], "pending": [], "devices": [], "alert_ips": [], "now": 1000.0}
    tree = subnet_state(rows, **{**args, **options})["tree"]
    return {n["cidr"]: n for n in flat(tree) if n["kind"] == "subnet"}


def test_old_networks_and_redundant_guesses_are_hidden():
    found = state([
        row("192.168.50.0/24", "interface", last_seen=1.0),
        row("10.20.0.0/22"),
        row("10.20.1.0/24", "traffic", is_exact=0),
    ])
    assert set(found) == {"10.20.0.0/22"}


def test_counts_and_limits():
    devices = [{"ip": "10.20.1.5", "is_online": True}, {"ip": "10.20.1.6", "is_online": False}]
    found = state(
        [row("10.20.1.0/24"), row("10.0.0.0/8")],
        approved=["10.20.1.0/24"], devices=devices, alert_ips=["10.20.1.6", None],
    )
    node = found["10.20.1.0/24"]
    assert (node["devices"], node["online"], node["alerts"]) == (2, 1, 1)
    assert found["10.0.0.0/8"]["status"] == "too_big"


def test_devices_of_a_network_not_scanned_yet_are_not_marked_offline():
    db = Database(":memory:", key="clave")
    tracker = Tracker(db)
    tracker.update([Device(ip="10.20.1.5", mac="l3:10.20.1.5", subnet="10.20.1.0/24")], now=1)
    assert tracker.update([], now=2, pending_subnets={"10.20.1.0/24"}) == []
    assert [e.event_type for e in tracker.update([], now=3)] == ["left"]
