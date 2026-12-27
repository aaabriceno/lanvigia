"""Búsqueda de subredes, ruta por los routers y árbol. Sin tocar la red."""
import struct
import threading
import time

from lanmon.discovery import subnets as S
from lanmon.discovery.profiler import NetworkInterfaceInfo
from lanmon.discovery.scanner import BackgroundScanner, Device, L3Scanner, Scanner
from lanmon.discovery.subnets import (
    build_tree,
    find_subnets,
    parse_linux_routes,
    parse_tracert,
    parse_windows_routes,
    trace_route,
    trace_target,
)

LINUX = """Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
eth0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0
docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0
eth0\t0001A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0
eth0\t0001140A\t0201A8C0\t0003\t0\t0\t0\t00FFFFFF\t0\t0\t0
rota\tzz
"""
WINDOWS = """
Rutas activas:
Destino de red        Máscara de red   Puerta de enlace   Interfaz  Métrica
          0.0.0.0          0.0.0.0      192.168.1.1    192.168.1.50     35
      192.168.1.0    255.255.255.0       En vínculo      192.168.1.50    291
        10.20.1.0    255.255.255.0      192.168.1.2    192.168.1.50     36
        127.0.0.0        255.0.0.0       En vínculo         127.0.0.1    331
"""
LAN = NetworkInterfaceInfo("eth0", "192.168.1.50", "255.255.255.0", "192.168.1.0/24")


def as_tuples(routes):
    return {(str(r.network), r.gateway) for r in routes}


def test_reads_linux_and_windows_routes():
    expected = {("0.0.0.0/0", "192.168.1.1"), ("192.168.1.0/24", None)}
    assert as_tuples(parse_linux_routes(LINUX)) == expected | {("10.20.1.0/24", "192.168.1.2")}
    assert as_tuples(parse_windows_routes(WINDOWS)) >= expected | {("10.20.1.0/24", "192.168.1.2")}
    assert S.default_gateway(parse_linux_routes(LINUX)) == "192.168.1.1"


def test_combines_sources_without_repeating():
    found = find_subnets([LAN], parse_windows_routes(WINDOWS), ["10.20.1.9", "10.30.4.7", "10.30.4.8"])
    assert [(f.cidr, f.source, f.gateway, f.exact) for f in found] == [
        ("192.168.1.0/24", "interface", None, True),
        ("10.20.1.0/24", "route", "192.168.1.2", True),
        ("10.30.4.0/24", "traffic", "192.168.1.1", False),
    ]


def test_trace_target_prefers_a_real_device_over_the_router():
    assert trace_target("10.20.1.0/24", ["10.20.1.1", "10.20.1.30", "192.168.1.9"]) == "10.20.1.30"
    assert trace_target("10.20.1.0/24") == "10.20.1.2"
    assert trace_target("10.20.1.0/30") == "10.20.1.2"


def test_route_stops_at_the_target_and_marks_silent_routers(monkeypatch):
    replies = {1: ("192.168.1.1", False), 3: ("10.255.0.2", False), 4: ("10.20.1.30", True)}
    monkeypatch.setattr(S.sys, "platform", "linux")
    monkeypatch.setattr(S, "_probe_hop", lambda target, ttl, timeout: replies.get(ttl))
    assert trace_route("10.20.1.30") == ["192.168.1.1", None, "10.255.0.2"]


def test_route_gives_up_when_nobody_answers(monkeypatch):
    calls = []
    monkeypatch.setattr(S.sys, "platform", "linux")
    monkeypatch.setattr(S, "_probe_hop", lambda target, ttl, timeout: calls.append(ttl))
    assert trace_route("10.20.1.30") == []
    assert max(calls) == 3


def test_reads_icmp_notice_from_the_kernel():
    notice = struct.pack("=IBBBBII", 113, 2, 11, 0, 0, 0, 0) + b"\x02\x00\x00\x00" + bytes([192, 168, 1, 1])
    assert S._read_icmp_error(notice) == ("192.168.1.1", False)


def test_reads_tracert_in_any_language():
    text = """
Traza a 10.20.1.30 sobre caminos de 10 saltos como máximo.

  1    <1 ms    <1 ms    <1 ms  192.168.1.1
  2     *        *        *     Tiempo de espera agotado para esta solicitud.
  3     4 ms     3 ms     3 ms  10.20.1.30

Traza completa.
"""
    assert parse_tracert(text) == ["192.168.1.1", None, "10.20.1.30"]


def shape(nodes):
    return {n.get("cidr") or n["ip"]: shape(n["children"]) for n in nodes}


def test_tree_hangs_subnets_from_their_routers():
    def net(cidr, source="route", gateway="192.168.1.1", hops=()):
        return {"cidr": cidr, "source": source, "gateway": gateway, "hops": list(hops)}

    tree = build_tree([
        net("192.168.1.0/24", "interface", None),
        net("10.10.20.0/24"),
        net("10.20.1.0/24", hops=["192.168.1.1", "10.255.0.2"]),
        net("10.20.2.0/24", hops=["192.168.1.1", "10.255.0.2"]),
        net("10.30.0.0/24", "traffic", None),
    ], gateway="192.168.1.1")
    assert shape(tree) == {
        "192.168.1.0/24": {
            "192.168.1.1": {
                "10.10.20.0/24": {},
                "10.255.0.2": {"10.20.1.0/24": {}, "10.20.2.0/24": {}},
                "10.30.0.0/24": {},
            }
        }
    }


def test_tree_without_a_known_path_still_shows_the_subnet():
    [router] = build_tree([{"cidr": "10.1.0.0/24", "source": "manual", "gateway": None, "hops": []}])
    assert (router["kind"], router["ip"], router["children"][0]["cidr"]) == ("router", None, "10.1.0.0/24")


def test_background_scan_never_blocks_the_main_network():
    release = threading.Event()

    class Slow(L3Scanner):
        def scan(self):
            release.wait(5)
            return [Device(ip="10.20.1.30", mac="l3:10.20.1.30", subnet=self.subnet)]

    scanner = BackgroundScanner([Slow("10.20.1.0/24")])
    try:
        started = time.monotonic()
        assert scanner.scan() == []
        assert time.monotonic() - started < 1
        assert scanner.pending_subnets() == {"10.20.1.0/24"}
        release.set()
        deadline = time.monotonic() + 5
        while not scanner.scan() and time.monotonic() < deadline:
            time.sleep(0.01)
        assert [d.ip for d in scanner.scan()] == ["10.20.1.30"]
        assert scanner.pending_subnets() == set()
    finally:
        release.set()
        scanner.stop()


def test_background_scan_keeps_the_last_result_after_a_failure():
    class Flaky(Scanner):
        calls = 0

        def scan(self):
            Flaky.calls += 1
            if Flaky.calls > 1:
                raise OSError("sin red")
            return [Device(ip="10.20.1.30", mac="l3:10.20.1.30")]

    scanner = BackgroundScanner([Flaky()], pause=0.01)
    try:
        scanner.scan()
        deadline = time.monotonic() + 5
        while Flaky.calls < 3 and time.monotonic() < deadline:
            time.sleep(0.01)
        assert Flaky.calls >= 3
        assert len(scanner.scan()) == 1
    finally:
        scanner.stop()
