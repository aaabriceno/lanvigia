"""El tráfico IPv6 se suma al equipo que lo envía, reconocido por su MAC."""
import socket
from types import SimpleNamespace

import pytest
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import TCP, UDP
from scapy.layers.inet6 import (
    ICMPv6EchoRequest,
    ICMPv6ND_NS,
    IPv6,
    IPv6ExtHdrDestOpt,
    IPv6ExtHdrFragment,
    IPv6ExtHdrHopByHop,
)
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from lanmon.discovery import profiler
from lanmon.frames import PROTO_ICMP, PROTO_TCP, format_endpoint, parse_frame
from lanmon.traffic import sniffer as sniffer_module
from lanmon.traffic.analyzer import TrafficAnalyzer
from lanmon.traffic.sniffer import MAX_IPV6_PER_DEVICE, Sniffer

PC, TV, ROUTER = "aa:bb:cc:00:00:20", "aa:bb:cc:00:00:30", "aa:bb:cc:00:00:01"
PC4, TV4, ROUTER4 = "192.168.1.20", "192.168.1.30", "192.168.1.1"
PC6, TV6, WEB = "2001:db8:1::20", "2001:db8:1::30", "2001:db8:ffff::80"


@pytest.fixture
def analyzer():
    return TrafficAnalyzer()


@pytest.fixture
def sniffer(monkeypatch, analyzer):
    monkeypatch.setattr(sniffer_module, "local_ipv6_prefixes", lambda interface: frozenset({"2001:db8:1::/64"}))
    s = Sniffer(monitored_subnets=["192.168.1.0/24"], analyzer=analyzer)
    s.update_devices([(PC, PC4), (TV, TV4), (ROUTER, ROUTER4)])
    return s


def _send(sniffer, src_mac, dst_mac, src, dst, body):
    sniffer._process_frame(bytes(Ether(src=src_mac, dst=dst_mac) / IPv6(src=src, dst=dst) / body))


def test_traffic_counts_for_the_device_not_for_the_router(sniffer):
    _send(sniffer, PC, ROUTER, PC6, WEB, TCP(sport=50000, dport=443, flags="S"))
    _send(sniffer, ROUTER, PC, WEB, PC6, TCP(sport=443, dport=50000, flags="SA") / Raw(b"x" * 1000))
    stats = sniffer.get_stats()
    assert set(stats) == {PC4}
    assert (stats[PC4].tx_bytes, stats[PC4].rx_bytes) == (60, 1060)
    assert set(stats[PC4].peers) == {WEB} and set(stats[PC4].protocols) == {"HTTPS"}
    [flow] = sniffer.get_flows()  # las conversaciones muestran las direcciones reales
    assert (flow.src_ip, flow.dst_ip, flow.dst_port, flow.bytes_count) == (PC6, WEB, 443, 1120)
    assert sniffer.get_remote_ips() == set()


def test_unknown_addresses_are_ignored(sniffer, analyzer):
    _send(sniffer, "aa:bb:cc:00:00:99", PC, "2001:db8:1::99", PC6, TCP(sport=5, dport=22, flags="S"))
    _send(sniffer, ROUTER, ROUTER, WEB, "2001:db8:2::5", UDP())  # de paso, entre otras redes
    assert sniffer.get_stats() == {} and sniffer.get_flows() == []


def test_neighbor_discovery_teaches_addresses_but_is_not_traffic(sniffer):
    _send(sniffer, TV, "33:33:ff:00:00:20", "fe80::30", "ff02::1:ff00:20", ICMPv6ND_NS(tgt=PC6))
    assert sniffer.get_stats() == {}
    assert sniffer.ipv6_addresses() == {TV: ["fe80::30"]}
    _send(sniffer, TV, PC, TV6, PC6, ICMPv6EchoRequest())
    assert sniffer.get_stats()[TV4].protocols.keys() == {"ICMP"}
    assert sniffer.ipv6_addresses()[TV] == [TV6, "fe80::30"]


def test_only_the_latest_addresses_are_kept(sniffer):
    for i in range(1, 30):
        _send(sniffer, TV, PC, f"2001:db8:1::{i:x}", PC6, UDP())
    seen = sniffer.ipv6_addresses()[TV]
    assert len(seen) == MAX_IPV6_PER_DEVICE and seen[0] == "2001:db8:1::1d"


def test_device_that_changes_its_ipv4_or_sleeps(sniffer):
    def owner():
        _send(sniffer, TV, ROUTER, TV6, WEB, UDP())
        return set(sniffer.get_stats(reset=True))

    sniffer.update_devices([(PC, PC4)])
    assert owner() == {TV4}  # no respondió a un escaneo
    sniffer.update_devices([(TV, "192.168.1.31"), (TV, "192.168.1.32")])
    assert owner() == {"192.168.1.31"}
    sniffer.update_devices([(TV, "192.168.1.31"), (TV, "192.168.1.3")])
    assert owner() == {"192.168.1.31"}  # con dos IP, no salta de una a otra
    sniffer.update_devices([(PC, "192.168.1.31")])
    assert owner() == set()  # ahora esa IP es de otro


def test_scan_and_dns_over_ipv6(sniffer, analyzer):
    for port in range(1, 60):
        _send(sniffer, TV, PC, TV6, PC6, TCP(sport=40000, dport=port, flags="S"))
    [alert] = [a for a in analyzer.get_recent_alerts() if a.alert_type == "port_scan"]
    assert alert.source_ip == TV4

    analyzer.set_trusted_dns([ROUTER4])
    reply = DNS(id=1, qr=1, qd=DNSQR(qname="www.example.com"))
    _send(sniffer, ROUTER, PC, "fe80::1", PC6, UDP(sport=53, dport=40000) / reply)
    assert not [a for a in analyzer.get_recent_alerts() if a.alert_type == "rogue_dns"]
    _send(sniffer, TV, PC, "fe80::1", PC6, UDP(sport=53, dport=40000) / reply)  # se hace pasar por el router
    [alert] = [a for a in analyzer.get_recent_alerts() if a.alert_type == "rogue_dns"]
    assert (alert.source_ip, alert.severity) == (TV4, "high")
    _send(sniffer, PC, ROUTER, PC6, WEB, UDP(sport=40000, dport=53) / DNS(qd=DNSQR(qname="www.example.org")))
    [query] = sniffer.get_dns_queries()
    assert (query["src_ip"], query["domain"]) == (PC4, "www.example.org")


def _parse(body, **ip):
    return parse_frame(bytes(Ether(src=PC, dst=TV) / IPv6(**{"src": PC6, "dst": TV6, **ip}) / body))


def test_extension_headers():
    tcp = TCP(sport=1000, dport=22, flags="S")
    parsed = _parse(IPv6ExtHdrHopByHop() / IPv6ExtHdrDestOpt() / IPv6ExtHdrFragment(m=1) / tcp)
    assert (parsed.proto, parsed.dst_port, parsed.tcp_flags) == (PROTO_TCP, 22, 2)
    later = _parse(IPv6ExtHdrFragment(offset=10) / tcp)
    assert (later.proto, later.dst_port) == (PROTO_TCP, None)
    assert _parse(ICMPv6EchoRequest()).proto == PROTO_ICMP


@pytest.mark.parametrize("body, ip, defect", [
    (TCP(flags="FPU"), {}, "xmas"),
    (UDP(), {"src": "ff02::1"}, "source"),
    (UDP(), {"src": TV6}, "land"),
    (UDP(), {}, None),
])
def test_defects(body, ip, defect):
    assert _parse(body, **ip).defect == defect


def test_cut_frames_never_crash():
    frame = bytes(Ether(src=PC, dst=TV) / IPv6(src=PC6, dst=TV6) / IPv6ExtHdrHopByHop() / TCP())
    for size in range(14, len(frame) - 6):
        with pytest.raises(ValueError):
            parse_frame(frame[:size])
    endless = frame[:14] + b"\x60" + bytes(5) + b"\x00\x40" + bytes(32) + bytes(4000)
    assert parse_frame(endless).src_port is None


def test_own_prefixes(monkeypatch):
    def address(ip, family=socket.AF_INET6):
        return SimpleNamespace(family=family, address=ip)

    monkeypatch.setattr(profiler.psutil, "net_if_addrs", lambda: {
        "lo": [address("::1")],
        "eth0": [address("192.0.2.5", socket.AF_INET), address("fe80::5%eth0"), address("2001:db8:1::5"),
                 address("2001:db8:1::6"), address("fd00:1::5")],
        "docker0": [address("fd00:2::1")],
    })
    assert profiler.local_ipv6_prefixes() == {"2001:db8:1::/64", "fd00:1::/64"}
    assert profiler.local_ipv6_prefixes("docker0") == {"fd00:2::/64"}


def test_endpoint_text():
    assert format_endpoint(WEB, 443) == f"[{WEB}]:443"
    assert format_endpoint(PC4, 443) == f"{PC4}:443"
    assert format_endpoint(WEB, None) == WEB
