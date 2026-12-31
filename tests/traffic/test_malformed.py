import pytest
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import Ether

from lanmon.frames import parse_frame
from lanmon.traffic.analyzer import _DEFECTS, TrafficAnalyzer
from lanmon.traffic.sniffer import Sniffer

SRC, DST = "192.168.1.66", "192.168.1.20"
ETHER = Ether(src="aa:bb:cc:00:00:01", dst="aa:bb:cc:00:00:02", type=0x0800)
BASE = IP(src=SRC, dst=DST)


def defect(packet):
    return parse_frame(bytes(ETHER / packet)).defect


@pytest.mark.parametrize("packet, expected", [
    (BASE / TCP(flags=""), "null"),
    (BASE / TCP(flags="FPU"), "xmas"),
    (BASE / TCP(flags="F"), "fin"),
    (BASE / TCP(flags="SF"), "syn_fin"),
    (BASE / TCP(flags="SR"), "syn_rst"),
    (BASE / TCP(flags="S", dataofs=2), "tcp_length"),
    (IP(src=SRC, dst=DST, len=10) / TCP(flags="S"), "ip_length"),
    (IP(src="224.0.0.5", dst=DST) / UDP(), "source"),
    (IP(src=DST, dst=DST) / TCP(flags="S"), "land"),
    (IP(src=SRC, dst=DST, frag=8189, proto=1) / (b"x" * 600), "oversized"),
    (IP(src=SRC, dst=DST, flags="MF", proto=6) / (b"x" * 8), "tiny_fragment"),
    (IP(src=SRC, dst=DST, frag=1, proto=6) / (b"x" * 40), "tiny_fragment"),
])
def test_impossible_packets(packet, expected):
    assert defect(packet) == expected
    assert expected in _DEFECTS


@pytest.mark.parametrize("packet", [
    *(BASE / TCP(flags=f) for f in ("S", "SA", "A", "PA", "FA", "FPA", "R", "RA", "SEC", "SAE", "UA")),
    BASE / UDP(sport=0) / b"x",
    BASE / ICMP(),
    IP(src=SRC, dst=DST, len=0) / TCP(flags="PA") / (b"x" * 3000),  # bloque grande de la tarjeta
    IP(src=SRC, dst=DST, flags="MF", proto=6) / bytes(TCP(flags="A") / (b"x" * 800)),
    IP(src=SRC, dst=DST, frag=100, proto=6) / b"resto",
    IP(src="0.0.0.0", dst="255.255.255.255") / UDP(sport=68, dport=67),
    IP(src="127.0.0.1", dst="127.0.0.1") / TCP(flags="S"),
])
def test_normal_packets(packet):
    assert defect(packet) is None


def test_alert_after_several_packets():
    analyzer = TrafficAnalyzer(own_ips={DST})
    sniffer = Sniffer(analyzer=analyzer)
    frame = bytes(ETHER / BASE / TCP(flags="FPU"))
    for _ in range(2):
        sniffer._process_frame(frame)
    assert analyzer.get_recent_alerts() == []
    sniffer._process_frame(frame)
    [alert] = analyzer.get_recent_alerts()
    assert (alert.alert_type, alert.severity, alert.source_ip) == ("malformed_packets", "medium", SRC)
    assert "Xmas" in alert.description and DST in alert.description


def test_repetitions_update_one_alert_and_attacks_are_serious():
    analyzer = TrafficAnalyzer()
    for second in range(0, 200, 10):
        analyzer.observe_malformed(SRC, f"192.168.1.{second % 30}", "null" if second < 100 else "oversized", second)
    [alert] = analyzer.get_recent_alerts()
    assert alert.severity == "high" and alert.metrics["started_at"] == 0
    assert "3 direcciones" in alert.description


def test_isolated_packets_are_ignored():
    analyzer = TrafficAnalyzer()
    for hour in range(10):
        analyzer.observe_malformed(SRC, DST, "fin", hour * 3600.0)
    assert analyzer.get_recent_alerts() == []
