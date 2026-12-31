"""Detección de escaneos: qué debe alertar, qué no, y una sola alerta por escaneo."""
import pytest
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Dot1Q, Ether

from lanmon.frames import parse_frame
from lanmon.core.event_bus import EventBus
from lanmon.own_probes import OwnProbes
from lanmon.security.audit_log import AuditLogger
from lanmon.traffic.analyzer import TrafficAnalyzer
from lanmon.traffic.sniffer import Sniffer

PC = "192.168.1.50"
TARGET = "192.168.1.10"
PC_MAC = "aa:bb:cc:00:00:50"


def scans(analyzer):
    return [a for a in analyzer.get_recent_alerts() if a.alert_type == "port_scan"]


def scan_ports(analyzer, count, src=PC, start=1000.0, step=0.1, first=1):
    for i in range(count):
        analyzer.observe_packet(src, TARGET, first + i, "TCP-Other", timestamp=start + i * step)


# --- Lo que no es un escaneo -------------------------------------------------

def test_browsing_many_sites_is_not_a_scan():
    analyzer = TrafficAnalyzer(own_ips={PC})
    for i in range(60):
        for port in (443, 80):
            analyzer.observe_packet(PC, f"203.0.113.{i + 1}", port, "HTTPS", timestamp=1000 + i * 0.3)
    assert scans(analyzer) == []


def test_repeating_the_same_port_is_not_a_scan():
    analyzer = TrafficAnalyzer()
    for i in range(200):
        analyzer.observe_packet(PC, TARGET, 445, "SMB", timestamp=1000 + i * 0.1)
    assert scans(analyzer) == []


def test_router_asking_for_a_few_addresses_is_not_a_scan():
    analyzer = TrafficAnalyzer()
    for i in range(20):
        analyzer.observe_arp_request("192.168.1.1", PC_MAC, f"192.168.1.{i + 10}", timestamp=1000 + i)
    assert scans(analyzer) == []


# --- Lo que sí lo es ---------------------------------------------------------

def test_scan_from_own_machine_alerts():
    analyzer = TrafficAnalyzer(own_ips={PC})
    scan_ports(analyzer, 100)
    assert len(scans(analyzer)) == 1
    assert scans(analyzer)[0].metrics["is_own"] is True


def test_sweep_of_local_hosts_alerts():
    analyzer = TrafficAnalyzer()
    for i in range(20):
        analyzer.observe_packet(PC, f"192.168.1.{i + 100}", 22, "SSH", timestamp=1000 + i * 0.1)
    assert len(scans(analyzer)) == 1


def test_sweep_of_internet_hosts_on_a_sensitive_port_alerts():
    analyzer = TrafficAnalyzer()
    for i in range(20):
        analyzer.observe_packet(PC, f"203.0.113.{i + 1}", 23, "Telnet", timestamp=1000 + i * 0.1)
    assert len(scans(analyzer)) == 1


def test_arp_sweep_alerts_through_the_sniffer():
    analyzer = TrafficAnalyzer()
    sniffer = Sniffer(analyzer=analyzer)
    for i in range(1, 255):
        sniffer._process_frame(bytes(
            Ether(src=PC_MAC, dst="ff:ff:ff:ff:ff:ff") / ARP(hwsrc=PC_MAC, psrc=PC, pdst=f"192.168.1.{i}")
        ))
    analyzer.drain_pending_alerts()
    [alert] = scans(analyzer)
    assert alert.source_ip == PC
    assert alert.source_mac == PC_MAC
    assert alert.metrics["distinct_hosts"] >= 250


@pytest.mark.parametrize("flags", ["S", "F", "", "FPU"])
def test_tcp_scan_types_alert(flags):
    analyzer = TrafficAnalyzer()
    sniffer = Sniffer(analyzer=analyzer)
    for port in range(1, 60):
        sniffer._process_frame(bytes(
            Ether(src=PC_MAC, dst=PC_MAC) / IP(src=PC, dst=TARGET) / TCP(sport=40000, dport=port, flags=flags)
        ))
    assert len(scans(analyzer)) == 1


# --- Sondas de la propia app -------------------------------------------------

def test_own_app_probes_do_not_alert_but_other_scans_do():
    probes = OwnProbes()
    analyzer = TrafficAnalyzer(own_ips={PC}, own_probes=probes)
    for port in range(1, 60):
        probes.note(TARGET, port)
    scan_ports(analyzer, 59)
    assert scans(analyzer) == []
    scan_ports(analyzer, 59, first=1000)
    assert len(scans(analyzer)) == 1


def test_another_machine_is_not_hidden_by_own_probes():
    probes = OwnProbes()
    analyzer = TrafficAnalyzer(own_ips={"192.168.1.2"}, own_probes=probes)
    for port in range(1, 60):
        probes.note(TARGET, port)
    scan_ports(analyzer, 59)
    assert len(scans(analyzer)) == 1


def test_own_arp_sweep_is_ignored_once_per_request():
    probes = OwnProbes()
    analyzer = TrafficAnalyzer(own_ips={PC}, own_probes=probes)
    targets = [f"192.168.1.{i}" for i in range(1, 255)]
    for ip in targets:
        probes.note_arp(ip)
    for ip in targets:
        analyzer.observe_arp_request(PC, PC_MAC, ip, timestamp=1000)
    assert scans(analyzer) == []
    for ip in targets:  # mismo rastreo, pero ya no lo pidió la app
        analyzer.observe_arp_request(PC, PC_MAC, ip, timestamp=1001)
    assert len(scans(analyzer)) == 1


def test_own_probes_expire():
    clock = [0.0]
    probes = OwnProbes(ttl=30, clock=lambda: clock[0])
    probes.note(TARGET, 80)
    probes.note_arp(TARGET)
    clock[0] = 31
    assert not probes.is_own(TARGET, 80)
    assert not probes.take_arp(TARGET)


# --- Una alerta por escaneo --------------------------------------------------

def test_long_scan_is_one_alert_with_final_counts():
    bus = EventBus()
    published = []
    bus.subscribe("anomaly.detected", published.append)
    analyzer = TrafficAnalyzer(event_bus=bus)
    scan_ports(analyzer, 3000, step=0.2)
    pending = [a for a in analyzer.drain_pending_alerts() if a.alert_type == "port_scan"]
    assert len(scans(analyzer)) == len(pending) == len(published) == 1
    assert pending[0].metrics["distinct_ports"] == 3000
    assert pending[0].metrics["duration_s"] == pytest.approx(600, abs=1)
    assert pending[0].metrics["started_at"] == 1000


def test_scan_continuing_after_a_save_updates_the_same_alert():
    analyzer = TrafficAnalyzer()
    scan_ports(analyzer, 50)
    [first] = analyzer.drain_pending_alerts()
    assert analyzer.drain_pending_alerts() == []
    scan_ports(analyzer, 50, first=100, start=1010)
    [second] = analyzer.drain_pending_alerts()
    assert second.alert_key == first.alert_key
    assert second.metrics["distinct_ports"] == 100


def test_a_later_scan_is_a_new_alert():
    analyzer = TrafficAnalyzer()
    scan_ports(analyzer, 50)
    scan_ports(analyzer, 50, start=5000)
    assert len(scans(analyzer)) == 2


def test_repeated_beaconing_is_one_alert():
    analyzer = TrafficAnalyzer()
    for i in range(200):
        analyzer.observe_packet(PC, "203.0.113.5", 443, "HTTPS", timestamp=1000 + i * 30)
    assert len(analyzer.get_recent_alerts()) == 1


# --- Falsa suplantación, memoria y registro ----------------------------------

def test_devices_joining_do_not_look_like_spoofing():
    analyzer = TrafficAnalyzer()
    analyzer.observe_arp("0.0.0.0", "aa:bb:cc:00:00:01", timestamp=1)
    assert analyzer.observe_arp("0.0.0.0", "aa:bb:cc:00:00:02", timestamp=2) is None


def test_memory_is_released_after_scans():
    analyzer = TrafficAnalyzer()
    scan_ports(analyzer, 30_000, step=0.001)
    assert len(analyzer._flow_timestamps) <= 20_000
    analyzer.observe_packet(PC, TARGET, 443, timestamp=100_000)
    assert len(analyzer._flow_timestamps) == 1


def test_ipv6_traffic_does_not_write_the_audit_log(tmp_path):
    path = tmp_path / "audit.log"
    sniffer = Sniffer(audit_logger=AuditLogger(str(path)))
    frame = bytes(Ether(src=PC_MAC, dst=PC_MAC) / IPv6(src="2001:db8::1", dst="2001:db8::2") / UDP())
    for _ in range(100):
        sniffer._process_frame(frame)
    assert not path.exists()


def test_malformed_frames_are_logged_without_flooding(tmp_path):
    path = tmp_path / "audit.log"
    sniffer = Sniffer(audit_logger=AuditLogger(str(path)))
    for _ in range(100):
        sniffer._process_frame(b"\x00" * 12 + b"\x08\x00" + b"\x45")
    assert len(path.read_text().splitlines()) == 1


# --- El lector coincide con Scapy ---------------------------------------------

@pytest.mark.parametrize("layers", [
    IP(src=PC, dst=TARGET, ttl=57) / TCP(sport=50000, dport=443, flags="S"),
    IP(src=TARGET, dst=PC) / TCP(sport=443, dport=50000, flags="SA") / b"hola",
    IP(src=PC, dst=TARGET) / UDP(sport=50000, dport=123) / b"x",
    IP(src=PC, dst="224.0.0.251") / UDP(sport=5353, dport=5353) / b"x",
    IP(src=PC, dst=TARGET, proto=47) / b"gre",
    IP(src=PC, dst=TARGET, frag=100, proto=6) / b"fragmento de datos",
    IP(src=PC, dst=TARGET, options=b"\x01\x01\x01\x01") / TCP(sport=1, dport=22),
])
@pytest.mark.parametrize("tagged", [False, True])
def test_reader_matches_scapy(layers, tagged):
    base = Ether(src=PC_MAC, dst=PC_MAC)
    frame = bytes((base / Dot1Q(vlan=10) if tagged else base) / layers)
    expected = Ether(frame)
    ip, ports = expected[IP], expected.getlayer(TCP) or expected.getlayer(UDP)
    parsed = parse_frame(frame)
    assert (parsed.src_ip, parsed.dst_ip, parsed.ttl, parsed.proto) == (ip.src, ip.dst, ip.ttl, ip.proto)
    assert (parsed.length, parsed.dst_mac) == (ip.len, PC_MAC)
    assert (parsed.src_port, parsed.dst_port) == ((ports.sport, ports.dport) if ports else (None, None))
    assert parsed.tcp_flags == (int(ports.flags) if TCP in expected else 0)


def test_last_probes_after_a_save_are_counted():
    analyzer = TrafficAnalyzer()
    scan_ports(analyzer, 990)
    analyzer.drain_pending_alerts()
    scan_ports(analyzer, 10, first=991, start=1099)
    [alert] = analyzer.drain_pending_alerts()
    assert alert.metrics["distinct_ports"] == 1000
