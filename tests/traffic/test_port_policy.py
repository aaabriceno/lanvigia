"""Tabla de puertos permitidos: qué avisa, qué no, y una sola alerta por equipo y puerto."""
import pytest
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether

from lanmon.own_probes import OwnProbes
from lanmon.traffic.analyzer import TrafficAnalyzer
from lanmon.traffic.port_policy import DEFAULT_RULES, DIRECTIONS, PortPolicy, parse_ranges, validate_rules
from lanmon.traffic.sniffer import Sniffer

PC = "192.168.1.50"
NAS = "192.168.1.10"
WEB = "203.0.113.5"
TCP_, UDP_ = 6, 17
T0 = 1000.0


def make(watch=DIRECTIONS, rules=DEFAULT_RULES, **kwargs):
    analyzer = TrafficAnalyzer(**kwargs)
    analyzer.set_port_policy(rules, list(watch))
    return analyzer


def connect(analyzer, src, dst, port, proto=TCP_, at=T0, sport=50000, **kwargs):
    analyzer.observe_connection(src, sport, dst, port, proto, timestamp=at, **kwargs)


def alerts(analyzer, at=T0 + 10):
    return [a for a in analyzer.evaluate_interval({}, timestamp=at) if a.alert_type == "port_policy"]


# --- Reglas ------------------------------------------------------------------

def test_ranges_are_normalized():
    assert parse_ranges("443, 80 8000-8010,8011") == [(80, 80), (443, 443), (8000, 8011)]
    rules = validate_rules([{"direction": "out", "ports": "443,80", "protocol": "tcp", "note": " web "}] * 2)
    assert rules == [{"direction": "out", "ports": "80, 443", "protocol": "tcp", "note": "web"}]
    assert validate_rules(DEFAULT_RULES) == DEFAULT_RULES


@pytest.mark.parametrize("ports", ["", "abc", "0", "70000", "90-80", "80-", "-5", 80, None, "٨٠"])
def test_invalid_ports_are_rejected(ports):
    with pytest.raises(ValueError):
        validate_rules([{"direction": "out", "ports": ports, "protocol": "tcp"}])


def test_policy_separates_direction_and_protocol():
    policy = PortPolicy([{"direction": "out", "ports": "443", "protocol": "tcp"}], ["out"])
    assert policy.allows("out", TCP_, 443)
    assert not policy.allows("out", UDP_, 443)
    assert policy.allows("in", TCP_, 22)  # ese sentido no se vigila


# --- Qué avisa ---------------------------------------------------------------

@pytest.mark.parametrize(
    "src,dst,port,direction,severity",
    [
        (PC, WEB, 4444, "out", "medium"),
        (WEB, NAS, 22, "in", "high"),
        (PC, NAS, 5432, "internal", "medium"),
    ],
)
def test_each_direction_alerts(src, dst, port, direction, severity):
    analyzer = make()
    connect(analyzer, src, dst, port)
    (alert,) = alerts(analyzer)
    assert alert.metrics["direction"] == direction
    assert (alert.metrics["port"], alert.metrics["protocol"]) == (port, "tcp")
    assert alert.severity == severity
    assert alert.source_ip == (NAS if direction == "in" else src)
    assert f"{port}/TCP" in alert.description


def test_allowed_ports_are_silent():
    analyzer = make()
    connect(analyzer, PC, WEB, 443)
    connect(analyzer, PC, WEB, 443, UDP_)
    connect(analyzer, PC, NAS, 445)
    assert alerts(analyzer) == []


def test_off_by_default():
    analyzer = TrafficAnalyzer()
    assert analyzer.watches_ports is False
    assert make(watch=[]).watches_ports is False


def test_repeats_update_one_alert():
    analyzer = make()
    keys = set()
    for i in range(6):
        connect(analyzer, PC, WEB, 4444, at=T0 + i * 300)
        keys.update(a.alert_key for a in alerts(analyzer, T0 + i * 300 + 10))
    assert len(keys) == 1
    (alert,) = analyzer.get_recent_alerts()
    assert alert.metrics["attempts"] == 6
    assert alert.metrics["started_at"] == T0


def test_no_new_alert_without_new_activity():
    analyzer = make()
    connect(analyzer, PC, WEB, 4444)
    assert len(alerts(analyzer)) == 1
    assert alerts(analyzer, T0 + 200) == []


def test_many_ports_become_one_alert():
    analyzer = make()
    for port in range(4000, 4012):
        connect(analyzer, PC, WEB, port)
    (alert,) = alerts(analyzer)
    assert alert.metrics["port_count"] == 12
    assert "port" not in alert.metrics
    assert "y 2 más" in alert.description


def test_scan_does_not_repeat_as_port_alert_but_the_rest_does():
    analyzer = make()
    for port in range(1, 101):
        analyzer.observe_packet(PC, NAS, port, "TCP-Other", timestamp=T0 + port * 0.01)
        connect(analyzer, PC, NAS, port, at=T0 + port * 0.01)
    connect(analyzer, PC, WEB, 4444)
    (alert,) = alerts(analyzer)
    assert alert.metrics["peers"] == [WEB]


def test_allowing_a_port_stops_the_alert():
    analyzer = make()
    connect(analyzer, PC, WEB, 4444)
    analyzer.set_port_policy(
        [*DEFAULT_RULES, {"direction": "out", "ports": "4444", "protocol": "tcp"}], list(DIRECTIONS)
    )
    connect(analyzer, PC, WEB, 4444)
    assert alerts(analyzer) == []


def test_own_probes_are_ignored():
    probes = OwnProbes()
    probes.note(NAS, 3389)
    analyzer = make(own_ips={PC}, own_probes=probes)
    connect(analyzer, PC, NAS, 3389)
    connect(analyzer, PC, NAS, 5432)
    (alert,) = alerts(analyzer)
    assert alert.metrics["port"] == 5432


# --- UDP: quién empezó -------------------------------------------------------

def test_udp_reply_is_not_a_connection():
    analyzer = make()
    connect(analyzer, PC, WEB, 443, UDP_, at=T0)
    analyzer.observe_connection(WEB, 443, PC, 50000, UDP_, timestamp=T0 + 60)
    assert alerts(analyzer, T0 + 100) == []


def test_udp_unknown_connection_at_start_is_skipped_then_alerts():
    analyzer = make()
    connect(analyzer, WEB, PC, 40000, UDP_, at=T0)
    assert alerts(analyzer) == []
    connect(analyzer, PC, WEB, 40001, UDP_, at=T0 + 60)
    (alert,) = alerts(analyzer, T0 + 70)
    assert (alert.metrics["direction"], alert.metrics["protocol"]) == ("out", "udp")


def test_discovery_replies_from_any_port_are_ignored():
    analyzer = make()
    connect(analyzer, PC, "239.255.255.250", 1900, UDP_, at=T0, is_broadcast=True)
    connect(analyzer, PC, NAS, 1900, UDP_, at=T0 + 50, sport=50001)
    for port in (50000, 50001):
        connect(analyzer, NAS, PC, port, UDP_, at=T0 + 60, sport=39000)
    assert alerts(analyzer, T0 + 80) == []


def test_udp_memory_is_bounded():
    analyzer = make()
    for i in range(45_000):
        connect(analyzer, PC, f"203.0.{i % 250}.{i // 250}", 443, UDP_, sport=1024 + i % 60000)
    assert len(analyzer._ports._udp) <= 20_001


# --- Desde el capturador -----------------------------------------------------

def test_sniffer_feeds_only_connection_starts(monkeypatch):
    analyzer = make()
    now = [T0]
    monkeypatch.setattr("lanmon.traffic.sniffer.time.time", lambda: now[0])
    sniffer = Sniffer(analyzer=analyzer)
    ether = Ether(src="aa:bb:cc:00:00:50", dst="aa:bb:cc:00:00:01")
    # Una conexión ya abierta y su respuesta no dicen quién empezó.
    sniffer._process_frame(bytes(ether / IP(src=PC, dst=WEB) / TCP(sport=50000, dport=4444, flags="A")))
    sniffer._process_frame(bytes(ether / IP(src=WEB, dst=PC) / TCP(sport=4444, dport=50000, flags="SA")))
    assert alerts(analyzer) == []
    sniffer._process_frame(bytes(ether / IP(src=PC, dst=WEB) / TCP(sport=50000, dport=4444, flags="S")))
    sniffer._process_frame(bytes(ether / IP(src=PC, dst=WEB) / UDP(sport=50000, dport=443)))
    (alert,) = alerts(analyzer)
    assert alert.metrics["ports"] == ["4444/TCP"]
