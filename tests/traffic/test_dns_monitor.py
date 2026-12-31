"""DNS no autorizado: quién responde, quién lo usa y cuándo no hay que avisar."""
import pytest
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether

from lanmon.traffic.analyzer import TrafficAnalyzer
from lanmon.traffic.dns_monitor import _MAX_SEEN, validate_servers
from lanmon.traffic.sniffer import Sniffer

ROUTER, ROGUE, PC, PHONE = "192.168.1.1", "192.168.1.66", "192.168.1.50", "192.168.1.51"
PUBLIC, OTHER_PUBLIC = "203.0.113.53", "198.51.100.53"
MAC_A, MAC_B = "aa:bb:cc:00:00:01", "aa:bb:cc:00:00:66"
T0 = 1000.0


def make(trusted=(ROUTER,), **kwargs):
    analyzer = TrafficAnalyzer(**kwargs)
    analyzer.set_trusted_dns(list(trusted))
    return analyzer


def test_off_by_default_but_lists_what_it_sees():
    analyzer = TrafficAnalyzer()
    assert analyzer.observe_dns_reply(ROGUE, PC, MAC_B, T0) is None
    assert analyzer.dns_servers() == [
        {"ip": ROGUE, "is_local": True, "is_trusted": False, "clients": 1, "last_seen": T0}
    ]


def test_trusted_server_is_silent():
    analyzer = make()
    for i in range(20):
        assert analyzer.observe_dns_reply(ROUTER, PC, MAC_A, T0 + i) is None


def test_local_rogue_server_is_one_high_alert():
    analyzer = make()
    alert = analyzer.observe_dns_reply(ROGUE, PC, MAC_B, T0)
    assert (alert.alert_type, alert.severity, alert.source_ip) == ("rogue_dns", "high", ROGUE)
    assert analyzer.observe_dns_reply(ROGUE, PHONE, MAC_B, T0 + 5) is None
    updated = analyzer.observe_dns_reply(ROGUE, PHONE, MAC_B, T0 + 90)
    assert updated.alert_key == alert.alert_key and "2 equipos" in updated.description
    assert len(analyzer.get_recent_alerts()) == 1


def test_public_server_blames_the_device_and_groups():
    analyzer = make(own_ips={PC})
    alert = analyzer.observe_dns_reply(PUBLIC, PC, MAC_A, T0)
    assert (alert.severity, alert.source_ip, alert.metrics["servers"]) == ("medium", PC, [PUBLIC])
    assert alert.description.startswith("Este equipo")
    analyzer.observe_dns_reply(OTHER_PUBLIC, PC, MAC_A, T0 + 1)
    updated = analyzer.observe_dns_reply(PUBLIC, PC, MAC_A, T0 + 90)
    assert updated.alert_key == alert.alert_key
    assert updated.metrics["servers"] == [OTHER_PUBLIC, PUBLIC]


def test_trusted_server_may_ask_others():
    analyzer = make()
    assert analyzer.observe_dns_reply(PUBLIC, ROUTER, MAC_A, T0) is None
    assert analyzer.observe_dns_reply(ROGUE, ROUTER, MAC_B, T0) is None


def test_trusted_server_from_another_card():
    analyzer = make()
    analyzer.observe_dns_reply(ROUTER, PC, MAC_A, T0)
    alert = analyzer.observe_dns_reply(ROUTER, PC, MAC_B.upper(), T0 + 1)
    assert (alert.severity, alert.metrics["kind"], alert.source_mac) == ("critical", "mac", MAC_B)
    # Dos equipos respondiendo por turnos siguen siendo un solo aviso.
    for i in range(300):
        analyzer.observe_dns_reply(ROUTER, PC, MAC_A if i % 2 else MAC_B, T0 + 2 + i)
    assert len(analyzer.get_recent_alerts()) == 1


def test_authorizing_stops_the_alert():
    analyzer = make()
    assert analyzer.observe_dns_reply(PUBLIC, PC, MAC_A, T0)
    analyzer.set_trusted_dns([ROUTER, PUBLIC])
    assert analyzer.observe_dns_reply(PUBLIC, PC, MAC_A, T0 + 500) is None


def test_invented_addresses_do_not_grow_memory():
    analyzer = make()
    analyzer.observe_dns_reply(ROUTER, PC, MAC_A, T0)
    for i in range(_MAX_SEEN * 3):
        analyzer.observe_dns_reply(f"203.0.{i // 250}.{i % 250 + 1}", PC, MAC_B, T0 + 1 + i / 1000)
    assert len(analyzer._dns._seen) <= _MAX_SEEN
    assert analyzer._dns._seen[ROUTER].mac == MAC_A
    assert len(analyzer.get_recent_alerts()) == 1


@pytest.mark.parametrize("bad", ["8.8.8", "abc", "127.0.0.53", "0.0.0.0", "224.0.0.251", "255.255.255.255", "::1", "ff02::fb", "fe80::1", "2001:db8::1%eth0", 5, None])
def test_invalid_servers(bad):
    with pytest.raises(ValueError):
        validate_servers([bad])


def test_servers_are_normalized():
    assert validate_servers(["2001:DB8:0::53", "2001:db8::53"]) == ["2001:db8::53"]
    assert validate_servers([" 192.0.2.1 ", "192.0.2.1", "192.0.2.2"]) == ["192.0.2.1", "192.0.2.2"]
    with pytest.raises(ValueError):
        validate_servers([f"192.0.2.{i}" for i in range(1, 18)])
    with pytest.raises(ValueError):
        validate_servers("192.0.2.1")


# --- Desde el paquete capturado ----------------------------------------------

def reply(src=ROGUE, sport=53, dport=40000):
    question = DNSQR(qname="ejemplo.com")
    dns = DNS(id=1, qr=1, qd=question, an=DNSRR(rrname="ejemplo.com", rdata="192.0.2.80"))
    return Ether(src=MAC_B, dst=MAC_A) / IP(src=src, dst=PC) / UDP(sport=sport, dport=dport) / dns


QUERY = Ether(src=MAC_B, dst=MAC_A) / IP(src=ROGUE, dst=PC) / UDP(sport=53, dport=53) / DNS(qd=DNSQR(qname="ejemplo.com"))
TCP_BASE = Ether(src=MAC_B, dst=MAC_A) / IP(src=ROGUE, dst=PC)


@pytest.mark.parametrize(
    "packet, expected",
    [
        (reply(), 1),
        (TCP_BASE / TCP(sport=53, dport=40000, flags="PA") / b"datos", 1),
        (TCP_BASE / TCP(sport=53, dport=40000, flags="SA"), 0),  # puerto abierto visto en un escaneo
        (QUERY, 0),
        (reply(sport=5353, dport=5353), 0),  # mDNS
        (TCP_BASE / UDP(sport=53, dport=40000) / b"xx", 0),
        (reply(src=ROUTER), 0),
    ],
)
def test_captured_packets(packet, expected):
    analyzer = make()
    sniffer = Sniffer(analyzer=analyzer)
    raw = bytes(packet)
    sniffer._process_frame(raw)
    found = [a for a in analyzer.get_recent_alerts() if a.alert_type == "rogue_dns"]
    assert len(found) == expected
