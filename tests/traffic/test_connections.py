"""Conexiones con sus puertos: quién la inicia, sentido único y límite de memoria."""
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import Ether

from lanmon.traffic import sniffer as sniffer_module
from lanmon.traffic.analyzer import TrafficAnalyzer
from lanmon.traffic.sniffer import Sniffer

PC, SERVER = "192.168.1.50", "203.0.113.5"


def feed(sniffer, *packets):
    for packet in packets:
        sniffer._process_frame(bytes(Ether(src="aa:bb:cc:00:00:01", dst="aa:bb:cc:00:00:02") / packet))


def ends(flow):
    return (flow.src_ip, flow.src_port, flow.dst_ip, flow.dst_port)


def test_both_directions_are_one_connection():
    s = Sniffer()
    feed(
        s,
        IP(src=PC, dst=SERVER, len=100) / TCP(sport=50000, dport=443, flags="S"),
        IP(src=SERVER, dst=PC, len=900) / TCP(sport=443, dport=50000, flags="SA"),
    )
    [flow] = s.get_flows(reset=True)
    assert ends(flow) == (PC, 50000, SERVER, 443)
    assert (flow.protocol, flow.bytes_count) == ("HTTPS", 1000)
    assert s.get_flows() == []


def test_origin_is_who_connects_even_if_the_reply_is_seen_first():
    s = Sniffer()
    feed(s, IP(src=SERVER, dst=PC) / TCP(sport=443, dport=50000, flags="A"))
    feed(s, IP(src=PC, dst=SERVER) / TCP(sport=40000, dport=38450, flags="S"))
    feed(s, IP(src=SERVER, dst=PC) / TCP(sport=9999, dport=60000, flags="SA"))
    found = {ends(f) for f in s.get_flows()}
    assert found == {(PC, 50000, SERVER, 443), (PC, 40000, SERVER, 38450), (PC, 60000, SERVER, 9999)}


def test_a_late_syn_corrects_a_wrong_guess():
    s = Sniffer()
    feed(s, IP(src=SERVER, dst=PC, len=60) / TCP(sport=60000, dport=50000, flags="A"))
    feed(s, IP(src=PC, dst=SERVER, len=60) / TCP(sport=50000, dport=60000, flags="S"))
    [flow] = s.get_flows()
    assert ends(flow) == (PC, 50000, SERVER, 60000)
    assert flow.bytes_count == 120


def test_ping_has_no_ports_and_tcp_and_udp_do_not_mix():
    s = Sniffer()
    feed(s, IP(src=PC, dst=SERVER) / ICMP())
    feed(s, IP(src=PC, dst=SERVER) / TCP(sport=50000, dport=53, flags="S"))
    feed(s, IP(src=PC, dst=SERVER) / UDP(sport=50000, dport=53))
    flows = s.get_flows()
    assert len(flows) == 3
    assert (PC, None, SERVER, None) in {ends(f) for f in flows}


def test_a_scan_does_not_fill_the_memory(monkeypatch):
    monkeypatch.setattr(sniffer_module, "MAX_FLOWS", 100)
    s = Sniffer()
    feed(s, *(IP(src=PC, dst=SERVER) / TCP(sport=50000, dport=p, flags="S") for p in range(1, 301)))
    assert len(s.get_flows()) == 100


def test_summary_lists_the_biggest_connections_first():
    s = Sniffer()
    feed(s, IP(src=PC, dst=SERVER, len=60) / TCP(sport=1025, dport=80))
    feed(s, IP(src=PC, dst=SERVER, len=6000) / TCP(sport=1026, dport=443))
    summary = TrafficAnalyzer().summarize_patterns(s.get_stats(), flows=s.get_flows())
    assert [f.dst_port for f in summary.connections] == [443, 80]


def test_private_senders_outside_the_monitored_network_are_remembered():
    s = Sniffer(monitored_subnets=["192.168.1.0/24"])
    feed(
        s,
        IP(src="10.20.1.5", dst=PC) / TCP(sport=443, dport=50000, flags="SA"),
        IP(src="10.255.0.2", dst=PC) / ICMP(type=11),
        IP(src=SERVER, dst=PC) / TCP(sport=443, dport=50000, flags="SA"),
        IP(src=PC, dst="10.66.0.9") / TCP(sport=50000, dport=22, flags="S"),
    )
    assert s.get_remote_ips() == {"10.20.1.5"}
