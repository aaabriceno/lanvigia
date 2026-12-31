"""Qué dirección IP corresponde a cada sitio, según la respuesta del DNS."""
import pytest
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether

from lanmon.storage.db import Database
from lanmon.traffic.frames import parse_dns_answer
from lanmon.traffic.sniffer import Sniffer

BASE = Ether(src="aa:bb:cc:00:00:01", dst="aa:bb:cc:00:00:02") / IP(src="192.168.1.1", dst="192.168.1.20")
ANSWER = DNS(
    id=1,
    qr=1,
    qd=DNSQR(qname="WWW.example.com"),
    an=[
        DNSRR(rrname="www.example.com", type="CNAME", rdata="cdn.example.net"),
        DNSRR(rrname="cdn.example.net", type="A", rdata="192.0.2.80"),
        DNSRR(rrname="cdn.example.net", type="A", rdata="192.0.2.81"),
        DNSRR(rrname="cdn.example.net", type="AAAA", rdata="2001:db8::80"),
    ],
)


def test_addresses_belong_to_the_name_that_was_asked():
    assert parse_dns_answer(bytes(ANSWER)) == ("WWW.example.com", ["192.0.2.80", "192.0.2.81", "2001:db8::80"])


def test_compressed_names():
    raw = (
        b"\x00\x01\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"
        b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xc0\x00\x02\x50"
    )
    assert parse_dns_answer(raw) == ("example.com", ["192.0.2.80"])


def test_damaged_answers_never_fail():
    raw = bytes(ANSWER)
    for size in range(len(raw)):
        parse_dns_answer(raw[:size])
    for i in range(len(raw)):
        parse_dns_answer(raw[:i] + b"\xff" + raw[i + 1:])
    assert parse_dns_answer(bytes(DNS(qd=DNSQR(qname="example.com")))) is None


@pytest.mark.parametrize("fast", [True, False])
def test_sniffer_and_database(fast):
    sniffer = Sniffer()
    raw = bytes(BASE / UDP(sport=53, dport=40000) / ANSWER)
    sniffer._process_frame(raw) if fast else sniffer._process_packet(Ether(raw))
    answers = sniffer.get_dns_answers(reset=True)
    assert len(answers) == 3 and sniffer.get_dns_answers() == []

    db = Database(":memory:", key="clave")
    query = {"src_ip": "192.168.1.20", "query_type": "1", "timestamp": 1.0}
    db.log_dns_queries([{**query, "domain": "www.Example.com"}, {**query, "domain": "otro.example"}])
    db.save_dns_answers(answers)
    db.save_dns_answers(answers)
    found = {d["domain"]: d["ips"] for d in db.get_top_domains()}
    assert found == {"www.Example.com": ["192.0.2.80", "192.0.2.81", "2001:db8::80"], "otro.example": []}
    db.purge_history()
    assert db._conn.execute("SELECT COUNT(*) FROM dns_answers").fetchone()[0] == 0
    db.close()
