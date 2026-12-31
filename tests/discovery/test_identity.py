import os
import socket
import struct
import threading
import time

import pytest
from scapy.layers.dns import DNS, DNSQR, DNSRR

from lanmon.frames import build_ptr_query
from lanmon.discovery import identity
from lanmon.discovery.identity import (
    DeviceIdentity,
    identify_device,
    parse_mdns_ptr,
    parse_netbios_status,
    parse_ssdp_description,
    parse_ssdp_location,
)

IP = "192.168.1.20"
REVERSE = "20.1.168.192.in-addr.arpa."


def _mdns(name: str, rrname: str = REVERSE) -> bytes:
    return bytes(
        DNS(id=1, qr=1, aa=1, qd=DNSQR(qname=rrname, qtype="PTR"), an=DNSRR(rrname=rrname, type="PTR", rdata=name))
    )


def _netbios(entries: list[tuple[bytes, int, int]]) -> bytes:
    names = b"".join(n.ljust(15) + bytes([suffix]) + struct.pack("!H", flags) for n, suffix, flags in entries)
    body = bytes([len(entries)]) + names + b"\x00" * 46
    header = struct.pack("!6H", 1, 0x8400, 0, 1, 0, 0)
    return header + b"\x20" + b"CK" + b"A" * 30 + b"\x00" + struct.pack("!HHIH", 0x21, 1, 0, len(body)) + body


XML = b"""<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0"><device>
<friendlyName>TV Sala</friendlyName><manufacturer>LG Electronics</manufacturer><modelName>OLED55</modelName>
</device></root>"""


def _ssdp(location: str) -> bytes:
    return f"HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\nLocation: {location}\r\n\r\n".encode()


def test_valid_replies():
    assert parse_mdns_ptr(_mdns("MacBook-Ana.local.")) == "MacBook-Ana"
    # El grupo de trabajo (bit 0x8000) no es el nombre del equipo.
    assert parse_netbios_status(_netbios([(b"CASA", 0, 0x8400), (b"PC-SALA", 0, 0x0400)])) == "PC-SALA"
    assert parse_ssdp_location(_ssdp(f"http://{IP}:1400/xml"), IP) == f"http://{IP}:1400/xml"
    assert parse_ssdp_description(XML) == DeviceIdentity("TV Sala", "ssdp", "OLED55", "LG Electronics")


@pytest.mark.parametrize("parser", [parse_mdns_ptr, parse_netbios_status, lambda d: parse_ssdp_location(d, IP)])
def test_malformed_replies_are_discarded(parser):
    samples = [b"", b"\x00", b"\xff" * 57, _mdns("x.local.")[:20], _netbios([(b"PC", 0, 0)])[:60]]
    samples += [os.urandom(n) for n in range(1, 200)]
    for data in samples:
        assert parser(data) is None


def test_netbios_count_larger_than_packet():
    data = bytearray(_netbios([(b"CASA", 0, 0x8400)]))
    data[56] = 255
    assert parse_netbios_status(bytes(data)) is None


def test_mdns_answer_for_another_record_is_ignored():
    assert parse_mdns_ptr(_mdns("servicio.local.", rrname="_http._tcp.local.")) is None


@pytest.mark.parametrize(
    "location",
    [
        "http://192.168.1.99/x.xml",
        "http://evil.example/x.xml",
        "http://127.0.0.1/x",
        f"https://{IP}/x",
        f"file://{IP}/etc/passwd",
        f"http://{IP}@evil.example/x",
        f"http://{IP}:99999/x",
        "",
    ],
)
def test_ssdp_location_must_be_http_on_the_same_device(location):
    assert parse_ssdp_location(_ssdp(location), IP) is None


@pytest.mark.parametrize(
    "xml",
    [
        b"",
        b"<root",
        b'<!DOCTYPE r [<!ENTITY a "b">]><root><friendlyName>&a;</friendlyName></root>',
        '<?xml version="1.0" encoding="utf-16"?><!DOCTYPE r><root><friendlyName>x</friendlyName></root>'.encode("utf-16"),
    ],
)
def test_unsafe_or_broken_xml_gives_empty_identity(xml):
    assert parse_ssdp_description(xml) == DeviceIdentity()


def test_text_is_cleaned_and_limited():
    xml = b"<root><friendlyName> TV\n\tSala " + b"x" * 500 + b"</friendlyName></root>"
    name = parse_ssdp_description(xml).name
    assert name.startswith("TV Sala x") and len(name) == 120
    # Marcas de dirección Unicode: permiten disfrazar un nombre.
    assert parse_ssdp_description("<r><friendlyName>a\u202eb</friendlyName></r>".encode()).name == "ab"


def test_one_protocol_failing_keeps_the_others(monkeypatch):
    def broken(ip, timeout):
        raise OSError("sin red")

    monkeypatch.setattr(identity, "_query_mdns", broken)
    monkeypatch.setattr(identity, "_query_netbios", lambda ip, t: "PC-SALA")
    monkeypatch.setattr(identity, "_query_ssdp", lambda ip, t: DeviceIdentity("TV Sala", "ssdp", "OLED55", "LG"))
    assert identify_device(IP) == DeviceIdentity("PC-SALA", "netbios", "OLED55", "LG")
    monkeypatch.setattr(identity, "_query_netbios", broken)
    monkeypatch.setattr(identity, "_query_ssdp", broken)
    assert identify_device(IP) == DeviceIdentity()


def _http_server(handler):
    """Servidor local de un solo uso que responde con `handler(conn)`."""
    server = socket.create_server(("127.0.0.1", 0))

    def run():
        conn, _ = server.accept()
        with conn:
            conn.recv(4096)
            try:
                handler(conn)
            except OSError:
                pass
        server.close()

    threading.Thread(target=run, daemon=True).start()
    return f"http://127.0.0.1:{server.getsockname()[1]}/desc.xml"


def test_description_is_downloaded_plain_and_chunked():
    plain = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc"
    chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"
    for reply in (plain, chunked):
        assert identity._fetch_description(_http_server(lambda c, r=reply: c.sendall(r)), 0.5) == b"abc"
    redirect = b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1/x\r\n\r\n"
    assert identity._fetch_description(_http_server(lambda c: c.sendall(redirect)), 0.5) == b""


def test_slow_device_cannot_hold_the_identification(monkeypatch):
    monkeypatch.setattr(identity, "_DESCRIPTION_DEADLINE", 0.4)

    def drip(conn):
        for _ in range(60):  # 3 s enviando cabeceras de a un byte
            conn.sendall(b"H")
            time.sleep(0.05)

    start = time.monotonic()
    assert identity._fetch_description(_http_server(drip), 0.5) == b""
    assert time.monotonic() - start < 1.5


def test_mdns_query_matches_scapy():
    expected = bytes(DNS(id=0x4C4D, rd=0, qd=DNSQR(qname=REVERSE, qtype="PTR")))
    assert build_ptr_query(0x4C4D, REVERSE.rstrip(".")) == expected


def test_mdns_reply_with_pointer_loop_is_discarded():
    header = struct.pack("!6H", 1, 0x8400, 0, 1, 0, 0)
    record = b"\xc0\x0c" + struct.pack("!HHIH", 12, 1, 0, 2) + b"\xc0\x0c"
    assert parse_mdns_ptr(header + record) is None
