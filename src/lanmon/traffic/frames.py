"""Lectura rápida de tramas Ethernet.

Scapy tarda unos 100 µs por paquete, demasiado para una red con actividad. Aquí se leen
solo los campos que usa el monitor. Todos los datos son ajenos: se comprueba cada longitud.
"""
import struct
from socket import inet_ntoa
from typing import NamedTuple, Optional, Union

ETH_ARP = 0x0806
_ETH_IPV4 = 0x0800
_ETH_VLAN = (0x8100, 0x88A8)

PROTO_ICMP, PROTO_TCP, PROTO_UDP = 1, 6, 17


class ArpFrame(NamedTuple):
    is_request: bool
    sender_mac: str
    sender_ip: str
    target_ip: str


class IpFrame(NamedTuple):
    src_ip: str
    dst_ip: str
    dst_mac: str
    length: int
    ttl: int
    proto: int
    src_port: Optional[int]
    dst_port: Optional[int]
    tcp_flags: int
    payload: bytes  # solo en UDP


def parse_frame(frame: bytes) -> Union[ArpFrame, IpFrame, None]:
    """Devuelve None si no es ARP ni IPv4. Lanza ValueError si está incompleta."""
    try:
        (ethertype,) = struct.unpack_from("!H", frame, 12)
        offset = 14
        while ethertype in _ETH_VLAN:
            (ethertype,) = struct.unpack_from("!H", frame, offset + 2)
            offset += 4
        if ethertype == ETH_ARP:
            return _parse_arp(frame, offset)
        if ethertype == _ETH_IPV4:
            return _parse_ipv4(frame, offset)
    except struct.error as exc:
        raise ValueError("trama incompleta") from exc
    return None


def _parse_arp(frame: bytes, offset: int) -> Optional[ArpFrame]:
    hardware, protocol, hw_len, ip_len, op, mac, sender, _, target = struct.unpack_from(
        "!HHBBH6s4s6s4s", frame, offset
    )
    if (hardware, protocol, hw_len, ip_len) != (1, _ETH_IPV4, 6, 4):
        return None
    return ArpFrame(op == 1, mac.hex(":"), inet_ntoa(sender), inet_ntoa(target))


def _parse_ipv4(frame: bytes, offset: int) -> IpFrame:
    first, _, length, _, fragment, ttl, proto, _, src, dst = struct.unpack_from(
        "!BBHHHBBH4s4s", frame, offset
    )
    header = (first & 0x0F) * 4
    if first >> 4 != 4 or header < 20:
        raise ValueError("cabecera IPv4 no válida")
    body = offset + header
    src_port = dst_port = None
    flags, payload = 0, b""
    if fragment & 0x1FFF == 0:  # los demás fragmentos no llevan los puertos
        if proto == PROTO_TCP:
            src_port, dst_port = struct.unpack_from("!HH", frame, body)
            (flags,) = struct.unpack_from("!B", frame, body + 13)
        elif proto == PROTO_UDP:
            src_port, dst_port = struct.unpack_from("!HH", frame, body)
            payload = frame[body + 8:]
    # La tarjeta puede entregar bloques grandes con longitud 0: vale el tamaño real.
    return IpFrame(
        inet_ntoa(src), inet_ntoa(dst), frame[:6].hex(":"), length or len(frame) - offset,
        ttl, proto, src_port, dst_port, flags, payload,
    )


def parse_dns_question(payload: bytes) -> Optional[tuple[str, str]]:
    """Primera pregunta de una consulta DNS: (dominio, tipo). None si no es una consulta."""
    if len(payload) < 12 or payload[2] & 0x80 or payload[4:6] == b"\x00\x00":
        return None
    labels: list[str] = []
    offset = 12
    while offset < len(payload):
        size = payload[offset]
        offset += 1
        if size == 0:
            if offset + 4 > len(payload):
                return None
            return ".".join(labels), str(int.from_bytes(payload[offset:offset + 2], "big"))
        if size > 63 or offset + size > len(payload):
            return None
        labels.append(payload[offset:offset + size].decode("utf-8", errors="ignore"))
        offset += size
    return None
