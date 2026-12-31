"""Lectura y creación de las tramas Ethernet y mensajes DNS que usa el monitor.

Se leen solo los campos necesarios, para seguir el ritmo de una red con actividad. Todos los
datos recibidos son ajenos: se comprueba cada longitud.
"""
import struct
from socket import AF_INET6, inet_aton, inet_ntoa, inet_ntop
from typing import NamedTuple, Optional, Union

ETH_ARP = 0x0806
_ETH_IPV4 = 0x0800
_ETH_IPV6 = 0x86DD
_ETH_VLAN = (0x8100, 0x88A8)

PROTO_ICMP, PROTO_TCP, PROTO_UDP = 1, 6, 17
_ICMPV6, _FRAGMENT, _AUTH = 58, 44, 51
_EXTENSIONS = frozenset({0, 43, _FRAGMENT, _AUTH, 60})  # cabeceras IPv6 que van antes del contenido
_LOOPBACK6 = bytes(15) + b"\x01"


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
    defect: Optional[str] = None  # algo que un equipo normal nunca envía
    is_upkeep: bool = False  # IPv6 busca vecinos y routers con ICMP, como hace ARP en IPv4


def format_endpoint(ip: str, port: Optional[int]) -> str:
    """`192.0.2.1:443` o `[2001:db8::1]:443`; sin puerto, solo la dirección."""
    if not port:
        return ip
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


def parse_frame(frame: bytes) -> Union[ArpFrame, IpFrame, None]:
    """Devuelve None si no es ARP ni IP. Lanza ValueError si está incompleta."""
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
        if ethertype == _ETH_IPV6:
            return _parse_ipv6(frame, offset)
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


def build_arp_request(mac: str, ip: str, target_ip: str) -> bytes:
    """Trama que pregunta a toda la red quién tiene `target_ip`."""
    sender = bytes.fromhex(mac.replace(":", ""))
    return b"".join((
        b"\xff" * 6, sender, struct.pack("!H", ETH_ARP),
        struct.pack("!HHBBH", 1, _ETH_IPV4, 6, 4, 1),
        sender, inet_aton(ip), bytes(6), inet_aton(target_ip),
    ))


def _tcp_defect(flags: int, header: int) -> Optional[str]:
    if header < 20:
        return "tcp_length"
    if flags & 0x03 == 0x03:
        return "syn_fin"
    if flags & 0x06 == 0x06:
        return "syn_rst"
    if flags & 0x16:  # con SYN, RST o ACK es una combinación posible
        return None
    if not flags & 0x3F:
        return "null"
    return "xmas" if flags & 0x29 == 0x29 else "fin" if flags & 0x01 else None


def _ip_defect(src: bytes, dst: bytes, length: int, header: int, fragment: int, proto: int) -> Optional[str]:
    if length and length < header:
        return "ip_length"
    if src[0] >= 224:
        return "source"
    if src == dst and src[0] != 127:
        return "land"
    start = (fragment & 0x1FFF) * 8
    if start + length - header > 65535:
        return "oversized"
    if proto == PROTO_TCP and (start == 8 or start == 0 and fragment & 0x2000 and length - header < 20):
        return "tiny_fragment"  # parte la cabecera TCP para esconderla de un cortafuegos
    return None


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
    defect = _ip_defect(src, dst, length, header, fragment, proto)
    if fragment & 0x1FFF == 0 and defect not in ("tiny_fragment", "ip_length"):  # los demás fragmentos no llevan los puertos
        if proto == PROTO_TCP:
            src_port, dst_port = struct.unpack_from("!HH", frame, body)
            data_offset, flags = struct.unpack_from("!BB", frame, body + 12)
            defect = defect or _tcp_defect(flags, (data_offset >> 4) * 4)
        elif proto == PROTO_UDP:
            src_port, dst_port = struct.unpack_from("!HH", frame, body)
            payload = frame[body + 8:]
    # La tarjeta puede entregar bloques grandes con longitud 0: vale el tamaño real.
    return IpFrame(
        inet_ntoa(src), inet_ntoa(dst), frame[:6].hex(":"), length or len(frame) - offset,
        ttl, proto, src_port, dst_port, flags, payload, defect,
    )


def _parse_ipv6(frame: bytes, offset: int) -> IpFrame:
    first, size, proto, hops, src, dst = struct.unpack_from("!IHBB16s16s", frame, offset)
    if first >> 28 != 6:
        raise ValueError("cabecera IPv6 no válida")
    body = offset + 40
    is_later_fragment = False
    for _ in range(8):  # una cadena de cabeceras sin fin no puede entretenernos
        if proto not in _EXTENSIONS or is_later_fragment:
            break
        kind = proto
        proto, length = struct.unpack_from("!BB", frame, body)
        if kind == _FRAGMENT:
            (position,) = struct.unpack_from("!H", frame, body + 2)
            is_later_fragment = position >> 3 != 0
            body += 8
        else:
            body += (length + 2) * 4 if kind == _AUTH else (length + 1) * 8
    src_port = dst_port = None
    flags, payload, is_upkeep = 0, b"", False
    defect = "source" if src[0] == 0xFF else "land" if src == dst and src != _LOOPBACK6 else None
    if not is_later_fragment:
        if proto == PROTO_TCP:
            src_port, dst_port = struct.unpack_from("!HH", frame, body)
            data_offset, flags = struct.unpack_from("!BB", frame, body + 12)
            defect = defect or _tcp_defect(flags, (data_offset >> 4) * 4)
        elif proto == PROTO_UDP:
            src_port, dst_port = struct.unpack_from("!HH", frame, body)
            payload = frame[body + 8:]
        elif proto == _ICMPV6:
            is_upkeep = frame[body:body + 1] >= b"\x82"  # 130 o más: vecinos, routers y grupos
    return IpFrame(
        inet_ntop(AF_INET6, src), inet_ntop(AF_INET6, dst), frame[:6].hex(":"),
        size + 40 if size else len(frame) - offset, hops, PROTO_ICMP if proto == _ICMPV6 else proto,
        src_port, dst_port, flags, payload, defect, is_upkeep,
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


def _skip_dns_name(payload: bytes, offset: int) -> int:
    while True:
        size = payload[offset]
        if size >= 0xC0:  # puntero a un nombre anterior: siempre es lo último
            return offset + 2
        offset += 1 + size
        if size == 0:
            return offset


def parse_dns_answer(payload: bytes) -> Optional[tuple[str, list[str]]]:
    """Respuesta DNS: (dominio preguntado, direcciones que le corresponden)."""
    if len(payload) < 12 or not payload[2] & 0x80 or payload[4:6] != b"\x00\x01":
        return None
    question = parse_dns_question(payload[:2] + b"\x00" + payload[3:])  # como si fuera la consulta
    if question is None:
        return None
    ips: list[str] = []
    try:
        offset = _skip_dns_name(payload, 12) + 4
        for _ in range(min(int.from_bytes(payload[6:8], "big"), 32)):
            offset = _skip_dns_name(payload, offset)
            kind, _, _, size = struct.unpack_from("!HHIH", payload, offset)
            offset += 10
            data = payload[offset:offset + size]
            if kind == 1 and len(data) == 4:
                ips.append(inet_ntoa(data))
            elif kind == 28 and len(data) == 16:
                ips.append(inet_ntop(AF_INET6, data))
            offset += size
    except (IndexError, struct.error):
        pass  # incompleta: vale lo leído hasta aquí
    return question[0], ips


def read_dns_name(payload: bytes, offset: int) -> bytes:
    """Nombre que empieza en `offset`, siguiendo los punteros. ValueError si no es válido."""
    labels: list[bytes] = []
    for _ in range(128):  # un puntero que se apunta a sí mismo no puede colgarnos
        if offset >= len(payload):
            break
        size = payload[offset]
        if size == 0:
            return b".".join(labels)
        if size >= 0xC0:
            offset = int.from_bytes(payload[offset:offset + 2], "big") & 0x3FFF
            continue
        label = payload[offset + 1:offset + 1 + size]
        if size > 63 or len(label) < size:
            break
        labels.append(label)
        offset += 1 + size
    raise ValueError("nombre DNS no válido")


def build_ptr_query(query_id: int, name: str) -> bytes:
    """Consulta DNS de tipo PTR: qué nombre tiene una dirección."""
    encoded = b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.split("."))
    return struct.pack("!6H", query_id, 0, 1, 0, 0, 0) + encoded + b"\x00" + struct.pack("!HH", 12, 1)


def parse_ptr_answers(payload: bytes) -> list[tuple[bytes, bytes]]:
    """Pares (dirección inversa, nombre) de una respuesta. ValueError si está dañada."""
    if len(payload) < 12 or not payload[2] & 0x80:
        return []
    questions, answers = struct.unpack_from("!HH", payload, 4)
    found: list[tuple[bytes, bytes]] = []
    try:
        offset = 12
        for _ in range(min(questions, 32)):
            offset = _skip_dns_name(payload, offset) + 4
        for _ in range(min(answers, 32)):
            name_at, offset = offset, _skip_dns_name(payload, offset)
            kind, _, _, size = struct.unpack_from("!HHIH", payload, offset)
            offset += 10
            if kind == 12:
                found.append((read_dns_name(payload, name_at), read_dns_name(payload, offset)))
            offset += size
    except (IndexError, struct.error) as exc:
        raise ValueError("respuesta DNS incompleta") from exc
    return found
