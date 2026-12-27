"""Identifica equipos preguntándoles su nombre y modelo por mDNS, NetBIOS y SSDP.

Todo lo que responde la red es dato no confiable: cada parser descarta lo que no entiende
y nunca se contacta un equipo distinto del consultado.
"""

import http.client
import io
import re
import socket
import struct
import time
import unicodedata
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any, Callable, Optional
from urllib.parse import urlsplit

from scapy.layers.dns import DNS, DNSQR

from lanmon.own_probes import PROBES

_MAX_TEXT = 120
_MAX_DESCRIPTION_BYTES = 64 * 1024
_DESCRIPTION_DEADLINE = 3.0

# Consulta NBSTAT con el nombre comodín "*", codificado como exige NetBIOS (RFC 1002).
_NBSTAT_QUERY = (
    struct.pack("!6H", 0x4C4D, 0, 1, 0, 0, 0) + b"\x20" + b"CK" + b"A" * 30 + b"\x00" + struct.pack("!HH", 0x21, 1)
)
# Cabecera (12) + nombre (34) + tipo, clase, TTL y longitud (10).
_NBSTAT_COUNT_OFFSET = 56


@dataclass(frozen=True)
class DeviceIdentity:
    """Datos que un equipo anuncia sobre sí mismo."""

    name: Optional[str] = None
    source: Optional[str] = None
    model: Optional[str] = None
    manufacturer: Optional[str] = None


def _clean_text(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    collapsed = " ".join(value.split())
    # Categorías "C*": control y formato, incluidas las marcas que invierten el texto.
    visible = "".join(ch for ch in collapsed if not unicodedata.category(ch).startswith("C"))
    return visible[:_MAX_TEXT].strip() or None


def parse_mdns_ptr(data: bytes) -> Optional[str]:
    """Extrae el nombre de una respuesta PTR inversa."""
    try:
        packet = DNS(data)
        if packet.qr != 1:
            return None
        for record in packet.an or []:
            if record.type != 12 or not bytes(record.rrname).lower().endswith(b".in-addr.arpa."):
                continue
            name = bytes(record.rdata).decode("utf-8").rstrip(".")
            return _clean_text(name.removesuffix(".local"))
    except Exception:  # scapy puede lanzar errores muy distintos con bytes arbitrarios
        return None
    return None


def parse_netbios_status(data: bytes) -> Optional[str]:
    """Extrae el nombre del equipo de una respuesta NBSTAT."""
    if len(data) <= _NBSTAT_COUNT_OFFSET or data[46:48] != b"\x00\x21":
        return None
    start = _NBSTAT_COUNT_OFFSET + 1
    for i in range(data[_NBSTAT_COUNT_OFFSET]):
        entry = data[start + i * 18 : start + (i + 1) * 18]
        if len(entry) < 18:
            return None
        is_group = bool(entry[16] & 0x80)
        if entry[15] == 0x00 and not is_group:
            return _clean_text(entry[:15].decode("cp1252", errors="ignore"))
    return None


def parse_ssdp_location(data: bytes, sender_ip: str) -> Optional[str]:
    """Devuelve la URL de descripción solo si es HTTP y apunta al equipo que respondió."""
    match = re.search(rb"^location:[ \t]*(\S+)", data, re.IGNORECASE | re.MULTILINE)
    if not match:
        return None
    try:
        url = match.group(1).decode("ascii")
        parts = urlsplit(url)
        if parts.scheme != "http" or parts.hostname != sender_ip or parts.username is not None:
            return None
        parts.port  # valida el rango
        return url
    except ValueError:
        return None


def parse_ssdp_description(xml: bytes) -> DeviceIdentity:
    """Lee nombre, modelo y fabricante de la descripción UPnP."""
    # Sin DTD no hay entidades que expandir. Los bytes nulos delatan UTF-16, que ocultaría la DTD.
    upper = xml.upper()
    if b"<!DOCTYPE" in upper or b"<!ENTITY" in upper or b"\x00" in xml:
        return DeviceIdentity()
    try:
        root = ET.fromstring(xml)
    except (ET.ParseError, ValueError, LookupError):
        return DeviceIdentity()
    found: dict[str, Optional[str]] = {}
    for element in root.iter():
        tag = element.tag.rsplit("}", 1)[-1] if isinstance(element.tag, str) else ""
        # El primero corresponde al equipo principal; los siguientes, a sus componentes.
        if tag in {"friendlyName", "modelName", "manufacturer"} and tag not in found:
            found[tag] = _clean_text(element.text)
    name = found.get("friendlyName")
    return DeviceIdentity(name, "ssdp" if name else None, found.get("modelName"), found.get("manufacturer"))


def _udp_query(ip: str, port: int, payload: bytes, timeout: float) -> Optional[bytes]:
    """Envía un datagrama y espera una respuesta que venga de la misma IP."""
    deadline = time.monotonic() + timeout
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        PROBES.note(ip, port)
        sock.sendto(payload, (ip, port))
        while (remaining := deadline - time.monotonic()) > 0:
            sock.settimeout(remaining)
            try:
                data, sender = sock.recvfrom(9000)
            except OSError:
                return None
            if sender[0] == ip:
                return data
    return None


def _query_mdns(ip: str, timeout: float) -> Optional[str]:
    reverse = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
    query = bytes(DNS(id=0x4C4D, rd=0, qd=DNSQR(qname=reverse, qtype="PTR")))
    data = _udp_query(ip, 5353, query, timeout)
    return parse_mdns_ptr(data) if data else None


def _query_netbios(ip: str, timeout: float) -> Optional[str]:
    data = _udp_query(ip, 137, _NBSTAT_QUERY, timeout)
    return parse_netbios_status(data) if data else None


class _BufferedReply:
    """Adapta bytes ya recibidos a la interfaz de socket que espera HTTPResponse."""

    def __init__(self, data: bytes):
        self._data = data

    def makefile(self, _mode: str) -> io.BytesIO:
        return io.BytesIO(self._data)


def _fetch_description(url: str, timeout: float) -> bytes:
    """Descarga la descripción sin seguir redirecciones ni usar proxies.

    Se lee con un socket propio porque el timeout de http.client se aplica a cada lectura:
    un equipo que envía un byte por vez podría retenernos horas. Aquí el límite es total.
    """
    parts = urlsplit(url)
    host, port = parts.hostname or "", parts.port or 80
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    deadline = time.monotonic() + _DESCRIPTION_DEADLINE
    raw = b""
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n".encode("ascii"))
        while (remaining := deadline - time.monotonic()) > 0 and len(raw) <= _MAX_DESCRIPTION_BYTES:
            sock.settimeout(min(timeout, remaining))
            try:
                chunk = sock.recv(8192)
            except TimeoutError:
                break  # algunos equipos no cierran la conexión al terminar
            if not chunk:
                break
            raw += chunk
    if len(raw) > _MAX_DESCRIPTION_BYTES:
        return b""
    response = http.client.HTTPResponse(_BufferedReply(raw))  # type: ignore[arg-type]
    try:
        response.begin()
        return response.read() if response.status == 200 else b""
    except (http.client.HTTPException, ValueError, OSError):
        return b""


def _query_ssdp(ip: str, timeout: float) -> DeviceIdentity:
    query = (
        f'M-SEARCH * HTTP/1.1\r\nHOST: {ip}:1900\r\nMAN: "ssdp:discover"\r\nMX: 1\r\nST: upnp:rootdevice\r\n\r\n'
    ).encode()
    data = _udp_query(ip, 1900, query, timeout)
    location = parse_ssdp_location(data, ip) if data else None
    return parse_ssdp_description(_fetch_description(location, timeout)) if location else DeviceIdentity()


def identify_device(ip: str, timeout: float = 0.8) -> DeviceIdentity:
    """Consulta los tres protocolos a la vez; el fallo de uno no afecta a los demás."""

    def _safe(query: Callable[[str, float], Any]) -> Any:
        try:
            return query(ip, timeout)
        except Exception:
            return None

    with ThreadPoolExecutor(max_workers=3) as pool:
        mdns, netbios, ssdp = pool.map(_safe, (_query_mdns, _query_netbios, _query_ssdp))
    ssdp = ssdp or DeviceIdentity()

    name, source = ssdp.name, ssdp.source
    if mdns:
        name, source = mdns, "mdns"
    elif netbios:
        name, source = netbios, "netbios"
    return DeviceIdentity(name, source, ssdp.model, ssdp.manufacturer)
