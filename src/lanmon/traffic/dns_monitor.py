"""Quién responde las consultas DNS de la red y si está autorizado.

Un DNS falso puede enviar a la víctima a una copia de la web de su banco. Solo se miran
respuestas que ya pasan por la red: nunca se pregunta nada.
"""
import ipaddress
from dataclasses import dataclass, field
from typing import Any, Iterable, Literal, Optional

from lanmon.traffic.scan_detector import is_local_ip

DNS_PORT = 53
MAX_SERVERS = 16

_IDLE = 3600.0
_MAX_SEEN = 500
_MAX_CLIENTS = 50

# server: responde un equipo de la red. client: un equipo usa un DNS de Internet.
# mac: el DNS autorizado responde desde otra tarjeta de red.
FindingKind = Literal["server", "client", "mac"]


def validate_servers(value: Any) -> list[str]:
    """Lista de direcciones IP sin repetir, en el orden en que se escribieron."""
    if not isinstance(value, list):
        raise ValueError("debe ser una lista")
    servers: dict[str, None] = {}
    for item in value:
        try:
            if not isinstance(item, str):
                raise ValueError
            address = ipaddress.ip_address(item.strip())
        except ValueError:
            raise ValueError(f"«{str(item)[:40]}» no es una dirección IP. Ejemplo: 192.0.2.1") from None
        if address.is_loopback or address.is_multicast or address.is_unspecified or address.packed == b"\xff" * 4:
            raise ValueError(f"«{address}» no puede ser un servidor DNS de la red")
        if isinstance(address, ipaddress.IPv6Address) and (address.is_link_local or address.scope_id):
            raise ValueError(f"«{address}» es de un equipo de tu red: escribe su IPv4")
        servers[str(address)] = None
    if len(servers) > MAX_SERVERS:
        raise ValueError(f"se admiten hasta {MAX_SERVERS} servidores")
    return list(servers)


def is_dns_response(payload: bytes) -> bool:
    return len(payload) >= 12 and bool(payload[2] & 0x80)


@dataclass
class DnsServer:
    ip: str
    last_seen: float
    mac: str = ""
    clients: set[str] = field(default_factory=set)


@dataclass(frozen=True)
class DnsFinding:
    kind: FindingKind
    device: str  # el equipo de la red al que se refiere el aviso
    servers: tuple[str, ...]
    clients: tuple[str, ...] = ()
    previous_mac: str = ""
    new_mac: str = ""


class DnsMonitor:
    """No es seguro entre hilos: lo protege el analizador."""

    def __init__(self) -> None:
        self.trusted: frozenset[str] = frozenset()  # vacío: apagado
        self._seen: dict[str, DnsServer] = {}
        # equipo -> {DNS de Internet no autorizado: última vez}
        self._external: dict[str, dict[str, float]] = {}

    def set_trusted(self, servers: Iterable[str]) -> None:
        self.trusted = frozenset(servers)
        self._external.clear()

    def servers(self) -> list[DnsServer]:
        """Los vistos hace poco, del más usado al menos usado."""
        return sorted(self._seen.values(), key=lambda s: (-len(s.clients), -s.last_seen))

    def observe_reply(self, server: str, client: str, mac: str, now: float) -> Optional[DnsFinding]:
        seen = self._seen.get(server)
        if seen is None:
            if len(self._seen) >= _MAX_SEEN:
                self.cleanup(now)
                if len(self._seen) >= _MAX_SEEN:  # alguien inventa direcciones: olvida la más antigua
                    others = [s for s in self._seen.values() if s.ip not in self.trusted]
                    del self._seen[min(others, key=lambda s: s.last_seen).ip]
            seen = self._seen[server] = DnsServer(server, now)
        previous_mac, seen.mac = seen.mac, mac or seen.mac
        seen.last_seen = now
        if len(seen.clients) < _MAX_CLIENTS:
            seen.clients.add(client)

        if not self.trusted:
            return None
        if server in self.trusted:
            if previous_mac and previous_mac != seen.mac:
                return DnsFinding("mac", server, (server,), (client,), previous_mac, seen.mac)
            return None
        # Un DNS autorizado pregunta a otros para poder responder: es su trabajo.
        if client in self.trusted:
            return None
        if is_local_ip(server):
            return DnsFinding("server", server, (server,), tuple(sorted(seen.clients)))
        if client not in self._external and len(self._external) >= _MAX_SEEN:
            return None
        used = self._external.setdefault(client, {})
        if server in used or len(used) < _MAX_CLIENTS:
            used[server] = now
        return DnsFinding("client", client, tuple(sorted(used)), (client,))

    def cleanup(self, now: float) -> None:
        # Los autorizados se conservan: su dirección MAC sirve para notar un cambio.
        self._seen = {
            ip: s for ip, s in self._seen.items() if ip in self.trusted or now - s.last_seen <= _IDLE
        }
        recent = {
            client: {ip: ts for ip, ts in used.items() if now - ts <= _IDLE}
            for client, used in self._external.items()
        }
        self._external = {client: used for client, used in recent.items() if used}
