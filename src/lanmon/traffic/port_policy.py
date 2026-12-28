"""Tabla de puertos permitidos: quién se conecta con quién y si ese puerto está autorizado."""
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Optional

from lanmon.traffic.frames import PROTO_TCP, PROTO_UDP
from lanmon.traffic.scan_detector import is_local_ip

DIRECTIONS = ("out", "in", "internal")  # hacia Internet, desde Internet, dentro de la red
PROTOCOLS = ("tcp", "udp", "both")
MAX_RULES = 200
MAX_NOTE = 80

_MAX_RANGES = 64
_MAX_UDP_FLOWS = 20_000
_UDP_IDLE = 300.0
# Al empezar no se sabe quién inició las conexiones que ya estaban abiertas.
_WARM_UP = 30.0
# Tiempo para saber si es un escaneo, que ya tiene su propio aviso.
_HOLD = 5.0
_VIOLATION_IDLE = 3600.0
_MAX_VIOLATIONS = 5000
_MAX_PEERS = 20
# Servicios UDP habituales con puertos de 1024 en adelante.
_UDP_SERVICES = frozenset({1194, 1812, 1813, 1900, 3478, 4500, 5353, 51820})

# SSDP y mDNS: el equipo puede responder desde otro puerto.
_DISCOVERY = frozenset({1900, 5353})


def parse_ranges(text: Any) -> list[tuple[int, int]]:
    """Lee «80, 443, 8000-8010» y une los rangos que se tocan."""
    if not isinstance(text, str):
        raise ValueError("los puertos deben ser texto")
    ranges: list[tuple[int, int]] = []
    for part in re.split(r"[\s,]+", text.strip()):
        match = re.fullmatch(r"([0-9]{1,5})(?:-([0-9]{1,5}))?", part)
        if not match:
            raise ValueError(f"«{part[:20]}» no es un puerto. Ejemplo: 80, 443, 8000-8010")
        first, last = int(match[1]), int(match[2] or match[1])
        if not 1 <= first <= last <= 65535:
            raise ValueError(f"«{part}» está fuera de rango (1 a 65535)")
        ranges.append((first, last))
    merged: list[tuple[int, int]] = []
    for first, last in sorted(ranges):
        if merged and first <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(last, merged[-1][1]))
        else:
            merged.append((first, last))
    if len(merged) > _MAX_RANGES:
        raise ValueError(f"cada regla admite hasta {_MAX_RANGES} puertos o rangos")
    return merged


def validate_rules(value: Any) -> list[dict[str, str]]:
    """Devuelve las reglas normalizadas y sin repetir."""
    if not isinstance(value, list):
        raise ValueError("debe ser una lista")
    if len(value) > MAX_RULES:
        raise ValueError(f"se admiten hasta {MAX_RULES} reglas")
    rules: dict[tuple[str, str, str], dict[str, str]] = {}
    for item in value:
        if not isinstance(item, dict):
            raise ValueError("cada regla debe tener sentido, puertos y protocolo")
        direction, protocol, note = item.get("direction"), item.get("protocol"), item.get("note", "")
        if direction not in DIRECTIONS:
            raise ValueError("sentido desconocido")
        if protocol not in PROTOCOLS:
            raise ValueError("protocolo desconocido")
        if not isinstance(note, str) or len(note) > MAX_NOTE:
            raise ValueError(f"la nota admite hasta {MAX_NOTE} caracteres")
        ports = ", ".join(
            str(first) if first == last else f"{first}-{last}" for first, last in parse_ranges(item.get("ports"))
        )
        rules.setdefault(
            (direction, ports, protocol),
            {"direction": direction, "ports": ports, "protocol": protocol, "note": note.strip()},
        )
    return list(rules.values())


def _rule(direction: str, ports: str, protocol: str, note: str) -> dict[str, str]:
    return {"direction": direction, "ports": ports, "protocol": protocol, "note": note}


DEFAULT_RULES: list[dict[str, str]] = [
    _rule("out", "80", "tcp", "Web sin cifrar"),
    _rule("out", "443", "both", "Web cifrada"),
    _rule("out", "53, 853", "both", "DNS"),
    _rule("out", "123", "udp", "Hora"),
    _rule("out", "465, 587, 993, 995", "tcp", "Correo"),
    _rule("internal", "53", "both", "DNS"),
    _rule("internal", "67-68", "udp", "Asignación de IP (DHCP)"),
    _rule("internal", "22", "tcp", "Administración (SSH)"),
    _rule("internal", "80, 443", "both", "Web y paneles de administración"),
    _rule("internal", "123", "udp", "Hora"),
    _rule("internal", "137-138", "udp", "Nombres de Windows"),
    _rule("internal", "139, 445", "tcp", "Archivos compartidos"),
    _rule("internal", "631, 9100", "tcp", "Impresoras"),
    _rule("internal", "1900, 5353", "udp", "Descubrimiento de equipos"),
]


class PortPolicy:
    def __init__(self, rules: Iterable[dict[str, str]] = (), watch: Iterable[str] = ()):
        self.watch = frozenset(watch)
        self._allowed: dict[tuple[str, int], list[tuple[int, int]]] = {}
        for rule in rules:
            for name, proto in (("tcp", PROTO_TCP), ("udp", PROTO_UDP)):
                if rule["protocol"] in (name, "both"):
                    self._allowed.setdefault((rule["direction"], proto), []).extend(parse_ranges(rule["ports"]))

    def allows(self, direction: str, proto: int, port: int) -> bool:
        """También es cierto si ese sentido no se vigila."""
        if direction not in self.watch:
            return True
        return any(first <= port <= last for first, last in self._allowed.get((direction, proto), ()))


def direction_of(client: str, server: str) -> Optional[str]:
    if is_local_ip(client):
        return "internal" if is_local_ip(server) else "out"
    return "in" if is_local_ip(server) else None


def _is_service(port: int) -> bool:
    return port < 1024 or port in _UDP_SERVICES


@dataclass
class Violation:
    """Un equipo de la red usando un puerto que no está en la tabla."""
    device: str
    direction: str
    proto: int
    port: int
    first_seen: float
    last_seen: float
    attempts: int = 0
    peers: set[str] = field(default_factory=set)
    changed: bool = True


class PortMonitor:
    """Averigua quién inicia cada conexión y junta las no permitidas. No es seguro entre hilos."""

    def __init__(self) -> None:
        self.policy = PortPolicy()
        self._started: Optional[float] = None
        # (origen, puerto, destino, puerto) -> última vez
        self._udp: dict[tuple[str, int, str, int], float] = {}
        # Quien pregunta a toda la red recibe respuestas desde puertos cualesquiera.
        self._asked: dict[tuple[str, int], float] = {}
        self._violations: dict[tuple[str, str, int, int], Violation] = {}

    def set_policy(self, policy: PortPolicy) -> None:
        if not policy.watch:
            # Al volver a vigilar, las conexiones UDP abiertas entretanto serán desconocidas.
            self.__init__()  # type: ignore[misc]
        self.policy = policy
        self._violations = {
            key: v for key, v in self._violations.items() if not policy.allows(v.direction, v.proto, v.port)
        }

    def find_server(
        self, src: str, src_port: int, dst: str, dst_port: int, proto: int, is_broadcast: bool, now: float
    ) -> Optional[tuple[str, str, int]]:
        """Devuelve (cliente, servidor, puerto) si el paquete inicia una conexión.

        En TCP quien llama solo pasa los SYN, así que el sentido es seguro. UDP no lo indica.
        """
        if proto == PROTO_TCP:
            return None if is_broadcast else (src, dst, dst_port)
        if self._started is None:
            self._started = now
        if is_broadcast or dst_port in _DISCOVERY:
            self._asked[(src, src_port)] = now
        if is_broadcast:
            return None
        sent, reply = (src, src_port, dst, dst_port), (dst, dst_port, src, src_port)
        key = reply if reply in self._udp else sent
        last = self._udp.get(key)
        self._udp[key] = now
        if last is not None and now - last <= _UDP_IDLE:
            return None
        if now - self._asked.get((dst, dst_port), float("-inf")) <= _UDP_IDLE:
            return None
        if _is_service(src_port) and not _is_service(dst_port):
            return dst, src, src_port  # respuesta cuya pregunta no se vio
        if not _is_service(dst_port) and now - self._started < _WARM_UP:
            return None
        return src, dst, dst_port

    def check(self, client: str, server: str, port: int, proto: int, now: float) -> None:
        direction = direction_of(client, server)
        if direction is None or self.policy.allows(direction, proto, port):
            return
        device, peer = (server, client) if direction == "in" else (client, server)
        key = (device, direction, proto, port)
        violation = self._violations.get(key)
        if violation is None:
            if len(self._violations) >= _MAX_VIOLATIONS:
                return
            violation = self._violations[key] = Violation(device, direction, proto, port, now, now)
        violation.last_seen = now
        violation.attempts += 1
        violation.changed = True
        if len(violation.peers) < _MAX_PEERS:
            violation.peers.add(peer)

    def take_ready(self, now: float, is_scan: Callable[[str, str], bool]) -> list[list[Violation]]:
        """Lo que toca avisar, agrupado por equipo y sentido. Descarta lo que es parte de un escaneo."""
        for key, v in list(self._violations.items()):
            if now - v.last_seen > _VIOLATION_IDLE:
                del self._violations[key]
                continue
            v.peers = {
                p for p in v.peers if not (is_scan(p, v.device) if v.direction == "in" else is_scan(v.device, p))
            }
            if not v.peers:
                del self._violations[key]
        groups: dict[tuple[str, str], list[Violation]] = {}
        for v in self._violations.values():
            if now - v.first_seen >= _HOLD:
                groups.setdefault((v.device, v.direction), []).append(v)
        return [group for group in groups.values() if any(v.changed for v in group)]

    def cleanup(self, now: float) -> None:
        self._udp = {k: ts for k, ts in self._udp.items() if now - ts <= _UDP_IDLE}
        if len(self._udp) > _MAX_UDP_FLOWS:
            newest = sorted(self._udp.items(), key=lambda kv: kv[1])[-_MAX_UDP_FLOWS // 2:]
            self._udp = dict(newest)
        self._asked = {k: ts for k, ts in self._asked.items() if now - ts <= _UDP_IDLE}
        if len(self._asked) > _MAX_UDP_FLOWS:
            self._asked.clear()

    @property
    def is_full(self) -> bool:
        return len(self._udp) > _MAX_UDP_FLOWS or len(self._asked) > _MAX_UDP_FLOWS
