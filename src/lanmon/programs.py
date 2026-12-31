"""Qué programas de esta computadora usan la red. Solo lee: no cierra ni bloquea nada.

No depende del resto de la aplicación para poder reutilizarlo en los sensores.
"""
import ipaddress
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Optional

import psutil

from lanmon.discovery.services import SERVICE_NAMES

_MAX_TEXT = 300
# Desde aquí el sistema reparte puertos UDP al azar: no indican un servicio que espera.
_FIRST_RANDOM_PORT = 32768
_TEMPORARY = ("/tmp/", "/var/tmp/", "/dev/shm/", "/private/tmp/", "/private/var/folders/", "/var/folders/")
_STATES = {psutil.CONN_ESTABLISHED: "open", psutil.CONN_SYN_SENT: "connecting", psutil.CONN_NONE: "open"}


class ProgramsUnavailable(Exception):
    """El sistema no deja ver las conexiones."""


@dataclass(frozen=True)
class Destination:
    ip: str
    port: int
    protocol: str
    state: str  # open, connecting o closing
    count: int
    service: Optional[str]
    domain: Optional[str] = None


@dataclass(frozen=True)
class ListeningPort:
    port: int
    protocol: str
    service: Optional[str]


@dataclass
class Program:
    name: str
    path: Optional[str]
    # El sistema no dice de quién es la conexión: es de otro usuario o del propio sistema.
    hidden: bool = False
    temporary: bool = False
    pids: list[int] = field(default_factory=list)
    destinations: list[Destination] = field(default_factory=list)
    listening: list[ListeningPort] = field(default_factory=list)


def _clean(text: str) -> str:
    """Cada programa elige su nombre: sin caracteres de control que alteren la terminal."""
    return "".join(c if c.isprintable() else "?" for c in text)[:_MAX_TEXT]


def is_temporary(path: Optional[str]) -> bool:
    if not path:
        return False
    if path.startswith("/"):
        return path.startswith(_TEMPORARY)
    folders = path.lower().replace("/", "\\").split("\\")[:-1]
    return "temp" in folders or "tmp" in folders


def _identify(pid: Optional[int], open_process: Callable[[int], Any]) -> tuple[Optional[str], Optional[str]]:
    """(nombre, ruta) del proceso. Lo que el sistema no deja ver queda en None."""
    if pid is None:
        return None, None
    try:
        process = open_process(pid)
        name = _clean(process.name()) or None
    except (psutil.Error, OSError):
        return None, None
    try:
        path = _clean(process.exe()) or None
    except (psutil.Error, OSError):
        path = None
    return name, path


def _address(ip: str) -> Any:
    address = ipaddress.ip_address(ip.split("%")[0])
    return getattr(address, "ipv4_mapped", None) or address


def read_programs(
    connections: Optional[Callable[[], Iterable[Any]]] = None,
    open_process: Callable[[int], Any] = psutil.Process,
    find_domains: Optional[Callable[[list[str]], dict[str, str]]] = None,
) -> list[Program]:
    """Programas con conexiones o puertos abiertos hacia la red, sin la comunicación interna."""
    try:
        found = list(connections() if connections else psutil.net_connections(kind="inet"))
    except (psutil.Error, OSError) as exc:
        raise ProgramsUnavailable("El sistema no permite ver qué programas usan la red.") from exc

    identities: dict[Optional[int], tuple[Optional[str], Optional[str]]] = {}
    pids: dict[tuple[Optional[str], Optional[str]], set[int]] = {}
    remote: dict[tuple[Optional[str], Optional[str]], Counter[tuple[str, int, str, str]]] = {}
    waiting: dict[tuple[Optional[str], Optional[str]], set[tuple[int, str]]] = {}
    for conn in found:
        if not conn.laddr or conn.status == psutil.CONN_TIME_WAIT:  # ya terminada
            continue
        local = _address(conn.laddr[0])
        protocol = "TCP" if conn.type == 1 else "UDP"  # SOCK_STREAM vale 1 en todos los sistemas
        if conn.raddr:
            target = _address(conn.raddr[0])
            if target.is_loopback or target == local:
                continue
        elif local.is_loopback:
            continue
        elif protocol == "TCP" and conn.status != psutil.CONN_LISTEN:
            continue
        elif protocol == "UDP" and conn.laddr[1] >= _FIRST_RANDOM_PORT:
            continue

        if conn.pid not in identities:
            identities[conn.pid] = _identify(conn.pid, open_process)
        key = identities[conn.pid]
        pids.setdefault(key, set())
        if conn.pid is not None:
            pids[key].add(conn.pid)
        if conn.raddr:
            state = _STATES.get(conn.status, "closing")
            remote.setdefault(key, Counter())[(str(target), conn.raddr[1], protocol, state)] += 1
        else:
            waiting.setdefault(key, set()).add((conn.laddr[1], protocol))

    domains: dict[str, str] = {}
    if find_domains is not None:
        domains = find_domains(sorted({ip for counter in remote.values() for ip, *_ in counter}))

    programs = []
    for key, ids in pids.items():
        name, path = key
        destinations = [
            Destination(ip, port, protocol, state, count, SERVICE_NAMES.get(port), domains.get(ip))
            for (ip, port, protocol, state), count in remote.get(key, Counter()).items()
        ]
        destinations.sort(key=lambda d: (d.state != "open", d.domain is None, d.domain or "", d.ip, d.port))
        programs.append(Program(
            name=name or "",
            path=path,
            hidden=name is None,
            temporary=is_temporary(path),
            pids=sorted(ids),
            destinations=destinations,
            listening=[ListeningPort(p, proto, SERVICE_NAMES.get(p)) for p, proto in sorted(waiting.get(key, ()))],
        ))
    # Primero lo que conviene mirar; al final, lo que el sistema no deja identificar.
    programs.sort(key=lambda p: (p.hidden, not p.temporary, not p.destinations, p.name.lower(), p.path or ""))
    return programs
