"""Averigua qué otras subredes hay y por qué routers se llega a ellas.

Buscar es pasivo: lee las interfaces, las rutas del sistema y direcciones ya vistas en el
tráfico. `trace_route` sí envía paquetes: solo se usa con redes que el usuario aprobó.
"""
import ipaddress
import re
import select
import socket
import struct
import subprocess
import sys
import time
from dataclasses import dataclass
from typing import Any, Iterable, Optional, Union

from lanmon.discovery.profiler import NetworkInterfaceInfo
from lanmon.own_probes import PROBES
from lanmon.traffic.scan_detector import is_local_ip

# Redes internas de contenedores y máquinas virtuales. Los túneles VPN (tun, wg) sí interesan.
_INTERNAL_IFACES = ("lo", "docker", "br-", "veth", "virbr", "cni", "flannel", "kube", "lxc")
# Sin router que lo confirme, se supone el tamaño más habitual.
_GUESSED_PREFIX = 24

_IPV4 = r"\d{1,3}(?:\.\d{1,3}){3}"
_WINDOWS_ROUTE = re.compile(rf"^\s*({_IPV4})\s+({_IPV4})\s+(\S.*?)\s+({_IPV4})\s+\d+\s*$")


@dataclass(frozen=True)
class Route:
    network: ipaddress.IPv4Network
    gateway: Optional[str]


@dataclass(frozen=True)
class FoundSubnet:
    cidr: str
    source: str  # "interface", "route" o "traffic"
    gateway: Optional[str] = None
    exact: bool = True  # False: el tamaño es una suposición


def parse_linux_routes(text: str) -> list[Route]:
    """Interpreta /proc/net/route, con las direcciones en hexadecimal y orden de la máquina."""
    routes = []
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 8 or parts[0].startswith(_INTERNAL_IFACES):
            continue
        try:
            dest, gateway, mask = (
                socket.inet_ntoa(struct.pack("=I", int(parts[i], 16))) for i in (1, 2, 7)
            )
            if not int(parts[3], 16) & 0x1:  # ruta inactiva
                continue
            network = ipaddress.IPv4Network(f"{dest}/{mask}")
        except (ValueError, struct.error):
            continue
        routes.append(Route(network, None if gateway == "0.0.0.0" else gateway))
    return routes


def parse_windows_routes(text: str) -> list[Route]:
    """Interpreta `route print -4`. La puerta de enlace es un texto traducido si no hay."""
    routes = []
    for line in text.splitlines():
        match = _WINDOWS_ROUTE.match(line)
        if not match:
            continue
        dest, mask, gateway, _ = match.groups()
        try:
            network = ipaddress.IPv4Network(f"{dest}/{mask}")
        except ValueError:
            continue
        routes.append(Route(network, gateway if re.fullmatch(_IPV4, gateway) else None))
    return routes


def _run(command: list[str], timeout: float) -> str:
    try:
        return subprocess.run(
            command,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            check=False,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def read_routes() -> list[Route]:
    """Rutas IPv4 del sistema; vacío si no se pueden leer."""
    if sys.platform == "linux":
        try:
            with open("/proc/net/route", encoding="ascii", errors="ignore") as f:
                return parse_linux_routes(f.read())
        except OSError:
            return []
    if sys.platform == "win32":
        return parse_windows_routes(_run(["route", "print", "-4"], timeout=5.0))
    return []


def default_gateway(routes: Iterable[Route]) -> Optional[str]:
    return next((r.gateway for r in routes if r.network.prefixlen == 0 and r.gateway), None)


def find_subnets(
    interfaces: Iterable[NetworkInterfaceInfo],
    routes: Iterable[Route],
    remote_ips: Iterable[str] = (),
) -> list[FoundSubnet]:
    """Combina las fuentes, de la más fiable a la menos, sin repetir redes."""
    routes = list(routes)
    found: dict[str, FoundSubnet] = {}
    for iface in interfaces:
        if is_local_ip(iface.ip):
            found.setdefault(iface.subnet, FoundSubnet(iface.subnet, "interface"))
    for route in routes:
        net = route.network
        if not 8 <= net.prefixlen <= 30 or not is_local_ip(str(net.network_address)) or net.is_link_local:
            continue
        source = "route" if route.gateway else "interface"
        found.setdefault(str(net), FoundSubnet(str(net), source, route.gateway))

    # Una ruta amplia (10.0.0.0/8) solo dice por dónde se va: no cuenta como red concreta.
    known = [ipaddress.IPv4Network(cidr) for cidr in found]
    specific = [net for net in known if net.prefixlen >= 16]
    for ip in remote_ips:
        address = ipaddress.IPv4Address(ip)
        if any(address in net for net in specific):
            continue
        net = ipaddress.IPv4Network(f"{ip}/{_GUESSED_PREFIX}", strict=False)
        via = max((r for r in routes if address in r.network), key=lambda r: r.network.prefixlen, default=None)
        found.setdefault(str(net), FoundSubnet(str(net), "traffic", via.gateway if via else None, exact=False))
    return list(found.values())


def trace_target(cidr: str, device_ips: Iterable[str] = ()) -> str:
    """Dirección para seguir la ruta: mejor un equipo real y nunca el posible router."""
    network = ipaddress.IPv4Network(cidr)
    edges = {str(network[1]), str(network[-2])}
    for ip in sorted(device_ips, key=ipaddress.IPv4Address):
        if ip not in edges and ipaddress.IPv4Address(ip) in network:
            return ip
    return str(network[2] if network.num_addresses > 4 else network[-2])


def trace_route(target: str, max_hops: int = 10, timeout: float = 0.7) -> list[Optional[str]]:
    """Routers que se atraviesan hasta el destino, sin incluirlo. None: no se identificó."""
    if sys.platform == "win32":
        output = _run(["tracert", "-d", "-4", "-h", str(max_hops), "-w", "700", target], timeout=60.0)
        return _trim(parse_tracert(output), target)
    if sys.platform != "linux":
        return []
    hops: list[Optional[str]] = []
    for ttl in range(1, max_hops + 1):
        reply: Union[tuple[str, bool], None] = None
        for _attempt in range(2):
            reply = _probe_hop(target, ttl, timeout)
            if reply is not None:
                break
        if reply is None:
            hops.append(None)
            if hops[-3:] == [None] * 3:  # a partir de aquí nadie responde
                break
            continue
        router, arrived = reply
        if router != target:
            hops.append(router)
        if arrived or router == target:
            break
    return _trim(hops, target)


def _trim(hops: list[Optional[str]], target: str) -> list[Optional[str]]:
    clean: list[Optional[str]] = []
    for hop in hops:
        if hop == target:
            break
        if hop is None or hop not in clean:  # el último router puede contestar dos veces
            clean.append(hop)
    while clean and clean[-1] is None:
        clean.pop()
    return clean


def parse_tracert(text: str) -> list[Optional[str]]:
    """Interpreta `tracert -d` por la forma de cada línea: el texto cambia con el idioma."""
    hops: list[Optional[str]] = []
    for line in text.splitlines():
        if not re.match(r"^\s*\d+\s+(<?\d+\s*ms|\*)", line):
            continue
        match = re.search(rf"({_IPV4})\s*$", line)
        hops.append(match.group(1) if match else None)
    return hops


def _probe_hop(target: str, ttl: int, timeout: float) -> Optional[tuple[str, bool]]:
    """Envía un paquete que caduca en el router número `ttl`. Devuelve (quién avisa, si llegó).

    Linux entrega esos avisos ICMP en la cola de errores del socket, sin permisos especiales.
    """
    ip_recverr = getattr(socket, "IP_RECVERR", 11)
    port = 33434 + ttl
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
        sock.setsockopt(socket.IPPROTO_IP, ip_recverr, 1)
        PROBES.note(target, port)
        try:
            sock.sendto(b"", (target, port))
        except OSError:
            return None
        poller = select.poll()
        poller.register(sock, select.POLLERR)
        deadline = time.monotonic() + timeout
        while (remaining := deadline - time.monotonic()) > 0:
            if not poller.poll(remaining * 1000):
                return None
            try:
                _, ancillary, _, _ = sock.recvmsg(512, 512, socket.MSG_ERRQUEUE)
            except OSError:
                return None
            for level, kind, data in ancillary:
                if level == socket.IPPROTO_IP and kind == ip_recverr and len(data) >= 24:
                    return _read_icmp_error(data)
    return None


def _read_icmp_error(data: bytes) -> Optional[tuple[str, bool]]:
    """Lee sock_extended_err (16 bytes) y la dirección de quien envió el aviso."""
    origin, icmp_type = data[4], data[5]
    if origin != 2:  # 2: el error llegó por ICMP
        return None
    # 11: caducó por el camino. 3: destino inalcanzable, no hay más saltos.
    return socket.inet_ntoa(data[20:24]), icmp_type != 11


def build_tree(subnets: list[dict[str, Any]], gateway: Optional[str] = None) -> list[dict[str, Any]]:
    """Ordena las redes como un árbol: red propia > router > red > router...

    Cada subred trae `cidr`, `source`, `gateway` y `hops`. Las redes conectadas a este equipo
    son las raíces y cada router cuelga de la red a la que pertenece su dirección.
    """
    roots: list[dict[str, Any]] = []
    connected: list[tuple[ipaddress.IPv4Network, dict[str, Any]]] = []
    for item in subnets:
        if item["source"] == "interface":
            node = {"kind": "subnet", **item, "children": []}
            roots.append(node)
            connected.append((ipaddress.IPv4Network(item["cidr"]), node))

    def child_router(parent: dict[str, Any], ip: Optional[str]) -> dict[str, Any]:
        for child in parent["children"]:
            if child["kind"] == "router" and child["ip"] == ip:
                return child
        node = {"kind": "router", "ip": ip, "children": []}
        parent["children"].append(node)
        return node

    for item in subnets:
        if item["source"] == "interface":
            continue
        path = list(item.get("hops") or []) or [item.get("gateway") or gateway]
        first = next((hop for hop in path if hop), None)
        parent = next(
            (node for net, node in connected if first and ipaddress.IPv4Address(first) in net),
            None,
        )
        if parent is None:
            holder: dict[str, Any] = {"children": roots}
        else:
            holder = parent
        for hop in path:
            holder = child_router(holder, hop)
        holder["children"].append({"kind": "subnet", **item, "children": []})
    return roots
