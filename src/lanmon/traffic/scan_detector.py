"""Distingue un escaneo de la navegación normal y lo sigue hasta que termina."""
import ipaddress
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Hashable, Optional

_LOCAL_NETWORKS = tuple(
    ipaddress.ip_network(net)
    for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16",
                "fc00::/7", "fe80::/10")
)

# Visitar muchos servidores de Internet es normal, salvo por estos puertos:
# son de administración o bases de datos, y los que buscan los gusanos.
_SENSITIVE_PORTS = frozenset({21, 22, 23, 135, 139, 445, 1433, 2323, 3306, 3389, 5432, 5555, 5900, 6379, 27017})

# Límite de seguridad ante orígenes falsificados.
_MAX_TRACKED = 50_000


@lru_cache(maxsize=8192)
def is_local_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in _LOCAL_NETWORKS)


@dataclass
class ScanEpisode:
    """Un escaneo en curso: desde la primera sonda hasta que pasa un rato en silencio."""
    source_ip: str
    started_at: float
    last_seen: float
    hosts: set[str] = field(default_factory=set)
    ports: set[int] = field(default_factory=set)
    changed: bool = True

    @property
    def key(self) -> str:
        return f"port_scan:{self.source_ip}:{self.started_at:.3f}"


class ScanDetector:
    """Busca muchos puertos en un equipo, o muchos equipos en la red. No es seguro entre hilos."""

    def __init__(
        self,
        window: float,
        port_threshold: int,
        host_threshold: int,
        arp_threshold: int,
        quiet_after: float = 120.0,
    ):
        self._window = window
        self._port_threshold = port_threshold
        self._host_threshold = host_threshold
        self._arp_threshold = arp_threshold
        self._quiet_after = quiet_after
        # clave -> {puerto o equipo: última vez}. Se vacía al llegar al umbral.
        self._recent: dict[Hashable, dict[Hashable, float]] = {}
        self._episodes: dict[str, ScanEpisode] = {}

    def observe_probe(self, src: str, dst: str, port: Optional[int], now: float) -> Optional[ScanEpisode]:
        """Anota un intento de conexión. Devuelve el escaneo si este intento lo confirma."""
        local = is_local_ip(dst)
        episode = self._active(src, now)
        if episode is not None and (local or dst in episode.hosts):
            self._extend(episode, dst, port)

        started: Optional[float] = None
        if port is not None:
            ports = self._reached(("ports", src, dst), port, self._port_threshold, now)
            if ports:
                started = min(ports.values())
                episode = self._confirm(src, started, now)
                episode.ports.update(p for p in ports if isinstance(p, int))
                episode.hosts.add(dst)
        if local or port in _SENSITIVE_PORTS:
            group = "lan" if local else port
            hosts = self._reached(("hosts", src, group), (dst, port), self._host_threshold, now, by_host=True)
            if hosts:
                started = min(hosts.values())
                episode = self._confirm(src, started, now)
                for host, host_port in hosts:  # type: ignore[misc]
                    self._extend(episode, host, host_port)
        return episode if started is not None else None

    def observe_arp_request(self, src: str, target: str, now: float) -> Optional[ScanEpisode]:
        episode = self._active(src, now)
        if episode is not None:
            self._extend(episode, target, None)
        targets = self._reached(("arp", src), target, self._arp_threshold, now)
        if not targets:
            return None
        episode = self._confirm(src, min(targets.values()), now)
        for host in targets:
            self._extend(episode, str(host), None)
        return episode

    def take_changed(self) -> list[ScanEpisode]:
        """Escaneos con novedades desde la última llamada."""
        changed = [e for e in self._episodes.values() if e.changed]
        for episode in changed:
            episode.changed = False
        return changed

    def is_scanning(self, src: str, dst: str, now: float) -> bool:
        """Indica si `dst` es uno de los equipos que `src` está escaneando."""
        episode = self._active(src, now)
        return episode is not None and dst in episode.hosts

    def cleanup(self, now: float) -> None:
        """Olvida lo que ya quedó fuera de la ventana."""
        cutoff = now - self._window
        self._recent = {k: seen for k, seen in self._recent.items() if max(seen.values()) >= cutoff}
        self._episodes = {
            src: e for src, e in self._episodes.items() if e.changed or now - e.last_seen <= self._quiet_after
        }

    def _reached(
        self, key: Hashable, item: Hashable, threshold: int, now: float, by_host: bool = False
    ) -> Optional[dict[Hashable, float]]:
        """Añade el elemento y devuelve los de la ventana si alcanzan el umbral."""
        if key not in self._recent and len(self._recent) >= _MAX_TRACKED:
            self._recent.clear()
        seen = self._recent.setdefault(key, {})
        if by_host:
            # Cuenta equipos distintos, no combinaciones de equipo y puerto.
            host = item[0]  # type: ignore[index]
            previous = next((other for other in seen if other[0] == host), None)  # type: ignore[index]
            if previous is not None:
                del seen[previous]
        seen[item] = now
        if len(seen) < threshold:
            return None
        recent = {k: ts for k, ts in seen.items() if ts >= now - self._window}
        if len(recent) < threshold:
            self._recent[key] = recent
            return None
        del self._recent[key]
        return recent

    def _active(self, src: str, now: float) -> Optional[ScanEpisode]:
        episode = self._episodes.get(src)
        return episode if episode is not None and now - episode.last_seen <= self._quiet_after else None

    def _confirm(self, src: str, started: float, now: float) -> ScanEpisode:
        episode = self._active(src, now)
        if episode is None:
            episode = self._episodes[src] = ScanEpisode(src, started, now)
        episode.last_seen = now
        episode.changed = True
        return episode

    @staticmethod
    def _extend(episode: ScanEpisode, host: str, port: Optional[int]) -> None:
        before = len(episode.hosts) + len(episode.ports)
        episode.hosts.add(host)
        if port is not None:
            episode.ports.add(port)
        if len(episode.hosts) + len(episode.ports) > before:
            episode.changed = True
