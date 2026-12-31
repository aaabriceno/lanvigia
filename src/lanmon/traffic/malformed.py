"""Paquetes que ningún programa normal envía: los usan algunos escaneos y ataques."""
from dataclasses import dataclass, field
from typing import Optional

_WINDOW = 60.0
_THRESHOLD = 3  # uno suelto puede ser un paquete dañado por el camino
_QUIET_AFTER = 600.0
_MAX_SOURCES = 5_000  # el origen se puede falsificar


@dataclass
class MalformedSource:
    first_seen: float
    last_seen: float
    count: int = 0
    kinds: dict[str, int] = field(default_factory=dict)
    targets: set[str] = field(default_factory=set)


class MalformedMonitor:
    """Reúne los paquetes imposibles por equipo de origen. No es seguro entre hilos."""

    def __init__(self) -> None:
        self._sources: dict[str, MalformedSource] = {}

    def observe(self, src: str, dst: str, kind: str, now: float) -> Optional[MalformedSource]:
        """Anota el paquete y devuelve su origen si ya son varios seguidos."""
        source = self._sources.get(src)
        confirmed = source is not None and source.count >= _THRESHOLD
        if source is None or now - source.last_seen > (_QUIET_AFTER if confirmed else _WINDOW):
            if source is None and len(self._sources) >= _MAX_SOURCES:
                self._sources.clear()
            source = self._sources[src] = MalformedSource(now, now)
        source.last_seen = now
        source.count += 1
        source.kinds[kind] = source.kinds.get(kind, 0) + 1
        if len(source.targets) < 50:
            source.targets.add(dst)
        return source if source.count >= _THRESHOLD else None

    def cleanup(self, now: float) -> None:
        self._sources = {ip: s for ip, s in self._sources.items() if now - s.last_seen <= _QUIET_AFTER}
