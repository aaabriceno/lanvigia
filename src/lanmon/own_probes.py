"""Registro de las sondas que envía la propia app, para no confundirlas con un escaneo ajeno.

Antes se ignoraba todo lo que saliera de este equipo, y así pasaba inadvertido un escaneo
real lanzado desde él. Ahora solo se ignora lo que la app anotó justo antes de enviarlo.
"""
import threading
import time
from typing import Callable

_MAX_ENTRIES = 20_000
# Si el lector de paquetes se atrasa, no deben acumularse permisos sin límite.
_MAX_PENDING_ARP = 3


class OwnProbes:
    def __init__(self, ttl: float = 30.0, clock: Callable[[], float] = time.monotonic):
        self._ttl = ttl
        self._clock = clock
        self._lock = threading.Lock()
        self._ports: dict[tuple[str, int], float] = {}
        self._hosts: dict[str, float] = {}
        self._arp: dict[str, tuple[int, float]] = {}

    def note(self, ip: str, port: int) -> None:
        """Anota una conexión de la app. Llamar antes de enviarla."""
        now = self._clock()
        with self._lock:
            self._ports[(ip, port)] = now
            self._hosts[ip] = now
            if len(self._ports) > _MAX_ENTRIES:
                self._ports = {k: ts for k, ts in self._ports.items() if now - ts <= self._ttl}
                self._hosts = {k: ts for k, ts in self._hosts.items() if now - ts <= self._ttl}

    def note_arp(self, ip: str) -> None:
        """Anota una pregunta ARP de la app. Llamar antes de enviarla."""
        now = self._clock()
        with self._lock:
            count, ts = self._arp.get(ip, (0, now))
            if now - ts > self._ttl:
                count = 0
            self._arp[ip] = (min(count + 1, _MAX_PENDING_ARP), now)

    def is_own(self, ip: str, port: int) -> bool:
        with self._lock:
            ts = self._ports.get((ip, port))
        return ts is not None and self._clock() - ts <= self._ttl

    def take_arp(self, ip: str) -> bool:
        """Indica si la app hizo esta pregunta. Cada anotación vale para una sola."""
        now = self._clock()
        with self._lock:
            # Conectar con un equipo obliga al sistema a preguntar antes por su MAC.
            if now - self._hosts.get(ip, float("-inf")) <= self._ttl:
                return True
            count, ts = self._arp.pop(ip, (0, now))
            if count == 0 or now - ts > self._ttl:
                return False
            if count > 1:
                self._arp[ip] = (count - 1, ts)
            return True


# Lo comparten los escáneres (que anotan) y el analizador (que consulta).
PROBES = OwnProbes()
