"""Aprende cuánto usa la red cada equipo y detecta cuándo se sale de lo habitual.

Compara la hora en curso con las anteriores del mismo equipo. Lo que ya pasó cuenta como
habitual desde la hora siguiente, así que un cambio normal no avisa para siempre.
"""
import time
from dataclasses import dataclass
from functools import lru_cache
from typing import Any, Iterable, Literal, Optional

LEARNING_DAYS = 5
HISTORY_DAYS = 30
_MB = 1024 * 1024
_MIN_UPLOAD = 100 * _MB
_UPLOAD_FACTOR = 3
_MIN_ODD_HOUR = 50 * _MB
_QUIET_HOUR = 1 * _MB


@dataclass(frozen=True)
class UsageFinding:
    kind: Literal["upload", "hour"]
    current: int  # bytes de la hora en curso
    usual: int  # lo máximo visto hasta ahora en una hora


@lru_cache(maxsize=4096)
def _local(hour: int) -> tuple[int, int]:
    """(día, hora del reloj) en la hora local, para una hora contada desde 1970."""
    moment = time.localtime(hour * 3600)
    return moment.tm_year * 1000 + moment.tm_yday, moment.tm_hour


class UsageMonitor:
    """Bytes recibidos y enviados por equipo (MAC) y hora. No es seguro entre hilos."""

    def __init__(self) -> None:
        self._hours: dict[str, dict[int, tuple[int, int]]] = {}
        # Horas con el monitor encendido: si estaba apagado, no se sabe si el equipo descansaba.
        self._observed: set[int] = set()

    def load(self, rows: Iterable[tuple[str, int, int, int]]) -> None:
        """Reemplaza lo aprendido por las filas (mac, hora, recibido, enviado)."""
        self._hours, self._observed = {}, set()
        for mac, hour, rx, tx in rows:
            self._hours.setdefault(mac, {})[hour] = (rx, tx)
            self._observed.add(hour)

    def add(self, mac: str, rx: int, tx: int, now: float) -> tuple[int, int, int]:
        """Suma tráfico y devuelve (hora, recibido, enviado) con el total de la hora."""
        hour = int(now // 3600)
        if hour not in self._observed:
            self._observed.add(hour)
            self._forget(hour - HISTORY_DAYS * 24)
        hours = self._hours.setdefault(mac, {})
        old_rx, old_tx = hours.get(hour, (0, 0))
        hours[hour] = (old_rx + rx, old_tx + tx)
        return hour, old_rx + rx, old_tx + tx

    def check(self, mac: str, now: float) -> Optional[UsageFinding]:
        current = int(now // 3600)
        hours = self._hours.get(mac, {})
        rx, tx = hours.get(current, (0, 0))
        if tx < _MIN_UPLOAD and rx + tx < _MIN_ODD_HOUR:  # lo normal: ni se compara
            return None
        past = {h: used for h, used in hours.items() if h < current}
        if len({_local(h)[0] for h in past} - {_local(current)[0]}) < LEARNING_DAYS:
            return None

        usual_tx = max(used[1] for used in past.values())
        if tx >= _MIN_UPLOAD and tx >= usual_tx * _UPLOAD_FACTOR:
            return UsageFinding("upload", tx, usual_tx)

        clock, first = _local(current)[1], min(past)
        same_hour = [h for h in self._observed if first <= h < current and _local(h)[1] == clock]
        usual = max((sum(past.get(h, (0, 0))) for h in same_hour), default=0)
        if len(same_hour) >= LEARNING_DAYS and rx + tx >= _MIN_ODD_HOUR and usual < _QUIET_HOUR:
            return UsageFinding("hour", rx + tx, usual)
        return None

    def profile(self, mac: str, now: float) -> dict[str, Any]:
        """Cuánto se ha aprendido de un equipo, para mostrarlo."""
        current = int(now // 3600)
        past = {h: used for h, used in self._hours.get(mac, {}).items() if h < current}
        days = len({_local(h)[0] for h in past} - {_local(current)[0]})
        return {
            "days": min(days, LEARNING_DAYS),
            "days_needed": LEARNING_DAYS,
            "max_upload": max((used[1] for used in past.values()), default=0),
        }

    def _forget(self, oldest: int) -> None:
        self._observed = {h for h in self._observed if h >= oldest}
        self._hours = {
            mac: kept
            for mac, hours in self._hours.items()
            if (kept := {h: used for h, used in hours.items() if h >= oldest})
        }
