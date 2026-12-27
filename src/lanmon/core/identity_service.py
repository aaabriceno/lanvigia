import queue
import threading
import time
from dataclasses import asdict
from typing import Any, Callable, Optional

from lanmon.core.event_bus import EventBus
from lanmon.discovery.identity import DeviceIdentity, identify_device
from lanmon.discovery.scanner import Device
from lanmon.discovery.services import scan_ports, service_name
from lanmon.security.audit_log import AuditLogger
from lanmon.storage.db import Database


# Un equipo que no respondió puede estar dormido: se reintenta antes que uno identificado.
_EMPTY_RETRY = 600.0


class AnalysisInProgress(RuntimeError):
    """El equipo ya se está analizando."""


class IdentityService:
    """Identifica equipos en su propio hilo para no retrasar el ciclo de escaneo."""

    def __init__(
        self,
        db: Database,
        event_bus: EventBus,
        audit_logger: Optional[AuditLogger] = None,
        identify: Optional[Callable[[str], DeviceIdentity]] = None,
        scan: Optional[Callable[..., list[int]]] = None,
        retry_after: float = 21600.0,
    ):
        self._db = db
        self._bus = event_bus
        self._audit = audit_logger
        self._identify = identify or identify_device
        self._scan = scan or scan_ports
        self._retry_after = retry_after

        self._queue: queue.Queue[Optional[tuple[str, str]]] = queue.Queue()
        self._lock = threading.Lock()
        self._next_attempt: dict[str, float] = {}
        self._analyzing: set[str] = set()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="lanmon-identity", daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._queue.put(None)
        if self._thread.is_alive():
            self._thread.join(timeout=3.0)

    def submit(self, devices: list[Device]) -> None:
        """Encola los equipos que no se han consultado en los últimos `retry_after` segundos."""
        now = time.monotonic()
        with self._lock:
            for dev in devices:
                if self._next_attempt.get(dev.mac, 0.0) > now:
                    continue
                self._next_attempt[dev.mac] = now + self._retry_after
                self._queue.put((dev.mac, dev.ip))

    def _run(self) -> None:
        while not self._stop.is_set():
            item = self._queue.get()
            if item is None or self._stop.is_set():
                return
            mac, ip = item
            try:
                found = self._identify(ip)
                self._save_identity(mac, found)
                if found == DeviceIdentity():
                    self._retry_soon(mac)
            except Exception as exc:
                self._retry_soon(mac)
                self._log("identity_failed", mac=mac, error=str(exc))

    def _retry_soon(self, mac: str) -> None:
        with self._lock:
            self._next_attempt[mac] = time.monotonic() + min(self._retry_after, _EMPTY_RETRY)

    def _save_identity(self, mac: str, found: DeviceIdentity) -> None:
        if self._stop.is_set() or found == DeviceIdentity():
            return
        self._db.save_identity(mac, found.name, found.source, found.model, found.manufacturer)
        self._bus.publish("device.identified", {"mac": mac})

    def analyze(self, mac: str, ip: str, ports: Optional[list[int]] = None) -> dict[str, Any]:
        """Escanea los puertos de un equipo (los recomendados si no se indican) y su identidad."""
        with self._lock:
            if mac in self._analyzing:
                raise AnalysisInProgress(mac)
            self._analyzing.add(mac)
        try:
            open_ports = self._scan(ip, ports=tuple(ports)) if ports else self._scan(ip)
            found = self._identify(ip)
            scanned_at = time.time()
            self._db.save_port_scan(mac, open_ports, scanned_at)
            self._save_identity(mac, found)
            self._log("device_analyzed", mac=mac, ip=ip, open_ports=open_ports)
            return {
                "mac": mac,
                "ip": ip,
                "services": [{"port": port, "service": service_name(port)} for port in open_ports],
                "scanned_at": scanned_at,
                "identity": asdict(found),
            }
        finally:
            with self._lock:
                self._analyzing.discard(mac)

    def _log(self, event: str, **fields: Any) -> None:
        if self._audit is not None:
            self._audit.log(event, **fields)
