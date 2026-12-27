"""Mantiene al día la lista de subredes, en su propio hilo."""
import ipaddress
import threading
import time
from typing import Callable, Iterable, Optional

from lanmon.core.event_bus import EventBus
from lanmon.discovery.profiler import discover_local_subnets
from lanmon.discovery.subnets import (
    default_gateway,
    find_subnets,
    read_routes,
    trace_route,
    trace_target,
)
from lanmon.security.audit_log import AuditLogger
from lanmon.storage.db import Database

_REFRESH_EVERY = 30.0
_TRACE_EVERY = 3600.0


class SubnetService:
    def __init__(
        self,
        db: Database,
        event_bus: EventBus,
        approved: Iterable[str],
        remote_ips: Callable[[], Iterable[str]],
        audit_logger: Optional[AuditLogger] = None,
    ):
        self._db = db
        self._bus = event_bus
        self._approved = list(approved)
        self._remote_ips = remote_ips
        self._audit = audit_logger
        self._next_trace: dict[str, float] = {}
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="lanmon-subnets", daemon=True)
        self.gateway: Optional[str] = None

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread.is_alive():
            self._thread.join(timeout=3.0)

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                self.refresh()
            except Exception as exc:
                if self._audit is not None:
                    self._audit.log("subnet_discovery_failed", error=str(exc))
            self._stop.wait(_REFRESH_EVERY)

    def refresh(self) -> None:
        """Busca redes nuevas y sigue la ruta de las aprobadas."""
        routes = read_routes()
        self.gateway = default_gateway(routes)
        known = {row["cidr"] for row in self._db.get_subnets()}
        found = find_subnets(discover_local_subnets(), routes, self._remote_ips())
        for item in found:
            self._db.save_subnet(item.cidr, item.source, item.gateway, item.exact, time.time())
        added = sorted({item.cidr for item in found} - known)

        traced = False
        connected = {item.cidr for item in found if item.source == "interface"}
        for cidr in self._approved:
            if self._stop.is_set():
                return
            if cidr in connected or self._next_trace.get(cidr, 0.0) > time.monotonic():
                continue
            self._next_trace[cidr] = time.monotonic() + _TRACE_EVERY
            hops = trace_route(trace_target(cidr, self._devices_in(cidr)))
            if hops and not self._stop.is_set():
                self._db.save_subnet_route(cidr, hops, time.time())
                traced = True
        if (added or traced) and not self._stop.is_set():
            self._bus.publish("subnets.changed", {"added": added})

    def _devices_in(self, cidr: str) -> list[str]:
        network = ipaddress.IPv4Network(cidr)
        ips = (row["ip"] for row in self._db.get_last_known_devices(online_only=True))
        return [ip for ip in ips if ip and ipaddress.ip_address(ip) in network]
