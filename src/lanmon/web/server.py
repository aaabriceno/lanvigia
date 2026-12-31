import argparse
import asyncio
import hmac
import ipaddress
import json
import logging
import os
import secrets
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Literal, Optional
from urllib.parse import urlparse

import uvicorn
from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from lanmon import __version__
from lanmon.core.engine import EngineCycleSnapshot, LanMonitorEngine
from lanmon.core.event_bus import BusMessage, EventBus
from lanmon.core.factory import default_engine_factory
from lanmon.core.identity_service import AnalysisInProgress, IdentityService
from lanmon.core.notifier import Notifier, NotifyError
from lanmon.core.subnet_service import SubnetService
from lanmon.discovery.profiler import COMMON_PROFILE_PORTS, discover_local_subnets, is_randomized_mac
from lanmon.discovery.scanner import (
    Device,
    validate_subnet,
)
from lanmon.discovery.services import SERVICE_NAMES, service_name
from lanmon.program_check import check_program
from lanmon.programs import ProgramsUnavailable, read_programs
from lanmon.security.keyring_store import (
    KeyManager,
    get_default_audit_log_path,
    get_default_db_path,
)
from lanmon.security.privileges import (
    find_capture_helper,
    get_privilege_status,
    prevent_privilege_escalation,
    request_capture_permission,
)
from lanmon.storage.db import Database
from lanmon.traffic.sniffer import Sniffer, TrafficStats
from lanmon.web.settings_store import (
    DEFAULT_SETTINGS,
    SCAN_PROFILES,
    SECTIONS,
    SettingsStore,
    validate_changes,
)
from lanmon.web.system_font import desktop_font
from lanmon.web.subnet_view import subnet_state
from lanmon.web.ui_prefs import UiPrefsStore


def _resolve_static_dir() -> Path:
    """Resuelve la carpeta de assets estáticos incluso empaquetada con PyInstaller."""
    import sys

    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        candidate = Path(sys._MEIPASS) / "lanmon" / "web" / "static"  # type: ignore[attr-defined]
        if candidate.exists():
            return candidate
    return Path(__file__).resolve().parent / "static"


@dataclass
class WebAppConfig:
    """Configuración inicial para el servidor web / aplicación híbrida."""

    db_path: str = field(default_factory=lambda: str(get_default_db_path()))
    audit_log_path: str = field(default_factory=lambda: str(get_default_audit_log_path()))
    interface: Optional[str] = None
    subnets: list[str] = field(default_factory=list)
    l3_subnets: list[str] = field(default_factory=list)
    interval: float = 10.0
    profile_ports: bool = False
    scan_ports: list[int] = field(default_factory=list)
    remote_in_background: bool = True
    host: str = "127.0.0.1"
    port: int = 8420
    session_token: str = field(default_factory=lambda: secrets.token_urlsafe(32))


class UnlockRequest(BaseModel):
    key: str = Field(..., min_length=4, max_length=512)
    remember: bool = False


class AutoUnlockRequest(BaseModel):
    remember: bool = True


class ConfigUpdateRequest(BaseModel):
    interval: Optional[float] = Field(default=None, ge=2.0, le=3600.0)
    profile_ports: Optional[bool] = None
    l3_subnets: Optional[list[str]] = None


class AnalyzeRequest(BaseModel):
    mac: str = Field(..., min_length=1, max_length=64)
    # Solo desempata cuando una misma MAC responde por varias IP; nunca se usa si no coincide.
    ip: Optional[str] = Field(default=None, max_length=45)


class ProgramRequest(BaseModel):
    path: str = Field(min_length=1, max_length=4096)


class LabelRequest(BaseModel):
    mac: str = Field(..., min_length=1, max_length=64)
    alias: Optional[str] = Field(default=None, max_length=60)
    is_known: bool = False


class SubnetRequest(BaseModel):
    cidr: str = Field(..., max_length=18)
    action: Literal["scan", "stop", "ignore", "restore"]


class ResetRequest(BaseModel):
    section: str = Field(..., max_length=32)


class NotifySecretRequest(BaseModel):
    channel: Literal["email", "webhook"]
    value: str = Field(..., max_length=2048)


class NotifyTestRequest(BaseModel):
    channel: Literal["email", "webhook"]


class ClearHistoryRequest(BaseModel):
    confirm: bool = False


class WindowRequest(BaseModel):
    action: Literal["hide", "quit"]


class SaveFileRequest(BaseModel):
    kind: Literal["report", "settings"]


# Ajustes que además forman parte de la configuración del motor.
logger = logging.getLogger(__name__)

_ALERTS_EVERY = 2.0  # segundos
_ENGINE_SETTINGS = ("interval", "profile_ports", "scan_ports", "l3_subnets")
_PURGE_EVERY_SECONDS = 3600.0


class DeviceActionError(Exception):
    """Acción sobre un dispositivo que no se puede completar, con su código HTTP."""

    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


class UiPrefsRequest(BaseModel):
    sidebar_w: Optional[float] = None
    inspector_w: Optional[float] = None
    dock_h: Optional[float] = None
    ui_scale: Optional[float] = None


EngineFactory = Callable[[WebAppConfig, str, EventBus], tuple[LanMonitorEngine, str]]


def _parse_ports(raw: Any) -> list[int]:
    """Lee una lista de puertos guardada como JSON; un valor dañado equivale a ninguno."""
    try:
        return [int(port) for port in json.loads(raw)] if raw else []
    except (TypeError, ValueError):
        return []


def _identity_fields(
    row: dict[str, Any],
    ip: str,
    hostname: Optional[str],
    vendor: Optional[str],
    ports: list[int],
) -> dict[str, Any]:
    """Campos de identidad y servicios comunes a equipos activos e históricos."""
    open_ports = sorted(set(ports) | set(_parse_ports(row.get("scanned_ports"))))
    names = (
        row.get("alias"),
        hostname,
        row.get("discovered_name"),
        row.get("model"),
        row.get("manufacturer"),
        vendor,
        ip,
    )
    return {
        "display_name": next((name for name in names if name), ip),
        "alias": row.get("alias"),
        "is_known": bool(row.get("is_known")),
        "discovered_name": row.get("discovered_name"),
        "name_source": row.get("name_source"),
        "model": row.get("model"),
        "manufacturer": row.get("manufacturer"),
        "open_ports": open_ports,
        "services": [{"port": port, "service": service_name(port)} for port in open_ports],
        "scanned_at": row.get("scanned_at"),
    }


class LanMonitorSessionManager:
    """Gestiona el ciclo de vida del motor, desbloqueo cifrado y cola de eventos en tiempo real."""

    def __init__(
        self,
        config: WebAppConfig,
        key_manager: Optional[KeyManager] = None,
        engine_factory: Optional[EngineFactory] = None,
    ):
        self.config = config
        self.key_manager = key_manager or KeyManager()
        self.engine_factory = engine_factory or default_engine_factory

        self.settings = SettingsStore(Path(config.db_path).parent / "settings.json")
        self.notifier = Notifier(self.settings.load, self.key_manager)
        self._load_engine_settings()
        # La ventana de escritorio lo reemplaza por su diálogo nativo de guardado.
        self.choose_save_path: Optional[Callable[[str], Optional[str]]] = None
        # También la pone la ventana: esconderse o salir con los atajos de teclado.
        self.window_action: Optional[Callable[[str], None]] = None
        self._next_purge = 0.0

        self._lock = threading.RLock()
        self._restart_lock = threading.Lock()
        self._engine: Optional[LanMonitorEngine] = None
        self._identity: Optional[IdentityService] = None
        self._event_bus: Optional[EventBus] = None
        self._unsubscribe_bus: Optional[Callable[[], None]] = None
        self._capture_mode: str = "l3_unprivileged"
        self._capture_request = threading.Lock()
        self._db_key: Optional[str] = None
        self._running = False
        self._scanning_now = False
        self._last_error: Optional[str] = None

        self._subnets: Optional[SubnetService] = None

        self._stop_event = threading.Event()
        self._scan_trigger = threading.Event()
        self._worker_thread: Optional[threading.Thread] = None
        self._alerts_thread: Optional[threading.Thread] = None

        self._ws_queues: set[tuple[asyncio.AbstractEventLoop, asyncio.Queue[dict[str, Any]]]] = set()
        self._ws_lock = threading.Lock()

    def _load_engine_settings(self) -> None:
        """Aplica lo guardado, salvo lo que se indicó de otra forma por línea de comandos."""
        stored = self.settings.load()
        for key in _ENGINE_SETTINGS:
            if getattr(self.config, key) == DEFAULT_SETTINGS[key]:
                setattr(self.config, key, stored[key])

    def get_settings(self) -> dict[str, Any]:
        """Ajustes guardados con los valores de escaneo que están realmente en uso."""
        settings = self.settings.load()
        for key in _ENGINE_SETTINGS:
            settings[key] = getattr(self.config, key)
        profile = SCAN_PROFILES.get(settings["scan_profile"])
        if profile and any(settings[key] != value for key, value in profile.items()):
            settings["scan_profile"] = "custom"
        return settings

    def apply_settings(self, changes: Any) -> dict[str, Any]:
        clean = validate_changes(changes)
        engine_changes = {key: clean[key] for key in _ENGINE_SETTINGS if key in clean}
        if engine_changes:
            self.update_config(**engine_changes)
        self.settings.update(clean)
        if any(key.startswith("notify_") for key in clean):
            self.notifier.config_changed()
        if clean.keys() & {"port_watch", "port_rules", "dns_servers"}:
            with self._lock:
                if self._engine is not None:
                    self._apply_traffic_rules(self._engine)
        if "retention_days" in clean:
            with self._lock:
                engine = self._engine
            if engine is not None:
                self._next_purge = 0.0
                self._purge_if_due(engine)
        return self.get_settings()

    def _apply_traffic_rules(self, engine: LanMonitorEngine) -> None:
        stored = self.settings.load()
        engine.analyzer.set_port_policy(stored["port_rules"], stored["port_watch"])
        engine.analyzer.set_trusted_dns(stored["dns_servers"])

    def dns_servers(self) -> list[dict[str, Any]]:
        with self._lock:
            engine = self._engine
        return engine.analyzer.dns_servers() if engine is not None else []

    def programs(self, with_sites: bool = True) -> list[dict[str, Any]]:
        """Programas de esta computadora que usan la red ahora mismo."""
        with self._lock:
            engine = self._engine
        if engine is None:
            raise DeviceActionError(409, "El monitor está bloqueado.")

        def find_domains(ips: list[str]) -> dict[str, str]:
            try:
                return engine.db.get_domains_for_ips(ips)
            except Exception:  # la base puede cerrarse mientras tanto: se muestran solo las IP
                return {}

        try:
            return [asdict(program) for program in read_programs(find_domains=find_domains if with_sites else None)]
        except ProgramsUnavailable as exc:
            raise DeviceActionError(503, str(exc)) from exc

    def verify_program(self, path: str) -> dict[str, Any]:
        """Comprueba un programa de la lista. No acepta otros archivos."""
        found = next((p for p in self.programs(with_sites=False) if p["path"] == path), None)
        if found is None:
            raise DeviceActionError(404, "Ese programa ya no está usando la red.")
        return asdict(check_program(path, tuple(found["pids"])))

    def clear_history(self) -> int:
        with self._lock:
            if self._engine is None:
                raise DeviceActionError(409, "Desbloquea la base de datos primero.")
            engine = self._engine
        deleted = engine.purge_history()
        if engine.audit_logger is not None:
            engine.audit_logger.log("history_cleared", rows=deleted)
        return deleted

    def _purge_if_due(self, engine: LanMonitorEngine) -> None:
        """Aplica el límite de días elegido, como mucho una vez por hora."""
        days = self.settings.load()["retention_days"]
        if not days or time.monotonic() < self._next_purge:
            return
        self._next_purge = time.monotonic() + _PURGE_EVERY_SECONDS
        engine.purge_history(before=time.time() - days * 86400)

    def try_auto_unlock(self) -> bool:
        """Intenta desbloquear automáticamente usando LANMON_DB_KEY o el llavero del SO."""
        auto_key = self.key_manager.resolve_automatic_key()
        if not auto_key:
            return False
        ok, _msg = self.unlock(auto_key, remember=False)
        return ok

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            db_exists = Path(self.config.db_path).exists()
            priv = get_privilege_status()
            return {
                "unlocked": self._engine is not None,
                "running": self._running,
                "scanning": self._scanning_now,
                "db_exists": db_exists,
                "db_path": self.config.db_path,
                "version": __version__,
                "keyring_available": self.key_manager.keyring_available(),
                "has_saved_key": self.key_manager.load_keyring_key() is not None,
                "capture_mode": self._capture_mode if self._engine else priv["capture_mode"],
                "security": priv,
                "last_error": self._last_error,
                "config": {
                    "interval": self.config.interval,
                    "profile_ports": self.config.profile_ports,
                    "subnets": list(self.config.subnets),
                    "l3_subnets": list(self.config.l3_subnets),
                    "interface": self.config.interface,
                },
            }

    def unlock(self, key: str, remember: bool = False) -> tuple[bool, str]:
        with self._lock:
            if self._engine is not None:
                return True, "ok"

            ok, msg = KeyManager.verify_or_initialize_database(self.config.db_path, key)
            if not ok:
                self._last_error = msg
                return False, msg

            if remember:
                self.key_manager.save_keyring_key(key)

            self._start_engine_locked(key)
            return True, "ok"

    def generate_and_unlock(self, remember: bool = True) -> tuple[bool, str]:
        with self._lock:
            if Path(self.config.db_path).exists():
                return (
                    False,
                    "La base de datos ya existe. Ingresa tu clave actual para descifrarla.",
                )
            generated = KeyManager.generate_secure_key()
            ok, msg = self.unlock(generated, remember=remember)
            return ok, msg

    def _start_engine_locked(self, key: str) -> None:
        bus = EventBus()
        engine, mode = self.engine_factory(self.config, key, bus)
        self._event_bus = bus
        self._engine = engine
        self._apply_traffic_rules(engine)
        self._capture_mode = mode
        self._db_key = key
        self._last_error = None
        self._identity = IdentityService(db=engine.db, event_bus=bus, audit_logger=engine.audit_logger)
        self._identity.start()
        self._subnets = SubnetService(
            db=engine.db,
            event_bus=bus,
            approved=self.config.l3_subnets,
            remote_ips=engine.sniffer.get_remote_ips,
            audit_logger=engine.audit_logger,
        )
        self._subnets.start()
        self._unsubscribe_bus = bus.subscribe("*", self._on_bus_message)
        bus.subscribe("anomaly.detected", lambda msg: self.notifier.on_alert(msg.payload))

        if mode == "l2_raw":
            try:
                engine.start()
            except Exception as exc:
                self._last_error = f"Sniffer pasivo deshabilitado ({exc}); operando en modo L3."
                self._capture_mode = "l3_unprivileged"

        # Cada hilo tiene sus propias señales: uno anterior que tarde en salir no puede
        # revivir cuando arranca el siguiente.
        self._stop_event = threading.Event()
        self._scan_trigger = threading.Event()
        self._scan_trigger.set()
        self._running = True
        self._worker_thread = threading.Thread(
            target=self._run_loop,
            args=(engine, self._stop_event, self._scan_trigger),
            name="lanmon-engine-loop",
            daemon=True,
        )
        self._worker_thread.start()
        self._alerts_thread = threading.Thread(
            target=self._run_alerts, args=(engine, self._stop_event), name="lanmon-alerts", daemon=True
        )
        self._alerts_thread.start()

    def stop(self) -> None:
        """Detiene el motor. No debe llamarse con self._lock tomado: el hilo lo necesita para salir."""
        thread_to_join: Optional[threading.Thread] = None
        with self._lock:
            self._running = False
            self._stop_event.set()
            self._scan_trigger.set()
            thread_to_join = self._worker_thread
            self._worker_thread = None
            alerts_thread = self._alerts_thread
            self._alerts_thread = None

        if thread_to_join is not None and thread_to_join.is_alive():
            thread_to_join.join(timeout=3.0)
        if alerts_thread is not None and alerts_thread.is_alive():
            alerts_thread.join(timeout=3.0)

        with self._lock:
            if self._unsubscribe_bus is not None:
                try:
                    self._unsubscribe_bus()
                except Exception:
                    pass
                self._unsubscribe_bus = None
            # Antes que el motor: escribe en la misma base de datos.
            if self._identity is not None:
                self._identity.stop()
                self._identity = None
            if self._subnets is not None:
                self._subnets.stop()
                self._subnets = None
            if self._engine is not None:
                try:
                    self._engine.stop()
                except Exception:
                    pass
                self._engine = None
            self._db_key = None

    def _automatic_subnets(self) -> list[str]:
        """Redes que el motor escanea sin que el usuario las haya añadido."""
        if self.config.subnets:
            return list(self.config.subnets)
        ifaces = [i for i in discover_local_subnets() if self.config.interface in (None, i.name)]
        return [iface.subnet for iface in ifaces[:1]]

    def update_subnet(self, cidr: str, action: str) -> None:
        """Aplica la decisión del usuario sobre una subred encontrada."""
        with self._lock:
            if self._engine is None:
                raise DeviceActionError(409, "Desbloquea la base de datos primero.")
            db = self._engine.db
            approved = list(self.config.l3_subnets)
        if cidr not in approved and all(row["cidr"] != cidr for row in db.get_subnets()):
            raise DeviceActionError(404, "Subred desconocida.")
        if action in ("ignore", "restore"):
            db.set_subnet_ignored(cidr, action == "ignore")
            return
        if action == "scan" and cidr not in approved:
            db.set_subnet_ignored(cidr, False)
            approved.append(cidr)
        elif action == "stop" and cidr in approved:
            approved.remove(cidr)
        try:
            self.apply_settings({"l3_subnets": approved})
        except ValueError as exc:
            raise DeviceActionError(400, str(exc)) from exc

    def trigger_scan_now(self) -> bool:
        with self._lock:
            if self._engine is None:
                return False
            self._scan_trigger.set()
            return True

    def _is_monitored(self, ip: str) -> bool:
        subnets = list(self.config.subnets) or [
            iface.subnet
            for iface in discover_local_subnets()
            if self.config.interface in (None, iface.name)
        ]
        address = ipaddress.ip_address(ip)
        return any(
            address in ipaddress.ip_network(subnet, strict=False)
            for subnet in subnets + list(self.config.l3_subnets)
        )

    def _find_device_locked(self, mac: str) -> dict[str, Any]:
        """Busca el equipo sin distinguir mayúsculas. Requiere self._lock."""
        if self._engine is None:
            raise DeviceActionError(409, "Desbloquea la base de datos primero.")
        for row in self._engine.db.get_last_known_devices():
            if row["mac"].lower() == mac.lower():
                return row
        raise DeviceActionError(404, "Dispositivo desconocido.")

    def analyze_device(self, mac: str, ip: Optional[str] = None) -> dict[str, Any]:
        """Analiza los puertos de un equipo conocido, usando la IP que tiene ahora."""
        with self._lock:
            row = self._find_device_locked(mac)
            identity = self._identity
            snapshot = self._engine.last_snapshot
            live_ips = {d.ip for d in snapshot.devices if d.mac == row["mac"]} if snapshot else set()
        target = ip if ip in live_ips else row["ip"]
        if not row["is_online"] or not row["ip"]:
            raise DeviceActionError(409, "El dispositivo está desconectado.")
        if not self._is_monitored(target):
            raise DeviceActionError(409, "El dispositivo no pertenece a una red monitoreada.")
        # Sin self._lock: el sondeo tarda segundos y la interfaz debe seguir respondiendo.
        try:
            return identity.analyze(row["mac"], target, self.settings.load()["analyze_ports"])
        except AnalysisInProgress as exc:
            raise DeviceActionError(409, "Este dispositivo ya se está analizando.") from exc
        except Exception as exc:
            raise DeviceActionError(500, f"No se pudo completar el análisis: {exc}") from exc

    def label_device(self, mac: str, alias: Optional[str], is_known: bool) -> None:
        clean_alias = " ".join((alias or "").split()) or None
        with self._lock:
            row = self._find_device_locked(mac)
            self._engine.db.set_device_label(row["mac"], clean_alias, is_known)

    def update_config(
        self,
        interval: Optional[float] = None,
        profile_ports: Optional[bool] = None,
        l3_subnets: Optional[list[str]] = None,
        scan_ports: Optional[list[int]] = None,
    ) -> dict[str, Any]:
        if l3_subnets is not None:
            for sub in l3_subnets:
                if not validate_subnet(sub):
                    raise ValueError(f"Subred L3 inválida o rango no permitido: {sub}")

        with self._restart_lock:
            with self._lock:
                needs_rebuild = False
                if interval is not None:
                    self.config.interval = float(interval)
                if profile_ports is not None and profile_ports != self.config.profile_ports:
                    self.config.profile_ports = bool(profile_ports)
                    needs_rebuild = True
                if scan_ports is not None and list(scan_ports) != self.config.scan_ports:
                    self.config.scan_ports = list(scan_ports)
                    needs_rebuild = needs_rebuild or self.config.profile_ports
                if l3_subnets is not None and list(l3_subnets) != self.config.l3_subnets:
                    self.config.l3_subnets = list(l3_subnets)
                    needs_rebuild = True
                saved_key = self._db_key if self._engine is not None else None
                self._scan_trigger.set()

            if needs_rebuild and saved_key is not None:
                self._rebuild_engine(saved_key)

            return self.get_status()

    def _rebuild_engine(self, key: str) -> None:
        """Reinicia el motor con la configuración actual. Requiere self._restart_lock."""
        self.stop()
        with self._lock:
            if self._engine is None:
                self._start_engine_locked(key)

    def enable_capture(self) -> dict[str, str]:
        """Pide permiso para medir tráfico y, si se concede, reinicia el motor para usarlo."""
        if not self._capture_request.acquire(blocking=False):
            raise DeviceActionError(409, "Ya hay una solicitud de permiso abierta.")
        try:
            result, message = request_capture_permission()
            if result == "granted":
                with self._restart_lock:
                    with self._lock:
                        key = self._db_key if self._engine is not None else None
                    if key is not None:
                        self._rebuild_engine(key)
            return {"result": result, "message": message}
        finally:
            self._capture_request.release()

    def _run_loop(
        self, engine: LanMonitorEngine, stop_event: threading.Event, scan_trigger: threading.Event
    ) -> None:
        while not stop_event.is_set():
            scan_trigger.wait(timeout=max(2.0, float(self.config.interval)))
            if stop_event.is_set():
                break
            scan_trigger.clear()

            with self._lock:
                self._scanning_now = True

            try:
                engine.run_once()
                self._purge_if_due(engine)
            except Exception as exc:
                with self._lock:
                    self._last_error = str(exc)
                self._broadcast_ws({"type": "scan.error", "error": str(exc), "timestamp": time.time()})
            finally:
                with self._lock:
                    self._scanning_now = False

    def _run_alerts(self, engine: LanMonitorEngine, stop_event: threading.Event) -> None:
        """Un escaneo tarda; los avisos no deben esperarlo."""
        while not stop_event.wait(_ALERTS_EVERY):
            try:
                engine.flush_alerts()
            except Exception as exc:
                logger.warning("No se pudieron guardar los avisos: %s", exc)

    def _on_bus_message(self, msg: BusMessage) -> None:
        payload: Any = msg.payload
        if msg.topic == "cycle.completed":
            identity = self._identity
            if identity is not None:
                # El equipo propio no necesita consultarse a sí mismo.
                identity.submit([d for d in msg.payload.devices if d.device_type != "Monitor Host"])
            payload = {"timestamp": msg.timestamp}
        elif hasattr(payload, "__dict__"):
            payload = {
                k: v
                for k, v in payload.__dict__.items()
                if isinstance(v, (str, int, float, bool, list, dict, tuple, type(None)))
            }
        self._broadcast_ws(
            {
                "type": msg.topic,
                "timestamp": msg.timestamp,
                "payload": payload,
            }
        )

    def register_ws(self, loop: asyncio.AbstractEventLoop, queue: asyncio.Queue[dict[str, Any]]) -> None:
        with self._ws_lock:
            self._ws_queues.add((loop, queue))

    def unregister_ws(self, loop: asyncio.AbstractEventLoop, queue: asyncio.Queue[dict[str, Any]]) -> None:
        with self._ws_lock:
            self._ws_queues.discard((loop, queue))

    def _broadcast_ws(self, message: dict[str, Any]) -> None:
        with self._ws_lock:
            targets = list(self._ws_queues)
        for loop, queue in targets:
            try:
                if not loop.is_closed():
                    loop.call_soon_threadsafe(queue.put_nowait, message)
            except Exception:
                pass

    def get_dashboard_state(self) -> dict[str, Any]:
        with self._lock:
            status = self.get_status()
            if self._engine is None:
                return {
                    "unlocked": False,
                    "status": status,
                    "devices": [],
                    "topology": {"nodes": [], "edges": []},
                    "summary": {
                        "total_bytes": 0,
                        "total_packets": 0,
                        "rx_bytes": 0,
                        "tx_bytes": 0,
                        "protocol_breakdown": {},
                        "top_talkers": [],
                        "active_conversations": [],
                        "connections": [],
                        "behavior_by_ip": {},
                    },
                    "events": [],
                    "alerts": [],
                    "dns_queries": [],
                    "traffic_history": [],
                }

            engine = self._engine
            snapshot: Optional[EngineCycleSnapshot] = engine.last_snapshot
            db = engine.db

            db_devices = db.get_last_known_devices(online_only=False)
            db_by_mac = {row["mac"]: row for row in db_devices}
            live_by_ip: dict[str, Device] = {d.ip: d for d in snapshot.devices} if snapshot else {}
            traffic_map: dict[str, TrafficStats] = snapshot.traffic if snapshot else {}
            behavior_map = snapshot.summary.behavior_by_ip if snapshot else {}
            ipv6_map = engine.sniffer.ipv6_addresses()

            enriched_devices: list[dict[str, Any]] = []
            seen_macs: set[str] = set()

            # 1. Dispositivos del snapshot actual + metadata persistente de DB
            if snapshot:
                for dev in snapshot.devices:
                    seen_macs.add(dev.mac)
                    db_row = db_by_mac.get(dev.mac, {})
                    stat = traffic_map.get(dev.ip)
                    enriched_devices.append(
                        {
                            "ip": dev.ip,
                            "ipv6": ipv6_map.get(dev.mac, []),
                            "mac": dev.mac,
                            "hostname": dev.hostname or db_row.get("hostname"),
                            "vendor": dev.vendor or db_row.get("vendor"),
                            "subnet": dev.subnet or db_row.get("subnet"),
                            "device_type": dev.device_type or db_row.get("device_type") or "Unknown",
                            "os_guess": dev.os_guess or db_row.get("os_guess"),
                            **_identity_fields(
                                db_row,
                                dev.ip,
                                dev.hostname or db_row.get("hostname"),
                                dev.vendor or db_row.get("vendor"),
                                list(dev.open_ports),
                            ),
                            "latency_ms": dev.latency_ms,
                            "discovery_method": dev.discovery_method,
                            "is_randomized_mac": is_randomized_mac(dev.mac),
                            "is_online": True,
                            "first_seen": db_row.get("first_seen", snapshot.timestamp),
                            "last_seen": db_row.get("last_seen", snapshot.timestamp),
                            "rx_bytes": stat.rx_bytes if stat else 0,
                            "tx_bytes": stat.tx_bytes if stat else 0,
                            "total_bytes": stat.bytes_count if stat else 0,
                            "rx_packets": stat.rx_packets if stat else 0,
                            "tx_packets": stat.tx_packets if stat else 0,
                            "protocols": dict(stat.protocols) if stat else {},
                            "top_peers": sorted(
                                ({"ip": p, "bytes": b} for p, b in (stat.peers.items() if stat else ())),
                                key=lambda x: x["bytes"],
                                reverse=True,
                            )[:5],
                            "behavior": behavior_map.get(dev.ip, "Idle"),
                            "usage": engine.analyzer.usage_profile(dev.mac),
                        }
                    )

            # 2. Dispositivos históricos/offline en DB no presentes en el último barrido
            for row in db_devices:
                if row["mac"] in seen_macs:
                    continue
                stat = traffic_map.get(row["ip"])
                enriched_devices.append(
                    {
                        "ip": row["ip"],
                        "ipv6": ipv6_map.get(row["mac"], []),
                        "mac": row["mac"],
                        "hostname": row.get("hostname"),
                        "vendor": row.get("vendor"),
                        "subnet": row.get("subnet"),
                        "device_type": row.get("device_type") or "Unknown",
                        "os_guess": row.get("os_guess"),
                        **_identity_fields(
                            row,
                            row["ip"],
                            row.get("hostname"),
                            row.get("vendor"),
                            _parse_ports(row.get("open_ports")),
                        ),
                        "latency_ms": None,
                        "discovery_method": "history",
                        "is_randomized_mac": is_randomized_mac(row["mac"]),
                        "is_online": bool(row.get("is_online")),
                        "first_seen": row.get("first_seen"),
                        "last_seen": row.get("last_seen"),
                        "rx_bytes": stat.rx_bytes if stat else 0,
                        "tx_bytes": stat.tx_bytes if stat else 0,
                        "total_bytes": stat.bytes_count if stat else 0,
                        "rx_packets": stat.rx_packets if stat else 0,
                        "tx_packets": stat.tx_packets if stat else 0,
                        "protocols": dict(stat.protocols) if stat else {},
                        "top_peers": [],
                        "behavior": behavior_map.get(row["ip"], "Offline" if not row.get("is_online") else "Idle"),
                        "usage": engine.analyzer.usage_profile(row["mac"]),
                    }
                )

            enriched_devices.sort(key=lambda d: (not d["is_online"], -(d["total_bytes"] or 0), d["ip"]))

            summary_dict = (
                {
                    "timestamp": snapshot.summary.timestamp,
                    "total_bytes": snapshot.summary.total_bytes,
                    "total_packets": snapshot.summary.total_packets,
                    "rx_bytes": snapshot.summary.rx_bytes,
                    "tx_bytes": snapshot.summary.tx_bytes,
                    "protocol_breakdown": dict(snapshot.summary.protocol_breakdown),
                    "top_talkers": list(snapshot.summary.top_talkers),
                    "active_conversations": [
                        {"src": s, "dst": d, "bytes": b}
                        for s, d, b in snapshot.summary.active_conversations
                    ],
                    "connections": [asdict(flow) for flow in snapshot.summary.connections],
                    "behavior_by_ip": dict(snapshot.summary.behavior_by_ip),
                }
                if snapshot
                else {
                    "timestamp": time.time(),
                    "total_bytes": 0,
                    "total_packets": 0,
                    "rx_bytes": 0,
                    "tx_bytes": 0,
                    "protocol_breakdown": {},
                    "top_talkers": [],
                    "active_conversations": [],
                    "connections": [],
                    "behavior_by_ip": {},
                }
            )

            events = db.get_recent_events(limit=60)
            muted = tuple(self.settings.load()["muted_alerts"])
            alerts = db.get_anomalies(limit=60, exclude_types=muted)
            for alert in alerts:
                if isinstance(alert.get("metrics_json"), str):
                    try:
                        alert["metrics"] = json.loads(alert["metrics_json"])
                    except Exception:
                        alert["metrics"] = {}
            dns_queries = db.get_top_domains(limit=25, include_reverse_dns=False)
            traffic_history = db.get_traffic_history(limit=600)

            topology = _build_topology(
                devices=enriched_devices,
                conversations=summary_dict["active_conversations"],
                alerts=alerts,
            )

            local_ifaces = [
                {"name": iface.name, "ip": iface.ip, "subnet": iface.subnet, "mac": iface.mac}
                for iface in discover_local_subnets()
            ]

            subnets = subnet_state(
                rows=db.get_subnets(),
                approved=self.config.l3_subnets,
                automatic=self._automatic_subnets(),
                pending=engine.scanner.pending_subnets(),
                devices=enriched_devices,
                alert_ips=[a.get("source_ip") for a in alerts],
                gateway=self._subnets.gateway if self._subnets is not None else None,
            )

            return {
                "unlocked": True,
                "status": status,
                "subnets": subnets,
                "local_interfaces": local_ifaces,
                "last_scan_ts": snapshot.timestamp if snapshot else None,
                "devices": enriched_devices,
                "topology": topology,
                "summary": summary_dict,
                "events": events,
                "alerts": alerts,
                # Las listas llevan solo lo más reciente; los contadores, todo.
                "event_total": db.count_events(),
                "alert_total": db.count_anomalies(exclude_types=muted),
                "dns_queries": dns_queries,
                "traffic_history": traffic_history,
            }


def _build_topology(
    devices: list[dict[str, Any]],
    conversations: list[dict[str, Any]],
    alerts: list[dict[str, Any]],
) -> dict[str, Any]:
    """Construye nodos y enlaces de topología de red para visualización interactiva."""
    alert_ips = {a.get("source_ip") for a in alerts[:20] if a.get("source_ip")}
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []

    routers = [
        d for d in devices
        if any(tok in (d.get("device_type") or "").lower() for tok in ("router", "gateway"))
    ]
    monitors = [d for d in devices if d.get("device_type") == "Monitor Host"]

    subnet_hubs: dict[str, str] = {}
    for router in routers:
        if router.get("subnet"):
            subnet_hubs[router["subnet"]] = router["ip"]

    seen_ips: set[str] = set()
    for dev in devices:
        ip = dev["ip"]
        seen_ips.add(ip)
        role = "device"
        dtype_low = (dev.get("device_type") or "").lower()
        if "router" in dtype_low or "gateway" in dtype_low:
            role = "router"
        elif dev.get("device_type") == "Monitor Host":
            role = "monitor"

        nodes.append(
            {
                "id": ip,
                "label": dev["display_name"],
                "ip": ip,
                "mac": dev.get("mac"),
                "vendor": dev.get("vendor"),
                "subnet": dev.get("subnet"),
                "device_type": dev.get("device_type") or "Unknown",
                "os_guess": dev.get("os_guess"),
                "role": role,
                "is_online": bool(dev.get("is_online")),
                "total_bytes": int(dev.get("total_bytes") or 0),
                "has_alert": ip in alert_ips,
            }
        )

    # Enlaces estructurales subred -> gateway (o monitor si no se detectó gateway)
    fallback_hub = (routers[0]["ip"] if routers else (monitors[0]["ip"] if monitors else None))
    for dev in devices:
        ip = dev["ip"]
        hub_ip = subnet_hubs.get(dev.get("subnet") or "") or fallback_hub
        if hub_ip and hub_ip != ip and hub_ip in seen_ips:
            edges.append(
                {
                    "source": hub_ip,
                    "target": ip,
                    "kind": "subnet",
                    "bytes": int(dev.get("total_bytes") or 0),
                }
            )

    # Enlaces de tráfico activo observados por el sniffer
    for conv in conversations[:25]:
        src = conv.get("src")
        dst = conv.get("dst")
        b = int(conv.get("bytes") or 0)
        if not src or not dst:
            continue
        for endpoint in (src, dst):
            if endpoint not in seen_ips:
                try:
                    is_priv = ipaddress.ip_address(endpoint).is_private
                except ValueError:
                    is_priv = False
                seen_ips.add(endpoint)
                nodes.append(
                    {
                        "id": endpoint,
                        "label": endpoint,
                        "ip": endpoint,
                        "mac": None,
                        "vendor": "External" if not is_priv else None,
                        "subnet": None,
                        "device_type": "External Endpoint" if not is_priv else "Peer",
                        "os_guess": None,
                        "role": "external" if not is_priv else "device",
                        "is_online": True,
                        "total_bytes": b,
                        "has_alert": endpoint in alert_ips,
                    }
                )
        edges.append(
            {
                "source": src,
                "target": dst,
                "kind": "traffic",
                "bytes": b,
            }
        )

    return {"nodes": nodes, "edges": edges}


_ALLOWED_HOSTS = {"127.0.0.1", "localhost", "::1", "[::1]", "testserver"}


def _is_allowed_host(host_header: str) -> bool:
    host_only = host_header.split(":", 1)[0].strip().lower()
    if host_header.startswith("["):
        end = host_header.find("]")
        host_only = host_header[: end + 1].lower() if end != -1 else host_only
    return host_only in _ALLOWED_HOSTS


def _is_allowed_origin(origin: str) -> bool:
    try:
        parsed = urlparse(origin)
        hostname = (parsed.hostname or "").lower()
        return parsed.scheme in {"http", "https"} and hostname in {"127.0.0.1", "localhost", "::1"}
    except Exception:
        return False


def create_app(
    config: Optional[WebAppConfig] = None,
    session_manager: Optional[LanMonitorSessionManager] = None,
) -> tuple[FastAPI, LanMonitorSessionManager]:
    """Crea la aplicación FastAPI endurecida contra CSRF, DNS rebinding y acceso sin token."""
    cfg = config or WebAppConfig()
    manager = session_manager or LanMonitorSessionManager(cfg)
    static_dir = _resolve_static_dir()
    ui_prefs = UiPrefsStore(Path(cfg.db_path).parent / "ui_prefs.json")

    app = FastAPI(title="LAN Monitor", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.session_manager = manager
    app.state.config = cfg

    def _verify_token(candidate: Optional[str]) -> bool:
        return bool(candidate) and hmac.compare_digest(candidate, cfg.session_token)

    @app.middleware("http")
    async def security_middleware(request: Request, call_next):
        host_hdr = request.headers.get("host", "")
        if host_hdr and not _is_allowed_host(host_hdr):
            return JSONResponse({"detail": "Host no permitido"}, status_code=403)

        origin_hdr = request.headers.get("origin")
        if origin_hdr and not _is_allowed_origin(origin_hdr):
            return JSONResponse({"detail": "Origen cruzado bloqueado"}, status_code=403)

        if request.url.path.startswith("/api/"):
            header_token = request.headers.get("x-lanmon-token")
            query_token = request.query_params.get("token")
            if not (_verify_token(header_token) or _verify_token(query_token)):
                return JSONResponse({"detail": "Token de sesión inválido o ausente"}, status_code=401)

        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "SAMEORIGIN"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self' 'unsafe-inline'; "
            "connect-src 'self' ws: wss:; "
            "img-src 'self' data:; "
            "frame-ancestors 'self';"
        )
        return response

    @app.get("/", response_class=HTMLResponse)
    def index(request: Request, token: Optional[str] = None):
        cookie_token = request.cookies.get("lanmon_token")
        if not (_verify_token(token) or _verify_token(cookie_token)):
            return HTMLResponse(
                content=(
                    "<!doctype html><html lang='es'><body style='font-family:system-ui;"
                    "background:#0b1117;color:#e6edf3;padding:40px'>"
                    "<h2>Acceso restringido a sesión local autorizada</h2>"
                    "<p>Abre esta interfaz desde la ventana de escritorio de LAN Monitor "
                    "o mediante la URL con token mostrada en consola.</p></body></html>"
                ),
                status_code=401,
            )

        index_file = static_dir / "index.html"
        html = index_file.read_text(encoding="utf-8")
        rendered = html.replace("__LANMON_SESSION_TOKEN__", cfg.session_token)
        # El tema va en la primera carga para que la ventana no parpadee al abrir.
        look = manager.settings.load()
        rendered = rendered.replace(
            'data-theme="dark" data-accent="blue" data-density="normal"',
            f'data-theme="{look["theme"]}" data-accent="{look["accent"]}" data-density="{look["density"]}"',
        )
        font = desktop_font()
        style = f""" style="--font-system: '{font}'\"""" if font else ""
        rendered = rendered.replace('data-font="system"', f'data-font="{look["font"]}"{style}', 1)
        resp = HTMLResponse(content=rendered)
        resp.set_cookie(
            key="lanmon_token",
            value=cfg.session_token,
            httponly=True,
            samesite="strict",
            path="/",
        )
        return resp

    if static_dir.exists():
        app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

    # Las rutas lentas usan `def` y no `async def`: FastAPI las ejecuta en otro hilo y la
    # interfaz sigue respondiendo.
    @app.get("/api/status")
    async def api_status():
        return manager.get_status()

    @app.post("/api/unlock")
    async def api_unlock(body: UnlockRequest):
        ok, msg = manager.unlock(body.key, remember=body.remember)
        if not ok:
            raise HTTPException(status_code=401, detail=msg)
        return manager.get_status()

    @app.post("/api/unlock/auto")
    async def api_unlock_auto(body: AutoUnlockRequest):
        ok, msg = manager.generate_and_unlock(remember=body.remember)
        if not ok:
            raise HTTPException(status_code=400, detail=msg)
        return manager.get_status()

    @app.post("/api/lock")
    def api_lock():
        manager.stop()
        return manager.get_status()

    @app.get("/api/state")
    async def api_state():
        return manager.get_dashboard_state()

    @app.post("/api/scan")
    async def api_scan():
        triggered = manager.trigger_scan_now()
        if not triggered:
            raise HTTPException(status_code=409, detail="El motor está bloqueado. Desbloquea la DB primero.")
        return {"queued": True}

    @app.post("/api/config")
    def api_config(body: ConfigUpdateRequest):
        try:
            manager.apply_settings(body.model_dump(exclude_none=True))
            return manager.get_status()
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/devices/analyze")
    def api_analyze_device(body: AnalyzeRequest):
        try:
            return manager.analyze_device(body.mac, body.ip)
        except DeviceActionError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc

    @app.post("/api/devices/label")
    def api_label_device(body: LabelRequest):
        try:
            manager.label_device(body.mac, body.alias, body.is_known)
        except DeviceActionError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
        return {"ok": True}

    def _settings_document() -> dict[str, Any]:
        return {
            "app": "lanmon",
            "version": __version__,
            # Los datos de correo son personales: no van en un archivo que se puede compartir.
            "settings": {k: v for k, v in manager.get_settings().items() if k not in SECTIONS["notify"]},
            "ui": ui_prefs.load(),
        }

    @app.get("/api/settings")
    def api_get_settings():
        return manager.get_settings()

    @app.post("/api/settings")
    def api_save_settings(changes: dict[str, Any]):
        try:
            return manager.apply_settings(changes)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/settings/reset")
    def api_reset_settings(body: ResetRequest):
        if body.section not in SECTIONS:
            raise HTTPException(status_code=400, detail="Sección desconocida.")
        if body.section == "notify":
            manager.notifier.clear_secrets()
        return manager.apply_settings({key: DEFAULT_SETTINGS[key] for key in SECTIONS[body.section]})

    @app.get("/api/notify")
    def api_notify_status():
        """Estado de los canales. Nunca devuelve los secretos."""
        return manager.notifier.status()

    @app.post("/api/notify/secret")
    def api_notify_secret(body: NotifySecretRequest):
        try:
            return {"saved": manager.notifier.set_secret(body.channel, body.value)}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/notify/test")
    def api_notify_test(body: NotifyTestRequest):
        try:
            manager.notifier.test(body.channel)
        except NotifyError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        return {"ok": True}

    @app.get("/api/dns")
    def api_dns_servers():
        """DNS que han respondido en la red, para elegir los autorizados en Ajustes."""
        return manager.dns_servers()

    @app.get("/api/programs")
    def api_programs():
        try:
            return manager.programs()
        except DeviceActionError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc

    @app.post("/api/programs/verify")
    def api_verify_program(body: ProgramRequest):
        try:
            return manager.verify_program(body.path)
        except DeviceActionError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc

    @app.get("/api/ports")
    def api_ports():
        """Puertos conocidos para elegir en Ajustes; `common` son los del escaneo normal."""
        return [
            {"port": port, "service": name, "common": port in COMMON_PROFILE_PORTS}
            for port, name in SERVICE_NAMES.items()
        ]

    @app.get("/api/settings/export")
    def api_export_settings():
        return _settings_document()

    @app.post("/api/settings/import")
    def api_import_settings(document: dict[str, Any]):
        if document.get("app") != "lanmon":
            raise HTTPException(status_code=400, detail="El archivo no contiene ajustes de LAN Monitor.")
        try:
            imported = document.get("settings")
            if isinstance(imported, dict):
                # Un archivo ajeno no debe decidir a qué servidor se envía la contraseña guardada.
                imported = {k: v for k, v in imported.items() if k not in SECTIONS["notify"]}
            settings = manager.apply_settings(imported)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        ui = document.get("ui")
        return {"settings": settings, "ui": ui_prefs.save(ui if isinstance(ui, dict) else {})}

    @app.post("/api/history/clear")
    def api_clear_history(body: ClearHistoryRequest):
        if not body.confirm:
            raise HTTPException(status_code=400, detail="Falta confirmar el borrado.")
        try:
            return {"deleted": manager.clear_history()}
        except DeviceActionError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc

    @app.post("/api/subnets")
    def api_subnet_action(body: SubnetRequest):
        """Escanear, dejar de escanear, ignorar o recuperar una subred encontrada."""
        try:
            manager.update_subnet(body.cidr, body.action)
        except DeviceActionError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
        return {"ok": True}

    @app.post("/api/capture/enable")
    def api_enable_capture():
        """Abre la ventana de permiso del sistema (Linux) o la página de Npcap (Windows)."""
        try:
            return manager.enable_capture()
        except DeviceActionError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc

    @app.post("/api/save-file")
    def api_save_file(body: SaveFileRequest):
        """Guarda un archivo con el diálogo nativo; la ventana de escritorio no permite descargas."""
        if manager.choose_save_path is None:
            return {"supported": False}
        if body.kind == "settings":
            name, document = "lanmon-ajustes.json", _settings_document()
        else:
            name, document = "lanmon-reporte.json", manager.get_dashboard_state()
            if not document.get("unlocked"):
                raise HTTPException(status_code=409, detail="Desbloquea la base de datos antes de exportar.")
        path = manager.choose_save_path(name)
        if path:
            try:
                Path(path).write_text(json.dumps(document, indent=2, ensure_ascii=False), encoding="utf-8")
            except OSError as exc:
                raise HTTPException(status_code=500, detail=f"No se pudo guardar: {exc}") from exc
        return {"supported": True, "path": path or None}

    @app.post("/api/window")
    def api_window(body: WindowRequest):
        """Esconde o cierra la ventana de escritorio; en un navegador no hace nada."""
        if manager.window_action is None:
            return {"supported": False}
        manager.window_action(body.action)
        return {"supported": True}

    @app.get("/api/ui-prefs")
    def api_get_ui_prefs():
        return ui_prefs.load()

    @app.post("/api/ui-prefs")
    def api_save_ui_prefs(body: UiPrefsRequest):
        return ui_prefs.save(body.model_dump(exclude_none=True))

    @app.get("/api/export")
    async def api_export():
        state = manager.get_dashboard_state()
        if not state.get("unlocked"):
            raise HTTPException(status_code=409, detail="Desbloquea la base de datos antes de exportar.")
        payload = json.dumps(state, indent=2, ensure_ascii=False)
        return Response(
            content=payload,
            media_type="application/json",
            headers={"Content-Disposition": 'attachment; filename="lanmon-report.json"'},
        )

    @app.websocket("/ws")
    async def websocket_endpoint(websocket: WebSocket):
        token = websocket.query_params.get("token") or websocket.headers.get("x-lanmon-token")
        if not _verify_token(token):
            await websocket.close(code=1008)
            return

        origin_hdr = websocket.headers.get("origin")
        if origin_hdr and not _is_allowed_origin(origin_hdr):
            await websocket.close(code=1008)
            return

        await websocket.accept()
        loop = asyncio.get_running_loop()
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=100)
        manager.register_ws(loop, queue)
        try:
            await websocket.send_json({"type": "connected", "status": manager.get_status()})
            while True:
                msg = await queue.get()
                await websocket.send_json(msg)
        except WebSocketDisconnect:
            pass
        finally:
            manager.unregister_ws(loop, queue)

    return app, manager


def build_web_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lanmon-web",
        description="Servidor web local y API en tiempo real para LAN Monitor",
    )
    parser.add_argument("--interface", "-i", default=None)
    parser.add_argument("--subnets", "-s", default=None)
    parser.add_argument("--l3-subnets", default=None)
    parser.add_argument("--interval", type=float, default=10.0)
    parser.add_argument("--profile-ports", action="store_true")
    parser.add_argument("--db-path", default=str(get_default_db_path()))
    parser.add_argument("--audit-log", default=str(get_default_audit_log_path()))
    parser.add_argument("--port", type=int, default=8420)
    return parser


def run_web_server(argv: Optional[list[str]] = None) -> int:
    parser = build_web_arg_parser()
    args = parser.parse_args(argv)
    # El bloqueo impediría al helper aislado obtener CAP_NET_RAW; él mismo se restringe.
    if find_capture_helper() is None:
        prevent_privilege_escalation()

    subnets = [s.strip() for s in (args.subnets or "").split(",") if s.strip()]
    l3_subnets = [s.strip() for s in (args.l3_subnets or "").split(",") if s.strip()]

    cfg = WebAppConfig(
        db_path=args.db_path,
        audit_log_path=args.audit_log,
        interface=args.interface,
        subnets=subnets,
        l3_subnets=l3_subnets,
        interval=args.interval,
        profile_ports=args.profile_ports,
        host="127.0.0.1",
        port=args.port,
    )
    app, manager = create_app(cfg)
    manager.try_auto_unlock()

    print(
        f"LAN Monitor Web activo en: http://127.0.0.1:{cfg.port}/?token={cfg.session_token}",
        flush=True,
    )
    try:
        uvicorn.run(app, host=cfg.host, port=cfg.port, log_level="warning")
    finally:
        manager.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(run_web_server())
