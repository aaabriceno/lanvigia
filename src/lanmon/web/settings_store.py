import json
import logging
import math
import os
import re
import threading
from pathlib import Path
from typing import Any, Callable

from lanmon.discovery.scanner import validate_subnet
from lanmon.traffic.dns_monitor import validate_servers
from lanmon.traffic.port_policy import DEFAULT_RULES, DIRECTIONS, validate_rules

logger = logging.getLogger(__name__)

ALERT_TYPES = (
    "arp_spoofing", "rogue_dns", "broadcast_storm", "port_scan", "beaconing", "traffic_spike", "port_policy",
    "malformed_packets", "unusual_activity",
)
COLUMNS = (
    "status", "name", "ip", "type", "vendor", "services", "download", "upload", "last_seen",
    "mac", "model", "latency",
)
MAX_ANALYZE_PORTS = 1024
# Se prueban en cada equipo y en cada escaneo: una lista larga retrasaría todo.
MAX_SCAN_PORTS = 64

# Cada perfil fija el intervalo y si se revisan puertos en cada escaneo.
SCAN_PROFILES: dict[str, dict[str, Any]] = {
    "soft": {"interval": 60, "profile_ports": False},
    "normal": {"interval": 10, "profile_ports": False},
    "full": {"interval": 10, "profile_ports": True},
}

DEFAULT_SETTINGS: dict[str, Any] = {
    "theme": "dark",
    "accent": "blue",
    "font": "system",
    "density": "normal",
    "scan_profile": "normal",
    "interval": 10,
    "profile_ports": False,
    "scan_ports": [],  # vacío: los 12 comunes
    "l3_subnets": [],
    "columns": list(COLUMNS[:9]),
    "default_sort": "traffic",
    "analyze_ports": [],  # vacío: la lista recomendada
    "muted_alerts": [],
    "port_watch": [],  # sentidos que se vigilan; vacío: apagado
    "port_rules": DEFAULT_RULES,
    "dns_servers": [],  # DNS autorizados; vacío: no se avisa
    # Avisos fuera de la app. La contraseña y la dirección del webhook no van aquí: están en el llavero.
    "notify_min_severity": "medium",
    "notify_details": False,  # incluir IP y descripción
    "notify_email": {
        "enabled": False, "host": "", "port": 465, "security": "ssl", "user": "", "sender": "", "to": [],
    },
    "notify_webhook": False,
    "notify_new_device": True,
    "ask_capture": True,  # ofrecer la medición de tráfico al abrir
    "retention_days": 0,  # 0: conservar siempre
}

SECTIONS: dict[str, tuple[str, ...]] = {
    "appearance": ("theme", "accent", "font", "density"),
    "scan": ("scan_profile", "interval", "profile_ports", "scan_ports", "l3_subnets", "ask_capture"),
    "devices": ("columns", "default_sort", "analyze_ports"),
    "alerts": ("muted_alerts", "notify_new_device"),
    "ports": ("port_watch", "port_rules"),
    "dns": ("dns_servers",),
    "notify": ("notify_min_severity", "notify_details", "notify_email", "notify_webhook"),
    "data": ("retention_days",),
}


def _choice(*options: Any) -> Callable[[Any], Any]:
    def check(value: Any) -> Any:
        # type() evita que True pase por 1 y que una lista rompa la comparación.
        if not any(type(value) is type(option) and value == option for option in options):
            raise ValueError("opción no válida")
        return value

    return check


def _boolean(value: Any) -> bool:
    if not isinstance(value, bool):
        raise ValueError("debe ser verdadero o falso")
    return value


def _interval(value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not 2 <= value <= 3600:
        raise ValueError("debe estar entre 2 y 3600 segundos")
    if not math.isfinite(value):
        raise ValueError("debe ser un número")
    return value


def _list(value: Any) -> list[Any]:
    if not isinstance(value, list):
        raise ValueError("debe ser una lista")
    return value


def _subset(options: tuple[str, ...]) -> Callable[[Any], list[str]]:
    def check(value: Any) -> list[str]:
        chosen = _list(value)
        if any(item not in options for item in chosen):
            raise ValueError("contiene una opción desconocida")
        return [option for option in options if option in chosen]

    return check


def _columns(value: Any) -> list[str]:
    # Sin el nombre no se sabría qué equipo es cada fila.
    return _subset(COLUMNS)([*_list(value), "name"])


def _ports(limit: int) -> Callable[[Any], list[int]]:
    def check(value: Any) -> list[int]:
        ports = _list(value)
        if any(type(port) is not int or not 1 <= port <= 65535 for port in ports):
            raise ValueError("los puertos van de 1 a 65535")
        unique = sorted(set(ports))
        if len(unique) > limit:
            raise ValueError(f"se admiten hasta {limit} puertos")
        return unique

    return check


def _subnets(value: Any) -> list[str]:
    subnets = _list(value)
    for subnet in subnets:
        if not isinstance(subnet, str) or not validate_subnet(subnet):
            raise ValueError(f"subred inválida o demasiado amplia: {subnet}")
    return subnets


def _email_address(value: Any) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[^\s@<>,;:\"()]{1,64}@[^\s@<>,;:\"()]{1,190}", value.strip()):
        raise ValueError("escribe un correo válido, por ejemplo nombre@ejemplo.com")
    return value.strip()


def _notify_email(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != set(DEFAULT_SETTINGS["notify_email"]):
        raise ValueError("faltan datos")
    host, user, port = value["host"], value["user"], value["port"]
    if not isinstance(host, str) or not re.fullmatch(r"[A-Za-z0-9.:-]{0,253}", host.strip()):
        raise ValueError("el servidor no es válido, por ejemplo smtp.ejemplo.com")
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("el puerto va de 1 a 65535")
    if not isinstance(user, str) or len(user) > 254 or not user.isprintable():
        raise ValueError("el usuario no es válido")
    recipients = _list(value["to"])
    if len(recipients) > 10:
        raise ValueError("se admiten hasta 10 destinatarios")
    clean = {
        "enabled": _boolean(value["enabled"]),
        "host": host.strip(),
        "port": port,
        "security": _choice("ssl", "starttls", "none")(value["security"]),
        "user": user.strip(),
        "sender": _email_address(value["sender"]) if value["sender"] else "",
        "to": [_email_address(item) for item in recipients],
    }
    if clean["enabled"] and not (clean["host"] and clean["sender"] and clean["to"]):
        raise ValueError("para activarlo faltan el servidor, el remitente o el destinatario")
    return clean


_VALIDATORS: dict[str, Callable[[Any], Any]] = {
    "theme": _choice("dark", "light", "system"),
    "accent": _choice("blue", "violet", "teal", "orange", "pink"),
    "font": _choice("system", "plex"),
    "density": _choice("compact", "normal", "large"),
    "scan_profile": _choice(*SCAN_PROFILES, "custom"),
    "interval": _interval,
    "profile_ports": _boolean,
    "l3_subnets": _subnets,
    "columns": _columns,
    "default_sort": _choice("traffic", "ip", "name"),
    "analyze_ports": _ports(MAX_ANALYZE_PORTS),
    "scan_ports": _ports(MAX_SCAN_PORTS),
    "muted_alerts": _subset(ALERT_TYPES),
    "port_watch": _subset(DIRECTIONS),
    "port_rules": validate_rules,
    "dns_servers": validate_servers,
    "notify_min_severity": _choice("low", "medium", "high"),
    "notify_details": _boolean,
    "notify_email": _notify_email,
    "notify_webhook": _boolean,
    "notify_new_device": _boolean,
    "ask_capture": _boolean,
    "retention_days": _choice(0, 7, 30, 90, 365),
}


# Nombres para los mensajes de error que ve el usuario.
_NAMES = {
    "port_rules": "Puertos permitidos",
    "port_watch": "Avisar de puertos",
    "dns_servers": "DNS autorizados",
    "notify_email": "Correo",
}


def validate_changes(changes: Any) -> dict[str, Any]:
    """Valida un conjunto de cambios completo; si algo falla no se acepta ninguno."""
    if not isinstance(changes, dict):
        raise ValueError("El formato de los ajustes no es válido.")
    clean: dict[str, Any] = {}
    for key, value in changes.items():
        if key not in _VALIDATORS:
            raise ValueError(f"Ajuste desconocido: {key}")
        try:
            clean[key] = _VALIDATORS[key](value)
        except ValueError as exc:
            raise ValueError(f"Valor no válido en «{_NAMES.get(key, key)}»: {exc}") from exc

    profile = clean.get("scan_profile")
    if profile in SCAN_PROFILES:
        clean.update(SCAN_PROFILES[profile])
    elif profile is None and ("interval" in clean or "profile_ports" in clean):
        clean["scan_profile"] = "custom"
    return clean


class SettingsStore:
    """Guarda los ajustes en JSON, legibles antes de desbloquear la base de datos."""

    def __init__(self, path: Path):
        self._path = Path(path)
        self._lock = threading.Lock()
        self._settings = {**DEFAULT_SETTINGS, **self._read()}

    def _read(self) -> dict[str, Any]:
        """Lee el archivo valor por valor: uno dañado no invalida los demás."""
        try:
            raw = json.loads(self._path.read_text(encoding="utf-8"))
        except (OSError, ValueError, RecursionError):
            return {}
        clean: dict[str, Any] = {}
        if isinstance(raw, dict):
            for key, validator in _VALIDATORS.items():
                if key in raw:
                    try:
                        clean[key] = validator(raw[key])
                    except ValueError:
                        logger.warning("Se ignora un ajuste dañado: %s", key)
        return clean

    def load(self) -> dict[str, Any]:
        with self._lock:
            return json.loads(json.dumps(self._settings))  # copia: nadie altera el original

    def update(self, changes: Any) -> dict[str, Any]:
        clean = validate_changes(changes)
        with self._lock:
            self._settings.update(clean)
            tmp = self._path.with_name(self._path.name + ".tmp")
            try:
                self._path.parent.mkdir(parents=True, exist_ok=True)
                tmp.write_text(json.dumps(self._settings, ensure_ascii=False, indent=2), encoding="utf-8")
                os.replace(tmp, self._path)
            except OSError as exc:
                logger.warning("No se pudieron guardar los ajustes: %s", exc)
        return self.load()
