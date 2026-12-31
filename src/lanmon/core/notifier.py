"""Envía los avisos fuera de la app: por correo y a un webhook (Discord, Slack u otro).

Cada canal tiene su propio hilo: si uno falla o tarda, el otro sigue. La contraseña y la
dirección del webhook son secretas: viven en el llavero del sistema y nunca salen en
ajustes, registros ni mensajes de error.
"""
import http.client
import ipaddress
import json
import smtplib
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from datetime import datetime
from email.message import EmailMessage
from email.utils import formatdate
from typing import Any, Callable, Optional
from urllib.parse import urlsplit

from lanmon.security.keyring_store import KeyManager

CHANNELS = ("email", "webhook")
SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}

_TITLES = {
    "arp_spoofing": "Posible suplantación de equipo",
    "rogue_dns": "DNS no autorizado",
    "broadcast_storm": "Exceso de mensajes de difusión",
    "port_scan": "Escaneo de red",
    "beaconing": "Conexiones periódicas",
    "traffic_spike": "Pico de tráfico",
    "port_policy": "Puerto no permitido",
    "malformed_packets": "Paquetes malformados",
    "unusual_activity": "Actividad fuera de lo habitual",
    "test": "Mensaje de prueba",
}
_SEVERITIES = {"low": "baja", "medium": "media", "high": "alta", "critical": "crítica"}

_TIMEOUT = 15.0
_COLLECT = 5.0  # junta los avisos que llegan casi a la vez
_MIN_GAP = 60.0  # como mucho un mensaje por minuto y canal
_RETRIES = (30.0, 120.0, 600.0)
_MAX_PENDING = 200
_MAX_LISTED = 20


class NotifyError(Exception):
    """Fallo de envío, con un texto que se puede mostrar. `permanent`: reintentar no sirve."""

    def __init__(self, message: str, permanent: bool = False):
        super().__init__(message)
        self.permanent = permanent


def validate_webhook_url(url: str) -> str:
    url = url.strip()
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        parts.port  # lanza ValueError si no es un número válido
    except ValueError:
        raise ValueError("La dirección del webhook no es válida.") from None
    if len(url) > 2048 or not host or parts.username or not url.isascii() or any(c <= " " for c in url):
        raise ValueError("La dirección del webhook no es válida.")
    if parts.scheme == "http":
        try:
            is_private = ipaddress.ip_address(host).is_private
        except ValueError:
            is_private = False
        if not is_private:
            raise ValueError("La dirección debe empezar por https:// (http solo se admite con una IP de tu red).")
    elif parts.scheme != "https":
        raise ValueError("La dirección debe empezar por https://.")
    return url


def format_alerts(alerts: list[Any], details: bool, dropped: int = 0) -> tuple[str, str]:
    """Devuelve (asunto, texto). Sin `details` no se incluye ningún dato de la red."""
    title = _TITLES.get(alerts[0].alert_type, "Aviso")
    subject = f"LAN Monitor: {title}" if len(alerts) == 1 else f"LAN Monitor: {len(alerts)} avisos"
    lines = []
    for alert in alerts[:_MAX_LISTED]:
        when = datetime.fromtimestamp(alert.timestamp).strftime("%d/%m/%Y %H:%M:%S")
        name = _TITLES.get(alert.alert_type, "Aviso")
        lines.append(f"{when} · {name} · Gravedad {_SEVERITIES.get(alert.severity, alert.severity)}")
        if details:
            lines.append(f"  {alert.description}")
    extra = len(alerts) - _MAX_LISTED + dropped if len(alerts) > _MAX_LISTED else dropped
    if extra:
        lines.append(f"Y {extra} más.")
    if not details:
        lines.append("Abre LAN Monitor en tu equipo para ver los detalles.")
    return subject, "\n".join(lines)


def _network_error(exc: Exception) -> NotifyError:
    # El texto original puede contener la dirección secreta: nunca se reenvía.
    if isinstance(exc, ssl.SSLCertVerificationError):
        return NotifyError("El certificado del servidor no es válido.", permanent=True)
    if isinstance(exc, ssl.SSLError):
        return NotifyError("No se pudo cifrar la conexión. Revisa el puerto y el tipo de cifrado.")
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return NotifyError("El servidor no respondió a tiempo.")
    if isinstance(exc, socket.gaierror):
        return NotifyError("No se encontró el servidor. Revisa la dirección y tu conexión.")
    return NotifyError("No se pudo conectar con el servidor.")


def send_email(config: dict[str, Any], password: str, subject: str, text: str) -> None:
    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = config["sender"]
    message["To"] = ", ".join(config["to"])
    message["Date"] = formatdate(localtime=True)
    message.set_content(text)
    context = ssl.create_default_context()
    try:
        if config["security"] == "ssl":
            server = smtplib.SMTP_SSL(config["host"], config["port"], timeout=_TIMEOUT, context=context)
        else:
            server = smtplib.SMTP(config["host"], config["port"], timeout=_TIMEOUT)
        with server:
            if config["security"] == "starttls":
                server.starttls(context=context)
            # Sin cifrado la contraseña viajaría legible por la red.
            if config["user"] and config["security"] != "none":
                if not password:
                    raise NotifyError("Falta la contraseña del correo.", permanent=True)
                server.login(config["user"], password)
            server.send_message(message)
    except smtplib.SMTPAuthenticationError:
        raise NotifyError(
            "El servidor rechazó el usuario o la contraseña. Gmail y otros piden una contraseña de aplicación.",
            permanent=True,
        ) from None
    except (smtplib.SMTPRecipientsRefused, smtplib.SMTPSenderRefused):
        raise NotifyError("El servidor rechazó el remitente o el destinatario.", permanent=True) from None
    except smtplib.SMTPNotSupportedError:
        raise NotifyError("El servidor no admite ese cifrado o inicio de sesión.", permanent=True) from None
    except smtplib.SMTPException:
        raise NotifyError("El servidor de correo no aceptó el mensaje.") from None
    except (OSError, ValueError) as exc:
        raise _network_error(exc) from None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None  # un desvío enviaría el aviso a otro sitio


def webhook_body(url: str, alerts: list[Any], details: bool, dropped: int = 0) -> dict[str, Any]:
    subject, text = format_alerts(alerts, details, dropped)
    host = (urlsplit(url).hostname or "").lower()
    if host in ("discord.com", "discordapp.com"):
        return {"content": f"**{subject}**\n{text}"[:1900], "allowed_mentions": {"parse": []}}
    if host == "hooks.slack.com":
        plain = f"{subject}\n{text}"
        return {"text": plain.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")}
    items = []
    for alert in alerts:
        item = {
            "type": alert.alert_type,
            "title": _TITLES.get(alert.alert_type, "Aviso"),
            "severity": alert.severity,
            "time": datetime.fromtimestamp(alert.timestamp).astimezone().isoformat(timespec="seconds"),
        }
        if details:
            item.update(source_ip=alert.source_ip, description=alert.description)
        items.append(item)
    return {"app": "LAN Monitor", "text": f"{subject}\n{text}", "alerts": items, "omitted": dropped}


def send_webhook(url: str, body: dict[str, Any]) -> None:
    request = urllib.request.Request(
        url,
        data=json.dumps(body, ensure_ascii=False).encode("utf-8"),
        headers={"Content-Type": "application/json; charset=utf-8", "User-Agent": "LAN-Monitor"},
        method="POST",
    )
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(request, timeout=_TIMEOUT):
            pass
    except urllib.error.HTTPError as exc:
        exc.close()
        if exc.code in (401, 403, 404, 410):
            raise NotifyError(f"El servicio rechazó la dirección del webhook (código {exc.code}).", True) from None
        raise NotifyError(f"El servicio respondió con un error (código {exc.code}).") from None
    except urllib.error.URLError as exc:
        reason = exc.reason if isinstance(exc.reason, Exception) else exc
        raise _network_error(reason) from None
    except (OSError, ValueError, http.client.HTTPException) as exc:
        raise _network_error(exc) from None


class SecretStore:
    """Secretos en el llavero del sistema; si no hay llavero, solo en memoria."""

    def __init__(self, key_manager: KeyManager):
        self._managers = {name: key_manager.for_account(f"notify_{name}") for name in CHANNELS}
        self._cache: dict[str, str] = {}
        self._lock = threading.Lock()

    def get(self, channel: str) -> str:
        with self._lock:
            if not self._cache.get(channel):
                self._cache[channel] = self._managers[channel].load_keyring_key() or ""
            return self._cache[channel]

    def set(self, channel: str, value: str) -> bool:
        """Devuelve False si solo durará hasta cerrar la app."""
        manager = self._managers[channel]
        with self._lock:
            self._cache[channel] = value
            if value and manager.save_keyring_key(value):
                return True
            manager.delete_keyring_key()  # que no reaparezca el anterior
            return not value


class _Channel:
    """Cola y reintentos de un canal."""

    def __init__(self, name: str, send: Callable[[list[Any], int], None]):
        self.last_sent: Optional[float] = None
        self.last_error: Optional[str] = None
        self._name = name
        self._send = send
        self._condition = threading.Condition()
        self._pending: deque[Any] = deque()
        self._dropped = 0
        self._not_before = 0.0
        self._failures = 0
        self._blocked = False
        self._stopped = False
        self._thread: Optional[threading.Thread] = None

    def put(self, alert: Any) -> None:
        with self._condition:
            if self._stopped:
                return
            if not self._pending:
                self._not_before = max(self._not_before, time.monotonic() + _COLLECT)
            self._pending.append(alert)
            self._trim()
            if self._thread is None:
                self._thread = threading.Thread(target=self._run, name=f"lanmon-{self._name}", daemon=True)
                self._thread.start()
            self._condition.notify()

    def _trim(self) -> None:
        while len(self._pending) > _MAX_PENDING:
            self._pending.popleft()
            self._dropped += 1

    def config_changed(self, enabled: bool) -> None:
        with self._condition:
            self._blocked = False
            self._failures = 0
            self.last_error = None
            self._not_before = time.monotonic()
            if not enabled:
                self._pending.clear()
                self._dropped = 0
            self._condition.notify()

    def stop(self) -> None:
        with self._condition:
            self._stopped = True
            self._condition.notify()

    def _run(self) -> None:
        while True:
            with self._condition:
                while not self._stopped:
                    wait = None if not self._pending or self._blocked else self._not_before - time.monotonic()
                    if wait is not None and wait <= 0:
                        break
                    self._condition.wait(wait)
                if self._stopped:
                    return
                batch, dropped = list(self._pending), self._dropped
                self._pending.clear()
                self._dropped = 0
            error: Optional[NotifyError] = None
            try:
                self._send(batch, dropped)
            except NotifyError as exc:
                error = exc
            except Exception:
                error = NotifyError("No se pudo enviar el aviso.")
            with self._condition:
                if error is None:
                    self.last_sent, self.last_error, self._failures = time.time(), None, 0
                    self._not_before = time.monotonic() + _MIN_GAP
                    continue
                self.last_error = str(error)
                self._pending.extendleft(reversed(batch))
                self._dropped += dropped
                self._trim()
                # Repetir una contraseña errónea podría bloquear la cuenta.
                self._blocked = error.permanent
                self._not_before = time.monotonic() + _RETRIES[min(self._failures, len(_RETRIES) - 1)]
                self._failures += 1


class Notifier:
    def __init__(self, settings: Callable[[], dict[str, Any]], key_manager: KeyManager):
        self._settings = settings
        self._secrets = SecretStore(key_manager)
        self._channels = {
            name: _Channel(name, lambda alerts, dropped, name=name: self._deliver(name, alerts, dropped))
            for name in CHANNELS
        }

    def on_alert(self, alert: Any) -> None:
        """Recibe cada aviso nuevo. Debe volver enseguida: lo llama el capturador."""
        settings = self._settings()
        if alert.alert_type in settings["muted_alerts"]:
            return
        if SEVERITY_RANK.get(alert.severity, 0) < SEVERITY_RANK[settings["notify_min_severity"]]:
            return
        for name, channel in self._channels.items():
            if self._enabled(name, settings):
                channel.put(alert)

    @staticmethod
    def _enabled(name: str, settings: dict[str, Any]) -> bool:
        return bool(settings["notify_email"]["enabled"] if name == "email" else settings["notify_webhook"])

    def _deliver(self, name: str, alerts: list[Any], dropped: int = 0) -> None:
        settings = self._settings()
        details = settings["notify_details"]
        secret = self._secrets.get(name)
        if name == "email":
            subject, text = format_alerts(alerts, details, dropped)
            send_email(settings["notify_email"], secret, subject, text)
            return
        if not secret:
            raise NotifyError("Falta la dirección del webhook.", permanent=True)
        send_webhook(secret, webhook_body(secret, alerts, details, dropped))

    def test(self, name: str) -> None:
        """Envía un mensaje de prueba ahora mismo. Lanza NotifyError si falla."""
        from lanmon.traffic.analyzer import AnomalyAlert

        if name == "email":
            config = self._settings()["notify_email"]
            if not (config["host"] and config["sender"] and config["to"]):
                raise NotifyError("Primero guarda el servidor, el remitente y el destinatario.")
        sample = AnomalyAlert(
            alert_type="test",  # type: ignore[arg-type]
            severity="low",
            source_ip="192.0.2.10",
            source_mac=None,
            description="Si lees esto, los avisos funcionan. La IP 192.0.2.10 es inventada.",
            timestamp=time.time(),
        )
        self._deliver(name, [sample])

    def set_secret(self, name: str, value: str) -> bool:
        if name == "webhook" and value:
            value = validate_webhook_url(value)
        is_saved = self._secrets.set(name, value)
        self.config_changed()
        return is_saved

    def clear_secrets(self) -> None:
        for name in CHANNELS:
            self._secrets.set(name, "")
        self.config_changed()

    def config_changed(self) -> None:
        settings = self._settings()
        for name, channel in self._channels.items():
            channel.config_changed(self._enabled(name, settings))

    def status(self) -> dict[str, Any]:
        return {
            name: {
                "has_secret": bool(self._secrets.get(name)),
                "last_sent": channel.last_sent,
                "last_error": channel.last_error,
            }
            for name, channel in self._channels.items()
        }

    def stop(self) -> None:
        for channel in self._channels.values():
            channel.stop()
