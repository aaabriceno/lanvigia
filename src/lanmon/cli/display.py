import textwrap
from datetime import datetime
from typing import Optional

from lanmon.discovery.scanner import Device
from lanmon.program_check import ProgramCheck
from lanmon.programs import Program
from lanmon.tracker.tracker import Event
from lanmon.traffic.analyzer import AnomalyAlert, TrafficPatternSummary
from lanmon.traffic.sniffer import TrafficStats


def _format_bytes(num_bytes: int) -> str:
    value = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024.0 or unit == "TB":
            return f"{int(value)} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024.0
    return f"{num_bytes} B"


def _format_ts(ts: float) -> str:
    return datetime.fromtimestamp(ts).strftime("%H:%M:%S")


def _truncate(text: Optional[str], width: int) -> str:
    if not text:
        return "-"
    if len(text) <= width:
        return text
    return text[: max(1, width - 1)] + "…"


# Nombre, ancho y alineación a la derecha.
_COLUMNS = [
    ("IP", 15, False),
    ("MAC", 17, False),
    ("Nombre", 18, False),
    ("Fabricante", 16, False),
    ("Tipo / SO", 20, False),
    ("Descarga", 9, True),
    ("Subida", 9, True),
    ("Actividad", 22, False),
]
# En terminales estrechas se quitan en este orden.
_OPTIONAL_COLUMNS = ("Actividad", "MAC", "Fabricante", "Tipo / SO")

_EVENT_TEXT = {
    "joined": "se conectó",
    "left": "se desconectó",
    "ip_changed": "cambió de IP",
    "ip_conflict": "conflicto de IP",
}


def _fit_columns(width: Optional[int]) -> list[tuple[str, int, bool]]:
    columns = list(_COLUMNS)
    for name in _OPTIONAL_COLUMNS:
        if width is None or sum(w for _, w, _ in columns) + len(columns) - 1 <= width:
            break
        columns = [c for c in columns if c[0] != name]
    return columns


def _cell(value: Optional[str], width: int, right: bool) -> str:
    text = _truncate(value, width)
    return text.rjust(width) if right else text.ljust(width)


_STATE_TEXT = {"open": "Conectado", "connecting": "Conectando", "closing": "Cerrando"}


def _port_text(port: int, protocol: str, service: Optional[str]) -> str:
    return f"{port} {protocol}" + (f" · {service}" if service else "")


def render_programs(programs: list[Program], width: Optional[int] = None) -> str:
    """Programas de esta computadora que usan la red, con sus destinos."""
    lines = [" LAN Monitor — Programas que usan la red en esta computadora", ""]
    if not programs:
        lines.append("  Ningún programa está usando la red ahora.")
    for program in programs:
        name = "Sin permiso para ver el programa" if program.hidden else program.name
        lines.append(name + (f"  ({program.path})" if program.path else ""))
        if program.hidden:
            lines.append("  Son del sistema o de otro usuario. Para verlos ejecuta el programa como administrador.")
        if program.temporary:
            lines.append("  REVISAR: se ejecuta desde una carpeta temporal.")
        ip_width = max((len(d.ip) for d in program.destinations), default=0)
        for d in program.destinations:
            times = f" ×{d.count}" if d.count > 1 else ""
            # El servicio va al final: es lo único que se recorta en una terminal estrecha.
            state = f"[{_STATE_TEXT[d.state]}{times}]"
            lines.append(f"  -> {d.ip:<{ip_width}} {state} {_port_text(d.port, d.protocol, d.service)}")
        if program.listening:
            ports = ", ".join(_port_text(p.port, p.protocol, p.service) for p in program.listening)
            lines.extend(textwrap.wrap(
                f"Espera conexiones en: {ports}", width=width or 100, initial_indent="  ", subsequent_indent="    "
            ))
        lines.append("")
    return "\n".join(line if width is None else _truncate(line, width) if line else "" for line in lines)


_CHECK_TEXT = {
    "verified": "Verificado: es del paquete «{}» y no ha cambiado desde que se instaló.",
    "modified": "MODIFICADO: es del paquete «{}», pero ya no es el archivo que se instaló.",
    "packaged": "Es del paquete «{}», que no guarda datos para saber si cambió.",
    "snap": "Es la aplicación Snap «{}».",
    "unpackaged": "No pertenece a ningún paquete instalado. Es normal en un archivo descargado.",
    "signed": "Firma digital válida de «{}».",
    "bad_signature": "FIRMA NO VÁLIDA: el archivo cambió o el firmante no es de confianza ({}).",
    "unsigned": "No tiene firma digital.",
    "unreadable": "No se puede leer el archivo.",
}


def render_check(check: ProgramCheck) -> str:
    text = _CHECK_TEXT.get(check.status, "No se pudo saber de dónde viene.").format(check.source or "sin nombre")
    return text + (f"\nSHA-256: {check.sha256}" if check.sha256 else "")


def render(
    devices: list[Device],
    traffic: dict[str, TrafficStats],
    recent_events: list[Event],
    alerts: Optional[list[AnomalyAlert]] = None,
    summary: Optional[TrafficPatternSummary] = None,
    notice: str = "",
    width: Optional[int] = None,
) -> str:
    """Renderiza el estado completo de red, tráfico y patrones en texto legible.

    Consumidor de solo lectura: nunca escribe directamente en storage.
    Con width, quita columnas secundarias y recorta para que quepa en la terminal.
    """
    lines: list[str] = []
    columns = _fit_columns(width)
    ruler = "=" * (sum(w for _, w, _ in columns) + len(columns) - 1)
    lines.append(ruler)
    lines.append(" LAN Monitor — Estado de la red")
    lines.append(ruler)
    for text in notice.splitlines():
        lines.extend(textwrap.wrap(f"Aviso: {text}", width=len(ruler)))

    # 1. Tabla de dispositivos descubiertos y características
    lines.append(
        f"\n[Dispositivos Detectados: {len(devices)}]"
    )
    header = " ".join(_cell(name, w, right) for name, w, right in columns)
    lines.append(header)
    lines.append("-" * len(header))

    for dev in sorted(devices, key=lambda d: tuple(int(p) for p in d.ip.split(".")) if d.ip.count(".") == 3 and all(p.isdigit() for p in d.ip.split(".")) else (999,)):
        stat = traffic.get(dev.ip)
        rx_str = _format_bytes(stat.rx_bytes) if stat else "0 B"
        tx_str = _format_bytes(stat.tx_bytes) if stat else "0 B"
        type_os = _truncate(
            f"{dev.device_type or 'Unknown'}/{dev.os_guess or '?'}", 20
        )
        behavior = (
            summary.behavior_by_ip.get(dev.ip, "-")
            if summary is not None
            else "-"
        )
        values = {
            "IP": dev.ip,
            "MAC": dev.mac,
            "Nombre": dev.hostname,
            "Fabricante": dev.vendor,
            "Tipo / SO": type_os,
            "Descarga": rx_str,
            "Subida": tx_str,
            "Actividad": behavior,
        }
        lines.append(" ".join(_cell(values[name], w, right) for name, w, right in columns))

    # 2. Resumen de protocolos y patrones de tráfico
    if summary is not None:
        lines.append(
            f"\n[Tráfico de Ventana] Total: {_format_bytes(summary.total_bytes)} "
            f"({summary.total_packets} pkts) | Descarga: {_format_bytes(summary.rx_bytes)} | "
            f"Subida: {_format_bytes(summary.tx_bytes)}"
        )
        if summary.protocol_breakdown:
            proto_parts = [
                f"{proto}: {_format_bytes(b)}"
                for proto, b in list(summary.protocol_breakdown.items())[:8]
            ]
            lines.append("  Protocolos: " + " | ".join(proto_parts))
        if summary.connections:
            lines.append("  Conexiones principales (origen -> destino):")
            for flow in summary.connections[:8]:
                origin = flow.src_ip if flow.src_port is None else f"{flow.src_ip}:{flow.src_port}"
                target = flow.dst_ip if flow.dst_port is None else f"{flow.dst_ip}:{flow.dst_port}"
                lines.append(
                    f"    {origin:<21} -> {target:<21} {flow.protocol} ({_format_bytes(flow.bytes_count)})"
                )
        elif summary.active_conversations:
            conv_parts = [
                f"{src} <-> {dst} ({_format_bytes(vol)})"
                for src, dst, vol in summary.active_conversations[:5]
            ]
            lines.append("  Flujos principales: " + " ; ".join(conv_parts))

    # 3. Eventos recientes de ciclo de vida
    lines.append(f"\n[Eventos Recientes ({len(recent_events)})]")
    if not recent_events:
        lines.append("  Sin eventos recientes.")
    else:
        for ev in recent_events[-8:]:
            extra = f" ({ev.details})" if ev.details else ""
            lines.append(
                f"  [{_format_ts(ev.timestamp)}] {_EVENT_TEXT.get(ev.event_type, ev.event_type):<16} "
                f"{ev.ip:<15} {ev.mac}{extra}"
            )

    # 4. Alertas y anomalías detectadas
    alert_list = alerts or []
    lines.append(f"\n[Anomalías y Patrones Sospechosos ({len(alert_list)})]")
    if not alert_list:
        lines.append("  Sin anomalías detectadas.")
    else:
        for alert in alert_list[-8:]:
            lines.append(
                f"  [{_format_ts(alert.timestamp)}] [{alert.severity.upper()}] "
                f"{alert.alert_type}: {alert.description}"
            )

    lines.append(ruler)
    if width is not None:
        lines = [part if len(part) <= width else _truncate(part, width) for line in lines for part in line.split("\n")]
    return "\n".join(lines)
