import threading
import time
from dataclasses import dataclass
from typing import Optional

from lanmon.core.event_bus import EventBus
from lanmon.discovery.scanner import Device, Scanner
from lanmon.security.audit_log import AuditLogger
from lanmon.storage.db import Database
from lanmon.tracker.tracker import Event, Tracker
from lanmon.traffic.analyzer import AnomalyAlert, TrafficAnalyzer, TrafficPatternSummary
from lanmon.traffic.sniffer import Sniffer, TrafficStats
from lanmon.traffic.usage import HISTORY_DAYS


@dataclass(frozen=True)
class EngineCycleSnapshot:
    """Estado consolidado de un ciclo del motor para ser consumido por cualquier UI."""
    timestamp: float
    devices: list[Device]
    events: list[Event]
    traffic: dict[str, TrafficStats]
    summary: TrafficPatternSummary
    alerts: list[AnomalyAlert]


class LanMonitorEngine:
    """Orquestador central desacoplado de la capa visual (CLI, TUI, Desktop o Web)."""

    def __init__(
        self,
        scanner: Scanner,
        tracker: Tracker,
        sniffer: Sniffer,
        analyzer: TrafficAnalyzer,
        db: Database,
        audit_logger: Optional[AuditLogger] = None,
        event_bus: Optional[EventBus] = None,
    ):
        self.scanner = scanner
        self.tracker = tracker
        self.sniffer = sniffer
        self.analyzer = analyzer
        self._alerts_lock = threading.Lock()
        self.db = db
        self.audit_logger = audit_logger
        self.event_bus = event_bus or EventBus()
        self._last_snapshot: Optional[EngineCycleSnapshot] = None
        self._mac_by_ip: dict[str, str] = {}
        self._load_usage()

    def _load_usage(self) -> None:
        self.analyzer.load_usage(self.db.get_traffic_hours(since=time.time() - HISTORY_DAYS * 86400))

    def purge_history(self, before: Optional[float] = None) -> int:
        """Borra el historial y también lo aprendido con él."""
        deleted = self.db.purge_history(before=before)
        self._load_usage()
        return deleted

    def _learn_usage(self, devices: list[Device], traffic: dict[str, TrafficStats], ts: float) -> None:
        """Suma el tráfico del ciclo a cada equipo. Va por MAC porque la IP puede cambiar."""
        seen: dict[str, set[str]] = {}
        for device in devices:
            seen.setdefault(device.ip, set()).add(device.mac)
        for ip, macs in seen.items():
            if len(macs) == 1:
                self._mac_by_ip[ip] = next(iter(macs))
            else:  # dos equipos con la misma IP: no se sabe de quién es
                self._mac_by_ip.pop(ip, None)
        rows = [
            self.analyzer.observe_usage(self._mac_by_ip[ip], ip, stat, timestamp=ts)
            for ip, stat in traffic.items()
            if ip in self._mac_by_ip and (stat.rx_bytes or stat.tx_bytes)
        ]
        if rows:
            self.db.save_traffic_hours(rows)

    def start(self) -> None:
        """Inicia la captura pasiva en segundo plano."""
        self.sniffer.start()
        if self.audit_logger is not None:
            self.audit_logger.log("monitor_started", interface=self.sniffer.interface)

    def stop(self) -> None:
        """Detiene el sniffer y cierra la base de datos de forma segura."""
        try:
            self.scanner.stop()
            self.sniffer.stop()
        finally:
            if self.audit_logger is not None:
                self.audit_logger.log("monitor_stopped")
            self.db.close()

    def run_once(self, now: Optional[float] = None) -> EngineCycleSnapshot:
        """Ejecuta un ciclo completo de descubrimiento, tracking, tráfico y análisis."""
        ts = time.time() if now is None else now
        devices: list[Device] = []
        events: list[Event] = []

        # 1. Descubrimiento (tolerante a fallos transitorios de interfaz)
        try:
            devices = self.scanner.scan()
            self.analyzer.add_own_ips({d.ip for d in devices if d.discovery_method == "local_iface"})
            self.sniffer.update_devices((d.mac, d.ip) for d in devices)
            if self.audit_logger is not None:
                self.audit_logger.log("scan_completed", device_count=len(devices))
        except Exception as exc:
            if self.audit_logger is not None:
                self.audit_logger.log("scan_failed", error=str(exc))
            self.event_bus.publish("scan.error", {"error": str(exc)}, timestamp=ts)

        # 2. Tracking de ciclo de vida e identidad
        try:
            events = self.tracker.update(devices, now=ts, pending_subnets=self.scanner.pending_subnets())
        except Exception as exc:
            if self.audit_logger is not None:
                self.audit_logger.log("tracker_error", error=str(exc))

        # 3. Extracción de métricas de tráfico y consultas DNS de la ventana
        traffic_stats = self.sniffer.get_stats(reset=True)
        dns_queries = self.sniffer.get_dns_queries(reset=True)
        dns_answers = self.sniffer.get_dns_answers(reset=True)
        flows = self.sniffer.get_flows(reset=True)

        # 4. Análisis de líneas base, picos anómalos y resumen de patrones
        self.analyzer.evaluate_interval(traffic_stats, timestamp=ts)
        summary = self.analyzer.summarize_patterns(traffic_stats, timestamp=ts, flows=flows)

        # 5. Persistencia cifrada de muestras, DNS y todas las alertas nuevas
        try:
            for ip, stat in traffic_stats.items():
                self.db.save_traffic_sample(
                    ip=ip,
                    bytes_count=stat.bytes_count,
                    packet_count=stat.packet_count,
                    timestamp=ts,
                    rx_bytes=stat.rx_bytes,
                    tx_bytes=stat.tx_bytes,
                    rx_packets=stat.rx_packets,
                    tx_packets=stat.tx_packets,
                    protocols=stat.protocols,
                )
            if dns_queries:
                self.db.log_dns_queries(dns_queries)
            if dns_answers:
                self.db.save_dns_answers(dns_answers)
            self._learn_usage(devices, traffic_stats, ts)
            self._save_alerts()
        except Exception as exc:
            if self.audit_logger is not None:
                self.audit_logger.log("db_write_error", error=str(exc))

        snapshot = EngineCycleSnapshot(
            timestamp=ts,
            devices=devices,
            events=events,
            traffic=traffic_stats,
            summary=summary,
            alerts=self.analyzer.get_recent_alerts(limit=20),
        )
        self._last_snapshot = snapshot
        self.event_bus.publish("cycle.completed", snapshot, timestamp=ts)
        return snapshot

    def _save_alerts(self) -> int:
        # Un solo hilo a la vez: una versión antigua del aviso no debe pisar a la nueva.
        with self._alerts_lock:
            alerts = self.analyzer.drain_pending_alerts()
            for alert in alerts:
                self.db.log_anomaly(
                    alert_type=alert.alert_type,
                    severity=alert.severity,
                    source_ip=alert.source_ip,
                    source_mac=alert.source_mac,
                    description=alert.description,
                    timestamp=alert.timestamp,
                    metrics=alert.metrics,
                    alert_key=alert.alert_key or None,
                )
            return len(alerts)

    def flush_alerts(self) -> None:
        """Guarda y anuncia los avisos sin esperar a que termine el escaneo en curso."""
        self.analyzer.check_ports()
        if self._save_alerts():
            self.event_bus.publish("alerts.updated", None)

    @property
    def last_snapshot(self) -> Optional[EngineCycleSnapshot]:
        return self._last_snapshot
