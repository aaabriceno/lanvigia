import math
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field, replace
from typing import Any, Literal, Optional

from lanmon.core.event_bus import EventBus
from lanmon.own_probes import OwnProbes
from lanmon.frames import PROTO_TCP
from lanmon.traffic.dns_monitor import DnsFinding, DnsMonitor
from lanmon.traffic.malformed import MalformedMonitor
from lanmon.traffic.port_policy import PortMonitor, PortPolicy, Violation
from lanmon.traffic.scan_detector import ScanDetector, ScanEpisode, is_local_ip
from lanmon.traffic.usage import UsageFinding, UsageMonitor

AlertType = Literal[
    "port_scan", "traffic_spike", "arp_spoofing", "broadcast_storm", "beaconing", "port_policy", "rogue_dns",
    "malformed_packets", "unusual_activity",
]
Severity = Literal["low", "medium", "high", "critical"]

# Repeticiones del mismo aviso separadas por menos de esto actualizan el aviso anterior.
_GROUP_GAP = 600.0
_CLEANUP_EVERY = 60.0
_FLOW_IDLE = 3600.0
_MAX_FLOWS = 20_000
_MAX_ALERTS = 500
# Un contacto periódico es una ráfaga tras un silencio; sin silencio es una conexión continua.
_BEACON_QUIET = 3.0
_PORT_POLICY_GAP = 3600.0
_DNS_GAP = 3600.0
_USAGE_GAP = 7200.0
# Con más puertos que estos, un equipo recibe un solo aviso que los reúne.
_MAX_PORT_ALERTS = 8

_DEFECTS = {
    "null": "TCP sin ninguna marca (escaneo NULL)",
    "xmas": "TCP con marcas imposibles (escaneo Xmas)",
    "fin": "cierres de conexiones que no existen (escaneo FIN)",
    "syn_fin": "abrir y cerrar a la vez",
    "syn_rst": "abrir y cortar a la vez",
    "tcp_length": "tamaño de cabecera TCP falso",
    "ip_length": "tamaño de paquete falso",
    "source": "origen imposible",
    "land": "origen y destino iguales (ataque LAND)",
    "oversized": "fragmentos que superan el tamaño máximo (ping de la muerte)",
    "tiny_fragment": "cabecera TCP partida en fragmentos para ocultarla",
}
# Estos no sirven para explorar: buscan colgar un equipo o esquivar un cortafuegos.
_ATTACK_DEFECTS = {"land", "oversized", "tiny_fragment"}


def _size(count: int) -> str:
    return f"{count / 1024**3:.1f} GB" if count >= 1024**3 else f"{count / 1024**2:.0f} MB"


@dataclass(frozen=True)
class AnomalyAlert:
    """Alerta tipada generada por el motor de análisis de patrones y anomalías."""
    alert_type: AlertType
    severity: Severity
    source_ip: Optional[str]
    source_mac: Optional[str]
    description: str
    timestamp: float
    metrics: dict[str, Any] = field(default_factory=dict)
    # Un aviso con la misma clave reemplaza al anterior en vez de repetirse.
    alert_key: str = ""


@dataclass
class _AlertGroup:
    key: str
    started_at: float
    last_seen: float
    occurrences: int = 0


@dataclass
class _Rhythm:
    """Cuándo empezó cada ráfaga de una conexión."""
    last_packet: float
    starts: deque[float]


@dataclass
class TrafficPatternSummary:
    """Resumen comprensible del comportamiento actual de la red y sus dispositivos."""
    timestamp: float
    total_bytes: int
    total_packets: int
    rx_bytes: int
    tx_bytes: int
    protocol_breakdown: dict[str, int]
    top_talkers: list[dict[str, Any]]
    active_conversations: list[tuple[str, str, int]]
    behavior_by_ip: dict[str, str]
    # Conexiones con sus puertos (sniffer.Flow), de mayor a menor volumen.
    connections: list[Any] = field(default_factory=list)


class TrafficAnalyzer:
    """Analiza patrones de red y detecta comportamientos anómalos en tiempo real."""

    def __init__(
        self,
        event_bus: Optional[EventBus] = None,
        scan_window_seconds: float = 30.0,
        port_scan_threshold: int = 15,
        host_scan_threshold: int = 12,
        storm_window_seconds: float = 10.0,
        broadcast_storm_threshold: int = 200,
        spike_multiplier: float = 4.0,
        min_spike_bytes: int = 512_000,
        min_baseline_samples: int = 3,
        beaconing_min_events: int = 6,
        beaconing_max_cv: float = 0.15,
        alert_cooldown_seconds: float = 60.0,
        arp_scan_threshold: int = 40,
        own_ips: Optional[set[str]] = None,
        own_probes: Optional[OwnProbes] = None,
    ):
        self._event_bus = event_bus
        self._storm_window = storm_window_seconds
        self._broadcast_storm_threshold = broadcast_storm_threshold
        self._spike_multiplier = spike_multiplier
        self._min_spike_bytes = min_spike_bytes
        self._min_baseline_samples = min_baseline_samples
        self._beaconing_min_events = beaconing_min_events
        self._beaconing_max_cv = beaconing_max_cv
        self._alert_cooldown = alert_cooldown_seconds
        self._own_ips: set[str] = set(own_ips or ())
        self._own_probes = own_probes
        self._scans = ScanDetector(
            window=scan_window_seconds,
            port_threshold=port_scan_threshold,
            host_threshold=host_scan_threshold,
            arp_threshold=arp_scan_threshold,
        )

        self._ports = PortMonitor()
        # Lo consulta el capturador en cada paquete: sin tabla activa no hay trabajo extra.
        self.watches_ports = False

        self._dns = DnsMonitor()
        self._malformed = MalformedMonitor()
        self._usage = UsageMonitor()

        self._lock = threading.Lock()
        # timestamps de paquetes broadcast/multicast
        self._broadcast_timestamps: deque[float] = deque()
        # ip -> mac conocida por ARP
        self._arp_table: dict[str, str] = {}
        # ip -> (count, ewma_bytes)
        self._baselines: dict[str, tuple[int, float]] = {}
        # (src_ip, dst_ip, dst_port) -> ritmo
        self._flow_timestamps: dict[tuple[str, str, Optional[int]], _Rhythm] = {}
        # (alert_type, source_key) -> last_alert_timestamp
        self._last_alert_ts: dict[tuple[str, str], float] = {}
        # (alert_type, source_key) -> aviso que se está repitiendo
        self._groups: dict[tuple[str, str], _AlertGroup] = {}
        # clave -> aviso, del más antiguo al más reciente
        self._alerts: dict[str, AnomalyAlert] = {}
        self._pending_alerts: dict[str, AnomalyAlert] = {}
        self._last_cleanup: Optional[float] = None

    def add_own_ips(self, ips: set[str]) -> None:
        """Añade direcciones de este equipo, que pueden cambiar mientras la app está abierta."""
        with self._lock:
            self._own_ips |= ips

    def set_port_policy(self, rules: list[dict[str, str]], watch: list[str]) -> None:
        """Cambia la tabla de puertos permitidos; sin sentidos que vigilar queda apagada."""
        policy = PortPolicy(rules, watch)
        with self._lock:
            self._ports.set_policy(policy)
            self.watches_ports = bool(policy.watch)

    def observe_connection(
        self,
        src_ip: str,
        src_port: int,
        dst_ip: str,
        dst_port: int,
        proto: int,
        is_broadcast: bool = False,
        timestamp: Optional[float] = None,
    ) -> None:
        """Compara con la tabla de puertos un SYN de TCP o cualquier paquete UDP."""
        now = time.time() if timestamp is None else timestamp
        with self._lock:
            if self._ports.is_full:
                self._ports.cleanup(now)
            found = self._ports.find_server(src_ip, src_port, dst_ip, dst_port, proto, is_broadcast, now)
            if found is None:
                return
            client, server, port = found
            if client in self._own_ips and self._own_probes is not None and self._own_probes.is_own(server, port):
                return
            self._ports.check(client, server, port, proto, now)

    def check_ports(self, timestamp: Optional[float] = None) -> list[AnomalyAlert]:
        """Avisa de los puertos no permitidos. Es barato: se puede llamar entre escaneos."""
        if not self.watches_ports:
            return []
        with self._lock:
            return self._record_violations(time.time() if timestamp is None else timestamp)

    def _record_violations(self, now: float) -> list[AnomalyAlert]:
        alerts: list[AnomalyAlert] = []
        ready = self._ports.take_ready(now, lambda src, dst: self._scans.is_scanning(src, dst, now))
        for violations in ready:
            many = len(violations) > _MAX_PORT_ALERTS
            for batch in [violations] if many else [[v] for v in violations if v.changed]:
                first = batch[0]
                what = "many" if many else f"{first.proto}/{first.port}"
                group = self._open_group(
                    "port_policy", f"{first.device}|{first.direction}|{what}", now, gap=_PORT_POLICY_GAP
                )
                if group is None:
                    continue  # sigue marcado como cambiado: saldrá en la próxima vuelta
                if group.occurrences == 1:
                    group.started_at = min(v.first_seen for v in batch)
                for violation in batch:
                    violation.changed = False
                alerts.append(self._record_alert(self._violation_alert(batch), group))
        return alerts

    def _violation_alert(self, batch: list[Violation]) -> AnomalyAlert:
        first = batch[0]
        device = f"este equipo ({first.device})" if first.device in self._own_ips else first.device
        place = {"out": " de Internet", "in": " de Internet", "internal": " de la red"}[first.direction]
        peers = sorted(set().union(*(v.peers for v in batch)))
        who = f"{peers[0]}{place}" if len(peers) == 1 else f"{len(peers)} direcciones{place}"
        names = [f"{v.port}/{'TCP' if v.proto == PROTO_TCP else 'UDP'}" for v in batch]
        if len(batch) == 1:
            ports = f"por el puerto {names[0]}, que no está permitido"
        else:
            rest = f" y {len(names) - 10} más" if len(names) > 10 else ""
            ports = f"por {len(names)} puertos no permitidos: {', '.join(names[:10])}{rest}"
        verb = "intentó" if first.direction != "in" or len(peers) == 1 else "intentaron"
        origin, target = (who, device) if first.direction == "in" else (device, who)
        text = f"{origin} {verb} conectar con {target} {ports}"
        metrics: dict[str, Any] = {
            "direction": first.direction,
            "ports": names[:50],
            "port_count": len(names),
            "attempts": sum(v.attempts for v in batch),
            "peers": peers[:20],
        }
        if len(batch) == 1:
            metrics["port"] = first.port
            metrics["protocol"] = "tcp" if first.proto == PROTO_TCP else "udp"
        return AnomalyAlert(
            alert_type="port_policy",
            severity="high" if first.direction == "in" else "medium",
            source_ip=first.device,
            source_mac=self._arp_table.get(first.device),
            description=text[0].upper() + text[1:],
            timestamp=max(v.last_seen for v in batch),
            metrics=metrics,
        )

    def set_trusted_dns(self, servers: list[str]) -> None:
        """Cambia los DNS autorizados; con la lista vacía no se avisa."""
        with self._lock:
            self._dns.set_trusted(servers)

    def dns_servers(self) -> list[dict[str, Any]]:
        """Servidores DNS que han respondido hace poco, estén autorizados o no."""
        with self._lock:
            return [
                {
                    "ip": s.ip,
                    "is_local": is_local_ip(s.ip),
                    "is_trusted": s.ip in self._dns.trusted,
                    "clients": len(s.clients),
                    "last_seen": s.last_seen,
                }
                for s in self._dns.servers()
            ]

    def observe_dns_reply(
        self, server_ip: str, client_ip: str, server_mac: str = "", timestamp: Optional[float] = None
    ) -> Optional[AnomalyAlert]:
        """Comprueba quién respondió una consulta DNS."""
        now = time.time() if timestamp is None else timestamp
        with self._lock:
            found = self._dns.observe_reply(server_ip, client_ip, server_mac.lower(), now)
            if found is None:
                return None
            source = f"{found.kind}|{found.device}"
            if found.kind == "mac":
                source += "|" + "|".join(sorted((found.previous_mac, found.new_mac)))
            group = self._open_group("rogue_dns", source, now, gap=_DNS_GAP)
            return self._record_alert(self._dns_alert(found, now), group) if group is not None else None

    def _dns_alert(self, found: DnsFinding, now: float) -> AnomalyAlert:
        device = f"este equipo ({found.device})" if found.device in self._own_ips else found.device
        metrics: dict[str, Any] = {"kind": found.kind, "servers": list(found.servers)[:20]}
        if found.kind == "mac":
            severity: Severity = "critical"
            text = (
                f"El DNS autorizado {found.device} respondió desde dos tarjetas de red distintas: "
                f"{found.previous_mac} y {found.new_mac}. Puede ser una suplantación o un cambio de router"
            )
            metrics.update(previous_mac=found.previous_mac, new_mac=found.new_mac)
        elif found.kind == "server":
            severity = "high"
            count = len(found.clients)
            who = found.clients[0] if count == 1 else f"{count} equipos"
            text = f"{device} respondió consultas DNS de {who} y no está autorizado"
            metrics["clients"] = list(found.clients)[:20]
        else:
            severity = "medium"
            names = found.servers
            if len(names) == 1:
                text = f"{device} usa el DNS {names[0]}, que no está autorizado"
            else:
                rest = f" y {len(names) - 5} más" if len(names) > 5 else ""
                text = f"{device} usa {len(names)} DNS no autorizados: {', '.join(names[:5])}{rest}"
        return AnomalyAlert(
            alert_type="rogue_dns",
            severity=severity,
            source_ip=found.device,
            source_mac=found.new_mac or self._arp_table.get(found.device),
            description=text[0].upper() + text[1:],
            timestamp=now,
            metrics=metrics,
        )

    def observe_malformed(
        self, src_ip: str, dst_ip: str, kind: str, timestamp: Optional[float] = None
    ) -> Optional[AnomalyAlert]:
        """Avisa de quien envía varios paquetes que un programa normal no crearía."""
        now = time.time() if timestamp is None else timestamp
        with self._lock:
            found = self._malformed.observe(src_ip, dst_ip, kind, now)
            group = self._open_group("malformed_packets", src_ip, now) if found is not None else None
            if found is None or group is None:
                return None
            if group.occurrences == 1:
                group.started_at = found.first_seen
            kinds = sorted(found.kinds, key=lambda k: -found.kinds[k])
            origin = f"Este equipo ({src_ip})" if src_ip in self._own_ips else src_ip
            many = len(found.targets) > 1
            target = f"{len(found.targets)} direcciones" if many else next(iter(found.targets))
            return self._record_alert(AnomalyAlert(
                alert_type="malformed_packets",
                severity="high" if _ATTACK_DEFECTS & found.kinds.keys() else "medium",
                source_ip=src_ip,
                source_mac=self._arp_table.get(src_ip),
                description=(
                    f"{origin} envió paquetes que un programa normal no crea hacia {target}: "
                    + "; ".join(_DEFECTS.get(k, k) for k in kinds[:3])
                ),
                timestamp=now,
                metrics={"packets": found.count, "kinds": dict(found.kinds), "targets": sorted(found.targets)[:20]},
            ), group)

    def load_usage(self, rows: list[tuple[str, int, int, int]]) -> None:
        """Carga lo aprendido en días anteriores: (mac, hora, recibido, enviado)."""
        with self._lock:
            self._usage.load(rows)

    def usage_profile(self, mac: str, timestamp: Optional[float] = None) -> dict[str, Any]:
        with self._lock:
            return self._usage.profile(mac, time.time() if timestamp is None else timestamp)

    def observe_usage(
        self, mac: str, ip: str, stat: Any, timestamp: Optional[float] = None
    ) -> tuple[str, int, int, int]:
        """Suma el tráfico de un equipo y avisa si se sale de lo habitual. Devuelve el total de la hora."""
        now = time.time() if timestamp is None else timestamp
        with self._lock:
            hour, rx, tx = self._usage.add(mac, stat.rx_bytes, stat.tx_bytes, now)
            found = self._usage.check(mac, now)
            group = (
                self._open_group("unusual_activity", f"{found.kind}|{mac}", now, gap=_USAGE_GAP) if found else None
            )
            if found is not None and group is not None:
                peer = max(stat.peers, key=stat.peers.__getitem__, default=None)
                self._record_alert(self._usage_alert(found, mac, ip, peer, now), group)
        return mac, hour, rx, tx

    def _usage_alert(
        self, found: UsageFinding, mac: str, ip: str, peer: Optional[str], now: float
    ) -> AnomalyAlert:
        device = f"Este equipo ({ip})" if ip in self._own_ips else ip
        severity: Severity
        if found.kind == "upload":
            severity = "high" if found.current >= max(500 * 1024**2, found.usual * 10) else "medium"
            usual = f"{_size(found.usual)}" if found.usual >= 1024**2 else "menos de 1 MB"
            text = f"{device} subió {_size(found.current)} en menos de una hora; su máximo hasta ahora era {usual}"
        else:
            severity = "low"
            clock = time.strftime("%H:00", time.localtime(now))
            text = (
                f"{device} movió {_size(found.current)} a partir de las {clock}, "
                "una hora en la que no solía usar la red"
            )
        if peer is not None:
            text += f". Ahora se comunica sobre todo con {peer}"
        return AnomalyAlert(
            alert_type="unusual_activity",
            severity=severity,
            source_ip=ip,
            source_mac=mac,
            description=text,
            timestamp=now,
            metrics={"kind": found.kind, "current_bytes": found.current, "usual_bytes": found.usual, "peer": peer},
        )

    def _open_group(
        self, alert_type: str, source_key: str, now: float, gap: float = _GROUP_GAP
    ) -> Optional[_AlertGroup]:
        """Devuelve el grupo del aviso, o None si se emitió hace muy poco."""
        last = self._last_alert_ts.get((alert_type, source_key))
        if last is not None and (now - last) < self._alert_cooldown:
            return None
        self._last_alert_ts[(alert_type, source_key)] = now
        group = self._groups.get((alert_type, source_key))
        if group is None or now - group.last_seen > gap:
            group = _AlertGroup(f"{alert_type}:{source_key}:{now:.3f}", now, now)
            self._groups[(alert_type, source_key)] = group
        group.last_seen = now
        group.occurrences += 1
        return group

    def _record_alert(self, alert: AnomalyAlert, group: Optional[_AlertGroup] = None) -> AnomalyAlert:
        if group is not None:
            alert = replace(
                alert,
                alert_key=group.key,
                metrics={**alert.metrics, "started_at": group.started_at, "occurrences": group.occurrences},
            )
        is_new = self._alerts.pop(alert.alert_key, None) is None
        self._alerts[alert.alert_key] = alert
        self._pending_alerts[alert.alert_key] = alert
        for store in (self._alerts, self._pending_alerts):
            if len(store) > _MAX_ALERTS:
                del store[next(iter(store))]
        if is_new and self._event_bus is not None:
            self._event_bus.publish("anomaly.detected", alert, timestamp=alert.timestamp)
        return alert

    def _record_scan(self, episode: ScanEpisode) -> AnomalyAlert:
        ports, hosts = len(episode.ports), len(episode.hosts)
        duration = max(0.0, episode.last_seen - episode.started_at)
        is_own = episode.source_ip in self._own_ips
        origin = f"este equipo ({episode.source_ip})" if is_own else episode.source_ip
        where = next(iter(episode.hosts)) if hosts == 1 else f"{hosts} direcciones"
        what = f"{ports} {'puerto' if ports == 1 else 'puertos'} en {where}" if ports else f"{where} consultadas"
        return self._record_alert(
            AnomalyAlert(
                alert_type="port_scan",
                severity="high",
                source_ip=episode.source_ip,
                source_mac=self._arp_table.get(episode.source_ip),
                description=f"Escaneo de red desde {origin}: {what}",
                timestamp=episode.last_seen,
                metrics={
                    "distinct_ports": ports,
                    "distinct_hosts": hosts,
                    "started_at": episode.started_at,
                    "duration_s": round(duration, 1),
                    "is_own": is_own,
                },
                alert_key=episode.key,
            )
        )

    def _cleanup(self, now: float) -> None:
        """Libera lo que ya no hace falta; sin esto la memoria crece con cada escaneo."""
        too_many = len(self._flow_timestamps) > _MAX_FLOWS
        if self._last_cleanup is None:
            self._last_cleanup = now
        if not too_many and now - self._last_cleanup < _CLEANUP_EVERY:
            return
        self._last_cleanup = now
        flows = [(k, v) for k, v in self._flow_timestamps.items() if now - v.last_packet <= _FLOW_IDLE]
        if too_many:
            flows = sorted(flows, key=lambda kv: kv[1].last_packet)[-_MAX_FLOWS // 2:]
        self._flow_timestamps.clear()
        self._flow_timestamps.update(flows)
        self._last_alert_ts = {
            k: ts for k, ts in self._last_alert_ts.items() if now - ts < self._alert_cooldown
        }
        self._groups = {k: g for k, g in self._groups.items() if now - g.last_seen <= 86_400}
        self._scans.cleanup(now)
        self._ports.cleanup(now)
        self._dns.cleanup(now)
        self._malformed.cleanup(now)

    def observe_arp(
        self,
        ip: str,
        mac: str,
        timestamp: Optional[float] = None,
    ) -> Optional[AnomalyAlert]:
        """Inspecciona asociaciones ARP para detectar conflictos o ARP spoofing."""
        # 0.0.0.0 lo usa cualquier equipo que aún no tiene dirección: no es una suplantación.
        if not ip or not mac or ip == "0.0.0.0":
            return None
        now = time.time() if timestamp is None else timestamp
        norm_mac = mac.lower()

        with self._lock:
            known_mac = self._arp_table.get(ip)
            if known_mac is None:
                self._arp_table[ip] = norm_mac
                return None

            if known_mac != norm_mac:
                pair = "|".join(sorted((known_mac, norm_mac)))
                group = self._open_group("arp_spoofing", f"{ip}|{pair}", now)
                if group is None:
                    self._arp_table[ip] = norm_mac
                    return None
                alert = AnomalyAlert(
                    alert_type="arp_spoofing",
                    severity="critical",
                    source_ip=ip,
                    source_mac=norm_mac,
                    description=(
                        f"Posible ARP spoofing o conflicto en {ip}: "
                        f"MAC previa {known_mac} reemplazada por {norm_mac}"
                    ),
                    timestamp=now,
                    metrics={"previous_mac": known_mac, "new_mac": norm_mac},
                )
                self._arp_table[ip] = norm_mac
                return self._record_alert(alert, group)
        return None

    def observe_arp_request(
        self,
        ip: str,
        mac: str,
        target_ip: str,
        timestamp: Optional[float] = None,
    ) -> Optional[AnomalyAlert]:
        """Detecta a quien pregunta por muchas direcciones, como hace `nmap -sn`."""
        if not ip or ip in ("0.0.0.0", target_ip):
            return None
        now = time.time() if timestamp is None else timestamp
        with self._lock:
            if ip in self._own_ips and self._own_probes is not None and self._own_probes.take_arp(target_ip):
                return None
            self._cleanup(now)
            self._arp_table.setdefault(ip, mac.lower())
            episode = self._scans.observe_arp_request(ip, target_ip, now)
            return self._record_scan(episode) if episode is not None else None

    def observe_packet(
        self,
        src_ip: str,
        dst_ip: str,
        dst_port: Optional[int] = None,
        protocol: str = "Other",
        is_broadcast: bool = False,
        timestamp: Optional[float] = None,
        is_connection_attempt: bool = True,
        is_reply: bool = False,
    ) -> list[AnomalyAlert]:
        """Evalúa patrones en tiempo real por cada paquete IP observado."""
        now = time.time() if timestamp is None else timestamp
        generated: list[AnomalyAlert] = []

        with self._lock:
            self._cleanup(now)

            # 1. Detección de tormenta Broadcast / Multicast
            if is_broadcast:
                self._broadcast_timestamps.append(now)
                cutoff = now - self._storm_window
                while self._broadcast_timestamps and self._broadcast_timestamps[0] < cutoff:
                    self._broadcast_timestamps.popleft()

                count = len(self._broadcast_timestamps)
                if count >= self._broadcast_storm_threshold and (
                    group := self._open_group("broadcast_storm", src_ip, now)
                ):
                    generated.append(
                        self._record_alert(
                            AnomalyAlert(
                                alert_type="broadcast_storm",
                                severity="medium",
                                source_ip=src_ip,
                                source_mac=None,
                                description=(
                                    f"Tormenta broadcast/multicast detectada: "
                                    f"{count} paquetes en {self._storm_window:.0f}s"
                                ),
                                timestamp=now,
                                metrics={"packet_count": count, "window_s": self._storm_window},
                            ),
                            group,
                        )
                    )

            # 2. Detección de escaneos (solo paquetes que inician una conexión)
            if is_connection_attempt and not is_broadcast and dst_ip:
                own = (
                    src_ip in self._own_ips
                    and self._own_probes is not None
                    and dst_port is not None
                    and self._own_probes.is_own(dst_ip, dst_port)
                )
                episode = None if own else self._scans.observe_probe(src_ip, dst_ip, dst_port, now)
                if episode is not None:
                    generated.append(self._record_scan(episode))

            # 3. Detección de Beaconing (comunicación periódica tipo IoT/C2)
            if not is_broadcast and dst_ip and not is_reply:
                flow_key = (src_ip, dst_ip, dst_port)
                rhythm = self._flow_timestamps.get(flow_key)
                is_new_event = rhythm is None or now - rhythm.last_packet >= _BEACON_QUIET
                if rhythm is None:
                    rhythm = self._flow_timestamps[flow_key] = _Rhythm(now, deque(maxlen=20))
                rhythm.last_packet = now
                ts_list = rhythm.starts
                if is_new_event:
                    ts_list.append(now)

                if is_new_event and len(ts_list) >= self._beaconing_min_events:
                    intervals = [
                        ts_list[i] - ts_list[i - 1] for i in range(1, len(ts_list))
                    ]
                    mean_iv = sum(intervals) / len(intervals)
                    if mean_iv >= 1.0:
                        variance = sum((x - mean_iv) ** 2 for x in intervals) / len(intervals)
                        cv = math.sqrt(variance) / mean_iv
                        if cv <= self._beaconing_max_cv and (
                            group := self._open_group(
                                "beaconing",
                                f"{src_ip}->{dst_ip}:{dst_port}",
                                now,
                                gap=max(_GROUP_GAP, mean_iv * 3),
                            )
                        ):
                            generated.append(
                                self._record_alert(
                                    AnomalyAlert(
                                        alert_type="beaconing",
                                        severity="low",
                                        source_ip=src_ip,
                                        source_mac=self._arp_table.get(src_ip),
                                        description=(
                                            f"{src_ip} contacta con {dst_ip}"
                                            f"{f':{dst_port}' if dst_port else ''} cada {mean_iv:.0f} s. "
                                            "Suele ser normal, pero algunos programas maliciosos también lo hacen"
                                        ),
                                        timestamp=now,
                                        metrics={
                                            "destination_ip": dst_ip,
                                            "destination_port": dst_port,
                                            "mean_interval_s": round(mean_iv, 2),
                                            "cv": round(cv, 4),
                                            "protocol": protocol,
                                        },
                                    ),
                                    group,
                                )
                            )

        return generated

    def evaluate_interval(
        self,
        stats: dict[str, Any],
        timestamp: Optional[float] = None,
    ) -> list[AnomalyAlert]:
        """Compara el tráfico con la línea base (EWMA) por IP y avisa de puertos no permitidos."""
        now = time.time() if timestamp is None else timestamp
        alerts: list[AnomalyAlert] = []

        with self._lock:
            for ip, stat in stats.items():
                total_bytes = getattr(stat, "bytes_count", 0)
                count, ewma = self._baselines.get(ip, (0, 0.0))

                if (
                    count >= self._min_baseline_samples
                    and ewma > 0
                    and total_bytes >= self._min_spike_bytes
                    and total_bytes >= ewma * self._spike_multiplier
                    and (group := self._open_group("traffic_spike", ip, now))
                ):
                    alerts.append(
                        self._record_alert(
                            AnomalyAlert(
                                alert_type="traffic_spike",
                                severity="medium",
                                source_ip=ip,
                                source_mac=self._arp_table.get(ip),
                                description=(
                                    f"Pico anómalo de tráfico en {ip}: "
                                    f"{total_bytes} B frente a línea base {ewma:.0f} B"
                                ),
                                timestamp=now,
                                metrics={
                                    "current_bytes": total_bytes,
                                    "baseline_bytes": round(ewma, 2),
                                    "ratio": round(total_bytes / ewma, 2),
                                },
                            ),
                            group,
                        )
                    )

                # Actualización EWMA (alpha = 0.3 para adaptarse gradualmente sin perder memoria)
                new_ewma = float(total_bytes) if count == 0 else (0.3 * total_bytes + 0.7 * ewma)
                self._baselines[ip] = (count + 1, new_ewma)


        alerts.extend(self.check_ports(now))
        return alerts

    def classify_device_behavior(self, ip: str, stat: Any) -> str:
        """Etiqueta de manera comprensible el patrón dominante de tráfico de una IP."""
        total = getattr(stat, "bytes_count", 0)
        rx = getattr(stat, "rx_bytes", 0)
        tx = getattr(stat, "tx_bytes", 0)
        protocols: dict[str, int] = getattr(stat, "protocols", {})

        if total == 0:
            return "Idle"

        # Revisar si esta IP disparó alerta reciente de escaneo o beaconing
        with self._lock:
            recent_alerts = [a for a in self._alerts.values() if a.source_ip == ip]
        if any(a.alert_type == "port_scan" for a in recent_alerts[-10:]):
            return "Scanner Suspect"

        top_proto = max(protocols.items(), key=lambda kv: kv[1])[0] if protocols else "Other"
        if top_proto in {"SSH", "RDP"}:
            return f"Remote Admin ({top_proto})"
        if top_proto == "SMB":
            return "Local File Transfer (SMB)"
        if tx > rx * 2.5 and tx > 10_000:
            return "Heavy Upload"
        if rx > tx * 2.5 and rx > 50_000:
            return "Heavy Download / Streaming"
        if top_proto in {"HTTPS", "HTTP", "QUIC", "DNS"}:
            return f"Web / Interactive ({top_proto})"
        if any(a.alert_type == "beaconing" for a in recent_alerts[-10:]):
            return "Periodic Beaconing (IoT)"
        return f"Active ({top_proto})"

    def summarize_patterns(
        self,
        stats: dict[str, Any],
        timestamp: Optional[float] = None,
        top_n: int = 10,
        flows: Optional[list[Any]] = None,
        top_connections: int = 100,
    ) -> TrafficPatternSummary:
        """Construye un resumen global entendible de tráfico, protocolos y flujos."""
        now = time.time() if timestamp is None else timestamp
        total_bytes = 0
        total_packets = 0
        rx_total = 0
        tx_total = 0
        proto_agg: dict[str, int] = defaultdict(int)
        seen_pairs: dict[tuple[str, str], int] = {}
        behavior_by_ip: dict[str, str] = {}
        talkers: list[dict[str, Any]] = []

        for ip, stat in stats.items():
            b = getattr(stat, "bytes_count", 0)
            p = getattr(stat, "packet_count", 0)
            rx = getattr(stat, "rx_bytes", 0)
            tx = getattr(stat, "tx_bytes", 0)
            # Evitar doble conteo global si ambos extremos están en stats: sumamos Tx como volumen originado
            total_bytes += tx if tx > 0 else b
            total_packets += getattr(stat, "tx_packets", 0) if getattr(stat, "tx_packets", 0) > 0 else p
            rx_total += rx
            tx_total += tx

            for proto, pbytes in getattr(stat, "protocols", {}).items():
                proto_agg[proto] += pbytes

            for peer, peer_bytes in getattr(stat, "peers", {}).items():
                pair = (ip, peer) if ip <= peer else (peer, ip)
                seen_pairs[pair] = max(seen_pairs.get(pair, 0), peer_bytes)

            behavior = self.classify_device_behavior(ip, stat)
            behavior_by_ip[ip] = behavior
            talkers.append(
                {
                    "ip": ip,
                    "bytes_count": b,
                    "rx_bytes": rx,
                    "tx_bytes": tx,
                    "packet_count": p,
                    "behavior": behavior,
                }
            )

        conversations = [(a, b, vol) for (a, b), vol in seen_pairs.items()]
        talkers.sort(key=lambda item: item["bytes_count"], reverse=True)
        conversations.sort(key=lambda item: item[2], reverse=True)
        sorted_protos = dict(sorted(proto_agg.items(), key=lambda kv: kv[1], reverse=True))

        return TrafficPatternSummary(
            timestamp=now,
            total_bytes=total_bytes,
            total_packets=total_packets,
            rx_bytes=rx_total,
            tx_bytes=tx_total,
            protocol_breakdown=sorted_protos,
            top_talkers=talkers[:top_n],
            active_conversations=conversations[:top_n],
            behavior_by_ip=behavior_by_ip,
            connections=sorted(flows or [], key=lambda f: f.bytes_count, reverse=True)[:top_connections],
        )

    def get_recent_alerts(self, limit: int = 50) -> list[AnomalyAlert]:
        with self._lock:
            items = list(self._alerts.values())
        return items[-limit:] if limit > 0 else []

    def drain_pending_alerts(self) -> list[AnomalyAlert]:
        """Extrae las alertas nuevas o actualizadas desde la última persistencia."""
        with self._lock:
            for episode in self._scans.take_changed():
                self._record_scan(episode)  # con el recuento final
            items = list(self._pending_alerts.values())
            self._pending_alerts.clear()
            return items
