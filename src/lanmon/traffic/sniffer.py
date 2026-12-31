import ipaddress
import struct
import subprocess
import threading
import time
from collections import defaultdict
from dataclasses import dataclass, field, replace
from functools import lru_cache, partial
from typing import Any, Iterable, Optional

from lanmon.core.event_bus import EventBus
from lanmon.discovery.profiler import discover_local_subnets, local_ipv6_prefixes
from lanmon.frames import (
    PROTO_ICMP,
    PROTO_TCP,
    PROTO_UDP,
    ArpFrame,
    IpFrame,
    parse_dns_answer,
    parse_dns_question,
    parse_frame,
)
from lanmon.link import open_link
from lanmon.security.audit_log import AuditLogger
from lanmon.traffic.analyzer import TrafficAnalyzer
from lanmon.traffic.dns_monitor import DNS_PORT, is_dns_response
from lanmon.traffic.scan_detector import is_local_ip

MAX_DNS_ANSWERS = 5000  # por ciclo

_WELL_KNOWN_TCP_PORTS: dict[int, str] = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    139: "SMB",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTP",
    587: "SMTP",
    631: "IPP",
    993: "IMAP",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    8080: "HTTP",
    8443: "HTTPS",
}

_WELL_KNOWN_UDP_PORTS: dict[int, str] = {
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    123: "NTP",
    137: "NetBIOS",
    138: "NetBIOS",
    161: "SNMP",
    443: "QUIC",
    1900: "SSDP",
    5353: "mDNS",
}


# Un escaneo crea miles de conexiones de un paquete: a partir de aquí no se listan más.
MAX_FLOWS = 5000
MAX_REMOTE_IPS = 2000
MAX_IPV6_PER_DEVICE = 8  # cambian a menudo por privacidad: se recuerdan las últimas
_LINK_LOCAL = ipaddress.IPv6Network("fe80::/10")


@dataclass
class Flow:
    """Una conexión con sus puertos. El origen es quien la inicia, hasta donde se puede saber."""
    src_ip: str
    src_port: Optional[int]
    dst_ip: str
    dst_port: Optional[int]
    protocol: str
    bytes_count: int = 0


@dataclass
class TrafficStats:
    """Estadísticas direccionales y de protocolo acumuladas por dirección IP."""
    rx_bytes: int = 0
    tx_bytes: int = 0
    rx_packets: int = 0
    tx_packets: int = 0
    protocols: dict[str, int] = field(default_factory=dict)
    peers: dict[str, int] = field(default_factory=dict)
    last_ttl: Optional[int] = None

    @property
    def bytes_count(self) -> int:
        return self.rx_bytes + self.tx_bytes

    @property
    def packet_count(self) -> int:
        return self.rx_packets + self.tx_packets

    def copy(self) -> "TrafficStats":
        return TrafficStats(
            rx_bytes=self.rx_bytes,
            tx_bytes=self.tx_bytes,
            rx_packets=self.rx_packets,
            tx_packets=self.tx_packets,
            protocols=dict(self.protocols),
            peers=dict(self.peers),
            last_ttl=self.last_ttl,
        )


def _in_networks(networks: tuple[ipaddress.IPv6Network, ...], ip: str) -> bool:
    address = ipaddress.IPv6Address(ip)
    return any(address in net for net in networks)


@lru_cache(maxsize=8192)
def _is_broadcast_or_multicast(dst_ip: str, dst_mac: Optional[str] = None) -> bool:
    if dst_mac and dst_mac.lower() == "ff:ff:ff:ff:ff:ff":
        return True
    try:
        addr = ipaddress.ip_address(dst_ip)
        if addr.is_multicast or dst_ip == "255.255.255.255":
            return True
        if dst_ip.endswith(".255"):
            return True
    except ValueError:
        return False
    return False


def _is_connection_attempt(
    proto: int, src_port: Optional[int], dst_port: Optional[int], tcp_flags: int
) -> bool:
    """Determina si el paquete inicia una conexión (evita falsos port_scan en respuestas).

    En TCP cuenta el SYN sin ACK. También los paquetes sin SYN, ACK ni RST: un equipo normal
    nunca los envía, pero sí los escaneos FIN, NULL y Xmas. En UDP descarta respuestas desde
    puertos de servicio conocidos hacia puertos efímeros (>= 1024).
    """
    if dst_port is None:
        return False
    if proto == PROTO_TCP:
        ack_or_rst = tcp_flags & 0x14
        return not ack_or_rst
    if proto == PROTO_UDP:
        return not (src_port in _WELL_KNOWN_UDP_PORTS and dst_port >= 1024)
    return False


def _protocol_name(proto: int, src_port: Optional[int], dst_port: Optional[int]) -> str:
    if proto == PROTO_ICMP:
        return "ICMP"
    if src_port is None or dst_port is None:
        return "Other"
    names, other = (
        (_WELL_KNOWN_TCP_PORTS, "TCP-Other") if proto == PROTO_TCP else (_WELL_KNOWN_UDP_PORTS, "UDP-Other")
    )
    return names.get(dst_port) or names.get(src_port) or other


def _sent_by_client(proto: int, src_port: Optional[int], dst_port: Optional[int], tcp_flags: int) -> bool:
    """Deduce si el paquete va de quien inició la conexión hacia el servicio."""
    if src_port is None or dst_port is None:
        return True
    if proto == PROTO_TCP and tcp_flags & 0x02:
        return not tcp_flags & 0x10  # SYN lo envía el cliente; SYN+ACK, el servicio
    known = _WELL_KNOWN_TCP_PORTS if proto == PROTO_TCP else _WELL_KNOWN_UDP_PORTS
    if (dst_port in known) != (src_port in known):
        return dst_port in known
    return src_port >= dst_port


class Sniffer:
    """Capturador pasivo de paquetes con DPI ligero y análisis de patrones."""

    def __init__(
        self,
        interface: Optional[str] = None,
        audit_logger: Optional[AuditLogger] = None,
        analyzer: Optional[TrafficAnalyzer] = None,
        event_bus: Optional[EventBus] = None,
        monitored_subnets: Optional[list[str]] = None,
        helper_path: Optional[str] = None,
    ):
        self.interface = interface
        self.helper_path = helper_path
        self._audit_logger = audit_logger
        self._analyzer = analyzer
        self._event_bus = event_bus
        self._monitored_networks = [
            ipaddress.ip_network(sub, strict=False)
            for sub in (monitored_subnets or [])
        ]

        self._lock = threading.Lock()
        self._stats: dict[str, TrafficStats] = defaultdict(TrafficStats)
        self._dns_queries: list[dict[str, Any]] = []
        # (dominio, IP) -> última respuesta que las relacionó
        self._dns_answers: dict[tuple[str, str], float] = {}
        self._flows: dict[tuple[Any, ...], Flow] = {}
        # Direcciones privadas de fuera de lo monitoreado: delatan otras subredes.
        self._remote_ips: set[str] = set()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._helper_proc: Optional[subprocess.Popen[bytes]] = None
        self._is_monitored_ip = lru_cache(maxsize=8192)(self._check_monitored_ip)
        # Un equipo tiene varias IPv6 que cambian: se reconoce por su MAC y se cuenta en su IPv4.
        self._ip_by_mac: dict[str, str] = {}
        self._ipv6_networks: tuple[ipaddress.IPv6Network, ...] = (_LINK_LOCAL,)
        self._ipv6_by_mac: dict[str, dict[str, None]] = {}  # la más reciente, al final
        self._is_neighbor = lru_cache(maxsize=8192)(partial(_in_networks, self._ipv6_networks))
        # motivo -> (última vez que se escribió, cuántos se omitieron desde entonces)
        self._malformed: dict[str, tuple[float, int]] = {}

    def update_devices(self, devices: Iterable[tuple[str, str]]) -> None:
        """Recibe los equipos (MAC, IPv4) del último escaneo, para saber de quién es cada IPv6."""
        found: dict[str, set[str]] = {}
        for mac, ip in devices:
            found.setdefault(mac.lower(), set()).add(ip)
        with self._lock:
            old = self._ip_by_mac
            current = {mac: old[mac] if old.get(mac) in ips else min(ips) for mac, ips in found.items()}
            taken = set(current.values())
            # Uno que no respondió esta vez sigue siendo el mismo, salvo que otro use ya su IP.
            kept = {mac: ip for mac, ip in old.items() if mac not in current and ip not in taken}
            self._ip_by_mac = {**kept, **current} if len(kept) < MAX_REMOTE_IPS else current
            self._ipv6_by_mac = {mac: ips for mac, ips in self._ipv6_by_mac.items() if mac in self._ip_by_mac}
        networks = (_LINK_LOCAL, *map(ipaddress.IPv6Network, sorted(local_ipv6_prefixes(self.interface))))
        if networks != self._ipv6_networks:
            self._ipv6_networks = networks
            self._is_neighbor = lru_cache(maxsize=8192)(partial(_in_networks, networks))

    def ipv6_addresses(self) -> dict[str, list[str]]:
        """Direcciones IPv6 vistas de cada equipo (por MAC), de la más reciente a la más antigua."""
        with self._lock:
            return {mac: list(reversed(ips)) for mac, ips in self._ipv6_by_mac.items()}

    def _find_devices(self, parsed: IpFrame, src_mac: str) -> Optional[tuple[str, str]]:
        """Cambia las IPv6 de la red por la IPv4 de su equipo. None si no se sabe de quién son.

        La MAC solo dice de quién es una dirección de esta red: lo que viene de Internet trae
        la MAC del router.
        """
        src, dst = parsed.src_ip, parsed.dst_ip
        if self._is_neighbor(src):
            owner = self._ip_by_mac.get(src_mac)
            if owner is None:
                return None
            with self._lock:
                seen = self._ipv6_by_mac.setdefault(src_mac, {})
                if next(reversed(seen), None) != src:
                    seen.pop(src, None)
                    seen[src] = None
                    if len(seen) > MAX_IPV6_PER_DEVICE:
                        del seen[next(iter(seen))]
            src = owner
        if self._is_neighbor(dst):
            owner = self._ip_by_mac.get(parsed.dst_mac)
            if owner is None:
                return None
            dst = owner
        return None if src == parsed.src_ip and dst == parsed.dst_ip else (src, dst)

    def _check_monitored_ip(self, ip: str) -> bool:
        if ":" in ip:  # las de los equipos de la red ya llegan como IPv4
            return False
        if not self._monitored_networks:
            return True
        try:
            addr = ipaddress.ip_address(ip)
            return any(addr in net for net in self._monitored_networks)
        except ValueError:
            return False

    def _log_malformed(self, reason: str) -> None:
        """Como mucho una línea por minuto y motivo: cualquiera en la red puede provocarlas."""
        if self._audit_logger is None:
            return
        now = time.monotonic()
        last, skipped = self._malformed.get(reason, (float("-inf"), 0))
        if now - last < 60.0:
            self._malformed[reason] = (last, skipped + 1)
            return
        if len(self._malformed) > 100:
            self._malformed.clear()
        self._malformed[reason] = (now, 0)
        self._audit_logger.log("malformed_packet_discarded", reason=reason, skipped=skipped)

    def _process_frame(self, frame: bytes) -> None:
        """Lee una trama capturada. Nunca falla por su contenido."""
        now = time.time()
        try:
            parsed = parse_frame(frame)
        except ValueError as exc:
            self._log_malformed(str(exc))
            return
        if parsed is None:  # otros protocolos: normales, no se miden
            return
        if isinstance(parsed, ArpFrame):
            self._record_arp(parsed, now)
            return
        src_ip, dst_ip = parsed.src_ip, parsed.dst_ip
        if ":" in src_ip:
            known = self._find_devices(parsed, frame[6:12].hex(":"))
            if known is None or parsed.is_upkeep:
                return
            src_ip, dst_ip = known
        dns = None
        if parsed.proto == PROTO_UDP and (
            parsed.dst_port in (53, 5353) or parsed.src_port in (53, 5353)
        ):
            dns = parse_dns_question(parsed.payload)
        self._record_ip(
            src_ip, dst_ip, parsed.dst_mac, parsed.length, parsed.ttl,
            parsed.proto, parsed.src_port, parsed.dst_port, parsed.tcp_flags, dns, now,
            (parsed.src_ip, parsed.dst_ip),
        )
        if parsed.defect and self._analyzer is not None:
            self._analyzer.observe_malformed(src_ip, dst_ip, parsed.defect, timestamp=now)
        if parsed.src_port == DNS_PORT:
            self._check_dns_reply(
                src_ip, dst_ip, frame[6:12].hex(":"),
                parsed.proto, parsed.tcp_flags, parsed.payload, now,
            )

    def _check_dns_reply(
        self, src_ip: str, dst_ip: str, src_mac: str, proto: int, tcp_flags: int, payload: bytes, now: float
    ) -> None:
        """Pasa al analizador las respuestas DNS y anota qué IP tiene cada dominio.

        En TCP cuenta el envío de datos (PSH), no un puerto abierto.
        """
        answered = is_dns_response(payload) if proto == PROTO_UDP else proto == PROTO_TCP and bool(tcp_flags & 0x08)
        if answered and self._analyzer is not None:
            self._analyzer.observe_dns_reply(src_ip, dst_ip, src_mac, timestamp=now)
        answer = parse_dns_answer(payload) if self._is_monitored_ip(dst_ip) else None
        if answer is not None and answer[0]:
            with self._lock:
                for ip in answer[1]:
                    if len(self._dns_answers) < MAX_DNS_ANSWERS:
                        self._dns_answers[(answer[0].lower(), ip)] = now

    def _record_arp(self, arp: ArpFrame, now: float) -> None:
        if self._analyzer is None:
            return
        self._analyzer.observe_arp(arp.sender_ip, arp.sender_mac, timestamp=now)
        if arp.is_request:
            self._analyzer.observe_arp_request(arp.sender_ip, arp.sender_mac, arp.target_ip, timestamp=now)

    def _record_ip(
        self,
        src_ip: str,
        dst_ip: str,
        dst_mac: Optional[str],
        pkt_len: int,
        ttl: Optional[int],
        proto: int,
        src_port: Optional[int],
        dst_port: Optional[int],
        tcp_flags: int,
        dns: Optional[tuple[str, str]],
        now: float,
        addresses: tuple[str, str],
    ) -> None:
        """Suma el paquete a las estadísticas y lo pasa al analizador.

        `addresses` son las del paquete: en IPv6, las conversaciones muestran las reales.
        """
        protocol = _protocol_name(proto, src_port, dst_port)
        track_src = self._is_monitored_ip(src_ip)
        track_dst = self._is_monitored_ip(dst_ip)

        with self._lock:
            if track_src:
                s = self._stats[src_ip]
                s.tx_bytes += pkt_len
                s.tx_packets += 1
                s.protocols[protocol] = s.protocols.get(protocol, 0) + pkt_len
                s.peers[dst_ip] = s.peers.get(dst_ip, 0) + pkt_len
                if ttl is not None:
                    s.last_ttl = ttl

            elif (
                proto != PROTO_ICMP  # los avisos de los routers del camino no son equipos
                and ":" not in src_ip
                and is_local_ip(src_ip)
                and len(self._remote_ips) < MAX_REMOTE_IPS
            ):
                self._remote_ips.add(src_ip)

            if track_dst:
                d = self._stats[dst_ip]
                d.rx_bytes += pkt_len
                d.rx_packets += 1
                d.protocols[protocol] = d.protocols.get(protocol, 0) + pkt_len
                d.peers[src_ip] = d.peers.get(src_ip, 0) + pkt_len

            if track_src or track_dst:
                self._add_to_flow(addresses[0], src_port, addresses[1], dst_port, proto, tcp_flags, protocol, pkt_len)

            if dns and dns[0] and track_src:
                self._dns_queries.append(
                    {"src_ip": src_ip, "domain": dns[0], "query_type": dns[1], "timestamp": now}
                )

        if self._analyzer is not None:
            is_broadcast = _is_broadcast_or_multicast(dst_ip, dst_mac)
            if (
                self._analyzer.watches_ports
                and src_port is not None
                and dst_port is not None
                and (proto == PROTO_UDP or (proto == PROTO_TCP and tcp_flags & 0x12 == 0x02))  # SYN sin ACK
            ):
                self._analyzer.observe_connection(
                    src_ip, src_port, dst_ip, dst_port, proto, is_broadcast=is_broadcast, timestamp=now
                )
            self._analyzer.observe_packet(
                src_ip=src_ip,
                dst_ip=dst_ip,
                dst_port=dst_port,
                protocol=protocol,
                is_broadcast=is_broadcast,
                timestamp=now,
                is_connection_attempt=_is_connection_attempt(proto, src_port, dst_port, tcp_flags),
                is_reply=not _sent_by_client(proto, src_port, dst_port, tcp_flags),
            )

    def _add_to_flow(
        self,
        src_ip: str,
        src_port: Optional[int],
        dst_ip: str,
        dst_port: Optional[int],
        proto: int,
        tcp_flags: int,
        protocol: str,
        pkt_len: int,
    ) -> None:
        """Suma el paquete a su conexión; ida y vuelta cuentan juntas. Requiere self._lock."""
        sent = (src_ip, src_port, dst_ip, dst_port, proto)
        reply = (dst_ip, dst_port, src_ip, src_port, proto)
        is_syn = proto == PROTO_TCP and bool(tcp_flags & 0x02)
        flow = None if is_syn else self._flows.get(sent) or self._flows.get(reply)
        if flow is None:
            # Un SYN aclara el sentido, aunque antes se hubiera deducido al revés.
            key, opposite = (
                (sent, reply) if _sent_by_client(proto, src_port, dst_port, tcp_flags) else (reply, sent)
            )
            flow = self._flows.get(key)
            if flow is None:
                wrong = self._flows.pop(opposite, None) if key != opposite else None
                if len(self._flows) >= MAX_FLOWS:
                    return
                flow = self._flows[key] = Flow(*key[:4], protocol, wrong.bytes_count if wrong else 0)
        flow.bytes_count += pkt_len

    def get_flows(self, reset: bool = False) -> list[Flow]:
        """Devuelve las conexiones vistas, con sus puertos."""
        with self._lock:
            flows = [replace(flow) for flow in self._flows.values()]
            if reset:
                self._flows.clear()
            return flows

    def get_remote_ips(self) -> set[str]:
        """Equipos privados que enviaron tráfico desde redes que no se monitorean."""
        with self._lock:
            return set(self._remote_ips)

    def get_stats(self, reset: bool = False) -> dict[str, TrafficStats]:
        """Devuelve una copia segura de las estadísticas por IP."""
        with self._lock:
            snapshot = {ip: stat.copy() for ip, stat in self._stats.items()}
            if reset:
                self._stats.clear()
            return snapshot

    def get_dns_answers(self, reset: bool = False) -> list[dict[str, Any]]:
        """Direcciones que el DNS dio para cada dominio."""
        with self._lock:
            answers = [{"domain": d, "ip": ip, "timestamp": ts} for (d, ip), ts in self._dns_answers.items()]
            if reset:
                self._dns_answers.clear()
            return answers

    def get_dns_queries(self, reset: bool = False) -> list[dict[str, Any]]:
        """Devuelve las consultas DNS capturadas."""
        with self._lock:
            queries = list(self._dns_queries)
            if reset:
                self._dns_queries.clear()
            return queries

    def _run_helper_sniff(self) -> None:
        if not self.helper_path or not self.interface:
            return
        proc: Optional[subprocess.Popen[bytes]] = None
        try:
            proc = subprocess.Popen(
                [self.helper_path, self.interface],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
            )
            self._helper_proc = proc
            stdout = proc.stdout
            if stdout is None:
                return
            while not self._stop_event.is_set():
                header = stdout.read(4)
                if len(header) < 4:
                    break
                (frame_len,) = struct.unpack("!I", header)
                if frame_len == 0 or frame_len > 65536:
                    break
                frame = stdout.read(frame_len)
                if len(frame) < frame_len:
                    break
                try:
                    self._process_frame(frame)
                except Exception as exc:
                    self._log_malformed(str(exc))
        except Exception as exc:
            if self._audit_logger is not None:
                self._audit_logger.log("sniffer_error", error=str(exc), interface=self.interface)
            if self._event_bus is not None:
                self._event_bus.publish("sniffer.error", {"error": str(exc)})
        finally:
            self._helper_proc = None
            if proc is not None and proc.poll() is None:
                try:
                    proc.terminate()
                    proc.wait(timeout=1.0)
                except Exception:
                    try:
                        proc.kill()
                    except Exception:
                        pass

    def _run_sniff(self) -> None:
        if self.helper_path and self.interface:
            self._run_helper_sniff()
            return
        try:
            interfaces = discover_local_subnets(include_virtual=bool(self.interface))
            ip = next((i.ip for i in interfaces if self.interface in (None, i.name)), None)
            link = open_link(self.interface, ip)
            try:
                while not self._stop_event.is_set():
                    frame = link.read()
                    if frame is None:
                        continue
                    try:
                        self._process_frame(frame)
                    except Exception as exc:
                        self._log_malformed(str(exc))
            finally:
                link.close()
        except Exception as exc:
            if self._audit_logger is not None:
                self._audit_logger.log("sniffer_error", error=str(exc), interface=self.interface)
            if self._event_bus is not None:
                self._event_bus.publish("sniffer.error", {"error": str(exc)})

    def start(self) -> None:
        """Inicia la captura pasiva en un hilo daemon separado."""
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run_sniff,
            name="lanmon-sniffer",
            daemon=True,
        )
        self._thread.start()

    def stop(self, timeout: float = 2.0) -> None:
        """Detiene limpiamente el hilo de captura."""
        self._stop_event.set()
        proc = self._helper_proc
        if proc is not None and proc.poll() is None:
            try:
                if proc.stdin is not None:
                    proc.stdin.close()
            except Exception:
                pass
            try:
                proc.terminate()
            except Exception:
                pass
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=timeout)
        self._thread = None
