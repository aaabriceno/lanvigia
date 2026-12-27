"""Construye el motor completo. Lo comparten la terminal, el servidor web y el escritorio."""
import ipaddress
from typing import Optional, Protocol

from lanmon.core.engine import LanMonitorEngine
from lanmon.core.event_bus import EventBus
from lanmon.discovery.profiler import COMMON_PROFILE_PORTS, DeviceProfiler, discover_local_subnets
from lanmon.discovery.scanner import (
    ArpCacheScanner,
    ArpScanner,
    BackgroundScanner,
    L3Scanner,
    LocalHostScanner,
    MultiSubnetScanner,
    Scanner,
    validate_subnet,
)
from lanmon.own_probes import PROBES
from lanmon.security.audit_log import AuditLogger
from lanmon.security.privileges import get_privilege_status
from lanmon.storage.db import Database
from lanmon.tracker.tracker import Tracker
from lanmon.traffic.analyzer import TrafficAnalyzer
from lanmon.traffic.sniffer import Sniffer


class EngineConfig(Protocol):
    """Datos que necesita el motor, sin depender de la interfaz que los aporte."""

    db_path: str
    audit_log_path: str
    interface: Optional[str]
    subnets: list[str]
    l3_subnets: list[str]
    profile_ports: bool
    scan_ports: list[int]
    # Escanear las otras redes sin esperar por ellas. False: un único escaneo completo.
    remote_in_background: bool


def _arp_scan_threshold(subnets: list[str]) -> int:
    """Direcciones consultadas por ARP que delatan un rastreo: la mitad de la red, entre 12 y 40."""
    sizes = [ipaddress.ip_network(sub, strict=False).num_addresses for sub in subnets]
    return max(12, min(40, min(sizes, default=256) // 2))


def default_engine_factory(
    config: EngineConfig,
    db_key: str,
    event_bus: EventBus,
) -> tuple[LanMonitorEngine, str]:
    """Construye el motor soportando captura L2 completa o fallback L3+ARP sin privilegios."""
    priv = get_privilege_status()
    can_l2 = bool(priv.get("can_capture_l2"))
    helper_path = priv.get("helper_path")
    helper_str = str(helper_path) if helper_path else None

    local_ifaces = discover_local_subnets()
    if config.interface:
        matching_ifaces = [i for i in local_ifaces if i.name == config.interface]
    else:
        matching_ifaces = local_ifaces[:1] if local_ifaces else []

    l2_pairs: list[tuple[str, Optional[str]]] = []
    if config.subnets:
        for sub in config.subnets:
            if not validate_subnet(sub):
                raise ValueError(f"Subred inválida o demasiado amplia: {sub}")
            matched = next((i.name for i in local_ifaces if i.subnet == sub), None)
            l2_pairs.append((sub, matched or config.interface or (local_ifaces[0].name if local_ifaces else None)))
    else:
        for iface in matching_ifaces:
            if validate_subnet(iface.subnet):
                l2_pairs.append((iface.subnet, iface.name))

    l2_subnets = [sub for sub, _ in l2_pairs]
    for sub in config.l3_subnets:
        if not validate_subnet(sub):
            raise ValueError(f"Subred L3 inválida o demasiado amplia: {sub}")

    # Una red aprobada que está conectada a este equipo se escanea por ARP, con sus MAC.
    connected = {iface.subnet: iface.name for iface in local_ifaces}
    own_l2 = {sub for sub, _ in l2_pairs}
    l2_pairs.extend(
        (sub, connected[sub]) for sub in config.l3_subnets if sub in connected and sub not in own_l2
    )
    remote_subnets = [sub for sub in config.l3_subnets if sub not in connected and sub not in own_l2]

    interface = config.interface or (matching_ifaces[0].name if matching_ifaces else None)
    profiler = DeviceProfiler(ports=tuple(config.scan_ports) or COMMON_PROFILE_PORTS)

    scanners: list[Scanner] = [LocalHostScanner(interface=interface)]
    if can_l2:
        capture_mode = "l2_raw"
        scanners.extend(
            ArpScanner(
                subnet=sub,
                iface=sub_iface,
                profiler=profiler,
                profile_ports=config.profile_ports,
                helper_path=helper_str,
            )
            for sub, sub_iface in l2_pairs
        )
    else:
        capture_mode = "l3_unprivileged"
        # En modo sin privilegios combinamos caché ARP del SO + sondeo L3 rápido
        for sub, _sub_iface in l2_pairs:
            scanners.append(
                L3Scanner(
                    subnet=sub,
                    probe_ports=(80, 443, 22, 445, 3389, 8080),
                    timeout=0.22,
                    max_workers=32,
                    profiler=profiler,
                    profile_ports=config.profile_ports,
                )
            )
            scanners.append(
                ArpCacheScanner(
                    subnet=sub,
                    profiler=profiler,
                    profile_ports=config.profile_ports,
                )
            )

    remote: list[Scanner] = [
        L3Scanner(
            subnet=sub,
            profiler=profiler,
            profile_ports=config.profile_ports,
        )
        for sub in remote_subnets
    ]
    if remote and config.remote_in_background:
        scanners.append(BackgroundScanner(remote))
    else:
        scanners.extend(remote)

    scanner: Scanner = scanners[0] if len(scanners) == 1 else MultiSubnetScanner(scanners)
    audit_logger = AuditLogger(config.audit_log_path)
    audit_logger.log(
        "engine_initialized",
        capture_mode=capture_mode,
        can_capture_l2=can_l2,
        no_new_privs=priv.get("no_new_privs"),
    )

    db = Database(config.db_path, key=db_key)
    tracker = Tracker(db=db, event_bus=event_bus, offline_grace_scans=2)

    analyzer = TrafficAnalyzer(
        event_bus=event_bus,
        arp_scan_threshold=_arp_scan_threshold(l2_subnets),
        own_ips={iface.ip for iface in local_ifaces},
        own_probes=PROBES,
    )

    sniffer = Sniffer(
        interface=interface,
        audit_logger=audit_logger,
        analyzer=analyzer,
        event_bus=event_bus,
        monitored_subnets=l2_subnets + list(config.l3_subnets),
        helper_path=helper_str,
    )

    engine = LanMonitorEngine(
        scanner=scanner,
        tracker=tracker,
        sniffer=sniffer,
        analyzer=analyzer,
        db=db,
        audit_logger=audit_logger,
        event_bus=event_bus,
    )
    return engine, capture_mode
