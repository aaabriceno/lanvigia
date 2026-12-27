"""Prepara las subredes para la interfaz: estado, recuentos y árbol."""
import ipaddress
import json
import math
import time
from typing import Any, Iterable, Optional

from lanmon.discovery.scanner import validate_subnet
from lanmon.discovery.subnets import build_tree

# Una red que ya no aparece (por ejemplo, la de otro Wi-Fi) deja de mostrarse.
_STALE_AFTER = 120.0
# Coste de L3Scanner: 5 puertos de 0,35 s por dirección, 32 a la vez.
_SECONDS_PER_ADDRESS = 5 * 0.35 / 32


def scan_minutes(cidr: str) -> int:
    """Minutos aproximados que tarda el primer escaneo de una red remota."""
    return math.ceil(ipaddress.IPv4Network(cidr).num_addresses * _SECONDS_PER_ADDRESS / 60)


def subnet_state(
    rows: list[dict[str, Any]],
    approved: Iterable[str],
    automatic: Iterable[str],
    pending: Iterable[str],
    devices: list[dict[str, Any]],
    alert_ips: Iterable[Optional[str]],
    gateway: Optional[str] = None,
    now: Optional[float] = None,
) -> dict[str, Any]:
    """Devuelve {"tree": [...], "found": redes a la espera de una decisión}."""
    now = time.time() if now is None else now
    approved, automatic, pending = set(approved), set(automatic), set(pending)
    alert_ips = set(alert_ips)
    chosen = approved | automatic

    known = {row["cidr"]: row for row in rows if row["cidr"] in chosen or now - row["last_seen"] <= _STALE_AFTER}
    for cidr in sorted(chosen - known.keys()):
        known[cidr] = {"cidr": cidr, "source": "interface" if cidr in automatic else "manual", "last_seen": now}

    networks = {cidr: ipaddress.IPv4Network(cidr) for cidr in known}
    exact = [net for cidr, net in networks.items() if known[cidr].get("is_exact", 1) and net.prefixlen >= 16]
    addresses = [(int(ipaddress.IPv4Address(d["ip"])), d) for d in devices if d.get("ip")]

    items: list[dict[str, Any]] = []
    for cidr, row in known.items():
        net = networks[cidr]
        is_exact = bool(row.get("is_exact", 1))
        # Una suposición sobra si ya se conoce la red real que la contiene.
        if not is_exact and cidr not in chosen and any(net.subnet_of(other) for other in exact):
            continue
        source = row["source"]
        if source == "interface" and cidr not in automatic and now - row["last_seen"] > _STALE_AFTER:
            source = "manual"  # se aprobó estando conectado a ella, pero ya no lo está
        first, last = int(net[0]), int(net[-1])
        inside = [d for address, d in addresses if first <= address <= last]
        if cidr in pending:
            status = "pending"
        elif cidr in chosen:
            status = "scanned"
        elif row.get("ignored"):
            status = "ignored"
        elif not validate_subnet(cidr):
            status = "too_big"
        else:
            status = "found"
        items.append(
            {
                "cidr": cidr,
                "source": source,
                "gateway": row.get("gateway"),
                "exact": is_exact,
                "hops": json.loads(row["hops_json"]) if row.get("hops_json") else [],
                "status": status,
                "automatic": cidr in automatic,
                "devices": len(inside),
                "online": sum(1 for d in inside if d.get("is_online")),
                "alerts": sum(1 for d in inside if d["ip"] in alert_ips),
                "minutes": scan_minutes(cidr) if status in ("found", "pending") else None,
            }
        )
    items.sort(key=lambda item: networks[item["cidr"]])
    return {"tree": build_tree(items, gateway), "found": sum(item["status"] == "found" for item in items)}
