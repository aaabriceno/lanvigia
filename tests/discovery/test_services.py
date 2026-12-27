import socket

from lanmon.discovery.profiler import COMMON_PROFILE_PORTS
from lanmon.discovery.services import DEEP_SCAN_PORTS, SERVICE_NAMES, scan_ports, service_name


def test_service_names():
    assert service_name(22) == "SSH"
    assert service_name(445) == "Archivos compartidos (SMB)"
    assert service_name(54321) == "Desconocido"


def test_deep_scan_list_is_bounded_and_named():
    assert set(COMMON_PROFILE_PORTS) <= set(DEEP_SCAN_PORTS)
    assert len(DEEP_SCAN_PORTS) == len(set(DEEP_SCAN_PORTS)) <= 100
    assert all(port in SERVICE_NAMES for port in DEEP_SCAN_PORTS)


def test_scan_ports_reports_only_open_ones_sorted():
    servers = [socket.create_server(("127.0.0.1", 0)) for _ in range(2)]
    probe = socket.create_server(("127.0.0.1", 0))
    closed = probe.getsockname()[1]
    probe.close()
    opened = [s.getsockname()[1] for s in servers]
    try:
        assert scan_ports("127.0.0.1", ports=(closed, *sorted(opened, reverse=True))) == sorted(opened)
    finally:
        for server in servers:
            server.close()
