import pytest

from lanmon.core import identity_service
from lanmon.discovery.identity import DeviceIdentity


@pytest.fixture(autouse=True)
def _no_real_network_identification(monkeypatch):
    """Ninguna prueba debe consultar ni sondear equipos de la red real."""
    monkeypatch.setattr(identity_service, "identify_device", lambda ip: DeviceIdentity())
    monkeypatch.setattr(identity_service, "scan_ports", lambda ip: [])
