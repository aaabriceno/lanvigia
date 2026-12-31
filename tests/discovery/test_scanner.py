import pytest
from scapy.layers.l2 import ARP, Ether

from lanmon.discovery import scanner as scanner_module
from lanmon.discovery.profiler import NetworkInterfaceInfo
from lanmon.discovery.scanner import ArpScanner, validate_subnet
from lanmon.own_probes import PROBES

PC_MAC, OTHER_MAC = "aa:bb:cc:00:00:01", "aa:bb:cc:dd:ee:ff"


def test_valid_cidr():
    assert validate_subnet("192.168.1.0/24") is True


def test_invalid_cidr_rejected():
    assert validate_subnet("not-a-subnet") is False


def test_absurd_range_rejected():
    assert validate_subnet("0.0.0.0/0") is False


class FakeLink:
    """Tarjeta de red que devuelve tramas preparadas."""

    def __init__(self, frames):
        self.frames, self.sent, self.closed = list(frames), [], False

    def read(self):
        return self.frames.pop(0) if self.frames else None

    def send(self, frame):
        self.sent.append(frame)

    def close(self):
        self.closed = True


def _reply(ip, op=2):
    return bytes(Ether(src=OTHER_MAC, dst=PC_MAC) / ARP(op=op, psrc=ip, hwsrc=OTHER_MAC, pdst="192.168.1.5"))


@pytest.fixture
def card(monkeypatch):
    info = NetworkInterfaceInfo("eth9", "192.168.1.5", "255.255.255.0", "192.168.1.0/24", PC_MAC)
    monkeypatch.setattr(scanner_module, "discover_local_subnets", lambda include_virtual=False: [info])
    monkeypatch.setattr(scanner_module, "_resolve_hostname_safe", lambda ip: None)
    return info


def test_scan_sends_requests_and_reads_replies(card, monkeypatch):
    link = FakeLink([
        _reply("192.168.1.10"),
        _reply("192.168.1.11", op=1),  # pregunta, no respuesta
        _reply("10.0.0.9"),  # de otra red
        b"\x00" * 13,
        None,
    ])
    monkeypatch.setattr(scanner_module, "open_link", lambda name, ip: link)
    noted = []
    monkeypatch.setattr(PROBES, "note_arp", noted.append)

    [device] = ArpScanner("192.168.1.0/24", timeout=0.05).scan()

    assert (device.ip, device.mac) == ("192.168.1.10", OTHER_MAC)
    assert link.closed and len(link.sent) == len(noted) == 254
    assert link.sent[0] == bytes(
        Ether(src=PC_MAC, dst="ff:ff:ff:ff:ff:ff")
        / ARP(op=1, hwsrc=PC_MAC, psrc="192.168.1.5", hwdst="00:00:00:00:00:00", pdst="192.168.1.1")
    )


@pytest.mark.parametrize("error, expected", [(PermissionError(1, "no"), PermissionError), (OSError("x"), RuntimeError)])
def test_scan_errors_are_explained(card, monkeypatch, error, expected):
    def fail(name, ip):
        raise error

    monkeypatch.setattr(scanner_module, "open_link", fail)
    with pytest.raises(expected):
        ArpScanner("192.168.1.0/24").scan()
