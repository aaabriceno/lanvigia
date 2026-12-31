"""Captura propia: nunca abre una tarjeta real."""
import ctypes
import errno
import os
import socket
import struct
import sys
import time

import pytest

from lanmon import link
from lanmon.traffic import sniffer as sniffer_module
from lanmon.traffic.sniffer import Sniffer

FRAME = bytes.fromhex("aabbcc000002aabbcc0000010800") + b"datos"


@pytest.fixture
def pcap():
    try:
        return link.load_pcap()
    except OSError:
        pytest.skip("sin libpcap ni Npcap")


def _capture_file(path, linktype=1):
    path.write_bytes(
        struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype)
        + struct.pack("<IIII", 1, 0, len(FRAME), len(FRAME)) + FRAME
    )
    return str(path).encode()


def _open_file(lib, path):
    lib.pcap_open_offline.restype = ctypes.c_void_p
    lib.pcap_open_offline.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
    return lib.pcap_open_offline(path, ctypes.create_string_buffer(256))


def test_pcap_reads_frames(pcap, tmp_path):
    card = link.PcapLink(pcap, _open_file(pcap, _capture_file(tmp_path / "a.cap")))
    assert card.read() == FRAME
    with pytest.raises(OSError):  # fin del archivo: ya no hay captura
        card.read()
    card.close()
    card.close()


def test_pcap_rejects_other_link_types(pcap, tmp_path):
    with pytest.raises(OSError, match="Ethernet"):
        link.PcapLink(pcap, _open_file(pcap, _capture_file(tmp_path / "a.cap", linktype=101)))


class FakeDevices:
    """Lista de tarjetas como la que devuelve Npcap."""

    def __init__(self, families=(2, 0)):
        def address(ip, following=None):
            sockaddr = link._SockAddr((ctypes.c_ubyte * 4)(*families), (ctypes.c_ubyte * 4)(*socket.inet_aton(ip)))
            return link._PcapAddr(following, ctypes.pointer(sockaddr), None, None, None)

        without_ip = link._PcapAddr(None, None, None, None, None)
        self.second = link._PcapIf(None, b"dos", None, ctypes.pointer(address("192.0.2.20")), 0)
        self.first = link._PcapIf(ctypes.pointer(self.second), b"uno", None, ctypes.pointer(without_ip), 0)
        self.freed = 0

    def pcap_findalldevs(self, target, errors):
        target._obj.contents = self.first
        return 0

    def pcap_freealldevs(self, first):
        self.freed += 1


@pytest.mark.parametrize("families", [(2, 0), (16, 2)])  # Windows y macOS
def test_card_is_found_by_its_ip(families):
    devices = FakeDevices(families)
    assert link.find_device(devices, "192.0.2.20") == b"dos"
    with pytest.raises(OSError):
        link.find_device(devices, "192.0.2.99")
    assert devices.freed == 2


@pytest.mark.skipif(sys.platform != "linux", reason="AF_PACKET solo existe en Linux")
def test_linux_socket_retries_when_the_card_is_busy(monkeypatch):
    class Busy:
        calls = 0

        def send(self, frame):
            self.calls += 1
            if self.calls < 3:
                raise OSError(errno.ENOBUFS, "llena")

    card = link.PacketSocket.__new__(link.PacketSocket)
    card._sock = Busy()
    card.send(FRAME)
    assert card._sock.calls == 3


@pytest.mark.skipif(sys.platform != "linux" or os.geteuid() == 0, reason="necesita no ser root")
def test_linux_without_permission():
    with pytest.raises(PermissionError):
        link.open_link("lo")


def test_sniffer_reads_the_link_until_stopped(monkeypatch):
    class Card:
        closed = False
        frames = [b"\x00", bytes.fromhex(
            "aabbcc000002aabbcc0000010800" "4500001c0000000040110000c000020ac0000214" "c35000350008" "0000"
        )]

        def read(self):
            if self.frames:
                return self.frames.pop(0)
            time.sleep(0.01)
            return None

        def close(self):
            self.closed = True

    card = Card()
    monkeypatch.setattr(sniffer_module, "open_link", lambda name, ip: card)
    sniffer = Sniffer(interface="eth9")
    sniffer.start()
    deadline = time.monotonic() + 5
    while not sniffer.get_stats() and time.monotonic() < deadline:
        time.sleep(0.01)
    sniffer.stop()
    assert sniffer.get_stats()["192.0.2.10"].tx_bytes == 28
    assert card.closed
