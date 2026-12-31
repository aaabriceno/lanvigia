"""Envío y captura de tramas Ethernet sin el helper `lanmon-cap`.

En Linux usa un socket AF_PACKET (necesita root o CAP_NET_RAW). En Windows usa Npcap y en
macOS la libpcap del sistema: las dos ofrecen las mismas funciones, que se llaman con ctypes.
"""
import ctypes
import ctypes.util
import errno
import os
import socket
import struct
import sys
import time
from pathlib import Path
from typing import Any, Optional, Protocol

SNAPLEN = 65535
_READ_WAIT = 0.2  # cada cuánto se devuelve el control si no llega nada
_ETHERNET = 1  # DLT_EN10MB
_ERRBUF_SIZE = 256


class Link(Protocol):
    def read(self) -> Optional[bytes]:
        """Siguiente trama, o None si no llegó ninguna en un instante."""

    def send(self, frame: bytes) -> None: ...

    def close(self) -> None: ...


class PacketSocket:
    """Socket AF_PACKET de Linux."""

    _ETH_P_ALL = 0x0003
    _SOL_PACKET, _ADD_MEMBERSHIP, _PROMISC = 263, 1, 1

    def __init__(self, interface: Optional[str]):
        self._sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(self._ETH_P_ALL))
        try:
            # Un barrido grande recibe muchas respuestas a la vez.
            self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
            if interface:
                self._sock.bind((interface, 0))
                request = struct.pack("iHH8s", socket.if_nametoindex(interface), self._PROMISC, 0, b"")
                self._sock.setsockopt(self._SOL_PACKET, self._ADD_MEMBERSHIP, request)
            self._sock.settimeout(_READ_WAIT)
        except OSError:
            self._sock.close()
            raise

    def read(self) -> Optional[bytes]:
        try:
            return self._sock.recv(SNAPLEN)
        except TimeoutError:
            return None

    def send(self, frame: bytes) -> None:
        for _ in range(100):
            try:
                self._sock.send(frame)
                return
            except OSError as exc:
                if exc.errno != errno.ENOBUFS:
                    raise
                time.sleep(0.002)  # cola de la tarjeta llena: se vacía enseguida
        raise OSError(errno.ENOBUFS, "la tarjeta de red no admite más envíos")

    def close(self) -> None:
        self._sock.close()


class _SockAddr(ctypes.Structure):
    # La dirección IPv4 está en el mismo sitio en Windows y macOS; la familia, no.
    _fields_ = [("head", ctypes.c_ubyte * 4), ("ipv4", ctypes.c_ubyte * 4)]


class _PcapAddr(ctypes.Structure):
    pass


_PcapAddr._fields_ = [
    ("next", ctypes.POINTER(_PcapAddr)),
    ("addr", ctypes.POINTER(_SockAddr)),
    ("netmask", ctypes.c_void_p),
    ("broadaddr", ctypes.c_void_p),
    ("dstaddr", ctypes.c_void_p),
]


class _PcapIf(ctypes.Structure):
    pass


_PcapIf._fields_ = [
    ("next", ctypes.POINTER(_PcapIf)),
    ("name", ctypes.c_char_p),
    ("description", ctypes.c_char_p),
    ("addresses", ctypes.POINTER(_PcapAddr)),
    ("flags", ctypes.c_uint),
]


class _PacketHeader(ctypes.Structure):
    # c_long mide 4 bytes en Windows y 8 en Linux y macOS, igual que en su timeval.
    _fields_ = [
        ("seconds", ctypes.c_long),
        ("micros", ctypes.c_long),
        ("caplen", ctypes.c_uint32),
        ("length", ctypes.c_uint32),
    ]


def _library_path() -> Optional[str]:
    if sys.platform != "win32":
        return ctypes.util.find_library("pcap")
    # Rutas fijas del sistema: nunca se busca en PATH ni en la carpeta actual.
    system32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
    return next((str(p) for p in (system32 / "Npcap" / "wpcap.dll", system32 / "wpcap.dll") if p.is_file()), None)


def load_pcap(path: Optional[str] = None) -> Any:
    """Carga la biblioteca y declara las funciones que se usan."""
    path = path or _library_path()
    if path is None:
        raise OSError("No se encontró Npcap. Instálalo desde https://npcap.com." if sys.platform == "win32"
                      else "No se encontró la biblioteca libpcap.")
    lib = ctypes.CDLL(path)
    pointer, text, integer = ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int
    signatures: dict[str, tuple[Any, list[Any]]] = {
        "pcap_findalldevs": (integer, [ctypes.POINTER(ctypes.POINTER(_PcapIf)), text]),
        "pcap_freealldevs": (None, [ctypes.POINTER(_PcapIf)]),
        "pcap_open_live": (pointer, [text, integer, integer, integer, text]),
        "pcap_datalink": (integer, [pointer]),
        "pcap_next_ex": (
            integer,
            [pointer, ctypes.POINTER(ctypes.POINTER(_PacketHeader)), ctypes.POINTER(ctypes.POINTER(ctypes.c_ubyte))],
        ),
        "pcap_sendpacket": (integer, [pointer, ctypes.c_char_p, integer]),
        "pcap_geterr": (text, [pointer]),
        "pcap_close": (None, [pointer]),
    }
    for name, (result, arguments) in signatures.items():
        function = getattr(lib, name)
        function.restype, function.argtypes = result, arguments
    return lib


def _message(raw: Optional[bytes]) -> str:
    return (raw or b"").decode("utf-8", errors="replace").strip() or "error desconocido"


def find_device(lib: Any, ip: str) -> bytes:
    """Nombre interno de la tarjeta con esa IP. Npcap no usa los nombres que muestra Windows."""
    errors = ctypes.create_string_buffer(_ERRBUF_SIZE)
    first = ctypes.POINTER(_PcapIf)()
    if lib.pcap_findalldevs(ctypes.byref(first), errors) != 0:
        raise OSError(f"No se pudieron listar las tarjetas de red: {_message(errors.value)}")
    wanted = socket.inet_aton(ip)
    try:
        device = first
        while device:
            address = device.contents.addresses
            while address:
                found = address.contents.addr
                if found and socket.AF_INET in found.contents.head[:2] and bytes(found.contents.ipv4) == wanted:
                    return bytes(device.contents.name)
                address = address.contents.next
            device = device.contents.next
    finally:
        lib.pcap_freealldevs(first)
    raise OSError("Npcap no encuentra la tarjeta de red elegida." if sys.platform == "win32"
                  else "No se encontró la tarjeta de red elegida.")


class PcapLink:
    """Tarjeta abierta con Npcap o libpcap. Todas las llamadas deben venir del mismo hilo."""

    def __init__(self, lib: Any, handle: Any):
        self._lib, self._handle = lib, handle
        if not handle:
            raise OSError("no se pudo abrir la captura")
        if lib.pcap_datalink(handle) != _ETHERNET:
            self.close()
            raise OSError("La tarjeta de red no usa Ethernet y no se puede capturar.")

    @classmethod
    def open(cls, ip: str) -> "PcapLink":
        lib = load_pcap()
        errors = ctypes.create_string_buffer(_ERRBUF_SIZE)
        handle = lib.pcap_open_live(find_device(lib, ip), SNAPLEN, 1, int(_READ_WAIT * 1000), errors)
        if not handle:
            raise OSError(f"No se pudo abrir la tarjeta de red: {_message(errors.value)}")
        return cls(lib, handle)

    def read(self) -> Optional[bytes]:
        header = ctypes.POINTER(_PacketHeader)()
        data = ctypes.POINTER(ctypes.c_ubyte)()
        result = self._lib.pcap_next_ex(self._handle, ctypes.byref(header), ctypes.byref(data))
        if result == 1:
            return ctypes.string_at(data, header.contents.caplen)
        if result == 0:
            return None
        raise OSError(f"La captura se detuvo: {_message(self._lib.pcap_geterr(self._handle))}")

    def send(self, frame: bytes) -> None:
        if self._lib.pcap_sendpacket(self._handle, frame, len(frame)) != 0:
            raise OSError(f"No se pudo enviar: {_message(self._lib.pcap_geterr(self._handle))}")

    def close(self) -> None:
        if self._handle:
            self._lib.pcap_close(self._handle)
            self._handle = None


def open_link(interface: Optional[str], ip: Optional[str] = None) -> Link:
    """Abre la tarjeta para leer y enviar tramas. Fuera de Linux hace falta su IP."""
    if sys.platform == "linux":
        return PacketSocket(interface)
    if not ip:
        raise OSError("No se encontró una tarjeta de red activa.")
    return PcapLink.open(ip)
