import errno
import ipaddress
import os
import re
import socket
import struct
import subprocess
import sys
import threading
import time
from abc import ABC, abstractmethod
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Optional

from scapy.all import ARP, Ether, conf, srp

from lanmon.discovery.profiler import (
    DeviceProfiler,
    classify_device,
    discover_local_subnets,
    is_randomized_mac,
)
from lanmon.own_probes import PROBES

_MIN_PREFIX_LENGTH = 16
_SOCKET_TIMEOUT_LOCK = threading.Lock()


@dataclass(frozen=True)
class Device:
    """Representa un dispositivo detectado en la red (inmutable)."""
    ip: str
    mac: str
    hostname: Optional[str] = None
    vendor: Optional[str] = None
    subnet: Optional[str] = None
    device_type: Optional[str] = None
    os_guess: Optional[str] = None
    open_ports: tuple[int, ...] = ()
    latency_ms: Optional[float] = None
    discovery_method: str = "arp"


def validate_subnet(subnet: str) -> bool:
    """Valida formato CIDR y restringe rangos masivos no deseados."""
    try:
        network = ipaddress.ip_network(subnet, strict=True)
    except ValueError:
        return False
    return network.prefixlen >= _MIN_PREFIX_LENGTH


def _resolve_hostname_safe(ip: str) -> Optional[str]:
    """Resuelve DNS inverso para una IP capturando errores esperables de red."""
    try:
        hostname, _, _ = socket.gethostbyaddr(ip)
        return hostname
    except (socket.herror, socket.gaierror, TimeoutError, OSError):
        return None


def _resolve_hostnames_parallel(
    ips: list[str],
    max_workers: int,
    timeout: float = 0.6,
) -> list[Optional[str]]:
    """Resuelve hostnames en paralelo protegiendo el timeout global de socket."""
    if not ips:
        return []
    pool_size = max(1, min(max_workers, len(ips)))
    with _SOCKET_TIMEOUT_LOCK:
        old_timeout = socket.getdefaulttimeout()
        socket.setdefaulttimeout(timeout)
        try:
            with ThreadPoolExecutor(max_workers=pool_size) as executor:
                return list(executor.map(_resolve_hostname_safe, ips))
        finally:
            socket.setdefaulttimeout(old_timeout)


class Scanner(ABC):
    """Interfaz abstracta para escáneres de red (Capa 2 o Capa 3)."""

    @abstractmethod
    def scan(self) -> list[Device]:
        pass

    def pending_subnets(self) -> set[str]:
        """Redes de las que todavía no hay ningún resultado."""
        return set()

    def stop(self) -> None:
        """Interrumpe un recorrido en curso, si se puede."""


class ArpScanner(Scanner):
    """Escáner de red local basado en solicitudes ARP (Capa 2)."""

    def __init__(
        self,
        subnet: str,
        timeout: float = 2.0,
        max_workers: int = 15,
        iface: Optional[str] = None,
        profiler: Optional[DeviceProfiler] = None,
        profile_ports: bool = False,
        helper_path: Optional[str] = None,
    ):
        if not validate_subnet(subnet):
            raise ValueError(f"Subred inválida o rango demasiado amplio: {subnet}")
        self.subnet = subnet
        self.timeout = timeout
        self.max_workers = max_workers
        self.iface = iface
        self.profiler = profiler
        self.profile_ports = profile_ports
        self.helper_path = helper_path

    def _resolve_hostname(self, ip: str) -> Optional[str]:
        """Intenta resolver el nombre de host mediante DNS inverso de forma segura."""
        with _SOCKET_TIMEOUT_LOCK:
            old_timeout = socket.getdefaulttimeout()
            socket.setdefaulttimeout(0.6)
            try:
                return _resolve_hostname_safe(ip)
            finally:
                socket.setdefaulttimeout(old_timeout)

    def _resolve_vendor(self, mac: str) -> Optional[str]:
        """Resuelve el fabricante a partir del prefijo OUI de la MAC o detecta MAC privada."""
        try:
            vendor = conf.manufdb._get_manuf(mac)
            if vendor and vendor != mac:
                return vendor
        except Exception:
            pass
        if is_randomized_mac(mac):
            return "Private/Randomized MAC"
        return None

    def _scan_with_helper(self) -> list[tuple[str, str]]:
        """Ejecuta el barrido ARP mediante el micro-worker aislado lanmon-cap."""
        if not self.helper_path or not self.iface:
            return []
        iface_info = next(
            (i for i in discover_local_subnets(include_virtual=True) if i.name == self.iface),
            None,
        )
        if iface_info is None or not iface_info.mac:
            return []

        network = ipaddress.ip_network(self.subnet, strict=True)
        proc = subprocess.Popen(
            [self.helper_path, self.iface],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        replies: dict[str, str] = {}
        try:
            assert proc.stdin is not None and proc.stdout is not None
            try:
                # Solo cambia la dirección buscada, los últimos 4 bytes: se arma una sola vez.
                prefix = bytes(
                    Ether(src=iface_info.mac, dst="ff:ff:ff:ff:ff:ff")
                    / ARP(hwsrc=iface_info.mac, psrc=iface_info.ip, pdst="0.0.0.0")
                )[:-4]
                size = struct.pack("!I", len(prefix) + 4)
                for host_ip in network.hosts():
                    PROBES.note_arp(str(host_ip))
                    proc.stdin.write(size + prefix + host_ip.packed)
                proc.stdin.flush()
            except BrokenPipeError as exc:
                err_txt = ""
                if proc.stderr is not None:
                    err_txt = proc.stderr.read().decode("utf-8", errors="ignore").strip()
                raise RuntimeError(
                    f"El helper de captura terminó inesperadamente ({err_txt or exc})."
                ) from exc

            deadline = time.monotonic() + self.timeout

            def _reader_loop() -> None:
                assert proc.stdout is not None
                while time.monotonic() < deadline:
                    hdr = proc.stdout.read(4)
                    if len(hdr) < 4:
                        break
                    (flen,) = struct.unpack("!I", hdr)
                    if flen == 0 or flen > 65536:
                        break
                    raw_frame = proc.stdout.read(flen)
                    if len(raw_frame) < flen:
                        break
                    if raw_frame[12:14] != b"\x08\x06":  # aquí solo interesan las respuestas ARP
                        continue
                    try:
                        pkt = Ether(raw_frame)
                        if pkt.haslayer(ARP):
                            arp_layer = pkt[ARP]
                            if int(arp_layer.op) == 2 and arp_layer.psrc and arp_layer.hwsrc:
                                if ipaddress.ip_address(arp_layer.psrc) in network:
                                    replies[arp_layer.psrc] = str(arp_layer.hwsrc).lower()
                    except Exception:
                        continue

            reader = threading.Thread(target=_reader_loop, daemon=True)
            reader.start()
            reader.join(timeout=self.timeout)
        finally:
            try:
                if proc.stdin is not None:
                    proc.stdin.close()
            except Exception:
                pass
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=1.0)
                except Exception:
                    proc.kill()
        return list(replies.items())

    def scan(self) -> list[Device]:
        """Realiza el barrido ARP y resuelve metadatos en paralelo."""
        if self.helper_path and self.iface:
            raw_devices = self._scan_with_helper()
        else:
            packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=self.subnet)
            for host_ip in ipaddress.ip_network(self.subnet, strict=False):
                PROBES.note_arp(str(host_ip))
            srp_kwargs: dict = {"timeout": self.timeout, "verbose": False}
            if self.iface:
                srp_kwargs["iface"] = self.iface

            try:
                answered, _ = srp(packet, **srp_kwargs)
            except PermissionError as e:
                raise PermissionError(
                    "Permisos insuficientes para enviar tramas Ethernet/ARP. "
                    "Asigna CAP_NET_RAW o ejecuta con permisos adecuados."
                ) from e
            except Exception as e:
                raise RuntimeError(f"Fallo durante el envío de paquetes ARP: {e}") from e

            if not answered:
                return []

            raw_devices = [(resp.psrc, resp.hwsrc.lower()) for _, resp in answered]

        if not raw_devices:
            return []

        ips = [ip for ip, _ in raw_devices]
        hostnames = _resolve_hostnames_parallel(ips, self.max_workers)

        devices: list[Device] = []
        for (ip, mac), hostname in zip(raw_devices, hostnames):
            vendor = self._resolve_vendor(mac)
            open_ports: tuple[int, ...] = ()
            device_type: Optional[str] = None
            os_guess: Optional[str] = None

            if self.profiler is not None:
                open_ports, device_type, os_guess = self.profiler.profile(
                    ip=ip,
                    mac=mac,
                    hostname=hostname,
                    vendor=vendor,
                    scan_ports=self.profile_ports,
                )
            else:
                device_type, os_guess = classify_device(
                    ip=ip,
                    mac=mac,
                    hostname=hostname,
                    vendor=vendor,
                )

            devices.append(
                Device(
                    ip=ip,
                    mac=mac,
                    hostname=hostname,
                    vendor=vendor,
                    subnet=self.subnet,
                    device_type=device_type,
                    os_guess=os_guess,
                    open_ports=open_ports,
                    discovery_method="arp",
                )
            )

        return devices


class L3Scanner(Scanner):
    """Escáner para subredes enrutadas (Capa 3) usando sondas TCP sin raw sockets."""

    def __init__(
        self,
        subnet: str,
        probe_ports: tuple[int, ...] = (80, 443, 22, 445, 3389),
        timeout: float = 0.35,
        max_workers: int = 32,
        profiler: Optional[DeviceProfiler] = None,
        profile_ports: bool = False,
    ):
        if not validate_subnet(subnet):
            raise ValueError(f"Subred inválida o rango demasiado amplio: {subnet}")
        self.subnet = subnet
        self.probe_ports = probe_ports
        self._stop = threading.Event()
        self.timeout = timeout
        self.max_workers = max_workers
        self.profiler = profiler
        self.profile_ports = profile_ports

    def stop(self) -> None:
        self._stop.set()

    def _probe_host(self, ip: str) -> Optional[tuple[str, float, tuple[int, ...]]]:
        """Prueba si un host responde en puertos comunes y mide latencia en ms."""
        if self._stop.is_set():
            return None
        open_ports: list[int] = []
        first_latency: Optional[float] = None

        for port in self.probe_ports:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            PROBES.note(ip, port)
            start = time.monotonic()
            try:
                err = sock.connect_ex((ip, port))
                elapsed_ms = round((time.monotonic() - start) * 1000.0, 2)
                # 0 = puerto abierto; ECONNREFUSED también confirma que el host está vivo
                if err == 0:
                    open_ports.append(port)
                if err in (0, errno.ECONNREFUSED) and first_latency is None:
                    first_latency = elapsed_ms
            except OSError:
                continue
            finally:
                sock.close()

        if first_latency is not None:
            return ip, first_latency, tuple(open_ports)
        return None

    def scan(self) -> list[Device]:
        """Escanea todos los hosts utilizables de la subred L3 en paralelo."""
        network = ipaddress.ip_network(self.subnet, strict=True)
        host_ips = [str(ip) for ip in network.hosts()]
        if not host_ips:
            return []

        pool_size = max(1, min(self.max_workers, len(host_ips)))
        with ThreadPoolExecutor(max_workers=pool_size) as executor:
            probe_results = list(executor.map(self._probe_host, host_ips))

        alive = [res for res in probe_results if res is not None]
        if not alive:
            return []

        alive_ips = [ip for ip, _, _ in alive]
        hostnames = _resolve_hostnames_parallel(alive_ips, self.max_workers)

        devices: list[Device] = []
        for (ip, latency_ms, probed_open_ports), hostname in zip(alive, hostnames):
            # En subredes L3 remotas no es visible la MAC L2 real detrás del router
            synthetic_mac = f"l3:{ip}"
            open_ports = probed_open_ports

            if self.profiler is not None and self.profile_ports:
                extra_ports, device_type, os_guess = self.profiler.profile(
                    ip=ip,
                    mac=synthetic_mac,
                    hostname=hostname,
                    scan_ports=True,
                )
                open_ports = tuple(sorted(set(probed_open_ports) | set(extra_ports)))
                device_type, os_guess = classify_device(
                    ip=ip,
                    mac=synthetic_mac,
                    hostname=hostname,
                    open_ports=open_ports,
                )
            else:
                device_type, os_guess = classify_device(
                    ip=ip,
                    mac=synthetic_mac,
                    hostname=hostname,
                    open_ports=open_ports,
                )

            devices.append(
                Device(
                    ip=ip,
                    mac=synthetic_mac,
                    hostname=hostname,
                    vendor=None,
                    subnet=self.subnet,
                    device_type=device_type,
                    os_guess=os_guess,
                    open_ports=open_ports,
                    latency_ms=latency_ms,
                    discovery_method="l3_tcp",
                )
            )

        return devices


class BackgroundScanner(Scanner):
    """Recorre redes lentas en su propio hilo y entrega siempre el último resultado.

    Una /24 remota tarda unos 15 segundos y una /16, cerca de una hora: hacerlo dentro del
    ciclo dejaría sin actualizar la red principal.
    """

    def __init__(self, scanners: list[Scanner], pause: float = 300.0):
        self._scanners = scanners
        self._pause = pause
        self._results: dict[int, list[Device]] = {}
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()

    def scan(self) -> list[Device]:
        with self._lock:
            if self._thread is None and not self._stop.is_set():
                self._thread = threading.Thread(target=self._run, name="lanmon-remote-scan", daemon=True)
                self._thread.start()
            return [dev for found in self._results.values() for dev in found]

    def pending_subnets(self) -> set[str]:
        """Redes sin su primer resultado: sus equipos no están ausentes, aún no se sabe."""
        with self._lock:
            return {
                scanner.subnet
                for i, scanner in enumerate(self._scanners)
                if i not in self._results and isinstance(scanner, L3Scanner)
            }

    def stop(self) -> None:
        self._stop.set()
        for scanner in self._scanners:
            scanner.stop()

    def _run(self) -> None:
        while not self._stop.is_set():
            for i, scanner in enumerate(self._scanners):
                try:
                    found = scanner.scan()
                except Exception:
                    continue  # se conserva el resultado anterior y se reintenta después
                if self._stop.is_set():
                    return
                with self._lock:
                    self._results[i] = found
            self._stop.wait(self._pause)


class LocalHostScanner(Scanner):
    """Incluye las interfaces locales del propio equipo monitor en el inventario."""

    def __init__(self, interface: Optional[str] = None):
        self.interface = interface

    def scan(self) -> list[Device]:
        hostname = socket.gethostname()
        devices: list[Device] = []
        for iface in discover_local_subnets():
            if self.interface and iface.name != self.interface:
                continue
            if not iface.mac:
                continue
            vendor: Optional[str] = None
            try:
                resolved = conf.manufdb._get_manuf(iface.mac)
                if resolved and resolved != iface.mac:
                    vendor = resolved
            except Exception:
                vendor = None
            if vendor is None and is_randomized_mac(iface.mac):
                vendor = "Private/Randomized MAC"
            devices.append(
                Device(
                    ip=iface.ip,
                    mac=iface.mac,
                    hostname=f"{hostname} (This Host)",
                    vendor=vendor,
                    subnet=iface.subnet,
                    device_type="Monitor Host",
                    os_guess={"win32": "Windows", "darwin": "macOS"}.get(sys.platform, "Linux/Unix"),
                    discovery_method="local_iface",
                )
            )
        return devices


class ArpCacheScanner(Scanner):
    """Escáner sin privilegios que lee la tabla ARP/vecinos del SO (Linux/Windows/macOS)."""

    _MAC_RE = re.compile(r"(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}")
    _IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

    def __init__(
        self,
        subnet: str,
        max_workers: int = 15,
        profiler: Optional[DeviceProfiler] = None,
        profile_ports: bool = False,
    ):
        if not validate_subnet(subnet):
            raise ValueError(f"Subred inválida o rango demasiado amplio: {subnet}")
        self.subnet = subnet
        self._network = ipaddress.ip_network(subnet, strict=True)
        self.max_workers = max_workers
        self.profiler = profiler
        self.profile_ports = profile_ports

    def _read_arp_entries(self) -> list[tuple[str, str]]:
        entries: dict[str, str] = {}
        if sys.platform == "linux" and os.path.exists("/proc/net/arp"):
            try:
                with open("/proc/net/arp", "r", encoding="utf-8", errors="ignore") as f:
                    for line in f.readlines()[1:]:
                        parts = line.split()
                        if len(parts) < 4:
                            continue
                        ip_str, _hw_type, flags, mac_str = parts[0], parts[1], parts[2], parts[3].lower()
                        if flags == "0x0" or mac_str == "00:00:00:00:00:00":
                            continue
                        if self._MAC_RE.fullmatch(mac_str):
                            entries[ip_str] = mac_str
            except OSError:
                pass
        else:
            try:
                proc = subprocess.run(
                    ["arp", "-a"],
                    capture_output=True,
                    text=True,
                    errors="replace",
                    timeout=3.0,
                    # Sin esto, la app de Windows abriría una consola en cada escaneo
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                    check=False,
                )
                for line in proc.stdout.splitlines():
                    ip_m = self._IPV4_RE.search(line)
                    mac_m = self._MAC_RE.search(line)
                    if ip_m and mac_m:
                        mac_norm = mac_m.group(0).replace("-", ":").lower()
                        if mac_norm != "ff:ff:ff:ff:ff:ff" and mac_norm != "00:00:00:00:00:00":
                            entries[ip_m.group(0)] = mac_norm
            except (OSError, subprocess.SubprocessError):
                pass

        filtered: list[tuple[str, str]] = []
        for ip_str, mac_str in entries.items():
            try:
                if ipaddress.ip_address(ip_str) in self._network:
                    filtered.append((ip_str, mac_str))
            except ValueError:
                continue
        return filtered

    def scan(self) -> list[Device]:
        raw_entries = self._read_arp_entries()
        if not raw_entries:
            return []
        ips = [ip for ip, _ in raw_entries]
        hostnames = _resolve_hostnames_parallel(ips, self.max_workers)
        devices: list[Device] = []
        for (ip, mac), hostname in zip(raw_entries, hostnames):
            vendor: Optional[str] = None
            try:
                resolved = conf.manufdb._get_manuf(mac)
                if resolved and resolved != mac:
                    vendor = resolved
            except Exception:
                vendor = None
            if vendor is None and is_randomized_mac(mac):
                vendor = "Private/Randomized MAC"

            if self.profiler is not None:
                open_ports, device_type, os_guess = self.profiler.profile(
                    ip=ip,
                    mac=mac,
                    hostname=hostname,
                    vendor=vendor,
                    scan_ports=self.profile_ports,
                )
            else:
                open_ports = ()
                device_type, os_guess = classify_device(
                    ip=ip,
                    mac=mac,
                    hostname=hostname,
                    vendor=vendor,
                )

            devices.append(
                Device(
                    ip=ip,
                    mac=mac,
                    hostname=hostname,
                    vendor=vendor,
                    subnet=self.subnet,
                    device_type=device_type,
                    os_guess=os_guess,
                    open_ports=open_ports,
                    discovery_method="arp_cache",
                )
            )
        return devices


class MultiSubnetScanner(Scanner):
    """Combina múltiples escáneres (L2 local + L3 remoto) y deduplica resultados."""

    _METHOD_PRIORITY = {
        "local_iface": 4,
        "arp": 3,
        "arp_cache": 2,
        "l3_tcp": 1,
    }

    def __init__(self, scanners: list[Scanner]):
        self.scanners = list(scanners)

    def pending_subnets(self) -> set[str]:
        return {subnet for scanner in self.scanners for subnet in scanner.pending_subnets()}

    def stop(self) -> None:
        for scanner in self.scanners:
            scanner.stop()

    def scan(self) -> list[Device]:
        """Ejecuta todos los escáneres configurados consolidando por IP/MAC."""
        seen_by_ip: dict[str, Device] = {}
        for scanner in self.scanners:
            try:
                found = scanner.scan()
            except Exception:
                continue
            for dev in found:
                existing = seen_by_ip.get(dev.ip)
                if existing is None or (
                    self._METHOD_PRIORITY.get(dev.discovery_method, 0)
                    > self._METHOD_PRIORITY.get(existing.discovery_method, 0)
                ):
                    seen_by_ip[dev.ip] = dev
        return list(seen_by_ip.values())
