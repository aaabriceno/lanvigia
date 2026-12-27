import socket
from concurrent.futures import ThreadPoolExecutor

from lanmon.own_probes import PROBES

# Puertos que revisa el análisis bajo demanda, con un nombre comprensible.
SERVICE_NAMES: dict[int, str] = {
    21: "Transferencia de archivos (FTP)",
    22: "SSH",
    23: "Telnet (sin cifrar)",
    25: "Correo (SMTP)",
    53: "DNS",
    80: "Página web (HTTP)",
    81: "Página web alternativa",
    88: "Autenticación (Kerberos)",
    110: "Correo (POP3)",
    111: "Servicios RPC",
    135: "Servicios de Windows (RPC)",
    139: "NetBIOS",
    143: "Correo (IMAP)",
    389: "Directorio (LDAP)",
    443: "Página web segura (HTTPS)",
    445: "Archivos compartidos (SMB)",
    515: "Impresora (LPD)",
    548: "Archivos compartidos de Apple (AFP)",
    554: "Video en red (RTSP)",
    587: "Correo (SMTP)",
    631: "Impresora (IPP)",
    873: "Copia de archivos (rsync)",
    993: "Correo seguro (IMAPS)",
    995: "Correo seguro (POP3S)",
    1080: "Proxy (SOCKS)",
    1433: "Base de datos SQL Server",
    1723: "VPN (PPTP)",
    1883: "Mensajes IoT (MQTT)",
    2049: "Archivos compartidos (NFS)",
    2375: "Docker sin cifrar",
    3000: "Aplicación web",
    3128: "Proxy web",
    3306: "Base de datos MySQL",
    3389: "Escritorio remoto (RDP)",
    5000: "Panel web / UPnP",
    5001: "Panel web seguro",
    5432: "Base de datos PostgreSQL",
    5555: "Depuración de Android (ADB)",
    5900: "Escritorio remoto (VNC)",
    5985: "Administración de Windows",
    6379: "Base de datos Redis",
    7000: "AirPlay",
    8000: "Página web alternativa",
    8008: "Chromecast",
    8009: "Chromecast",
    8080: "Página web alternativa",
    8081: "Página web alternativa",
    8123: "Home Assistant",
    8443: "Página web segura alternativa",
    8883: "Mensajes IoT seguros (MQTT)",
    8888: "Página web alternativa",
    9000: "Aplicación web",
    9100: "Impresora (JetDirect)",
    27017: "Base de datos MongoDB",
    32400: "Plex",
    62078: "iPhone / iPad",
}

DEEP_SCAN_PORTS: tuple[int, ...] = tuple(SERVICE_NAMES)


def service_name(port: int) -> str:
    """Nombre habitual del servicio; el puerto no garantiza qué programa responde."""
    return SERVICE_NAMES.get(port, "Desconocido")


def scan_ports(
    ip: str,
    ports: tuple[int, ...] = DEEP_SCAN_PORTS,
    timeout: float = 0.5,
    max_workers: int = 32,
) -> list[int]:
    """Devuelve los puertos TCP abiertos. Solo abre y cierra la conexión, sin enviar datos."""

    def _is_open(port: int) -> bool:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            PROBES.note(ip, port)
            try:
                return sock.connect_ex((ip, port)) == 0
            except OSError:
                return False

    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        results = list(pool.map(_is_open, ports))
    return sorted(port for port, is_open in zip(ports, results) if is_open)
