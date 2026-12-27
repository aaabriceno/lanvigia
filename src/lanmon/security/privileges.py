import ctypes
import os
import shlex
import shutil
import stat
import struct
import subprocess
import sys
import webbrowser
from pathlib import Path
from typing import Optional

_PR_SET_KEEPCAPS = 8
_PR_SET_NO_NEW_PRIVS = 38
_LINUX_CAPABILITY_VERSION_3 = 0x20080522
NPCAP_URL = "https://npcap.com/#download"
_CAP_NET_RAW_BIT = 1 << 13  # CAP_NET_RAW = 13 en <linux/capability.h>


class _CapUserHeader(ctypes.Structure):
    _fields_ = [
        ("version", ctypes.c_uint32),
        ("pid", ctypes.c_int),
    ]


class _CapUserData(ctypes.Structure):
    _fields_ = [
        ("effective", ctypes.c_uint32),
        ("permitted", ctypes.c_uint32),
        ("inheritable", ctypes.c_uint32),
    ]


def check_required_privileges() -> bool:
    """Verifica si el proceso cuenta con privilegios elevados para sockets raw."""
    if sys.platform == "win32":
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    return os.geteuid() == 0


def has_net_raw_capability() -> bool:
    """Detecta si el proceso posee CAP_NET_RAW efectiva en Linux sin ser root."""
    if sys.platform != "linux":
        return False
    try:
        with open("/proc/self/status", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("CapEff:"):
                    hex_mask = line.split(":", 1)[1].strip()
                    cap_eff = int(hex_mask, 16)
                    return bool(cap_eff & _CAP_NET_RAW_BIT)
    except (OSError, ValueError):
        return False
    return False


def can_capture_raw_packets() -> bool:
    """Retorna True si el proceso es administrador/root o tiene CAP_NET_RAW."""
    return check_required_privileges() or has_net_raw_capability()


def prevent_privilege_escalation() -> bool:
    """Activa PR_SET_NO_NEW_PRIVS en el kernel de Linux.

    A partir de este punto, el kernel prohíbe de forma irrevocable que este proceso
    o cualquiera de sus hilos/hijos adquiera privilegios nuevos (bloquea SUID,
    capabilities nuevas y desactiva exploits tipo ROP que intenten llamar a setuid(0)).
    """
    if sys.platform != "linux":
        return False
    try:
        libc = ctypes.CDLL("libc.so.6")
        res = libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
        return res == 0
    except Exception:
        return False


def _restrict_caps_to_net_raw_only() -> bool:
    """Reduce las capabilities del proceso exclusivamente a CAP_NET_RAW (descarta CAP_SETUID, etc.)."""
    if sys.platform != "linux":
        return False
    try:
        libc = ctypes.CDLL("libc.so.6")
        header = _CapUserHeader(version=_LINUX_CAPABILITY_VERSION_3, pid=0)
        data = (_CapUserData * 2)()
        data[0].effective = _CAP_NET_RAW_BIT
        data[0].permitted = _CAP_NET_RAW_BIT
        data[0].inheritable = 0
        data[1].effective = 0
        data[1].permitted = 0
        data[1].inheritable = 0
        res = libc.capset(ctypes.byref(header), data)
        return res == 0
    except Exception:
        return False


def resolve_unprivileged_user(preferred_user: Optional[str] = None) -> str:
    """Determina el usuario sin privilegios al que bajar tras iniciar con sudo."""
    if preferred_user and preferred_user != "root":
        return preferred_user
    sudo_user = os.environ.get("SUDO_USER")
    if sudo_user and sudo_user != "root":
        return sudo_user
    return "nobody"


def drop_privileges(target_user: str) -> None:
    """Baja privilegios de forma irreversible (sin conservar capabilities):

    1. Establece GID/UID (Real, Efectivo y Guardado) al usuario sin privilegios,
       eliminando cualquier residuo de Saved UID = 0.
    2. Activa el cerrojo PR_SET_NO_NEW_PRIVS.
    """
    if sys.platform == "win32":
        return
    import pwd

    user_entrada = pwd.getpwnam(target_user)
    target_uid = user_entrada.pw_uid
    target_gid = user_entrada.pw_gid

    # 1. Cambiar GID (real, efectivo y guardado)
    if hasattr(os, "setresgid"):
        os.setresgid(target_gid, target_gid, target_gid)
    elif hasattr(os, "setgid"):
        os.setgid(target_gid)

    # 2. Cambiar UID (Real, Efectivo y Guardado) -> Destruye Saved UID = 0
    if hasattr(os, "setresuid"):
        os.setresuid(target_uid, target_uid, target_uid)
    else:
        os.setuid(target_uid)

    # 3. Candado definitivo a nivel de kernel
    prevent_privilege_escalation()


def drop_privileges_keep_net_raw(target_user: str) -> bool:
    """Baja de root al usuario destino conservando únicamente CAP_NET_RAW y bloqueando escaladas.

    Debe ejecutarse en modo single-thread al arrancar el proceso para que todos los hilos
    posteriores (sniffer, escáner) hereden UID no-root, sin Saved UID=0, sin CAP_SETUID
    y con PR_SET_NO_NEW_PRIVS activo contra cadenas ROP.
    """
    if sys.platform != "linux":
        return False
    if os.geteuid() != 0:
        return prevent_privilege_escalation()

    import pwd

    user_entry = pwd.getpwnam(target_user)
    target_uid = user_entry.pw_uid
    target_gid = user_entry.pw_gid

    libc = ctypes.CDLL("libc.so.6")
    # Mantener capabilities permitidas al hacer la transición de UID 0 -> target_uid
    if libc.prctl(_PR_SET_KEEPCAPS, 1, 0, 0, 0) != 0:
        raise OSError("No se pudo activar PR_SET_KEEPCAPS")

    if hasattr(os, "setresgid"):
        os.setresgid(target_gid, target_gid, target_gid)
    else:
        os.setgid(target_gid)

    if hasattr(os, "setresuid"):
        os.setresuid(target_uid, target_uid, target_uid)
    else:
        os.setuid(target_uid)

    # Desactivar KEEPCAPS y purgar todas las capabilities excepto CAP_NET_RAW
    libc.prctl(_PR_SET_KEEPCAPS, 0, 0, 0, 0)
    caps_ok = _restrict_caps_to_net_raw_only()
    locked = prevent_privilege_escalation()
    return caps_ok and locked


def is_no_new_privs_enabled() -> bool:
    """Verifica si PR_SET_NO_NEW_PRIVS está activo en /proc/self/status."""
    if sys.platform != "linux":
        return False
    try:
        with open("/proc/self/status", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("NoNewPrivs:"):
                    return line.split(":", 1)[1].strip() == "1"
    except OSError:
        return False
    return False


def _has_windows_npcap() -> bool:
    """Detecta si Npcap está instalado: sin él, Windows no permite capturar tráfico."""
    if sys.platform != "win32":
        return False
    system32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
    return any((system32 / sub / "wpcap.dll").is_file() for sub in ("Npcap", "."))


def file_has_net_raw_cap(path: Path) -> bool:
    """Verifica mediante xattr security.capability si un binario ELF tiene CAP_NET_RAW."""
    if sys.platform != "linux" or not hasattr(os, "getxattr"):
        return False
    try:
        raw = os.getxattr(str(path), "security.capability")
    except OSError:
        return False
    if len(raw) < 20:
        return False
    magic_etc, permitted_lo = struct.unpack_from("<II", raw, 0)
    # VFS_CAP_REVISION_2 (0x02000000) o VFS_CAP_REVISION_3 (0x03000000), flag efectivo bit 0
    revision = magic_etc & 0xFF000000
    if revision not in (0x02000000, 0x03000000):
        return False
    return bool(permitted_lo & _CAP_NET_RAW_BIT)


def _bundled_helpers() -> list[Path]:
    """Lugares donde la propia aplicación deja a lanmon-cap."""
    return [
        Path(sys.executable).resolve().parent / "lanmon-cap",
        Path(__file__).resolve().parents[3] / "dist" / "lanmon-cap",
    ]


def _is_program(path: Path) -> bool:
    return path.is_file() and os.access(path, os.X_OK)


def find_capture_helper() -> Optional[Path]:
    """Localiza el micro-worker 'lanmon-cap' si existe y posee CAP_NET_RAW (o root)."""
    if sys.platform != "linux":
        return None
    candidates = _bundled_helpers()
    which_hit = shutil.which("lanmon-cap")
    if which_hit:
        candidates.append(Path(which_hit))

    is_root = os.geteuid() == 0
    for candidate in dict.fromkeys(path.resolve() for path in candidates):
        if _is_program(candidate) and (is_root or file_has_net_raw_cap(candidate)):
            return candidate
    return None


def find_helper_to_authorize() -> Optional[Path]:
    """Helper incluido con la aplicación al que se le puede pedir el permiso.

    Nunca se busca en PATH: solo se autoriza el programa que distribuye la aplicación.
    """
    if sys.platform != "linux":
        return None
    return next((path.resolve() for path in _bundled_helpers() if _is_program(path)), None)


def _system_program(name: str) -> Optional[str]:
    # Rutas fijas del sistema: un programa homónimo en PATH no debe ejecutarse como root.
    return next((str(Path(d) / name) for d in ("/usr/bin", "/usr/sbin", "/sbin") if _is_program(Path(d) / name)), None)


def _packaged_authorizer(helper: Path) -> Optional[Path]:
    """Programa del paquete .deb que da el permiso; con él, la ventana del sistema explica para qué es.

    Solo sirve si pertenece a root y nadie más puede modificarlo, porque se ejecuta como root.
    """
    if helper.parent != Path("/opt/lanvigia"):
        return None
    script = helper.parent / "permitir-trafico"
    try:
        info = script.lstat()
    except OSError:
        return None
    safe = stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022
    return script if safe else None


def manual_capture_command() -> Optional[str]:
    """Orden para dar el permiso a mano, por si el sistema no puede mostrar su ventana."""
    helper = find_helper_to_authorize()
    return f"sudo setcap cap_net_raw=eip {shlex.quote(str(helper))}" if helper else None


def can_request_capture() -> bool:
    """Indica si la aplicación puede pedir el permiso con una ventana del sistema."""
    if sys.platform == "win32":
        return not _has_windows_npcap()
    return bool(
        find_helper_to_authorize()
        and _system_program("pkexec")
        and _system_program("setcap")
        and not is_no_new_privs_enabled()
    )


def request_capture_permission() -> tuple[str, str]:
    """Pide el permiso para medir tráfico. Devuelve (resultado, explicación).

    Resultados: "granted", "cancelled", "install" (Windows necesita Npcap) o "failed".
    """
    if sys.platform == "win32":
        webbrowser.open(NPCAP_URL)
        return "install", (
            "Se abrió la página de Npcap. Descarga el instalador, acéptalo cuando Windows "
            "pregunte y vuelve a abrir LAN Monitor."
        )
    helper = find_helper_to_authorize()
    if helper is None or not can_request_capture():
        return "failed", "Este sistema no permite pedir el permiso desde la aplicación."

    # El ejecutable empaquetado cambia LD_LIBRARY_PATH; los programas del sistema no deben heredarlo.
    env = {k: v for k, v in os.environ.items() if k not in ("LD_LIBRARY_PATH", "LD_LIBRARY_PATH_ORIG", "LD_PRELOAD")}
    authorizer = _packaged_authorizer(helper)
    if authorizer:
        command = [_system_program("pkexec"), str(authorizer)]
    else:
        command = [_system_program("pkexec"), _system_program("setcap"), "cap_net_raw=eip", str(helper)]
    try:
        code = subprocess.run(command, env=env, capture_output=True, timeout=180, check=False).returncode
    except subprocess.TimeoutExpired:
        return "cancelled", "Se agotó el tiempo para escribir la contraseña."
    except OSError as exc:
        return "failed", f"No se pudo pedir el permiso: {exc}"
    if code == 126:
        return "cancelled", "No se dio el permiso. Puedes activarlo cuando quieras."
    if code == 0 and file_has_net_raw_cap(helper):
        return "granted", "Medición de tráfico activada."
    return "failed", "No se pudo activar. Puedes hacerlo en una terminal con este comando:"


def get_privilege_status() -> dict[str, object]:
    """Retorna el estado de privilegios y modo de captura multiplataforma para la UI."""
    is_admin = check_required_privileges()
    has_net_raw = has_net_raw_capability()
    no_new_privs = is_no_new_privs_enabled()
    # Con capacidad propia el helper sobra; con no_new_privs el kernel no le daría permisos.
    helper_path = None if (has_net_raw or no_new_privs) else find_capture_helper()

    if sys.platform == "win32":
        can_l2 = _has_windows_npcap()
        capture_mode = "l2_raw" if can_l2 else "l3_unprivileged"
        hint = (
            "Captura L2 activa en Windows."
            if can_l2
            else "Instala Npcap (https://npcap.com) sin restringirlo a administradores y vuelve a abrir la aplicación."
        )
    elif sys.platform == "linux":
        can_l2 = bool(is_admin or has_net_raw or helper_path is not None)
        capture_mode = "l2_raw" if can_l2 else "l3_unprivileged"
        if helper_path is not None and not is_admin:
            hint = f"Captura L2 activa mediante helper aislado sin root ({helper_path.name})."
        elif has_net_raw and not is_admin:
            hint = "Captura L2 activa con mínimo privilegio (CAP_NET_RAW)."
        elif is_admin:
            hint = "Captura L2 activa (root)."
        else:
            command = manual_capture_command()
            hint = (
                f"Para activarla, ejecuta: {command} (permiso CAP_NET_RAW)."
                if command
                else "Falta el programa lanmon-cap, que recibe el permiso CAP_NET_RAW. Descarga el paquete completo."
            )
    else:
        can_l2 = bool(is_admin)
        capture_mode = "l2_raw" if can_l2 else "l3_unprivileged"
        hint = (
            "Captura L2 activa."
            if can_l2
            else "Modo L3 + caché ARP activo sin privilegios elevados."
        )

    return {
        "platform": sys.platform,
        "is_admin_or_root": is_admin,
        "has_cap_net_raw": has_net_raw,
        "has_capture_helper": helper_path is not None,
        "helper_path": str(helper_path) if helper_path else None,
        "no_new_privs": no_new_privs,
        "can_capture_l2": can_l2,
        "can_request_capture": not can_l2 and can_request_capture(),
        "capture_mode": capture_mode,
        "remediation_hint": hint,
        "manual_command": None if can_l2 else manual_capture_command(),
    }
