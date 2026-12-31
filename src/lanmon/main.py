"""Interfaz de terminal: tabla en vivo o un solo escaneo con --once."""
import argparse
import getpass
import os
import shutil
import signal
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from lanmon.cli.display import render, render_check, render_programs
from lanmon.core.event_bus import EventBus
from lanmon.core.factory import default_engine_factory
from lanmon.discovery.scanner import validate_subnet
from lanmon.program_check import check_program
from lanmon.programs import ProgramsUnavailable, read_programs
from lanmon.security.keyring_store import (
    KeyManager,
    get_default_audit_log_path,
    get_default_db_path,
)
from lanmon.security.privileges import (
    drop_privileges_keep_net_raw,
    find_capture_helper,
    find_helper_to_authorize,
    get_privilege_status,
    has_net_raw_capability,
    prevent_privilege_escalation,
    resolve_unprivileged_user,
)


@dataclass
class CliConfig:
    """Configuración del motor para la terminal (ver core.factory.EngineConfig)."""

    db_path: str
    audit_log_path: str
    interface: Optional[str]
    subnets: list[str]
    l3_subnets: list[str]
    profile_ports: bool
    scan_ports: list[int] = field(default_factory=list)
    remote_in_background: bool = True


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lanmon",
        description="Monitor de red local y subredes con análisis de tráfico y patrones",
    )
    parser.add_argument(
        "--interface",
        "-i",
        default=None,
        help="Interfaz de red para captura pasiva (por defecto: primera interfaz activa)",
    )
    parser.add_argument(
        "--subnets",
        "-s",
        default=None,
        help="Subredes locales L2 separadas por coma (ej. 192.168.1.0/24). Si se omite, autodetecta.",
    )
    parser.add_argument(
        "--l3-subnets",
        default=None,
        help="Subredes enrutadas L3 separadas por coma (ej. 10.10.20.0/24)",
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=None,
        help="Segundos entre actualizaciones (por defecto: 10, o 3 con --programs)",
    )
    parser.add_argument(
        "--profile-ports",
        action="store_true",
        help="Realizar sondeo ligero de puertos comunes para fingerprinting de dispositivos",
    )
    parser.add_argument(
        "--db-path",
        default=None,
        help="Ruta de la base de datos cifrada (por defecto: carpeta de datos del usuario)",
    )
    parser.add_argument(
        "--audit-log",
        default=None,
        help="Ruta del registro de auditoría (por defecto: carpeta de datos del usuario)",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Hacer un solo escaneo, mostrar el resultado y salir",
    )
    parser.add_argument(
        "--verify",
        metavar="ARCHIVO",
        default=None,
        help="Mostrar la huella SHA-256 de un archivo y si viene de un paquete o tiene firma",
    )
    parser.add_argument(
        "--sha256",
        metavar="HUELLA",
        default=None,
        help="Con --verify: comprobar que el archivo tiene esta huella",
    )
    parser.add_argument(
        "--programs",
        action="store_true",
        help="Mostrar qué programas de esta computadora usan la red, sin escanear. Con --once, una sola vez",
    )
    parser.add_argument(
        "--run-as",
        default=None,
        help="Usuario sin privilegios al que bajar tras iniciar con sudo (default: SUDO_USER o nobody)",
    )
    return parser


def _parse_subnets_arg(raw: Optional[str]) -> list[str]:
    if not raw:
        return []
    subnets = [item.strip() for item in raw.split(",") if item.strip()]
    for sub in subnets:
        if not validate_subnet(sub):
            raise ValueError(f"Subred inválida o rango no permitido: {sub}")
    return subnets


def _use_home_of(user: str) -> None:
    """Tras bajar de root, HOME debe apuntar a la carpeta del usuario real."""
    import pwd

    os.environ["HOME"] = pwd.getpwnam(user).pw_dir
    os.environ.pop("XDG_DATA_HOME", None)


def _share_bundled_files() -> None:
    """El ejecutable se descomprime en una carpeta privada de root: permite leerla tras bajar."""
    bundle = getattr(sys, "_MEIPASS", None)
    if not bundle:
        return
    for folder, _, files in os.walk(bundle):
        os.chmod(folder, 0o755)
        for name in files:
            path = os.path.join(folder, name)
            if not os.path.islink(path):
                os.chmod(path, os.stat(path).st_mode | 0o044)


def _enforce_least_privilege(
    preferred_user: Optional[str] = None, may_request_capture: bool = False
) -> tuple[bool, str]:
    """Baja de root al usuario sin privilegios y bloquea cualquier re-escalada vía kernel.

    Se ejecuta en modo single-thread antes de abrir DB, logs o hilos de red para que
    ningún hilo o librería C (libpcap, SQLCipher) opere como root ni conserve Saved UID=0.
    """
    if sys.platform != "linux":
        return True, "non-linux"

    if os.geteuid() == 0:
        target_user = resolve_unprivileged_user(preferred_user)
        _share_bundled_files()
        ok = drop_privileges_keep_net_raw(target_user)
        if not ok or os.geteuid() == 0:
            return False, (
                f"Error de seguridad: no se pudo bajar privilegios a '{target_user}' "
                "conservando CAP_NET_RAW."
            )
        _use_home_of(target_user)
        return True, target_user

    # Con el helper aislado no se bloquea: PR_SET_NO_NEW_PRIVS le impediría obtener
    # CAP_NET_RAW, y él mismo se restringe nada más abrir el socket.
    # Tampoco si la ventana puede pedir ese permiso: bloquearía el diálogo de contraseña.
    helper = find_helper_to_authorize() if may_request_capture else find_capture_helper()
    if has_net_raw_capability() or helper is None:
        prevent_privilege_escalation()
    return True, os.environ.get("USER", "unprivileged")


def resolve_db_key(db_path: str) -> str:
    """Obtiene la clave del entorno, del llavero del sistema o preguntándola."""
    manager = KeyManager()
    env_key = manager.resolve_env_key()
    if env_key:
        ok, detail = manager.verify_or_initialize_database(db_path, env_key)
        if not ok:
            raise ValueError(detail)
        return env_key

    is_new = not Path(db_path).exists()
    saved = None if is_new else manager.load_keyring_key()
    if saved and manager.verify_or_initialize_database(db_path, saved)[0]:
        return saved

    if sys.stdin is None or not sys.stdin.isatty():
        raise ValueError(
            "Falta la clave de la base de datos. Ejecuta el programa en una terminal "
            "para escribirla o define la variable LANMON_DB_KEY."
        )

    if is_new:
        print("Primera vez: elige una clave para cifrar tus datos. No se puede recuperar si la olvidas.")
    for _ in range(3):
        key = getpass.getpass("Clave: ")
        if is_new and getpass.getpass("Repite la clave: ") != key:
            print("Las claves no coinciden.", file=sys.stderr)
            continue
        ok, detail = manager.verify_or_initialize_database(db_path, key)
        if ok:
            return key
        print(detail, file=sys.stderr)
    raise ValueError("No se pudo abrir la base de datos.")


def _prepare_terminal() -> bool:
    """Evita fallos por símbolos no admitidos y activa ANSI. Devuelve si hay terminal."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    interactive = sys.stdout is not None and sys.stdout.isatty()
    if interactive and sys.platform == "win32":
        os.system("")  # activa las secuencias ANSI en la consola de Windows
    return interactive


class StopSignal:
    """Ctrl+C: recuerda que se pidió salir y descarta los ecos inmediatos."""

    def __init__(self) -> None:
        self.requested = False
        self.last = float("-inf")

    def handle(self, _signum, _frame) -> None:
        now = time.monotonic()
        is_echo = now - self.last < 1.0
        self.last = now
        self.requested = True
        if not is_echo:
            raise KeyboardInterrupt


def _show_programs(once: bool, interval: Optional[float], interactive: bool) -> int:
    """Lista de programas en vivo. No escanea, no guarda nada ni pide la clave."""
    try:
        while True:
            width = shutil.get_terminal_size().columns if interactive else None
            output = render_programs(read_programs(), width)
            print(("\033[2J\033[H" if interactive and not once else "") + output, flush=True)
            if once:
                return 0
            time.sleep(max(1.0, 3.0 if interval is None else interval))
    except ProgramsUnavailable as exc:
        print(f"Error: {exc} Prueba a ejecutarlo como administrador.", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 0


def _verify_file(path: str, expected: Optional[str]) -> int:
    """Muestra la huella y el origen de un archivo. Devuelve 1 si no es el esperado."""
    check = check_program(os.path.realpath(path))
    print(render_check(check))
    if check.sha256 is None:
        return 1
    if expected is not None:
        matches = expected.strip().lower() == check.sha256
        print("La huella coincide." if matches else "LA HUELLA NO COINCIDE: no abras este archivo.")
        return 0 if matches else 1
    return 1 if check.status in ("modified", "bad_signature") else 0


def main(argv: Optional[list[str]] = None, stop: Optional[StopSignal] = None) -> int:
    stop = stop or StopSignal()
    interactive = _prepare_terminal()
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.sha256 is not None and args.verify is None:
        parser.error("--sha256 necesita --verify ARCHIVO")
    if args.verify is not None:
        return _verify_file(args.verify, args.sha256)
    if args.programs:
        # Antes de bajar de root: con sudo también se ven los programas del sistema.
        return _show_programs(args.once, args.interval, interactive)

    ok, detail = _enforce_least_privilege(args.run_as)
    if not ok:
        print(detail, file=sys.stderr)
        return 1

    # Los errores y avisos se muestran en pantalla: nunca una lista vacía sin explicación.
    problems: list[str] = []
    try:
        # Las rutas por defecto se calculan después de bajar de root.
        config = CliConfig(
            db_path=args.db_path or str(get_default_db_path()),
            audit_log_path=args.audit_log or str(get_default_audit_log_path()),
            interface=args.interface,
            subnets=_parse_subnets_arg(args.subnets),
            l3_subnets=_parse_subnets_arg(args.l3_subnets),
            profile_ports=args.profile_ports,
            remote_in_background=not args.once,
        )
        key = resolve_db_key(config.db_path)
        bus = EventBus()
        bus.subscribe("scan.error", lambda msg: problems.append(f"Falló el escaneo: {msg.payload['error']}"))
        engine, mode = default_engine_factory(config, key, bus)
    except KeyboardInterrupt:
        return 130
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    notices: list[str] = []
    if mode != "l2_raw":
        notices.append(f"Modo limitado, sin medición de tráfico. {get_privilege_status()['remediation_hint']}")
    else:
        bus.subscribe("sniffer.error", lambda msg: notices.append(f"Falló la captura: {msg.payload['error']}"))

    recent_events: list = []
    try:
        engine.start()
        if interactive:
            print("Escaneando la red…", flush=True)
        while True:
            problems.clear()
            snapshot = engine.run_once()
            if stop.requested:  # por si algo absorbió Ctrl+C durante el escaneo
                raise KeyboardInterrupt
            recent_events = (recent_events + snapshot.events)[-20:]
            output = render(
                devices=snapshot.devices,
                traffic=snapshot.traffic,
                recent_events=recent_events,
                alerts=snapshot.alerts,
                summary=snapshot.summary,
                notice="\n".join(notices + problems),
                width=shutil.get_terminal_size().columns if interactive else None,
            )
            live = interactive and not args.once
            print(("\033[2J\033[H" if live else "") + output, flush=True)
            if args.once:
                return 1 if problems else 0
            time.sleep(max(1.0, 10.0 if args.interval is None else args.interval))
    except KeyboardInterrupt:
        print("\nDeteniendo monitor de red...", flush=True)
    finally:
        engine.stop()
    return 0


def run() -> int:
    """Punto de entrada del comando lanmon."""
    stop = StopSignal()
    signal.signal(signal.SIGINT, stop.handle)
    return main(stop=stop)


if __name__ == "__main__":
    raise SystemExit(run())
