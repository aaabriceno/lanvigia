import argparse
import os
import socket
import sys
import threading
import time
import webbrowser
from pathlib import Path
from typing import Any, Optional

import uvicorn

from lanmon.desktop.background import SingleInstance, create_qt_background
from lanmon.main import _enforce_least_privilege
from lanmon.security.keyring_store import get_default_audit_log_path, get_default_db_path
from lanmon.web.server import LanMonitorSessionManager, WebAppConfig, create_app


def _find_free_loopback_port() -> int:
    """Reserva temporalmente un puerto efímero libre en 127.0.0.1."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _select_webview_gui() -> Optional[str]:
    """Selecciona el motor de ventana nativo disponible para la plataforma actual."""
    if sys.platform == "win32":
        # En Windows pywebview usa Edge WebView2 automáticamente
        return None
    if sys.platform == "darwin":
        return "cocoa"

    # En Linux preferir Qt WebEngine (incluido como wheel puro) o GTK/WebKit2 si existe gi
    try:
        import PyQt6.QtWebEngineWidgets  # noqa: F401
        return "qt"
    except ImportError:
        pass
    try:
        import PySide6.QtWebEngineWidgets  # noqa: F401
        return "qt"
    except ImportError:
        pass
    try:
        import gi

        gi.require_version("Gtk", "3.0")
        gi.require_version("WebKit2", "4.1")
        return "gtk"
    except Exception:
        return None


# Indicadores del kernel que impiden a Chromium crear su sandbox sin privilegios.
_APPARMOR_USERNS_FLAG = Path("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
_USERNS_CLONE_FLAG = Path("/proc/sys/kernel/unprivileged_userns_clone")


def _read_kernel_flag(path: Path) -> Optional[str]:
    try:
        return path.read_text().strip()
    except OSError:
        return None


def _chromium_sandbox_blocked() -> bool:
    """Indica si el sistema impide usar el sandbox de Chromium (la ventana no abriría)."""
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return True
    return _read_kernel_flag(_APPARMOR_USERNS_FLAG) == "1" or _read_kernel_flag(_USERNS_CLONE_FLAG) == "0"


def _configure_linux_qt_runtime() -> None:
    """Desactiva el sandbox de QtWebEngine en Linux solo si el sistema no permite usarlo."""
    if sys.platform != "linux" or "QTWEBENGINE_DISABLE_SANDBOX" in os.environ:
        return
    if _chromium_sandbox_blocked():
        # El renderizador embebido solo carga la interfaz propia desde 127.0.0.1.
        os.environ["QTWEBENGINE_DISABLE_SANDBOX"] = "1"
        print(
            "Aviso: este sistema restringe el sandbox de Chromium; la ventana se abre sin él "
            "y solo carga la interfaz local.",
            file=sys.stderr,
        )


def _hold_qt_pages(held: list[Any]) -> None:
    """Guarda las páginas y perfiles de QtWebEngine para poder destruirlos en orden."""
    try:
        from webview.platforms.qt import BrowserView

        for view in BrowserView.instances.values():
            page = view.webview.page()
            # pywebview crea una segunda página (nav_handler) que también usa el perfil.
            held.append((getattr(page, "nav_handler", None), page, view.profile))
    except Exception:
        pass


def _flush_qt_deletions(held: list[Any]) -> None:
    """Destruye las páginas de QtWebEngine antes que su perfil.

    pywebview solo pide borrar la página principal, y lo hace cuando el bucle de Qt ya
    terminó. Sin esto Qt avisa "Release of profile requested" al salir.
    """
    try:
        try:
            from PyQt6.sip import delete, isdeleted
        except ImportError:
            from shiboken6 import delete, isValid

            def isdeleted(obj: Any) -> bool:
                return not isValid(obj)

        for nav_page, page, _profile in held:
            for obj in (nav_page, page):
                if obj is not None and not isdeleted(obj):
                    delete(obj)
    except Exception:
        pass
    finally:
        held.clear()


def _ask_save_path(window: Any, name: str) -> Optional[str]:
    """Abre el diálogo nativo de guardado. Devuelve None si se cancela."""
    from webview import FileDialog

    chosen = window.create_file_dialog(FileDialog.SAVE, save_filename=name)
    if not chosen:
        return None
    return chosen if isinstance(chosen, str) else str(chosen[0])


class DesktopApp:
    """Lanzador híbrido de escritorio: FastAPI en 127.0.0.1 + ventana nativa pywebview."""

    def __init__(self, config: Optional[WebAppConfig] = None, use_browser: bool = False):
        self.config = config or WebAppConfig(port=_find_free_loopback_port())
        if self.config.port == 0:
            self.config.port = _find_free_loopback_port()
        self.use_browser = use_browser
        self.app, self.manager = create_app(self.config)
        self._uvicorn_server: Optional[uvicorn.Server] = None
        self._server_thread: Optional[threading.Thread] = None
        self.instance = SingleInstance(self.config.db_path)
        self._window: Any = None
        self._background: Any = None  # solo con Qt

    @property
    def launch_url(self) -> str:
        return f"http://{self.config.host}:{self.config.port}/?token={self.config.session_token}"

    def start_backend(self, timeout: float = 8.0) -> None:
        """Inicia FastAPI/Uvicorn en hilo secundario y espera a que acepte conexiones."""
        self.manager.try_auto_unlock()
        uv_cfg = uvicorn.Config(
            self.app,
            host=self.config.host,
            port=self.config.port,
            log_level="warning",
            access_log=False,
        )
        self._uvicorn_server = uvicorn.Server(uv_cfg)
        self._server_thread = threading.Thread(
            target=self._uvicorn_server.run,
            name="lanmon-web-server",
            daemon=True,
        )
        self._server_thread.start()

        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self._uvicorn_server.started:
                return
            time.sleep(0.05)

    def shutdown(self) -> None:
        """Detiene limpiamente el motor, la DB cifrada y el servidor HTTP."""
        try:
            self.manager.stop()
        finally:
            if self._uvicorn_server is not None:
                self._uvicorn_server.should_exit = True
            if self._server_thread is not None and self._server_thread.is_alive():
                self._server_thread.join(timeout=3.0)

    def _attach_background(self) -> None:
        """Se llama en cada carga de la página; solo cuenta la primera."""
        if self._background is not None:
            return
        try:
            from webview.platforms.qt import BrowserView

            self._background = create_qt_background(BrowserView.instances[self._window.uid], self._window.destroy)
        except Exception as exc:
            print(f"Aviso: sin icono de segundo plano ({exc}).", file=sys.stderr)

    def window_action(self, action: str) -> None:
        """Atajos Ctrl+W (segundo plano) y Ctrl+Q (salir). Válido desde cualquier hilo."""
        if action == "quit":
            self._window.destroy()
        elif self._background is not None:
            self._background.hide_requested.emit()
        else:
            self._window.minimize()

    def show_window(self) -> None:
        if self._background is not None:
            self._background.show_requested.emit()
        elif self._window is not None:
            self._window.restore()

    def run(self) -> int:
        if not self.use_browser and self.instance.show_running():
            print("LAN Monitor ya estaba abierto: se muestra su ventana.", file=sys.stderr)
            return 0
        self.start_backend()
        try:
            gui_backend = _select_webview_gui()
            if not self.use_browser:
                try:
                    if gui_backend == "qt":
                        _configure_linux_qt_runtime()
                    import webview

                    window = webview.create_window(
                        title="LAN Monitor",
                        url=self.launch_url,
                        width=1280,
                        height=820,
                        min_size=(960, 640),
                        text_select=True,
                        background_color="#e9ecf1" if self.manager.settings.load()["theme"] == "light" else "#111316",
                    )
                    self._window = window
                    self.manager.choose_save_path = lambda name: _ask_save_path(window, name)
                    self.manager.window_action = self.window_action
                    qt_pages: list[Any] = []
                    if gui_backend == "qt":
                        window.events.loaded += lambda: _hold_qt_pages(qt_pages)
                        window.events.loaded += self._attach_background
                    self.instance.listen(self.show_window)
                    webview.start(gui=gui_backend)
                    self.instance.close()
                    self.manager.choose_save_path = self.manager.window_action = None
                    if self._background is not None:
                        self._background.close()
                    _flush_qt_deletions(qt_pages)
                    return 0
                except Exception as exc:
                    print(
                        f"Aviso: No se pudo abrir ventana nativa ({exc}). "
                        f"Abriendo en navegador local: {self.launch_url}",
                        file=sys.stderr,
                    )

            webbrowser.open(self.launch_url)
            print(f"LAN Monitor activo en: {self.launch_url}", flush=True)
            print("Presiona Ctrl+C para detener el monitor.", flush=True)
            try:
                while True:
                    time.sleep(0.5)
            except KeyboardInterrupt:
                return 0
        finally:
            self.instance.close()
            self.shutdown()


def _ensure_std_streams() -> None:
    """En Windows la app sin consola no tiene stdout/stderr, y Uvicorn falla sin ellos."""
    for name in ("stdout", "stderr"):
        if getattr(sys, name) is None:
            setattr(sys, name, open(os.devnull, "w", encoding="utf-8"))


def build_desktop_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lanmon-desktop",
        description="Aplicación híbrida de escritorio para LAN Monitor",
    )
    parser.add_argument("--interface", "-i", default=None)
    parser.add_argument("--subnets", "-s", default=None)
    parser.add_argument("--l3-subnets", default=None)
    parser.add_argument("--interval", type=float, default=10.0)
    parser.add_argument("--profile-ports", action="store_true")
    parser.add_argument("--db-path", default=None)
    parser.add_argument("--audit-log", default=None)
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--run-as", default=None)
    parser.add_argument(
        "--browser",
        action="store_true",
        help="Abrir la interfaz en el navegador del sistema en lugar de ventana embebida",
    )
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    _ensure_std_streams()
    parser = build_desktop_arg_parser()
    args = parser.parse_args(argv)

    ok, detail = _enforce_least_privilege(args.run_as, may_request_capture=True)
    if not ok:
        print(detail, file=sys.stderr)
        return 1

    subnets = [s.strip() for s in (args.subnets or "").split(",") if s.strip()]
    l3_subnets = [s.strip() for s in (args.l3_subnets or "").split(",") if s.strip()]
    port = args.port if args.port and args.port > 0 else _find_free_loopback_port()

    cfg = WebAppConfig(
        db_path=args.db_path or str(get_default_db_path()),
        audit_log_path=args.audit_log or str(get_default_audit_log_path()),
        interface=args.interface,
        subnets=subnets,
        l3_subnets=l3_subnets,
        interval=args.interval,
        profile_ports=args.profile_ports,
        host="127.0.0.1",
        port=port,
    )
    app = DesktopApp(cfg, use_browser=args.browser)
    return app.run()


if __name__ == "__main__":
    raise SystemExit(main())
