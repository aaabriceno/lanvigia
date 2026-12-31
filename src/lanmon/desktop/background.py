"""Segundo plano: esconder la ventana, volver a ella y no abrir la aplicación dos veces."""
import hashlib
import os
import socket
import threading
from pathlib import Path
from typing import Any, Callable, Optional

_ICON = Path(__file__).resolve().parent.parent / "web" / "static" / "icon.png"
_SHOW, _OK = b"show\n", b"ok\n"


class SingleInstance:
    """Una copia por base de datos: abrir la app otra vez muestra la ventana que ya existe.

    Usa un socket local en una carpeta privada del usuario. Python no lo ofrece en
    Windows: allí no hace nada.
    """

    def __init__(self, db_path: str, folder: Optional[Path] = None):
        folder = folder or Path(os.environ.get("XDG_RUNTIME_DIR") or Path(db_path).parent)
        name = hashlib.sha256(str(Path(db_path).resolve()).encode()).hexdigest()[:12]
        self.path = folder / f"lanmon-{name}.sock"
        self._server: Optional[socket.socket] = None

    def show_running(self) -> bool:
        """Pide a la copia abierta que se muestre. False si no hay ninguna que responda."""
        if not hasattr(socket, "AF_UNIX"):
            return False
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                client.settimeout(3.0)
                client.connect(str(self.path))
                client.sendall(_SHOW)
                return client.recv(8) == _OK
        except OSError:
            return False

    def listen(self, on_show: Callable[[], None]) -> None:
        """Atiende a las copias que se abran después. Si no se puede, la app sigue igual."""
        if not hasattr(socket, "AF_UNIX"):
            return
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.unlink(missing_ok=True)  # resto de un cierre brusco: nadie respondió
            server.bind(str(self.path))
            os.chmod(self.path, 0o600)
            server.listen(4)
        except OSError:
            server.close()
            return
        self._server = server
        threading.Thread(target=self._serve, args=(server, on_show), name="lanmon-instance", daemon=True).start()

    @staticmethod
    def _serve(server: socket.socket, on_show: Callable[[], None]) -> None:
        while True:
            try:
                client, _ = server.accept()
            except OSError:
                return  # cerrado
            try:
                with client:
                    client.settimeout(1.0)
                    if client.recv(16) == _SHOW:
                        on_show()
                        client.sendall(_OK)
            except OSError:
                continue

    def close(self) -> None:
        if self._server is None:
            return
        self.path.unlink(missing_ok=True)
        try:
            self._server.shutdown(socket.SHUT_RDWR)  # despierta a accept()
        except OSError:
            pass
        self._server.close()
        self._server = None


def create_qt_background(view: Any, on_quit: Callable[[], None]) -> Any:
    """Controla la ventana de Qt desde cualquier hilo, con un icono junto al reloj mientras está oculta."""
    from PyQt6.QtCore import QObject, Qt, pyqtSignal, pyqtSlot
    from PyQt6.QtGui import QIcon
    from PyQt6.QtWidgets import QApplication, QMenu, QSystemTrayIcon

    class QtBackground(QObject):
        # Las señales llevan cada orden al hilo de la ventana.
        hide_requested = pyqtSignal()
        show_requested = pyqtSignal()

        def __init__(self) -> None:
            super().__init__()
            self.tray: Any = None
            self._menu: Any = None
            self._explained = False
            self.moveToThread(QApplication.instance().thread())
            self.hide_requested.connect(self._hide)
            self.show_requested.connect(self._show)

        def _build_tray(self) -> None:
            self._menu = QMenu()
            self._menu.addAction("Abrir LAN Monitor").triggered.connect(self._show)
            self._menu.addAction("Salir").triggered.connect(lambda: on_quit())
            self.tray = QSystemTrayIcon(QIcon(str(_ICON)), self)
            self.tray.setToolTip("LAN Monitor")
            self.tray.setContextMenu(self._menu)
            self.tray.activated.connect(self._on_tray)

        def _on_tray(self, reason: Any) -> None:
            if reason != QSystemTrayIcon.ActivationReason.Context:
                self._show()

        @pyqtSlot()
        def _hide(self) -> None:
            if not QSystemTrayIcon.isSystemTrayAvailable():
                view.showMinimized()  # sin icono no habría forma visible de volver
                return
            if self.tray is None:
                self._build_tray()
            self.tray.show()
            view.hide()
            if not self._explained:
                self._explained = True
                self.tray.showMessage(
                    "LAN Monitor sigue en segundo plano",
                    "Vigila tu red. Vuelve desde el icono junto al reloj o abriendo la aplicación otra vez.",
                    QIcon(str(_ICON)),
                )

        @pyqtSlot()
        def _show(self) -> None:
            if self.tray is not None:
                self.tray.hide()
            view.setWindowState(view.windowState() & ~Qt.WindowState.WindowMinimized)
            view.show()
            view.raise_()
            view.activateWindow()

        def close(self) -> None:
            """Quita el icono; se llama desde el hilo de la ventana al salir."""
            if self.tray is not None:
                self.tray.hide()
                self.tray.setContextMenu(None)
                self.tray = self._menu = None

    return QtBackground()
