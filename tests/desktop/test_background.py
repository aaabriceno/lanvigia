"""Segundo plano y copia única de la aplicación."""
import socket
import threading

import pytest

from lanmon.desktop.app import DesktopApp
from lanmon.desktop.background import SingleInstance
from lanmon.web.server import WebAppConfig

unix_only = pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="Python no lo ofrece en Windows")


@unix_only
def test_second_copy_shows_the_first(tmp_path):
    shown = threading.Event()
    first = SingleInstance(str(tmp_path / "a.db"), tmp_path)
    assert first.show_running() is False
    first.listen(shown.set)
    try:
        assert first.path.stat().st_mode & 0o777 == 0o600
        assert SingleInstance(str(tmp_path / "a.db"), tmp_path).show_running() is True
        assert shown.is_set()
        assert SingleInstance(str(tmp_path / "otra.db"), tmp_path).show_running() is False
    finally:
        first.close()
    assert not first.path.exists()
    assert first.show_running() is False


@unix_only
def test_leftover_socket_is_replaced(tmp_path):
    instance = SingleInstance(str(tmp_path / "a.db"), tmp_path)
    dead = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    dead.bind(str(instance.path))
    dead.close()
    assert instance.show_running() is False
    instance.listen(lambda: None)
    assert instance.show_running() is True
    instance.close()


def test_closing_a_copy_that_never_listened_keeps_the_other(tmp_path):
    first, second = (SingleInstance(str(tmp_path / "a.db"), tmp_path) for _ in range(2))
    first.listen(lambda: None)
    second.close()
    assert first.path.exists() is hasattr(socket, "AF_UNIX")
    first.close()


def test_shortcuts_without_tray_minimize(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    calls = []

    class Window:
        def __getattr__(self, name):
            return lambda: calls.append(name)

    app = DesktopApp(WebAppConfig(db_path=str(tmp_path / "a.db"), audit_log_path=str(tmp_path / "a.log"), port=1))
    app._window = Window()
    for action in ("hide", "quit"):
        app.window_action(action)
    app.show_window()
    assert calls == ["minimize", "destroy", "restore"]
