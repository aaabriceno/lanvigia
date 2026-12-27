import os
import sys

import httpx
import pytest

from lanmon.desktop import app as desktop_app

from lanmon.desktop.app import DesktopApp, _find_free_loopback_port
from lanmon.web.server import WebAppConfig


def test_desktop_app_starts_loopback_server_and_shuts_down(tmp_path):
    port = _find_free_loopback_port()
    cfg = WebAppConfig(
        db_path=str(tmp_path / "desktop.db"),
        audit_log_path=str(tmp_path / "desktop_audit.log"),
        port=port,
        session_token="desktop-test-token-999",
    )
    desktop = DesktopApp(cfg, use_browser=True)
    desktop.manager.key_manager.keyring_available = lambda: False  # type: ignore[method-assign]
    desktop.start_backend()
    try:
        resp = httpx.get(
            f"http://127.0.0.1:{port}/api/status",
            headers={"X-Lanmon-Token": cfg.session_token},
            timeout=3.0,
        )
        assert resp.status_code == 200
        assert resp.json()["unlocked"] is False
        assert f"token={cfg.session_token}" in desktop.launch_url
    finally:
        desktop.shutdown()


def test_sandbox_kept_when_system_allows_it(monkeypatch):
    monkeypatch.setattr(desktop_app.sys, "platform", "linux")
    monkeypatch.delenv("QTWEBENGINE_DISABLE_SANDBOX", raising=False)
    monkeypatch.setattr(desktop_app, "_chromium_sandbox_blocked", lambda: False)
    desktop_app._configure_linux_qt_runtime()
    assert "QTWEBENGINE_DISABLE_SANDBOX" not in os.environ


def test_sandbox_disabled_only_when_blocked(monkeypatch, capsys):
    monkeypatch.setattr(desktop_app.sys, "platform", "linux")
    # setenv + delenv: garantiza que monkeypatch limpie lo que escriba la función.
    monkeypatch.setenv("QTWEBENGINE_DISABLE_SANDBOX", "x")
    monkeypatch.delenv("QTWEBENGINE_DISABLE_SANDBOX")
    monkeypatch.setattr(desktop_app, "_chromium_sandbox_blocked", lambda: True)
    desktop_app._configure_linux_qt_runtime()
    assert os.environ["QTWEBENGINE_DISABLE_SANDBOX"] == "1"
    assert "sandbox" in capsys.readouterr().err.lower()


@pytest.mark.parametrize(
    "apparmor,clone,euid,expected",
    [
        (None, None, 1000, False),
        ("0", "1", 1000, False),
        ("1", None, 1000, True),
        (None, "0", 1000, True),
        (None, None, 0, True),
    ],
)
def test_sandbox_blocked_reads_kernel_flags(tmp_path, monkeypatch, apparmor, clone, euid, expected):
    for name, value in (("apparmor", apparmor), ("clone", clone)):
        path = tmp_path / name
        if value is not None:
            path.write_text(value + "\n")
    monkeypatch.setattr(desktop_app, "_APPARMOR_USERNS_FLAG", tmp_path / "apparmor")
    monkeypatch.setattr(desktop_app, "_USERNS_CLONE_FLAG", tmp_path / "clone")
    monkeypatch.setattr(desktop_app.os, "geteuid", lambda: euid, raising=False)
    assert desktop_app._chromium_sandbox_blocked() is expected


def test_flush_qt_deletions_never_blocks_shutdown():
    held = [(object(), object(), object())]  # objetos que Qt no puede borrar
    desktop_app._flush_qt_deletions(held)
    assert held == []
