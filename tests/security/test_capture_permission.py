"""Solicitud del permiso de captura. Ninguna prueba ejecuta pkexec de verdad."""
import subprocess
import sys
import threading
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from lanmon import main as cli
from lanmon.security import privileges as p
from lanmon.web.server import DeviceActionError, LanMonitorSessionManager, WebAppConfig


@pytest.fixture
def linux(monkeypatch, tmp_path):
    helper = tmp_path / "lanmon-cap"
    helper.write_bytes(b"\x7fELF")
    helper.chmod(0o755)
    monkeypatch.setattr(p.sys, "platform", "linux")
    monkeypatch.setattr(p, "_bundled_helpers", lambda: [helper])
    monkeypatch.setattr(p, "_system_program", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(p, "is_no_new_privs_enabled", lambda: False)
    monkeypatch.setattr(p, "file_has_net_raw_cap", lambda path: True)
    return helper.resolve()


def _run_returning(code, calls):
    def run(command, **kwargs):
        calls.append((command, kwargs))
        return subprocess.CompletedProcess(command, code)

    return run


def test_asks_only_for_the_bundled_helper_and_cleans_the_environment(linux, monkeypatch):
    calls = []
    monkeypatch.setenv("LD_LIBRARY_PATH", "/tmp/_MEI")
    monkeypatch.setattr(p.subprocess, "run", _run_returning(0, calls))
    assert p.request_capture_permission()[0] == "granted"
    command, kwargs = calls[0]
    assert command == ["/usr/bin/pkexec", "/usr/bin/setcap", "cap_net_raw=eip", str(linux)]
    assert "LD_LIBRARY_PATH" not in kwargs["env"]


def test_package_authorizer_is_used_only_if_nobody_else_can_change_it(linux, monkeypatch):
    assert p._packaged_authorizer(linux) is None  # fuera de /opt/lanvigia
    info = SimpleNamespace(st_mode=0o100755, st_uid=0)
    monkeypatch.setattr(p.Path, "lstat", lambda self: info)
    packaged = p.Path("/opt/lanvigia/lanmon-cap")
    assert p._packaged_authorizer(packaged) == p.Path("/opt/lanvigia/permitir-trafico")
    info.st_uid = 1000
    assert p._packaged_authorizer(packaged) is None
    info.st_uid, info.st_mode = 0, 0o100775
    assert p._packaged_authorizer(packaged) is None


@pytest.mark.parametrize("code, expected", [(126, "cancelled"), (127, "failed"), (1, "failed")])
def test_refusals_are_explained(linux, monkeypatch, code, expected):
    monkeypatch.setattr(p.subprocess, "run", _run_returning(code, []))
    result, message = p.request_capture_permission()
    assert result == expected and message


def test_not_offered_when_the_kernel_would_block_the_dialog(linux, monkeypatch):
    assert p.can_request_capture() is True
    monkeypatch.setattr(p, "is_no_new_privs_enabled", lambda: True)
    assert p.can_request_capture() is False
    monkeypatch.setattr(p.subprocess, "run", lambda *a, **k: pytest.fail("no debe pedir permiso"))
    assert p.request_capture_permission()[0] == "failed"


def test_windows_opens_the_official_npcap_page(monkeypatch):
    opened = []
    monkeypatch.setattr(p.sys, "platform", "win32")
    monkeypatch.setattr(p.webbrowser, "open", opened.append)
    assert p.request_capture_permission()[0] == "install"
    assert opened == ["https://npcap.com/#download"]


def test_window_keeps_the_ability_to_ask(linux, monkeypatch):
    locked = []
    monkeypatch.setattr(cli.os, "geteuid", lambda: 1000, raising=False)
    monkeypatch.setattr(cli, "has_net_raw_capability", lambda: False)
    monkeypatch.setattr(cli, "find_capture_helper", lambda: None)
    monkeypatch.setattr(cli, "prevent_privilege_escalation", lambda: locked.append(1))
    cli._enforce_least_privilege(may_request_capture=True)
    assert not locked
    cli._enforce_least_privilege()
    assert locked


def _manager(tmp_path):
    return LanMonitorSessionManager(
        WebAppConfig(db_path=str(tmp_path / "x.db"), audit_log_path=str(tmp_path / "a.log"))
    )


@pytest.mark.parametrize("result, rebuilds", [("granted", 1), ("cancelled", 0)])
def test_engine_restarts_only_when_granted(tmp_path, monkeypatch, result, rebuilds):
    manager = _manager(tmp_path)
    manager._engine, manager._db_key = SimpleNamespace(), "clave"
    keys = []
    monkeypatch.setattr(manager, "_rebuild_engine", keys.append)
    with patch("lanmon.web.server.request_capture_permission", return_value=(result, "texto")):
        assert manager.enable_capture() == {"result": result, "message": "texto"}
    assert keys == ["clave"] * rebuilds


def test_only_one_dialog_at_a_time(tmp_path):
    manager = _manager(tmp_path)
    opened, release = threading.Event(), threading.Event()

    def wait():
        opened.set()
        release.wait(5)
        return "cancelled", ""

    with patch("lanmon.web.server.request_capture_permission", side_effect=wait):
        first = threading.Thread(target=manager.enable_capture)
        first.start()
        assert opened.wait(5)
        with pytest.raises(DeviceActionError):
            manager.enable_capture()
        release.set()
        first.join(5)


if sys.platform == "win32":
    del test_package_authorizer_is_used_only_if_nobody_else_can_change_it
    del linux, test_asks_only_for_the_bundled_helper_and_cleans_the_environment
    del test_refusals_are_explained, test_not_offered_when_the_kernel_would_block_the_dialog
    del test_window_keeps_the_ability_to_ask
