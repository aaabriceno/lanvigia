import sys
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from lanmon import main as cli
from lanmon.core.event_bus import EventBus
from lanmon.discovery.scanner import Device
from lanmon.security.keyring_store import KeyManager


@pytest.fixture(autouse=True)
def isolated(monkeypatch, tmp_path):
    """Sin llavero, sin red y con los datos en una carpeta temporal."""
    monkeypatch.setenv("LANMON_DATA_DIR", str(tmp_path / "datos"))
    monkeypatch.delenv("LANMON_DB_KEY", raising=False)
    monkeypatch.setattr(KeyManager, "load_keyring_key", lambda self: None)
    monkeypatch.setattr(cli, "_enforce_least_privilege", lambda user=None: (True, "x"))


def _fake_factory(calls, error=None, mode="l3_unprivileged"):
    def factory(config, key, bus):
        calls.append((config, key))
        engine = MagicMock()

        def run_once():
            if error:
                bus.publish("scan.error", {"error": error})
            devices = [Device(ip="192.168.1.20", mac="aa:bb:cc:dd:ee:01", hostname="impresora")]
            return SimpleNamespace(devices=devices, events=[], traffic={}, alerts=[], summary=None)

        engine.run_once.side_effect = run_once
        return engine, mode

    return factory


def test_without_key_or_terminal_explains_what_to_do(capsys):
    with patch.object(sys, "stdin", None):
        assert cli.main(["--once"]) == 1
    assert "LANMON_DB_KEY" in capsys.readouterr().err


def test_wrong_key_is_rejected(monkeypatch, capsys, tmp_path):
    db = tmp_path / "x.db"
    assert KeyManager.verify_or_initialize_database(db, "correcta")[0]
    monkeypatch.setenv("LANMON_DB_KEY", "incorrecta")
    assert cli.main(["--once", "--db-path", str(db)]) == 1
    assert "Clave incorrecta" in capsys.readouterr().err


def test_once_uses_the_user_folder_and_reports_limited_mode(monkeypatch, capsys, tmp_path):
    calls = []
    monkeypatch.setenv("LANMON_DB_KEY", "clave-de-prueba")
    monkeypatch.setattr(cli, "default_engine_factory", _fake_factory(calls))
    assert cli.main(["--once"]) == 0
    out = capsys.readouterr().out
    assert "impresora" in out and "Modo limitado" in out
    assert "\033[2J" not in out  # la salida no es una terminal
    config, key = calls[0]
    assert key == "clave-de-prueba"
    assert config.db_path == str(tmp_path / "datos" / "lanmon.db")


def test_scan_errors_are_visible(monkeypatch, capsys):
    monkeypatch.setenv("LANMON_DB_KEY", "clave-de-prueba")
    monkeypatch.setattr(cli, "default_engine_factory", _fake_factory([], error="sin interfaz"))
    assert cli.main(["--once"]) == 1
    assert "Falló el escaneo: sin interfaz" in capsys.readouterr().out


def test_new_database_asks_for_the_key_twice(monkeypatch, tmp_path):
    monkeypatch.setattr(cli.sys, "stdin", SimpleNamespace(isatty=lambda: True))
    answers = iter(["secreta1", "distinta", "secreta1", "secreta1"])
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt: next(answers))
    assert cli.resolve_db_key(str(tmp_path / "nueva.db")) == "secreta1"


def test_invalid_subnet_is_reported(monkeypatch, capsys):
    monkeypatch.setenv("LANMON_DB_KEY", "clave-de-prueba")
    assert cli.main(["--once", "--subnets", "no-es-red"]) == 1
    assert "no-es-red" in capsys.readouterr().err


@pytest.mark.skipif(sys.platform != "linux", reason="root solo existe en Linux")
def test_fails_if_privilege_drop_fails_as_root(monkeypatch):
    monkeypatch.undo()
    with patch("os.geteuid", return_value=0), patch(
        "lanmon.main.drop_privileges_keep_net_raw", return_value=False
    ):
        ok, detail = cli._enforce_least_privilege("nobody")
    assert not ok and "bajar privilegios" in detail


@pytest.mark.skipif(sys.platform != "linux", reason="permisos de Linux")
def test_packaged_files_stay_readable_after_leaving_root(tmp_path, monkeypatch):
    folder = tmp_path / "_MEI"
    (folder / "sub").mkdir(parents=True)
    (folder / "sub" / "schema.sql").write_text("x")
    for path, mode in ((folder / "sub" / "schema.sql", 0o600), (folder / "sub", 0o700), (folder, 0o700)):
        path.chmod(mode)
    monkeypatch.setattr(sys, "_MEIPASS", str(folder), raising=False)
    cli._share_bundled_files()
    assert folder.stat().st_mode & 0o777 == 0o755
    assert (folder / "sub").stat().st_mode & 0o777 == 0o755
    assert (folder / "sub" / "schema.sql").stat().st_mode & 0o777 == 0o644


def test_repeated_interrupt_signals_count_as_one():
    """En una terminal, el ejecutable recibe Ctrl+C dos veces (cargador y proceso)."""
    stop = cli.StopSignal()
    with pytest.raises(KeyboardInterrupt):
        stop.handle(None, None)
    stop.handle(None, None)  # eco inmediato: se ignora
    stop.last -= 5
    with pytest.raises(KeyboardInterrupt):  # el usuario insiste
        stop.handle(None, None)


def test_interrupt_swallowed_by_the_scan_still_stops(monkeypatch):
    """una biblioteca puede absorber KeyboardInterrupt durante el barrido; aun así hay que salir."""
    monkeypatch.setenv("LANMON_DB_KEY", "clave-de-prueba")
    stop = cli.StopSignal()
    factory = _fake_factory([])

    def interrupting_factory(config, key, bus):
        engine, mode = factory(config, key, bus)
        scan = engine.run_once.side_effect

        def run_once():
            try:
                stop.handle(None, None)
            except KeyboardInterrupt:
                pass
            return scan()

        engine.run_once.side_effect = run_once
        return engine, mode

    monkeypatch.setattr(cli, "default_engine_factory", interrupting_factory)
    monkeypatch.setattr(cli.time, "sleep", lambda s: pytest.fail("siguió escaneando"))
    assert cli.main([], stop=stop) == 0
