"""Programas que usan la red, siempre con conexiones inventadas."""
from types import SimpleNamespace

import psutil
import pytest

from lanmon import main as cli
from lanmon.cli.display import render_programs
from lanmon.programs import ProgramsUnavailable, is_temporary, read_programs

PC, WEB = "192.0.2.5", "192.0.2.80"
TCP, UDP = 1, 2


def conn(pid, remote=None, status=psutil.CONN_ESTABLISHED, local=(PC, 50000), kind=TCP):
    return SimpleNamespace(pid=pid, raddr=remote or (), laddr=local, status=status, type=kind)


class FakeProcess:
    KNOWN = {
        10: ("navegador", "/usr/bin/navegador"),
        11: ("navegador", "/usr/bin/navegador"),
        20: ("raro\x1b[2J", "/tmp/raro"),
        30: ("servicio", None),
    }

    def __init__(self, pid):
        if pid not in self.KNOWN:
            raise psutil.NoSuchProcess(pid)
        self._name, self._path = self.KNOWN[pid]

    def name(self):
        return self._name

    def exe(self):
        if self._path is None:
            raise psutil.AccessDenied()
        return self._path


def read(*connections, **options):
    return read_programs(lambda: connections, FakeProcess, **options)


def test_processes_of_one_program_are_joined():
    [program] = read(
        conn(10, (WEB, 443)), conn(11, (WEB, 443)), conn(10, ("::ffff:192.0.2.80", 443)),
        conn(10, ("192.0.2.81", 443), kind=UDP, status=psutil.CONN_NONE),
        find_domains=lambda ips: {WEB: "ejemplo.com"},
    )
    assert (program.name, program.pids) == ("navegador", [10, 11])
    first, second = program.destinations
    assert (first.ip, first.port, first.count, first.domain, first.state) == (WEB, 443, 3, "ejemplo.com", "open")
    assert (second.protocol, second.domain) == ("UDP", None)


def test_internal_and_finished_connections_are_left_out():
    assert read(
        conn(10, ("127.0.0.1", 80), local=("127.0.0.1", 50000)),
        conn(10, ("::1", 80), local=("::1", 50000)),
        conn(10, (PC, 80)),
        conn(None, (WEB, 443), status=psutil.CONN_TIME_WAIT),
        conn(10, local=("127.0.0.1", 631), status=psutil.CONN_LISTEN),
        conn(10, local=("0.0.0.0", 45000), status=psutil.CONN_NONE, kind=UDP),
        conn(10, local=(), status=psutil.CONN_NONE, kind=UDP),
    ) == []


def test_unknown_owner_temporary_folder_and_order():
    programs = read(
        conn(None, local=("0.0.0.0", 22), status=psutil.CONN_LISTEN),
        conn(99, (WEB, 25)),  # el proceso ya terminó
        conn(10, (WEB, 443)),
        conn(30, (WEB, 443), status=psutil.CONN_CLOSE_WAIT),
        conn(20, (WEB, 4444), status=psutil.CONN_SYN_SENT),
    )
    assert [p.name for p in programs] == ["raro?[2J", "navegador", "servicio", ""]
    assert programs[0].temporary and programs[0].destinations[0].state == "connecting"
    assert programs[2].path is None and programs[2].destinations[0].state == "closing"
    assert programs[3].hidden and [p.port for p in programs[3].listening] == [22]


@pytest.mark.parametrize("path, expected", [
    ("/tmp/x", True), ("/usr/bin/tmp", False), ("/home/usuario/tmp-app/x", False), (None, False),
    (r"C:\Users\usuario\AppData\Local\Temp\x.exe", True), (r"C:\Program Files\Temp.exe", False),
])
def test_temporary_folders(path, expected):
    assert is_temporary(path) is expected


def test_system_may_refuse():
    def refuse():
        raise psutil.AccessDenied()

    with pytest.raises(ProgramsUnavailable):
        read_programs(refuse)


def test_terminal_output():
    text = render_programs(read(
        conn(20, (WEB, 443)), conn(None, local=("0.0.0.0", 22), status=psutil.CONN_LISTEN),
    ), width=70)
    assert "\x1b" not in text
    assert "REVISAR" in text and "192.0.2.80 [Conectado] 443 TCP · Página web segura (HTTPS)" in text
    assert "Sin permiso para ver el programa" in text and "Espera conexiones en: 22 TCP · SSH" in text
    assert max(map(len, text.split("\n"))) <= 70
    assert "Ningún programa" in render_programs([])


def test_command_does_not_need_the_key_nor_scan(monkeypatch, capsys):
    monkeypatch.setattr(cli, "read_programs", lambda: read(conn(10, (WEB, 443))))
    monkeypatch.setattr(cli, "resolve_db_key", lambda path: pytest.fail("no debe pedir la clave"))
    monkeypatch.setattr(cli, "default_engine_factory", lambda *a: pytest.fail("no debe escanear"))
    assert cli.main(["--programs", "--once"]) == 0
    assert "navegador" in capsys.readouterr().out

    def refuse():
        raise ProgramsUnavailable("No se puede.")

    monkeypatch.setattr(cli, "read_programs", refuse)
    assert cli.main(["--programs", "--once"]) == 1
    assert "No se puede." in capsys.readouterr().err
