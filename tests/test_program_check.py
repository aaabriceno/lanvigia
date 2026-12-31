import hashlib
import os
import sys

import pytest

from lanmon import main as cli
from lanmon import program_check as pc


@pytest.fixture
def linux(monkeypatch):
    monkeypatch.setattr(pc.sys, "platform", "linux")


def _file(tmp_path, name="programa", data=b"contenido"):
    path = tmp_path / name
    path.write_bytes(data)
    return str(path)


@pytest.mark.parametrize("md5, status", [
    (hashlib.md5(b"contenido").hexdigest(), "verified"), ("0" * 32, "modified"), (None, "packaged"),
])
def test_package_files(linux, tmp_path, monkeypatch, md5, status):
    path = _file(tmp_path)
    monkeypatch.setattr(pc, "_DPKG_QUERY", path)
    monkeypatch.setattr(pc, "_DPKG_INFO", tmp_path)
    monkeypatch.setattr(pc, "_debian_package", lambda p: ("ejemplo:amd64", "/usr/bin/ejemplo"))
    if md5:
        (tmp_path / "ejemplo.md5sums").write_text(f"{'1' * 32}  usr/bin/otro\n{md5}  usr/bin/ejemplo\n")
    found = pc.check_program(path)
    assert (found.status, found.source) == (status, "ejemplo")
    assert found.sha256 == hashlib.sha256(b"contenido").hexdigest()


def test_owner_is_read_from_dpkg(monkeypatch):
    calls = []

    def run(command, **options):
        calls.append(command[-1])
        out = ""
        if command[-1] == "/bin/x\\*":
            out = "diversion by otro from: /bin/x*\nuno, dos: /bin/x*\nmalo: /bin/xyz\n"
        return pc.subprocess.CompletedProcess(command, 0, stdout=out)

    monkeypatch.setattr(pc.subprocess, "run", run)
    assert pc._debian_package("/usr/bin/x*") == ("uno", "/bin/x*")
    assert calls == ["/usr/bin/x\\*", "/bin/x\\*"]
    assert pc._debian_package("/opt/x") is None


def test_other_origins(linux, tmp_path, monkeypatch):
    path = _file(tmp_path)
    monkeypatch.setattr(pc, "_DPKG_QUERY", str(tmp_path / "no-existe"))
    assert pc.check_program(path).status == "unchecked"
    assert pc.check_program(str(tmp_path / "falta")).status == "unreadable"
    assert pc.check_program(str(tmp_path)).status == "unreadable"
    assert pc._check_linux("/snap/musica/12/bin/x", "") == ("snap", "musica")
    assert pc.check_program(_file(tmp_path, "python3.12")).interpreter
    assert not pc.check_program(_file(tmp_path, "nodo")).interpreter


def test_changed_file_is_hashed_again(tmp_path):
    first = pc.check_program(_file(tmp_path)).sha256
    assert pc.check_program(_file(tmp_path, data=b"otro contenido")).sha256 != first


@pytest.mark.skipif(sys.platform != "linux", reason="usa /proc")
def test_running_copy_differs_from_the_disk(tmp_path):
    found = pc.check_program(_file(tmp_path), (os.getpid(),))
    assert found.status == "replaced"
    assert found.sha256 == pc.check_program(os.path.realpath("/proc/self/exe")).sha256


@pytest.mark.skipif(sys.platform != "win32", reason="firmas de Windows")
def test_real_windows_signatures(tmp_path):
    shell = os.path.join(os.environ["SystemRoot"], r"System32\WindowsPowerShell\v1.0\powershell.exe")
    found = pc.check_program(shell)
    assert found.status == "signed" and "Microsoft" in found.source
    assert pc.check_program(_file(tmp_path, "it's ñ.exe", b"MZ")).status in ("unsigned", "unchecked")


def test_verify_command(tmp_path, capsys):
    path = _file(tmp_path)
    good = hashlib.sha256(b"contenido").hexdigest()
    assert cli.main(["--verify", path, "--sha256", good.upper()]) == 0
    assert good in capsys.readouterr().out
    assert cli.main(["--verify", path, "--sha256", "0" * 64]) == 1
    assert "NO COINCIDE" in capsys.readouterr().out
    assert cli.main(["--verify", str(tmp_path / "falta")]) == 1
    with pytest.raises(SystemExit):
        cli.main(["--sha256", good])
