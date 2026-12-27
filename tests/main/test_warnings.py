import subprocess
import sys


def _run(code: str) -> str:
    # Subproceso: pytest reemplaza los filtros de warnings del proceso actual.
    result = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr
    return result.stderr


def test_scapy_import_does_not_print_ffdh_warning():
    assert "Diffie-Hellman" not in _run("import lanmon.discovery.scanner")


def test_other_warnings_still_visible():
    assert "otro aviso" in _run("import lanmon, warnings; warnings.warn('otro aviso')")
