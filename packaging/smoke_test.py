"""Arranca los ejecutables de dist/ y comprueba que responden. Solo usa 127.0.0.1."""
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

DIST = Path(__file__).resolve().parent.parent / "dist"
WINDOWS = sys.platform == "win32"


def check_cli(env: dict[str, str]) -> None:
    exe = DIST / ("lanmon.exe" if WINDOWS else "lanmon")
    result = subprocess.run(
        [str(exe), "--once", "--subnets", "127.0.0.0/30"],
        env={**env, "LANMON_DB_KEY": "clave-de-prueba"},
        capture_output=True,
        text=True,
        errors="replace",
        timeout=120,
    )
    print(result.stdout, result.stderr)
    assert result.returncode == 0, f"lanmon terminó con {result.returncode}"
    assert "LAN Monitor" in result.stdout
    assert (Path(env["LANMON_DATA_DIR"]) / "lanmon.db").exists()


def check_desktop(env: dict[str, str]) -> None:
    exe = DIST / ("lanmon-desktop.exe" if WINDOWS else "lanmon-desktop.bin")
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    # BROWSER evita abrir un navegador real en Linux
    process = subprocess.Popen(
        [str(exe), "--browser", "--port", str(port)], env={**env, "BROWSER": "true"}
    )
    try:
        for _ in range(90):
            assert process.poll() is None, "lanmon-desktop se cerró al arrancar"
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/api/status", timeout=2)
            except urllib.error.HTTPError as exc:
                assert exc.code in (401, 403), exc  # responde y exige el token
                return
            except OSError:
                time.sleep(1)
                continue
            raise AssertionError("la API respondió sin pedir el token")
        raise AssertionError("lanmon-desktop no respondió a tiempo")
    finally:
        if WINDOWS:  # el ejecutable de un solo archivo crea un proceso hijo
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(process.pid)], check=False)
        else:
            process.terminate()
        process.wait(timeout=20)


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        # Clave en otra carpeta: la app de ventana debe arrancar bloqueada
        for name, check in (("cli", check_cli), ("desktop", check_desktop)):
            check({**os.environ, "LANMON_DATA_DIR": str(Path(folder) / name)})
            print(f"{name}: correcto", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
