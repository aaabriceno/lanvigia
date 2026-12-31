"""Script multiplataforma para compilar el ejecutable standalone y el helper L2."""
import shutil
import subprocess
import sys
from pathlib import Path

import licenses


def _build_linux_capture_helper(root: Path, dist_dir: Path) -> bool:
    c_src = root / "src" / "lanmon" / "native" / "lanmon_cap.c"
    compiler = shutil.which("gcc") or shutil.which("cc") or shutil.which("clang")
    if not c_src.exists() or not compiler:
        print(
            "Aviso: Compilador C no encontrado; omitiendo build de lanmon-cap (funcionará en modo L3).",
            flush=True,
        )
        return False

    dist_dir.mkdir(parents=True, exist_ok=True)
    out_bin = dist_dir / "lanmon-cap"
    if out_bin.exists() and out_bin.stat().st_mtime >= c_src.stat().st_mtime:
        print(f"Helper L2 sin cambios, conservando: {out_bin}", flush=True)
        return True
    cmd = [
        compiler,
        "-O2",
        "-fPIE",
        "-pie",
        "-fstack-protector-strong",
        "-D_FORTIFY_SOURCE=2",
        "-Wl,-z,relro,-z,now",
        "-Wall",
        "-Wextra",
        str(c_src),
        "-o",
        str(out_bin),
    ]
    print("Compilando helper L2:", " ".join(cmd), flush=True)
    res = subprocess.run(cmd, cwd=str(root), check=False)
    return res.returncode == 0


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    spec_path = root / "packaging" / "lanmon-desktop.spec"
    dist_dir = root / "dist"

    if sys.platform.startswith("linux"):
        if not _build_linux_capture_helper(root, dist_dir):
            return 1

    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--clean",
        "--noconfirm",
        str(spec_path),
    ]
    print("Ejecutando:", " ".join(cmd), flush=True)
    result = subprocess.run(cmd, cwd=str(root), check=False)
    if result.returncode == 0:
        (dist_dir / "LICENCIAS.txt").write_text(licenses.build(root), encoding="utf-8")
        print(f"\nCompilación completada en: {dist_dir}", flush=True)
        if sys.platform.startswith("linux"):
            bin_path = dist_dir / "lanmon-desktop.bin"
            helper_path = dist_dir / "lanmon-cap"
            print(
                f"Ejecutable gráfico (sin privilegios): {bin_path}\n"
                f"Ejecutable de terminal: {dist_dir / 'lanmon'}\n"
                f"Para habilitar captura L2 completa sin root en Linux (solo sobre el helper aislado):\n"
                f"  sudo setcap cap_net_raw=eip {helper_path}\n"
                f"  {bin_path}",
                flush=True,
            )
        elif sys.platform == "win32":
            print(
                "Ventana: dist\\lanmon-desktop.exe\n"
                "Terminal: dist\\lanmon.exe\n"
                "Para medir tráfico instala Npcap (https://npcap.com).",
                flush=True,
            )
    return result.returncode


if __name__ == "__main__":
    raise SystemExit(main())
