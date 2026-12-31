# -*- mode: python ; coding: utf-8 -*-
import re
import sys
from pathlib import Path
from PyInstaller.utils.hooks import collect_all, collect_submodules

ROOT = Path(SPECPATH).resolve().parent
SRC = ROOT / "src"

datas = [
    (str(SRC / "lanmon" / "storage" / "schema.sql"), "lanmon/storage"),
    (str(SRC / "lanmon" / "discovery" / "vendors.tsv.gz"), "lanmon/discovery"),
    (str(SRC / "lanmon" / "web" / "static"), "lanmon/web/static"),
]
binaries = []
hiddenimports = [
    "lanmon.main",
    "lanmon.web.server",
    "lanmon.desktop.app",
    "uvicorn.logging",
    "uvicorn.loops",
    "uvicorn.loops.auto",
    "uvicorn.protocols",
    "uvicorn.protocols.http",
    "uvicorn.protocols.http.auto",
    "uvicorn.protocols.websockets",
    "uvicorn.protocols.websockets.auto",
    "uvicorn.lifespan",
    "uvicorn.lifespan.on",
    "keyring.backends",
]

cli_parts = {"datas": datas[:2], "binaries": [], "hiddenimports": ["keyring.backends"]}

for pkg in ("sqlcipher3", "webview", "keyring"):
    try:
        d, b, h = collect_all(pkg)
        datas += d
        binaries += b
        hiddenimports += h
        if pkg != "webview":
            cli_parts["datas"] += d
            cli_parts["binaries"] += b
            cli_parts["hiddenimports"] += h
    except Exception:
        hiddenimports += collect_submodules(pkg)

if sys.platform == "linux":
    hiddenimports += ["qtpy", "PyQt6.QtWebEngineWidgets", "PyQt6.QtWebEngineCore"]

version = re.search(r'__version__ = "([\d.]+)"', (SRC / "lanmon" / "__init__.py").read_text(encoding="utf-8")).group(1)


def windows_details(description, filename):
    """Icono y ficha que Windows muestra en Propiedades > Detalles."""
    if sys.platform != "win32":
        return {}
    from PyInstaller.utils.win32.versioninfo import (
        FixedFileInfo, StringFileInfo, StringStruct, StringTable, VarFileInfo, VarStruct, VSVersionInfo,
    )

    numbers = tuple(int(n) for n in version.split(".")) + (0,)
    fields = {
        "ProductName": "LAN Monitor",
        "ProductVersion": version,
        "FileVersion": version,
        "FileDescription": description,
        "OriginalFilename": filename,
        "CompanyName": "LanVigia",
        "LegalCopyright": "MIT License",
    }
    return {
        "icon": str(ROOT / "packaging" / "lanvigia.ico"),
        "version": VSVersionInfo(
            ffi=FixedFileInfo(filevers=numbers, prodvers=numbers),
            kids=[
                StringFileInfo([StringTable("040904B0", [StringStruct(k, v) for k, v in fields.items()])]),
                VarFileInfo([VarStruct("Translation", [1033, 1200])]),
            ],
        ),
    }


exe_name = "lanmon-desktop.bin" if sys.platform.startswith("linux") else "lanmon-desktop"

a = Analysis(
    [str(SRC / "lanmon" / "desktop" / "app.py")],
    pathex=[str(SRC)],
    binaries=binaries,
    datas=datas,
    hiddenimports=list(dict.fromkeys(hiddenimports)),
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["scapy"],  # solo para las pruebas: su licencia no permite distribuirla con PyQt6
    noarchive=False,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name=exe_name,
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    **windows_details("LAN Monitor", "lanmon-desktop.exe"),
    console=(sys.platform != "win32"),
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
)

# Versión de terminal: ejecutable aparte porque la app de Windows no tiene consola.
cli = Analysis(
    [str(SRC / "lanmon" / "main.py")],
    pathex=[str(SRC)],
    excludes=["scapy", "PyQt6", "qtpy", "webview", "fastapi", "uvicorn", "tkinter", "matplotlib", "IPython"],
    noarchive=False,
    **cli_parts,
)
cli_exe = EXE(
    PYZ(cli.pure),
    cli.scripts,
    cli.binaries,
    cli.datas,
    [],
    name="lanmon",
    strip=False,
    upx=False,
    **windows_details("LAN Monitor (terminal)", "lanmon.exe"),
    console=True,
)
