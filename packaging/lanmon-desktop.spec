# -*- mode: python ; coding: utf-8 -*-
import os
import sys
from pathlib import Path
from PyInstaller.utils.hooks import collect_all, collect_submodules

ROOT = Path(SPECPATH).resolve().parent
SRC = ROOT / "src"

datas = [
    (str(SRC / "lanmon" / "storage" / "schema.sql"), "lanmon/storage"),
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

cli_parts = {"datas": [datas[0]], "binaries": [], "hiddenimports": ["keyring.backends"]}

for pkg in ("scapy", "sqlcipher3", "webview", "keyring"):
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
    excludes=[],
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
    console=(sys.platform != "win32"),
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
)

# Versión de terminal: ejecutable aparte porque la app de Windows no tiene consola.
cli = Analysis(
    [str(SRC / "lanmon" / "main.py")],
    pathex=[str(SRC)],
    excludes=["PyQt6", "qtpy", "webview", "fastapi", "uvicorn", "tkinter", "matplotlib", "IPython"],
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
    console=True,
)
