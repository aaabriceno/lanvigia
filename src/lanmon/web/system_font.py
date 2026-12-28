"""Averigua la letra que el usuario tiene en su escritorio Linux.

`system-ui` de CSS no basta: el navegador incluido en la app no siempre conoce la
configuración del escritorio y elige otra letra.
"""
import os
import re
import subprocess
import sys
from functools import lru_cache
from pathlib import Path
from typing import Optional

_GSETTINGS = "/usr/bin/gsettings"
# El nombre se escribe dentro de la página: solo se acepta lo que puede ser un nombre de letra.
_VALID_NAME = re.compile(r"[\w][\w .-]{0,59}")
_STYLE_WORDS = {"regular", "medium", "bold", "semibold", "semi-bold", "light", "italic", "oblique"}


def _clean(name: str) -> Optional[str]:
    name = name.strip()
    return name if _VALID_NAME.fullmatch(name) else None


def parse_gnome_font(text: str) -> Optional[str]:
    """«'Ubuntu Sans Bold 11'» -> «Ubuntu Sans»."""
    words = text.strip().strip("'\"").split()
    if words and re.fullmatch(r"\d+(\.\d+)?", words[-1]):
        words.pop()
    while len(words) > 1 and words[-1].lower() in _STYLE_WORDS:
        words.pop()
    return _clean(" ".join(words).rstrip(","))


def parse_kde_font(text: str) -> Optional[str]:
    """Lee `font=` de la sección [General] de kdeglobals."""
    section = ""
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("["):
            section = line
        elif section == "[General]" and line.startswith("font="):
            return _clean(line[len("font="):].split(",")[0])
    return None


@lru_cache(maxsize=1)
def desktop_font() -> Optional[str]:
    """None si no se sabe; la hoja de estilos ya tiene alternativas, también para Windows."""
    if not sys.platform.startswith("linux"):
        return None
    try:
        if "KDE" in os.environ.get("XDG_CURRENT_DESKTOP", "").upper().split(":"):
            config = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "kdeglobals"
            found = parse_kde_font(config.read_text(encoding="utf-8")) if config.is_file() else None
            return found or "Noto Sans"
        # El ejecutable empaquetado cambia LD_LIBRARY_PATH; gsettings no debe heredarlo.
        env = {k: v for k, v in os.environ.items() if k not in ("LD_LIBRARY_PATH", "LD_PRELOAD")}
        result = subprocess.run(
            [_GSETTINGS, "get", "org.gnome.desktop.interface", "font-name"],
            capture_output=True, text=True, timeout=2, env=env, check=False,
        )
        return parse_gnome_font(result.stdout) if result.returncode == 0 else None
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        return None
