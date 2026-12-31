"""Reúne en dist/LICENCIAS.txt las licencias de todo lo que llevan los ejecutables."""
import importlib.metadata
import sys
import sysconfig
from pathlib import Path

from packaging.requirements import Requirement

HEADER = """LICENCIAS DE LAN MONITOR (LanVigía)

El código de LanVigía tiene licencia MIT (archivo LICENSE).
Código fuente: https://github.com/aaabriceno/lanvigia
{note}
Los nombres de fabricantes salen del registro público del IEEE (https://standards-oui.ieee.org).

El programa incluye estos componentes de otros autores:
"""
LINUX_NOTE = """
En Linux los ejecutables incluyen PyQt6 y PyQt6-WebEngine, que tienen licencia GPL versión 3.
Por eso el paquete de Linux, en conjunto, se distribuye bajo la GPL versión 3.
El código fuente de cada componente está en https://pypi.org, y el de Qt en https://code.qt.io.
"""


def _requirements(root: Path) -> list[str]:
    """Lo que se instala con la aplicación, sin las herramientas de desarrollo."""
    text = (root / "requirements.txt").read_text(encoding="utf-8").split("# Desarrollo")[0]
    return [line for line in text.splitlines() if line.strip() and not line.startswith("#")]


def _collect(pending: list[str]) -> list[importlib.metadata.Distribution]:
    found: dict[str, importlib.metadata.Distribution] = {}
    seen: set[tuple[str, str]] = set()
    while pending:
        requirement = Requirement(pending.pop())
        extras = requirement.extras or {""}
        for extra in extras:
            key = (requirement.name.lower(), extra)
            if key in seen or (requirement.marker and not requirement.marker.evaluate({"extra": ""})):
                continue
            seen.add(key)
            try:
                dist = importlib.metadata.distribution(requirement.name)
            except importlib.metadata.PackageNotFoundError:
                continue
            found[dist.name.lower()] = dist
            for line in dist.requires or []:
                child = Requirement(line)
                if child.marker is None or child.marker.evaluate({"extra": extra}):
                    child.marker = None
                    pending.append(str(child))
    return [found[name] for name in sorted(found)]


def _texts(dist: importlib.metadata.Distribution) -> list[str]:
    files = [f for f in dist.files or [] if ".dist-info" in str(f)
             and any(word in f.name.upper() for word in ("LICEN", "COPYING", "NOTICE"))]
    return [Path(str(dist.locate_file(f))).read_text(encoding="utf-8", errors="replace").strip() for f in files]


def build(root: Path) -> str:
    parts = [HEADER.format(note=LINUX_NOTE if sys.platform == "linux" else "")]
    for dist in _collect(_requirements(root)):
        name = dist.metadata.get("License-Expression") or (dist.metadata.get("License") or "").split("\n")[0]
        title = f"{dist.name} {dist.version}" + (f" ({name})" if name else "")
        parts.append("\n\n".join(["=" * 78 + "\n" + title, *_texts(dist)]))
    for folder in (Path(sysconfig.get_path("stdlib")), Path(sys.base_prefix)):
        for file in (folder / "LICENSE.txt", folder / "LICENSE"):
            if file.is_file():
                parts.append("=" * 78 + f"\nPython {sys.version.split()[0]}\n\n" + file.read_text(encoding="utf-8").strip())
                return "\n\n".join(parts) + "\n"
    return "\n\n".join(parts) + "\n"


if __name__ == "__main__":
    print(build(Path(__file__).resolve().parent.parent))
