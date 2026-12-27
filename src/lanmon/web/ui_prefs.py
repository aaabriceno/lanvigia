import json
import logging
import os
import threading
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

DEFAULT_PREFS: dict[str, float] = {"sidebar_w": 230, "inspector_w": 370, "dock_h": 270, "ui_scale": 1.15}

# Mínimo y máximo de cada valor. El navegador aplica además límites según la ventana.
LIMITS: dict[str, tuple[float, float]] = {
    "sidebar_w": (170, 420),
    "inspector_w": (260, 720),
    "dock_h": (120, 700),
    "ui_scale": (0.9, 1.6),
}


def _clean(raw: Any) -> dict[str, float]:
    """Conserva solo claves conocidas con números finitos, ajustados a sus límites."""
    if not isinstance(raw, dict):
        return {}
    clean: dict[str, float] = {}
    for key, (low, high) in LIMITS.items():
        value = raw.get(key)
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            continue
        # min/max también ajustan enteros enormes; solo NaN no se puede comparar.
        if value == value:
            clean[key] = min(high, max(low, value))
    return clean


class UiPrefsStore:
    """Guarda tamaños de paneles y zoom en disco.

    localStorage no sirve: el escritorio usa un puerto distinto en cada arranque, así que
    para el navegador cada sesión es un sitio nuevo.
    """

    def __init__(self, path: Path):
        self._path = Path(path)
        self._lock = threading.Lock()
        self._prefs = {**DEFAULT_PREFS, **_clean(self._read())}

    def _read(self) -> Any:
        try:
            return json.loads(self._path.read_text(encoding="utf-8"))
        except (OSError, ValueError, RecursionError):
            return {}

    def load(self) -> dict[str, float]:
        with self._lock:
            return dict(self._prefs)

    def save(self, changes: dict[str, float]) -> dict[str, float]:
        with self._lock:
            self._prefs.update(_clean(changes))
            tmp = self._path.with_name(self._path.name + ".tmp")
            try:
                self._path.parent.mkdir(parents=True, exist_ok=True)
                tmp.write_text(json.dumps(self._prefs), encoding="utf-8")
                # Reemplazo atómico: un cierre a mitad de escritura no daña el archivo.
                os.replace(tmp, self._path)
            except OSError as exc:
                logger.warning("No se pudieron guardar las preferencias visuales: %s", exc)
            return dict(self._prefs)
