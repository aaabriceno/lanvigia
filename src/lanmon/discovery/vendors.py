"""Fabricante de una tarjeta de red según los primeros dígitos de su MAC.

Los datos son el registro público del IEEE. `packaging/update_vendors.py` los actualiza.
"""
import gzip
from functools import lru_cache
from pathlib import Path
from typing import Optional

from lanmon.discovery.profiler import is_randomized_mac

DATA = Path(__file__).with_name("vendors.tsv.gz")
RANDOM_MAC = "Private/Randomized MAC"
# El IEEE reparte bloques de tres tamaños: primero el más específico.
_PREFIX_SIZES = (9, 7, 6)


@lru_cache(maxsize=1)
def _load() -> dict[str, str]:
    with gzip.open(DATA, "rt", encoding="utf-8") as lines:
        return dict(line.rstrip("\n").split("\t", 1) for line in lines)  # type: ignore[misc]


def find_vendor(mac: str) -> Optional[str]:
    digits = mac.replace(":", "").replace("-", "").upper()
    try:
        vendors = _load()
    except (OSError, EOFError, ValueError):  # sin lista no hay fabricante; se reintenta la próxima vez
        vendors = {}
    for size in _PREFIX_SIZES:
        vendor = vendors.get(digits[:size])
        if vendor:
            return vendor
    return RANDOM_MAC if is_randomized_mac(mac) else None
