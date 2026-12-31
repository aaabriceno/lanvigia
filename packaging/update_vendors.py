"""Descarga el registro de fabricantes del IEEE y guarda solo prefijo y nombre.

    python packaging/update_vendors.py [carpeta con oui.csv, mam.csv y oui36.csv]
"""
import csv
import gzip
import io
import sys
import urllib.request
from pathlib import Path

BASE = "https://standards-oui.ieee.org/"
SOURCES = {"oui.csv": "oui/oui.csv", "mam.csv": "oui28/mam.csv", "oui36.csv": "oui36/oui36.csv"}
TARGET = Path(__file__).resolve().parent.parent / "src/lanmon/discovery/vendors.tsv.gz"
# Dueños de bloques repartidos entre otros, o nombres que no dicen nada.
SKIP = {"IEEE Registration Authority", "Private"}


def read(name: str, folder: str) -> str:
    if folder:
        return (Path(folder) / name).read_text(encoding="utf-8")
    request = urllib.request.Request(BASE + SOURCES[name], headers={"User-Agent": "curl/8"})
    with urllib.request.urlopen(request, timeout=60) as reply:
        return reply.read().decode("utf-8")


def main() -> int:
    folder = sys.argv[1] if len(sys.argv) > 1 else ""
    vendors: dict[str, str] = {}
    for name in SOURCES:
        for row in csv.DictReader(io.StringIO(read(name, folder))):
            vendor = " ".join(row["Organization Name"].split())
            if vendor and vendor not in SKIP:
                vendors[row["Assignment"].upper()] = vendor
    if len(vendors) < 40_000:
        print(f"Solo {len(vendors)} fabricantes: la descarga parece incompleta.", file=sys.stderr)
        return 1
    text = "".join(f"{prefix}\t{vendor}\n" for prefix, vendor in sorted(vendors.items()))
    TARGET.write_bytes(gzip.compress(text.encode("utf-8"), 9, mtime=0))  # mismo contenido, mismo archivo
    print(f"{len(vendors)} fabricantes en {TARGET.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
