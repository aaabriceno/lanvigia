"""De dónde viene un programa y si alguien lo modificó. Solo lee archivos; no envía nada."""
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Optional

_DPKG_QUERY = "/usr/bin/dpkg-query"
_DPKG_INFO = Path("/var/lib/dpkg/info")
_BLOCK = 1024 * 1024
# Con estos nombres, el archivo comprobado no es el que decide qué se hace.
_INTERPRETERS = re.compile(
    r"^(python|pythonw|perl|ruby|node|nodejs|java|javaw|php|bash|dash|sh|zsh|mono|electron|"
    r"powershell|pwsh|cmd|wscript|cscript|mshta|rundll32)[\d.]*(\.exe)?$", re.IGNORECASE,
)


@dataclass(frozen=True)
class ProgramCheck:
    # verified, modified, packaged, snap, unpackaged, replaced,
    # signed, bad_signature, unsigned, unchecked o unreadable
    status: str
    sha256: Optional[str] = None
    source: Optional[str] = None  # paquete o firmante
    interpreter: bool = False


@lru_cache(maxsize=256)
def _hashes(path: str, _device: int, _inode: int, _size: int, _mtime: int, _ctime: int) -> tuple[str, str]:
    """(SHA-256, MD5). Si el archivo cambia, cambian los demás datos y se calcula otra vez."""
    sha256, md5 = hashlib.sha256(), hashlib.md5(usedforsecurity=False)
    with open(path, "rb") as file:
        while block := file.read(_BLOCK):
            sha256.update(block)
            md5.update(block)
    return sha256.hexdigest(), md5.hexdigest()


def _hash_file(path: str) -> tuple[str, str]:
    info = os.stat(path)
    if not stat.S_ISREG(info.st_mode):
        raise OSError("no es un archivo normal")
    return _hashes(path, info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _debian_package(path: str) -> Optional[tuple[str, str]]:
    """(paquete, ruta con la que lo registró) o None."""
    names = [path]
    if re.match(r"/usr/(bin|sbin|lib\w*)/", path):
        names.append(path[4:])  # hay paquetes que todavía lo registran como /bin/…
    for name in names:
        pattern = re.sub(r"([\\*?\[\]])", r"\\\1", name)  # dpkg-query interpreta comodines
        result = subprocess.run(
            [_DPKG_QUERY, "-S", "--", pattern], capture_output=True, text=True, errors="replace",
            timeout=10, env={"LC_ALL": "C"}, check=False,
        )
        for line in result.stdout.splitlines():
            owners, _, found = line.partition(": ")
            if found == name and not owners.startswith("diversion by"):
                return owners.split(", ")[0], name
    return None


def _debian_md5(package: str, name: str) -> Optional[str]:
    """MD5 que el paquete dejó anotado al instalarse."""
    for file in (_DPKG_INFO / f"{package}.md5sums", _DPKG_INFO / f"{package.split(':')[0]}.md5sums"):
        try:
            with open(file, encoding="utf-8", errors="replace") as lines:
                for line in lines:
                    md5, _, listed = line.rstrip("\n").partition("  ")
                    if listed == name.lstrip("/"):
                        return md5
        except OSError:
            continue
    return None


def _check_linux(path: str, md5: str) -> tuple[str, Optional[str]]:
    snap = re.match(r"/snap/([^/]+)/", path)
    if snap:
        return "snap", snap.group(1)
    if not os.path.exists(_DPKG_QUERY):
        return "unchecked", None
    owner = _debian_package(path)
    if owner is None:
        return "unpackaged", None
    expected = _debian_md5(*owner)
    package = owner[0].split(":")[0]
    if expected is None:
        return "packaged", package
    return ("verified" if expected == md5 else "modified"), package


def _check_windows(path: str) -> tuple[str, Optional[str]]:
    """Firma digital, según PowerShell: también entiende los archivos firmados por catálogo."""
    shell = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    script = (
        "[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
        "$s=Get-AuthenticodeSignature -LiteralPath $env:LANMON_FILE;"
        "$n=if($s.SignerCertificate){$s.SignerCertificate.GetNameInfo('SimpleName',$false)}else{''};"
        "@{status=[string]$s.Status;signer=$n}|ConvertTo-Json -Compress"
    )
    # La ruta va aparte, no dentro del texto que se ejecuta. PSModulePath de otra versión
    # de PowerShell impediría cargar el módulo de firmas.
    env = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"} | {"LANMON_FILE": path}
    result = subprocess.run(
        [str(shell), "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True, stdin=subprocess.DEVNULL, timeout=30, env=env, check=False,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    answer = json.loads(result.stdout.decode("utf-8-sig", errors="replace"))
    signer = "".join(c for c in answer["signer"] if c.isprintable())[:200] or None
    status = {"Valid": "signed", "NotSigned": "unsigned", "HashMismatch": "bad_signature",
              "NotTrusted": "bad_signature"}.get(answer["status"], "unchecked")
    return status, signer


def _replaced_copy(path: str, pids: tuple[int, ...]) -> Optional[str]:
    """En Linux, ruta a la copia en uso si ya no es la del disco (actualización o contenedor)."""
    for pid in pids:
        running = f"/proc/{pid}/exe"
        try:
            in_use = os.stat(running)
        except OSError:
            continue
        try:
            on_disk = os.stat(path)
        except OSError:
            return running
        return None if os.path.samestat(in_use, on_disk) else running
    return None


def check_program(path: str, pids: tuple[int, ...] = ()) -> ProgramCheck:
    interpreter = bool(_INTERPRETERS.match(re.split(r"[\\/]", path)[-1]))
    try:
        if sys.platform == "linux" and (running := _replaced_copy(path, pids)):
            return ProgramCheck("replaced", _hash_file(running)[0], None, interpreter)
        sha256, md5 = _hash_file(path)
    except OSError:
        return ProgramCheck("unreadable", interpreter=interpreter)
    status, source = "unchecked", None
    try:
        if sys.platform == "linux":
            status, source = _check_linux(path, md5)
        elif sys.platform == "win32":
            status, source = _check_windows(path)
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError):
        pass  # queda sin comprobar, pero la huella sirve igual
    return ProgramCheck(status, sha256, source, interpreter)
