import copy
import os
import secrets
import sys
from pathlib import Path
from typing import Optional

from lanmon.storage.db import Database

try:
    import keyring
    from keyring.errors import KeyringError
except ImportError:  # pragma: no cover
    keyring = None

    class KeyringError(Exception):
        pass


_KEYRING_SERVICE = "LocalAreaNetworkMonitor"
_KEYRING_USERNAME = "db_master_key"


def get_default_data_dir() -> Path:
    """Retorna el directorio de datos de usuario multiplataforma (Linux, Windows, macOS)."""
    custom_dir = os.environ.get("LANMON_DATA_DIR")
    if custom_dir:
        base = Path(custom_dir).expanduser()
    elif sys.platform == "win32":
        local_app = os.environ.get("LOCALAPPDATA")
        base = Path(local_app) / "LanMonitor" if local_app else Path.home() / "AppData" / "Local" / "LanMonitor"
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support" / "LanMonitor"
    else:
        xdg_data = os.environ.get("XDG_DATA_HOME")
        root = Path(xdg_data).expanduser() if xdg_data else Path.home() / ".local" / "share"
        base = root / "lanmon"

    base.mkdir(parents=True, exist_ok=True)
    return base


def get_default_db_path() -> Path:
    """Ruta por defecto de la base de datos SQLCipher en perfil de usuario."""
    return get_default_data_dir() / "lanmon.db"


def get_default_audit_log_path() -> Path:
    """Ruta por defecto del log de auditoría JSON-lines."""
    return get_default_data_dir() / "audit.log"


class KeyManager:
    """Gestiona la clave de cifrado SQLCipher sin depender de variables en terminal."""

    def __init__(
        self,
        service_name: str = _KEYRING_SERVICE,
        account_name: str = _KEYRING_USERNAME,
    ):
        self.service_name = service_name
        self.account_name = account_name

    def for_account(self, account_name: str) -> "KeyManager":
        """Otro secreto en el mismo llavero."""
        other = copy.copy(self)
        other.account_name = account_name
        return other

    def keyring_available(self) -> bool:
        """Indica si el backend de llavero del SO es utilizable."""
        if keyring is None:
            return False
        try:
            backend = keyring.get_keyring()
            # Evitar reportar el backend nulo/fail como almacén persistente válido
            return "fail" not in type(backend).__name__.lower()
        except Exception:
            return False

    def resolve_env_key(self) -> Optional[str]:
        key = os.environ.get("LANMON_DB_KEY")
        return key if key else None

    def load_keyring_key(self) -> Optional[str]:
        if not self.keyring_available():
            return None
        try:
            val = keyring.get_password(self.service_name, self.account_name)
            return val if val else None
        except (KeyringError, Exception):
            return None

    def save_keyring_key(self, key: str) -> bool:
        if not key or not self.keyring_available():
            return False
        try:
            keyring.set_password(self.service_name, self.account_name, key)
            return True
        except (KeyringError, Exception):
            return False

    def delete_keyring_key(self) -> bool:
        if not self.keyring_available():
            return False
        try:
            keyring.delete_password(self.service_name, self.account_name)
            return True
        except (KeyringError, Exception):
            return False

    def resolve_automatic_key(self) -> Optional[str]:
        """Busca clave automática en entorno o llavero seguro del sistema."""
        return self.resolve_env_key() or self.load_keyring_key()

    @staticmethod
    def generate_secure_key() -> str:
        """Genera una clave criptográficamente aleatoria de 256 bits."""
        return secrets.token_urlsafe(32)

    @staticmethod
    def verify_or_initialize_database(db_path: str | Path, key: str) -> tuple[bool, str]:
        """Verifica que la clave descifra la DB existente o inicializa una nueva DB cifrada."""
        if not key or len(key) < 4:
            return False, "La clave debe tener al menos 4 caracteres."
        path_str = str(db_path)
        db: Optional[Database] = None
        try:
            db = Database(path_str, key=key, max_retries=1)
            db.get_last_known_devices(online_only=False)
            return True, "ok"
        except Exception:
            return False, "Clave incorrecta o archivo de base de datos no válido."
        finally:
            if db is not None:
                try:
                    db.close()
                except Exception:
                    pass
