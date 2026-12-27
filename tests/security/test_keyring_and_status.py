from unittest.mock import MagicMock, patch

from lanmon.security.keyring_store import KeyManager, get_default_data_dir
from lanmon.security.privileges import get_privilege_status


def test_get_default_data_dir_uses_env_override(tmp_path, monkeypatch):
    target = tmp_path / "custom-lanmon"
    monkeypatch.setenv("LANMON_DATA_DIR", str(target))
    resolved = get_default_data_dir()
    assert resolved == target
    assert resolved.exists()


def test_key_manager_verify_and_reject_wrong_key(tmp_path):
    db_file = tmp_path / "vault.db"
    ok_init, _ = KeyManager.verify_or_initialize_database(db_file, "clave-segura-123")
    assert ok_init is True
    assert db_file.exists()

    ok_right, _ = KeyManager.verify_or_initialize_database(db_file, "clave-segura-123")
    assert ok_right is True

    ok_wrong, msg_wrong = KeyManager.verify_or_initialize_database(db_file, "clave-incorrecta")
    assert ok_wrong is False
    assert "incorrecta" in msg_wrong.lower()


def test_key_manager_keyring_fallback_when_unavailable(monkeypatch):
    monkeypatch.delenv("LANMON_DB_KEY", raising=False)
    fake_keyring = MagicMock()
    fake_keyring.get_keyring.return_value = type("FailKeyring", (), {})()
    with patch("lanmon.security.keyring_store.keyring", fake_keyring):
        km = KeyManager()
        assert km.keyring_available() is False
        assert km.save_keyring_key("secret-key") is False
        assert km.load_keyring_key() is None


def test_get_privilege_status_linux_and_windows():
    with patch("lanmon.security.privileges.sys.platform", "linux"), \
         patch("lanmon.security.privileges.check_required_privileges", return_value=False), \
         patch("lanmon.security.privileges.has_net_raw_capability", return_value=False), \
         patch("lanmon.security.privileges.find_capture_helper", return_value=None), \
         patch("lanmon.security.privileges.is_no_new_privs_enabled", return_value=True):
        st = get_privilege_status()
        assert st["capture_mode"] == "l3_unprivileged"
        assert st["no_new_privs"] is True
        assert "CAP_NET_RAW" in st["remediation_hint"]

    with patch("lanmon.security.privileges.sys.platform", "win32"), \
         patch("lanmon.security.privileges.check_required_privileges", return_value=False), \
         patch("lanmon.security.privileges.has_net_raw_capability", return_value=False), \
         patch("lanmon.security.privileges.is_no_new_privs_enabled", return_value=False), \
         patch("lanmon.security.privileges._has_windows_npcap", return_value=True):
        st_win = get_privilege_status()
        assert st_win["can_capture_l2"] is True
        assert st_win["capture_mode"] == "l2_raw"
