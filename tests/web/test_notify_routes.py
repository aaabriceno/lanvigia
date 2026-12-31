import json

import pytest

from lanmon.core.notifier import Notifier

from .test_device_routes import HEADERS, _Env

URL = "https://example.com/hook/secreto-inventado"
EMAIL = {
    "enabled": True, "host": "smtp.example.com", "port": 587, "security": "starttls",
    "user": "usuario", "sender": "app@example.com", "to": ["a@example.com"],
}


@pytest.fixture
def env(tmp_path):
    environment = _Env(tmp_path)
    manager = environment.manager
    manager.key_manager.keyring_available = lambda: False  # nunca el llavero real
    manager.notifier = Notifier(manager.settings.load, manager.key_manager)
    manager.unlock("clave-de-prueba")
    yield environment
    manager.stop()


def test_secrets_are_never_returned_or_written(env, tmp_path):
    assert env.post("/api/notify/secret", channel="webhook", value=URL).json() == {"saved": False}
    assert env.post("/api/notify/secret", channel="email", value="clave-inventada").status_code == 200
    env.post("/api/settings", notify_email=EMAIL, notify_webhook=True)
    status = env.client.get("/api/notify", headers=HEADERS)
    assert status.json()["webhook"]["has_secret"] is True
    everything = status.text + env.client.get("/api/settings", headers=HEADERS).text
    everything += "".join(p.read_text(errors="ignore") for p in tmp_path.rglob("*") if p.is_file())
    assert "secreto-inventado" not in everything and "clave-inventada" not in everything
    env.post("/api/settings/reset", section="notify")
    assert env.client.get("/api/notify", headers=HEADERS).json()["webhook"]["has_secret"] is False


def test_export_and_import_leave_the_mail_account_alone(env):
    env.post("/api/settings", notify_email=EMAIL)
    exported = env.client.get("/api/settings/export", headers=HEADERS).json()
    assert "example.com" not in json.dumps(exported)
    exported["settings"]["notify_email"] = {**EMAIL, "host": "otro.example.net"}
    result = env.post("/api/settings/import", **exported).json()
    assert result["settings"]["notify_email"]["host"] == "smtp.example.com"


@pytest.mark.parametrize(
    "change",
    [
        {"host": ""}, {"to": []}, {"sender": "sin-arroba"}, {"sender": "a@b.com\nBcc: x@y.com"},
        {"port": 0}, {"security": "nada"}, {"to": ["a@b.com, c@d.com"]}, {"host": "a b"}, {"user": "a\r\nb"},
    ],
)
def test_bad_mail_settings_are_rejected(env, change):
    assert env.post("/api/settings", notify_email={**EMAIL, **change}).status_code == 400


def test_alerts_reach_the_notifier_and_need_a_token(env, monkeypatch):
    seen = []
    monkeypatch.setattr(env.manager.notifier, "on_alert", seen.append)
    analyzer = env.manager._engine.analyzer
    analyzer.observe_arp("192.168.1.9", "aa:bb:cc:00:00:01")
    analyzer.observe_arp("192.168.1.9", "aa:bb:cc:00:00:02")
    assert [a.alert_type for a in seen] == ["arp_spoofing"]
    for path in ("/api/notify/secret", "/api/notify/test"):
        assert env.client.post(path, json={"channel": "email", "value": "x"}).status_code == 401


def test_test_button_explains_what_is_missing(env):
    response = env.post("/api/notify/test", channel="email")
    assert response.status_code == 502 and "Primero guarda" in response.json()["detail"]
