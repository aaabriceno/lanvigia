"""Avisos por correo y webhook. Nada sale de este equipo: SMTP falso y servidor en 127.0.0.1."""
import copy
import json
import smtplib
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from types import SimpleNamespace

import pytest

from lanmon.core import notifier as mod
from lanmon.core.notifier import Notifier, NotifyError, format_alerts, validate_webhook_url, webhook_body
from lanmon.security.keyring_store import KeyManager
from lanmon.web.settings_store import ALERT_TYPES, DEFAULT_SETTINGS

EXAMPLE_TEXT = "clave-inventada"
EMAIL = {
    "enabled": True, "host": "smtp.example.com", "port": 465, "security": "ssl",
    "user": "usuario", "sender": "app@example.com", "to": ["a@example.com", "b@example.com"],
}


def alert(kind="port_policy", severity="medium", at=1_700_000_000.0):
    return SimpleNamespace(
        alert_type=kind, severity=severity, source_ip="192.0.2.10", timestamp=at,
        description="192.0.2.10 intentó conectar con 203.0.113.5",
    )


def make(**changes):
    settings = {**copy.deepcopy(DEFAULT_SETTINGS), **changes}
    manager = KeyManager(service_name="lanmon-test-unused", account_name="unused")
    manager.keyring_available = lambda: False
    return Notifier(lambda: settings, manager), settings


def wait_for(condition, seconds=5):
    deadline = time.time() + seconds
    while not condition() and time.time() < deadline:
        time.sleep(0.01)
    assert condition()


@pytest.fixture(autouse=True)
def fast(monkeypatch):
    monkeypatch.setattr(mod, "_COLLECT", 0.05)
    monkeypatch.setattr(mod, "_MIN_GAP", 0.05)
    monkeypatch.setattr(mod, "_RETRIES", (0.05,))


@pytest.fixture
def smtp(monkeypatch):
    log = SimpleNamespace(messages=[], logins=[], tls=0, fail=None)

    class Fake:
        def __init__(self, host, port, timeout, context=None):
            assert timeout
            log.server = (host, port)

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return False

        def starttls(self, context):
            log.tls += 1

        def login(self, user, password):
            log.logins.append((user, password))
            if log.fail:
                raise log.fail

        def send_message(self, message):
            log.messages.append(message)

    monkeypatch.setattr(smtplib, "SMTP_SSL", Fake)
    monkeypatch.setattr(smtplib, "SMTP", Fake)
    return log


@pytest.fixture
def hook():
    received = []
    state = SimpleNamespace(received=received, code=204, location=None)

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            received.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            self.send_response(state.code)
            if state.location:
                self.send_header("Location", state.location)
            self.end_headers()

        def log_message(self, *_):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    state.url = f"http://127.0.0.1:{server.server_port}/secreto"
    yield state
    server.shutdown()
    server.server_close()


# --- Contenido ---------------------------------------------------------------

def test_every_alert_type_has_a_name():
    assert set(ALERT_TYPES) <= set(mod._TITLES)


def test_network_data_is_left_out_unless_enabled():
    for url in ("https://discord.com/api/x", "https://hooks.slack.com/x", "https://example.com/x"):
        assert "192.0.2.10" not in json.dumps(webhook_body(url, [alert()], details=False))
        assert "192.0.2.10" in json.dumps(webhook_body(url, [alert()], details=True))


def test_long_batches_are_summarized():
    subject, text = format_alerts([alert()] * 50, details=False, dropped=5)
    assert subject == "LAN Monitor: 50 avisos"
    assert "Y 35 más." in text


def test_discord_cannot_mention_people():
    assert webhook_body("https://discord.com/api/x", [alert()], True)["allowed_mentions"] == {"parse": []}


@pytest.mark.parametrize(
    "url",
    ["", "ftp://example.com", "http://example.com/x", "https://u:p@example.com", "https://exa mple.com", "https://x:abc/"],
)
def test_bad_webhook_urls(url):
    with pytest.raises(ValueError):
        validate_webhook_url(url)


# --- Correo ------------------------------------------------------------------

def test_email_is_sent_with_encryption(smtp):
    notifier, settings = make(notify_email=EMAIL)
    notifier.set_secret("email", EXAMPLE_TEXT)
    notifier.test("email")
    assert smtp.logins == [("usuario", EXAMPLE_TEXT)]
    assert smtp.messages[0]["To"] == "a@example.com, b@example.com"
    settings["notify_email"] = {**EMAIL, "security": "starttls"}
    notifier.test("email")
    assert smtp.tls == 1


def test_password_is_never_sent_without_encryption(smtp):
    notifier, _ = make(notify_email={**EMAIL, "security": "none"})
    notifier.set_secret("email", EXAMPLE_TEXT)
    notifier.test("email")
    assert smtp.logins == [] and len(smtp.messages) == 1


def test_wrong_password_is_not_retried(smtp):
    smtp.fail = smtplib.SMTPAuthenticationError(535, b"clave-inventada mal")
    notifier, _ = make(notify_email=EMAIL)
    notifier.set_secret("email", EXAMPLE_TEXT)
    notifier.on_alert(alert())
    wait_for(lambda: notifier.status()["email"]["last_error"])
    time.sleep(0.3)
    assert len(smtp.logins) == 1
    assert EXAMPLE_TEXT not in json.dumps(notifier.status())
    smtp.fail = None
    notifier.set_secret("email", "otra")  # al corregirla se envía lo pendiente
    wait_for(lambda: len(smtp.messages) == 1)
    notifier.stop()


# --- Webhook -----------------------------------------------------------------

def test_webhook_groups_alerts_and_respects_filters(hook):
    notifier, _ = make(notify_webhook=True, muted_alerts=["beaconing"])
    notifier.set_secret("webhook", hook.url)
    for item in (alert(), alert("port_scan", "high"), alert("beaconing", "high"), alert(severity="low")):
        notifier.on_alert(item)
    wait_for(lambda: hook.received)
    assert [a["type"] for a in hook.received[0]["alerts"]] == ["port_policy", "port_scan"]
    wait_for(lambda: notifier.status()["webhook"]["last_sent"])
    notifier.stop()


def test_webhook_retries_after_a_server_error(hook):
    hook.code = 500
    notifier, _ = make(notify_webhook=True)
    notifier.set_secret("webhook", hook.url)
    notifier.on_alert(alert())
    wait_for(lambda: notifier.status()["webhook"]["last_error"])
    hook.code = 204
    wait_for(lambda: notifier.status()["webhook"]["last_sent"])
    assert notifier.status()["webhook"]["last_error"] is None
    notifier.stop()


def test_webhook_does_not_follow_redirects_or_leak_its_address(hook):
    hook.code, hook.location = 302, hook.url + "/otro"
    notifier, _ = make()
    notifier.set_secret("webhook", hook.url)
    with pytest.raises(NotifyError) as error:
        notifier.test("webhook")
    assert len(hook.received) == 1
    assert "secreto" not in str(error.value) and "127.0.0.1" not in str(error.value)


def test_disabled_channels_send_nothing(smtp, hook):
    notifier, _ = make()
    notifier.set_secret("webhook", hook.url)
    notifier.on_alert(alert("arp_spoofing", "critical"))
    time.sleep(0.2)
    assert not hook.received and not smtp.messages
