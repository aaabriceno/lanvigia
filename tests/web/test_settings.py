import json
import re
import time
from pathlib import Path

import pytest

import lanmon
from lanmon.core import identity_service
from lanmon.web.server import WebAppConfig, create_app
from lanmon.web.settings_store import ALERT_TYPES, DEFAULT_SETTINGS, SettingsStore

from .test_device_routes import HEADERS, MAC, _Env

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def env(tmp_path):
    environment = _Env(tmp_path)
    environment.manager.unlock("clave-de-prueba")
    yield environment
    environment.manager.stop()


def _get(env):
    return env.client.get("/api/settings", headers=HEADERS).json()


def test_defaults_and_persistence(tmp_path):
    path = tmp_path / "settings.json"
    assert SettingsStore(path).load() == DEFAULT_SETTINGS
    assert DEFAULT_SETTINGS["theme"] == "dark"
    SettingsStore(path).update({"theme": "light", "accent": "teal"})
    loaded = SettingsStore(path).load()
    assert (loaded["theme"], loaded["accent"], loaded["density"]) == ("light", "teal", "normal")


@pytest.mark.parametrize(
    "content", ["{roto", "[]", '{"theme": "rojo"}', '{"theme": ["dark"]}', '{"columns": 5}', '{"interval": NaN}', "[" * 100_000]
)
def test_damaged_file_uses_defaults(tmp_path, content):
    path = tmp_path / "settings.json"
    path.write_text(content)
    assert SettingsStore(path).load() == DEFAULT_SETTINGS


@pytest.mark.parametrize(
    "changes",
    [
        {"theme": "rojo"},
        {"accent": None},
        {"font": "Comic Sans"},
        {"interval": 1},
        {"interval": True},
        {"interval": float("inf")},
        {"analyze_ports": [0]},
        {"analyze_ports": [70000]},
        {"analyze_ports": list(range(1, 1026))},
        {"analyze_ports": "80"},
        {"columns": ["inventada"]},
        {"muted_alerts": ["inventada"]},
        {"l3_subnets": ["10.0.0.0/8"]},
        {"retention_days": -1},
        {"desconocido": 1},
    ],
)
def test_invalid_change_applies_nothing(tmp_path, changes):
    store = SettingsStore(tmp_path / "settings.json")
    with pytest.raises(ValueError):
        store.update({"density": "large", **changes})
    assert store.load() == DEFAULT_SETTINGS


def test_scan_profiles(tmp_path):
    store = SettingsStore(tmp_path / "settings.json")
    soft = store.update({"scan_profile": "soft"})
    assert (soft["interval"], soft["profile_ports"]) == (60, False)
    full = store.update({"scan_profile": "full"})
    assert (full["interval"], full["profile_ports"]) == (10, True)
    assert store.update({"interval": 33})["scan_profile"] == "custom"
    custom = store.update({"scan_profile": "custom", "interval": 20, "profile_ports": False})
    assert (custom["interval"], custom["profile_ports"]) == (20, False)
    assert store.update({"analyze_ports": [443, 80, 80]})["analyze_ports"] == [80, 443]


def test_alert_types_match_the_analyzer():
    source = (ROOT / "src/lanmon/traffic/analyzer.py").read_text(encoding="utf-8")
    assert set(ALERT_TYPES) == set(re.findall(r'alert_type="(\w+)"', source))


def test_every_alert_type_has_color_icon_and_checkbox():
    static = ROOT / "src/lanmon/web/static"
    css, js, html = ((static / name).read_text(encoding="utf-8") for name in ("styles.css", "labels.js", "index.html"))
    colors = [re.findall(rf"--kind-{kind.replace('_', '-')}: (#\w+);", css) for kind in ALERT_TYPES]
    assert all(len(pair) == 2 for pair in colors)  # tema oscuro y claro
    assert len({c for pair in colors for c in pair}) == 2 * len(ALERT_TYPES)
    for kind in ALERT_TYPES:
        assert f'[data-kind="{kind}"]' in css
        assert js.count(f'["{kind}", ') == 2  # nombre e icono
        assert f'value="{kind}"' in html


def test_version_matches_the_package():
    assert f'version = "{lanmon.__version__}"' in (ROOT / "pyproject.toml").read_text(encoding="utf-8")


def test_scan_settings_reach_the_engine_and_survive_restart(env, tmp_path):
    assert env.post("/api/settings", scan_profile="full", l3_subnets=["10.10.20.0/24"]).status_code == 200
    config = env.client.get("/api/status", headers=HEADERS).json()["config"]
    assert (config["interval"], config["profile_ports"], config["l3_subnets"]) == (10, True, ["10.10.20.0/24"])
    assert env.post("/api/settings", interval=1).status_code == 400

    base = dict(db_path=str(tmp_path / "x.db"), audit_log_path=str(tmp_path / "a.log"))
    _, restarted = create_app(WebAppConfig(**base))
    assert restarted.config.profile_ports is True
    assert restarted.config.l3_subnets == ["10.10.20.0/24"]
    # Una opción de línea de comandos tiene prioridad sobre lo guardado.
    _, from_cli = create_app(WebAppConfig(**base, interval=45.0))
    assert from_cli.config.interval == 45.0
    assert from_cli.get_settings()["scan_profile"] == "custom"


def test_settings_need_token_and_work_while_locked(tmp_path):
    locked = _Env(tmp_path)
    for path in ("/api/settings", "/api/settings/export"):
        assert locked.client.get(path).status_code == 401
    for path in ("/api/settings", "/api/settings/reset", "/api/settings/import", "/api/history/clear", "/api/save-file"):
        assert locked.post(path, headers={}).status_code == 401
    assert locked.post("/api/settings", theme="light").json()["theme"] == "light"
    assert locked.post("/api/history/clear", confirm=True).status_code == 409


def test_theme_is_in_the_first_page_load(env):
    env.post("/api/settings", theme="light", accent="pink", density="large", font="plex")
    html = env.client.get("/?token=tok-123456").text
    assert 'data-theme="light" data-accent="pink" data-density="large" data-font="plex"' in html


def test_reset_only_affects_its_section(env):
    env.post("/api/settings", theme="light", notify_new_device=False)
    result = env.post("/api/settings/reset", section="appearance").json()
    assert (result["theme"], result["notify_new_device"]) == ("dark", False)
    assert env.post("/api/settings/reset", section="otra").status_code == 400


def test_export_and_import_roundtrip(env):
    env.post("/api/settings", theme="light", analyze_ports=[80])
    env.post("/api/ui-prefs", dock_h=300)
    response = env.client.get("/api/settings/export", headers=HEADERS)
    exported = response.json()
    assert "clave-de-prueba" not in response.text and "tok-123456" not in response.text
    env.post("/api/settings", theme="dark", analyze_ports=[])
    env.post("/api/ui-prefs", dock_h=200)
    imported = env.post("/api/settings/import", **exported)
    assert imported.status_code == 200
    assert (_get(env)["theme"], _get(env)["analyze_ports"]) == ("light", [80])
    assert env.client.get("/api/ui-prefs", headers=HEADERS).json()["dock_h"] == 300


def test_bad_import_changes_nothing(env):
    before = _get(env)
    assert env.post("/api/settings/import", settings={"theme": "light"}).status_code == 400
    bad = {"app": "lanmon", "settings": {"theme": "light", "interval": 0}}
    assert env.post("/api/settings/import", **bad).status_code == 400
    assert env.post("/api/settings/import", app="lanmon", settings=[1]).status_code == 400
    assert _get(env) == before


def test_custom_ports_are_used_by_the_analysis(env, monkeypatch):
    received = []
    monkeypatch.setattr(env.manager._identity, "_scan", lambda ip, ports=None: received.append(ports) or [])
    env.post("/api/devices/analyze", mac=MAC)
    env.post("/api/settings", analyze_ports=[80, 8443])
    env.post("/api/devices/analyze", mac=MAC)
    assert received == [None, (80, 8443)]


def test_muted_alerts_are_hidden_but_kept(env):
    db = env.engine.db
    for kind in ("port_scan", "beaconing"):
        db.log_anomaly(
            alert_type=kind, severity="high", source_ip="192.168.1.20", source_mac=MAC,
            description="x", timestamp=time.time(), metrics={},
        )

    def shown():
        state = env.client.get("/api/state", headers=HEADERS).json()
        return {a["alert_type"] for a in state["alerts"]}

    env.post("/api/settings", muted_alerts=["beaconing"])
    assert shown() == {"port_scan"}
    env.post("/api/settings", muted_alerts=[])
    assert shown() == {"port_scan", "beaconing"}


def _fill_history(db, timestamp):
    db.log_event(event_type="joined", mac=MAC, ip="192.168.1.20", timestamp=timestamp)
    db.save_traffic_sample(ip="192.168.1.20", bytes_count=1, packet_count=1, timestamp=timestamp)
    db.log_dns_queries([{"src_ip": "192.168.1.20", "domain": "a.com", "query_type": "A", "timestamp": timestamp}])


def test_retention_deletes_only_old_history(env):
    db, now = env.engine.db, time.time()
    db.set_device_label(MAC, "Laptop", True)
    _fill_history(db, now - 40 * 86400)
    _fill_history(db, now - 86400)
    assert len(db.get_traffic_history()) == 2
    env.post("/api/settings", retention_days=30)
    assert len(db.get_traffic_history()) == 1
    assert all(e["timestamp"] > now - 30 * 86400 for e in db.get_recent_events())
    # También se aplica sola mientras la aplicación sigue abierta.
    _fill_history(db, now - 40 * 86400)
    env.manager._next_purge = 0.0
    env.manager._purge_if_due(env.engine)
    assert len(db.get_traffic_history()) == 1
    assert env.device()["alias"] == "Laptop"


def test_clear_history_needs_confirmation_and_keeps_devices(env):
    db = env.engine.db
    db.set_device_label(MAC, "Laptop", True)
    _fill_history(db, time.time())
    assert env.post("/api/history/clear", confirm=False).status_code == 400
    assert db.get_traffic_history()
    assert env.post("/api/history/clear", confirm=True).status_code == 200
    assert not db.get_traffic_history() and not db.get_recent_events()
    assert env.device()["alias"] == "Laptop"


def test_save_file_uses_the_desktop_dialog(env, tmp_path):
    # En el navegador no hay diálogo: la interfaz descarga el archivo.
    assert env.post("/api/save-file", kind="settings").json() == {"supported": False}
    target, asked = tmp_path / "salida.json", []
    env.manager.choose_save_path = lambda name: asked.append(name) or str(target)
    assert env.post("/api/save-file", kind="settings").json() == {"supported": True, "path": str(target)}
    assert json.loads(target.read_text(encoding="utf-8"))["app"] == "lanmon"
    env.post("/api/save-file", kind="report")
    assert "devices" in json.loads(target.read_text(encoding="utf-8"))
    assert asked == ["lanmon-ajustes.json", "lanmon-reporte.json"]
    env.manager.choose_save_path = lambda name: None
    assert env.post("/api/save-file", kind="report").json() == {"supported": True, "path": None}
    env.manager.choose_save_path = lambda name: str(tmp_path / "no" / "existe.json")
    assert env.post("/api/save-file", kind="report").status_code == 500
    assert env.post("/api/save-file", kind="/etc/passwd").status_code == 422


def test_scan_ports_reach_the_engine_and_survive_a_restart(env):
    before = _get(env)
    assert before["scan_ports"] == []
    assert env.post("/api/settings", scan_ports=[5432, 22, 22]).status_code == 200
    assert _get(env)["scan_ports"] == [22, 5432]
    assert env.manager.config.scan_ports == [22, 5432]
    assert _get(env)["scan_profile"] == before["scan_profile"]
    assert env.post("/api/settings", scan_ports=list(range(1, 66))).status_code == 400
    assert env.post("/api/settings", scan_ports=[0]).status_code == 400


def test_port_list_for_the_picker(env):
    ports = env.client.get("/api/ports", headers=HEADERS).json()
    assert {"port": 5432, "service": "Base de datos PostgreSQL", "common": False} in ports
    assert sum(p["common"] for p in ports) == 12
    assert env.client.get("/api/ports").status_code == 401


def test_port_policy_reaches_the_engine(env):
    analyzer = env.manager._engine.analyzer
    assert analyzer.watches_ports is False
    rule = {"direction": "out", "ports": "8010,8000-8009", "protocol": "tcp", "note": ""}
    saved = env.post("/api/settings", port_watch=["out"], port_rules=[rule]).json()
    assert saved["port_rules"][0]["ports"] == "8000-8010"
    assert env.manager._engine.analyzer is analyzer  # sin reiniciar la captura
    assert analyzer.watches_ports is True
    assert analyzer._ports.policy.allows("out", 6, 8005)
    assert not analyzer._ports.policy.allows("out", 6, 443)
    bad = env.post("/api/settings", port_rules=[{**rule, "ports": "abc"}])
    assert bad.status_code == 400 and "Puertos permitidos" in bad.json()["detail"]
    assert env.post("/api/settings/reset", section="ports").json()["port_watch"] == []
    assert analyzer.watches_ports is False


def test_trusted_dns_reaches_the_engine(env):
    analyzer = env.manager._engine.analyzer
    analyzer.observe_dns_reply("192.168.1.66", "192.168.1.50", "aa:bb:cc:00:00:66")
    seen = env.client.get("/api/dns", headers=HEADERS).json()
    assert [(s["ip"], s["is_trusted"]) for s in seen] == [("192.168.1.66", False)]
    assert env.client.get("/api/dns").status_code == 401

    assert env.post("/api/settings", dns_servers=["192.168.1.1"]).json()["dns_servers"] == ["192.168.1.1"]
    assert env.manager._engine.analyzer is analyzer  # sin reiniciar la captura
    assert analyzer.observe_dns_reply("192.168.1.66", "192.168.1.50", "aa:bb:cc:00:00:66")
    bad = env.post("/api/settings", dns_servers=["abc"])
    assert bad.status_code == 400 and "DNS autorizados" in bad.json()["detail"]
    assert env.post("/api/settings/reset", section="dns").json()["dns_servers"] == []


def test_window_shortcuts_route(env):
    assert env.post("/api/window", action="hide").json() == {"supported": False}
    calls = []
    env.manager.window_action = calls.append
    assert env.post("/api/window", action="hide").json() == {"supported": True}
    assert env.post("/api/window", action="otra").status_code == 422
    assert env.post("/api/window", headers={}, action="quit").status_code == 401
    assert calls == ["hide"]


def test_port_alert_does_not_wait_for_the_scan(env, monkeypatch):
    import threading
    import time

    engine = env.manager._engine
    release = threading.Event()
    started = threading.Event()

    def slow_scan():
        started.set()
        release.wait(10)
        return []

    monkeypatch.setattr(engine.scanner, "scan", slow_scan)
    env.manager._scan_trigger.set()
    try:
        assert started.wait(5)
        env.post("/api/settings", port_watch=["out"])
        engine.analyzer.observe_connection(
            "192.168.1.50", 50000, "203.0.113.5", 8080, 6, timestamp=time.time() - 10
        )
        deadline = time.time() + 5
        while not engine.db.get_anomalies() and time.time() < deadline:
            time.sleep(0.05)
        assert [a["alert_type"] for a in engine.db.get_anomalies()] == ["port_policy"]
    finally:
        release.set()


def test_alert_thread_survives_errors(env):
    import threading

    calls = []
    stop = threading.Event()

    class Broken:
        def flush_alerts(self):
            calls.append(1)
            if len(calls) == 2:
                stop.set()
            raise RuntimeError("fallo")

    stop.wait = lambda timeout: stop.is_set()
    env.manager._run_alerts(Broken(), stop)
    assert len(calls) == 2
