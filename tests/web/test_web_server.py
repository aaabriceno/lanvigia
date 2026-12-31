from fastapi.testclient import TestClient

from lanmon.core.engine import LanMonitorEngine
from lanmon.core.event_bus import EventBus
from lanmon.discovery.scanner import Device, Scanner
from lanmon.security.audit_log import AuditLogger
from lanmon.security.keyring_store import KeyManager
from lanmon.storage.db import Database
from lanmon.tracker.tracker import Tracker
from lanmon.traffic.analyzer import TrafficAnalyzer
from lanmon.traffic.sniffer import Sniffer, TrafficStats
from lanmon.web.server import LanMonitorSessionManager, WebAppConfig, create_app


class _FakeScanner(Scanner):
    def scan(self) -> list[Device]:
        return [
            Device(
                ip="192.168.1.1",
                mac="00:16:3e:00:00:01",
                hostname="_gateway",
                vendor="Example Networks",
                subnet="192.168.1.0/24",
                device_type="Router/Network",
                os_guess="Network OS",
                open_ports=(53, 80, 443),
                discovery_method="arp_cache",
            ),
            Device(
                ip="192.168.1.15",
                mac="fe:00:00:00:00:03",
                hostname="iphone-lan",
                vendor="Private/Randomized MAC",
                subnet="192.168.1.0/24",
                device_type="Mobile/Tablet",
                os_guess="iOS/iPadOS",
                open_ports=(62078,),
                discovery_method="arp_cache",
            ),
        ]


class _FakeSniffer(Sniffer):
    def start(self) -> None:
        return None

    def stop(self) -> None:
        return None

    def get_stats(self, reset: bool = False) -> dict[str, TrafficStats]:
        return {
            "192.168.1.15": TrafficStats(
                rx_bytes=4096,
                tx_bytes=1024,
                rx_packets=12,
                tx_packets=6,
                protocols={"HTTPS": 5120},
                peers={"192.168.1.1": 5120},
            )
        }

    def get_dns_answers(self, reset: bool = False) -> list[dict]:
        return [{"domain": "example.com", "ip": "192.0.2.80", "timestamp": 1.0}]

    def get_dns_queries(self, reset: bool = False) -> list[dict]:
        return [
            {
                "src_ip": "192.168.1.15",
                "domain": "example.com",
                "query_type": "A",
                "timestamp": 1700000000.0,
            }
        ]


def _make_test_client(tmp_path):
    cfg = WebAppConfig(
        db_path=str(tmp_path / "web_test.db"),
        audit_log_path=str(tmp_path / "web_audit.log"),
        subnets=["192.168.1.0/24"],
        interval=30.0,
        session_token="test-session-token-123456",
    )

    def factory(app_cfg: WebAppConfig, db_key: str, bus: EventBus):
        db = Database(app_cfg.db_path, key=db_key)
        audit = AuditLogger(app_cfg.audit_log_path)
        tracker = Tracker(db=db, event_bus=bus)
        analyzer = TrafficAnalyzer(event_bus=bus)
        sniffer = _FakeSniffer(audit_logger=audit, analyzer=analyzer, event_bus=bus)
        engine = LanMonitorEngine(
            scanner=_FakeScanner(),
            tracker=tracker,
            sniffer=sniffer,
            analyzer=analyzer,
            db=db,
            audit_logger=audit,
            event_bus=bus,
        )
        engine.run_once(now=1700000000.0)
        return engine, "l3_unprivileged"

    km = KeyManager(service_name="lanmon-test-unused", account_name="unused")
    km.keyring_available = lambda: False  # type: ignore[method-assign]

    manager = LanMonitorSessionManager(cfg, key_manager=km, engine_factory=factory)
    app, _ = create_app(cfg, session_manager=manager)
    return TestClient(app), cfg, manager


def test_web_security_rejects_missing_token_and_bad_origin(tmp_path):
    client, cfg, manager = _make_test_client(tmp_path)
    try:
        assert client.get("/").status_code == 401
        assert client.get("/api/status").status_code == 401
        assert client.get("/api/status", headers={"X-Lanmon-Token": "wrong"}).status_code == 401
        assert (
            client.get(
                "/api/status",
                headers={"X-Lanmon-Token": cfg.session_token, "Origin": "https://evil.example"},
            ).status_code
            == 403
        )
    finally:
        manager.stop()


def test_web_unlock_state_config_export_and_websocket(tmp_path):
    client, cfg, manager = _make_test_client(tmp_path)
    headers = {"X-Lanmon-Token": cfg.session_token}
    try:
        index_resp = client.get(f"/?token={cfg.session_token}")
        assert index_resp.status_code == 200
        assert cfg.session_token in index_resp.text
        assert index_resp.headers["x-frame-options"] == "SAMEORIGIN"

        status_resp = client.get("/api/status", headers=headers)
        assert status_resp.status_code == 200
        assert status_resp.json()["unlocked"] is False

        # Exportar bloqueado antes de desbloquear
        assert client.get("/api/export", headers=headers).status_code == 409

        # Auto-unlock en primer arranque
        unlock_resp = client.post("/api/unlock/auto", json={"remember": False}, headers=headers)
        assert unlock_resp.status_code == 200
        assert unlock_resp.json()["unlocked"] is True

        state_resp = client.get("/api/state", headers=headers)
        assert state_resp.status_code == 200
        state = state_resp.json()
        assert state["unlocked"] is True
        assert len(state["devices"]) == 2
        assert state["devices"][0]["ip"] in {"192.168.1.1", "192.168.1.15"}
        assert len(state["topology"]["nodes"]) >= 2
        assert any(q["domain"] == "example.com" for q in state["dns_queries"])
        assert state["dns_queries"][0]["ips"] == ["192.0.2.80"]

        # Configuración valida subredes L3
        bad_cfg = client.post("/api/config", json={"l3_subnets": ["10.0.0.0/8"]}, headers=headers)
        assert bad_cfg.status_code == 400

        good_cfg = client.post(
            "/api/config",
            json={"interval": 15.0, "l3_subnets": ["10.10.20.0/24"]},
            headers=headers,
        )
        assert good_cfg.status_code == 200
        assert good_cfg.json()["config"]["interval"] == 15.0

        # Export JSON válido
        exp_resp = client.get("/api/export", headers=headers)
        assert exp_resp.status_code == 200
        assert "application/json" in exp_resp.headers["content-type"]

        # WebSocket requiere token y envía conectado
        with client.websocket_connect(f"/ws?token={cfg.session_token}") as ws:
            msg = ws.receive_json()
            assert msg["type"] == "connected"
            assert msg["status"]["unlocked"] is True
    finally:
        manager.stop()


def test_state_counts_every_alert_not_only_the_listed_ones(tmp_path):
    client, cfg, manager = _make_test_client(tmp_path)
    headers = {"X-Lanmon-Token": cfg.session_token}
    try:
        client.post("/api/unlock/auto", json={"remember": False}, headers=headers)
        for i in range(75):
            manager._engine.db.log_anomaly(
                "port_scan", "high", "192.168.1.15", None, "prueba", float(i), alert_key=f"k{i}"
            )
        state = client.get("/api/state", headers=headers).json()
        assert len(state["alerts"]) == 60
        assert state["alert_total"] == 75
        assert state["event_total"] == len(state["events"])
    finally:
        manager.stop()
