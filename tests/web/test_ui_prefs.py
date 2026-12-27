import json

import pytest
from fastapi.testclient import TestClient

from lanmon.web.server import WebAppConfig, create_app
from lanmon.web.ui_prefs import DEFAULT_PREFS, LIMITS, UiPrefsStore


def test_defaults_when_file_is_missing(tmp_path):
    assert UiPrefsStore(tmp_path / "p.json").load() == DEFAULT_PREFS


def test_save_keeps_other_values_and_survives_restart(tmp_path):
    path = tmp_path / "sub" / "p.json"
    saved = UiPrefsStore(path).save({"dock_h": 300})
    assert saved == {**DEFAULT_PREFS, "dock_h": 300}
    assert UiPrefsStore(path).load()["dock_h"] == 300


@pytest.mark.parametrize(
    "content",
    ["{roto", "[1, 2]", '{"dock_h": NaN}', '{"dock_h": "alto"}', '{"dock_h": true}', '{"dock_h": null}', "\xff",
     "[" * 100_000],
)
def test_damaged_file_falls_back_to_defaults(tmp_path, content):
    path = tmp_path / "p.json"
    path.write_bytes(content.encode("latin-1"))
    assert UiPrefsStore(path).load() == DEFAULT_PREFS


def test_values_are_clamped_and_unknown_keys_ignored(tmp_path):
    path = tmp_path / "p.json"
    saved = UiPrefsStore(path).save({"dock_h": 99999, "ui_scale": 0.1, "otro": 5})
    assert saved["dock_h"] == LIMITS["dock_h"][1]
    assert saved["ui_scale"] == LIMITS["ui_scale"][0]
    path.write_text('{"dock_h": 1' + "0" * 400 + "}")
    assert UiPrefsStore(path).load()["dock_h"] == LIMITS["dock_h"][1]
    store = UiPrefsStore(path)
    store.save({"otro": 5})
    assert "otro" not in json.loads(path.read_text())


def test_unwritable_location_keeps_values_in_memory(tmp_path):
    blocker = tmp_path / "archivo"
    blocker.write_text("x")
    store = UiPrefsStore(blocker / "p.json")
    assert store.save({"dock_h": 300})["dock_h"] == 300
    assert store.load()["dock_h"] == 300


def test_routes_need_token_and_work_while_locked(tmp_path):
    cfg = WebAppConfig(
        db_path=str(tmp_path / "x.db"), audit_log_path=str(tmp_path / "a.log"), session_token="tok-123456"
    )
    app, _ = create_app(cfg)
    client = TestClient(app, base_url="http://127.0.0.1")
    headers = {"X-Lanmon-Token": "tok-123456"}
    assert client.get("/api/ui-prefs").status_code == 401
    assert client.post("/api/ui-prefs", json={"dock_h": 300}).status_code == 401
    assert client.get("/api/ui-prefs", headers=headers).json() == DEFAULT_PREFS
    assert client.post("/api/ui-prefs", json={"dock_h": 300}, headers=headers).json()["dock_h"] == 300
    assert client.get("/api/ui-prefs", headers=headers).json()["dock_h"] == 300
