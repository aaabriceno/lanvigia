import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src" / "lanmon"
STATIC = SRC / "web" / "static"

pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="Node.js no está instalado")


def _node(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["node", *args], capture_output=True, text=True, encoding="utf-8", timeout=60)


def test_javascript_unit_tests():
    files = sorted(str(p) for p in (ROOT / "tests" / "web" / "js").glob("*.test.js"))
    result = _node("--test", *files)
    assert result.returncode == 0, result.stdout


def _emitted_values() -> dict[str, set[str]]:
    """Valores que el backend envía y la interfaz debe saber traducir."""
    profiler = (SRC / "discovery" / "profiler.py").read_text(encoding="utf-8")
    analyzer = (SRC / "traffic" / "analyzer.py").read_text(encoding="utf-8")
    tracker = (SRC / "tracker" / "tracker.py").read_text(encoding="utf-8")
    classify = profiler[profiler.index("def classify_device") : profiler.index("class DeviceProfiler")]
    behavior = analyzer[analyzer.index("def classify_device_behavior") : analyzer.index("def summarize_patterns")]
    return {
        "deviceType": set(re.findall(r'return "([^"]+)",', classify)) | {"Monitor Host"},
        "behavior": {re.sub(r"\{\w+\}", "TCP", v) for v in re.findall(r'return f?"([^"]+)"', behavior)} | {"Offline"},
        "alertType": set(re.findall(r'alert_type="(\w+)"', analyzer)),
        "eventType": set(re.findall(r'event_type="(\w+)"', tracker)),
        "severity": set(re.findall(r'severity="(\w+)"', analyzer)),
    }


def test_every_backend_value_has_a_translation():
    values = {k: sorted(v) for k, v in _emitted_values().items()}
    assert all(values.values())
    script = (
        f"const L=require({json.dumps(str(STATIC / 'labels.js'))});const v={json.dumps(values)};"
        "const missing=[];for(const k in v)for(const x of v[k])if(L[k](x)===x)missing.push(k+':'+x);"
        "console.log(JSON.stringify(missing))"
    )
    result = _node("-e", script)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == []


def test_help_keys_used_in_html_exist():
    keys = set(re.findall(r'data-help="(\w+)"', (STATIC / "index.html").read_text(encoding="utf-8")))
    script = f"console.log(JSON.stringify(Object.keys(require({json.dumps(str(STATIC / 'labels.js'))}).HELP)))"
    assert keys and keys <= set(json.loads(_node("-e", script).stdout))


def test_settings_options_match_the_backend():
    from lanmon.web import settings_store as store

    html = (STATIC / "index.html").read_text(encoding="utf-8")
    app = (STATIC / "app.js").read_text(encoding="utf-8")

    def group(name: str) -> set[str]:
        return set(re.findall(r'value="(\w+)"', re.search(rf'id="{name}".*', html).group()))

    def radios(name: str) -> set[str]:
        return set(re.findall(rf'name="{name}" value="(\w+)"', html))

    table = app[app.index("const DEVICE_COLUMNS") : app.index("function renderDevicesTable")]
    assert group("set-columns") == set(store.COLUMNS) == set(re.findall(r'id: "(\w+)"', table))
    assert group("set-alerts") == _emitted_values()["alertType"]
    assert radios("scan_profile") == set(store.SCAN_PROFILES) | {"custom"}
    assert set(re.findall(r'data-settings-section="(\w+)"', html)) == set(store.SECTIONS) | {"about"}


def test_main_navigation_ignores_settings_tabs():
    app = (STATIC / "app.js").read_text(encoding="utf-8")
    assert 'querySelectorAll(".nav-item")' not in app
