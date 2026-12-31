import subprocess
import sys


def test_scapy_is_not_part_of_the_app():
    """Su licencia (GPL 2) no permite distribuirla junto a PyQt6 (GPL 3)."""
    code = "import sys, lanmon.main, lanmon.web.server, lanmon.desktop.app; assert 'scapy' not in sys.modules"
    result = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr
    assert "Warning" not in result.stderr
