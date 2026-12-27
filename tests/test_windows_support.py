"""Comportamientos propios de Windows, comprobados también desde Linux."""
import socket
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import patch

import psutil

from lanmon.desktop import app as desktop_app
from lanmon.discovery import profiler, scanner
from lanmon.security import privileges


def test_interface_mac_uses_colons():
    family = getattr(psutil, "AF_LINK", -1)
    addrs = {
        "Wi-Fi": [
            SimpleNamespace(family=socket.AF_INET, address="192.168.1.9", netmask="255.255.255.0"),
            SimpleNamespace(family=family, address="AA-BB-CC-DD-EE-01", netmask=None),
        ]
    }
    with patch.object(profiler.psutil, "net_if_addrs", return_value=addrs), patch.object(
        profiler.psutil, "net_if_stats", return_value={}
    ):
        assert profiler.discover_local_subnets()[0].mac == "aa:bb:cc:dd:ee:01"


def test_npcap_is_detected_by_its_library(tmp_path, monkeypatch):
    monkeypatch.setenv("SystemRoot", str(tmp_path))
    with patch.object(privileges.sys, "platform", "win32"):
        assert privileges._has_windows_npcap() is False
        (tmp_path / "System32" / "Npcap").mkdir(parents=True)
        (tmp_path / "System32" / "Npcap" / "wpcap.dll").touch()
        assert privileges._has_windows_npcap() is True


def test_administrator_without_npcap_stays_in_limited_mode():
    with patch.object(privileges.sys, "platform", "win32"), patch.object(
        privileges, "check_required_privileges", return_value=True
    ), patch.object(privileges, "_has_windows_npcap", return_value=False):
        assert privileges.get_privilege_status()["capture_mode"] == "l3_unprivileged"


def test_arp_command_survives_other_encodings_without_opening_a_window():
    reply = subprocess.CompletedProcess(
        [], 0, stdout="  192.168.1.1   00-16-3e-00-00-01   din\ufffdmico\n"
    )
    with patch.object(scanner.sys, "platform", "win32"), patch.object(
        scanner.subprocess, "run", return_value=reply
    ) as run:
        entries = scanner.ArpCacheScanner("192.168.1.0/24")._read_arp_entries()
    assert entries == [("192.168.1.1", "00:16:3e:00:00:01")]
    assert run.call_args.kwargs["errors"] == "replace"
    assert run.call_args.kwargs["creationflags"] == getattr(subprocess, "CREATE_NO_WINDOW", 0)


def test_window_mode_without_console_gets_working_streams(monkeypatch):
    monkeypatch.setattr(sys, "stdout", None)
    monkeypatch.setattr(sys, "stderr", None)
    desktop_app._ensure_std_streams()
    sys.stdout.isatty()  # Uvicorn lo consulta al arrancar
    sys.stderr.write("ok")


def test_helper_is_ignored_when_the_kernel_would_block_it(tmp_path):
    with patch.object(privileges.sys, "platform", "linux"), patch.object(
        privileges, "check_required_privileges", return_value=False
    ), patch.object(privileges, "has_net_raw_capability", return_value=False), patch.object(
        privileges, "is_no_new_privs_enabled", return_value=True
    ), patch.object(privileges, "find_capture_helper", return_value=tmp_path / "lanmon-cap"):
        assert privileges.get_privilege_status()["can_capture_l2"] is False
