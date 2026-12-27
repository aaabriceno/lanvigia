import io
import struct
from unittest.mock import MagicMock, patch

from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import ARP, Ether

from lanmon.discovery.profiler import NetworkInterfaceInfo
from lanmon.discovery.scanner import ArpScanner
from lanmon.security.privileges import file_has_net_raw_cap, find_capture_helper, get_privilege_status
from lanmon.traffic.sniffer import Sniffer


def test_file_has_net_raw_cap_parses_vfs_xattr(tmp_path):
    dummy = tmp_path / "lanmon-cap"
    dummy.write_bytes(b"\x7fELF")
    # VFS_CAP_REVISION_2 (0x02000001) + permitted CAP_NET_RAW (1<<13 = 0x2000)
    xattr_ok = struct.pack("<IIIII", 0x02000001, 1 << 13, 0, 0, 0)
    xattr_none = struct.pack("<IIIII", 0x02000001, 0, 0, 0, 0)

    with patch("lanmon.security.privileges.sys.platform", "linux"), \
         patch("lanmon.security.privileges.os.getxattr", create=True, return_value=xattr_ok):
        assert file_has_net_raw_cap(dummy) is True

    with patch("lanmon.security.privileges.sys.platform", "linux"), \
         patch("lanmon.security.privileges.os.getxattr", create=True, return_value=xattr_none):
        assert file_has_net_raw_cap(dummy) is False


def test_get_privilege_status_detects_capture_helper(tmp_path):
    helper = tmp_path / "lanmon-cap"
    helper.write_bytes(b"\x7fELF")
    with patch("lanmon.security.privileges.sys.platform", "linux"), \
         patch("lanmon.security.privileges.check_required_privileges", return_value=False), \
         patch("lanmon.security.privileges.has_net_raw_capability", return_value=False), \
         patch("lanmon.security.privileges.is_no_new_privs_enabled", return_value=False), \
         patch("lanmon.security.privileges.find_capture_helper", return_value=helper):
        st = get_privilege_status()
        assert st["can_capture_l2"] is True
        assert st["has_capture_helper"] is True
        assert st["helper_path"] == str(helper)
        assert st["capture_mode"] == "l2_raw"


def test_helper_sniffer_reads_framed_ethernet_packets():
    raw_pkt = bytes(
        Ether(src="aa:bb:cc:dd:ee:01", dst="aa:bb:cc:dd:ee:02")
        / IP(src="192.168.1.50", dst="192.168.1.1")
        / TCP(sport=51000, dport=443, flags="S")
    )
    framed = struct.pack("!I", len(raw_pkt)) + raw_pkt
    fake_proc = MagicMock()
    fake_proc.stdout = io.BytesIO(framed)
    fake_proc.stdin = io.BytesIO()
    fake_proc.poll.return_value = 0

    sniffer = Sniffer(
        interface="wlan0",
        monitored_subnets=["192.168.1.0/24"],
        helper_path="/tmp/lanmon-cap",
    )
    with patch("lanmon.traffic.sniffer.subprocess.Popen", return_value=fake_proc):
        sniffer._run_helper_sniff()

    stats = sniffer.get_stats()
    assert "192.168.1.50" in stats
    assert stats["192.168.1.50"].tx_packets == 1
    assert stats["192.168.1.50"].protocols["HTTPS"] > 0


def test_arp_scanner_with_helper_parses_arp_replies():
    reply_pkt = bytes(
        Ether(src="00:16:3e:00:00:01", dst="00:16:3e:00:00:02")
        / ARP(op=2, hwsrc="00:16:3e:00:00:01", psrc="192.168.1.1", pdst="192.168.1.201")
    )
    framed = struct.pack("!I", len(reply_pkt)) + reply_pkt
    fake_proc = MagicMock()
    fake_proc.stdout = io.BytesIO(framed)
    fake_proc.stdin = io.BytesIO()
    fake_proc.poll.return_value = None

    scanner = ArpScanner(
        "192.168.1.0/28",
        iface="wlan0",
        timeout=0.3,
        helper_path="/tmp/lanmon-cap",
    )
    iface = NetworkInterfaceInfo(
        name="wlan0",
        ip="192.168.1.201",
        netmask="255.255.255.240",
        subnet="192.168.1.0/28",
        mac="00:16:3e:00:00:02",
    )
    with patch("lanmon.discovery.scanner.discover_local_subnets", return_value=[iface]), \
         patch("lanmon.discovery.scanner.subprocess.Popen", return_value=fake_proc), \
         patch("lanmon.discovery.scanner._resolve_hostnames_parallel", return_value=["_gateway"]):
        devices = scanner.scan()

    assert len(devices) == 1
    assert devices[0].ip == "192.168.1.1"
    assert devices[0].mac == "00:16:3e:00:00:01"
    assert devices[0].hostname == "_gateway"
