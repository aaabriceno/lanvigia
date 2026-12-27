import subprocess
from unittest.mock import patch

from lanmon.discovery.scanner import ArpCacheScanner, Device, L3Scanner, MultiSubnetScanner


def test_arp_cache_scanner_parses_linux_proc_net_arp(tmp_path):
    arp_file = tmp_path / "arp"
    arp_file.write_text(
        "IP address       HW type     Flags       HW address            Mask     Device\n"
        "192.168.1.1      0x1         0x2         00:16:3e:00:00:01     *        wlan0\n"
        "192.168.1.5      0x1         0x0         00:00:00:00:00:00     *        wlan0\n"
        "10.0.0.1         0x1         0x2         aa:bb:cc:dd:ee:ff     *        eth1\n",
        encoding="utf-8",
    )

    scanner = ArpCacheScanner("192.168.1.0/24")
    with patch("lanmon.discovery.scanner.sys.platform", "linux"), \
         patch("lanmon.discovery.scanner.os.path.exists", return_value=True), \
         patch("builtins.open", return_value=arp_file.open("r", encoding="utf-8")), \
         patch("lanmon.discovery.scanner._resolve_hostnames_parallel", return_value=["_gateway"]):
        devices = scanner.scan()

    assert len(devices) == 1
    assert devices[0].ip == "192.168.1.1"
    assert devices[0].mac == "00:16:3e:00:00:01"
    assert devices[0].hostname == "_gateway"
    assert devices[0].discovery_method == "arp_cache"


def test_arp_cache_scanner_parses_windows_arp_output():
    win_arp_output = (
        "\nInterface: 192.168.1.10 --- 0xc\n"
        "  Internet Address      Physical Address      Type\n"
        "  192.168.1.1           00-16-3e-00-00-01     dynamic\n"
        "  192.168.1.255         ff-ff-ff-ff-ff-ff     static\n"
        "  224.0.0.22            01-00-5e-00-00-16     static\n"
    )
    fake_proc = subprocess.CompletedProcess(args=["arp", "-a"], returncode=0, stdout=win_arp_output, stderr="")

    scanner = ArpCacheScanner("192.168.1.0/24")
    with patch("lanmon.discovery.scanner.sys.platform", "win32"), \
         patch("lanmon.discovery.scanner.subprocess.run", return_value=fake_proc), \
         patch("lanmon.discovery.scanner._resolve_hostnames_parallel", return_value=[None]):
        devices = scanner.scan()

    assert len(devices) == 1
    assert devices[0].ip == "192.168.1.1"
    assert devices[0].mac == "00:16:3e:00:00:01"
    assert devices[0].discovery_method == "arp_cache"


def test_multi_subnet_scanner_prefers_arp_cache_over_l3_tcp():
    class FakeL3(L3Scanner):
        def __init__(self):
            pass

        def scan(self):
            return [Device(ip="192.168.1.20", mac="l3:192.168.1.20", discovery_method="l3_tcp")]

    class FakeCache:
        def scan(self):
            return [Device(ip="192.168.1.20", mac="aa:bb:cc:dd:ee:01", discovery_method="arp_cache")]

    merged = MultiSubnetScanner([FakeL3(), FakeCache()]).scan()
    assert len(merged) == 1
    assert merged[0].mac == "aa:bb:cc:dd:ee:01"
    assert merged[0].discovery_method == "arp_cache"
