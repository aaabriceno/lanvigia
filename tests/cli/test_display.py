from lanmon.cli import render
from lanmon.discovery.scanner import Device
from lanmon.tracker.tracker import Event

DEVICE = Device(ip="192.168.1.20", mac="aa:bb:cc:dd:ee:01", hostname="impresora", vendor="Brother")


def test_table_fits_narrow_terminals_keeping_the_essentials():
    for width in (60, 80, 100, 140):
        out = render([DEVICE], {}, [], width=width)
        assert max(len(line) for line in out.splitlines()) <= width
        assert "192.168.1.20" in out and "impresora" in out
    assert "aa:bb:cc:dd:ee:01" in render([DEVICE], {}, [], width=140)


def test_notice_and_events_are_shown_in_spanish():
    event = Event(event_type="joined", mac=DEVICE.mac, ip=DEVICE.ip, timestamp=0.0)
    out = render([DEVICE], {}, [event], notice="Modo limitado")
    assert "Modo limitado" in out
    assert "se conectó" in out
