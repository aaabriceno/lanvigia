import pytest

from lanmon.web import system_font
from lanmon.web.system_font import parse_gnome_font, parse_kde_font


@pytest.mark.parametrize(
    "text,expected",
    [
        ("'Ubuntu Sans 11'\n", "Ubuntu Sans"),
        ("'Adwaita Sans 11'", "Adwaita Sans"),
        ("'Cantarell Bold 10.5'", "Cantarell"),
        ("'Noto Sans, 10'", "Noto Sans"),
        ("''", None),
        ("'x\";}</style><script> 11'", None),
        ("'" + "a" * 100 + " 11'", None),
    ],
)
def test_gnome_font_name(text, expected):
    assert parse_gnome_font(text) == expected


def test_kde_font_name():
    text = "[Otra]\nfont=Mala,10\n[General]\nfixed=Hack,10\nfont=Fira Sans,10,-1,5\n"
    assert parse_kde_font(text) == "Fira Sans"
    assert parse_kde_font("[General]\nx=1\n") is None


def test_missing_gsettings_is_not_an_error(monkeypatch):
    monkeypatch.setattr(system_font, "_GSETTINGS", "/no/existe")
    monkeypatch.setattr(system_font.sys, "platform", "linux")
    monkeypatch.setenv("XDG_CURRENT_DESKTOP", "GNOME")
    system_font.desktop_font.cache_clear()
    assert system_font.desktop_font() is None
    system_font.desktop_font.cache_clear()
