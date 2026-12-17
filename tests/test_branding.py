"""Automated tests for SARABX branding, ASCII viper artwork, and monochrome theme."""

from __future__ import annotations

from sarabx import __focus__, __subtitle__, __title__, __version__
from sarabx.branding import (
    SARAB_RICH_THEME,
    VIPER_ASCII,
    VIPER_LINES,
    BrandIdentity,
    build_banner,
    build_viper_text,
    create_console,
    render_banner,
)

MIRROR_MAP = str.maketrans(
    {
        "(": ")",
        ")": "(",
        "/": "\\",
        "\\": "/",
        "<": ">",
        ">": "<",
        "[": "]",
        "]": "[",
    }
)


def test_viper_ascii_is_pure_ascii_and_uniform_width() -> None:
    assert len(VIPER_LINES) >= 15
    widths = {len(line) for line in VIPER_LINES}
    assert len(widths) == 1, f"Expected uniform line width, got {widths}"
    assert VIPER_ASCII.isascii()


def test_viper_ascii_is_bilaterally_symmetrical() -> None:
    for idx, line in enumerate(VIPER_LINES):
        mirrored = line[::-1].translate(MIRROR_MAP)
        assert mirrored == line, f"Line {idx} is not symmetrical: {line!r} != {mirrored!r}"


def test_viper_rich_text_preserves_plain_art() -> None:
    text = build_viper_text()
    assert text.plain == VIPER_ASCII


def test_banner_renders_required_identity_fields() -> None:
    console = create_console(record=True)
    render_banner(console=console)
    output = console.export_text()

    assert __title__ in output
    assert __subtitle__ in output
    assert __focus__ in output
    assert f"v{__version__}" in output
    assert "<>" in output  # sharp eyes present in rendered output


def test_banner_is_reusable_for_other_sarab_tools() -> None:
    custom = BrandIdentity(
        tool_name="SARAB-RECON",
        brand_name="SARAB",
        subtitle="AUTHORIZED ASSET INVENTORY",
        focus="DISCOVERY | FINGERPRINTING",
        version="0.1.0",
    )
    console = create_console(record=True)
    console.print(build_banner(custom))
    output = console.export_text()

    assert "SARAB-RECON" in output
    assert "AUTHORIZED ASSET INVENTORY" in output
    assert "v0.1.0" in output


def test_theme_uses_monochrome_palette() -> None:
    # Ensure no saturated chromatic colors leak into SARAB custom styles.
    forbidden = ("red", "green", "blue", "yellow", "magenta", "cyan")
    sarab_styles = {
        name: style
        for name, style in SARAB_RICH_THEME.styles.items()
        if name.startswith("sarab.")
    }
    assert sarab_styles, "Expected custom sarab.* styles to be registered"
    for style_name, style in sarab_styles.items():
        rendered = str(style).lower()
        for color in forbidden:
            msg = f"Style {style_name} contains non-monochrome color {color}"
            assert color not in rendered, msg
