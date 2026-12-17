"""Monochrome gray-and-white visual theme for the SARAB security tool suite.

Designed for high contrast and readability across standard Kali Linux and
POSIX terminal emulators without relying on external images or custom fonts.
"""

from __future__ import annotations

from dataclasses import dataclass

from rich.theme import Theme


@dataclass(frozen=True, slots=True)
class SarabPalette:
    """Monochrome gray and white palette shared by SARAB tools."""

    bright_white: str = "bold bright_white"
    white: str = "white"
    silver: str = "grey82"
    ash: str = "grey66"
    slate: str = "grey50"
    charcoal: str = "grey35"
    dim: str = "dim grey50"
    border: str = "grey42"
    eye_accent: str = "bold bright_white"


PALETTE = SarabPalette()

SARAB_RICH_THEME = Theme(
    {
        "sarab.title": PALETTE.bright_white,
        "sarab.subtitle": PALETTE.silver,
        "sarab.focus": PALETTE.ash,
        "sarab.version": PALETTE.slate,
        "sarab.art.horn": PALETTE.bright_white,
        "sarab.art.head": PALETTE.silver,
        "sarab.art.detail": PALETTE.ash,
        "sarab.art.eye": PALETTE.eye_accent,
        "sarab.art.shadow": PALETTE.slate,
        "sarab.border": PALETTE.border,
        "sarab.muted": PALETTE.dim,
        "sarab.info": PALETTE.silver,
        "sarab.warn": PALETTE.bright_white,
        "sarab.error": "bold white on grey23",
    }
)
