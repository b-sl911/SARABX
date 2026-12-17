"""SARAB reusable branding package."""

from __future__ import annotations

from sarabx.branding.banner import (
    DEFAULT_IDENTITY,
    BrandIdentity,
    build_banner,
    create_console,
    render_banner,
)
from sarabx.branding.theme import PALETTE, SARAB_RICH_THEME, SarabPalette
from sarabx.branding.viper import VIPER_ASCII, VIPER_LINES, build_viper_text

__all__ = [
    "BrandIdentity",
    "DEFAULT_IDENTITY",
    "PALETTE",
    "SARAB_RICH_THEME",
    "SarabPalette",
    "VIPER_ASCII",
    "VIPER_LINES",
    "build_banner",
    "build_viper_text",
    "create_console",
    "render_banner",
]
