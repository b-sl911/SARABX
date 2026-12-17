"""Reusable terminal banner renderer for SARAB security research tools."""

from __future__ import annotations

from dataclasses import dataclass

from rich.align import Align
from rich.console import Console, Group, RenderableType
from rich.panel import Panel
from rich.rule import Rule
from rich.text import Text

from sarabx import __brand__, __focus__, __subtitle__, __title__, __version__
from sarabx.branding.theme import SARAB_RICH_THEME
from sarabx.branding.viper import build_viper_text


@dataclass(frozen=True, slots=True)
class BrandIdentity:
    """Identity metadata rendered alongside the SARAB viper emblem."""

    tool_name: str = __title__
    brand_name: str = __brand__
    subtitle: str = __subtitle__
    focus: str = __focus__
    version: str = __version__


DEFAULT_IDENTITY = BrandIdentity()


def build_banner(identity: BrandIdentity = DEFAULT_IDENTITY) -> RenderableType:
    """Construct the monochrome Rich banner renderable for a SARAB tool."""
    viper = Align.center(build_viper_text())

    title_line = Text(identity.tool_name, style="sarab.title", justify="center")
    subtitle_line = Text(identity.subtitle, style="sarab.subtitle", justify="center")
    focus_line = Text(identity.focus, style="sarab.focus", justify="center")
    version_line = Text(
        f"v{identity.version}  |  {identity.brand_name} RESEARCH SUITE",
        style="sarab.version",
        justify="center",
    )

    body = Group(
        viper,
        Text(""),
        Rule(style="sarab.border", characters="-"),
        Align.center(title_line),
        Align.center(subtitle_line),
        Align.center(focus_line),
        Align.center(version_line),
    )

    return Panel(
        body,
        border_style="sarab.border",
        padding=(1, 3),
        expand=False,
    )


def create_console(*, stderr: bool = False, record: bool = False) -> Console:
    """Create a Rich Console configured with the SARAB monochrome theme."""
    return Console(theme=SARAB_RICH_THEME, stderr=stderr, record=record)


def render_banner(
    console: Console | None = None,
    identity: BrandIdentity = DEFAULT_IDENTITY,
) -> None:
    """Print the SARABX terminal banner to the given or default console."""
    target_console = console or create_console()
    target_console.print(build_banner(identity))
