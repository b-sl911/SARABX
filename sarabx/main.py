"""Executable entry point for the ``sarabx`` CLI."""

from __future__ import annotations

import sys

from sarabx.branding import create_console
from sarabx.cli.app import app
from sarabx.core.exceptions import SarabxError


def run() -> None:
    """Run the SARABX CLI with structured top-level exception handling."""
    try:
        app()
    except SarabxError as exc:
        console = create_console(stderr=True)
        console.print(f"[sarab.error] ERROR [/] {exc}")
        sys.exit(exc.exit_code)
    except KeyboardInterrupt:
        console = create_console(stderr=True)
        console.print("[sarab.warn]Operation interrupted by user (emergency stop).[/]")
        sys.exit(130)


if __name__ == "__main__":
    run()
