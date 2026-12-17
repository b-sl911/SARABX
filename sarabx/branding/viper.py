"""Arabian Horned Viper (Um Jnib — Cerastes gasperettii) ASCII artwork.

Pure 7-bit ASCII terminal illustration with exact bilateral symmetry,
curved supraorbital horns, triangular viper head, and sharp slit eyes.
Reusable across all tools in the SARAB security research suite.
"""

from __future__ import annotations

from rich.text import Text

# Each line is 42 characters wide and bilaterally symmetrical.
VIPER_LINES: tuple[str, ...] = (
    r"         /)                    (\         ",
    r"        / /                    \ \        ",
    r"       | |   _.------------._   | |       ",
    r"        \ \.'  ..::::::::..  './ /        ",
    r"         \ \  .:'        ':.  / /         ",
    r"       ___\/_ :  .--..--.  : _\/___       ",
    r"    .-'   \  \: /        \ :/  /   '-.    ",
    r"  .'   .-' \  \|/  .--.  \|/  / '-.   '.  ",
    r" /   .'  ___\  \  /    \  /  /___  '.   \ ",
    r"|   /   / <> \  \/      \/  / <> \   \   |",
    r"|  |    \____/   \      /   \____/    |  |",
    r" \  \     '.      \    /      .'     /  / ",
    r"  \  '-.    '-.    \  /    .-'    .-'  /  ",
    r"   '.   '-.    '-.  ||  .-'    .-'   .'   ",
    r"     '.    '-.    '.||.'    .-'    .'     ",
    r"       '-.    '-.   ||   .-'    .-'       ",
    r"          '-.    '--''--'    .-'          ",
    r"             '-.   \  /   .-'             ",
    r"                '--.##.--'                ",
    r"                    /\                    ",
    r"                   v  v                   ",
)

VIPER_ASCII: str = "\n".join(VIPER_LINES)

# Per-line monochrome shading profile for Rich rendering.
_LINE_STYLES: tuple[str, ...] = (
    "sarab.art.horn",    # 00: horn tips
    "sarab.art.horn",    # 01: curved horns
    "sarab.art.horn",    # 02: horns + crown ridge
    "sarab.art.head",    # 03: upper forehead scales
    "sarab.art.detail",  # 04: brow arch
    "sarab.art.head",    # 05: horn base & temporal flare
    "sarab.art.head",    # 06: upper triangular head
    "sarab.art.detail",  # 07: brow ridge
    "sarab.art.head",    # 08: eye sockets top
    "sarab.art.eye",     # 09: sharp eyes (highlighted)
    "sarab.art.head",    # 10: lower eye rim & jaw width
    "sarab.art.detail",  # 11: cheek taper
    "sarab.art.detail",  # 12: mid snout taper
    "sarab.art.shadow",  # 13: lower snout
    "sarab.art.shadow",  # 14: nasal ridge
    "sarab.art.shadow",  # 15: lower taper
    "sarab.art.detail",  # 16: snout jaw line
    "sarab.art.shadow",  # 17: snout tip
    "sarab.art.head",    # 18: mouth apex
    "sarab.art.detail",  # 19: forked tongue stem
    "sarab.art.horn",    # 20: forked tongue tips
)


def build_viper_text() -> Text:
    """Build a Rich Text renderable of the Arabian Horned Viper in monochrome."""
    art = Text()
    for idx, line in enumerate(VIPER_LINES):
        style = _LINE_STYLES[idx] if idx < len(_LINE_STYLES) else "sarab.art.head"
        if idx == 9:
            # Emphasize the sharp <> eyes in bright white while keeping head silver.
            art.append(line[:8], style="sarab.art.head")
            art.append(line[8:14], style="sarab.art.eye")
            art.append(line[14:28], style="sarab.art.detail")
            art.append(line[28:34], style="sarab.art.eye")
            art.append(line[34:], style="sarab.art.head")
        else:
            art.append(line, style=style)
        if idx < len(VIPER_LINES) - 1:
            art.append("\n")
    return art
