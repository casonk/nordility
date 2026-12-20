#!/usr/bin/env python3
"""Regenerate src/nordility/leaflet_assets.py from a vendored Leaflet directory.

    scripts/vendor_leaflet.py [DIR]    DIR defaults to locility's copy next door

The web service serves these as root-owned code, the same way it serves the portfolio theme,
so the control page never loads a script from a CDN or a user-writable directory.
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
NAMES = {"LEAFLET_CSS": "leaflet.css", "LEAFLET_JS": "leaflet.js", "LEAFLET_LICENSE": "LICENSE"}


def main() -> int:
    default = REPO.parent / "locility" / "src" / "locility" / "static" / "vendor" / "leaflet"
    source = Path(sys.argv[1]) if len(sys.argv) > 1 else default
    lines = [
        '"""Leaflet (BSD-2-Clause), vendored for the network map (do not edit).',
        "",
        "Regenerate with scripts/vendor_leaflet.py. LEAFLET_LICENSE carries the upstream notice.",
        '"""',
        "",
        "# ruff: noqa",
        "# fmt: off",
        "",
    ]
    for const, name in NAMES.items():
        lines.append(f"{const} = {(source / name).read_text(encoding='utf-8')!r}")
        lines.append("")
    (REPO / "src" / "nordility" / "leaflet_assets.py").write_text(
        "\n".join(lines), encoding="utf-8"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
