"""CehPoint SOC triage console."""

from pathlib import Path

__version__ = "1.0.0"

STATIC_DIR = Path(__file__).resolve().parent / "static"


def asset_v() -> str:
    """Cache-busting token for static assets, refreshed whenever one is edited."""
    try:
        newest = max(int(p.stat().st_mtime) for p in STATIC_DIR.iterdir() if p.suffix in {".css", ".js"})
    except (ValueError, OSError):
        return "0"
    return str(newest)
