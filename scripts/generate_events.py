"""Regenerate the bundled sample bundle (20,000 events, seed 7)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.config import load_config  # noqa: E402
from app.generator import generate_sample  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="data/sample")
    parser.add_argument("--seed", type=int, default=7)
    parser.add_argument("--events", type=int, default=20000)
    parser.add_argument("--days", type=int, default=3)
    args = parser.parse_args()

    settings = load_config()
    manifest = generate_sample(
        args.out, seed=args.seed, total_events=args.events, days=args.days, tz=settings.tz
    )
    print(json.dumps({k: manifest[k] for k in ("total_events", "clients", "files") if k in manifest}, indent=2)[:1200])
    return 0


if __name__ == "__main__":
    sys.exit(main())
