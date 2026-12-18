"""Load the bundled sample bundle into the configured database."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.cli import main as cli_main  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--triage", action="store_true", help="Triage the new cases with the fallback")
    args = parser.parse_args()
    argv = ["load-sample"]
    if args.triage:
        argv += ["--triage", "--mode", "fallback"]
    return cli_main(argv)


if __name__ == "__main__":
    sys.exit(main())
