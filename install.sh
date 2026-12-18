#!/usr/bin/env bash
# Install the CehPoint SOC triage console on Linux or macOS.
#   ./install.sh                  interactive admin, no sample data
#   ./install.sh --with-sample    also load the 20,000-event sample bundle
#   ./install.sh --start          install (if needed) and start the console in the foreground
set -euo pipefail

cd "$(dirname "$0")"

WITH_SAMPLE=0
START=0
for arg in "$@"; do
  case "$arg" in
    --with-sample) WITH_SAMPLE=1 ;;
    --start) START=1 ;;
    -h|--help)
      sed -n '2,7p' "$0"
      exit 0
      ;;
    *) echo "Unknown option: $arg" >&2; exit 2 ;;
  esac
done

PYTHON=${PYTHON:-python3}
if ! command -v "$PYTHON" >/dev/null 2>&1; then
  echo "Python 3.12+ is required. Set PYTHON=/path/to/python3.12 and retry." >&2
  exit 1
fi

"$PYTHON" - <<'PY'
import sys
if sys.version_info < (3, 12):
    raise SystemExit("Python 3.12 or newer is required; found %s" % sys.version.split()[0])
PY

if [ ! -d .venv ]; then
  echo "Creating virtual environment in .venv"
  "$PYTHON" -m venv .venv
fi

# shellcheck disable=SC1091
. .venv/bin/activate
python -m pip install --quiet --upgrade pip
python -m pip install --quiet -r requirements.txt

ADMIN_USER=${SOC_ADMIN_USER:-admin}
if [ -n "${SOC_ADMIN_PASSWORD:-}" ]; then
  python -m app.cli init --admin "$ADMIN_USER" --password "$SOC_ADMIN_PASSWORD"
else
  python -m app.cli init --admin "$ADMIN_USER"
fi

if [ "$WITH_SAMPLE" -eq 1 ]; then
  python -m app.cli load-sample --triage --mode fallback
fi

HOST=$(python -c "from app.config import load_config; print(load_config().config.app.host)")
PORT=$(python -c "from app.config import load_config; print(load_config().config.app.port)")
cat <<EOF

Installed. Start the console with:
  . .venv/bin/activate
  python -m app.cli serve

Then open http://${HOST}:${PORT}
EOF

if [ "$START" -eq 1 ]; then
  echo ""
  echo "Starting the console (Ctrl+C to stop)..."
  exec python -m app.cli serve
fi
