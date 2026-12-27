#!/usr/bin/env bash
# Run the Gatekeeper unit/GUI test suite headlessly.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_DIR"

PYTHON_BIN="/usr/bin/python3"
if ! "$PYTHON_BIN" -P -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' 2>/dev/null; then
  echo "Python 3.11 or newer at ${PYTHON_BIN} is required (python3 -P support)." >&2
  exit 1
fi

export PYTHONPATH="${REPO_DIR}${PYTHONPATH:+:${PYTHONPATH}}"
export QT_QPA_PLATFORM=offscreen
export PYTHONDONTWRITEBYTECODE=1

exec "$PYTHON_BIN" -P -m unittest discover -s tests "$@"
