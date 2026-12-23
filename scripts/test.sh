#!/usr/bin/env bash
# Run the Gatekeeper unit/GUI test suite headlessly.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_DIR"

export PYTHONPATH="${REPO_DIR}${PYTHONPATH:+:${PYTHONPATH}}"
export QT_QPA_PLATFORM=offscreen
export PYTHONDONTWRITEBYTECODE=1

exec python3 -m unittest discover -s tests "$@"
