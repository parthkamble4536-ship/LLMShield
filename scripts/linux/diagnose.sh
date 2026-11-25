#!/usr/bin/env bash
# ==============================================================================
# Runs LLMShield operational health diagnostics on Linux / Kali
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}"

export PYTHONPATH="${REPO_ROOT}"
VENV_PY="${REPO_ROOT}/.venv/bin/python"

if [ ! -f "${VENV_PY}" ]; then
    echo "ERROR: Virtual environment not found. Run ./scripts/linux/install.sh first." >&2
    exit 1
fi

"${VENV_PY}" scripts/diagnose.py "$@"
