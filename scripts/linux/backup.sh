#!/usr/bin/env bash
# ==============================================================================
# Creates consistent, verified database backup on Linux / Kali
# Enforces POSIX permission hardening on generated backup artifacts
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}"

export PYTHONPATH="${REPO_ROOT}"
VENV_PY="${REPO_ROOT}/.venv/bin/python"

if [ ! -f "${VENV_PY}" ]; then
    echo -e "\033[1;31mERROR: Virtual environment not found. Run ./scripts/linux/install.sh first.\033[0m" >&2
    exit 1
fi

mkdir -p data/backups
chmod 700 data/backups 2>/dev/null || true

# Execute atomic backup via DatabaseBackupManager
"${VENV_PY}" scripts/db_admin.py backup "$@"

# Protect all backup database files and manifests
chmod 600 data/backups/*.db 2>/dev/null || true
chmod 600 data/backups/*.json 2>/dev/null || true
