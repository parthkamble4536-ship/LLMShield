#!/usr/bin/env bash
# ==============================================================================
# Runs LLMShield operational health diagnostics on Linux / Kali
# Evaluates host environment, permissions, storage, and platform subcomponents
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

echo -e "\033[1;36m======================================================================\033[0m"
echo -e "\033[1;36m   LLMShield Linux Host Environment Diagnostics                       \033[0m"
echo -e "\033[1;36m======================================================================\033[0m"

# 1. Host Operating System & Kernel
OS_DESC="Linux"
if [ -f "/etc/os-release" ]; then
    # shellcheck disable=SC1091
    OS_DESC="$(grep PRETTY_NAME /etc/os-release | cut -d= -f2 | tr -d '\"')"
fi
echo -e "  [HOST] Operating System: ${OS_DESC}"
echo -e "  [HOST] Kernel Release:   $(uname -srm 2>/dev/null || echo 'Unknown')"
echo -e "  [HOST] Architecture:     $(uname -m 2>/dev/null || echo 'Unknown')"

# 2. Disk Space on Repository Partition
if command -v df &>/dev/null; then
    DISK_AVAIL="$(df -h "${REPO_ROOT}" | awk 'NR==2 {print $4}')"
    DISK_PCT="$(df -h "${REPO_ROOT}" | awk 'NR==2 {print $5}')"
    echo -e "  [DISK] Available Space:  ${DISK_AVAIL} (${DISK_PCT} utilized)"
fi

# 3. File Permissions Audit
echo -e "  [SECR] Sensitive Permissions:"
if [ -d "data/keys" ]; then
    KEYS_PERM="$(stat -c "%a" data/keys 2>/dev/null || stat -f "%Lp" data/keys 2>/dev/null || echo 'unknown')"
    echo -e "         data/keys:        ${KEYS_PERM} (expected: 700)"
fi
if [ -f ".env" ]; then
    ENV_PERM="$(stat -c "%a" .env 2>/dev/null || stat -f "%Lp" .env 2>/dev/null || echo 'unknown')"
    echo -e "         .env:             ${ENV_PERM} (expected: 600)"
fi

# 4. Process Status & Port Availability
PID_FILE="${REPO_ROOT}/data/llmshield.pid"
if [ -f "${PID_FILE}" ]; then
    RUNNING_PID="$(cat "${PID_FILE}" 2>/dev/null || true)"
    if [ -n "${RUNNING_PID}" ] && kill -0 "${RUNNING_PID}" 2>/dev/null; then
        echo -e "  [PROC] Active Daemon:    RUNNING (PID: ${RUNNING_PID})"
    else
        echo -e "  [PROC] Active Daemon:    STOPPED (Stale PID file detected)"
    fi
else
    echo -e "  [PROC] Active Daemon:    STOPPED (No daemon PID file)"
fi

echo ""
# 5. Execute Core Application Diagnostics
exec "${VENV_PY}" scripts/diagnose.py "$@"
