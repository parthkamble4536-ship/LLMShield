#!/usr/bin/env bash
# ==============================================================================
# Stops running LLMShield background process on Linux / Kali
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}"

PID_FILE="${REPO_ROOT}/data/llmshield.pid"

if [ -f "${PID_FILE}" ]; then
    PID="$(cat "${PID_FILE}")"
    if kill -0 "${PID}" 2>/dev/null; then
        echo "Stopping LLMShield server (PID ${PID})..."
        kill -TERM "${PID}"
        rm -f "${PID_FILE}"
        echo "Server stopped."
        exit 0
    else
        echo "Stale PID file found. Removing."
        rm -f "${PID_FILE}"
    fi
fi

# Fallback: check port 8000
PORT="${PORT:-8000}"
if command -v fuser &>/dev/null; then
    fuser -k "${PORT}/tcp" 2>/dev/null || true
fi

echo "LLMShield server stopped."
