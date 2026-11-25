#!/usr/bin/env bash
# ==============================================================================
# Starts LLMShield ASGI backend and frontend dashboard on Linux / Kali
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}"

HOST="${HOST:-127.0.0.1}"
PORT="${PORT:-8000}"
PID_FILE="${REPO_ROOT}/data/llmshield.pid"

if [ ! -f ".venv/bin/python" ]; then
    echo "ERROR: Virtual environment not found. Please run ./scripts/linux/install.sh first." >&2
    exit 1
fi

export PYTHONPATH="${REPO_ROOT}"
VENV_PY="${REPO_ROOT}/.venv/bin/python"

mkdir -p data

if [ "${1:-}" = "--daemon" ]; then
    if [ -f "${PID_FILE}" ] && kill -0 "$(cat "${PID_FILE}")" 2>/dev/null; then
        echo "LLMShield is already running with PID $(cat "${PID_FILE}")."
        exit 0
    fi
    echo "Starting LLMShield in background mode on http://${HOST}:${PORT}..."
    nohup "${VENV_PY}" -m uvicorn backend.app.main:app --host "${HOST}" --port "${PORT}" > data/logs/server.log 2>&1 &
    echo $! > "${PID_FILE}"
    echo "LLMShield started in background with PID $(cat "${PID_FILE}")."
    echo "Logs: data/logs/server.log"
else
    echo "Starting LLMShield on http://${HOST}:${PORT}..."
    echo "Dashboard URL: http://${HOST}:${PORT}/dashboard"
    echo "Press Ctrl+C to terminate."
    exec "${VENV_PY}" -m uvicorn backend.app.main:app --host "${HOST}" --port "${PORT}"
fi
