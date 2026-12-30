#!/usr/bin/env bash
# ==============================================================================
# Starts LLMShield ASGI backend and frontend dashboard on Linux / Kali
# Supports interactive foreground mode and background daemon mode
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}"

HOST="${HOST:-127.0.0.1}"
PORT="${PORT:-8000}"
PID_FILE="${REPO_ROOT}/data/llmshield.pid"
VENV_PY="${REPO_ROOT}/.venv/bin/python"

if [ ! -f "${VENV_PY}" ]; then
    echo -e "\033[1;31mERROR: Virtual environment not found. Please run ./scripts/linux/install.sh first.\033[0m" >&2
    exit 1
fi

export PYTHONPATH="${REPO_ROOT}"

# Defensive directory creation and permission enforcement
mkdir -p data/logs data/keys data/backups
chmod 700 data data/logs data/keys data/backups 2>/dev/null || true

# Function to test whether a TCP port is in use
is_port_in_use() {
    local target_host="$1"
    local target_port="$2"
    "${VENV_PY}" -c "
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(1.0)
try:
    s.bind(('${target_host}', int('${target_port}')))
    s.close()
    sys.exit(1) # Port is free
except OSError:
    sys.exit(0) # Port is occupied
" 2>/dev/null
}

# Function to check whether a PID is running and not a zombie (Z)
is_pid_active() {
    local pid="$1"
    if [ -z "${pid}" ] || ! kill -0 "${pid}" 2>/dev/null; then
        return 1
    fi
    if [ -r "/proc/${pid}/stat" ]; then
        local stat_line state
        stat_line="$(cat "/proc/${pid}/stat" 2>/dev/null || true)"
        state="${stat_line##*) }"
        state="${state%% *}"
        if [ "${state}" = "Z" ] || [ "${state}" = "X" ]; then
            return 1
        fi
    fi
    return 0
}

# Check for existing PID
if [ -f "${PID_FILE}" ]; then
    EXISTING_PID="$(cat "${PID_FILE}" 2>/dev/null || true)"
    if is_pid_active "${EXISTING_PID}"; then
        echo -e "\033[1;33m[!] LLMShield is already running in background with PID ${EXISTING_PID}.\033[0m"
        echo -e "    Endpoint: http://${HOST}:${PORT}"
        echo -e "    To stop:  ./scripts/linux/stop.sh"
        exit 0
    else
        # Stale or zombie PID file
        rm -f "${PID_FILE}"
    fi
fi

# Detect port conflict
if is_port_in_use "${HOST}" "${PORT}"; then
    echo -e "\033[1;31mERROR: Port ${PORT} on ${HOST} is already in use by another process.\033[0m" >&2
    echo -e "Please stop the conflicting process or choose a different port: PORT=8080 ./scripts/linux/start.sh" >&2
    exit 1
fi

if [ "${1:-}" = "--daemon" ]; then
    echo -e "\033[1;36m[*] Starting LLMShield daemon on http://${HOST}:${PORT}...\033[0m"
    nohup "${VENV_PY}" -m uvicorn backend.app.main:app --host "${HOST}" --port "${PORT}" > data/logs/server.log 2>&1 &
    NEW_PID=$!
    echo "${NEW_PID}" > "${PID_FILE}"
    chmod 600 data/logs/server.log "${PID_FILE}" 2>/dev/null || true

    # Wait up to 15s for server process to survive startup and accept HTTP health probes
    READY=false
    for _ in $(seq 1 30); do
        if ! is_pid_active "${NEW_PID}"; then
            break
        fi
        if "${VENV_PY}" -c "
import sys, urllib.request
try:
    with urllib.request.urlopen('http://${HOST}:${PORT}/health', timeout=1.0) as r:
        sys.exit(0 if r.status == 200 else 1)
except Exception:
    sys.exit(1)
" 2>/dev/null; then
            READY=true
            break
        fi
        sleep 0.5
    done

    if [ "${READY}" = true ] && is_pid_active "${NEW_PID}"; then
        echo -e "\033[1;32m[+] LLMShield daemon started successfully (PID: ${NEW_PID})\033[0m"
        echo -e "    API Server:    http://${HOST}:${PORT}"
        echo -e "    Dashboard:     http://${HOST}:${PORT}/dashboard"
        echo -e "    API Docs:      http://${HOST}:${PORT}/docs"
        echo -e "    Log File:      data/logs/server.log"
        echo -e "    To stop:       ./scripts/linux/stop.sh"
        exit 0
    else
        echo -e "\033[1;31m[-] LLMShield process failed to become ready.\033[0m" >&2
        if is_pid_active "${NEW_PID}"; then
            kill -TERM "${NEW_PID}" 2>/dev/null || true
        fi
        rm -f "${PID_FILE}"
        if [ -f "data/logs/server.log" ]; then
            echo -e "\033[1;33mRecent log output:\033[0m" >&2
            tail -n 20 data/logs/server.log >&2
        fi
        exit 1
    fi
else
    echo -e "\033[1;36m============================================================\033[0m"
    echo -e "\033[1;36m   Starting LLMShield Platform (Interactive Foreground)   \033[0m"
    echo -e "   Target:        http://${HOST}:${PORT}"
    echo -e "   Dashboard:     http://${HOST}:${PORT}/dashboard"
    echo -e "   Documentation: http://${HOST}:${PORT}/docs"
    echo -e "   Press Ctrl+C to terminate server."
    echo -e "\033[1;36m============================================================\033[0m"
    exec "${VENV_PY}" -m uvicorn backend.app.main:app --host "${HOST}" --port "${PORT}"
fi
