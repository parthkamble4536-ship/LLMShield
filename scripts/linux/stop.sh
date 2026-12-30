#!/usr/bin/env bash
# ==============================================================================
# Stops running LLMShield background process on Linux / Kali
# Safely terminates tracked PID with graceful SIGTERM and timeout escalation
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}"

PID_FILE="${REPO_ROOT}/data/llmshield.pid"
PORT="${PORT:-8000}"

# Function to check whether PID is alive and not a zombie (Z/X)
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

# Function to check whether PID belongs to LLMShield / uvicorn / python
is_llmshield_process() {
    local pid="$1"
    if [ -d "/proc/${pid}" ] && [ -r "/proc/${pid}/cmdline" ]; then
        local cmdline
        cmdline="$(tr '\0' ' ' < "/proc/${pid}/cmdline" 2>/dev/null || true)"
        if [[ "${cmdline}" =~ "backend.app.main:app" ]] || [[ "${cmdline}" =~ "uvicorn" ]] || [[ "${cmdline}" =~ "llmshield" ]]; then
            return 0
        fi
    fi
    # Fallback using ps
    if command -v ps &>/dev/null; then
        local ps_out
        ps_out="$(ps -p "${pid}" -o args= 2>/dev/null || true)"
        if [[ "${ps_out}" =~ "backend.app.main" ]] || [[ "${ps_out}" =~ "uvicorn" ]] || [[ "${ps_out}" =~ "llmshield" ]]; then
            return 0
        fi
    fi
    return 1
}

if [ -f "${PID_FILE}" ]; then
    PID="$(cat "${PID_FILE}" 2>/dev/null || true)"
    if is_pid_active "${PID}"; then
        if is_llmshield_process "${PID}" || [ ! -d "/proc/${PID}" ]; then
            echo -e "\033[1;36m[*] Stopping LLMShield server (PID: ${PID})...\033[0m"
            kill -TERM "${PID}" 2>/dev/null || true

            # Graceful termination loop (up to 10 seconds, checking non-zombie state)
            WAITED=0
            TIMEOUT=20
            while is_pid_active "${PID}" && [ "${WAITED}" -lt "${TIMEOUT}" ]; do
                sleep 0.5
                WAITED=$((WAITED + 1))
            done

            if is_pid_active "${PID}"; then
                echo -e "\033[1;33m[!] Process did not terminate gracefully within 10s; escalating to SIGKILL...\033[0m"
                kill -KILL "${PID}" 2>/dev/null || true
                sleep 1
            fi

            rm -f "${PID_FILE}"
            echo -e "\033[1;32m[+] LLMShield server stopped successfully.\033[0m"
            exit 0
        else
            echo -e "\033[1;33m[!] Warning: PID ${PID} in ${PID_FILE} does not appear to be LLMShield. Skipping kill.\033[0m" >&2
            rm -f "${PID_FILE}"
        fi
    else
        echo -e "\033[1;33m[!] Stale PID file found (${PID_FILE}). Removing.\033[0m"
        rm -f "${PID_FILE}"
    fi
fi

echo -e "\033[1;32m[+] No active LLMShield daemon process found.\033[0m"
exit 0
