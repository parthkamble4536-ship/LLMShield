#!/usr/bin/env bash
# ==============================================================================
# LLMShield Automated Linux / Kali Linux Installer & Setup Script
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}"

echo -e "\033[1;36m============================================================\033[0m"
echo -e "\033[1;36m   LLMShield Enterprise AI Security Platform Installer      \033[0m"
echo -e "\033[1;36m   Target: Kali Linux / Debian / Ubuntu / Enterprise Linux  \033[0m"
echo -e "\033[1;36m============================================================\033[0m"

# 1. Check Python prerequisite
echo -e "\033[1;33m[1/5] Checking Python prerequisite (>= 3.11)...\033[0m"
if ! command -v python3 &>/dev/null; then
    echo -e "\033[1;31mERROR: python3 not found in PATH. Install via: sudo apt install python3 python3-venv python3-pip\033[0m" >&2
    exit 1
fi

PY_VER="$(python3 -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')")"
PY_MAJOR="$(echo "${PY_VER}" | cut -d. -f1)"
PY_MINOR="$(echo "${PY_VER}" | cut -d. -f2)"

if [ "${PY_MAJOR}" -lt 3 ] || { [ "${PY_MAJOR}" -eq 3 ] && [ "${PY_MINOR}" -lt 11 ]; }; then
    echo -e "\033[1;31mERROR: Unsupported Python version ${PY_VER}. LLMShield requires Python 3.11 or newer.\033[0m" >&2
    exit 1
fi
echo -e "      \033[1;32mDetected Python ${PY_VER} (Supported)\033[0m"

# 2. Virtual Environment
echo -e "\033[1;33m[2/5] Initializing Python virtual environment (.venv)...\033[0m"
if [ ! -d ".venv" ]; then
    python3 -m venv .venv
    echo -e "      \033[1;32mCreated new virtual environment in .venv\033[0m"
else
    echo -e "      \033[1;32mExisting virtual environment found in .venv\033[0m"
fi

VENV_PY="${REPO_ROOT}/.venv/bin/python"

# 3. Upgrade pip and install dependencies
echo -e "\033[1;33m[3/5] Installing dependencies...\033[0m"
"${VENV_PY}" -m pip install --upgrade pip --quiet
"${VENV_PY}" -m pip install -r requirements.txt --quiet
echo -e "      \033[1;32mRuntime dependencies installed.\033[0m"

# 4. Execute Setup Runner
echo -e "\033[1;33m[4/5] Executing platform setup and migration runner...\033[0m"
export PYTHONPATH="${REPO_ROOT}"
"${VENV_PY}" scripts/setup.py

# 5. Restrict permissions on sensitive directories
echo -e "\033[1;33m[5/5] Enforcing restrictive filesystem permissions...\033[0m"
mkdir -p data/keys data/backups data/logs
chmod 700 data/keys
[ -f .env ] && chmod 600 .env

echo -e "\033[1;36m============================================================\033[0m"
echo -e "\033[1;32m   Installation complete!\033[0m"
echo -e "   Start server:   ./scripts/linux/start.sh"
echo -e "   Run doctor:     ./scripts/linux/diagnose.sh"
echo -e "   Create backup:  ./scripts/linux/backup.sh"
echo -e "\033[1;36m============================================================\033[0m"
