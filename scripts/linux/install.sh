#!/usr/bin/env bash
# ==============================================================================
# LLMShield Automated Linux / Kali Linux Installer & Setup Script
# Hardened for Debian / Kali Rolling / Ubuntu (PEP 668 Compliant)
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}"

echo -e "\033[1;36m============================================================\033[0m"
echo -e "\033[1;36m   LLMShield Enterprise AI Security Platform Installer      \033[0m"
echo -e "\033[1;36m   Target: Kali Linux / Debian / Ubuntu / POSIX Linux       \033[0m"
echo -e "\033[1;36m============================================================\033[0m"

INSTALL_DEV=false
FORCE_ENV=false

for arg in "$@"; do
    case "${arg}" in
        --dev)
            INSTALL_DEV=true
            ;;
        --force-env)
            FORCE_ENV=true
            ;;
        --help|-h)
            echo "Usage: ./scripts/linux/install.sh [--dev] [--force-env]"
            echo "  --dev         Install development & testing dependencies"
            echo "  --force-env   Overwrite existing .env file with fresh defaults"
            exit 0
            ;;
        *)
            echo "Unknown option: ${arg}" >&2
            exit 1
            ;;
    esac
done

# 1. Prerequisite Detection: Python command and version
echo -e "\033[1;33m[1/6] Checking Python runtime prerequisite (>= 3.11)...\033[0m"
if ! command -v python3 &>/dev/null; then
    echo -e "\033[1;31mERROR: python3 not found in PATH.\033[0m" >&2
    echo -e "Install prerequisites on Kali / Debian via:" >&2
    echo -e "  sudo apt update && sudo apt install -y python3 python3-venv python3-pip libpq-dev build-essential" >&2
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

# 2. Check virtual environment module (PEP 668 on Debian / Kali)
echo -e "\033[1;33m[2/6] Verifying python3-venv module availability...\033[0m"
if ! python3 -c "import venv" &>/dev/null; then
    echo -e "\033[1;31mERROR: python3-venv module is missing.\033[0m" >&2
    echo -e "Debian/Kali requires python3-venv to satisfy PEP 668. Install via:" >&2
    echo -e "  sudo apt update && sudo apt install -y python3-venv" >&2
    exit 1
fi
echo -e "      \033[1;32mVirtual environment module verified.\033[0m"

# 3. Check Available Disk Space (Recommend at least 500 MB)
echo -e "\033[1;33m[3/6] Checking storage space...\033[0m"
if command -v df &>/dev/null; then
    AVAILABLE_KB="$(df -k "${REPO_ROOT}" | awk 'NR==2 {print $4}')"
    if [ -n "${AVAILABLE_KB}" ] && [ "${AVAILABLE_KB}" -lt 512000 ]; then
        echo -e "      \033[1;33mWARNING: Low disk space detected (< 500 MB free on partition).\033[0m"
    else
        echo -e "      \033[1;32mSufficient disk space available.\033[0m"
    fi
fi

# 4. Initialize Virtual Environment
echo -e "\033[1;33m[4/6] Initializing isolated virtual environment (.venv)...\033[0m"
if [ ! -d ".venv" ]; then
    python3 -m venv .venv
    echo -e "      \033[1;32mCreated fresh virtual environment at ${REPO_ROOT}/.venv\033[0m"
else
    echo -e "      \033[1;32mExisting virtual environment found in .venv\033[0m"
fi

VENV_PY="${REPO_ROOT}/.venv/bin/python"

# 5. Install Dependencies inside .venv
echo -e "\033[1;33m[5/6] Installing dependencies...\033[0m"
"${VENV_PY}" -m pip install --upgrade pip setuptools wheel --quiet

if [ -f "requirements.txt" ]; then
    "${VENV_PY}" -m pip install -r requirements.txt --quiet
fi

# Editable install of package itself (uses already-installed setuptools without build isolation)
"${VENV_PY}" -m pip install -e . --quiet --no-deps --no-build-isolation

if [ "${INSTALL_DEV}" = true ]; then
    echo -e "      \033[1;33mInstalling development & testing dependencies...\033[0m"
    if [ -f "requirements-dev.txt" ]; then
        "${VENV_PY}" -m pip install -r requirements-dev.txt --quiet
    else
        "${VENV_PY}" -m pip install pytest pytest-asyncio pytest-cov pytest-mock pyyaml ruff mypy --quiet
    fi
fi
echo -e "      \033[1;32mPython dependencies verified and installed.\033[0m"

# 6. Execute Platform Setup Runner
echo -e "\033[1;33m[6/6] Executing platform setup and migration runner...\033[0m"
export PYTHONPATH="${REPO_ROOT}"

SETUP_ARGS=()
if [ "${FORCE_ENV}" = true ]; then
    SETUP_ARGS+=("--force-env")
fi

"${VENV_PY}" scripts/setup.py "${SETUP_ARGS[@]}"

# Enforce Restrictive POSIX Permissions
mkdir -p data/keys data/backups data/logs
chmod 700 data data/keys data/backups data/logs 2>/dev/null || true
[ -f .env ] && chmod 600 .env 2>/dev/null || true
chmod 600 data/llmshield.db* 2>/dev/null || true
chmod 600 data/keys/*.key data/keys/*.pem 2>/dev/null || true

echo -e "\033[1;36m============================================================\033[0m"
echo -e "\033[1;32m   LLMShield Installation & Setup Complete!\033[0m"
echo -e "   Start server (foreground): ./scripts/linux/start.sh"
echo -e "   Start server (daemon):     ./scripts/linux/start.sh --daemon"
echo -e "   Stop server:               ./scripts/linux/stop.sh"
echo -e "   Run health diagnostics:    ./scripts/linux/diagnose.sh"
echo -e "   Create database backup:    ./scripts/linux/backup.sh"
echo -e "   Restore database backup:   ./scripts/linux/restore.sh <file>"
echo -e "\033[1;36m============================================================\033[0m"
