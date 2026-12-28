#!/usr/bin/env bash
# ==============================================================================
# Safely restores LLMShield database from a verified backup on Linux / Kali
# Enforces pre-verification, interactive confirmation, and automatic safety snapshots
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

CONFIRM=false
NO_SNAPSHOT=false
BACKUP_FILE=""

while [ $# -gt 0 ]; do
    case "$1" in
        --yes|-y)
            CONFIRM=true
            shift
            ;;
        --no-snapshot)
            NO_SNAPSHOT=true
            shift
            ;;
        --help|-h)
            echo "Usage: ./scripts/linux/restore.sh <backup_file> [--yes|-y] [--no-snapshot]"
            echo "  backup_file    Path to backup .db file"
            echo "  --yes, -y      Skip interactive confirmation prompt"
            echo "  --no-snapshot  Skip automatic pre-restore safety snapshot"
            exit 0
            ;;
        *)
            if [ -z "${BACKUP_FILE}" ]; then
                BACKUP_FILE="$1"
                shift
            else
                echo "Unexpected argument: $1" >&2
                exit 1
            fi
            ;;
    esac
done

if [ -z "${BACKUP_FILE}" ]; then
    echo -e "\033[1;31mERROR: No backup file specified.\033[0m" >&2
    echo "Usage: ./scripts/linux/restore.sh <backup_file> [--yes|-y] [--no-snapshot]" >&2
    echo "Available backups:" >&2
    "${VENV_PY}" scripts/db_admin.py list 2>/dev/null || true
    exit 1
fi

if [ ! -f "${BACKUP_FILE}" ]; then
    echo -e "\033[1;31mERROR: Backup file not found: ${BACKUP_FILE}\033[0m" >&2
    exit 1
fi

echo -e "\033[1;36m============================================================\033[0m"
echo -e "\033[1;36m   LLMShield Safe Database Recovery Tool                    \033[0m"
echo -e "\033[1;36m============================================================\033[0m"

# Step 1: Pre-verify structural integrity of target backup file
echo -e "\033[1;33m[1/3] Verifying integrity of backup file...\033[0m"
if ! "${VENV_PY}" scripts/db_admin.py verify "${BACKUP_FILE}"; then
    echo -e "\033[1;31mERROR: Backup verification failed. Aborting restore to protect active database.\033[0m" >&2
    exit 1
fi

# Step 2: Interactive Confirmation Guard
if [ "${CONFIRM}" != true ]; then
    echo ""
    echo -e "\033[1;31mWARNING: Restoring will overwrite the current active database.\033[0m"
    if [ "${NO_SNAPSHOT}" = false ]; then
        echo -e "\033[1;32mA pre-restore safety snapshot will be created automatically before restore.\033[0m"
    fi
    echo ""
    read -r -p "Are you sure you want to restore from ${BACKUP_FILE}? [y/N] " RESPONSE
    case "${RESPONSE}" in
        [yY][eE][sS]|[yY])
            echo "Proceeding with restoration..."
            ;;
        *)
            echo "Restoration cancelled by user."
            exit 0
            ;;
    esac
fi

# Step 3: Execute Restoration
echo -e "\033[1;33m[2/3] Performing database restoration...\033[0m"
RESTORE_ARGS=("restore" "${BACKUP_FILE}")
if [ "${NO_SNAPSHOT}" = true ]; then
    RESTORE_ARGS+=("--no-snapshot")
fi

"${VENV_PY}" scripts/db_admin.py "${RESTORE_ARGS[@]}"

# Step 4: Enforce POSIX Permissions on Restored Database
echo -e "\033[1;33m[3/3] Setting restrictive database file permissions...\033[0m"
chmod 600 data/llmshield.db 2>/dev/null || true
[ -f data/llmshield.db-wal ] && chmod 600 data/llmshield.db-wal 2>/dev/null || true
[ -f data/llmshield.db-shm ] && chmod 600 data/llmshield.db-shm 2>/dev/null || true

echo -e "\033[1;32m[SUCCESS] Database restored and secured successfully.\033[0m"
