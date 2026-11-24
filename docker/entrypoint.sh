#!/bin/sh
set -e

echo "[LLMShield] Starting container initialization..."

# 1. Wait for database readiness if DATABASE_URL is configured for PostgreSQL
if echo "$DATABASE_URL" | grep -q "postgresql"; then
    echo "[LLMShield] Waiting for PostgreSQL database to become ready..."
    max_retries=30
    count=0
    until python -c "
import sys, os
from sqlalchemy import create_engine
try:
    engine = create_engine(os.environ['DATABASE_URL'])
    with engine.connect() as conn:
        sys.exit(0)
except Exception as e:
    sys.exit(1)
" > /dev/null 2>&1; do
        count=$((count + 1))
        if [ "$count" -ge "$max_retries" ]; then
            echo "[LLMShield] ERROR: Database unavailable after $max_retries attempts. Exiting."
            exit 1
        fi
        echo "[LLMShield] Database not ready yet (attempt $count/$max_retries). Waiting 1s..."
        sleep 1
    done
    echo "[LLMShield] Database connection verified successfully."

    # 2. Run Alembic migrations
    echo "[LLMShield] Applying database migrations (alembic upgrade head)..."
    alembic upgrade head
    echo "[LLMShield] Database migrations completed."
fi

echo "[LLMShield] Initialization complete. Executing command: $@"
exec "$@"
