# Syntax=docker/dockerfile:1
# LLMShield - Enterprise Production Dockerfile
# Multi-stage, non-root user, hardened container build

# --- Stage 1: Build & Dependency Resolution ---
FROM python:3.13-slim AS builder

WORKDIR /build

RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    libpq-dev \
    libc6-dev \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Create virtual environment
RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY requirements.txt requirements.lock ./
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt

# --- Stage 2: Hardened Runtime Image ---
FROM python:3.13-slim AS runtime

# Install minimal runtime shared libraries (libpq for PostgreSQL, curl for health checks)
RUN apt-get update && apt-get install -y --no-install-recommends \
    libpq5 \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Create dedicated non-root application user and group
RUN groupadd -g 10001 llmshield && \
    useradd -u 10001 -g llmshield -d /app -s /usr/sbin/nologin -c "LLMShield App User" llmshield

WORKDIR /app

# Copy virtual environment from builder
COPY --from=builder /opt/venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"
ENV PYTHONUNBUFFERED=1
ENV PYTHONDONTWRITEBYTECODE=1

# Copy application source code and configuration
COPY --chown=llmshield:llmshield backend ./backend
COPY --chown=llmshield:llmshield alembic.ini ./
COPY --chown=llmshield:llmshield docker ./docker

# Create required persistent data and key directories with strict ownership
RUN mkdir -p /app/data/evidence /app/data/keys /tmp /run && \
    chown -R llmshield:llmshield /app/data /tmp /run && \
    chmod +x /app/docker/entrypoint.sh

USER 10001:10001

EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -f http://localhost:8000/health || exit 1

ENTRYPOINT ["/app/docker/entrypoint.sh"]
CMD ["uvicorn", "backend.app.main:app", "--host", "0.0.0.0", "--port", "8000"]
