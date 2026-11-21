# Deployment Strategy — LLMShield
**Enterprise AI Security Testing & Red Teaming Platform**

---

## 1. Deployment Models

LLMShield supports two primary operational deployment models:

### 1.1 Model A: Local Security Researcher / Developer Station (Default)
- **Use Case:** Individual red teamers, penetration testers, and offline evaluations.
- **Topology:** Single machine running locally; zero external database or message broker required.
- **Database:** Local SQLite file (`data/llmshield.db`) using WAL (Write-Ahead Logging) mode.
- **Setup Requirements:** Python 3.13, virtual environment, zero Docker/container requirements.
- **Execution:**
  ```powershell
  # Windows
  .\scripts\setup_env.ps1
  python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
  ```
  ```bash
  # Linux / Kali
  ./scripts/setup_env.sh
  python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
  ```

### 1.2 Model B: Enterprise Team / Centralized Security Hub
- **Use Case:** AppSec teams running continuous security assessments integrated with CI/CD pipelines.
- **Topology:** Multi-container deployment managed via `docker-compose`.
- **Database:** PostgreSQL 16+ with connection pooling.
- **Security:** Nginx reverse proxy providing TLS termination, strict HTTP security headers (HSTS, CSP, X-Frame-Options), and network isolation.

---

## 2. Docker & Containerization Architecture

A multi-stage `Dockerfile` ensures minimal image size and clean dependencies:
```dockerfile
# Stage 1: Build & Dependencies
FROM python:3.13-slim as builder
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends build-essential
COPY requirements.txt .
RUN pip install --no-cache-dir --user -r requirements.txt

# Stage 2: Minimal Runtime
FROM python:3.13-slim as runner
WORKDIR /app
RUN addgroup --system llmshield && adduser --system --group llmshield
COPY --from=builder /root/.local /home/llmshield/.local
COPY --chown=llmshield:llmshield . .
USER llmshield
ENV PATH=/home/llmshield/.local/bin:$PATH
EXPOSE 8000
CMD ["uvicorn", "backend.app.main:app", "--host", "0.0.0.0", "--port", "8000"]
```

---

## 3. Network & Security Isolation Rules

1. **Inbound Access:** REST API & Web UI accessible over HTTPS on port 8443 (production) or HTTP 8000 (localhost dev).
2. **Outbound Access:**
   - Egress strictly limited to configured target endpoints and `generativelanguage.googleapis.com` (if Gemini enabled).
   - SSRF firewall module blocks outbound connections to RFC 1918 (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16), RFC 3927 (169.254.0.0/16), and loopback (127.0.0.0/8) unless explicitly authorized in developer loopback mode.
3. **Storage & Persistence:**
   - Reports directory (`data/reports/`) mounted on persistent storage.
   - Database directory (`data/db/`) protected with host filesystem permissions (`0700`).

---

## 4. Backup & Disaster Recovery

- **SQLite Database:** Automated transactional snapshot script using `sqlite3 .backup` command without service downtime.
- **Forensic Verification:** Daily automated verification job runs `scripts/verify_integrity.py` to confirm database trace chain continuity.
