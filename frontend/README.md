# LLMShield Frontend Dashboard

Professional standalone cybersecurity dashboard for LLMShield.

## Deployment Architecture

The frontend is implemented as a high-performance, dark-first cybersecurity Single Page Application (SPA).
It is pre-packaged and directly mounted by the FastAPI backend at `/dashboard` via `backend/app/static`.

### Advantages:
- **Zero Runtime Node Dependencies:** Runs seamlessly on air-gapped environments, Kali Linux, Windows, and lightweight Docker containers.
- **Instant Deployment:** Starts immediately with `uvicorn backend.app.main:app`.
- **Integrated RBAC & Forensic Validation:** Connects directly to FastAPI `/api/v1` endpoints with cryptographic Ed25519 signature checks, Gemini AI advisory consent modals, and 5-format reporting exports.
