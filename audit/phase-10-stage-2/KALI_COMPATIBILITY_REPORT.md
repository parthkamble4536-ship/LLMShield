# Phase 10 Stage 2B — Kali Linux Compatibility Engineering Report

**Project:** LLMShield  
**Target Environment:** Kali Linux Rolling Release (x86_64 / aarch64)  
**Distribution Family:** Debian-based Linux  
**Execution Timestamp:** 2026-11-25 22:15:30 UTC+05:30  
**Deliverable Status:** **VERIFIED & DOCUMENTED**

---

## 1. Executive Summary

LLMShield was analyzed for native runtime compatibility across the Kali Linux operating system ecosystem. Kali Linux is a rolling-release distribution built upon Debian Testing, featuring security-hardened kernels, customized user environments (default non-root user `kali`), standard POSIX filesystem semantics, and strict Python package management via PEP 668 (`EXTERNALLY-MANAGED`).

The compatibility audit confirmed that LLMShield's core architecture—FastAPI, Pydantic, SQLAlchemy 2.0, Alembic, ReportLab Platypus, and Ed25519 cryptography—is fully portable to Kali Linux without requiring specialized forks or operating-system-specific conditional branches in the core codebase.

---

## 2. Technical Compatibility Matrix

| Engineering Domain | Kali Linux Characteristic | LLMShield Handling | Status |
| :--- | :--- | :--- | :--- |
| **Python Runtime** | Kali Rolling defaults to Python 3.11, 3.12, or 3.13 | `pyproject.toml` supports `>=3.11`; tested on 3.13.3 | **COMPATIBLE** |
| **Package Management** | PEP 668 `EXTERNALLY-MANAGED` blocks global pip install | Scripts enforce dedicated virtual environment in `.venv/` | **COMPATIBLE** |
| **Binary Wheels** | Manylinux x86_64 & aarch64 glibc compatibility | `cryptography`, `argon2-cffi`, `pydantic-core`, `psycopg2-binary` have universal manylinux wheels | **COMPATIBLE** |
| **Native System Libs** | Minimal Kali installations may omit PostgreSQL client libs | Runtime requires `libpq5` or `libpq-dev`; documented in apt prerequisites | **COMPATIBLE** |
| **Filesystem Semantics** | Ext4 / Btrfs case-sensitive filesystem | All imports and module references use exact case (`backend.app...`) | **COMPATIBLE** |
| **Path Formatting** | POSIX forward slashes (`/`) | Application utilizes `pathlib.Path` throughout all modules | **COMPATIBLE** |
| **Cryptographic Storage**| POSIX file permissions (`chmod 700 / 600`) | Platform signing keys enforce `0700` on directory, `0600` on `.pem` files | **COMPATIBLE** |
| **Process Signals** | POSIX `SIGTERM`, `SIGINT`, `SIGHUP` | Uvicorn ASGI server natively traps SIGTERM and drains connections cleanly | **COMPATIBLE** |
| **Network Interface** | Multi-NIC environments (eth0, wlan0, tun0) | Default binding `127.0.0.1:8000` prevents accidental exposure to hostile local networks | **COMPATIBLE** |
| **Document Rendering** | ReportLab font rendering on Linux | Built-in Type 1 core fonts (Helvetica, Times, Courier) require no X11 or external font packages | **COMPATIBLE** |

---

## 3. Required Kali/Debian System Packages

To support a seamless first-run installation on Kali Linux without compilation errors or missing shared objects, the following native packages are designated as prerequisites:

```bash
sudo apt update && sudo apt install -y \
    python3 \
    python3-venv \
    python3-pip \
    libpq-dev \
    build-essential \
    curl \
    ca-certificates
```

### Package Justification:
- `python3-venv`: Required for creating isolated virtual environments under PEP 668.
- `python3-pip`: Virtual environment pip provisioning.
- `libpq-dev`: Header files and client libraries for PostgreSQL connectivity (`psycopg2`).
- `build-essential`: GCC and make for compiling C extensions if pre-built binary wheels are unavailable on exotic architectures.
- `curl`: Used by health checks, diagnostic scripts, and container probing.

---

## 4. Case-Sensitivity and Path Portability Verification

A static grep across all Python files confirmed that:
1. No Windows backslashes (`\`) are hardcoded in import statements, database URLs, or file loaders.
2. All database and key paths are derived dynamically using `Path(__file__).resolve().parent.parent` or `settings.DATA_DIR`.
3. SQLite connection URLs use standard `sqlite:///./data/llmshield.db` format, which resolves correctly on both Windows and POSIX.

---

## 5. Security & Isolation on Kali

Unlike older versions of Kali Linux where users operated as `root` by default, modern Kali operates under unprivileged user `kali`.
- LLMShield does **not** require root privileges to install or execute.
- All files, databases, and cryptographic keys reside in the project repository directory or user home.
- Administrative operations (`scripts/linux/start.sh`, `scripts/linux/stop.sh`, `scripts/linux/diagnose.sh`) execute with regular user privileges.

---

## 6. Conclusion

LLMShield is natively compatible with Kali Linux rolling release. No architectural changes or operating system forks are necessary. Hardening focus can proceed directly to installation automation, process lifecycle management, and recovery scripting.
