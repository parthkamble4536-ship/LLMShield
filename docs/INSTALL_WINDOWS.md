# Installing LLMShield on Windows (Native Deployment)

This guide documents the native installation, first-run setup, and lifecycle operations for **LLMShield** on Microsoft Windows 10, Windows 11, or Windows Server (x64).

---

## 1. Prerequisites

1. **Operating System:** Windows 10 (Build 19041+), Windows 11, or Windows Server 2022 (x64).
2. **Python:** Python **3.11** or **3.13** (64-bit).
   - Ensure `Add python.exe to PATH` is checked during installation.
   - Verify via PowerShell:
     ```powershell
     python --version
     ```
3. **PowerShell:** PowerShell 5.1 or PowerShell 7 (Core).
   - Execution policy must allow local scripts:
     ```powershell
     Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser
     ```

---

## 2. Automated Quickstart Installation

1. Open PowerShell and navigate to the project directory:
   ```powershell
   cd D:\Projects\LLMShield
   ```
2. Execute the automated installer:
   ```powershell
   .\scripts\windows\install.ps1
   ```
3. The installer automatically:
   - Validates the Python version ($\ge 3.11$).
   - Creates an isolated virtual environment in `.venv\`.
   - Upgrades `pip` and installs all locked dependencies from `requirements.txt`.
   - Generates `.env` from template with a cryptographically secure 32-byte `SECRET_KEY`.
   - Initializes SQLite in Write-Ahead Logging (WAL) mode.
   - Executes Alembic database migrations (`alembic upgrade head`).
   - Generates the Ed25519 platform signing key.
   - Seeds system RBAC roles and permissions.
   - Executes operational diagnostics to confirm healthy state.

---

## 3. Server Lifecycle Operations

### Starting the Server
```powershell
.\scripts\windows\start.ps1
```
- By default, listens on `http://127.0.0.1:8000`.
- Access the web dashboard at: `http://127.0.0.1:8000/dashboard`
- Interactive API documentation: `http://127.0.0.1:8000/docs`

To bind to a custom host or port:
```powershell
.\scripts\windows\start.ps1 -HostAddress 0.0.0.0 -Port 8080
```

### Stopping the Server
```powershell
.\scripts\windows\stop.ps1
```

### Running System Diagnostics
```powershell
.\scripts\windows\diagnose.ps1
```

### Backing Up the Database
```powershell
.\scripts\windows\backup.ps1 -Description "Pre-campaign backup"
```

---

## 4. Manual Installation (Alternative)

If you prefer installing without PowerShell scripts:
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
$env:PYTHONPATH="."
python scripts\setup.py
python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
```
