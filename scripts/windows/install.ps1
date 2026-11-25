<#
.SYNOPSIS
    LLMShield Automated Windows Installer & Setup Script.
.DESCRIPTION
    Checks Python 3.11+ prerequisite, initializes virtual environment,
    installs runtime dependencies, and executes first-run provisioning.
#>

[CmdletBinding()]
param(
    [switch]$ForceEnv = $false,
    [switch]$Dev = $false
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Resolve-Path "$ScriptDir\..\.."
Set-Location $RepoRoot

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "   LLMShield Enterprise AI Security Platform Installer      " -ForegroundColor Cyan
Write-Host "   Target: Windows 10 / 11 / Server (x64)                   " -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan

# 1. Check Python
Write-Host "[1/5] Checking Python prerequisite..." -ForegroundColor Yellow
$PythonCmd = Get-Command python -ErrorAction SilentlyContinue
if (-not $PythonCmd) {
    Write-Error "Python not found in PATH. Please install Python 3.11+ from https://python.org"
}

$PyVerOutput = & python -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')"
$PyVerParts = $PyVerOutput.Split('.')
if ([int]$PyVerParts[0] -lt 3 -or ([int]$PyVerParts[0] -eq 3 -and [int]$PyVerParts[1] -lt 11)) {
    Write-Error "Unsupported Python version: $PyVerOutput. LLMShield requires Python 3.11 or newer."
}
Write-Host "      Detected Python $PyVerOutput (Supported)" -ForegroundColor Green

# 2. Virtual Environment
Write-Host "[2/5] Initializing virtual environment (.venv)..." -ForegroundColor Yellow
$VenvPython = "$RepoRoot\.venv\Scripts\python.exe"
if (-not (Test-Path $VenvPython)) {
    & python -m venv "$RepoRoot\.venv"
    Write-Host "      Created new virtual environment in .venv" -ForegroundColor Green
} else {
    Write-Host "      Existing virtual environment found in .venv" -ForegroundColor Green
}

# 3. Upgrade pip and install dependencies
Write-Host "[3/5] Installing package dependencies..." -ForegroundColor Yellow
& $VenvPython -m pip install --upgrade pip --quiet
if ($Dev) {
    Write-Host "      Installing development and test dependencies (requirements-dev.txt)..."
    & $VenvPython -m pip install -r requirements-dev.txt --quiet
} else {
    Write-Host "      Installing production runtime dependencies (requirements.txt)..."
    & $VenvPython -m pip install -r requirements.txt --quiet
}
Write-Host "      Dependencies installed successfully." -ForegroundColor Green

# 4. Execute Setup Runner
Write-Host "[4/5] Executing platform setup and migration runner..." -ForegroundColor Yellow
$env:PYTHONPATH = $RepoRoot
$SetupArgs = @("scripts/setup.py")
if ($ForceEnv) { $SetupArgs += "--force-env" }
& $VenvPython @SetupArgs

# 5. Run Verification Diagnostics
Write-Host "[5/5] Running operational health diagnostics..." -ForegroundColor Yellow
& $VenvPython scripts/diagnose.py

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "   Installation complete!                                   " -ForegroundColor Green
Write-Host "   Start server:   .\scripts\windows\start.ps1              " -ForegroundColor White
Write-Host "   Run doctor:     .\scripts\windows\diagnose.ps1           " -ForegroundColor White
Write-Host "   Create backup:  .\scripts\windows\backup.ps1             " -ForegroundColor White
Write-Host "============================================================" -ForegroundColor Cyan
