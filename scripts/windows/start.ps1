<#
.SYNOPSIS
    Starts the LLMShield FastAPI backend & Dashboard server.
#>

[CmdletBinding()]
param(
    [string]$HostAddress = "127.0.0.1",
    [int]$Port = 8000,
    [switch]$Reload = $false
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Resolve-Path "$ScriptDir\..\.."
Set-Location $RepoRoot

$VenvPython = "$RepoRoot\.venv\Scripts\python.exe"
if (-not (Test-Path $VenvPython)) {
    Write-Error "Virtual environment not found. Please run .\scripts\windows\install.ps1 first."
}

# Check if port is in use
$PortInUse = Get-NetTCPConnection -LocalPort $Port -ErrorAction SilentlyContinue
if ($PortInUse) {
    Write-Warning "Port $Port appears to be in use by PID $($PortInUse[0].OwningProcess)."
    Write-Warning "To stop it, run .\scripts\windows\stop.ps1 -Port $Port"
    exit 1
}

$env:PYTHONPATH = $RepoRoot
Write-Host "Starting LLMShield on http://${HostAddress}:${Port}..." -ForegroundColor Cyan
Write-Host "Dashboard URL: http://${HostAddress}:${Port}/dashboard" -ForegroundColor Green
Write-Host "Press Ctrl+C to terminate the server." -ForegroundColor Yellow

$UvicornArgs = @("-m", "uvicorn", "backend.app.main:app", "--host", $HostAddress, "--port", "$Port")
if ($Reload) { $UvicornArgs += "--reload" }

& $VenvPython @UvicornArgs
