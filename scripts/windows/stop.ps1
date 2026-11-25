<#
.SYNOPSIS
    Stops the active LLMShield server on the specified port.
#>

[CmdletBinding()]
param(
    [int]$Port = 8000
)

$Connections = Get-NetTCPConnection -LocalPort $Port -ErrorAction SilentlyContinue
if (-not $Connections) {
    Write-Host "No process found listening on port $Port." -ForegroundColor Green
    exit 0
}

$Pids = $Connections | Select-Object -ExpandProperty OwningProcess -Unique
foreach ($p in $Pids) {
    Write-Host "Terminating LLMShield process with PID $p..." -ForegroundColor Yellow
    Stop-Process -Id $p -Force -ErrorAction SilentlyContinue
}

Write-Host "LLMShield server stopped on port $Port." -ForegroundColor Green
