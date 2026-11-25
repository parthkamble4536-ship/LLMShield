<#
.SYNOPSIS
    Runs LLMShield operational diagnostics and health checks.
#>

[CmdletBinding()]
param([switch]$Json = $false)

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Resolve-Path "$ScriptDir\..\.."
Set-Location $RepoRoot

$VenvPython = "$RepoRoot\.venv\Scripts\python.exe"
$env:PYTHONPATH = $RepoRoot

if ($Json) {
    & $VenvPython scripts/diagnose.py --json
} else {
    & $VenvPython scripts/diagnose.py
}
