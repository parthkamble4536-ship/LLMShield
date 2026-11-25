<#
.SYNOPSIS
    Creates a verified, consistent online backup of the LLMShield database.
#>

[CmdletBinding()]
param(
    [string]$Description = "Automated backup from PowerShell script",
    [switch]$Json = $false
)

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Resolve-Path "$ScriptDir\..\.."
Set-Location $RepoRoot

$VenvPython = "$RepoRoot\.venv\Scripts\python.exe"
$env:PYTHONPATH = $RepoRoot

$ArgsList = @("scripts/db_admin.py", "backup", "--desc", $Description)
if ($Json) { $ArgsList += "--json" }

& $VenvPython @ArgsList
