<#
.SYNOPSIS
    One-time setup script for a fresh laptop after `git clone`.
    Creates `.venv`, installs Exercise 1 dependencies, and installs `strix-agent` CLI.
#>
$ErrorActionPreference = "Stop"

Write-Host "=======================================================" -ForegroundColor Cyan
Write-Host "  Pwned Laptop Setup (Exercise 1 + Exercise 2)" -ForegroundColor Cyan
Write-Host "=======================================================" -ForegroundColor Cyan

# 1. Verify Python 3.12+
$pyCmd = Get-Command python -ErrorAction SilentlyContinue
if (-not $pyCmd) {
    Write-Host "[STOP] Python is not installed or not on PATH!" -ForegroundColor Yellow
    Write-Host "Install Python 3.12+ from https://www.python.org/downloads/ (check 'Add python.exe to PATH'), then re-run."
    exit 1
}
Write-Host "[OK] Found $(python --version)" -ForegroundColor Green

# 2. Install `uv` if not already present (speeds up setup and installs strix-agent cleanly)
$LocalBin = Join-Path $env:USERPROFILE ".local\bin"
if (Test-Path $LocalBin) {
    $env:PATH = "$LocalBin;$env:PATH"
}
if (-not (Get-Command uv -ErrorAction SilentlyContinue)) {
    Write-Host "`nInstalling 'uv' package manager..." -ForegroundColor Cyan
    powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"
    $env:PATH = "$LocalBin;$env:PATH"
}

# 3. Create `.venv` and install Exercise 1 + Web App dependencies
Write-Host "`nSetting up Python virtual environment (.venv)..." -ForegroundColor Cyan
if (Get-Command uv -ErrorAction SilentlyContinue) {
    uv venv .venv
    uv pip install --python .venv\Scripts\python.exe customtkinter requests flask pytest
}
else {
    python -m venv .venv
    .\.venv\Scripts\python.exe -m pip install --upgrade pip
    .\.venv\Scripts\python.exe -m pip install customtkinter requests flask pytest
}
Write-Host "[OK] Exercise 1 desktop app environment is ready!" -ForegroundColor Green

# 4. Install Strix CLI (`strix-agent`) for Exercise 2
Write-Host "`nInstalling Strix CLI (strix-agent)..." -ForegroundColor Cyan
if (Get-Command uv -ErrorAction SilentlyContinue) {
    uv tool install strix-agent
    uv tool update-shell
}
else {
    .\.venv\Scripts\python.exe -m pip install strix-agent
}
Write-Host "[OK] Strix CLI installed!" -ForegroundColor Green

# 5. Check optional external pieces (Docker Desktop + Lights On folder)
Write-Host "`n--- Final Readiness Check ---" -ForegroundColor Cyan
if (Get-Command docker -ErrorAction SilentlyContinue) {
    Write-Host "[OK] Docker CLI is installed. (Make sure Docker Desktop is open before running a live scan.)" -ForegroundColor Green
}
else {
    Write-Host "[NOTE] Docker Desktop is NOT installed on this laptop yet." -ForegroundColor Yellow
    Write-Host "       -> Exercise 1 (`run_hibp_app.bat`) and viewing saved reports (`view_strix_results.bat`) work WITHOUT Docker."
    Write-Host "       -> Install Docker Desktop (https://www.docker.com/products/docker-desktop/) ONLY if you want to run a fresh Strix scan on this laptop."
}

$lightsOnDir = Join-Path ([Environment]::GetFolderPath("MyDocuments")) "Drone Sim website"
if (Test-Path $lightsOnDir) {
    Write-Host "[OK] Found 'Drone Sim website' at: $lightsOnDir" -ForegroundColor Green
}
else {
    Write-Host "[NOTE] 'Drone Sim website' not found at $lightsOnDir." -ForegroundColor Yellow
    Write-Host "       -> Copy/clone it into Documents\Drone Sim website if you want to scan Lights On, otherwise Strix will fall back to .\hibp_web_app."
}

Write-Host "`nSetup complete! Test Exercise 1 now with: .\run_hibp_app.bat" -ForegroundColor Green
