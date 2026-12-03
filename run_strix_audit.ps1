<#
.SYNOPSIS
    End-to-end launcher for Exercise 2 (Strix AI Security Assessment).
    Automatically serves "Drone Sim - Lights On" locally (by default), checks Docker & API key,
    runs Strix with safe budget/turn caps, and cleans up the local web server on exit.
#>
param(
    [string]$Target = "",
    [string]$SiteDir = (Join-Path ([Environment]::GetFolderPath("MyDocuments")) "Drone Sim website"),
    [int]$Port = 8080,
    [ValidateSet("quick", "standard", "deep")]
    [string]$Mode = "quick",
    [double]$MaxBudgetUsd = 2.00,
    [int]$MaxTurns = 60
)

$ErrorActionPreference = "Stop"

# 1. Ensure ~/.local/bin (where strix.exe lives) is on PATH
$LocalBin = Join-Path $env:USERPROFILE ".local\bin"
if (Test-Path $LocalBin) {
    $env:PATH = "$LocalBin;$env:PATH"
}

Write-Host "=======================================================" -ForegroundColor Cyan
Write-Host "  Exercise 2: Strix Security Assessment Launcher" -ForegroundColor Cyan
Write-Host "=======================================================" -ForegroundColor Cyan

$strixCmd = Get-Command strix -ErrorAction SilentlyContinue
if (-not $strixCmd) {
    Write-Error "strix CLI not found. Run: uv tool install strix-agent"
}
Write-Host "[OK] Found $(strix --version)" -ForegroundColor Green

# 2. Check Docker Desktop
Write-Host "`nChecking Docker Desktop..." -ForegroundColor Cyan
$dockerVer = docker info --format "{{.ServerVersion}}" 2>$null
if ($LASTEXITCODE -ne 0 -or -not $dockerVer) {
    Write-Host "`n[STOP] Docker Desktop is not running yet!" -ForegroundColor Yellow
    Write-Host "  1. Press the Windows key, open 'Docker Desktop'."
    Write-Host "  2. Wait ~15-25 seconds until the bottom-left says 'Engine running'."
    Write-Host "  3. Run this launcher again."
    Read-Host "`nPress Enter to close"
    exit 1
}
Write-Host "[OK] Docker Engine $dockerVer is running." -ForegroundColor Green

# 3. Check or Prompt for LLM Provider & API Key
$cfgPath = Join-Path $env:USERPROFILE ".strix\cli-config.json"
if (-not $env:STRIX_LLM -and -not (Test-Path $cfgPath)) {
    Write-Host "`nChoose an AI model provider (press Enter for default Gemini 2.5 Flash):" -ForegroundColor Cyan
    Write-Host "  Examples: gemini/gemini-2.5-flash  |  openai/gpt-4o  |  openrouter/anthropic/claude-sonnet-4"
    $chosenModel = Read-Host "Model [default: gemini/gemini-2.5-flash]"
    if ([string]::IsNullOrWhiteSpace($chosenModel)) {
        $chosenModel = "gemini/gemini-2.5-flash"
    }
    $env:STRIX_LLM = $chosenModel.Trim()
}

if (-not $env:LLM_API_KEY -and -not (Test-Path $cfgPath)) {
    Write-Host "`nPaste your API key for $($env:STRIX_LLM)" -ForegroundColor Cyan
    Write-Host "  (Free Gemini key available at: https://aistudio.google.com/apikey)"
    $inputKey = Read-Host "API Key"
    if ([string]::IsNullOrWhiteSpace($inputKey)) {
        Write-Host "[STOP] An API key is required to run Strix." -ForegroundColor Yellow
        Read-Host "Press Enter to close"
        exit 1
    }
    $env:LLM_API_KEY = $inputKey.Trim()
}

# 4. Start Local Web Server for "Lights On" if no custom Target was passed
$serverProc = $null
try {
    if ([string]::IsNullOrWhiteSpace($Target)) {
        if (Test-Path $SiteDir) {
            Write-Host "`nStarting local server for 'Lights On' ($SiteDir) on port $Port..." -ForegroundColor Cyan
            $serverProc = Start-Process -FilePath "python" `
                -ArgumentList @("-m", "http.server", "$Port", "--bind", "0.0.0.0", "--directory", $SiteDir) `
                -PassThru -WindowStyle Hidden

            Start-Sleep -Seconds 2
            $Target = "http://host.docker.internal:$Port"
            Write-Host "[OK] 'Lights On' is live locally at http://localhost:$Port (Docker URL: $Target)" -ForegroundColor Green
        }
        else {
            $fallbackDir = Join-Path $PSScriptRoot "hibp_web_app"
            Write-Host "`n[Note] 'Drone Sim website' not found at '$SiteDir'." -ForegroundColor Yellow
            Write-Host "Falling back to bundled local web app folder: $fallbackDir" -ForegroundColor Cyan
            $Target = $fallbackDir
        }
    }

    $argsList = @(
        "--target", $Target,
        "--scan-mode", $Mode,
        "--max-budget", "$MaxBudgetUsd",
        "--max-turns", "$MaxTurns"
    )

    Write-Host "`nLaunching Strix (first run will download the ~2-3 GB sandbox image)..." -ForegroundColor Green
    Write-Host "Command: strix $($argsList -join ' ')`n" -ForegroundColor DarkGray
    & strix @argsList
}
finally {
    if ($null -ne $serverProc -and -not $serverProc.HasExited) {
        Write-Host "`nStopping temporary local 'Lights On' web server..." -ForegroundColor Cyan
        Stop-Process -Id $serverProc.Id -Force -ErrorAction SilentlyContinue
    }
}

Write-Host "`nDone! Run 'view_strix_results.bat' anytime to open your report dashboard in a browser." -ForegroundColor Green
