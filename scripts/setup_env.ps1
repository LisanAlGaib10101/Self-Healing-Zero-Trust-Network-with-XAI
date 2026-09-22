# =============================================================================
# Self-Healing Zero-Trust Network — Environment Setup (Windows PowerShell)
# =============================================================================

$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ProjectRoot = Split-Path -Parent $ScriptDir

Write-Host "==================================================" -ForegroundColor Cyan
Write-Host "  Self-Healing Zero-Trust Network — Setup" -ForegroundColor Cyan
Write-Host "==================================================" -ForegroundColor Cyan
Write-Host "Project root: $ProjectRoot"
Write-Host ""

# Create virtual environment
$VenvPath = Join-Path $ProjectRoot "venv"
if (-not (Test-Path $VenvPath)) {
    Write-Host "[1/3] Creating virtual environment..." -ForegroundColor Yellow
    python -m venv $VenvPath
} else {
    Write-Host "[1/3] Virtual environment already exists." -ForegroundColor Green
}

# Activate and install
Write-Host "[2/3] Installing dependencies..." -ForegroundColor Yellow
$ActivateScript = Join-Path $VenvPath "Scripts\Activate.ps1"
& $ActivateScript
pip install --upgrade pip -q
pip install -r (Join-Path $ProjectRoot "requirements.txt") -q

# Run tests
Write-Host "[3/3] Running tests..." -ForegroundColor Yellow
Push-Location $ProjectRoot
pytest tests/ -v
Pop-Location

Write-Host ""
Write-Host "==================================================" -ForegroundColor Green
Write-Host "  Setup complete!" -ForegroundColor Green
Write-Host "  Activate with: .\venv\Scripts\Activate.ps1" -ForegroundColor Green
Write-Host "==================================================" -ForegroundColor Green
