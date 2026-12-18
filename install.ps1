# Install the CehPoint SOC triage console on Windows (PowerShell).
#   .\install.ps1                 interactive admin, no sample data
#   .\install.ps1 -WithSample     also load the 20,000-event sample bundle
#   .\install.ps1 -Start          install (if needed) and start the console in the foreground
param(
    [switch]$WithSample,
    [switch]$Start,
    [string]$AdminUser = "admin"
)

$ErrorActionPreference = "Stop"
Set-Location -Path $PSScriptRoot

$python = Get-Command python -ErrorAction SilentlyContinue
if (-not $python) {
    Write-Error "Python 3.12+ is required and was not found on PATH."
}
& python -c "import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)"
if ($LASTEXITCODE -ne 0) {
    Write-Error "Python 3.12 or newer is required."
}

if (-not (Test-Path ".venv")) {
    Write-Host "Creating virtual environment in .venv"
    & python -m venv .venv
}

$venvPython = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
& $venvPython -m pip install --quiet --upgrade pip
& $venvPython -m pip install --quiet -r requirements.txt

if ($env:SOC_ADMIN_PASSWORD) {
    & $venvPython -m app.cli init --admin $AdminUser --password $env:SOC_ADMIN_PASSWORD
} else {
    & $venvPython -m app.cli init --admin $AdminUser
}

if ($WithSample) {
    & $venvPython -m app.cli load-sample --triage --mode fallback
}

$hostLine = & $venvPython -c "from app.config import load_config; s=load_config(); print(f'{s.config.app.host}:{s.config.app.port}')"
Write-Host ""
Write-Host "Installed. Start the console with:"
Write-Host "  .\.venv\Scripts\python.exe -m app.cli serve"
Write-Host "Then open http://$hostLine"

if ($Start) {
    Write-Host ""
    Write-Host "Starting the console (Ctrl+C to stop)..."
    & $venvPython -m app.cli serve
    exit $LASTEXITCODE
}
