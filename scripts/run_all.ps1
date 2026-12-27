# One-shot Windows launcher: start DBs, create .venv, install deps, build schema, train model, seed data, run API+dashboard.
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

& (Join-Path $Root "scripts\services.ps1") start

$Py = Join-Path $Root ".venv\Scripts\python.exe"
if (-not (Test-Path $Py)) {
    if (Get-Command py -ErrorAction SilentlyContinue) {
        & py -3.12 -m venv .venv
    } else {
        & python -m venv .venv
    }
    & $Py -m pip install -r requirements.txt
}

& (Join-Path $Root "scripts\setup_db.ps1")
& $Py -m app.cli train | Out-Null
if (-not (Test-Path (Join-Path $Root "models\flow_detector.joblib"))) {
    & $Py -m app.cli train-flow | Out-Null
}
& $Py -m app.cli seed
& $Py -m app.cli evaluate
Write-Host "Dashboard: http://127.0.0.1:8765"
& $Py -m app.cli serve
