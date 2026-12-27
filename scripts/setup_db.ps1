# (Re)create the dbmsel database and apply all SQL files in order on Windows.
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot

$secretsDir = if ($env:DBMSEL_SECRETS_DIR) { $env:DBMSEL_SECRETS_DIR } else { Join-Path $env:USERPROFILE ".dbmsel" }
$secretsFile = Join-Path $secretsDir "secrets.env"
if (-not (Test-Path $secretsFile)) {
    throw "Secrets file not found at $secretsFile. Run .\scripts\services.ps1 start first."
}
Get-Content $secretsFile | ForEach-Object {
    if ($_ -match '^\s*([^#][^=]+)=(.*)$') {
        [Environment]::SetEnvironmentVariable($matches[1].Trim(), $matches[2].Trim(), "Process")
    }
}

$PgBin = $env:PGBIN
if (-not $PgBin -or -not (Test-Path (Join-Path $PgBin "psql.exe"))) {
    $cmd = Get-Command psql.exe -ErrorAction SilentlyContinue
    if ($cmd) {
        $PgBin = Split-Path -Parent $cmd.Source
    } else {
        $cand = Get-ChildItem "C:\Program Files\PostgreSQL\*\bin\psql.exe" -ErrorAction SilentlyContinue | Sort-Object FullName -Descending | Select-Object -First 1
        if ($cand) { $PgBin = Split-Path -Parent $cand.FullName }
    }
}
if (-not $PgBin) { throw "psql.exe not found. Set `$env:PGBIN or add PostgreSQL bin to PATH." }

$Psql = Join-Path $PgBin "psql.exe"
$env:PGHOST = "127.0.0.1"
$env:PGPORT = if ($env:PGPORT) { $env:PGPORT } else { "5433" }
$env:PGUSER = $env:USERNAME
$env:PGPASSWORD = $env:PG_SUPER_PASSWORD

$recreateSql = @"
SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname='dbmsel' AND pid<>pg_backend_pid();
DROP DATABASE IF EXISTS dbmsel;
CREATE DATABASE dbmsel;
"@
$recreateSql | & $Psql -d postgres -q -v ON_ERROR_STOP=1
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Get-ChildItem (Join-Path $Root "db\0*.sql") | Sort-Object Name | ForEach-Object {
    Write-Host "applying $($_.Name)"
    & $Psql -d dbmsel -q -v ON_ERROR_STOP=1 -v "app_pw=$($env:PG_APP_PASSWORD)" -v "ro_pw=$($env:PG_RO_PASSWORD)" -f $_.FullName
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
Write-Host "database ready"
