# Start / stop project-local PostgreSQL (port 5433) and optional MongoDB (port 27018) on Windows.
# Usage: .\scripts\services.ps1 start|stop|status
param(
    [ValidateSet("start", "stop", "status")]
    [string]$Action = "start"
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot

function Import-Secrets {
    $secretsDir = if ($env:DBMSEL_SECRETS_DIR) { $env:DBMSEL_SECRETS_DIR } else { Join-Path $env:USERPROFILE ".dbmsel" }
    $secretsFile = Join-Path $secretsDir "secrets.env"
    if (-not (Test-Path $secretsFile)) {
        New-Item -ItemType Directory -Path $secretsDir -Force | Out-Null
        $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        function New-Hex([int]$bytes) {
            $buf = New-Object byte[] $bytes
            $rng.GetBytes($buf)
            ($buf | ForEach-Object { $_.ToString("x2") }) -join ""
        }
        @(
            "PG_SUPER_PASSWORD=$(New-Hex 16)"
            "PG_APP_PASSWORD=$(New-Hex 16)"
            "PG_RO_PASSWORD=$(New-Hex 16)"
            "MONGO_ROOT_PASSWORD=$(New-Hex 16)"
            "MONGO_APP_PASSWORD=$(New-Hex 16)"
            "APP_SECRET=$(New-Hex 32)"
        ) | Set-Content -Path $secretsFile -Encoding UTF8
        Write-Host "Created secrets in $secretsFile"
    }
    Get-Content $secretsFile | ForEach-Object {
        if ($_ -match '^\s*([^#][^=]+)=(.*)$') {
            [Environment]::SetEnvironmentVariable($matches[1].Trim(), $matches[2].Trim(), "Process")
        }
    }
}

function Find-PgBin {
    if ($env:PGBIN -and (Test-Path (Join-Path $env:PGBIN "pg_ctl.exe"))) {
        return $env:PGBIN
    }
    $cmd = Get-Command pg_ctl.exe -ErrorAction SilentlyContinue
    if ($cmd) { return Split-Path -Parent $cmd.Source }
    $candidates = Get-ChildItem "C:\Program Files\PostgreSQL\*\bin\pg_ctl.exe" -ErrorAction SilentlyContinue | Sort-Object FullName -Descending
    if ($candidates) { return Split-Path -Parent $candidates[0].FullName }
    throw "PostgreSQL not found. Install PostgreSQL 16 (e.g. 'winget install PostgreSQL.PostgreSQL.16') or set `$env:PGBIN to its bin folder."
}

function Test-TcpPort([int]$Port) {
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $client.Connect("127.0.0.1", $Port)
        $client.Close()
        return $true
    } catch {
        return $false
    }
}

Import-Secrets
$PgBin = Find-PgBin
$PgData = Join-Path $Root ".pgdata"
$MongoData = Join-Path $Root ".mongodata"
$PgPort = if ($env:PGPORT) { $env:PGPORT } else { "5433" }
$MongoPort = if ($env:MONGOPORT) { [int]$env:MONGOPORT } else { 27018 }
$Super = $env:USERNAME
$Py = Join-Path $Root ".venv\Scripts\python.exe"

switch ($Action) {
    "start" {
        if (-not (Test-Path $PgData)) {
            $pwFile = [System.IO.Path]::GetTempFileName()
            [System.IO.File]::WriteAllText($pwFile, "$($env:PG_SUPER_PASSWORD)`n")
            try {
                & (Join-Path $PgBin "initdb.exe") -D $PgData -U $Super -A scram-sha-256 --pwfile="$pwFile" -E UTF8 | Out-Null
            } finally {
                Remove-Item $pwFile -Force -ErrorAction SilentlyContinue
            }
        }
        if (-not (Test-TcpPort ([int]$PgPort))) {
            Write-Host "Starting PostgreSQL on 127.0.0.1:$PgPort..."
            $pgLog = Join-Path $Root ".pg.log"
            $pgCtl = Join-Path $PgBin "pg_ctl.exe"
            Start-Process -FilePath $pgCtl -ArgumentList @("-D", $PgData, "-o", "`"-p $PgPort -h 127.0.0.1`"", "-l", $pgLog, "-w", "start") -WindowStyle Hidden
            for ($i = 0; $i -lt 30; $i++) {
                if (Test-TcpPort ([int]$PgPort)) { break }
                Start-Sleep -Seconds 1
            }
            if (-not (Test-TcpPort ([int]$PgPort))) {
                throw "PostgreSQL failed to start on 127.0.0.1:$PgPort. Check $pgLog"
            }
        }
        Write-Host "PostgreSQL up on 127.0.0.1:$PgPort (password auth)"

        $mongod = Get-Command mongod.exe -ErrorAction SilentlyContinue
        if (-not $mongod) {
            $mongoCandidate = Get-ChildItem "C:\Program Files\MongoDB\Server\*\bin\mongod.exe" -ErrorAction SilentlyContinue | Sort-Object FullName -Descending | Select-Object -First 1
            if ($mongoCandidate) { $mongod = $mongoCandidate.FullName }
        } else {
            $mongod = $mongod.Source
        }

        if ($mongod) {
            New-Item -ItemType Directory -Path $MongoData -Force | Out-Null
            if (-not (Test-TcpPort $MongoPort)) {
                $mongoLog = Join-Path $Root ".mongo.log"
                Start-Process -FilePath $mongod -ArgumentList "--auth", "--dbpath", $MongoData, "--port", "$MongoPort", "--bind_ip", "127.0.0.1", "--logpath", $mongoLog -WindowStyle Hidden
                for ($i = 0; $i -lt 15; $i++) {
                    if (Test-TcpPort $MongoPort) { break }
                    Start-Sleep -Seconds 1
                }
            }
            & $Py -I (Join-Path $Root "scripts\mongo_admin.py") init
            Write-Host "MongoDB up on 127.0.0.1:$MongoPort (auth enabled)"
        } else {
            Write-Host "mongod not found - raw logs will fall back to PostgreSQL JSONB"
        }
    }
    "stop" {
        if (Test-Path $PgData) {
            & (Join-Path $PgBin "pg_ctl.exe") -D $PgData stop -m fast | Out-Null
        }
        if (Test-TcpPort $MongoPort) {
            & $Py -I (Join-Path $Root "scripts\mongo_admin.py") shutdown
        }
    }
    "status" {
        if (Test-Path $PgData) {
            & (Join-Path $PgBin "pg_ctl.exe") -D $PgData status
        } else {
            Write-Host "PostgreSQL data directory (.pgdata) not initialized"
        }
        if (Test-TcpPort $MongoPort) { Write-Host "MongoDB up" } else { Write-Host "MongoDB down" }
    }
}
