# Windows Setup & Launch Guide

This guide covers setting up and running the **Cybersecurity Incident Management & Investigation System** on Windows using PowerShell.

## 1. Prerequisites

1. **Python 3.12** (recommended):
   ```powershell
   winget install Python.Python.3.12
   ```
2. **PostgreSQL 16** (required):
   ```powershell
   winget install PostgreSQL.PostgreSQL.16
   ```
   > You do not need to use the system-wide PostgreSQL service; `scripts\services.ps1` initializes a project-local cluster in `.pgdata` on port `5433` with password authentication.
   > If PostgreSQL is installed in a non-standard folder, set `$env:PGBIN = "C:\Path\To\PostgreSQL\16\bin"` before running the scripts.
3. **MongoDB Community Server** (optional):
   - If `mongod.exe` is installed, `scripts\services.ps1` starts a project-local MongoDB instance in `.mongodata` on port `27018`.
   - If MongoDB is not installed, the application automatically falls back to storing raw logs in PostgreSQL (`raw_logs_fallback` JSONB table).
4. **AI Provider** (optional, for Ask AI):
   - Copy `.env.example` to `.env` if you want to customize settings, or add `GEMINI_API_KEY` / `ANTHROPIC_API_KEY` to `%USERPROFILE%\.dbmsel\secrets.env`, or run [Ollama](https://ollama.com/) locally with `qwen2.5-coder:7b`.

---

## 2. One-Command Setup & Launch

Open **PowerShell** in the project root (`c:\Users\hrith\DBMSEL`):

```powershell
.\scripts\run_all.ps1
```

If PowerShell blocks script execution, allow local scripts for the current session:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\scripts\run_all.ps1
```

Then open **http://127.0.0.1:8765** in your browser and sign in with:
- **Admin:** `admin.iyer` / `Rvce@2026`
- **Analyst:** `analyst.rao` / `Rvce@2026`

---

## 3. Manual Step-by-Step Setup

If you prefer to run each step individually:

### Step 1: Create and activate the virtual environment
```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
```

### Step 2: Install Python dependencies
```powershell
python -m pip install --upgrade pip
pip install -r requirements.txt
```
> If PyPI downloads are slow or time out, increase the timeout:
> `pip install --default-timeout=120 -r requirements.txt`

### Step 3: Start databases and generate local secrets
```powershell
.\scripts\services.ps1 start
```
This creates `%USERPROFILE%\.dbmsel\secrets.env` (if missing) and starts PostgreSQL on `127.0.0.1:5433` (and MongoDB on `127.0.0.1:27018` if installed).

### Step 4: Initialize database schema, train ML model, and seed demo data
```powershell
.\scripts\setup_db.ps1
python -m app.cli train
python -m app.cli seed
python -m app.cli evaluate
```

### Step 5: Launch the web app
```powershell
python -m app.cli serve
```
Open **http://127.0.0.1:8765** (API docs at **http://127.0.0.1:8765/docs**).

---

## 4. Stopping & Restarting Later

| Action | Command |
|---|---|
| Stop web server | Press `Ctrl+C` in the PowerShell window |
| Stop databases | `.\scripts\services.ps1 stop` |
| Check database status | `.\scripts\services.ps1 status` |
| Start databases again | `.\scripts\services.ps1 start` |
| Start web server again | `.\.venv\Scripts\python.exe -m app.cli serve` |
| Run automated tests | `.\.venv\Scripts\python.exe -m pytest tests -q` |

---

## 5. Alternative: One-Command Docker Compose

If you have Docker Desktop running, you can launch PostgreSQL 16, **real MongoDB 7**, and the FastAPI dashboard together with a single command:

```powershell
docker compose up --build
```

Then open **http://127.0.0.1:8765**.
