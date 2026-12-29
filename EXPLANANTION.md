# Cybersecurity Incident Management & Investigation System — Complete Explanation

**RVCE · DBMS (CD252IA)**  
A hybrid **PostgreSQL 16 + MongoDB 7** (with automatic PostgreSQL JSONB fallback) platform that ingests security telemetry, scores it with database rules and two ML models (including explainable SHAP feature contributions), raises alerts via triggers, correlates alerts into multi-stage incidents inside PostgreSQL, auto-contains critical threats, enforces accountable analyst workflows through transactions and append-only audit trails, and lets investigators query the database in plain English through a validated, read-only SQL path.

---

## 1. Architecture Overview

```mermaid
flowchart LR
    subgraph Sources["Telemetry Sources"]
        S1["Simulator (5 attack scenarios)"]
        S2["Real CTU-13 Botnet Captures"]
        S3["Live Attack Script (scripts/live_attack.py)"]
    end

    subgraph Ingest["Python Ingest Pipeline (app/ingest.py)"]
        F["FeatureBuilder (sliding windows)"]
        ML1["Behaviour ML (IsoForest + XGBoost + SHAP)"]
        ML2["Flow ML (CIC-IDS2017 + CTU-13)"]
        H["Canonical SHA-256 Hash"]
    end

    subgraph Storage["Hybrid Storage Layer"]
        M["MongoDB (raw_logs, full-text index)"]
        FB["PG Fallback (raw_logs_fallback JSONB)"]
        PG["PostgreSQL 16 (normalized schema + triggers + CTEs)"]
    end

    subgraph Engine["In-Database Engine (PL/pgSQL)"]
        T1["BEFORE INSERT: trg_events_score"]
        T2["AFTER INSERT: trg_events_after (alerts + last_seen)"]
        CORR["fn_correlate_events() + sp_refresh_risk()"]
        AUTO["sp_auto_contain() + blocked_entities"]
        AUD["Append-only Audit Triggers"]
        AP["WITH RECURSIVE fn_incident_attack_path()"]
    end

    subgraph App["FastAPI Backend + Dashboard (127.0.0.1:8765)"]
        API["REST API (app/main.py)"]
        AI["Ask AI (app/agent.py + sqlguard.py)"]
        UI["Vanilla JS Dashboard (frontend/)"]
    end

    Sources --> F --> ML1 & ML2 --> H
    H --> M & FB
    H --> PG
    PG --> T1 --> T2 --> CORR --> AUTO --> AUD
    PG --> AP
    PG & M & FB --> API --> UI
    AI -->|"dbmsel_ro (read-only)"| PG
    UI --> API
```

---

## 2. Complete End-to-End System Flow

1. **Feature Extraction (`app/features.py`)**
   - Events are sorted chronologically.
   - `FeatureBuilder` computes sliding-window behavioural features per source IP and user: `fails_ip_10m`, `fails_user_10m`, `distinct_ports_ip_5m`, `user_events_5m`, plus cyclical time-of-day (`hour_sin`, `hour_cos`, `off_hours` in IST), one-hot event category, `log_bytes_out`, `log_bytes_in`, `external_src`, `external_dst`, `is_sensitive`, and `device_criticality`.
2. **ML Scoring & Explainability (`app/ml.py`, `app/flowml.py`)**
   - **Behaviour model**: Isolation Forest (unsupervised, trained on benign events) blended with XGBoost (`0.35 * iso + 0.65 * xgb`).
   - **Flow model**: Trained on real **CIC-IDS2017** + **CTU-13** network flows. (If `flow_detector.joblib` fails to load due to a scikit-learn version mismatch, `app/flowml.py` warns and safely falls back to the behaviour model.)
   - **Fusion rule** (`app/ingest.py`):
     - Non-network events → behaviour score.
     - Network events *with* a user → `max(behaviour, flow)`.
     - Network events *without* a user → flow score only.
   - **Explainable ML (SHAP)**: `Detector.explain_top(X, k=3)` calls XGBoost native `pred_contribs=True` (with weighted-importance fallback) and extracts the **top 3 contributing features** per event.
3. **Tamper-Evident Raw Log Storage (`app/rawstore.py`, `app/ingest.py`)**
   - Computes canonical **SHA-256** (`raw_log_sha256`) of the raw document *before* storing it.
   - Stores raw JSON documents in **MongoDB** (`dbmsel_raw.raw_logs` with full-text index), or falls back transparently to PostgreSQL `raw_logs_fallback` (`JSONB`) if MongoDB is unavailable.
   - Links the generated `sql_event_id` back into the raw document.
4. **PostgreSQL Insert & Trigger Chain (`db/01_schema.sql`, `db/03_triggers.sql`)**
   - Inserts into super-type `security_events` + exactly one disjoint ISA sub-type table (`login_events`, `network_events`, `file_access_events`, or `privilege_events`), enforced by composite FK `(event_id, event_kind)`.
   - `BEFORE INSERT` trigger `trg_events_score`: checks `blocked_entities` (marking events from contained IPs/accounts as `blocked = TRUE`), looks up the active rule in `detection_rules`, and computes `risk_score` and `severity`.
   - `AFTER INSERT` trigger `trg_events_after`: updates `devices.last_seen` and inserts into `system_alerts` (`BLOCKED_ATTEMPT`, `ML_ANOMALY`, or `RULE_THRESHOLD`).
5. **Correlation & Explainable Risk (`db/02_functions.sql`, `db/04_views.sql`)**
   - `fn_correlate_events(window)` groups alerted events sharing user/IP/device within 30 minutes into multi-stage `incidents`, assigns ordered `step_sequence` in `incident_events`, builds descriptive titles (`fn_incident_title`), identifies entity roles (`fn_incident_entities`), and refreshes the materialized view `mv_incident_risk` via `sp_refresh_risk()`.
6. **Automated Containment (`sp_auto_contain`)**
   - Evaluates the active `response_policy`.
   - Automatically blocks external attacker IPs and disables compromised non-staff accounts when risk exceeds `min_risk` or when a brute-force account takeover (`fn_takeover_pattern`) is detected.
   - Subsequent events from any blocked IP or user are still recorded as evidence, flagged `blocked = TRUE`, and raise `BLOCKED_ATTEMPT` alerts.
7. **Accountable Investigation & Four-Eyes Workflow**
   - Analysts work incidents strictly through stored procedures (`sp_assign_incident`, `sp_set_incident_status`, `sp_add_action`, `sp_add_evidence`, `sp_block_entity`, `sp_lift_block`).
   - State-machine guard (`trg_incidents_guard` + `fn_valid_transition`) prevents skipping steps or taking over another analyst's incident.
   - High-impact manual containment (disabling `Admin`/`Analyst`/`Executive` accounts or blocking internal IPs/CIDR subnets) routes to `containment_approvals` where a **different** user must approve or reject it (DB-enforced `CHECK (decided_by IS NULL OR decided_by <> requested_by)`).
   - Marking an incident `False Positive`, `Contained`, or `Resolved` records labels in `analyst_feedback` for threshold recalibration.
   - Every change writes automatically to the **append-only** `audit_logs` (or `entity_audit_log` for admin tables); `UPDATE`/`DELETE`/`TRUNCATE` are blocked by `trg_append_only()`.
8. **Lateral-Movement Attack-Path Graph (`db/09_attack_path.sql`)**
   - `fn_incident_attack_path(incident_id)` uses a cycle-safe **`WITH RECURSIVE`** CTE (max depth 6) to trace hops across `ip → user → device → destination ip → target device → sensitive file / privileged role`.

---

## 3. Types of Attacks & Event Categories Covered

### 5 Simulated Multi-Stage Attack Scenarios (`app/generator.py`, `scripts/live_attack.py`)
| Scenario Key | Typical Kill Chain |
|---|---|
| `account_takeover_exfil` | Repeated `failed_login` brute force → `successful_login` → `new_device_access` → `confidential_file_access` → `privilege_escalation` → large outbound `data_transfer` (exfiltration) |
| `recon_bruteforce` | `port_scan` reconnaissance across internal ports → targeted `failed_login` brute-force burst |
| `insider_data_theft` | Off-hours `confidential_file_access` → repeated downloads → large external `data_transfer` |
| `malware_outbreak` | `malware_alert` execution → lateral `port_scan` / beaconing / outbound `data_transfer` |
| `privilege_abuse` | `privilege_escalation` (e.g., `sudo` / `exploit` to `root`/`admin`) → sensitive file access / abuse |

### Real-World Dataset Coverage
- **CIC-IDS2017** (2.83M flows when imported): used to train `app/flowml.py` and supply realistic background traffic.
- **CTU-13** (scenarios 5, 11, 12 replayed by default via `app/ctu13.py`): real botnet captures replayed through the live pipeline with `event_source = 'ctu13'`.

### 9 Event Categories (Disjoint ISA Super-type / Sub-type Mapping)
| `event_kind` (Sub-type Table) | Categories |
|---|---|
| `login` (`login_events`) | `failed_login`, `successful_login`, `new_device_access` |
| `network` (`network_events`) | `data_transfer`, `port_scan`, `malware_alert` |
| `file` (`file_access_events`) | `file_access`, `confidential_file_access` |
| `privilege` (`privilege_events`) | `privilege_escalation` |

### Built-In Security Self-Test Attacks (`app/selftest.py`, Admin → Security self-test)
Verifies attacks against the system itself are blocked, including:
- Password guessing / brute-force login lockout
- Forged/invalid bearer token
- SQL injection through **Ask AI** (e.g., `DROP TABLE users`)
- Write attempts via the read-only `dbmsel_ro` role
- Rewriting/deleting `audit_logs` or deleting `security_events` evidence
- Taking over another analyst's incident or skipping workflow transitions
- Tampering with raw MongoDB/JSONB logs (caught by SHA-256 verification)
- A contained attacker trying again (`BLOCKED_ATTEMPT`)

---

## 4. AI & Machine Learning Implementation

### Dual ML Pipeline
- **Behaviour Model (`app/ml.py` → `models/detector.joblib`)**:
  - `IsolationForest(n_estimators=200)` trained only on benign traffic.
  - `XGBClassifier(n_estimators=200, max_depth=4)` trained chronologically with `scale_pos_weight`.
  - Blended score: `0.35 * iso_norm + 0.65 * xgb_prob`.
- **Explainable ML (Top-3 Feature Contributions)**:
  - `Detector.explain_top(X, k=3)` computes per-event SHAP values using XGBoost's `pred_contribs=True` (falling back to `X * feature_importances_` if needed).
  - Stored in `security_events.ml_explanation` (`JSONB`) and `raw["ml"]["top_features"]`.
- **Real-Data Flow Model (`app/flowml.py` → `models/flow_detector.joblib`)**:
  - Trained on CIC-IDS2017 & CTU-13 flow features (destination port, duration, bytes sent/received, packets).
- **Analyst Feedback Loop (`analyst_feedback` table)**:
  - Every `False Positive`, `Contained`, or `Resolved` status change records labeled events.
  - `GET /api/admin/feedback/compare` sweeps anomaly thresholds (`0.25`–`0.90`) and compares **Baseline (0.50)** vs. **Recalibrated (best F1)** precision, recall, F1, TP, FP, FN.

### LLM Provider Auto-Selection (`app/llm.py`, `.env.example`)
`LLM_PROVIDER=auto` selects the first available provider:
1. **Claude** (`ANTHROPIC_API_KEY`, default `claude-opus-5-5`)
2. **Gemini** (`GEMINI_API_KEY`, free AI Studio key, default `gemini-flash-latest`)
3. **Ollama** (free offline local model, default `qwen2.5-coder:7b` at `http://127.0.0.1:11434`)
4. **Offline deterministic mode** (intent-to-SQL library + template explanations — zero API key required)

### Ask AI (NL → Validated Read-Only SQL, `app/agent.py`, `app/sqlguard.py`)
- Translates natural-language questions into a single PostgreSQL `SELECT` statement.
- **AST Security Guard (`sqlglot`)**: rejects non-SELECT statements, disallowed tables/functions, multiple statements, and dangerous clauses; enforces a row cap (`MAX_QUERY_ROWS = 500`).
- Executes strictly via the **`dbmsel_ro`** PostgreSQL role (`default_transaction_read_only = on`, `statement_timeout = '5s'`, credentials & raw log tables revoked).
- **Auto-Charts (`suggest_chart`)**: detects numeric + label/time columns and automatically renders an inline SVG bar or line chart.
- **Conversational Follow-ups**: sends the last 3 Q&A turns (`history`) so follow-ups like `"top 5"` or `"only critical"` refine the previous query.

### RAG Framework Context (`app/rag.py`, `db/06_kb_seed.sql`)
- Retrieves matching **MITRE ATT&CK**, **NIST**, and internal policy guidance for each incident's event categories and attaches it to both the UI and exported reports.

---

## 5. Complete UI Features (`frontend/index.html`, `frontend/app.js`)

| Tab / Area | Features |
|---|---|
| **Login** | Username/password auth (scrypt + bearer token), lockout after failed attempts, forced password change support. Demo logins: `admin.iyer`, `analyst.rao`, `analyst.menon`, `analyst.das` (password `Rvce@2026`). |
| **Dashboard (`overview`)** | KPIs (events, alerts, incidents, active blocks, blocked attempts, open incidents), severity/status/category charts, events/day trend, ML & CTU-13 metrics, quick simulate attack controls. |
| **Incidents (`incidents`)** | Filterable incident list (status, severity, mine). **Incident detail page** includes: assign/status workflow, **interactive draggable Attack-Path Graph (`WITH RECURSIVE`)** with grouped edge labels, hover highlighting, node inspector & SQL toggle; ordered event timeline with raw log & ±30 min context links; **Response & containment** (auto + manual block, Four-Eyes routing, lift block, "attacker returns" demo); **Record action & attach evidence**; **Risk score breakdown**; **Similar past incidents** (% match + resolution notes); **Findings & MITRE kill chain**; **Framework context (RAG)**; **Audit trail**; AI explanation; **Download `.md`** & **🖨 Print / PDF Report** (with SHA-256 integrity badge). |
| **Alerts (`alerts`)** | Alerts-by-rule bar chart, latest alerts table featuring **Why flagged (ML top 3)** SHAP contribution pills, clickable links straight to incidents. |
| **Events & logs (`events`)** | Filterable recorded events (category, min risk, alerted only), click row for raw MongoDB/JSONB log + SHA-256 verification status, full-text raw log search box. |
| **Ask AI (`ask`)** | Plain-English NL→SQL query box, instant example buttons (plus SQL injection test button `drop table users`), **auto-generated SVG bar/line charts**, **conversation context / follow-ups**, Clear context button, validated SQL display. |
| **Reports (`reports`)** | **16 named SQL reports** demonstrating DBMS concepts (multi-table JOIN, GROUP BY/CUBE, HAVING, nested subquery, correlated subquery, LEFT OUTER JOIN, set operations, window functions, `LAG`, materialized view, triggers, interval arithmetic, ISA distribution) with **CSV export**. |
| **Audit trail (`audit`)** | Live append-only trigger-written audit log of incident changes with actor/analyst attribution. |
| **Admin (`admin`)** | **Security self-test** (live attack suite against the app); **Response** (automated response policy + **Four-Eyes containment approval queue** + all blocks); **Users** (create/deactivate/reset password); **Devices** (register/edit criticality); **Detection rules** (edit risk/threshold/active, **What-If Dry Run** preview in read-only transaction, **Analyst Feedback Loop** baseline vs. recalibrated metrics); **Automation** (scheduler interval, live telemetry stream toggle, raw log SHA-256 **Integrity check**); **Change history** (`entity_audit_log`). |
| **How to use / Project design** | Built-in user guide and ER/DFD/relational schema diagrams (`docs/diagrams/`). |

---

## 6. Database Schema, Key Functions & Triggers

### SQL Files (`db/`)
| File | Contents |
|---|---|
| `01_schema.sql` | Core entities: `users`, `user_credentials`, `login_attempts`, `devices`, `detection_rules`, `security_events`, `login_events`, `network_events`, `file_access_events`, `privilege_events`, `system_alerts`, `incidents`, `incident_events`, `investigation_actions`, `audit_logs`, `blocked_entities`, `response_policy`, `entity_audit_log` |
| `02_functions.sql` | Scoring (`fn_event_risk`, `fn_incident_risk`, `fn_incident_risk_components`), correlation (`fn_correlate_events`, `fn_event_window`), workflow procedures (`sp_assign_incident`, `sp_set_incident_status`, `sp_add_action`, `sp_add_evidence`, `sp_refresh_risk`), containment (`fn_takeover_pattern`, `sp_auto_contain`, `sp_block_entity`, `sp_lift_block`) |
| `03_triggers.sql` | `trg_events_score`, `trg_events_after`, `trg_append_only` (prevents UPDATE/DELETE/TRUNCATE on evidence & audit tables), `trg_incidents_guard`, `trg_blocks_guard`, audit triggers on incidents/evidence/actions/users/devices/rules/policy/blocks |
| `04_views.sql` | `v_events_enriched`, `v_incident_timeline`, `v_incident_summary`, `v_alerts`, `v_user_compromise`, `v_blocks`, materialized view `mv_incident_risk` |
| `05_roles.sql` | Least-privilege roles: `dbmsel_app` (app read/write, no DELETE/UPDATE on append-only tables) and `dbmsel_ro` (read-only AI layer, `statement_timeout = '5s'`) |
| `06_kb_seed.sql`, `07_rules_seed.sql` | MITRE/NIST/policy RAG knowledge base and default detection rules |
| `08_enhancements.sql` | `security_events.ml_explanation`, updated `v_alerts`, `analyst_feedback`, `containment_approvals` (Four-Eyes `CHECK`), role grants |
| `09_attack_path.sql` | `fn_incident_attack_path(INT)` using cycle-safe `WITH RECURSIVE` |

### 16 Named SQL Reports (`app/sql_reports.py`)
`incident_overview`, `severity_status_matrix`, `bruteforce_sources`, `above_avg_exfil`, `users_beyond_dept_baseline`, `silent_devices`, `priv_and_sensitive`, `alerts_not_in_incident`, `user_risk_rank`, `attack_chain_gaps`, `hourly_activity`, `risk_explained`, `audit_by_analyst`, `mttr`, `ctu13_hosts`, `isa_distribution`.

---

## 7. Database, CLI & Deployment Commands

### Windows PowerShell (Native)
```powershell
# Full one-command launch (DBs + schema + train + seed + server)
.\scripts\run_all.ps1

# Manage PostgreSQL (127.0.0.1:5433) & optional MongoDB (127.0.0.1:27018)
.\scripts\services.ps1 start
.\scripts\services.ps1 status
.\scripts\services.ps1 stop

# Re-apply SQL schema files (db/0*.sql)
.\scripts\setup_db.ps1

# Start only the web app (when PostgreSQL is already running)
.\.venv\Scripts\python.exe -m app.cli serve
```

### Python CLI (`app/cli.py`) & Demo Scripts
```powershell
.\.venv\Scripts\python.exe -m app.cli train           # train behaviour model
.\.venv\Scripts\python.exe -m app.cli train-flow      # retrain CIC-IDS2017/CTU-13 flow model (~4 min)
.\.venv\Scripts\python.exe -m app.cli seed            # seed demo org, events, CTU-13 replay, workflow history
.\.venv\Scripts\python.exe -m app.cli correlate       # run event correlation
.\.venv\Scripts\python.exe -m app.cli evaluate        # evaluate correlation completeness & purity
.\.venv\Scripts\python.exe -m app.cli ctu-replay 11   # replay held-out CTU-13 scenario 11
.\.venv\Scripts\python.exe -m app.cli evaluate-ctu    # host-level CTU-13 detection metrics

# Live narrated mock attack
$env:PYTHONIOENCODING = 'utf-8'
.\.venv\Scripts\python.exe scripts\live_attack.py --scenario account_takeover_exfil --delay 1.0

# Run tests
.\.venv\Scripts\python.exe -m pytest tests\test_sqlguard.py -q
.\.venv\Scripts\python.exe -m pytest tests -q
```

### Direct PostgreSQL & MongoDB Commands
```powershell
# Connect to project-local PostgreSQL (password in %USERPROFILE%\.dbmsel\secrets.env)
& "C:\Program Files\PostgreSQL\16\bin\psql.exe" -h 127.0.0.1 -p 5433 -U $env:USERNAME -d dbmsel

# Connect using the read-only AI role
& "C:\Program Files\PostgreSQL\16\bin\psql.exe" -h 127.0.0.1 -p 5433 -U dbmsel_ro -d dbmsel

# Useful psql meta-commands:
#   \dt   list tables    \dv   list views    \df fn_*   list functions    \q   quit

# Sample SQL queries:
SELECT * FROM v_incident_summary ORDER BY risk_score DESC LIMIT 5;
SELECT * FROM fn_incident_attack_path(1) ORDER BY depth, risk DESC;
SELECT * FROM mv_incident_risk ORDER BY risk_score DESC;
SELECT * FROM analyst_feedback LIMIT 10;
SELECT * FROM containment_approvals ORDER BY approval_id DESC;

# MongoDB shell (if mongod is installed or via Docker)
mongosh "mongodb://dbmsel_app:<MONGO_APP_PASSWORD>@127.0.0.1:27018/dbmsel_raw?authSource=dbmsel_raw"
#   db.raw_logs.findOne()
#   db.raw_logs.find({ $text: { $search: "polkit" } })
```

### Docker Compose & GitHub Container Registry (GHCR)
```powershell
# One-command stack: PostgreSQL 16 + real MongoDB 7 + FastAPI
docker compose up --build

# Build just the app image locally
docker build -t dbmsel:latest .

# Pull prebuilt image saved by .github/workflows/docker-publish.yml
docker pull ghcr.io/<your-github-username>/dbmsel:latest
```
To publish the image remotely, open your GitHub repo → **Actions** → **Build & Push Docker Image** → **Run workflow**.

---

## 8. Complete Feature Checklist

| Category | Feature | Status |
|---|---|---|
| Core DBMS | Normalized ER→Schema mapping with disjoint ISA composite FK | Built-in |
| Core DBMS | Trigger-based scoring, alerting, `last_seen`, state-machine guards | Built-in |
| Core DBMS | Append-only evidence & audit trail (`UPDATE`/`DELETE`/`TRUNCATE` blocked) | Built-in |
| Core DBMS | Least-privilege roles (`dbmsel_app` / `dbmsel_ro`) | Built-in |
| Core DBMS | Materialized view explainable risk (`mv_incident_risk`) | Built-in |
| Core DBMS | **Lateral-movement Attack-Path Graph (`WITH RECURSIVE` + interactive SVG)** | Added |
| Hybrid Storage | MongoDB raw log store + automatic PostgreSQL JSONB fallback + SHA-256 tamper check | Built-in |
| Detection & ML | Dual ML models (Behaviour IsoForest+XGBoost & Real-Data Flow CIC-IDS2017/CTU-13) | Built-in |
| Detection & ML | **Explainable ML Scores (top-3 XGBoost SHAP contributions on alert cards)** | Added |
| Detection & ML | **Rule "What-If" Dry Run (read-only transaction preview)** | Added |
| Detection & ML | **Analyst Feedback Loop (baseline vs. recalibrated precision/recall/F1)** | Added |
| Response | Automated containment (`sp_auto_contain`) + `BLOCKED_ATTEMPT` tracking | Built-in |
| Response | **Four-Eyes Approval (Maker-Checker) for high-impact containment** | Added |
| AI & Workflow | Ask AI (NL→SQL + `sqlglot` AST guard + read-only role) | Built-in |
| AI & Workflow | **Ask AI Auto-Charts (SVG bar/line) + Follow-up Conversation Context** | Added |
| AI & Workflow | **Similar Past Incidents (hybrid Jaccard + title + entity match)** | Added |
| AI & Workflow | RAG MITRE/NIST/policy context + optional AI incident explanation | Built-in |
| Reporting & Ops | 16 named SQL reports + CSV export | Built-in |
| Reporting & Ops | **One-Click Printable Incident Export (HTML/PDF with SHA-256 status)** | Added |
| Reporting & Ops | **One-Command `docker-compose.yml` + `Dockerfile` + GitHub Actions GHCR publish** | Added |
| Reporting & Ops | **Windows PowerShell scripts (`services.ps1`, `setup_db.ps1`, `run_all.ps1`) & guide** | Added |
