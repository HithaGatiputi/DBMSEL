#!/usr/bin/env sh
set -eu

# Apply SQL schema and seed once if the database is empty
python - <<'PY'
import glob, os, time, psycopg

host = os.environ.get("PGHOST", "postgres")
port = int(os.environ.get("PGPORT", "5432"))
db = os.environ.get("PGDATABASE", "dbmsel")
super_pw = os.environ["PG_SUPER_PASSWORD"]
app_pw = os.environ["PG_APP_PASSWORD"]
ro_pw = os.environ["PG_RO_PASSWORD"]

for _ in range(30):
    try:
        conn = psycopg.connect(host=host, port=port, user="postgres", password=super_pw, dbname=db, autocommit=True)
        break
    except Exception:
        time.sleep(1)
else:
    raise SystemExit("Timed out waiting for PostgreSQL")

cur = conn.cursor()
cur.execute("SELECT to_regclass('public.security_events')")
exists = cur.fetchone()[0] is not None
if not exists:
    print("Initializing PostgreSQL schema...")
    for path in sorted(glob.glob("db/0*.sql")):
        print("  applying", path)
        sql = open(path, encoding="utf-8").read()
        sql = sql.replace(":'app_pw'", f"'{app_pw}'").replace(":'ro_pw'", f"'{ro_pw}'")
        cur.execute(sql)
    seed_needed = True
else:
    seed_needed = False
conn.close()

if seed_needed:
    from app import cli, ml
    if not ml.MODEL_FILE.exists():
        ml.train()
    cli.seed()
PY

echo "Starting FastAPI dashboard on http://0.0.0.0:8765"
exec uvicorn app.main:app --host 0.0.0.0 --port 8765
