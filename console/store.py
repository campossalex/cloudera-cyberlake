"""Versioned configuration and deployment records, in PostgreSQL.

Every save of a parser, rule set or profile writes a new version; nothing is updated in
place. A deployment records which version each running Flink job was built from, so the
console can show "changed since deploy".
"""
import json
import os

import psycopg
from psycopg.rows import dict_row

import defaults
import deployment

DSN = os.environ.get("CONSOLE_DB", "postgresql://lakekeeper:lakekeeper@catalog-db:5432/cyber")

SCHEMA = """
CREATE TABLE IF NOT EXISTS config (
  kind TEXT NOT NULL, name TEXT NOT NULL, version INT NOT NULL,
  body JSONB NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (kind, name, version)
);
CREATE TABLE IF NOT EXISTS deployment (
  job_name TEXT PRIMARY KEY, kind TEXT, name TEXT, version INT,
  job_id TEXT, savepoint TEXT, sql TEXT, deployed_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS ondemand (
  id TEXT PRIMARY KEY, start_ts TEXT, end_ts TEXT, sources TEXT, reason TEXT,
  status TEXT NOT NULL, job_id TEXT, table_name TEXT, error TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(), approved_at TIMESTAMPTZ
);
-- Deployed versions became labels such as "s3 r2" (source and rules versions).
ALTER TABLE deployment ALTER COLUMN version TYPE TEXT USING version::text;
CREATE TABLE IF NOT EXISTS audit (
  id SERIAL PRIMARY KEY, at TIMESTAMPTZ NOT NULL DEFAULT now(), action TEXT, detail TEXT
);
-- Every opening of an object's page (Home: Recents per browser, Popular across browsers).
CREATE TABLE IF NOT EXISTS view (
  id SERIAL PRIMARY KEY, at TIMESTAMPTZ NOT NULL DEFAULT now(), client TEXT NOT NULL,
  kind TEXT NOT NULL, name TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS view_client_at ON view (client, at DESC);
CREATE INDEX IF NOT EXISTS view_at ON view (at);
"""


def conn():
    return psycopg.connect(DSN, row_factory=dict_row, autocommit=True)


def init():
    """Create the schema, and seed each kind of configuration the first time it is missing
    (an older database keeps its rules and gains the per-source configuration)."""
    with conn() as c:
        c.execute(SCHEMA)
        if deployment.current().dashboards:      # the Grafana rollups (not in the cdp profile)
            ensure_dash(c)
        # Profiles are kind "profiler": "profile" holds the first layout's rows in older databases.
        seeds = {"source": defaults.SOURCES, "rules": {"default": defaults.RULES},
                 "profiler": defaults.PROFILES}
        for kind, items in seeds.items():
            if not c.execute("SELECT 1 FROM config WHERE kind = %s LIMIT 1", (kind,)).fetchone():
                for name, body in items.items():
                    save(c, kind, name, body)


def save(c, kind, name, body):
    row = c.execute(
        "SELECT COALESCE(max(version), 0) + 1 AS v FROM config WHERE kind = %s AND name = %s",
        (kind, name)).fetchone()
    c.execute("INSERT INTO config (kind, name, version, body) VALUES (%s, %s, %s, %s)",
              (kind, name, row["v"], json.dumps(body)))
    audit(c, "save", f"{kind}/{name} v{row['v']}")
    return row["v"]


def latest(c, kind, name=None):
    """{name: {"version", "body", "created_at"}} for the newest version of each item."""
    rows = c.execute(
        """SELECT DISTINCT ON (name) name, version, body, created_at FROM config
           WHERE kind = %s AND (%s::text IS NULL OR name = %s)
           ORDER BY name, version DESC""", (kind, name, name)).fetchall()
    return {r["name"]: r for r in rows}


def audit(c, action, detail):
    c.execute("INSERT INTO audit (action, detail) VALUES (%s, %s)", (action, detail))


GRAFANA_ROLE = "grafana"


def ensure_dash(c):
    """Schema dash and its tables (sqlgen.DASH_TABLES), and a read-only login for Grafana."""
    import sqlgen
    # dash is derived data: a table whose shape changed is dropped and created again, and
    # "Rebuild dashboards" (or the Flink job) refills it. ti_minute gained ti_status.
    old = c.execute("""SELECT 1 FROM information_schema.tables t WHERE t.table_schema = 'dash'
                         AND t.table_name = 'ti_minute' AND NOT EXISTS (
                           SELECT 1 FROM information_schema.columns c WHERE c.table_schema = 'dash'
                             AND c.table_name = 'ti_minute' AND c.column_name = 'ti_status')""").fetchone()
    if old:
        c.execute("DROP TABLE dash.ti_minute")
    for st in sqlgen.dash_ddl():
        c.execute(st)
    c.execute(f"""DO $$ BEGIN
      IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{GRAFANA_ROLE}') THEN
        CREATE ROLE {GRAFANA_ROLE} LOGIN PASSWORD '{GRAFANA_ROLE}';
      END IF; END $$""")
    c.execute(f"GRANT CONNECT ON DATABASE {c.info.dbname} TO {GRAFANA_ROLE}")
    c.execute(f"GRANT USAGE ON SCHEMA {sqlgen.DASH_SCHEMA} TO {GRAFANA_ROLE}")
    c.execute(f"GRANT SELECT ON ALL TABLES IN SCHEMA {sqlgen.DASH_SCHEMA} TO {GRAFANA_ROLE}")
    c.execute(f"ALTER DEFAULT PRIVILEGES IN SCHEMA {sqlgen.DASH_SCHEMA} GRANT SELECT ON TABLES TO {GRAFANA_ROLE}")


def replace_rollups(c, source, rows):
    """Swap one source's rebuilt minutes into the dash rollups, in one transaction.
    `rows`: {table: [row tuples in sqlgen.DASH_TABLES column order]}; the minutes replaced
    are those of the events_minute rows (every rebuilt minute has events)."""
    import sqlgen
    minutes = sorted({r[0] for r in rows.get("events_minute", [])})
    if not minutes:
        return 0
    with c.transaction():
        for table in ("events_minute", "scores_minute", "rules_minute", "ti_minute"):
            c.execute(f"DELETE FROM dash.{table} WHERE source = %s AND minute = ANY(%s)", (source, minutes))
        c.execute("DELETE FROM dash.high_events WHERE source = %s AND date_trunc('minute', ts) = ANY(%s)",
                  (source, minutes))
        for table, data in rows.items():
            cols = [n for n, _ in sqlgen.DASH_TABLES[table][0]]
            if data:
                with c.cursor() as cur:
                    cur.executemany(
                        f"INSERT INTO dash.{table} ({', '.join(f'{chr(34)}{n}{chr(34)}' for n in cols)}) "
                        f"VALUES ({', '.join(['%s'] * len(cols))}) ON CONFLICT DO NOTHING", data)
    return len(minutes)


def record_retro_run(c, summary):
    """What one retroactive update changed: [(source, status, events)]."""
    for source, status, events in summary:
        c.execute("INSERT INTO dash.retro_runs (run_at, source, status, events) VALUES (now(), %s, %s, %s)",
                  (source, status, events))
    c.execute("UPDATE dash.indicator_changes SET applied_at = now() WHERE applied_at IS NULL")


def record_view(c, client, kind, name):
    c.execute("INSERT INTO view (client, kind, name) VALUES (%s, %s, %s)", (client, kind, name))


def recents(c, client, limit=15):
    """This browser's objects, newest opening first: [{kind, name, at}]."""
    return c.execute(
        """SELECT kind, name, max(at) AS at FROM view WHERE client = %s
           GROUP BY kind, name ORDER BY at DESC LIMIT %s""", (client, limit)).fetchall()


def popular(c, days=30, limit=15):
    """Every browser's most opened objects over the last `days`: [{kind, name, opens, at}]."""
    return c.execute(
        """SELECT kind, name, count(*) AS opens, max(at) AS at FROM view
           WHERE at > now() - make_interval(days => %s)
           GROUP BY kind, name ORDER BY opens DESC, at DESC LIMIT %s""", (days, limit)).fetchall()


def record_deployment(c, job_name, kind, name, version, job_id, savepoint, sql):
    c.execute(
        """INSERT INTO deployment (job_name, kind, name, version, job_id, savepoint, sql)
           VALUES (%s, %s, %s, %s, %s, %s, %s)
           ON CONFLICT (job_name) DO UPDATE SET kind = EXCLUDED.kind, name = EXCLUDED.name,
             version = EXCLUDED.version, job_id = EXCLUDED.job_id, savepoint = EXCLUDED.savepoint,
             sql = EXCLUDED.sql, deployed_at = now()""",
        (job_name, kind, name, version, job_id, savepoint, sql))
    audit(c, "deploy", f"{job_name} v{version} job {job_id}")


def deployments(c):
    return {r["job_name"]: r for r in c.execute("SELECT * FROM deployment").fetchall()}
