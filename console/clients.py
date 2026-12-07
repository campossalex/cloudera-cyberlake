"""Thin clients for the services the console drives: the Flink SQL Gateway, the Flink
REST API, Trino, Kafka (Redpanda's HTTP proxy, or a Kafka client) and HBase's REST server.
Which services exist depends on the deployment profile (deployment.py)."""
import base64
import json
import os
import time

import requests
import trino

import deployment

GATEWAY = os.environ.get("GATEWAY_URL", "http://sql-gateway:8083").rstrip("/")
FLINK = os.environ.get("FLINK_URL", "http://jobmanager:8081").rstrip("/")
_OSS = not deployment.current().cdp
# Kafka writes go through Redpanda's HTTP proxy when there is one (oss), else a Kafka client.
PANDAPROXY = os.environ.get("PANDAPROXY_URL", "http://redpanda:8082" if _OSS else "").rstrip("/")
# HBase REST is optional on CDP: without it the Threat intel page cannot list live values.
HBASE_REST = os.environ.get("HBASE_REST_URL", "http://hbase:8070" if _OSS else "").rstrip("/")
TRINO_HOST = os.environ.get("TRINO_HOST", "trino")
SAVEPOINT_DIR = os.environ.get("SAVEPOINT_DIR", "file:///tmp/flink-checkpoints/savepoints")

ACTIVE = {"CREATED", "RUNNING", "RESTARTING", "INITIALIZING", "RECONCILING", "FAILING", "CANCELLING"}


class ServiceError(Exception):
    pass


def _error_text(text):
    try:
        errors = json.loads(text).get("errors") or [text]
    except ValueError:
        errors = [text]
    errors = [e for e in errors if e != "Internal server error."]
    # A gateway stack trace is long: the root cause is the last "Caused by".
    text = "\n".join(errors) or text
    causes = [l for l in text.splitlines() if l.startswith("Caused by:")]
    return (causes[-1][len("Caused by: "):] if causes else text.splitlines()[0])[:2000]


# ── Flink SQL Gateway ────────────────────────────────────────────────────────

def gw(method, path, body=None, timeout=60):
    r = requests.request(method, GATEWAY + path, json=body, timeout=timeout)
    if r.status_code >= 400:
        raise ServiceError(_error_text(r.text))
    return r.json() if r.text else {}


class Session:
    """One gateway session: statements run in order, sharing SET options and temporary tables."""

    def __init__(self, name="cyber-console"):
        self.handle = gw("POST", "/v1/sessions", {"sessionName": name})["sessionHandle"]

    def run(self, sql, timeout=120, max_rows=200):
        """Run one statement to completion. Returns (columns, rows, job_id)."""
        op = gw("POST", f"/v1/sessions/{self.handle}/statements", {"statement": sql})["operationHandle"]
        path = f"/v2/sessions/{self.handle}/operations/{op}/result/0?rowFormat=JSON"
        columns, rows, job_id, deadline = [], [], None, time.time() + timeout
        try:
            while path:
                res = gw("GET", path)
                job_id = res.get("jobID") or job_id
                results = res.get("results") or {}
                columns = [c["name"] for c in results.get("columns", [])] or columns
                rows += [r["fields"] for r in results.get("data", [])]
                if res.get("resultType") == "EOS" or len(rows) >= max_rows:
                    break
                if time.time() > deadline:
                    raise ServiceError(f"timed out after {timeout}s")
                if res.get("resultType") == "NOT_READY":
                    time.sleep(0.3)
                path = res.get("nextResultUri")
        finally:
            try:
                gw("DELETE", f"/v1/sessions/{self.handle}/operations/{op}/close")
            except (ServiceError, requests.RequestException):
                pass
        return columns, rows[:max_rows], job_id

    def close(self):
        try:
            gw("DELETE", f"/v1/sessions/{self.handle}")
        except (ServiceError, requests.RequestException):
            pass


def run_script(statements, settings=None, timeout=120):
    """Run statements in a fresh session. Returns (columns, rows, job_id) of the last one."""
    s = Session()
    try:
        for k, v in (settings or {}).items():
            s.run(f"SET '{k}' = '{v}'")
        result = ([], [], None)
        for stmt in statements:
            result = s.run(stmt, timeout=timeout)
        return result
    finally:
        s.close()


def validate(statements):
    """Ask Flink to plan a job without starting it: run the DDL, then EXPLAIN the last
    statement. Raises ServiceError with Flink's message if the SQL is invalid."""
    s = Session("cyber-console-validate")
    try:
        for stmt in statements[:-1]:
            if not stmt.startswith("SET "):
                s.run(stmt)
        last = statements[-1]
        if last.startswith("EXECUTE STATEMENT SET"):
            last = last[len("EXECUTE "):]
        s.run("EXPLAIN " + last)
    finally:
        s.close()


# ── Flink REST ───────────────────────────────────────────────────────────────

def flink(method, path, **kw):
    r = requests.request(method, FLINK + path, timeout=kw.pop("timeout", 30), **kw)
    if r.status_code >= 400:
        raise ServiceError(_error_text(r.text))
    return r.json() if r.text else {}


def jobs():
    """Every job the JobManager knows, newest first."""
    out = flink("GET", "/jobs/overview").get("jobs", [])
    return sorted(out, key=lambda j: j.get("start-time", 0), reverse=True)


def active_job(name):
    live = [j for j in jobs() if j["name"] == name and j["state"] in ACTIVE]
    return live[0] if live else None


def stop_with_savepoint(jid, timeout=90):
    """Stop a job and return its savepoint path, or cancel it and return None if the
    savepoint does not complete (a job that never checkpointed, for example)."""
    try:
        trigger = flink("POST", f"/jobs/{jid}/stop",
                        json={"targetDirectory": SAVEPOINT_DIR, "drain": False})["request-id"]
        deadline = time.time() + timeout
        while time.time() < deadline:
            st = flink("GET", f"/jobs/{jid}/savepoints/{trigger}")
            if st.get("status", {}).get("id") == "COMPLETED":
                op = st.get("operation", {})
                if "location" in op:
                    return op["location"]
                break
            time.sleep(1)
    except (ServiceError, requests.RequestException):
        pass
    try:
        flink("PATCH", f"/jobs/{jid}?mode=cancel")
    except (ServiceError, requests.RequestException):
        pass
    return None


def cancel(jid):
    flink("PATCH", f"/jobs/{jid}?mode=cancel")


# ── Trino ────────────────────────────────────────────────────────────────────

def trino_query(sql, max_rows=500):
    """Run one statement on Trino, in the catalog cyberlake with no default schema: every
    table is named by its stage, as in scored.proxy (see sqlgen's lakehouse layout)."""
    c = trino.dbapi.connect(host=TRINO_HOST, port=8080, user="cyber-console", catalog="cyberlake").cursor()
    c.execute(sql)
    rows = c.fetchmany(max_rows) if c.description else c.fetchall()
    cols = [d[0] for d in c.description] if c.description else []
    return cols, rows


def trino_tables():
    """Keys ("stage.name") of every table and view in the catalog cyberlake."""
    try:
        _, rows = trino_query(
            "SELECT table_schema, table_name FROM information_schema.tables "
            "WHERE table_schema NOT IN ('information_schema', 'system')", 5000)   # system: Trino's own
    except Exception:
        return set()          # no schema exists yet
    return {f"{schema}.{name}" for schema, name in rows}


def trino_columns(key):
    schema, table = key.split(".", 1)
    _, rows = trino_query(
        "SELECT column_name FROM information_schema.columns "
        f"WHERE table_schema = '{schema}' AND table_name = '{table}'", 5000)
    return {r[0] for r in rows}


def flink_columns(key):
    """The columns of an Iceberg table, asked through the SQL Gateway (cdp profile: no Trino).
    An empty set if the table does not exist yet."""
    import sqlgen
    try:
        _, rows, _ = run_script(sqlgen.catalog_ddl() + [f"DESCRIBE {sqlgen.flink_table(key)}"])
    except ServiceError as e:
        if "not exist" in str(e).lower() or "not found" in str(e).lower():
            return set()
        raise
    return {r[0] for r in rows}


# ── Kafka: Redpanda HTTP proxy, or a Kafka client ────────────────────────────

_producer = None


def produce(topic, values):
    if not PANDAPROXY:
        return _produce_kafka(topic, values)
    r = requests.post(f"{PANDAPROXY}/topics/{topic}",
                      headers={"Content-Type": "application/vnd.kafka.json.v2+json"},
                      data=json.dumps({"records": [{"value": v} for v in values]}), timeout=15)
    if r.status_code >= 400:
        raise ServiceError(r.text)
    return r.json()


def _produce_kafka(topic, values):
    """A Kafka client, for clusters without an HTTP proxy (CDP). KAFKA_PROPERTIES are passed
    as client settings (dots become underscores: security.protocol -> security_protocol)."""
    global _producer
    from kafka import KafkaProducer
    from kafka.errors import KafkaError
    d = deployment.current()
    try:
        if _producer is None:
            extra = {k.replace(".", "_"): v for k, v in d.kafka_properties.items()}
            _producer = KafkaProducer(bootstrap_servers=d.kafka_bootstrap.split(","),
                                      client_id=f"{d.kafka_group_prefix}.console",
                                      value_serializer=lambda v: json.dumps(v).encode(), **extra)
        for v in values:
            _producer.send(topic, v)
        _producer.flush(timeout=15)
    except KafkaError as e:
        raise ServiceError(f"Kafka: {e}")
    return {"offsets": len(values)}


def read_topic(topic, limit=500, timeout=10):
    """The last `limit` messages of a topic, oldest first: [(timestamp ms, JSON value or the
    raw text)]. No consumer group: nothing is committed, and every call reads afresh."""
    from kafka import KafkaConsumer, TopicPartition
    from kafka.errors import KafkaError
    d = deployment.current()
    extra = {k.replace(".", "_"): v for k, v in d.kafka_properties.items()}

    def value(raw):
        try:
            return json.loads(raw)
        except ValueError:
            return raw.decode(errors="replace")
    try:
        c = KafkaConsumer(bootstrap_servers=d.kafka_bootstrap.split(","), enable_auto_commit=False,
                          group_id=None, client_id=f"{d.kafka_group_prefix}.console",
                          consumer_timeout_ms=timeout * 1000, **extra)
        try:
            parts = [TopicPartition(topic, p) for p in (c.partitions_for_topic(topic) or [])]
            if not parts:
                return []
            c.assign(parts)
            ends, begins = c.end_offsets(parts), c.beginning_offsets(parts)
            for tp in parts:
                c.seek(tp, max(begins[tp], ends[tp] - limit))
            out, deadline = [], time.time() + timeout
            while any(c.position(tp) < ends[tp] for tp in parts) and time.time() < deadline:
                for recs in c.poll(timeout_ms=1000).values():
                    out += [(r.timestamp, value(r.value)) for r in recs]
            return sorted(out, key=lambda m: m[0])
        finally:
            c.close()
    except KafkaError as e:
        raise ServiceError(f"Kafka: {e}")


# ── HBase REST ───────────────────────────────────────────────────────────────

def _need_hbase_rest():
    if not HBASE_REST:
        raise ServiceError("no HBase REST server configured (HBASE_REST_URL)")


def hbase_row(table, rowkey):
    """{column: value} for one row, or {} if it does not exist."""
    _need_hbase_rest()
    r = requests.get(f"{HBASE_REST}/{table}/{requests.utils.quote(rowkey, safe='')}",
                     headers={"Accept": "application/json"}, timeout=10)
    if r.status_code == 404:
        return {}
    if r.status_code >= 400:
        raise ServiceError(r.text)
    out = {}
    for row in r.json().get("Row", []):
        for cell in row.get("Cell", []):
            col = base64.b64decode(cell["column"]).decode()
            out[col] = base64.b64decode(cell["$"]).decode()
    return out


def hbase_scan(table, limit=1000):
    """Up to `limit` rows from a scan, decoded."""
    _need_hbase_rest()
    r = requests.put(f"{HBASE_REST}/{table}/scanner",
                     headers={"Content-Type": "text/xml", "Accept": "application/json"},
                     data=f'<Scanner batch="{limit}"/>', timeout=10)
    if r.status_code >= 400:
        raise ServiceError(r.text)
    loc = r.headers["Location"]
    try:
        res = requests.get(loc, headers={"Accept": "application/json"}, timeout=10)
        rows = {}
        if res.status_code == 200:
            for row in res.json().get("Row", []):
                key = base64.b64decode(row["key"]).decode()
                rows[key] = {base64.b64decode(c["column"]).decode(): base64.b64decode(c["$"]).decode()
                             for c in row.get("Cell", [])}
        return rows
    finally:
        requests.delete(loc, timeout=10)
