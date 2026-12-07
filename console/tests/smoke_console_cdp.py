"""Smoke test of the console in the cdp profile, against a real PostgreSQL, with Flink and
Kafka replaced by fakes that record what the console asks of them. There is no Trino in
this profile: the test fails if the console calls it.

CONSOLE_DB=postgresql://... python tests/smoke_console_cdp.py
"""
import os
import sys

os.environ.update({"CYBER_PROFILE": "cdp", "KAFKA_BOOTSTRAP": "kafka1:9092", "HBASE_ZK_QUORUM": "zk1:2181",
                   "HIVE_METASTORE_URI": "thrift://hms:9083", "ICEBERG_WAREHOUSE": "hdfs://nn:8020/warehouse/cyber",
                   "SCHEMA_REGISTRY_URL": "http://sr:7788/api/v1/confluent",
                   "LINK_FLINK": "http://flink.example:8081"})
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import app as console  # noqa: E402
import clients  # noqa: E402

calls, RUNNING, COLUMNS = [], {}, {}       # COLUMNS: table key -> columns created through Flink


def fake_run_script(statements, settings=None, timeout=120):
    calls.append(("flink", settings or {}, statements))
    for st in statements:
        if st.startswith("CREATE TABLE IF NOT EXISTS"):
            name = st.split()[5]
            COLUMNS.setdefault(name, [l.strip().split("`")[1] for l in st.splitlines()[1:] if l.strip().startswith("`")])
        if st.startswith("DESCRIBE"):
            return ["name", "type"], [[c, "STRING"] for c in COLUMNS.get(st.split()[1], [])], None
    name = (settings or {}).get("pipeline.name")
    if name:
        RUNNING[name] = f"job{len(calls):04d}"
        return [], [], RUNNING[name]
    return [], [], None


def no_trino(*a, **kw):
    raise AssertionError("the cdp profile must not call Trino")


clients.run_script = fake_run_script
clients.validate = lambda statements: calls.append(("validate", statements))
clients.jobs = lambda: [{"jid": j, "name": n, "state": "RUNNING", "start-time": 1} for n, j in RUNNING.items()]
clients.active_job = lambda name: next(({"jid": j} for n, j in RUNNING.items() if n == name), None)
clients.stop_with_savepoint = lambda jid, timeout=90: "hdfs:///savepoints/sp-1"
clients.trino_query = clients.trino_tables = clients.trino_columns = no_trino
clients.produce = lambda topic, values: calls.append(("produce", topic, values)) or {}
clients.hbase_scan = lambda table, limit=1000: (_ for _ in ()).throw(clients.ServiceError("no HBase REST server"))
clients.HBASE_REST = ""
TOPIC = [(1796320000000, {"ref_id": "ti_a", "type": "domain", "indicator": "home.com", "tag": "malware",
                          "severity": "medium", "start_ts": "2026-12-03 17:17:00", "end_ts": "", "op": "upsert"}),
         (1796320060000, {"ref_id": "ti_b", "type": "domain", "indicator": "home.com", "tag": "malware",
                          "severity": "high", "start_ts": "2026-12-03 17:18:00", "end_ts": "", "op": "upsert"})]
clients.read_topic = lambda topic, limit=500, timeout=10: list(TOPIC) if topic == "ti.updates" else []

console.store.init()
c = console.app.test_client()
fail = []


def expect(label, resp, code=200, contains=None, absent=None):
    body = resp.get_data(as_text=True)
    wanted = [contains] if isinstance(contains, str) else (contains or [])
    unwanted = [absent] if isinstance(absent, str) else (absent or [])
    ok = resp.status_code == code and all(w in body for w in wanted) and not any(u in body for u in unwanted)
    print(("  ok   " if ok else "  FAIL ") + label + ("" if ok else f" -> {resp.status_code} {body[:300]}"))
    if not ok:
        fail.append(label)
    return body


def check(label, cond, detail=""):
    print(("  ok   " if cond else "  FAIL ") + label + ("" if cond else f": {detail}"))
    if not cond:
        fail.append(label)


check("the console runs in the cdp profile", console.D.cdp and not console.D.lakehouse_sql)
for path, text in [("/", "Get started"), ("/pipelines", "cyber.pipeline.proxy"), ("/sources/proxy", "http_method"),
                   ("/rules", "threat_intel_hit"), ("/profiles", "pair_bytes_5m"), ("/intel", "Publish"),
                   ("/diagram", "Show switched-off stages"), ("/sql/cyber.pipeline.proxy", "cyber_scored"),
                   ("/audit", "Audit")]:
    expect(f"GET {path}", c.get(path), contains=text)
expect("pipelines explains the profile, without Compact now", c.get("/pipelines"),
       contains=["created by Flink in the Hive Metastore catalog"], absent=["Compact now", "cyber.dashboards"])
expect("no Explore, On-demand or Trino links in the sidebar", c.get("/"), absent=['href="/explore"', 'href="/ondemand"',
                                                                                  "Query the lakehouse", "CloudBeaver"])
expect("only the configured links", c.get("/"), contains="http://flink.example:8081", absent="localhost:3000")
expect("SQL page shows the Flink DDL", c.get("/sql/cyber.pipeline.proxy"),
       contains=["CREATE TABLE IF NOT EXISTS `cyberlake`.`cyber_scored`.`proxy`", "&#39;catalog-type&#39; = &#39;hive&#39;"])
expect("threat intel page lists from ti.updates: every version, and the newest per indicator", c.get("/intel"),
       contains=["Listed from the Kafka topic", "Current indicators <small>(1 keys)</small>", "domain:home.com", "ti_b", "ti_a"],
       absent="Apply retroactively")

expect("deploy everything", c.post("/deploy", data={"keep_state": "on", "scope": "all"}, follow_redirects=True),
       contains="started job")
order = [s["pipeline.name"] for kind, s, *_ in calls if kind == "flink" and s.get("pipeline.name")]
print("     deploy order:", order)
check("every stage but the Grafana rollups deploys",
      order[0] == "cyber.ti-ingest" and {"cyber.pipeline.proxy", "cyber.pipeline.netflow", "cyber.pipeline.dns",
                                         "cyber.archive.proxy", "cyber.profile.pair_bytes_5m"} <= set(order)
      and "cyber.dashboards" not in order and len(order) == 14, order)
ddl = [st for kind, _, stmts in [x for x in calls if x[0] == "flink"] for st in stmts]
check("tables created by Flink in prefixed Hive databases, catalog first",
      "CREATE DATABASE IF NOT EXISTS `cyberlake`.`cyber_scored`" in ddl and not any("cyber_parsed" in st for st in ddl)
      and any(st.startswith("CREATE TABLE IF NOT EXISTS `cyberlake`.`cyber_profiles`.`all_profiles`") for st in ddl)
      and any(st.startswith("CREATE TABLE IF NOT EXISTS `cyberlake`.`cyber_threatintel`.`indicator_history`") for st in ddl))
first_ddl = next(x for x in calls if x[0] == "flink" and any(s.startswith("CREATE DATABASE") for s in x[2]))
check("the DDL session creates the Hive catalog first", first_ddl[2][0].startswith("CREATE CATALOG IF NOT EXISTS `cyberlake`")
      and "'catalog-type' = 'hive'" in first_ddl[2][0])
seed = [x for x in calls if x[0] == "produce" and x[1] == "ti.updates"]
check("default indicators published through the Kafka client path", len(seed) == 1, seed)

# A source gains an attribute: Flink adds the column.
dns = dict(console.defaults.SOURCES["dns"])
f = {"topic": dns["topic"], "format": dns["format"], "pattern": dns["pattern"], "json_columns": dns["json_columns"],
     "event_class": dns["event_class"], "attr_count": str(len(dns["attributes"]) + 1), "rule_count": "0"}
f.update({f"map_{k}": v for k, v in dns["mappings"].items()})
for i, a in enumerate(dns["attributes"] + [{"name": "query_len", "type": "INT", "expr": "CHAR_LENGTH(`query`)"}]):
    f.update({f"attr_name_{i}": a["name"], f"attr_type_{i}": a["type"], f"attr_expr_{i}": a["expr"]})
expect("save dns with a new attribute (no Trino re-score check)", c.post("/sources/dns", data=f, follow_redirects=True),
       contains="Saved source dns")
c.post("/deploy", data={"job_name": "cyber.pipeline.dns", "keep_state": "on"})
alters = [st for x in calls if x[0] == "flink" for st in x[2] if st.startswith("ALTER TABLE")]
check("the new attribute becomes an ALTER TABLE through Flink",
      "ALTER TABLE `cyberlake`.`cyber_scored`.`dns` ADD (`query_len` INT)" in alters, alters)

for path in ("/explore", "/ondemand"):
    expect(f"{path} explains it needs a SQL engine", c.get(path, follow_redirects=True),
           contains="Not available in the cdp profile yet")
for path in ("/intel/apply", "/maintenance", "/dash/rebuild"):
    expect(f"POST {path} refused with a note", c.post(path, follow_redirects=True), contains="Not available in the cdp profile")
expect("publish an indicator", c.post("/intel/add", data={"type": "ip", "indicator": "203.0.113.66", "tag": "c2",
                                                           "severity": "high", "start_ts": "", "end_ts": "", "op": "upsert"},
                                      follow_redirects=True), contains="Published")

print()
print("FAILED: " + ", ".join(fail) if fail else "Console smoke test (cdp profile) passed.")
sys.exit(1 if fail else 0)
