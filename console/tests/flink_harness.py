"""Runs the console's generated Flink SQL on a local PyFlink 1.20 engine.

The Kafka, HBase and Iceberg connectors are not available offline, so each generated
statement is rewritten before it runs: Kafka sources read local files, Kafka and Iceberg
sinks become filesystem tables with the schema the console creates through Trino, and the
HBase lookup table becomes a regular table joined without FOR SYSTEM_TIME AS OF. Everything
else (parsing, attributes, enrichment validity, scoring, statement sets, windows, the
on-demand join) runs exactly as generated.

Usage:
  python ../datagen/generator.py --sample /tmp/val
  python tests/flink_harness.py /tmp/val        (needs pip install apache-flink==1.20.*)
"""
import json
import os
import re
import shutil
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import defaults  # noqa: E402
import sqlgen  # noqa: E402
from local_tables import local_key, localize  # noqa: E402
from pyflink.table import EnvironmentSettings, TableEnvironment  # noqa: E402

WORK = sys.argv[1] if len(sys.argv) > 1 else "/tmp/val"
OUT = os.path.join(WORK, "out")
shutil.rmtree(OUT, ignore_errors=True)
RAW = {"proxy": ("proxy.txt", "raw"), "netflow": ("netflow.json", "json"), "dns": ("dns.json", "json")}
failures = []


def check(name, cond, detail=""):
    print(("  ok   " if cond else "  FAIL ") + name + (f": {detail}" if detail and not cond else ""))
    if not cond:
        failures.append(name)


def env(batch=False):
    s = EnvironmentSettings.in_batch_mode() if batch else EnvironmentSettings.in_streaming_mode()
    t = TableEnvironment.create(s)
    t.get_config().set("table.local-time-zone", "UTC")
    t.get_config().set("parallelism.default", "1")
    return t


def to_file(ddl, path, fmt="json"):
    """The same table, on local files."""
    ddl = re.sub(r"\) WITH \((.|\n)*\)\s*$", ")", ddl.strip())
    extra = ", 'json.ignore-parse-errors' = 'true'" if fmt == "json" else ""
    return f"{ddl} WITH ('connector' = 'filesystem', 'path' = '{path}', 'format' = '{fmt}'{extra})"


def lake_table(t, table, columns):
    """An Iceberg table the console would create through Trino, as a local file table."""
    body = ",\n  ".join(f"`{n}` {ty}" for n, ty in columns)
    t.execute_sql(f"CREATE TEMPORARY TABLE `{table}` (\n  {body}\n) WITH ('connector' = 'filesystem', "
                  f"'path' = '{OUT}/{table}', 'format' = 'json')")


def run(t, stmts, file_sources=None, kafka_sinks=None):
    """Run a generated job's statements with the connectors swapped."""
    file_sources, kafka_sinks = file_sources or {}, kafka_sinks or {}
    for s in stmts:
        if s.startswith("SET ") or s.startswith("CREATE CATALOG"):
            continue
        s = localize(s)
        m = re.match(r"CREATE TEMPORARY TABLE `?(\w+)`?", s)
        if m and m.group(1) in file_sources:
            path, fmt = file_sources[m.group(1)]
            t.execute_sql(to_file(s, path, fmt))
        elif m and m.group(1) in kafka_sinks:
            t.execute_sql(to_file(s, kafka_sinks[m.group(1)]))
        elif m and m.group(1) == "hbase_enrichment":
            t.execute_sql(to_file(s.replace(",\n  PRIMARY KEY (rowkey) NOT ENFORCED", ""), f"{WORK}/enrichment"))
        elif s.startswith("EXECUTE STATEMENT SET"):
            ss = t.create_statement_set()
            body = s.split("BEGIN\n", 1)[1].rsplit(";\nEND", 1)[0]
            for ins in re.split(r";\n(?=INSERT INTO)", body):
                ss.add_insert_sql(ins.replace(" FOR SYSTEM_TIME AS OF t.proc", ""))
            ss.execute().wait()
        elif s.startswith("INSERT"):
            t.execute_sql(s.replace(" FOR SYSTEM_TIME AS OF t.proc", "")).wait()
        else:
            t.execute_sql(s.replace(" FOR SYSTEM_TIME AS OF t.proc", ""))


def rows(t, sql):
    with t.execute_sql(sql).collect() as it:
        return list(it)


def write_rows(path, recs):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        for r in recs:
            f.write(json.dumps(r, default=str) + "\n")


# Indicators as HBase would hold them after ti-ingest.
old = "2020-01-01 00:00:00"
write_rows(f"{WORK}/enrichment/part.json", [
    {"rowkey": "domain:zhuodashufa.com",
     "e": {"tag": "malware", "severity": "high", "ref_id": "ti_123", "start_ts": old, "end_ts": None}},
    {"rowkey": "domain:cdn-update.example.net",          # expired before every event
     "e": {"tag": "phishing", "severity": "medium", "ref_id": "ti_456",
           "start_ts": "2020-01-01 00:00:00", "end_ts": "2020-01-02 00:00:00"}},
    {"rowkey": "ip:203.0.113.66",
     "e": {"tag": "c2", "severity": "high", "ref_id": "ti_789", "start_ts": old, "end_ts": ""}},
])

# ── Pipelines: parse → enrich → score → scored table and scored.<source> topic ──
# (Avro sources need a schema registry: they are checked by the unit tests and live.)
print("pipelines")
counts = {}
for name, cfg in [(n, c) for n, c in defaults.SOURCES.items() if c["format"] != "avro"]:
    raw_file, fmt = RAW[name]
    t = env(batch=True)
    for table, (columns, _) in sqlgen.source_tables(name, cfg).items():
        lake_table(t, table, columns)
    run(t, sqlgen.pipeline_job(name, cfg, defaults.RULES),
        file_sources={f"raw_{name}": (f"{WORK}/{raw_file}", fmt)},
        kafka_sinks={"scored_out": f"{OUT}/scored/{name}"})
    n_raw = sum(1 for _ in open(f"{WORK}/{raw_file}"))
    p = rows(t, f"SELECT count(*), count(ts), count(src_ip) FROM events_{name}")[0]
    check(f"{name}: every raw event parsed, with ts and src_ip", tuple(p) == (n_raw,) * 3, p)
    attrs = [a["name"] for a in cfg["attributes"]]
    a = rows(t, f"SELECT count({attrs[0]}) FROM events_{name}")[0][0]
    check(f"{name}: attribute {attrs[0]} filled", a > 0, a)
    e = rows(t, f"SELECT count(*), count(ti_tag), max(cyberscore), min(event_class), max(event_class) FROM events_{name}")[0]
    check(f"{name}: one scored event per parsed event", e[0] == n_raw, e)
    check(f"{name}: event_class is '{cfg['event_class']}' and source is set",
          e[3] == e[4] == cfg["event_class"], e)
    counts[name] = n_raw
    with open(f"{OUT}/scored/{name}/" + os.listdir(f"{OUT}/scored/{name}")[0]) as f:
        first = json.loads(f.readline())
    check(f"{name}: scored.{name} carries the envelope and the attributes map",
          first["source"] == name and set(first["attributes"] or {}) == set(attrs), first.get("attributes"))
    if name == "proxy":
        hit = rows(t, "SELECT count(*), count(ti_tag), min(cyberscore), min(ti_status) FROM events_proxy WHERE domain = 'zhuodashufa.com'")[0]
        check("proxy: active domain indicator tags its events, score >= 90, status LIVE",
              hit[0] > 0 and hit[1] == hit[0] and hit[2] >= 90 and hit[3] == "LIVE", hit)
        exp = rows(t, "SELECT count(ti_tag) FROM events_proxy WHERE domain = 'cdn-update.example.net'")[0][0]
        check("proxy: expired indicator does not tag", exp == 0, exp)
        port = rows(t, "SELECT count(*) FROM events_proxy WHERE dst_port = 443")[0][0]
        check("proxy: dst_port derived from the URL scheme", port == n_raw, port)
        rule = rows(t, "SELECT count(*) FROM events_proxy WHERE action LIKE 'TCP_DENIED%' AND score_details NOT LIKE '%proxy_denied%'")[0][0]
        check("proxy: its own rule proxy_denied fires", rule == 0, rule)
    if name == "netflow":
        c2 = rows(t, "SELECT count(*), count(ti_tag), min(score_details) FROM events_netflow WHERE dst_ip = '203.0.113.66'")[0]
        check("netflow: IP indicator tags, and global and source rules both apply",
              c2[0] > 0 and c2[1] == c2[0] and "threat_intel_hit" in (c2[2] or ""), c2)
    if name == "dns":
        d = rows(t, "SELECT count(*), count(ti_tag) FROM events_dns WHERE query_name LIKE '%.zhuodashufa.com' OR query_name = 'zhuodashufa.com'")[0]
        check("dns: subdomain queries match the domain indicator", d[0] > 0 and d[1] == d[0], d)
        txt = rows(t, "SELECT count(*) FROM events_dns WHERE qtype = 'TXT' AND score_details NOT LIKE '%dns_txt_query%'")[0][0]
        check("dns: typed attribute qtype usable in its rules", txt == 0, txt)

# ── Archive (optional per source) ─────────────────────────────────────────────
print("archive")
cfg = defaults.SOURCES["proxy"]
t = env(batch=True)
lake_table(t, "archive_proxy", sqlgen.ARCHIVE_COLUMNS)
stmts = sqlgen.archive_job("proxy", cfg)
src = stmts[1]
# The filesystem connector has no Kafka metadata: keep the column, drop the METADATA.
src = re.sub(r"(kafka_ts TIMESTAMP_LTZ\(3\)) METADATA FROM 'timestamp' VIRTUAL", r"\1 METADATA FROM 'file.modification-time' VIRTUAL", src)
src = re.sub(r",\n  kafka_partition INT METADATA FROM 'partition' VIRTUAL,\n  kafka_offset BIGINT METADATA FROM 'offset' VIRTUAL", "", src)
t.execute_sql(to_file(src, f"{WORK}/proxy.txt", "raw"))
ins = localize(stmts[2]).replace("kafka_partition, kafka_offset", "CAST(NULL AS INT), CAST(NULL AS BIGINT)")
t.execute_sql(ins).wait()
a = rows(t, "SELECT count(*), min(raw_value) FROM archive_proxy")[0]
check("archive: every raw line stored unchanged", a[0] == counts["proxy"] and a[1].count(" ") >= 9, a)

# ── Profiles: one source, and ANY ────────────────────────────────────────────
print("profiles")
for name in defaults.SOURCES:   # interleave by time, as Kafka would deliver them
    recs = []
    for fn in os.listdir(f"{OUT}/scored/{name}"):
        recs += [json.loads(l) for l in open(f"{OUT}/scored/{name}/{fn}")]
    recs.sort(key=lambda r: r["ts"])
    write_rows(f"{OUT}/scored_sorted/{name}/part.json", recs)
allrecs = []
for name in defaults.SOURCES:
    allrecs += [json.loads(l) for l in open(f"{OUT}/scored_sorted/{name}/part.json")]
allrecs.sort(key=lambda r: r["ts"])
write_rows(f"{OUT}/scored_all/part.json", allrecs)

PT = local_key(sqlgen.PROFILES_TABLE)
t = env()
lake_table(t, PT, sqlgen.PROFILE_RESULT_COLUMNS)
run(t, sqlgen.profile_job(dict(defaults.PROFILES["proxy_host_1m"], name="proxy_host_1m")),
    file_sources={"scored_src": (f"{OUT}/scored_sorted/proxy", "json")}, kafka_sinks={"profile_out": f"{OUT}/profile_out"})
run(t, sqlgen.profile_job(dict(defaults.PROFILES["host_activity_5m"], name="host_activity_5m")),
    file_sources={"scored_src": (f"{OUT}/scored_all", "json")}, kafka_sinks={"profile_out": f"{OUT}/profile_out_any"})
t = env(batch=True)          # read the finished output, not a streaming changelog
lake_table(t, PT, sqlgen.PROFILE_RESULT_COLUMNS)
p = rows(t, f"SELECT sum(events), max(distinct_sources), sum(`value`) FROM {PT} WHERE profile = 'proxy_host_1m'")[0]
check("proxy_host_1m: windows add up to every proxy event, one source, COUNT = events",
      p[0] == counts["proxy"] and p[1] == 1 and p[2] == p[0], p)
x = rows(t, f"SELECT sum(events), max(distinct_sources), max(sources) FROM {PT} WHERE profile = 'host_activity_5m'")[0]
check("host_activity_5m (ANY): windows cover every source's events, keys seen in several sources",
      x[0] == sum(counts.values()) and x[1] == 3 and x[2] == "ANY", x)

# ── On-demand (batch join against enrichment_history) ───────────────────────
print("ondemand")
history = [
    {"ts": "2026-01-01 00:00:00", "log_apply_ts": None, "ref_id": "ti_123", "enrichment_type": "domain",
     "enrichment_key": "zhuodashufa.com", "tag": "malware", "severity": "high",
     "start_ts": "2020-01-01 00:00:00", "end_ts": None, "op": "upsert"},
    {"ts": "2026-01-02 00:00:00", "log_apply_ts": None, "ref_id": "ti_123", "enrichment_type": "domain",
     "enrichment_key": "zhuodashufa.com", "tag": "malware-v2", "severity": "high",
     "start_ts": "2020-01-01 00:00:00", "end_ts": None, "op": "upsert"},
]
write_rows(f"{OUT}/enrichment_history/part.json", history)
times = [r["ts"] for r in allrecs]
start, end = min(times)[:16], max(times)[:15] + "9"
srcs = {n: c for n, c in defaults.SOURCES.items() if c["format"] != "avro"}


def ondemand():
    shutil.rmtree(f"{OUT}/ondemand_r1", ignore_errors=True)
    t = env(batch=True)
    for n, c in srcs.items():
        cols = sqlgen.source_tables(n, c)[sqlgen.table_key(sqlgen.SCORED, n)][0]
        lake_table(t, f"events_{n}", cols)          # on-demand re-enriches the scored events
    lake_table(t, "enrichment_history", sqlgen.HISTORY_COLUMNS)
    lake_table(t, "ondemand_r1", sqlgen.ONDEMAND_COLUMNS)
    run(t, sqlgen.ondemand_job("r1", start, end, srcs))
    return t, rows(t, "SELECT count(*), count(ti_tag), max(ti_tag), count(DISTINCT source), "
                      "count(attributes) FROM ondemand_r1")[0]


t, od = ondemand()
check("ondemand: one row per scored event across the three sources", od[0] == sum(counts.values()) and od[3] == 3, od)
check("ondemand: newest version wins", od[2] == "malware-v2", od)
check("ondemand: source attributes carried as a map", od[4] == sum(counts.values()), od)
# A v3 that ends before every sample event supersedes v1 and v2: nothing is tagged.
history.append({**history[1], "ts": "2026-01-03 00:00:00", "tag": "malware-v3", "end_ts": "2020-06-01 00:00:00"})
write_rows(f"{OUT}/enrichment_history/part.json", history)
t, od = ondemand()
check("ondemand: a newer, narrower version supersedes older ones", od[1] == 0, od)

print()
print("FAILED: " + ", ".join(failures) if failures else "All Flink SQL checks passed.")
sys.exit(1 if failures else 0)
