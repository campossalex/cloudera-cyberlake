"""Smoke test of the console against a real PostgreSQL, with Flink, Trino, Redpanda and
HBase replaced by fakes that record what the console asks of them.

Every page is rendered and every action posted once. Run with pgserver installed
(pip install pgserver), or set CONSOLE_DB to an existing database.
"""
import os
import re
import sys
import tempfile
from datetime import datetime

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

if "CONSOLE_DB" not in os.environ:
    import pgserver
    pg = pgserver.get_server(tempfile.mkdtemp(), cleanup_mode="stop")
    os.environ["CONSOLE_DB"] = pg.get_uri()

import app as console  # noqa: E402
import clients  # noqa: E402

calls = []
RUNNING = {}
TABLES = {}          # table key ("stage.name") -> set of columns, as Trino would report them


def table_key(name):
    """"cyberlake"."scored"."proxy" -> scored.proxy"""
    catalog, stage, table = (p.strip('"') for p in name.split("."))
    assert catalog == "cyberlake", name
    return f"{stage}.{table}"


def fake_run_script(statements, settings=None, timeout=120):
    calls.append(("flink", settings or {}, statements))
    name = (settings or {}).get("pipeline.name", "query")
    jid = f"job{len(calls):04d}"
    RUNNING[name] = jid
    if statements and statements[-1].lstrip().startswith("SELECT"):
        return ["event_id", "ts"], [["e1", "2026-11-30 12:00:00"]], None
    return [], [], jid


def fake_trino(sql, max_rows=500):
    calls.append(("trino", sql))
    s = sql.strip()
    if s.startswith("CREATE TABLE IF NOT EXISTS"):
        table = table_key(s.split()[5])
        cols = [l.strip().split('"')[1] for l in s.splitlines()[1:] if l.strip().startswith('"')]
        TABLES.setdefault(table, set(cols))
    elif s.startswith("ALTER TABLE"):
        parts = s.split()
        TABLES[table_key(parts[2])].add(parts[5].strip('"'))
    if "$files" in s:      # 40 files before this table's optimize, 3 after
        stage, name = re.search(r'"cyberlake"\."(\w+)"\."(\w+)\$files"', s).groups()
        done = any(c[0] == "trino" and f'"{stage}"."{name}" EXECUTE optimize' in c[1] for c in calls)
        return ["n"], [[3 if done else 40]]
    if "ts < TIMESTAMP" in s and "FROM \"cyberlake\".\"scored\"" in s:   # rollup rebuild
        src = re.search(r'"scored"\."(\w+)"', s).group(1)
        m = datetime(2026, 11, 30, 11, 0)
        if "count_if(cyberscore" in s:
            return [], [[m, src, 10, 2, 2, 500, 3]]
        if "UNNEST" in s:
            return [], [[m, src, "threat_intel_hit", 2]]
        if "COALESCE(ti_status, 'LIVE')" in s:
            return [], [[m, src, "ti_1", "malware", "high", "10.0.0.23", "MODIFIED", 2]]
        if "event_id" in s:
            return [], [[f"e-{src}", m, src, "10.0.0.23", "1.2.3.4", "x.com", 443, "allow", 90.0, "threat_intel_hit", "malware"]]
        return [], [[m, src, "70-100", 2]]
    if "count(*)" in s and "log_apply_ts IS NULL" in s:
        return ["n"], [[2]]
    if "GROUP BY 1" in s:
        return ["s", "n"], [["MODIFIED", 7]]
    return ["ts", "ref_id"], [["2026-11-30 12:00:00", "ti_1"]]


def fake_validate(statements):
    calls.append(("validate", statements))
    if any("qtype = 'TXT'" in s for s in statements) and any("raw_netflow" in s for s in statements):
        raise clients.ServiceError("Column 'qtype' not found in any table")


clients.run_script = fake_run_script
clients.validate = fake_validate
clients.jobs = lambda: [{"jid": j, "name": n, "state": "RUNNING", "start-time": 1} for n, j in RUNNING.items()]
clients.active_job = lambda name: next(({"jid": j} for n, j in RUNNING.items() if n == name), None)


def fake_stop(jid, timeout=90):
    for n, j in list(RUNNING.items()):
        if j == jid:
            del RUNNING[n]
    return "file:///tmp/flink-checkpoints/savepoints/sp-1"


clients.stop_with_savepoint = fake_stop
clients.cancel = lambda jid: fake_stop(jid)
clients.trino_query = fake_trino
clients.trino_tables = lambda: set(TABLES)
clients.trino_columns = lambda table: TABLES.get(table, set())
clients.produce = lambda topic, values: calls.append(("produce", topic, values)) or {}
clients.hbase_scan = lambda table, limit=1000: {"domain:zhuodashufa.com": {"e:tag": "malware"}}

console.store.init()
c = console.app.test_client()
fail = []


def expect(label, resp, code=200, contains=None, absent=None):
    body = resp.get_data(as_text=True)
    wanted = [contains] if isinstance(contains, str) else (contains or [])      # one string or all of a list
    ok = resp.status_code == code and all(w in body for w in wanted) and (absent is None or absent not in body)
    print(("  ok   " if ok else "  FAIL ") + label + ("" if ok else f" -> {resp.status_code} {body[:400]}"))
    if not ok:
        fail.append(label)
    return body


def check(label, cond, detail=""):
    print(("  ok   " if cond else "  FAIL ") + label + ("" if cond else f": {detail}"))
    if not cond:
        fail.append(label)


for path, text in [("/", "Get started"), ("/pipelines", "cyber.pipeline.dns"), ("/sources", "raw.dns"), ("/sources/proxy", "http_method"),
                   ("/sources/dns", "query_name"), ("/rules", "threat_intel_hit"), ("/profiles", "pair_bytes_5m"), ("/profiles/pair_bytes_5m", 'name="key_fields" value="dst_ip" checked'),
                   ("/intel", "Publish"), ("/ondemand", "New request"), ("/explore", "scored.all_sources"),
                   ("/audit", "save"), ("/sql/cyber.pipeline.proxy", "EXECUTE STATEMENT SET"),
                   ("/sql/cyber.archive.proxy", "`cyberlake`.`raw`.`proxy`"), ("/sql/cyber.profile.host_activity_5m", "scored"),
                   ("/diagram", "Show switched-off stages")]:
    expect(f"GET {path}", c.get(path), contains=text)
graph = c.get("/api/diagram").get_json()
ids = {n["id"] for n in graph["nodes"]}
check("diagram graph: every enabled stage, joined to its topics and tables",
      {"job:cyber.pipeline.dns", "job:cyber.ti-ingest", "kafka:raw.dns", "hbase:enrichment", "iceberg:scored.dns"} <= ids
      and any(e["kind"] == "lookup" for e in graph["edges"]) and graph["groups"][-1] == "shared", sorted(ids)[:8])
one = c.get("/api/diagram?source=dns").get_json()
check("diagram single-source view: dns and the shared parts it uses",
      one["source"] == "dns" and one["groups"] == ["dns", "shared"] and "hbase:enrichment" in {n["id"] for n in one["nodes"]}
      and not any(n["group"] in ("proxy", "netflow") for n in one["nodes"]) and "proxy" in one["sources"], one["groups"])
expect("diagram page preselects the source", c.get("/diagram?source=dns"), contains='value="dns" selected')
check("diagram ignores an unknown source", c.get("/api/diagram?source=nope").get_json()["source"] is None)

# Deploy everything: shared ingest first, each source's enabled jobs, multi-source profiles last.
expect("deploy everything", c.post("/deploy", data={"keep_state": "on", "scope": "all"}, follow_redirects=True),
       contains="started job")
order = [s["pipeline.name"] for kind, s, *_ in calls if kind == "flink"]
print("     deploy order:", order)
check("deploy order", order[:7] == ["cyber.ti-ingest", "cyber.pipeline.dns", "cyber.pipeline.iot_devices",
                                    "cyber.archive.iot_devices", "cyber.profile.iot_device_bytes_5m",
                                    "cyber.pipeline.netflow", "cyber.profile.netflow_host_score_1m"]
      and order[7:9] == ["cyber.pipeline.proxy", "cyber.archive.proxy"]
      and set(order[9:12]) == {"cyber.profile.proxy_host_1m", "cyber.profile.proxy_domain_bytes_5m",
                               "cyber.profile.proxy_dst_clients_15m"}
      and set(order[12:14]) == {"cyber.profile.host_activity_5m", "cyber.profile.pair_bytes_5m"}
      and order[14:] == ["cyber.dashboards"], order)
dash = [x for x in calls if x[0] == "flink" and x[1].get("pipeline.name") == "cyber.dashboards"][0]
check("the dashboards job reads every scored topic and writes PostgreSQL",
      dash[1].get("table.exec.source.idle-timeout") == "30 s" and any("'connector' = 'jdbc'" in st for st in dash[2]))
with console.store.conn() as cx:
    dash_tables = {r["tablename"] for r in cx.execute("SELECT tablename FROM pg_tables WHERE schemaname = 'dash'")}
    grafana_ok = cx.execute("SELECT has_table_privilege('grafana', 'dash.events_minute', 'SELECT') AS ok").fetchone()["ok"]
check("schema dash created with every table, readable by grafana",
      set(console.sqlgen.DASH_TABLES) | set(console.sqlgen.DASH_CONSOLE_TABLES) <= dash_tables and grafana_ok, dash_tables)
check("tables created through Trino before the jobs, one schema per stage, one profile table",
      {"scored.proxy", "scored.dns", "scored.iot_devices", "raw.proxy", "raw.iot_devices", "profiles.all_profiles",
       "threatintel.indicator_history"}
      <= set(TABLES) and not any(t.startswith("profiles.") and t != "profiles.all_profiles" for t in TABLES),
      sorted(TABLES))
check("the profile table names profile, sources, key and value next to the fixed aggregates",
      {"profile", "sources", "key_field", "profile_key", "aggregation", "field", "value", "window_size", "lateness",
       "events", "ti_hits"} <= TABLES["profiles.all_profiles"], sorted(TABLES["profiles.all_profiles"]))
check("each stage's schema created first",
      {f'CREATE SCHEMA IF NOT EXISTS "cyberlake"."{s}"' for s in ("raw", "scored", "profiles", "threatintel")}
      <= {x[1] for x in calls if x[0] == "trino"})
check("no archive table for a source without an archive", "raw.dns" not in TABLES)
check("views created over all sources",
      any(x[0] == "trino" and 'VIEW "cyberlake"."scored"."all_sources"' in x[1] for x in calls)
      and not any(x[0] == "trino" and ('"parsed"' in x[1] or '"enriched"' in x[1]) for x in calls))
generated = [st for x in calls if x[0] == "flink" for st in x[2]] + [x[1] for x in calls if x[0] == "trino"]
old_layout = re.compile(r"lakehouse|enrichment_history|\b(events(?!_minute)|archive|xprofile|ondemand)_[a-z0-9]|\bparsed_(?!view)[a-z0-9]|\bprofile_(?!key|out|rows)[a-z0-9]|\bprofile\.(proxy|netflow|dns)\b|cyber-(pipeline|profile|archive|ti-ingest|dashboards|preview)")
check("no statement uses an old layout",
      not [st for st in generated if old_layout.search(st)],
      [m.group(0) for st in generated for m in old_layout.finditer(st)][:5])
def flink_sql(job):
    x = [x for x in calls if x[0] == "flink" and x[1].get("pipeline.name") == job][-1]
    return x[1], "\n".join(x[2])
for job, idle in [("cyber.profile.host_activity_5m", True), ("cyber.profile.pair_bytes_5m", True),
                  ("cyber.profile.proxy_host_1m", False)]:
    settings, _ = flink_sql(job)
    check(f"{job}: idle timeout only when it reads several sources",
          (settings.get("table.exec.source.idle-timeout") == "30 s") == idle, settings)
_, pair = flink_sql("cyber.profile.pair_bytes_5m")
check("composite key over two sources: a topic list, both keys, one topic out",
      "'topic' = 'scored.proxy;scored.netflow'" in pair and "'src_ip+dst_ip' AS key_field" in pair
      and "'topic' = 'profiles'" in pair)
seeded = [x for x in calls if x[0] == "produce" and x[1] == "ti.updates"]
check("the first TI ingest deploy publishes the default indicators",
      len(seeded) == 1 and [r["indicator"] for r in seeded[0][2]] == [i["indicator"] for i in console.defaults.INDICATORS]
      and all(r["op"] == "upsert" and r["start_ts"] and r["end_ts"] == "" for r in seeded[0][2]), seeded)
c.post("/deploy", data={"job_name": "cyber.ti-ingest", "keep_state": "on"})
check("a later TI ingest deploy does not publish them again",
      len([x for x in calls if x[0] == "produce" and x[1] == "ti.updates"]) == 1)
expect("pipelines shows running stages and 'off' ones", c.get("/pipelines"), contains="RUNNING")
expect("restart one pipeline from savepoint", c.post("/deploy", data={"job_name": "cyber.pipeline.proxy",
                                                                     "keep_state": "on"}, follow_redirects=True),
       contains="from savepoint")


def source_form(name, overrides=None, attrs=None):
    p = dict(console.defaults.SOURCES[name])
    f = {"topic": p["topic"], "format": p["format"], "pattern": p["pattern"], "json_columns": p["json_columns"],
         "event_class": p["event_class"]}
    f.update({f"map_{k}": v for k, v in p["mappings"].items()})
    attrs = attrs if attrs is not None else p["attributes"]
    f["attr_count"] = str(len(attrs))
    for i, a in enumerate(attrs):
        f.update({f"attr_name_{i}": a["name"], f"attr_type_{i}": a["type"], f"attr_expr_{i}": a["expr"]})
    f["rule_count"] = str(len(p["rules"]))
    for i, r in enumerate(p["rules"]):
        f.update({f"rule_name_{i}": r["name"], f"rule_condition_{i}": r["condition"], f"rule_score_{i}": str(r["score"]),
                  f"rule_enabled_{i}": "on"})
    if p["archive"]["enabled"]:
        f["archive_enabled"] = "on"
    f.update(overrides or {})
    return f


# A new attribute on dns: saved as v2, then the redeploy adds the column through Trino.
dns_attrs = console.defaults.SOURCES["dns"]["attributes"] + [{"name": "query_len", "type": "INT",
                                                             "expr": "CHAR_LENGTH(`query`)"}]
expect("save dns with a new attribute", c.post("/sources/dns", data=source_form("dns", {"archive_enabled": "on"},
                                                                                  dns_attrs), follow_redirects=True),
       contains="Saved source dns v2")
expect("pipelines flags dns as changed", c.get("/pipelines"), contains="changed since deploy")
c.post("/deploy", data={"job_name": "cyber.pipeline.dns", "keep_state": "on"})
check("new attribute added as a column", "query_len" in TABLES["scored.dns"], sorted(TABLES["scored.dns"]))
c.post("/deploy", data={"job_name": "cyber.archive.dns", "keep_state": "on"})
check("archive switched on for dns creates its table and job", "raw.dns" in TABLES and "cyber.archive.dns" in RUNNING)

# Switching the archive off again stops its job on the next deploy.
c.post("/sources/dns", data=source_form("dns", None, dns_attrs))
c.post("/deploy", data={"job_name": "cyber.archive.dns", "keep_state": "on"})
check("archive switched off stops its job", "cyber.archive.dns" not in RUNNING, sorted(RUNNING))

# Profiles: their own pages; each its own job; a removed or old-layout job is stopped.
def profile_form(**kw):
    f = {"sources": ["proxy"], "key_fields": ["src_ip"], "window": "30", "window_unit": "s", "lateness": "10",
         "lateness_unit": "s", "aggregation": "COUNT", "field": "", "enabled": "on"}
    f.update(kw)
    return {k: v for k, v in f.items() if v is not None}

expect("source page has + Add buttons", c.get("/sources/proxy"),
       contains=['data-add-row="attr"', 'data-add-row="rule"'], absent='data-add-row="prof"')
expect("a source's Profiles tab lists the profiles reading it, ANY included", c.get("/sources/proxy"),
       contains=["proxy_host_1m", "pair_bytes_5m", "host_activity_5m", 'form="new-profile"'], absent="netflow_host_score_1m")
expect("new profile from a source page opens the editor with the source chosen",
       c.post("/profiles/new", data={"name": "proxy_30s", "source": "proxy"}, follow_redirects=True),
       contains=['value="proxy" class="one-source" checked', "cyber.profile.proxy_30s"])
expect("refuse a bad profile name", c.post("/profiles/new", data={"name": "Bad Name"}, follow_redirects=True),
       contains="lowercase")
expect("save a 30-second profile", c.post("/profiles/proxy_30s", data=profile_form(), follow_redirects=True),
       contains="Saved profile proxy_30s v1")
saved = console.store.latest(console.store.conn(), "profiler", "proxy_30s")["proxy_30s"]["body"]
check("the form's units become seconds", saved["window_seconds"] == 30 and saved["lateness_seconds"] == 10, saved)
expect("COUNT drops a field sent with it",
       c.post("/profiles/proxy_30s", data=profile_form(field="byte_count"), follow_redirects=True), contains="v2")
check("COUNT stored without a field",
      console.store.latest(console.store.conn(), "profiler", "proxy_30s")["proxy_30s"]["body"]["field"] == "")
expect("ANY with another source collapses to ANY",
       c.post("/profiles/proxy_30s", data=profile_form(sources=["ANY", "dns"]), follow_redirects=True), contains="v3")
check("stored as ANY", console.store.latest(console.store.conn(), "profiler", "proxy_30s")["proxy_30s"]["body"]["sources"] == ["ANY"])
for label, kw, msg in [("a 4-second window", {"window": "4"}, "5 seconds to 24 hours"),
                       ("SUM on a text field", {"aggregation": "SUM", "field": "domain"}, "numeric field"),
                       ("no key field", {"key_fields": None}, "at least one key field"),
                       ("no source", {"sources": None}, "at least one source")]:
    expect(f"refuse {label}", c.post("/profiles/proxy_30s", data=profile_form(**kw)), contains=msg)
expect("save it back on proxy", c.post("/profiles/proxy_30s", data=profile_form(), follow_redirects=True), contains="v4")
c.post("/deploy", data={"job_name": "cyber.profile.proxy_30s", "keep_state": "on"})
settings, s30 = flink_sql("cyber.profile.proxy_30s")
check("a 30-second profile tumbles 30 seconds and says so", "INTERVAL '0 00:00:30' DAY TO SECOND" in s30
      and "'30s' AS window_size" in s30 and "'10s' AS lateness" in s30 and "'topic' = 'profiles'" in s30
      and "'topic' = 'scored.proxy'" in s30 and "cyberlake.profile.proxy_30s" in s30)
expect("pipelines lists it under proxy with its summary", c.get("/pipelines"), contains="COUNT by src_ip, 30s (lateness 10s)")
# A deploy Flink refuses must leave the running job running (found live: the old job was
# stopped first, the new SQL refused, and the stage was left with no job).
real_validate = clients.validate
def refuse(statements):
    raise clients.ServiceError("Interval field value exceeds precision")
clients.validate = refuse
before = RUNNING.get("cyber.profile.proxy_30s")
expect("a refused redeploy reports Flink's error", c.post("/deploy", data={"job_name": "cyber.profile.proxy_30s",
       "keep_state": "on"}, follow_redirects=True), contains="exceeds precision")
check("a refused redeploy leaves the running job running", RUNNING.get("cyber.profile.proxy_30s") == before
      and before is not None, RUNNING.get("cyber.profile.proxy_30s"))
expect("saving a profile Flink refuses is refused", c.post("/profiles/proxy_30s", data=profile_form()),
       contains="exceeds precision")
clients.validate = real_validate

expect("switch the profile off", c.post("/profiles/proxy_30s", data=profile_form(enabled=None), follow_redirects=True),
       contains="v5")
c.post("/deploy", data={"keep_state": "on", "scope": "all"})
check("deploy everything stops a switched-off profile", "cyber.profile.proxy_30s" not in RUNNING
      and "cyber.profile.proxy_host_1m" in RUNNING, sorted(RUNNING))

# Jobs no profile produces: the old per-source and cross-source layouts, still running.
for old in ("cyber.profile.proxy.src_ip_1m", "cyber.profile.netflow", "cyber.xprofile.host_activity_5m"):
    RUNNING[old] = "job-" + old
expect("old-layout profile jobs listed as removed", c.get("/pipelines"),
       contains=["cyber.profile.proxy.src_ip_1m", "cyber.xprofile.host_activity_5m", "removed"])
c.post("/deploy", data={"keep_state": "on", "scope": "all"})
check("deploy everything stops them and keeps the profiles",
      not any(j.startswith("cyber.xprofile") or j in ("cyber.profile.netflow", "cyber.profile.proxy.src_ip_1m")
              for j in RUNNING) and "cyber.profile.pair_bytes_5m" in RUNNING, sorted(RUNNING))

expect("preview a source", c.post("/sources/proxy/preview", data=source_form("proxy")), contains="event_id")
expect("refuse a source with no ts mapping", c.post("/sources/proxy", data=source_form("proxy", {"map_ts": ""})),
       contains="no mapping for ts")
expect("refuse an attribute named like a built-in field",
       c.post("/sources/proxy", data=source_form("proxy", None, [{"name": "src_ip", "type": "STRING", "expr": "g3"}])),
       contains="clashes with a built-in field")
expect("new source page", c.post("/sources/new", data={"name": "auth"}, follow_redirects=True), contains="raw.auth")
for reserved in ("all_sources", "history"):
    expect(f"refuse the source name {reserved} (taken by the lakehouse layout)",
           c.post("/sources/new", data={"name": reserved}, follow_redirects=True), contains="reserved")

# count = the rows on the page; "+ Add rule" raises it, so a rule added at index 1 means count 2.
rules = {"count": "2", "name_0": "threat_intel_hit", "condition_0": "ti_tag IS NOT NULL", "score_0": "80",
         "enabled_0": "on", "name_1": "rdp", "condition_1": "dst_port = 3389", "score_1": "20", "enabled_1": "on"}
expect("save global rules", c.post("/rules", data=rules, follow_redirects=True), contains="Saved global rules v2")
check("a rule added with + Add rule is saved", [r["name"] for r in console.store.latest(console.store.conn(), "rules", "default")["default"]["body"]["rules"]] == ["threat_intel_hit", "rdp"])
expect("rules page has + Add rule", c.get("/rules"), contains='data-add-row="grule"')
bad = dict(rules, name_1="dns_txt", condition_1="qtype = 'TXT'")
expect("refuse a global rule that names one source's column", c.post("/rules", data=bad, follow_redirects=True),
       contains="in source netflow")
expect("restart all source pipelines", c.post("/deploy", data={"scope": "pipelines", "keep_state": "on"},
                                              follow_redirects=True), contains="cyber.pipeline.netflow: started")

expect("publish indicator", c.post("/intel/add", data={"type": "domain", "indicator": "ZhuoDaShuFa.com", "tag": "malware",
                                                       "severity": "high", "start_ts": "2026-11-30 10:00", "end_ts": "",
                                                       "op": "upsert"}, follow_redirects=True), contains="Published")
pub = [x for x in calls if x[0] == "produce"][-1]
check("indicator lowercased and timestamp normalized",
      pub[2][0]["indicator"] == "zhuodashufa.com" and pub[2][0]["start_ts"] == "2026-11-30 10:00:00", pub[2][0])
expect("apply retroactively", c.post("/intel/apply", follow_redirects=True), contains="to 4 source(s)")
with console.store.conn() as cx:
    runs = cx.execute("SELECT source, status, events FROM dash.retro_runs ORDER BY source").fetchall()
check("a retroactive update records its statuses for Grafana",
      [(r["source"], r["status"], r["events"]) for r in runs] == [(s, "MODIFIED", 7) for s in ("dns", "iot_devices", "netflow", "proxy")], runs)
check("the retroactive update rebuilt the minutes it changed from the lakehouse",
      any(x[0] == "trino" and "modified_ts = TIMESTAMP" in x[1] and "ti_status, 'LIVE'" in x[1] for x in calls))
with console.store.conn() as cx:
    ti = cx.execute("SELECT source, ti_status, events FROM dash.ti_minute WHERE minute = '2026-11-30 11:00' ORDER BY source").fetchall()
    ev = cx.execute("SELECT count(*) AS n FROM dash.events_minute WHERE minute = '2026-11-30 11:00'").fetchone()["n"]
check("dash.ti_minute holds the rebuilt minute with its status",
      [(r["source"], r["ti_status"], r["events"]) for r in ti] == [(n, "MODIFIED", 2) for n in ("dns", "iot_devices", "netflow", "proxy")]
      and ev == 4, ti)
expect("rebuild dashboards from the lakehouse", c.post("/dash/rebuild", follow_redirects=True),
       contains="Dashboards rebuilt from the lakehouse")
with console.store.conn() as cx:
    again = cx.execute("SELECT count(*) AS n FROM dash.ti_minute WHERE minute = '2026-11-30 11:00'").fetchone()["n"]
check("a rebuild replaces minutes instead of adding to them", again == 4, again)
expect("compact now", c.post("/maintenance", follow_redirects=True), contains="files → ")
opt = [x[1] for x in calls if x[0] == "trino" and "EXECUTE" in x[1]]
check("maintenance compacts and expires every Iceberg table, not the views",
      any('"scored"."proxy" EXECUTE optimize' in x for x in opt)
      and any("expire_snapshots(retention_threshold => '1h')" in x for x in opt)
      and not any("all_sources" in x for x in opt), opt[:3])
with console.store.conn() as cx:
    audited = cx.execute("SELECT detail FROM audit WHERE action = 'maintenance' ORDER BY id DESC LIMIT 1").fetchone()
check("maintenance is audited with file counts", audited and "scored.proxy 40→3" in audited["detail"], audited)
merges = [x[1] for x in calls if x[0] == "trino" and x[1].startswith("MERGE")]
rescores = [m for m in merges if "new_score" in m]
check("three MERGEs per source table (domain, IP, re-score)",
      len(merges) == 12 and len(rescores) == 4 and any('"cyberlake"."scored"."dns"' in m for m in rescores), len(merges))

expect("refuse too-long on-demand range", c.post("/ondemand", data={"start_ts": "2026-11-28 00:00",
                                                                    "end_ts": "2026-11-30 00:00", "sources": ["proxy"]},
                                                 follow_redirects=True), contains="at most 24 hours")
expect("request on-demand", c.post("/ondemand", data={"start_ts": "2026-11-30 10:00", "end_ts": "2026-11-30 11:00",
                                                      "sources": ["proxy", "dns"], "reason": "INC-1"},
                                   follow_redirects=True), contains="awaiting approval")
rid = console.store.conn().execute("SELECT id FROM ondemand").fetchone()["id"]
expect("approve on-demand", c.post(f"/ondemand/{rid}/approve", follow_redirects=True), contains="Flink batch job")
od = [x for x in calls if x[0] == "flink" and x[1].get("pipeline.name", "").startswith("cyber.ondemand")][-1]
check("on-demand runs in batch over the chosen sources only",
      od[2][0] == "SET 'execution.runtime-mode' = 'batch'" and "`scored`.`dns`" in od[2][-1]
      and "`scored`.`proxy`" in od[2][-1] and "`scored`.`netflow`" not in od[2][-1])
check("on-demand result table created through Trino", f"ondemand.{rid}" in TABLES)
expect("explore runs Trino", c.post("/explore", data={"sql": "SELECT * FROM scored.proxy LIMIT 5"}), contains="ti_1")
expect("stop a stage", c.post("/stop", data={"job_name": "cyber.pipeline.proxy"}, follow_redirects=True),
       contains="savepoint")
expect("audit records it all", c.get("/audit"), contains="ondemand-approve")

# Home: Recents per browser (cookie), Popular across browsers, search over every object.
home = c.get("/").get_data(as_text=True)
check("home lists what this browser opened, newest first",
      home.index('data-key="table:scored.proxy"') < home.index('data-key="source:dns"'), home[:0])
expect("home: the Explore query recorded its table; rules shown by name", c.get("/"),
       contains=['data-key="rules:default"', ">Global rules<", "Get started", "Popular in this workspace"])
fresh = console.app.test_client()
expect("a new browser has no recents", fresh.get("/"), contains="Nothing opened yet in this browser")
check("a new browser gets its own cookie", fresh.get_cookie("cyber_client") is not None
      and fresh.get_cookie("cyber_client").value != c.get_cookie("cyber_client").value)
for _ in range(40):
    fresh.get("/profiles/pair_bytes_5m")
top = fresh.get("/").get_data(as_text=True)
pop = top[top.index('id="popular-h"'):]
first = pop[pop.index('data-key="'):].split('"')[1]
check("the most opened object leads Popular, with its count",
      first == "profile:pair_bytes_5m" and "41 opens" in pop, first)
objs = c.get("/api/objects").get_json()
kinds = {o["kind"] for o in objs}
check("search covers sources, profiles, rules, jobs and tables", {"source", "profile", "rules", "job", "table"} <= kinds, kinds)
check("search links each object to its page",
      any(o["href"] == "/profiles/pair_bytes_5m" for o in objs) and any(o["href"] == "/sql/cyber.pipeline.proxy" for o in objs))
expect("every page has the sidebar and search", c.get("/rules"), contains=['class="sidebar"', 'id="search"', 'aria-current="page"'])

print()
print("FAILED: " + ", ".join(fail) if fail else "Console smoke test passed.")
sys.exit(1 if fail else 0)
