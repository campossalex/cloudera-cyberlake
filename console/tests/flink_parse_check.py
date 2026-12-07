"""Parse and validate every generated statement as the console sends it, with Flink 1.20's
own SQL parser and validator. The Kafka, HBase and Iceberg connectors are not available
offline, so each table keeps its generated schema but uses Flink's built-in filesystem
connector, and the Iceberg tables the console creates through Trino are registered from
the same specs. Everything else, the HBase lookup join and statement sets included, is
validated as generated.
"""
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import defaults  # noqa: E402
import sqlgen  # noqa: E402
from local_tables import local_key, localize  # noqa: E402
from pyflink.table import EnvironmentSettings, TableEnvironment  # noqa: E402

failures = []
FS = "'connector' = 'filesystem', 'path' = '/tmp/x', 'format' = 'json'"


def run_stage(label, stmts, tables, batch=False, expect_failure=False):
    t = TableEnvironment.create(EnvironmentSettings.in_batch_mode() if batch
                                else EnvironmentSettings.in_streaming_mode())
    t.get_config().set("table.local-time-zone", "UTC")
    parser = t._j_tenv.getParser()
    try:
        for table, columns in tables.items():
            body = ", ".join(f"`{n}` {ty}" for n, ty in columns)
            t.execute_sql(f"CREATE TEMPORARY TABLE `{table}` ({body}) WITH ({FS})")
        for s in stmts:
            if s.startswith("SET ") or s.startswith("CREATE CATALOG"):
                continue
            s = localize(s)
            if s.startswith("CREATE TEMPORARY TABLE"):
                # Same schema, built-in connector; Kafka metadata becomes file metadata.
                s = re.sub(r"\) WITH \((.|\n)*\)\s*$", f") WITH ({FS})", s)
                s = s.replace("METADATA FROM 'timestamp'", "METADATA FROM 'file.modification-time'")
                s = re.sub(r"(INT|BIGINT) METADATA FROM '(partition|offset)' VIRTUAL", r"\1", s)
                t.execute_sql(s)
            elif s.startswith("CREATE TEMPORARY VIEW"):
                t.execute_sql(s)
            else:
                parser.parse(s)        # parse + validate against the registered tables
        ok = not expect_failure
        print(("  ok   " if ok else "  FAIL ") + label + (" (should have been rejected)" if not ok else ""))
    except Exception as e:
        if expect_failure:
            print(f"  ok   {label} (rejected, as it should be)")
            return
        msg = " | ".join(l for l in str(e).splitlines() if "Exception" in l or "Caused" in l)[:700]
        print(f"  FAIL {label}: {msg or str(e)[:400]}")
        failures.append(label)
        return
    if expect_failure:
        failures.append(label)


def specs(name, cfg):
    return {local_key(k): cols for k, (cols, _) in sqlgen.source_tables(name, cfg).items()}


for name, cfg in defaults.SOURCES.items():
    run_stage(f"pipeline.{name}", sqlgen.pipeline_job(name, cfg, defaults.RULES), specs(name, cfg))
    run_stage(f"preview.{name}", sqlgen.parse_preview(name, cfg), {}, batch=True)
    run_stage(f"archive.{name}", sqlgen.archive_job(name, cfg), {f"archive_{name}": sqlgen.ARCHIVE_COLUMNS})
for name, p in defaults.PROFILES.items():
    run_stage(f"profile.{name}", sqlgen.profile_job(dict(p, name=name)),
              {local_key(sqlgen.PROFILES_TABLE): sqlgen.PROFILE_RESULT_COLUMNS})
run_stage("ti-ingest", sqlgen.ti_ingest_job(), {"enrichment_history": sqlgen.HISTORY_COLUMNS})
run_stage("dashboards", sqlgen.dashboards_job(), {})       # JDBC sinks: needs the JDBC connector JAR
scored = {f"events_{n}": specs(n, c)[f"events_{n}"] for n, c in defaults.SOURCES.items()}  # local names
run_stage("ondemand", sqlgen.ondemand_job("r20261130120000", "2026-11-30 10:00", "2026-11-30 11:00",
                                          defaults.SOURCES),
          dict(scored, enrichment_history=sqlgen.HISTORY_COLUMNS, ondemand_r20261130120000=sqlgen.ONDEMAND_COLUMNS),
          batch=True)

# A source rule may use that source's attributes, but a global rule that names one source's
# attribute breaks every other source: the validator must catch both kinds of mistake.
bad = {"rules": [{"name": "broken", "condition": "byte_count >>> 5", "score": 1, "enabled": True}]}
run_stage("pipeline with a broken rule", sqlgen.pipeline_job("netflow", defaults.SOURCES["netflow"], bad),
          specs("netflow", defaults.SOURCES["netflow"]), expect_failure=True)
wrong = {"rules": [{"name": "dns_only", "condition": "qtype = 'TXT'", "score": 1, "enabled": True}]}
run_stage("global rule naming a dns attribute, on netflow",
          sqlgen.pipeline_job("netflow", defaults.SOURCES["netflow"], wrong),
          specs("netflow", defaults.SOURCES["netflow"]), expect_failure=True)
run_stage("the same rule through attributes['qtype'], on netflow",
          sqlgen.pipeline_job("netflow", defaults.SOURCES["netflow"],
                              {"rules": [{"name": "via_map", "condition": "attributes['qtype'] = 'TXT'",
                                          "score": 1, "enabled": True}]}),
          specs("netflow", defaults.SOURCES["netflow"]))

print()
print("FAILED: " + ", ".join(failures) if failures else "All generated statements parse and validate.")
sys.exit(1 if failures else 0)
