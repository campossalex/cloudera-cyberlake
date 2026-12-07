"""The Grafana serving model (sqlgen.dashboards_job, DASH_TABLES, dash_ddl) and the Iceberg
maintenance statements (sqlgen.maintenance_sql).
pip install pytest; pytest tests/test_dashboards.py
"""
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import sqlgen  # noqa: E402


def job():
    return sqlgen.dashboards_job()


def test_reads_every_scored_topic_the_profiles_topic_and_ti_updates():
    s = "\n".join(job())
    assert "'topic-pattern' = 'scored\\..*'" in s
    assert "'topic' = 'profiles'" in s and "'topic' = 'ti.updates'" in s
    assert s.count("'properties.group.id' = 'cyberlake.dashboards'") == 3
    assert "WATERMARK FOR `ts` AS `ts` - INTERVAL '0 00:00:30' DAY TO SECOND" in s
    assert sqlgen.DASHBOARDS_SETTINGS == {"table.exec.source.idle-timeout": "30 s"}


def test_one_jdbc_sink_per_table_upserting_on_its_key():
    stmts = job()
    for name, (fields, pk, _) in sqlgen.DASH_TABLES.items():
        ddl = next(x for x in stmts if x.startswith(f"CREATE TEMPORARY TABLE `dash_{name}`"))
        assert f"'table-name' = 'dash.{name}'" in ddl and "'connector' = 'jdbc'" in ddl
        assert "'url' = 'jdbc:postgresql://catalog-db:5432/cyber'" in ddl
        assert f"PRIMARY KEY ({', '.join(f'`{k}`' for k in pk)}) NOT ENFORCED" in ddl
    assert all(pk for _, pk, _ in sqlgen.DASH_TABLES.values())     # every write is idempotent


def test_rollups_use_one_minute_group_windows():
    body = job()[-1]
    assert body.startswith("EXECUTE STATEMENT SET")
    assert body.count("INSERT INTO") == len(sqlgen.DASH_TABLES)
    # Group windows, not window TVFs: those need managed memory, ~8 MB a slot here.
    assert "TABLE(TUMBLE(" not in body
    assert body.count("GROUP BY TUMBLE(ts, INTERVAL '0 00:01:00' DAY TO SECOND)") == 4
    assert "COUNT(*) FILTER (WHERE cyberscore >= 70)" in body
    assert "CROSS JOIN UNNEST(SPLIT(score_details, ',')) AS r(rule)" in body
    for _, hi, label in sqlgen.SCORE_BANDS:
        assert f"WHEN cyberscore <= {hi} THEN '{label}'" in body


def test_indicator_changes_keyed_by_kafka_message():
    s = "\n".join(job())
    assert "`kafka_offset` BIGINT METADATA FROM 'offset' VIRTUAL" in s
    assert sqlgen.DASH_TABLES["indicator_changes"][1] == ["kafka_partition", "kafka_offset"]
    assert "CASE WHEN op = 'expire' THEN LOCALTIMESTAMP" in s


def test_every_insert_matches_its_table():
    body = job()[-1].split("BEGIN\n", 1)[1].rsplit(";\nEND", 1)[0]
    for ins in body.split(";\n"):
        name = re.match(r"INSERT INTO `dash_(\w+)`", ins).group(1)
        select = ins.split("\n", 1)[1]
        select_list = select.split("\nFROM ", 1)[0][len("SELECT "):]
        depth, parts, cur = 0, [], ""
        for ch in select_list:
            depth += ch == "("
            depth -= ch == ")"
            if ch == "," and depth == 0:
                parts.append(cur)
                cur = ""
            else:
                cur += ch
        parts.append(cur)
        assert len(parts) == len(sqlgen.DASH_TABLES[name][0]), name


def test_postgres_ddl():
    ddl = sqlgen.dash_ddl()
    assert ddl[0] == "CREATE SCHEMA IF NOT EXISTS dash"
    ev = next(x for x in ddl if "dash.events_minute (" in x)
    assert '"minute" timestamp NOT NULL' in ev and '"events" bigint' in ev
    assert 'PRIMARY KEY ("minute", "source")' in ev
    ic = next(x for x in ddl if "dash.indicator_changes (" in x)
    assert "applied_at timestamp" in ic and '"kafka_offset" bigint NOT NULL' in ic
    assert any("dash.retro_runs" in x for x in ddl)
    assert any(x.startswith("CREATE INDEX IF NOT EXISTS events_minute_minute") for x in ddl)
    assert all("IF NOT EXISTS" in x for x in ddl)


def test_retention():
    sql = sqlgen.dash_retention_sql(7)
    assert 'DELETE FROM dash.events_minute WHERE "minute" < now() - make_interval(days => 7)' in sql
    assert any('dash.profiles WHERE "window_start"' in x for x in sql)
    assert not any("indicator" in x for x in sql)      # threat-intel history is kept


def test_maintenance_statements():
    sql = sqlgen.maintenance_sql("scored.proxy")
    t = '"cyberlake"."scored"."proxy"'
    assert sql == [f"ALTER TABLE {t} EXECUTE optimize(file_size_threshold => '32MB')",
                   f"ALTER TABLE {t} EXECUTE expire_snapshots(retention_threshold => '1h')",
                   f"ALTER TABLE {t} EXECUTE remove_orphan_files(retention_threshold => '1h')"]


def _select_columns(select):
    head = re.split(r'\s+FROM\s+"cyberlake"', select, 1)[0].strip()[len("SELECT "):]
    depth, parts, cur = 0, [], ""
    for ch in head:
        depth += ch == "("
        depth -= ch == ")"
        if ch == "," and depth == 0:
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    return parts + [cur]


def test_flink_marks_live_tags_live():
    body = job()[-1]
    ti = next(i for i in body.split(";\n") if "INSERT INTO `dash_ti_minute`" in i)
    assert "'LIVE', COUNT(*)" in ti
    assert "ti_status" in sqlgen.DASH_TABLES["ti_minute"][1]


def test_lake_rebuild_queries_match_the_tables():
    where = sqlgen.retro_minutes_where("scored.proxy", "2026-12-01 11:03:27.000000")
    assert where == ("date_trunc('minute', ts) IN (SELECT DISTINCT date_trunc('minute', ts) FROM "
                     "\"cyberlake\".\"scored\".\"proxy\" WHERE modified_ts = TIMESTAMP '2026-12-01 11:03:27.000000')")
    qs = sqlgen.lake_rollup_queries("scored.proxy", where, "2026-12-01 11:10:00")
    assert set(qs) == {"events_minute", "scores_minute", "rules_minute", "ti_minute", "high_events"}
    for table, q in qs.items():
        assert len(_select_columns(q)) == len(sqlgen.DASH_TABLES[table][0]), table
        assert "ts < TIMESTAMP '2026-12-01 11:10:00'" in q and where in q
    # A CANCELLED tag stays a record in ti_minute but is no longer a hit in events_minute.
    assert "count_if(ti_tag IS NOT NULL AND COALESCE(ti_status, '') <> 'CANCELLED')" in qs["events_minute"]
    assert "COALESCE(ti_status, 'LIVE')" in qs["ti_minute"]
    assert sqlgen.since_where("2026-11-24 00:00:00") == "ts >= TIMESTAMP '2026-11-24 00:00:00'"
