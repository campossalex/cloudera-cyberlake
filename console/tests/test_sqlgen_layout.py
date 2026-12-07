"""The lakehouse layout in sqlgen: one schema per pipeline stage in the catalog cyberlake,
tables named by key "<stage>.<name>", and every generated name quoted.
pip install pytest; pytest tests/test_sqlgen_layout.py
"""
import os
import re
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import defaults  # noqa: E402
import sqlgen  # noqa: E402

SOURCES = defaults.SOURCES


def test_names_are_quoted_for_flink_and_trino():
    # RAW is a reserved word in Flink SQL: unquoted, cyberlake.raw.proxy does not parse.
    assert sqlgen.flink_table("raw.proxy") == "`cyberlake`.`raw`.`proxy`"
    assert sqlgen.trino_table("scored.dns") == '"cyberlake"."scored"."dns"'
    assert sqlgen.trino_create_schema("raw") == 'CREATE SCHEMA IF NOT EXISTS "cyberlake"."raw"'


def test_source_tables_one_per_stage():
    proxy = sqlgen.source_tables("proxy", SOURCES["proxy"])        # archive on
    assert set(proxy) == {"raw.proxy", "scored.proxy"}   # raw: the archive; profiles have their own table
    dns = sqlgen.source_tables("dns", SOURCES["dns"])              # no archive
    assert set(dns) == {"scored.dns"}
    assert sqlgen.STAGES == ["raw", "scored", "profiles", "threatintel", "ondemand"]   # no parsed, no enriched
    assert sqlgen.PROFILES_TABLE == "profiles.all_profiles"
    assert sqlgen.ondemand_key("r1") == "ondemand.r1"
    assert sqlgen.HISTORY == "threatintel.indicator_history"


@pytest.mark.parametrize("name", ["all_sources", "history", "snapshots", "files"])
def test_source_names_reserved_by_the_layout(name):
    with pytest.raises(sqlgen.ConfigError):
        sqlgen.check_source_name(name)


def test_ordinary_source_name_accepted():
    assert sqlgen.check_source_name("firewall") == "firewall"


def every_statement():
    out = list(sqlgen.ti_ingest_job())
    for n, c in SOURCES.items():
        out += sqlgen.pipeline_job(n, c, defaults.RULES) + sqlgen.archive_job(n, c)
        out += [sqlgen.trino_create_table(k, cols, p) for k, (cols, p) in sqlgen.source_tables(n, c).items()]
        out.append(sqlgen.rescore_check(n, c, defaults.RULES))
    for n, p in defaults.PROFILES.items():
        out += sqlgen.profile_job(dict(p, name=n))
    out += [sqlgen.trino_create_table(k, cols, p) for k, (cols, p) in sqlgen.profiles_tables().items()]
    out += sqlgen.ondemand_job("r1", "2026-11-30 10:00", "2026-11-30 11:00", SOURCES)
    out += sqlgen.retro_statements("2026-11-30 12:00:00.000000", SOURCES, defaults.RULES)
    out += sqlgen.trino_views(SOURCES, {f"scored.{n}" for n in SOURCES})
    return out


def test_no_statement_uses_the_old_flat_layout():
    # Old flat names; parsed_view, profile_key, profile_out and profile_rows are a view, a
    # column, a sink and a view.
    old = re.compile(r"lakehouse|enrichment_history|\b(events|archive|xprofile|ondemand)_[a-z0-9]|\bparsed_(?!view)[a-z0-9]|\bprofile_(?!key|out|rows)[a-z0-9]")
    assert not [m.group(0) for st in every_statement() for m in old.finditer(st)]


def test_every_iceberg_target_is_a_quoted_stage_table():
    for st in every_statement():
        for target in re.findall(r"(?:INSERT INTO|MERGE INTO|^UPDATE|CREATE TABLE IF NOT EXISTS|CREATE OR REPLACE VIEW) (\S+)", st, re.M):
            if target in ("scored_out", "profile_out", "hbase_enrichment"):
                continue                       # Kafka and HBase temporary tables
            assert re.fullmatch(r'(`cyberlake`\.`[a-z]+`\.`[a-z0-9_]+`|"cyberlake"\."[a-z]+"\."[a-z0-9_]+")', target), target
            stage = target.split(".")[1].strip('`"')
            assert stage in sqlgen.STAGES, target


def test_one_view_over_every_scored_table():
    (view,) = sqlgen.trino_views(SOURCES, {"scored.proxy", "scored.dns"})
    assert view.startswith('CREATE OR REPLACE VIEW "cyberlake"."scored"."all_sources"')
    assert '"scored"."proxy"' in view and '"scored"."dns"' in view
    assert '"scored"."netflow"' not in view          # no table yet: its pipeline was never deployed


def test_event_id_comes_from_the_kafka_record_not_uuid():
    # UUID() ran once per branch of the statement set: parsed, enriched and scored.<source>
    # each got a different id for one event, and no table joined another on event_id.
    for name, cfg in defaults.SOURCES.items():
        stmts = "\n".join(sqlgen.pipeline_job(name, cfg, defaults.RULES))
        assert "UUID()" not in stmts
        assert "`kafka_offset` BIGINT METADATA FROM 'offset' VIRTUAL" in stmts
        assert ("CAST(CONCAT(kafka_topic, '-', CAST(kafka_partition AS STRING), '-', CAST(kafka_offset AS STRING))"
                " AS STRING) AS `event_id`") in stmts
        assert "`kafka_topic` STRING METADATA FROM 'topic' VIRTUAL" in stmts
    # An older configuration that still maps event_id is ignored.
    old = dict(defaults.SOURCES["proxy"], mappings=dict(defaults.SOURCES["proxy"]["mappings"], event_id="UUID()"))
    assert "UUID()" not in sqlgen.parse_select("proxy", old, "raw_proxy")
    assert "event_id" not in {n for n, _ in defaults.MAPPED_FIELDS}
