"""The cdp deployment profile (deployment.py): Kafka, HBase and the Hive Metastore Iceberg
catalog of a CDP cluster, and tables created by Flink instead of Trino.
pip install pytest; pytest tests/test_cdp_profile.py
"""
import os
import re
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import defaults  # noqa: E402
import deployment  # noqa: E402
import sqlgen  # noqa: E402

CDP_ENV = {"CYBER_PROFILE": "cdp", "KAFKA_BOOTSTRAP": "kafka1:9092,kafka2:9092",
           "HBASE_ZK_QUORUM": "zk1:2181,zk2:2181", "HIVE_METASTORE_URI": "thrift://hms:9083",
           "ICEBERG_WAREHOUSE": "hdfs://nn:8020/warehouse/tablespace/external/hive",
           "SCHEMA_REGISTRY_URL": "http://sr:7788/api/v1/confluent"}


@pytest.fixture
def cdp():
    before = deployment.current()
    d = deployment.use(deployment.load(CDP_ENV))
    yield d
    deployment.use(before)


def everything(d=None):
    """Every statement the pipeline, archive, profiles and threat-intel ingest run."""
    out = []
    for name, cfg in defaults.SOURCES.items():
        cfg = dict(cfg, archive={"enabled": True})
        out += sqlgen.pipeline_job(name, cfg, defaults.RULES) + sqlgen.archive_job(name, cfg)
    for name, p in defaults.PROFILES.items():
        out += sqlgen.profile_job(dict(p, name=name))
    return out + sqlgen.ti_ingest_job()


# ── Settings ──────────────────────────────────────────────────────────────────

def test_oss_is_the_default_and_unchanged():
    d = deployment.load({})
    assert d.name == "oss" and d.lakehouse_sql and d.dashboards and d.database_prefix == ""
    assert d.catalog_options["catalog-type"] == "rest" and d.kafka_bootstrap == "redpanda:9092"


def test_cdp_needs_its_endpoints():
    with pytest.raises(ValueError, match="KAFKA_BOOTSTRAP, HIVE_METASTORE_URI, ICEBERG_WAREHOUSE"):
        deployment.load({"CYBER_PROFILE": "cdp"})
    with pytest.raises(ValueError, match="oss or cdp"):
        deployment.load({"CYBER_PROFILE": "hdp"})


def test_cdp_settings():
    d = deployment.load(dict(CDP_ENV, KAFKA_PROPERTIES="security.protocol=SASL_PLAINTEXT; sasl.mechanism=GSSAPI",
                             HIVE_CONF_DIR="/etc/hive/conf", DATABASE_PREFIX="soc_"))
    assert d.cdp and not d.lakehouse_sql and not d.dashboards
    assert d.kafka_properties == {"security.protocol": "SASL_PLAINTEXT", "sasl.mechanism": "GSSAPI"}
    assert d.catalog_options == {"type": "iceberg", "catalog-type": "hive", "uri": "thrift://hms:9083",
                                 "warehouse": CDP_ENV["ICEBERG_WAREHOUSE"], "hive-conf-dir": "/etc/hive/conf"}
    assert d.database_prefix == "soc_" and d.hbase_znode_parent == "/hbase"


# ── Generated SQL ─────────────────────────────────────────────────────────────

def test_catalog_is_the_hive_metastore(cdp):
    (ddl,) = sqlgen.catalog_ddl()
    assert ddl.startswith("CREATE CATALOG IF NOT EXISTS `cyberlake` WITH (")
    assert "'catalog-type' = 'hive'" in ddl and "'uri' = 'thrift://hms:9083'" in ddl
    assert "lakekeeper" not in ddl and "s3." not in ddl


def test_tables_live_in_prefixed_hive_databases(cdp):
    assert sqlgen.flink_table("scored.proxy") == "`cyberlake`.`cyber_scored`.`proxy`"
    assert sqlgen.flink_table(sqlgen.PROFILES_TABLE) == "`cyberlake`.`cyber_profiles`.`all_profiles`"
    s = "\n".join(sqlgen.pipeline_job("proxy", defaults.SOURCES["proxy"], defaults.RULES))
    assert "INSERT INTO `cyberlake`.`cyber_scored`.`proxy`" in s and "cyber_parsed" not in s


def test_every_job_uses_the_cluster_not_the_docker_stack(cdp):
    s = "\n".join(everything())
    for docker in ("redpanda", "lakekeeper", "minio", "zookeeper:2181", "s3."):
        assert docker not in s, docker
    assert "'properties.bootstrap.servers' = 'kafka1:9092,kafka2:9092'" in s
    assert "'zookeeper.quorum' = 'zk1:2181,zk2:2181'" in s and "'zookeeper.znode.parent' = '/hbase'" in s
    # Sources, parse, enrich, score, profiles and the archive are all generated; and no
    # statement reaches for Trino or PostgreSQL.
    assert "'connector' = 'jdbc'" not in s


def test_kafka_security_properties_reach_every_kafka_table():
    before = deployment.current()
    try:
        deployment.use(deployment.load(dict(CDP_ENV, KAFKA_PROPERTIES="security.protocol=SASL_SSL")))
        stmts = [st for st in everything() if "'connector' = 'kafka'" in st]
        assert stmts and all("'properties.security.protocol' = 'SASL_SSL'" in st for st in stmts)
    finally:
        deployment.use(before)


def test_hbase_table_and_connector_are_configurable():
    before = deployment.current()
    try:
        deployment.use(deployment.load(dict(CDP_ENV, HBASE_TABLE="cyber:enrichment", HBASE_CONNECTOR="hbase-2.6")))
        ddl = sqlgen.hbase_enrichment_ddl()
        assert "'connector' = 'hbase-2.6'" in ddl and "'table-name' = 'cyber:enrichment'" in ddl
    finally:
        deployment.use(before)


# ── Tables created by Flink ───────────────────────────────────────────────────

def test_flink_creates_databases_then_tables(cdp):
    tables = sqlgen.source_tables("proxy", dict(defaults.SOURCES["proxy"], archive={"enabled": True}))
    ddl = sqlgen.flink_table_ddl(tables)
    assert ddl[:2] == ["CREATE DATABASE IF NOT EXISTS `cyberlake`.`cyber_raw`",
                       "CREATE DATABASE IF NOT EXISTS `cyberlake`.`cyber_scored`"]
    scored = next(x for x in ddl if "`cyber_scored`.`proxy`" in x)
    assert scored.startswith("CREATE TABLE IF NOT EXISTS `cyberlake`.`cyber_scored`.`proxy` (")
    assert "`ts` TIMESTAMP(6)" in scored and "`cyberscore` DOUBLE" in scored and "raw_line" not in scored
    assert scored.endswith("PARTITIONED BY (`dt`)\nWITH ('format-version' = '2')")
    # The column list is exactly what the pipeline INSERTs, in the same order.
    cols = re.findall(r"^  `(\w+)` ", scored, re.M)
    assert cols == [n for n, _ in tables["scored.proxy"][0]]


def test_profile_table_partitioned_by_profile(cdp):
    (key, (cols, parts)), = sqlgen.profiles_tables().items()
    ddl = sqlgen.flink_create_table(key, cols, parts)
    assert "PARTITIONED BY (`profile`)" in ddl and "`value` DOUBLE" in ddl and "`window_start` TIMESTAMP(6)" in ddl


def test_history_table_unpartitioned(cdp):
    ddl = sqlgen.flink_create_table(sqlgen.HISTORY, sqlgen.HISTORY_COLUMNS, False)
    assert "PARTITIONED BY" not in ddl and "`cyber_threatintel`.`indicator_history`" in ddl


def test_new_attribute_becomes_one_alter(cdp):
    cols = sqlgen.source_tables("dns", defaults.SOURCES["dns"])["scored.dns"][0]
    existing = {n for n, _ in cols}
    assert sqlgen.flink_add_columns("scored.dns", cols, existing) == []
    assert sqlgen.flink_add_columns("scored.dns", cols + [("query_len", "INT"), ("x", "STRING")], existing) == [
        "ALTER TABLE `cyberlake`.`cyber_scored`.`dns` ADD (`query_len` INT, `x` STRING)"]


def test_oss_profile_restored_after_cdp_tests():
    assert deployment.current().name == "oss"
    assert sqlgen.flink_table("scored.proxy") == "`cyberlake`.`scored`.`proxy`"


def test_cdp_without_hbase_skips_the_live_lookup():
    # A cluster with no HBase service (found on a second node): pipelines run with ti_* NULL,
    # threat-intel ingest keeps the Iceberg history only.
    before = deployment.current()
    try:
        d = deployment.use(deployment.load({
            "CYBER_PROFILE": "cdp", "KAFKA_BOOTSTRAP": "k:9092",
            "HIVE_METASTORE_URI": "thrift://hms:9083", "ICEBERG_WAREHOUSE": "hdfs://nn/w"}))
        assert not d.hbase
        pipe = "\n".join(sqlgen.pipeline_job("proxy", defaults.SOURCES["proxy"], defaults.RULES))
        assert "hbase" not in pipe.lower() and "CAST(NULL AS STRING) AS ti_tag" in pipe
        ti = sqlgen.ti_ingest_job()
        assert "hbase" not in "\n".join(ti).lower() and ti[-1].startswith("INSERT INTO")
    finally:
        deployment.use(before)
