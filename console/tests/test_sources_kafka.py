"""How sources read Kafka: one topic or a pattern, event ids with the topic, consumer group
and client names, and the Avro source (avro-confluent, schema registry).
pip install pytest; pytest tests/test_sources_kafka.py
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import defaults  # noqa: E402
import deployment  # noqa: E402
import sqlgen  # noqa: E402

IOT = defaults.SOURCES["iot_devices"]


def joined(stmts):
    return "\n".join(stmts)


# ── One topic or a pattern ────────────────────────────────────────────────────

def test_source_topic():
    assert sqlgen.source_topic("proxy", {"topic": "raw.proxy"}) == {"topic": "raw.proxy"}
    assert sqlgen.source_topic("iot", {"topic": "", "topic_pattern": r"iot_devices\..*"}) == {"pattern": r"iot_devices\..*"}


@pytest.mark.parametrize("cfg, message", [
    ({"topic": "a", "topic_pattern": "b.*"}, "not both"),
    ({"topic": "", "topic_pattern": ""}, "not both"),
    ({"topic_pattern": "iot_devices.(("}, "topic pattern"),
])
def test_source_topic_refused(cfg, message):
    with pytest.raises(sqlgen.ConfigError, match=message):
        sqlgen.source_topic("x", cfg)


def test_a_pattern_source_reads_every_matching_topic():
    s = joined(sqlgen.pipeline_job("iot_devices", IOT, defaults.RULES))
    assert "'topic-pattern' = 'iot_devices\\..*'" in s and "'topic' =" not in s.split("scored_out")[0]
    assert "'scan.topic-partition-discovery.interval' = '1 min'" in s


def test_event_id_names_the_topic_so_it_is_unique_across_topics():
    assert sqlgen.event_id_expr() == ("CONCAT(kafka_topic, '-', CAST(kafka_partition AS STRING), '-', "
                                      "CAST(kafka_offset AS STRING))")
    s = joined(sqlgen.pipeline_job("iot_devices", IOT, defaults.RULES))
    assert "`kafka_topic` STRING METADATA FROM 'topic' VIRTUAL" in s


def test_archive_stores_topic_and_event_id_to_join_scored_events():
    names = [n for n, _ in sqlgen.ARCHIVE_COLUMNS]
    assert names == ["kafka_ts", "kafka_topic", "kafka_partition", "kafka_offset", "event_id", "raw_value", "dt"]
    insert = sqlgen.archive_job("proxy", defaults.SOURCES["proxy"])[-1]
    assert sqlgen.event_id_expr() in insert and "kafka_topic, kafka_partition, kafka_offset" in insert


# ── Kafka names ───────────────────────────────────────────────────────────────

def test_group_ids():
    assert sqlgen.group_id("pipeline", "proxy") == "cyberlake.pipeline.proxy"
    assert sqlgen.group_id("ti-ingest") == "cyberlake.ti-ingest"
    before = deployment.current()
    try:
        deployment.use(deployment.load({"KAFKA_GROUP_PREFIX": "soc.prod"}))
        assert sqlgen.group_id("profile", "p1") == "soc.prod.profile.p1"
    finally:
        deployment.use(before)


@pytest.mark.parametrize("stmts, group", [
    (lambda: sqlgen.pipeline_job("proxy", defaults.SOURCES["proxy"], defaults.RULES), "cyberlake.pipeline.proxy"),
    (lambda: sqlgen.archive_job("proxy", defaults.SOURCES["proxy"]), "cyberlake.archive.proxy"),
    (lambda: sqlgen.profile_job(dict(defaults.PROFILES["pair_bytes_5m"], name="pair_bytes_5m")),
     "cyberlake.profile.pair_bytes_5m"),
    (lambda: sqlgen.ti_ingest_job(), "cyberlake.ti-ingest"),
    (lambda: sqlgen.dashboards_job(), "cyberlake.dashboards"),
    (lambda: sqlgen.parse_preview("dns", defaults.SOURCES["dns"]), "cyberlake.preview.dns"),
])
def test_every_kafka_source_has_a_named_group_and_client(stmts, group):
    s = joined(stmts())
    assert f"'properties.group.id' = '{group}'" in s and f"'properties.client.id.prefix' = '{group}'" in s
    assert "cyber-" not in s                       # the old ad-hoc names


def test_sources_resume_from_their_group_else_earliest():
    # Found live: without these, a new group fails with NoOffsetForPartitionException.
    src = sqlgen.ti_ingest_job()[1]
    assert "'scan.startup.mode' = 'group-offsets'" in src and "'properties.auto.offset.reset' = 'earliest'" in src
    sink = next(st for st in sqlgen.pipeline_job("proxy", defaults.SOURCES["proxy"], defaults.RULES)
                if st.startswith("CREATE TEMPORARY TABLE `scored_out`"))
    assert "scan.startup.mode" not in sink and "auto.offset.reset" not in sink


def test_sinks_name_their_producer():
    assert "'properties.client.id' = 'cyberlake.pipeline.proxy'" in joined(
        sqlgen.pipeline_job("proxy", defaults.SOURCES["proxy"], defaults.RULES))
    assert "'properties.client.id' = 'cyberlake.profile.pair_bytes_5m'" in joined(
        sqlgen.profile_job(dict(defaults.PROFILES["pair_bytes_5m"], name="pair_bytes_5m")))


# ── The Avro source ───────────────────────────────────────────────────────────

def test_avro_source_reads_with_the_schema_registry():
    raw = sqlgen.pipeline_job("iot_devices", IOT, defaults.RULES)[1]
    assert raw.startswith("CREATE TEMPORARY TABLE `raw_iot_devices`")
    assert "'format' = 'avro-confluent'" in raw and "'avro-confluent.url' = 'http://redpanda:8081'" in raw
    assert "temperature DOUBLE" in raw and "bytes_out BIGINT" in raw


def test_avro_source_needs_a_registry():
    before = deployment.current()
    try:
        deployment.use(deployment.load({"SCHEMA_REGISTRY_URL": ""}))
        with pytest.raises(sqlgen.ConfigError, match="SCHEMA_REGISTRY_URL"):
            sqlgen.pipeline_job("iot_devices", IOT, defaults.RULES)
    finally:
        deployment.use(before)


def test_iot_source_maps_the_envelope_and_keeps_the_channel():
    s = joined(sqlgen.pipeline_job("iot_devices", IOT, defaults.RULES))
    assert "CAST(device_ip AS STRING) AS `src_ip`" in s and "CAST(device_id AS STRING) AS `host_name`" in s
    assert "CAST(SPLIT_INDEX(kafka_topic, '.', 1) AS STRING) AS `channel`" in s
    assert "temperature > 80" in s                  # its own rule


def test_avro_archive_stores_the_record_as_json_text():
    stmts = sqlgen.archive_job("iot_devices", IOT)
    assert any("'format' = 'avro-confluent'" in st for st in stmts)
    view = next(st for st in stmts if st.startswith("CREATE TEMPORARY VIEW raw_archive"))
    assert "JSON_OBJECT(KEY 'ts' VALUE `ts`" in view and "KEY 'firmware' VALUE `firmware`" in view


def test_column_names():
    assert sqlgen.column_names("ts STRING, a ROW<x INT, y INT>, `b` INT, m MAP<STRING, INT>") == ["ts", "a", "b", "m"]


def test_cdp_reads_avro_with_clouderas_own_registry_format():
    # Upstream avro-confluent clashes with CSA's flink-avro on the classpath (NoSuchMethodError,
    # found live); CSA's avro-cloudera reads the same Confluent-framed records by schema name.
    before = deployment.current()
    try:
        deployment.use(deployment.load({
            "CYBER_PROFILE": "cdp", "KAFKA_BOOTSTRAP": "k:9092", "HBASE_ZK_QUORUM": "zk:2181",
            "HIVE_METASTORE_URI": "thrift://hms:9083", "ICEBERG_WAREHOUSE": "hdfs://nn/w",
            "SCHEMA_REGISTRY_URL": "http://sr:7788/api/v1/confluent"}))
        raw = sqlgen.pipeline_job("iot_devices", IOT, defaults.RULES)[1]
        assert "'format' = 'avro-cloudera'" in raw and "avro-confluent" not in raw
        assert "'avro-cloudera.schema-name' = 'iot_devices.sensors-value'" in raw
        assert "'avro-cloudera.properties.schema.registry.url' = 'http://sr:7788/api/v1'" in raw
        assert any("'format' = 'avro-cloudera'" in st for st in sqlgen.archive_job("iot_devices", IOT))
        no_name = dict(IOT, schema_name="")              # a pattern source has no <topic>-value default
        with pytest.raises(sqlgen.ConfigError, match="schema name"):
            sqlgen.pipeline_job("iot_devices", no_name, defaults.RULES)
    finally:
        deployment.use(before)


def test_avro_schema_name_defaults_to_the_topic_subject():
    assert sqlgen.avro_schema_name("x", {"format": "avro", "topic": "iot.one"}) == "iot.one-value"
    assert sqlgen.avro_schema_name("x", {"format": "avro", "topic": "", "topic_pattern": "a.*", "schema_name": "s"}) == "s"
    assert sqlgen.avro_schema_name("x", {"format": "json", "topic": "t"}) is None
    d = deployment.load({"SCHEMA_REGISTRY_URL": "http://sr:7788/api/v1/confluent/"})
    assert d.registry_native_url == "http://sr:7788/api/v1"
