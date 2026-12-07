"""Profiles as in the toolkit's profile.json (sqlgen.check_profile, sqlgen.profile_job):
sources (one, several, ANY), key fields (composite), period, lateness, one aggregation.
pip install pytest; pytest tests/test_profiles.py
"""
import os
import re
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import defaults  # noqa: E402
import sqlgen  # noqa: E402


def profile(**kw):
    p = {"name": "p", "sources": ["proxy"], "key_fields": ["src_ip"], "window_seconds": 60,
         "lateness_seconds": 30, "aggregation": "COUNT", "field": "", "enabled": True}
    p.update(kw)
    return p


def sql(**kw):
    return "\n".join(sqlgen.profile_job(profile(**kw)))


def test_seeded_profiles_are_valid():
    for name, body in defaults.PROFILES.items():
        sqlgen.check_profile(dict(body, name=name), set(defaults.SOURCES))


# ── Sources ───────────────────────────────────────────────────────────────────

def test_one_source_reads_its_scored_topic():
    s = sql()
    assert "'topic' = 'scored.proxy'" in s and "topic-pattern" not in s
    assert sqlgen.profile_settings(profile()) == {} and sqlgen.profile_group(profile()) == "proxy"


def test_several_sources_read_a_topic_list_and_need_the_idle_timeout():
    p = profile(sources=["proxy", "netflow"])
    assert "'topic' = 'scored.proxy;scored.netflow'" in "\n".join(sqlgen.profile_job(p))
    assert sqlgen.profile_settings(p) == {"table.exec.source.idle-timeout": "30 s"}
    assert sqlgen.profile_group(p) == "shared" and sqlgen.profile_sources(p) == "proxy,netflow"


def test_any_reads_every_scored_topic_by_pattern():
    p = profile(sources=["ANY"])
    s = "\n".join(sqlgen.profile_job(p))
    assert "'topic-pattern' = 'scored\\..*'" in s and "'topic' = 'scored." not in s
    assert sqlgen.profile_settings(p) and sqlgen.profile_group(p) == "shared" and sqlgen.profile_sources(p) == "ANY"


# ── Key, period, lateness ─────────────────────────────────────────────────────

def test_composite_key():
    p = profile(key_fields=["src_ip", "dst_ip"])
    s = "\n".join(sqlgen.profile_job(p))
    assert sqlgen.profile_key_field(p) == "src_ip+dst_ip"
    assert "CONCAT_WS('|', CAST(`src_ip` AS STRING), CAST(`dst_ip` AS STRING)) AS profile_key" in s
    assert "WHERE `src_ip` IS NOT NULL AND `dst_ip` IS NOT NULL" in s
    assert "GROUP BY window_start, window_end, `src_ip`, `dst_ip`" in s
    assert "'src_ip+dst_ip' AS key_field" in s


def test_period_and_lateness():
    s = sql(window_seconds=300, lateness_seconds=90)
    assert "TUMBLE(TABLE scored_src, DESCRIPTOR(ts), INTERVAL '0 00:05:00' DAY TO SECOND)" in s
    assert "WATERMARK FOR `ts` AS `ts` - INTERVAL '0 00:01:30' DAY TO SECOND" in s
    assert "'5m' AS window_size" in s and "'90s' AS lateness" in s


def test_no_lateness_is_allowed():
    assert "WATERMARK FOR `ts` AS `ts` - INTERVAL '0 00:00:00' DAY TO SECOND" in sql(lateness_seconds=0)


# ── One aggregation per profile ───────────────────────────────────────────────

@pytest.mark.parametrize("agg, field, expr", [
    ("COUNT", "", "CAST(COUNT(*) AS DOUBLE) AS `value`"),
    ("SUM", "byte_count", "SUM(CAST(`byte_count` AS DOUBLE)) AS `value`"),
    ("MIN", "dst_port", "MIN(CAST(`dst_port` AS DOUBLE)) AS `value`"),
    ("MAX", "cyberscore", "MAX(CAST(`cyberscore` AS DOUBLE)) AS `value`"),
    ("COUNT_DISTINCT", "dst_ip", "CAST(COUNT(DISTINCT `dst_ip`) AS DOUBLE) AS `value`"),
])
def test_aggregations(agg, field, expr):
    s = sql(aggregation=agg, field=field)
    assert expr in s and f"'{agg}' AS aggregation" in s and f"'{field}' AS field" in s


def test_row_keeps_the_fixed_aggregates_and_goes_to_one_topic_and_table():
    s = sql(aggregation="SUM", field="byte_count")
    for agg in ("COUNT(*) AS events", "SUM(byte_count) AS bytes_total", "COUNT(DISTINCT dst_ip) AS distinct_dst",
                "COUNT(DISTINCT source) AS distinct_sources", "MAX(cyberscore) AS max_score", "COUNT(ti_tag) AS ti_hits"):
        assert agg in s
    assert "'topic' = 'profiles'" in s
    names = [n for n, _ in sqlgen.PROFILE_RESULT_FIELDS]
    assert f"INSERT INTO `cyberlake`.`profiles`.`all_profiles` ({', '.join(f'`{n}`' for n in names)})" in s
    assert "'proxy' AS sources" in s and "'p' AS profile" in s
    assert names[:9] == ["profile", "sources", "key_field", "profile_key", "aggregation", "field", "value",
                         "window_size", "lateness"]


def test_one_table_partitioned_by_profile():
    (key, (cols, parts)), = sqlgen.profiles_tables().items()
    assert key == "profiles.all_profiles" and parts == ["profile"]
    assert "partitioning = ARRAY['profile']" in sqlgen.trino_create_table(key, cols, parts)
    assert dict(cols)["value"] == "DOUBLE" and dict(cols)["window_start"] == "TIMESTAMP(6)"


# ── Refusals ──────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("kw, message", [
    ({"sources": []}, "at least one source"),
    ({"sources": ["ANY", "proxy"]}, "ANY already reads every source"),
    ({"sources": ["nope"]}, "no source named"),
    ({"key_fields": []}, "at least one key field"),
    ({"key_fields": ["url"]}, "key field 'url'"),
    ({"key_fields": ["src_ip", "src_ip"]}, "listed twice"),
    ({"window_seconds": 4}, "5 seconds to 24 hours"),
    ({"window_seconds": 86_401}, "5 seconds to 24 hours"),
    ({"lateness_seconds": 3601}, "0 to 1 hour"),
    ({"aggregation": "COUNT", "field": "byte_count"}, "takes no field"),
    ({"aggregation": "SUM", "field": "domain"}, "numeric field"),
    ({"aggregation": "COUNT_DISTINCT", "field": ""}, "COUNT_DISTINCT needs a field"),
    ({"aggregation": "FIRST_SEEN"}, "not available yet"),
    ({"aggregation": "AVG"}, "aggregation must be one of"),
    ({"name": "Bad Name"}, "lowercase"),
])
def test_invalid_profiles_refused(kw, message):
    with pytest.raises(sqlgen.ConfigError, match=message):
        sqlgen.check_profile(profile(**kw), {"proxy", "netflow", "dns"})


# ── Lengths and labels ────────────────────────────────────────────────────────

@pytest.mark.parametrize("seconds, label", [(30, "30s"), (60, "1m"), (90, "90s"), (900, "15m"), (0, "0s")])
def test_window_label(seconds, label):
    assert sqlgen.window_label(seconds) == label


@pytest.mark.parametrize("seconds, interval", [
    (30, "INTERVAL '0 00:00:30' DAY TO SECOND"), (300, "INTERVAL '0 00:05:00' DAY TO SECOND"),
    (7200, "INTERVAL '0 02:00:00' DAY TO SECOND"), (86_400, "INTERVAL '1 00:00:00' DAY TO SECOND")])
def test_flink_interval_takes_any_length(seconds, interval):
    # Not INTERVAL 'n' SECOND/MINUTE: two digits at most, so Flink refuses 300 SECOND or 120 MINUTE.
    assert sqlgen.flink_interval(seconds) == interval
    for n, p in defaults.PROFILES.items():
        assert not re.search(r"INTERVAL '\d{3,}' (SECOND|MINUTE)", "\n".join(sqlgen.profile_job(dict(p, name=n))))
