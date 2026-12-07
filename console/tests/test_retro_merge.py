"""The retroactive update's MERGE logic, run in DuckDB on the design doc's Scenario 1.

Trino runs these statements in the stack; DuckDB accepts the same MERGE syntax, so the
logic can be checked without a cluster: pip install duckdb pytest; pytest tests/
"""
import os
import sys

import duckdb

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import defaults  # noqa: E402
import sqlgen  # noqa: E402

DUCK = {"STRING": "VARCHAR", "INT": "INTEGER", "BIGINT": "BIGINT", "DOUBLE": "DOUBLE",
        "BOOLEAN": "BOOLEAN", "TIMESTAMP(6)": "TIMESTAMP", "MAP<STRING, STRING>": "MAP(VARCHAR, VARCHAR)"}
SOURCES = {n: defaults.SOURCES[n] for n in ("proxy", "netflow")}


def create_events_table(c, name):
    cols = sqlgen.source_tables(name, SOURCES[name])[sqlgen.table_key(sqlgen.SCORED, name)][0]
    c.execute(f"CREATE TABLE scored.{name} (" + ", ".join(f'"{n}" {DUCK[t]}' for n, t in cols) + ")")


def insert(c, table, **row):
    c.execute(f"INSERT INTO {table} ({', '.join(row)}) VALUES ({', '.join('?' * len(row))})", list(row.values()))


def test_scenario_1_and_ip_indicator():
    c = duckdb.connect()
    # The stage schemas of the catalog (Trino: cyberlake.scored, cyberlake.threatintel).
    c.execute("CREATE SCHEMA scored")
    c.execute("CREATE SCHEMA threatintel")
    for n in SOURCES:
        create_events_table(c, n)
    c.execute("""CREATE TABLE threatintel.indicator_history (ts TIMESTAMP, log_apply_ts TIMESTAMP, ref_id TEXT,
      enrichment_type TEXT, enrichment_key TEXT, tag TEXT, severity TEXT, start_ts TIMESTAMP,
      end_ts TIMESTAMP, op TEXT)""")
    small, live = dict(byte_count=1000, action="TCP_MISS"), dict(ti_tag="malware", ti_severity="high", ti_ref="ti_123",
                                                                  ti_status="LIVE", cyberscore=90.0,
                                                                  score_details="threat_intel_hit,threat_intel_high")
    insert(c, "scored.proxy", event_id="a", ts="2026-05-12 10:00", domain="zhuodashufa.com", cyberscore=0.0, **small)
    insert(c, "scored.proxy", event_id="b", ts="2026-05-20 10:00", domain="zhuodashufa.com", **small, **live)
    # c: after the new end, and a large transfer: CANCELLED keeps the non-TI rule's score.
    insert(c, "scored.proxy", event_id="c", ts="2026-06-01 10:00", domain="zhuodashufa.com",
           byte_count=6000000, action="TCP_MISS", **{**live, "cyberscore": 100.0,
                                                      "score_details": "threat_intel_hit,threat_intel_high,large_transfer"})
    # b2: tagged LIVE with a different severity: a real change, so MODIFIED.
    insert(c, "scored.proxy", event_id="b2", ts="2026-05-21 10:00", domain="zhuodashufa.com", **small,
           **{**live, "ti_severity": "low", "cyberscore": 70.0, "score_details": "threat_intel_hit"})
    # g: cancelled by an earlier run and still outside the window: left alone.
    # h: cancelled earlier but back inside the new window: MODIFIED again.
    gone = {**live, "ti_status": "CANCELLED", "modified_ts": "2026-06-05 00:00", "cyberscore": 0.0, "score_details": ""}
    insert(c, "scored.proxy", event_id="g", ts="2026-06-02 10:00", domain="zhuodashufa.com", **small, **gone)
    insert(c, "scored.proxy", event_id="h", ts="2026-05-11 10:00", domain="zhuodashufa.com", **small, **gone)
    insert(c, "scored.proxy", event_id="d", ts="2026-05-20 10:00", domain="github.com", cyberscore=5.0, **small)
    insert(c, "scored.proxy", event_id="e", ts="2026-05-20 10:00", dst_ip="203.0.113.66", cyberscore=0.0, **small)
    insert(c, "scored.netflow", event_id="f", ts="2026-05-20 10:00", dst_ip="203.0.113.66", dst_port=443,
           byte_count=1000, cyberscore=0.0)
    # Applied: valid from 05-15 01:00, open-ended. Pending: 05-10 00:00 to 05-30 07:00.
    c.execute("""INSERT INTO threatintel.indicator_history VALUES
     ('2026-06-01 05:00','2026-06-01 05:30','ti_123','domain','zhuodashufa.com','malware','high','2026-05-15 01:00',NULL,'upsert'),
     ('2026-06-02 07:00',NULL,'ti_123','domain','zhuodashufa.com','malware','high','2026-05-10 00:00','2026-05-30 07:00','upsert'),
     ('2026-06-02 08:00',NULL,'ti_789','ip','203.0.113.66','c2','high','2026-05-01 00:00',NULL,'upsert'),
     ('2026-12-31 00:00',NULL,'ti_999','domain','github.com','fp','low','2020-01-01 00:00',NULL,'upsert')""")
    for st in sqlgen.retro_statements("2026-11-30 12:00:00.000000", SOURCES, defaults.RULES):
        # Statements name tables "cyberlake"."<stage>"."<table>": DuckDB has no catalog here.
        assert '"cyberlake".' in st
        c.execute(st.replace('"cyberlake".', "").replace("localtimestamp(6)", "localtimestamp"))
    cols = "event_id, ti_tag, ti_ref, ti_status, cyberscore, score_details, CAST(modified_ts AS VARCHAR)"
    rows = {r[0]: r for r in c.execute(
        f"SELECT {cols} FROM scored.proxy UNION ALL SELECT {cols} FROM scored.netflow").fetchall()}
    tagged, run = (90.0, "threat_intel_hit,threat_intel_high"), "2026-11-30 12:00:00"
    assert rows["a"][1:] == ("malware", "ti_123", "MODIFIED", *tagged, run)  # newly inside the window
    assert rows["b"][3:] == ("LIVE", *tagged, None)                         # inside, same values: untouched
    assert rows["b2"][3:] == ("MODIFIED", *tagged, run)                     # inside, severity changed
    assert rows["c"][1:] == ("malware", "ti_123", "CANCELLED", 25.0, "large_transfer", run)  # after the new end
    assert rows["g"][3:] == ("CANCELLED", 0.0, "", "2026-06-05 00:00:00")   # already cancelled: untouched
    assert rows["h"][3:] == ("MODIFIED", *tagged, run)                      # cancelled, back inside
    assert rows["d"][3:5] == (None, 5.0)                                    # its update is after the cutoff
    assert rows["e"][1:] == ("c2", "ti_789", "MODIFIED", *tagged, run)      # IP indicators too
    assert rows["f"][1:] == ("c2", "ti_789", "MODIFIED", *tagged, run)      # in every source's table
    applied = c.execute("SELECT ref_id, log_apply_ts IS NOT NULL FROM threatintel.indicator_history ORDER BY ts").fetchall()
    assert applied == [("ti_123", True), ("ti_123", True), ("ti_789", True), ("ti_999", False)]


def test_trino_condition():
    t = sqlgen.trino_condition
    assert t("CHAR_LENGTH(query_name) > 40") == "length(query_name) > 40"
    assert t("attributes['qtype'] = 'TXT'") == "element_at(attributes, 'qtype') = 'TXT'"
    assert t("attributes [ 'qtype' ] IN ('TXT', 'NULL')") == "element_at(attributes, 'qtype') IN ('TXT', 'NULL')"
    # Text inside string literals is never rewritten.
    assert t("action = 'CHAR_LENGTH(x)' AND url LIKE '%attributes[''a'']%'") == \
        "action = 'CHAR_LENGTH(x)' AND url LIKE '%attributes[''a'']%'"
    assert t("ti_tag IS NOT NULL") == "ti_tag IS NOT NULL"
