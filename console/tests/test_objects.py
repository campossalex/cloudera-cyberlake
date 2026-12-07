"""Home and search helpers (objects.py): tables an Explore query opens, and "N minutes ago".
pip install pytest; pytest tests/test_objects.py
"""
import os
import sys
from datetime import datetime, timedelta, timezone

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import objects  # noqa: E402


@pytest.mark.parametrize("sql, tables", [
    ("SELECT * FROM scored.proxy LIMIT 5", ["scored.proxy"]),
    ('SELECT * FROM "cyberlake"."raw"."dns"', ["raw.dns"]),
    ("SELECT * FROM cyberlake.profiles.all_profiles p JOIN scored.all_sources e ON true",
     ["profiles.all_profiles", "scored.all_sources"]),
    ("SELECT * FROM Scored.Proxy, scored.proxy", ["scored.proxy"]),
    ("SELECT 'scored.proxy' AS t FROM threatintel.indicator_history", ["threatintel.indicator_history"]),
    ("SELECT e.src_ip FROM scored.netflow e", ["scored.netflow"]),
    ("SELECT table_name FROM information_schema.tables", []),
    ("SELECT x.raw_value FROM raw.proxy x", ["raw.proxy"]),
])
def test_query_tables(sql, tables):
    assert objects.query_tables(sql) == tables


def test_labels_and_icons():
    assert objects.label("profile") == "Profile" and objects.icon("job") == "job"
    assert objects.display_name("rules", "default") == "Global rules"
    assert objects.display_name("source", "proxy") == "proxy"
    assert objects.icon("unknown") == "table"


@pytest.mark.parametrize("delta, text", [
    (timedelta(seconds=20), "just now"), (timedelta(minutes=1), "1 minute ago"),
    (timedelta(minutes=44), "44 minutes ago"), (timedelta(hours=1, minutes=5), "1 hour ago"),
    (timedelta(days=2), "2 days ago"), (timedelta(seconds=-5), "just now"),
])
def test_ago(delta, text):
    now = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
    assert objects.ago(now - delta, now) == text
    assert objects.ago((now - delta).replace(tzinfo=None), now) == text      # naive = UTC
