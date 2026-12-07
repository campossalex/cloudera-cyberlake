"""The Threat intel page's lists built from ti.updates (tiview.py).
pip install pytest; pytest tests/test_tiview.py
"""
import os
import sys
from datetime import datetime

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import tiview  # noqa: E402

T0 = 1796320000000       # 2026-12-03 ... UTC, in ms


def msg(i, **v):
    base = {"ref_id": f"ti_{i}", "type": "domain", "indicator": "home.com", "tag": "malware",
            "severity": "medium", "start_ts": "2026-12-03 17:17:00", "end_ts": "", "op": "upsert"}
    base.update(v)
    return (T0 + i * 1000, base)


def test_history_newest_first_with_every_version():
    history, _ = tiview.build([msg(1), msg(2), msg(3, indicator="evil.org")])
    assert [r[1] for r in history] == ["ti_3", "ti_2", "ti_1"]
    assert isinstance(history[0][0], datetime) and history[0][2:5] == ["domain", "evil.org", "malware"]
    assert len(history[0]) == 10          # the page's columns: ingested … op, applied


def test_live_keeps_the_newest_version_per_indicator_like_hbase():
    _, live = tiview.build([msg(1, severity="low"), msg(2, severity="high"), msg(3, type="ip", indicator="1.2.3.4")])
    assert list(live) == ["domain:home.com", "ip:1.2.3.4"]
    assert live["domain:home.com"]["e:ref_id"] == "ti_2" and live["domain:home.com"]["e:severity"] == "high"


def test_expire_ends_the_indicator_when_published():
    history, live = tiview.build([msg(1), msg(2, op="expire")])
    ended = tiview._when(T0 + 2000).strftime("%Y-%m-%d %H:%M:%S")
    assert live["domain:home.com"]["e:end_ts"] == ended and history[0][7] == ended and history[0][8] == "expire"


def test_skips_what_the_ingest_job_skips():
    history, live = tiview.build([msg(1, type="url"), msg(2, indicator=""), (T0, "not json"), msg(3)])
    assert [r[1] for r in history] == ["ti_3"] and list(live) == ["domain:home.com"]


def test_limit():
    history, _ = tiview.build([msg(i) for i in range(80)], limit=50)
    assert len(history) == 50 and history[0][1] == "ti_79"
