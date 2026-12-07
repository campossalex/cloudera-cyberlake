"""The Threat intel page's lists, built from the ti.updates topic itself: for deployments
where the console cannot read HBase (no REST server) or the Iceberg history (no SQL engine),
as on a CDP cluster. Pure: tested in tests/test_tiview.py.

The result mirrors what cyber.ti-ingest (sqlgen.ti_ingest_job) writes from the same topic:
HBase holds the newest version of each `<type>:<indicator>` (an expire ends it at the moment
it was published), and the history keeps every version.
"""
from datetime import datetime, timezone

TYPES = ("domain", "ip")      # what the ingest job accepts


def _when(ms):
    return datetime.fromtimestamp(ms / 1000, tz=timezone.utc).replace(tzinfo=None)


def build(messages, limit=50):
    """messages: [(kafka timestamp in ms, value dict)], oldest first, as read from the topic.
    Returns (history rows newest first, as the page's history table lays them out; live
    {rowkey: {"e:tag", "e:severity", "e:ref_id", "e:start_ts", "e:end_ts"}})."""
    history, live = [], {}
    for ms, v in messages:
        if not isinstance(v, dict) or not v.get("indicator") or v.get("type") not in TYPES:
            continue        # the ingest job skips these too
        received = _when(ms)
        end = received.strftime("%Y-%m-%d %H:%M:%S") if v.get("op") == "expire" else (v.get("end_ts") or "")
        history.append([received, v.get("ref_id"), v["type"], v["indicator"], v.get("tag"), v.get("severity"),
                        v.get("start_ts") or "", end, v.get("op"), ""])
        live[f"{v['type']}:{v['indicator']}"] = {
            "e:tag": v.get("tag") or "", "e:severity": v.get("severity") or "", "e:ref_id": v.get("ref_id") or "",
            "e:start_ts": v.get("start_ts") or "", "e:end_ts": end}
    return list(reversed(history))[:limit], dict(sorted(live.items()))
