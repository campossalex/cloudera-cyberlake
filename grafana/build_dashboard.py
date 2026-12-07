"""Builds grafana/dashboards/cyber_overview.json ("Cybersec overview") from the panel SQL
below, so the queries stay readable and reviewable here instead of escaped inside JSON.

    python3 grafana/build_dashboard.py            # write the JSON
    python3 grafana/build_dashboard.py --check    # also run every panel's query through
                                                  # Grafana (http://localhost:3000) on live data

The panels read PostgreSQL, schema `dash` (data source uid cyberdash): small per-minute
rollups the Flink job cyber.dashboards writes from the scored topics, the profiles topic and
ti.updates (see console/sqlgen.py, DASH_TABLES). Over Trino the same dashboard planned every
panel over thousands of tiny Iceberg files and got Trino OOM-killed.

Grafana's PostgreSQL macros: $__timeFilter(col), $__timeGroupAlias(col, '1m'); the dashboard
variable $source is multi-value, so `source IN ($source)`. Counts are sums over minutes.
"""
import json
import os
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "dashboards", "cyber_overview.json")
DS = {"type": "grafana-postgresql-datasource", "uid": "cyberdash"}
TIME_SERIES, TABLE = "time_series", "table"
IN_RANGE = "$__timeFilter(minute) AND source IN ($source)"
TAGGED = IN_RANGE + " AND ti_status <> 'CANCELLED'"     # ti_minute: tags that still count

panels = []
_y = 0


def row(title):
    global _y
    panels.append({"type": "row", "title": title, "collapsed": False, "panels": [],
                   "gridPos": {"x": 0, "y": _y, "w": 24, "h": 1}})
    _y += 1


def place(items, h):
    """Lay out one line of panels: [(panel, width)], widths summing to 24."""
    global _y
    x = 0
    for p, w in items:
        p["gridPos"] = {"x": x, "y": _y, "w": w, "h": h}
        x += w
        panels.append(p)
    _y += h


def panel(kind, title, sql, fmt, description="", **options):
    p = {"type": kind, "title": title, "description": description, "datasource": DS,
         "targets": [{"refId": "A", "datasource": DS, "rawSql": sql.strip(), "format": fmt,
                      "rawQuery": True, "editorMode": "code"}],
         "fieldConfig": {"defaults": {}, "overrides": []}, "options": {}}
    for k, v in options.items():
        if k == "unit":
            p["fieldConfig"]["defaults"]["unit"] = v
        elif k == "color":
            p["fieldConfig"]["defaults"]["color"] = {"mode": "fixed", "fixedColor": v}
        elif k == "thresholds":
            p["fieldConfig"]["defaults"]["thresholds"] = {"mode": "absolute", "steps": v}
        elif k == "series_name":
            pass      # a `metric` column names each series (Grafana's SQL time-series format)
        else:
            p["options"][k] = v
    return p


def stat(title, sql, description, color=None, thresholds=None):
    return panel("stat", title, sql, TABLE, description, colorMode="background", graphMode="none",
                 textMode="value", reduceOptions={"calcs": ["lastNotNull"], "fields": "", "values": False},
                 **({"color": color} if color else {}), **({"thresholds": thresholds} if thresholds else {}))


def series(title, sql, description, stack=False, fill=12):
    p = panel("timeseries", title, sql, TIME_SERIES, description, series_name=True,
              legend={"displayMode": "list", "placement": "bottom", "showLegend": True},
              tooltip={"mode": "multi", "sort": "desc"})
    p["fieldConfig"]["defaults"]["custom"] = {"drawStyle": "line", "lineWidth": 2, "fillOpacity": fill,
                                              "showPoints": "never",
                                              "stacking": {"mode": "normal" if stack else "none", "group": "A"}}
    return p


def table(title, sql, description):
    return panel("table", title, sql, TABLE, description, showHeader=True, cellHeight="sm",
                 footer={"show": False, "reducer": ["sum"], "fields": ""})


def bars(title, sql, description, unit=None):
    return panel("bargauge", title, sql, TABLE, description, displayMode="basic", orientation="horizontal",
                 valueMode="color", showUnfilled=True, namePlacement="left",
                 reduceOptions={"calcs": [], "fields": "", "values": True}, color="#5794F2",
                 **({"unit": unit} if unit else {}))


def pie(title, sql, description):
    return panel("piechart", title, sql, TABLE, description, pieType="donut",
                 reduceOptions={"calcs": [], "fields": "", "values": True},
                 legend={"displayMode": "table", "placement": "right", "showLegend": True, "values": ["value", "percent"]})


# ── Overview ──────────────────────────────────────────────────────────────────
row("Overview")
ALERT = [{"color": "green", "value": None}, {"color": "orange", "value": 1}]
NOW = "(now() AT TIME ZONE 'UTC')"          # dash timestamps are UTC, without a time zone
place([
    (stat("Events", f"SELECT COALESCE(sum(events), 0) AS events FROM dash.events_minute WHERE {IN_RANGE}",
          "Events indexed in the time range, all chosen sources.", color="blue"), 4),
    (stat("High-score events", f"SELECT COALESCE(sum(high_score), 0) AS high FROM dash.events_minute WHERE {IN_RANGE}",
          "Events with cyberscore 70 or more (a threat-intel hit alone scores 70).", thresholds=ALERT), 4),
    (stat("Threat-intel hits", f"SELECT COALESCE(sum(ti_hits), 0) AS hits FROM dash.events_minute WHERE {IN_RANGE}",
          "Events tagged by an indicator as they arrived.", thresholds=[{"color": "green", "value": None},
                                                                       {"color": "red", "value": 1}]), 4),
    (stat("Peak hosts per minute", f"""
SELECT COALESCE(max(h), 0) AS hosts FROM (
  SELECT minute, sum(hosts) AS h FROM dash.events_minute WHERE {IN_RANGE} GROUP BY minute) m""",
          "The most distinct source hosts seen in one minute (per source, added up).", color="purple"), 4),
    (stat("Active indicators", f"""
SELECT count(*) AS active FROM dash.indicators
WHERE op <> 'expire' AND (start_ts IS NULL OR start_ts <= {NOW}) AND (end_ts IS NULL OR end_ts > {NOW})""",
          "Indicators whose newest version is valid now.", color="orange"), 4),
    (stat("Changes not applied", "SELECT count(*) AS pending FROM dash.indicator_changes WHERE applied_at IS NULL",
          "Indicator changes not yet applied to past events (Threat intel → Apply retroactively).",
          thresholds=[{"color": "green", "value": None}, {"color": "yellow", "value": 1}]), 4),
], 4)

# ── Volume and score ──────────────────────────────────────────────────────────
row("Volume and score")
place([
    (series("Events per minute by source", f"""
SELECT $__timeGroupAlias(minute, '1m'), source AS metric, sum(events) AS value
FROM dash.events_minute WHERE {IN_RANGE}
GROUP BY 1, 2 ORDER BY 1""", "Indexed events per minute, one line per source.", stack=True), 12),
    (series("High-score events per minute", f"""
SELECT $__timeGroupAlias(minute, '1m'), source AS metric, sum(high_score) AS value
FROM dash.events_minute WHERE {IN_RANGE}
GROUP BY 1, 2 ORDER BY 1""", "Events scoring 70 or more, per minute and source."), 12),
], 8)
place([
    (bars("Score distribution", f"""
SELECT band AS score, sum(events) AS events
FROM dash.scores_minute WHERE {IN_RANGE}
GROUP BY 1 ORDER BY min(CASE band WHEN '0' THEN 0 WHEN '1-39' THEN 1 WHEN '40-69' THEN 2 ELSE 3 END)""",
          "How many events fall in each score band."), 8),
    (bars("Top rules fired", f"""
SELECT rule, sum(events) AS events
FROM dash.rules_minute WHERE {IN_RANGE}
GROUP BY 1 ORDER BY 2 DESC LIMIT 10""", "Scoring rules (global and per source) by the events they matched."), 8),
    (pie("Events by source", f"""
SELECT source, sum(events) AS events FROM dash.events_minute WHERE {IN_RANGE} GROUP BY 1 ORDER BY 2 DESC""",
         "Share of events per source."), 8),
], 8)
place([
    (table("Highest-scoring events", """
SELECT ts, source, src_ip, dst_ip, domain, dst_port, action, cyberscore, score_details, ti_tag
FROM dash.high_events WHERE $__timeFilter(ts) AND source IN ($source)
ORDER BY cyberscore DESC, ts DESC LIMIT 50""", "The 50 riskiest events in the range (score 70 or more)."), 24),
], 9)

# ── Threat intel ──────────────────────────────────────────────────────────────
row("Threat intel")
place([
    (series("Threat-intel hits per minute by tag", f"""
SELECT $__timeGroupAlias(minute, '1m'), ti_tag AS metric, sum(events) AS value
FROM dash.ti_minute WHERE {TAGGED}
GROUP BY 1, 2 ORDER BY 1""", "Tagged events per minute, one line per indicator tag (malware, c2...), "
                             "including past events a retroactive update tagged (MODIFIED)."), 12),
    (pie("Hits by severity", f"""
SELECT NULLIF(ti_severity, '') AS severity, sum(events) AS events
FROM dash.ti_minute WHERE {TAGGED} GROUP BY 1 ORDER BY 2 DESC""", "Tagged events by indicator severity."), 6),
    (pie("Hits by status", f"""
SELECT ti_status AS status, sum(events) AS events
FROM dash.ti_minute WHERE {IN_RANGE} GROUP BY 1 ORDER BY 2 DESC""",
         "LIVE: tagged as they arrived. MODIFIED: tagged afterwards by a retroactive update. "
         "CANCELLED: no longer inside the indicator's window (kept as a record, no longer scored)."), 6),
], 8)
place([
    (table("Most tagged hosts", f"""
SELECT src_ip AS host, sum(events) AS hits, count(DISTINCT ti_ref) AS indicators,
       string_agg(DISTINCT ti_tag, ', ') AS tags, max(minute) AS last_seen
FROM dash.ti_minute WHERE {TAGGED}
GROUP BY 1 ORDER BY 2 DESC LIMIT 15""", "Hosts reaching indicators most often."), 8),
    (table("Indicators hit", f"""
SELECT t.ti_ref AS ref, i.type || ' ' || i.indicator AS indicator, t.ti_tag AS tag,
       NULLIF(t.ti_severity, '') AS severity, sum(t.events) AS hits, count(DISTINCT t.src_ip) AS hosts,
       max(t.minute) AS last_hit
FROM dash.ti_minute t LEFT JOIN dash.indicators i ON i.ref_id = t.ti_ref
WHERE $__timeFilter(t.minute) AND t.source IN ($source) AND t.ti_status <> 'CANCELLED'
GROUP BY 1, 2, 3, 4 ORDER BY 5 DESC LIMIT 15""", "Each indicator with the events and hosts it tagged."), 8),
    (table("Indicator changes", """
SELECT received, ref_id AS ref, op, type, indicator, tag, severity, start_ts AS valid_from, end_ts AS valid_to,
       CASE WHEN applied_at IS NULL THEN 'pending' ELSE 'applied' END AS retroactive
FROM dash.indicator_changes ORDER BY received DESC LIMIT 25""",
           "Every published indicator version, newest first; 'pending' changes are not yet applied to past events."), 8),
], 9)

# ── Profiles ──────────────────────────────────────────────────────────────────
row("Profiles")
TOP5 = lambda profile: f"""
WITH p AS (SELECT * FROM dash.profiles WHERE profile = '{profile}' AND $__timeFilter(window_start)),
     top AS (SELECT profile_key FROM p GROUP BY 1 ORDER BY max(value) DESC LIMIT 5)
SELECT window_start AS time, profile_key AS metric, value
FROM p WHERE profile_key IN (SELECT profile_key FROM top) ORDER BY 1"""
place([
    (series("Hosts reaching the most destinations (host_activity_5m)", TOP5("host_activity_5m"),
            "Profile host_activity_5m: distinct destinations per host every 5 minutes, across every source. "
            "The five hosts with the highest peak.", fill=0), 12),
    (series("Riskiest netflow hosts (netflow_host_score_1m)", TOP5("netflow_host_score_1m"),
            "Profile netflow_host_score_1m: highest cyberscore per host every minute. The five highest.", fill=0), 12),
], 8)
place([
    (bars("Busiest domains by bytes (proxy_domain_bytes_5m)", """
SELECT profile_key AS domain, sum(value) AS bytes
FROM dash.profiles WHERE profile = 'proxy_domain_bytes_5m' AND $__timeFilter(window_start)
GROUP BY 1 ORDER BY 2 DESC LIMIT 10""", "Profile proxy_domain_bytes_5m: proxy bytes per domain.", unit="bytes"), 12),
    (table("Top host → destination pairs by bytes (pair_bytes_5m)", """
SELECT split_part(profile_key, '|', 1) AS host, split_part(profile_key, '|', 2) AS destination,
       sum(value) AS bytes, sum(events) AS events, max(distinct_sources) AS sources, max(window_end) AS last_window
FROM dash.profiles WHERE profile = 'pair_bytes_5m' AND $__timeFilter(window_start)
GROUP BY 1, 2 ORDER BY 3 DESC LIMIT 15""",
           "Profile pair_bytes_5m (composite key src_ip+dst_ip over proxy and netflow): bytes per pair."), 12),
], 9)

# Units on the byte column of the pairs table.
panels[-1]["fieldConfig"]["overrides"] = [{"matcher": {"id": "byName", "options": "bytes"},
                                           "properties": [{"id": "unit", "value": "bytes"}]}]

dashboard = {
    "uid": "cyber-overview",
    "title": "Cybersec overview",
    "description": "Events, scores, threat intel and profiles: per-minute rollups in PostgreSQL (schema dash), "
                   "written by the Flink job cyber.dashboards.",
    "tags": ["cybersec"],
    "timezone": "utc",
    "editable": True,
    "graphTooltip": 1,
    "refresh": "30s",         # rollups land when a minute closes (+30 s lateness), flushed every 5 s
    "time": {"from": "now-6h", "to": "now"},
    "timepicker": {"refresh_intervals": ["30s", "1m", "5m", "15m"]},
    "schemaVersion": 39,
    "templating": {"list": [{
        "name": "source", "label": "Source", "type": "query", "datasource": DS,
        "query": "SELECT DISTINCT source FROM dash.events_minute ORDER BY 1",
        "definition": "SELECT DISTINCT source FROM dash.events_minute ORDER BY 1",
        "multi": True, "includeAll": True, "current": {"selected": True, "text": ["All"], "value": ["$__all"]},
        "refresh": 2, "sort": 1,
    }]},
    "links": [{"title": "CyberLake console", "type": "link", "url": "http://localhost:8090/", "targetBlank": True,
               "icon": "external link"}],
    "panels": [dict(p, id=i + 1) for i, p in enumerate(panels)],
}


def check(base="http://localhost:3000"):
    """Run each panel's query through Grafana's query API, as the dashboard would, and time it."""
    var = _post(base, {"from": "now-1d", "to": "now", "queries": [
        {"refId": "V", "datasource": DS, "format": TABLE, "rawQuery": True,
         "rawSql": "SELECT DISTINCT source FROM dash.events_minute"}]})
    frames = var["results"]["V"].get("frames") or [{}]
    sources = (frames[0].get("data", {}).get("values") or [[]])[0] or ["none"]      # what "All" selects
    in_list = ", ".join(f"'{s}'" for s in sources)
    bad = 0
    for p in dashboard["panels"]:
        if p["type"] == "row":
            continue
        t = p["targets"][0]
        q = dict(t, rawSql=t["rawSql"].replace("$source", in_list))
        t0 = time.time()
        res = _post(base, {"from": "now-6h", "to": "now", "queries": [q]})["results"]["A"]
        ms = (time.time() - t0) * 1000
        rows = sum(len((f.get("data", {}).get("values") or [[]])[0] or []) for f in res.get("frames", []))
        status = "ok  " if res.get("status") == 200 and not res.get("error") else "FAIL"
        bad += status == "FAIL"
        print(f"{status} {rows:5d} rows {ms:6.0f} ms  {p['title']}" + (f"  -> {res.get('error', '')[:300]}" if status == "FAIL" else ""))
    return bad


def _post(base, body):
    req = urllib.request.Request(base + "/api/ds/query", data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        return json.load(e)


if __name__ == "__main__":
    with open(OUT, "w") as f:
        json.dump(dashboard, f, indent=2)
        f.write("\n")
    print(f"wrote {OUT}: {sum(p['type'] != 'row' for p in panels)} panels")
    if "--check" in sys.argv:
        sys.exit(1 if check() else 0)
