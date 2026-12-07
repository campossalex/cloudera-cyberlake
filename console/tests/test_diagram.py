"""The Diagram page's graph (diagram.py), from stages shaped as app.stages() builds them.
pip install pytest; pytest tests/test_diagram.py
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import diagram  # noqa: E402

SOURCES = {"proxy": {"topic": "raw.proxy"}, "dns": {"topic": "raw.dns"}}


def stage(kind, name, group, tables=(), enabled=True, state="RUNNING"):
    s = {"kind": kind, "name": name, "group": group, "enabled": enabled, "version": "v1",
         "job_name": f"cyber.{kind}.{name}" if name else f"cyber.{kind}",
         "tables": {t: None for t in tables}, "stale": False,
         "job": {"jid": "j-" + kind, "state": state} if state else None}
    return s


def pstage(name, sources, group, **kw):
    """A profile stage as app.stages() builds it: its own job, reading its sources, writing
    the one profile topic and table."""
    s = stage("profile", name, group, ["profiles.all_profiles"], **kw)
    s.update(profile=name, sources=sources, topic="profiles", summary="COUNT by src_ip, 1m (lateness 30s)")
    return s


def edges(g):
    return {(e["from"], e["to"], e["kind"]) for e in g["edges"]}


STAGES = [
    stage("ti-ingest", None, "shared", ["threatintel.indicator_history"]),
    stage("pipeline", "proxy", "proxy", ["scored.proxy"]),
    stage("archive", "proxy", "proxy", ["raw.proxy"]),
    pstage("proxy_host_1m", ["proxy"], "proxy"),
    stage("pipeline", "dns", "dns", ["scored.dns"], state="RESTARTING"),
    stage("archive", "dns", "dns", ["raw.dns"], enabled=False, state=None),
    pstage("hosts_any", ["ANY"], "shared"),
]


def test_edges_per_stage_type():
    g = diagram.build(STAGES, SOURCES)
    e = edges(g)
    p = "job:cyber.pipeline.proxy"
    assert {("kafka:raw.proxy", p, "data"), ("hbase:enrichment", p, "lookup"),
            (p, "iceberg:scored.proxy", "data"),
            (p, "kafka:scored.proxy", "data")} <= e
    assert ("kafka:raw.proxy", "job:cyber.archive.proxy", "data") in e
    pj = "job:cyber.profile.proxy_host_1m"
    assert {("kafka:scored.proxy", pj, "data"), (pj, "kafka:profiles", "data"),
            (pj, "iceberg:profiles.all_profiles", "data")} <= e
    t = "job:cyber.ti-ingest"
    assert {("kafka:ti.updates", t, "data"), (t, "hbase:enrichment", "data"),
            (t, "iceberg:threatintel.indicator_history", "data")} <= e
    # ANY reads every shown pipeline's scored topic, by pattern.
    x = "job:cyber.profile.hosts_any"
    assert {(f"kafka:scored.{s}", x, "pattern") for s in ("proxy", "dns")} <= e
    assert (x, "kafka:profiles", "data") in e and (x, "iceberg:profiles.all_profiles", "data") in e


def test_columns_groups_and_states():
    g = diagram.build(STAGES, SOURCES)
    n = {x["id"]: x for x in g["nodes"]}
    assert g["groups"] == ["dns", "proxy", "shared"]
    assert n["kafka:raw.proxy"]["col"] == "inputs" and n["hbase:enrichment"]["col"] == "inputs"
    assert n["iceberg:scored.proxy"]["col"] == "stores" and n["kafka:scored.proxy"]["col"] == "stores"
    assert n["kafka:profiles"]["col"] == "outputs" and n["kafka:profiles"]["group"] == "shared"
    assert n["iceberg:profiles.all_profiles"]["group"] == "shared"
    assert n["job:cyber.profile.proxy_host_1m"]["group"] == "proxy"          # one source: its band
    assert n["job:cyber.profile.hosts_any"]["group"] == "shared"             # ANY: the shared band
    assert n["job:cyber.pipeline.proxy"]["state"] == "running"
    assert n["job:cyber.pipeline.dns"]["state"] == "starting"
    assert len(n) == len(g["nodes"])


def test_several_profiles_share_one_topic_and_table_node():
    g = diagram.build(STAGES + [pstage("proxy_bytes_5m", ["proxy"], "proxy")], SOURCES)
    e = edges(g)
    for j in ("job:cyber.profile.proxy_host_1m", "job:cyber.profile.proxy_bytes_5m"):
        assert {("kafka:scored.proxy", j, "data"), (j, "kafka:profiles", "data"),
                (j, "iceberg:profiles.all_profiles", "data")} <= e
    ids = [x["id"] for x in g["nodes"]]
    assert ids.count("kafka:profiles") == 1 and ids.count("iceberg:profiles.all_profiles") == 1


def test_switched_off_stages_are_hidden_unless_asked():
    assert "job:cyber.archive.dns" not in {x["id"] for x in diagram.build(STAGES, SOURCES)["nodes"]}
    shown = {x["id"]: x for x in diagram.build(STAGES, SOURCES, show_off=True)["nodes"]}
    assert shown["job:cyber.archive.dns"]["state"] == "off"
    s = [stage("archive", "dns", "dns", ["raw.dns"], enabled=False, state="RUNNING")]
    assert diagram.build(s, SOURCES)["nodes"][0]["state"] == "running"


def test_job_states():
    st = lambda **kw: diagram.job_state({"enabled": True, **kw})
    assert st(job=None) == "not-deployed"
    assert st(job={"state": "FAILED"}) == "failing"
    assert st(job={"state": "FINISHED"}) == "stopped"
    assert st(job={"state": "INITIALIZING"}) == "starting"
    assert diagram.job_state({"enabled": False, "job": {"state": "FINISHED"}}) == "off"


def test_focus_on_one_source():
    extra = [pstage("dns_queries_1m", ["dns"], "dns"), pstage("dns_netflow_5m", ["dns", "netflow"], "shared")]
    g = diagram.focus(diagram.build(STAGES + extra, SOURCES), "proxy")
    ids = {n["id"] for n in g["nodes"]}
    # Its own band, and its profile with the outputs every profile shares...
    assert {"kafka:raw.proxy", "job:cyber.pipeline.proxy", "job:cyber.archive.proxy", "iceberg:scored.proxy",
            "job:cyber.profile.proxy_host_1m", "kafka:profiles", "iceberg:profiles.all_profiles"} <= ids
    # ...the shared parts it uses: HBase and the ingest feeding it; the ANY profile reading it.
    assert {"hbase:enrichment", "job:cyber.ti-ingest", "kafka:ti.updates",
            "iceberg:threatintel.indicator_history", "job:cyber.profile.hosts_any"} <= ids
    # ...and not other sources' profiles, which also write the shared outputs.
    assert "job:cyber.profile.dns_queries_1m" not in ids and "job:cyber.profile.dns_netflow_5m" not in ids
    assert not any(n["group"] == "dns" for n in g["nodes"])
    assert all(e["from"] in ids and e["to"] in ids for e in g["edges"])
    x = next(n for n in g["nodes"] if n["id"] == "job:cyber.profile.hosts_any")
    assert x["others"] == 1          # it also reads scored.dns, not drawn here


def test_focus_leaves_the_full_graph_unchanged():
    full = diagram.build(STAGES, SOURCES)
    before = [dict(n) for n in full["nodes"]]
    diagram.focus(full, "proxy")
    assert full["nodes"] == before


def test_any_ignores_pipelines_not_on_the_diagram():
    stages = [stage("pipeline", "proxy", "proxy", []), stage("pipeline", "dns", "dns", [], enabled=False, state=None),
              pstage("hosts_any", ["ANY"], "shared")]
    e = edges(diagram.build(stages, SOURCES))
    assert ("kafka:scored.proxy", "job:cyber.profile.hosts_any", "pattern") in e
    assert not any(src == "kafka:scored.dns" for src, _, _ in e)


def test_iceberg_tables_carry_their_stage_in_pipeline_order():
    n = {x["id"]: x for x in diagram.build(STAGES, SOURCES)["nodes"]}
    raw, scored = (n[f"iceberg:{s}.proxy"] for s in ("raw", "scored"))
    assert (raw["layer"], scored["layer"]) == ("raw", "scored")
    assert raw["rank"] < scored["rank"] < n["iceberg:profiles.all_profiles"]["rank"]
    assert n["iceberg:threatintel.indicator_history"]["layer"] == "threatintel"


def test_removed_profile_still_running_is_drawn_as_orphan():
    orphan = stage("profile", "old_profile", "shared", [], enabled=False)
    orphan.update(profile="old_profile", sources=[], orphan=True)
    g = diagram.build(STAGES + [orphan], SOURCES)
    node = next(x for x in g["nodes"] if x["id"] == "job:cyber.profile.old_profile")
    assert node["orphan"] and node["state"] == "running"
    assert not any(e["to"] == "job:cyber.profile.old_profile" for e in g["edges"])
