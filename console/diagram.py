"""The Diagram page's graph: every stage as a Flink job node, joined to the Kafka topics,
HBase table and Iceberg tables it reads and writes.

Pure: it takes the stages as app.stages() builds them (annotated with their newest Flink
job, as on the Pipelines page) and the source configurations, and returns JSON-ready
nodes and edges. The Iceberg tables come from each stage's own `tables`, the same ones a
deploy creates, so the diagram cannot drift from what runs.

Columns, left to right:
    inputs   raw topics, ti.updates, and HBase `enrichment` (read by every pipeline)
    ingest   pipeline, archive and threat-intel ingest jobs
    stores   what they write: scored.<source>; tables raw./scored.<source>, threatintel.indicator_history
    profile  per-source and cross-source profile jobs
    outputs  what profiles write: profile.<source> topics, profiles.<source> and profiles.cross_<name>
Rows: one band per source, then a shared band (threat intel and cross-source profiles).
"""

import deployment

COLUMNS = ["inputs", "ingest", "stores", "profile", "outputs"]
JOB_COLUMN = {"pipeline": "ingest", "archive": "ingest", "ti-ingest": "ingest", "profile": "profile",
              "dashboards": "profile"}
# Jobs whose newest run is one of these are not running: shown as stopped, not as failed.
ENDED = {"FINISHED", "CANCELED", "CANCELLED", "SUSPENDED"}
# The lakehouse stages in pipeline order (sqlgen.STAGES), for ordering Iceberg tables.
LAYER_RANK = {s: i for i, s in enumerate(["raw", "scored", "profiles", "threatintel", "ondemand"])}


def job_state(s):
    """One of: running, starting, failing, stopped, not-deployed, off."""
    job = s.get("job")
    state = (job or {}).get("state")
    if not s["enabled"] and state != "RUNNING":
        return "off"
    if not job:
        return "not-deployed"
    if state == "RUNNING":
        return "running"
    if state in ("FAILED", "FAILING"):
        return "failing"
    if state in ENDED:
        return "stopped"
    return "starting"    # CREATED, INITIALIZING, RESTARTING, RECONCILING...


def build(stages, sources, show_off=False):
    """{"columns", "groups", "nodes", "edges"} for the stages that are switched on or
    still running (every stage with show_off)."""
    nodes, edges = {}, []

    def node(id_, **fields):
        if id_ not in nodes:
            nodes[id_] = {"id": id_, **fields}
        return id_

    def kafka(topic, col, group):
        return node(f"kafka:{topic}", type="kafka", name=topic, col=col, group=group)

    def iceberg(key, col, group):
        # A table key is "<stage>.<name>" (scored.proxy): the stage orders the tables in a
        # column (raw, scored, ...) and labels the box.
        layer = key.split(".", 1)[0]
        return node(f"iceberg:{key}", type="iceberg", name=key, col=col, group=group, layer=layer,
                    rank=LAYER_RANK.get(layer, len(LAYER_RANK)))

    hbase = lambda: node("hbase:enrichment", type="hbase", name="enrichment", col="inputs", group="shared")

    def edge(src, dst, job, kind="data"):
        edges.append({"from": src, "to": dst, "job": job, "kind": kind})

    shown = [s for s in stages if show_off or s["enabled"] or (s.get("job") or {}).get("state") == "RUNNING"]
    # A profile reading ANY reads scored.* by topic pattern: the scored topics of the
    # pipelines on the diagram.
    scored_topics = [f"scored.{s['name']}" for s in shown if s["kind"] == "pipeline"]

    for s in shown:
        kind, name, group = s["kind"], s["name"], s["group"]
        job = s.get("job") or {}
        jid = node(f"job:{s['job_name']}", type="job", stage=kind, name=name, job_name=s["job_name"],
                   col=JOB_COLUMN[kind], group=group, state=job_state(s), enabled=s["enabled"],
                   flink_state=job.get("state"), jid=job.get("jid"), version=s.get("version"),
                   stale=bool(s.get("stale")), profile=s.get("profile"), orphan=bool(s.get("orphan")),
                   summary=s.get("summary"))
        tables = sorted((s.get("tables") or {}))
        cfg = sources.get(name) or {}
        if kind == "pipeline":
            if cfg.get("topic") or cfg.get("topic_pattern"):
                edge(kafka(cfg.get("topic_pattern") or cfg["topic"], "inputs", group), jid, jid,
                     "pattern" if cfg.get("topic_pattern") else "data")
            if deployment.current().hbase:
                edge(hbase(), jid, jid, "lookup")
            for t in tables:
                edge(jid, iceberg(t, "stores", group), jid)
            edge(jid, kafka(f"scored.{name}", "stores", group), jid)
        elif kind == "archive":
            if cfg.get("topic") or cfg.get("topic_pattern"):
                edge(kafka(cfg.get("topic_pattern") or cfg["topic"], "inputs", group), jid, jid,
                     "pattern" if cfg.get("topic_pattern") else "data")
            for t in tables:
                edge(jid, iceberg(t, "stores", group), jid)
        elif kind == "profile":
            # A profile reads its sources' scored topics (every pipeline's for ANY, by topic
            # pattern) and writes the one profile topic and table, shared by every profile.
            # An orphan (removed, still running) has no sources, topic or table.
            srcs = s.get("sources") or []
            if "ANY" in srcs:
                for topic in scored_topics:
                    edge(kafka(topic, "stores", topic.split(".", 1)[1]), jid, jid, "pattern")
            else:
                for src in srcs:
                    edge(kafka(f"scored.{src}", "stores", src), jid, jid)
            if s.get("topic"):
                edge(jid, kafka(s["topic"], "outputs", "shared"), jid)
            for t in tables:
                edge(jid, iceberg(t, "outputs", "shared"), jid)
        elif kind == "dashboards":
            # Every pipeline's scored topic (by pattern), the profiles topic and ti.updates,
            # into PostgreSQL (schema dash) for Grafana.
            for topic in scored_topics:
                edge(kafka(topic, "stores", topic.split(".", 1)[1]), jid, jid, "pattern")
            edge(kafka("ti.updates", "inputs", "shared"), jid, jid)
            if any(x["kind"] == "profile" for x in shown):
                edge(kafka("profiles", "outputs", "shared"), jid, jid)
            edge(jid, node("postgres:dash", type="postgres", name="dash (Grafana)", col="outputs", group="shared"), jid)
        elif kind == "ti-ingest":
            edge(kafka("ti.updates", "inputs", "shared"), jid, jid)
            if deployment.current().hbase:
                edge(jid, hbase(), jid)
            for t in tables:
                edge(jid, iceberg(t, "stores", "shared"), jid)

    return _graph(list(nodes.values()), edges)


def _graph(nodes, edges):
    present = {n["group"] for n in nodes}
    groups = sorted(g for g in present if g != "shared") + (["shared"] if "shared" in present else [])
    return {"columns": COLUMNS, "groups": groups, "nodes": nodes, "edges": edges}


def focus(graph, source):
    """One source's part of the graph: its own band, and the shared nodes connected to it
    (HBase and the ingest that feeds it, cross-source profiles reading its scored topic),
    followed through shared nodes only, never into another source's band. A cross-source
    profile gets `others`: how many other sources' topics it reads that are not drawn."""
    by_id = {n["id"]: n for n in graph["nodes"]}
    allowed = lambda nid: by_id[nid]["group"] in (source, "shared")
    keep = {n["id"] for n in graph["nodes"] if n["group"] == source}
    seeds = set(keep)
    frontier = list(keep)
    while frontier:
        nid = frontier.pop()
        if by_id[nid]["col"] == "outputs" and nid not in seeds:
            continue      # every profile writes the shared outputs: do not walk back to the others
        for e in graph["edges"]:
            for a, b in ((e["from"], e["to"]), (e["to"], e["from"])):
                if a == nid and b not in keep and allowed(b):
                    keep.add(b)
                    frontier.append(b)
    nodes = []
    for n in graph["nodes"]:
        if n["id"] in keep:
            n = dict(n)
            if n["type"] == "job" and n["stage"] == "profile":
                n["others"] = sum(1 for e in graph["edges"] if e["to"] == n["id"] and e["from"] not in keep)
            nodes.append(n)
    edges = [e for e in graph["edges"] if e["from"] in keep and e["to"] in keep]
    return _graph(nodes, edges)
