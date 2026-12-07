"""cyber-console: a self-service web console for the cybersec pipeline prototype.

The console owns configuration (versioned in PostgreSQL) and turns it into running Flink
jobs through the SQL Gateway and the Flink REST API, and into Iceberg tables and views
through Trino. Operators never edit files or run scripts.

Every source runs as its own set of jobs: a pipeline (parse, enrich, score, index), and an
optional archive. Profiles (the toolkit's profile.json: one, several or ANY sources) and
threat intelligence ingest are configured on their own.
"""
import os
import re
import secrets
import threading
import time
from datetime import datetime, timedelta, timezone

import requests
import trino.exceptions
from functools import wraps

from flask import Flask, flash, g, jsonify, redirect, render_template, request, url_for

import clients
import defaults
import deployment
import diagram
import objects
import tiview
import sqlgen
import store
from clients import ServiceError

app = Flask(__name__)
app.secret_key = os.environ.get("CONSOLE_SECRET", secrets.token_hex(16))

D = deployment.current()

# Links to the other UIs. The defaults are the Docker stack's (oss); on CDP only the LINK_*
# variables that are set are shown (Flink, Kafka/SMM, HBase... wherever they run).
_LINK_DEFAULTS = {
    "Grafana": "http://localhost:3000", "Flink": "http://localhost:8081", "Kafka": "http://localhost:8082",
    "MinIO": "http://localhost:9001", "Lakekeeper": "http://localhost:8181/ui", "Trino": "http://localhost:8080",
    "CloudBeaver": "http://localhost:8978", "HBase": "http://localhost:16010",
}
LINKS = {k: os.environ.get(f"LINK_{k.upper()}", "" if D.cdp else v) for k, v in _LINK_DEFAULTS.items()}
LINKS = {k: v for k, v in LINKS.items() if v}

# Errors one action reports and survives. Trino's are included: a table Trino cannot create
# must fail that stage's deploy, not answer the whole "Deploy everything" with a 500.
ERRORS = (ServiceError, sqlgen.ConfigError, requests.RequestException, ValueError, KeyError,
          trino.exceptions.TrinoQueryError, trino.exceptions.TrinoConnectionError)
KIND_LABELS = {"pipeline": "Pipeline", "archive": "Archive", "profile": "Profile",
               "ti-ingest": "Threat intel ingest", "dashboards": "Dashboards (PostgreSQL)"}


@app.context_processor
def inject():
    return {"links": LINKS, "nav": request.endpoint, "kind_labels": KIND_LABELS, "deployment": D}


def lakehouse_sql_only(view):
    """Actions built on Trino (the oss profile's query engine): retroactive update,
    on-demand enrichment, Explore, maintenance, the Grafana rollups. The cdp profile has no
    Trino yet, so they answer with a note instead."""
    @wraps(view)
    def guarded(*args, **kwargs):
        if not D.lakehouse_sql:
            flash(f"Not available in the {D.name} profile yet: it needs a SQL engine over the lakehouse "
                  "(Trino in the Docker stack; Impala on CDP is planned). Query the Iceberg tables with "
                  "Impala or Hive meanwhile.", "info")
            return redirect(url_for("home"))
        return view(*args, **kwargs)
    return guarded


# ── Who opened what (Home: Recents and Popular) ──────────────────────────────
# No login exists, so "you" is this browser: a random id in a long-lived cookie.
CLIENT_COOKIE = "cyber_client"


@app.before_request
def identify_client():
    g.client = request.cookies.get(CLIENT_COOKIE) or ""
    g.new_client = not g.client
    if g.new_client:
        g.client = secrets.token_hex(12)


@app.after_request
def remember_client(resp):
    if getattr(g, "new_client", False):
        resp.set_cookie(CLIENT_COOKIE, g.client, max_age=3 * 365 * 86400, samesite="Lax", httponly=True)
    return resp


def seen(c, kind, name):
    """Record that this browser opened an object's page."""
    store.record_view(c, g.client, kind, name)


def object_href(kind, name):
    if kind == "source":
        return url_for("source_edit", name=name)
    if kind == "profile":
        return url_for("profile_edit", name=name)
    if kind == "rules":
        return url_for("rules")
    if kind == "job":
        return url_for("show_sql", job_name=name)
    return url_for("explore", sql=f"SELECT * FROM {name} LIMIT 100")


def catalog(c, with_tables=True):
    """Every object that exists now: {(kind, name)}; tables only if Trino answered."""
    out = {("source", n) for n in store.latest(c, "source")}
    out |= {("profile", n) for n in store.latest(c, "profiler")}
    out.add(("rules", "default"))
    out |= {("job", s["job_name"]) for s in stages(c)}
    tables = clients.trino_tables() if with_tables and D.lakehouse_sql else set()
    out |= {("table", t) for t in tables}
    return out, bool(tables)


def object_rows(rows, existing, tables_known):
    """View rows -> what Home draws, dropping objects that no longer exist."""
    out = []
    for r in rows:
        key = (r["kind"], r["name"])
        if key not in existing and not (r["kind"] == "table" and not tables_known):
            continue
        out.append({"kind": r["kind"], "name": r["name"], "label": objects.label(r["kind"]),
                    "icon": objects.icon(r["kind"]), "title": objects.display_name(*key),
                    "href": object_href(*key), "key": f"{r['kind']}:{r['name']}",
                    "ago": objects.ago(r["at"]) if r.get("at") else "", "opens": r.get("opens")})
    return out


# ── Stages ───────────────────────────────────────────────────────────────────

def stages(c):
    """Every job the pipeline can run, grouped by source, with the configuration version it
    is built from and whether it is switched on."""
    sources = store.latest(c, "source")
    rules = store.latest(c, "rules", "default")["default"]
    out = [{"group": "shared", "kind": "ti-ingest", "name": None, "enabled": True, "version": "fixed",
            "sql": sqlgen.ti_ingest_job, "tables": {sqlgen.HISTORY: (sqlgen.HISTORY_COLUMNS, False)},
            "settings": {}, "edit": url_for("intel")}]
    for name, row in sorted(sources.items()):
        body, sv = row["body"], row["version"]
        tables = sqlgen.source_tables(name, body) if _compiles(name, body) else {}
        pick = lambda *stages: {k: v for k, v in tables.items() if sqlgen.split_key(k)[0] in stages}
        edit = url_for("source_edit", name=name)
        out += [
            {"group": name, "kind": "pipeline", "name": name, "enabled": True,
             "version": f"source v{sv}, rules v{rules['version']}",
             "sql": lambda b=body, n=name: sqlgen.pipeline_job(n, b, rules["body"]),
             "tables": pick(sqlgen.SCORED), "settings": {}, "edit": edit},
            {"group": name, "kind": "archive", "name": name,
             "enabled": bool((body.get("archive") or {}).get("enabled")), "version": f"source v{sv}",
             "sql": lambda b=body, n=name: sqlgen.archive_job(n, b),
             "tables": pick(sqlgen.RAW), "settings": {}, "edit": edit},
        ]
    # One stage (one Flink job, cyber.profile.<name>) per profile. A profile reading one source
    # sits with that source; one reading several, or ANY, sits with the shared stages.
    for name, row in sorted(store.latest(c, "profiler").items()):
        p = dict(row["body"], name=name)
        out.append({"group": sqlgen.profile_group(p), "kind": "profile", "name": name, "profile": name,
                    "sources": list(p.get("sources") or []), "enabled": bool(p.get("enabled")),
                    "version": f"v{row['version']}", "summary": profile_summary(p),
                    "sql": lambda p=p: sqlgen.profile_job(p), "tables": sqlgen.profiles_tables(),
                    "topic": sqlgen.PROFILES_TOPIC, "settings": sqlgen.profile_settings(p),
                    "edit": url_for("profile_edit", name=name)})
    # The rollups behind Grafana: every scored topic, the profiles topic and ti.updates
    # into PostgreSQL schema dash. Tables are created by store.ensure_dash, not Trino.
    if D.dashboards:
        out.append({"group": "shared", "kind": "dashboards", "name": None, "enabled": defaults.DASHBOARDS_ENABLED,
                    "version": "fixed", "sql": sqlgen.dashboards_job, "tables": {},
                    "settings": dict(sqlgen.DASHBOARDS_SETTINGS), "summary": "1-minute rollups for Grafana",
                    "edit": LINKS.get("Grafana") or url_for("pipelines")})
    for s in out:
        s["job_name"] = sqlgen.job_name(s["kind"], s["name"])
    return out


def _compiles(name, body):
    try:
        sqlgen.source_tables(name, body)
        return True
    except sqlgen.ConfigError:
        return False


# Deploy order for "Deploy all": shared ingest first, then each source's jobs, then the
# profiles reading several sources (or ANY), which need every source's scored topic.
def deploy_order(s):
    kinds = ["pipeline", "archive", "profile", "dashboards"]      # dashboards last: it reads the profiles topic
    return (0 if s["kind"] == "ti-ingest" else 2 if s["group"] == "shared" else 1,
            s["group"], kinds.index(s["kind"]) if s["kind"] in kinds else 0)


def profile_summary(p):
    """'SUM byte_count by src_ip+dst_ip, 5m (lateness 1m)'."""
    agg = p.get("aggregation", "")
    what = f"{agg} {p['field']}" if p.get("field") else agg
    return (f"{what} by {sqlgen.profile_key_field(p)}, {sqlgen.window_label(p.get('window_seconds') or 60)}"
            f" (lateness {sqlgen.window_label(p.get('lateness_seconds') or 0)})")


deploy_lock = threading.Lock()
# Held by the retroactive MERGEs and the Iceberg maintenance: an optimize racing a MERGE's
# row-level deletes would make one of them fail. Flink's appends are safe alongside either.
lake_lock = threading.Lock()


def ensure_tables(tables):
    """Create the Iceberg tables a job writes, through Trino, and add any columns a source
    has gained since (a new attribute). Flink jobs only ever INSERT."""
    if not tables:
        return
    if not D.lakehouse_sql:          # cdp: Flink creates them, in the Hive catalog
        clients.run_script(sqlgen.catalog_ddl() + sqlgen.flink_table_ddl(tables))
        for key, (columns, _) in tables.items():
            alter = sqlgen.flink_add_columns(key, columns, clients.flink_columns(key))
            if alter:
                try:
                    clients.run_script(sqlgen.catalog_ddl() + alter)
                except ServiceError as e:
                    raise ServiceError(f"{key} needs new columns and Flink could not add them ({e}). "
                                       f"Add them with Impala or Hive, then deploy again: {alter[0]}")
        return
    for stage in sorted({sqlgen.split_key(k)[0] for k in tables}):
        clients.trino_query(sqlgen.trino_create_schema(stage))
    for key, (columns, partitioned) in tables.items():
        clients.trino_query(sqlgen.trino_create_table(key, columns, partitioned))
        for stmt in sqlgen.trino_add_columns(key, columns, clients.trino_columns(key)):
            clients.trino_query(stmt)


def refresh_views(c):
    """Recreate the view scored.all_sources over every source whose
    tables exist."""
    if not D.lakehouse_sql:
        return
    sources = {n: r["body"] for n, r in store.latest(c, "source").items() if _compiles(n, r["body"])}
    for stmt in sqlgen.trino_views(sources, clients.trino_tables()):
        clients.trino_query(stmt)


def deploy_stage(c, s, keep_state=True):
    """Start (or restart) one stage. A stage that is switched off is stopped if running.
    Returns (job_id, savepoint), or (None, None) when the stage was only stopped."""
    existing = clients.active_job(s["job_name"])
    if not s["enabled"]:
        if existing:
            clients.stop_with_savepoint(existing["jid"])
            store.audit(c, "stop", f"{s['job_name']} (switched off)")
        return None, None
    statements = s["sql"]()
    with deploy_lock:
        ensure_tables(s["tables"])
        if s["kind"] == "dashboards":
            store.ensure_dash(c)
        savepoint = None
        if existing:
            # Have Flink plan the new SQL before stopping the running job: a statement Flink
            # refuses must fail this deploy, not leave the stage with no job at all.
            clients.validate(statements)
            if keep_state:
                savepoint = clients.stop_with_savepoint(existing["jid"])
            else:
                clients.cancel(existing["jid"])
        settings = {"pipeline.name": s["job_name"], **s["settings"]}
        if savepoint:
            settings["execution.savepoint.path"] = savepoint
            settings["execution.savepoint.ignore-unclaimed-state"] = "true"
        _, _, job_id = clients.run_script(statements, settings)
    store.record_deployment(c, s["job_name"], s["kind"], s["name"], s["version"], job_id,
                            savepoint, ";\n\n".join(statements) + ";")
    if s["kind"] == "ti-ingest":
        seed_indicators(c)
    return job_id, savepoint


def seed_indicators(c):
    """Publish defaults.INDICATORS once per database (the first TI ingest deploy). A failure
    leaves no mark, so the next deploy tries again; it never fails the deploy itself."""
    if c.execute("SELECT 1 FROM audit WHERE action = 'ti-seed' LIMIT 1").fetchone():
        return
    start = fmt(now_utc() - timedelta(hours=defaults.INDICATOR_LOOKBACK_HOURS))
    recs = [dict(i, start_ts=start, end_ts="", op="upsert") for i in defaults.INDICATORS]
    try:
        clients.produce("ti.updates", recs)
    except ERRORS as e:
        app.logger.warning("default threat intel not published: %s", e)
        return
    store.audit(c, "ti-seed", ", ".join(f"{r['type']} {r['indicator']} ({r['ref_id']})" for r in recs))


def validation_script(statements, tables):
    """The job's statements, with each Iceberg table it writes replaced by a blackhole table
    of the same schema: Flink can then plan the job (EXPLAIN) before any table exists."""
    out, stand_in = [], {}
    for key, (columns, _) in tables.items():
        stage, name = sqlgen.split_key(key)
        stand_in[sqlgen.flink_table(key)] = f"`bh_{stage}_{name}`"
        body = ", ".join(f"`{n}` {t}" for n, t in columns)
        out.append(f"CREATE TEMPORARY TABLE `bh_{stage}_{name}` ({body}) WITH ('connector' = 'blackhole')")
    for s in statements:
        if s.startswith("CREATE CATALOG"):
            continue
        for real, temp in stand_in.items():
            s = s.replace(real, temp)
        out.append(s)
    return out


def validate_or_warn(statements, tables):
    """Have Flink validate a job before its configuration is saved. If Flink itself is down,
    save anyway and say so: an unreachable cluster should not block editing."""
    try:
        clients.validate(validation_script(statements, tables))
    except requests.RequestException:
        flash("Flink was not reachable, so this was saved without validation.", "info")


def check_rescore_or_warn(name, cfg, global_rules):
    """The retroactive update re-scores events in Trino with these rules: make sure Trino can
    evaluate them (Flink SQL is translated for the common differences only). A rule Trino
    rejects is refused; an unreachable Trino only warns, as for Flink."""
    if not D.lakehouse_sql:          # no retroactive re-score without Trino
        return
    try:
        clients.trino_query(sqlgen.rescore_check(name, cfg, global_rules))
    except trino.exceptions.TrinoUserError as e:
        raise ServiceError(f"the retroactive update could not re-score with these rules in Trino: "
                           f"{e.message.splitlines()[0][:300]}") from e
    except (trino.exceptions.TrinoConnectionError, requests.RequestException):
        flash("Trino was not reachable, so the rules were not checked for the retroactive update.", "info")


def stage_status(c):
    """Every stage with its newest Flink job and whether its configuration changed since
    the deploy: (stages, flink_jobs, flink_error). Shared by Pipelines and Diagram."""
    all_stages, deployed = stages(c), store.deployments(c)
    try:
        flink_jobs, flink_error = clients.jobs(), None
    except ERRORS as e:
        flink_jobs, flink_error = [], str(e)
    for s in all_stages:
        live = [j for j in flink_jobs if j["name"] == s["job_name"]]   # newest first
        s["job"] = live[0] if live else None
        d = deployed.get(s["job_name"])
        s["deployed_version"] = d["version"] if d else None
        s["stale"] = bool(d and s["enabled"] and s["job"] and s["job"]["state"] == "RUNNING"
                          and d["version"] != s["version"])
    all_stages += orphan_profiles(all_stages, flink_jobs)
    return all_stages, flink_jobs, flink_error


def orphan_profiles(all_stages, flink_jobs):
    """Profile jobs still running that no profile produces any more: a profile removed or
    renamed, or one from an older layout (cyber.profile.<source>[.<p>], cyber.xprofile.<name>).
    They come back as switched-off stages, so Pipelines offers Stop and a deploy stops them."""
    known = {s["job_name"] for s in all_stages}
    out, seen = [], set()
    for j in flink_jobs:                                   # newest first
        name = j["name"]
        if (j["state"] not in clients.ACTIVE or name in known or name in seen
                or not name.startswith(("cyber.profile.", "cyber.xprofile."))):
            continue
        seen.add(name)
        label = name.split(".", 2)[2]
        out.append({"group": "shared", "kind": "profile", "name": label, "profile": label, "sources": [],
                    "enabled": False, "orphan": True, "version": "removed from the configuration",
                    "summary": "", "sql": None, "tables": {}, "settings": {}, "edit": url_for("profiles"),
                    "job_name": name, "job": j, "stale": False, "deployed_version": None})
    return out


@app.get("/")
def home():
    more = request.args.get("more")
    with store.conn() as c:
        existing, tables_known = catalog(c)
        recent = object_rows(store.recents(c, g.client, 50 if more == "recents" else 15), existing, tables_known)
        top = object_rows(store.popular(c, 30, 50 if more == "popular" else 15), existing, tables_known)
        seeded = not top
        if seeded:     # a fresh stack: the seeded objects, so Home is not blank
            top = object_rows([{"kind": k, "name": n} for k, n in sorted(existing) if k in ("source", "profile")],
                              existing, tables_known)
        all_stages, _, flink_error = stage_status(c)
    states = [diagram.job_state(s) for s in all_stages]
    health = {"running": states.count("running"), "failing": states.count("failing"),
              "not_deployed": states.count("not-deployed"), "error": flink_error}
    popular_keys = {o["key"] for o in top} if not seeded else set()
    return render_template("home.html", recents=recent, popular=top, seeded=seeded, more=more,
                           popular_keys=popular_keys, health=health)


@app.get("/api/objects")
def api_objects():
    """Everything the search box can open."""
    with store.conn() as c:
        existing, _ = catalog(c)
    order = list(objects.KINDS)
    return jsonify([{"kind": k, "name": n, "title": objects.display_name(k, n), "label": objects.label(k),
                     "icon": objects.icon(k), "href": object_href(k, n)}
                    for k, n in sorted(existing, key=lambda o: (order.index(o[0]), o[1]))])


@app.get("/pipelines")
def pipelines():
    with store.conn() as c:
        all_stages, flink_jobs, flink_error = stage_status(c)
    groups = {}
    for s in all_stages:
        groups.setdefault(s["group"], []).append(s)
    shared = groups.pop("shared")
    known = {s["job_name"] for s in all_stages}
    other = [j for j in flink_jobs if j["name"] not in known
             and not j["name"].startswith(("cyber.ondemand.", "cyber.preview."))][:10]
    return render_template("pipelines.html", groups=groups, shared=shared, other=other, flink_error=flink_error,
                           maintenance_minutes=defaults.MAINTENANCE_MINUTES)


@app.get("/diagram")
def diagram_page():
    with store.conn() as c:
        names = sorted(store.latest(c, "source"))
    selected = request.args.get("source")
    return render_template("diagram.html", sources=names, selected=selected if selected in names else "")


@app.get("/api/diagram")
def diagram_api():
    """The Diagram page's graph, with live job states; the page polls it."""
    with store.conn() as c:
        all_stages, _, flink_error = stage_status(c)
        sources = {n: r["body"] for n, r in store.latest(c, "source").items()}
    graph = diagram.build(all_stages, sources, show_off=request.args.get("off") == "1")
    # ?source=<name>: that source's view. Every configured source is offered, even one
    # whose stages are all switched off.
    source = request.args.get("source") or None
    if source and source in sources:
        graph = diagram.focus(graph, source)
    else:
        source = None
    graph.update(flink_error=flink_error, links=LINKS, sources=sorted(sources), source=source,
                 updated=datetime.now(timezone.utc).strftime("%H:%M:%S UTC"))
    return jsonify(graph)


@app.post("/deploy")
def deploy():
    target = request.form.get("job_name")
    scope = request.form.get("scope", "all")
    keep_state = request.form.get("keep_state", "on") == "on"
    with store.conn() as c:
        todo, _, _ = stage_status(c)      # includes orphan profiles, which a deploy stops
        if target:
            todo = [s for s in todo if s["job_name"] == target]
        elif scope == "pipelines":
            todo = [s for s in todo if s["kind"] == "pipeline"]
        todo.sort(key=deploy_order)
        views_due = False
        for s in todo:
            try:
                job_id, savepoint = deploy_stage(c, s, keep_state)
                if job_id:
                    note = " from savepoint" if savepoint else ""
                    flash(f"{s['job_name']}: started job {job_id}{note}.", "ok")
                    views_due |= s["kind"] == "pipeline"
                elif s.get("orphan"):
                    flash(f"{s['job_name']}: stopped (its profile was removed from the configuration).", "ok")
                elif target:
                    flash(f"{s['job_name']} is switched off: turn it on in the source's settings.", "info")
            except ERRORS as e:
                flash(f"{s['job_name']}: {e}", "error")
        if views_due:
            try:
                refresh_views(c)
            except Exception as e:
                flash(f"The view scored.all_sources was not updated: {str(e).splitlines()[0][:300]}", "info")
    return redirect(url_for("pipelines"))


@app.post("/stop")
def stop():
    name = request.form["job_name"]
    try:
        job = clients.active_job(name)
        if job:
            sp = clients.stop_with_savepoint(job["jid"])
            flash(f"{name}: stopped" + (f", savepoint {sp}" if sp else " (cancelled, no savepoint)"), "ok")
            with store.conn() as c:
                store.audit(c, "stop", name)
        else:
            flash(f"{name}: not running", "info")
    except ERRORS as e:
        flash(f"{name}: {e}", "error")
    return redirect(url_for("pipelines"))


@app.get("/sql/<job_name>")
def show_sql(job_name):
    with store.conn() as c:
        s = next((s for s in stages(c) if s["job_name"] == job_name), None)
        if not s:
            return "unknown stage", 404
        try:
            sql = ";\n\n".join(s["sql"]()) + ";"
            ddl = ([sqlgen.trino_create_table(t, cols, p) for t, (cols, p) in s["tables"].items()] if D.lakehouse_sql
                   else sqlgen.flink_table_ddl(s["tables"]))
        except ERRORS as e:
            sql, ddl = f"-- this configuration does not compile:\n-- {e}", []
        d = store.deployments(c).get(job_name)
        seen(c, "job", job_name)
    return render_template("sql.html", s=s, sql=sql, ddl=";\n\n".join(ddl) + (";" if ddl else ""), deployed=d)


@app.get("/api/status")
def status():
    try:
        # jobs() is newest first; a restarted stage has older FINISHED runs of the same name,
        # and the newest run must win.
        return jsonify({j["name"]: j["state"] for j in reversed(clients.jobs())})
    except ERRORS as e:
        return jsonify({"error": str(e)}), 502


# ── Sources ──────────────────────────────────────────────────────────────────

@app.get("/sources")
def sources():
    with store.conn() as c:
        rows = store.latest(c, "source")
        profiles = {n: profiles_reading(c, n) for n in rows}
    return render_template("sources.html", sources=rows, profiles=profiles)


def all_profiles(c):
    """Every profile, newest version: [{name, version, ...body}], by name."""
    return [dict(r["body"], name=n, version=r["version"]) for n, r in sorted(store.latest(c, "profiler").items())]


def profiles_reading(c, source):
    """The profiles that read `source`, by name or through ANY."""
    return [p for p in all_profiles(c) if source in (p.get("sources") or []) or sqlgen.ANY in (p.get("sources") or [])]


EMPTY_SOURCE = {"topic": "", "topic_pattern": "", "format": "json", "pattern": "", "json_columns": "",
                "event_class": "other", "mappings": {}, "attributes": [], "rules": [],
                "archive": {"enabled": False}}


def source_from_form(f):
    attrs, rules = [], []
    for i in range(int(f.get("attr_count", 0))):
        if f.get(f"attr_name_{i}", "").strip() and not f.get(f"attr_delete_{i}"):
            attrs.append({"name": f[f"attr_name_{i}"].strip(), "type": f.get(f"attr_type_{i}", "STRING"),
                          "expr": f.get(f"attr_expr_{i}", "").strip()})
    for i in range(int(f.get("rule_count", 0))):
        if f.get(f"rule_name_{i}", "").strip() and not f.get(f"rule_delete_{i}"):
            rules.append({"name": f[f"rule_name_{i}"].strip(), "condition": f.get(f"rule_condition_{i}", "").strip(),
                          "score": float(f.get(f"rule_score_{i}") or 0), "enabled": bool(f.get(f"rule_enabled_{i}"))})
    return {
        "topic": f.get("topic", "").strip(),
        "topic_pattern": f.get("topic_pattern", "").strip(),
        "schema_name": f.get("schema_name", "").strip(),
        "format": f["format"],
        "pattern": f.get("pattern", "").strip(),
        "json_columns": f.get("json_columns", "").strip(),
        "event_class": f.get("event_class", "other"),
        "mappings": {n: f.get(f"map_{n}", "").strip() for n, _ in defaults.MAPPED_FIELDS},
        "attributes": attrs,
        "rules": rules,
        "archive": {"enabled": bool(f.get("archive_enabled"))},
    }


def render_source(name, body, version, new):
    with store.conn() as c:
        reading = profiles_reading(c, name)
    return render_template("source_edit.html", name=name, p=body, version=version, new=new,
                           profiles=[dict(p, summary=profile_summary(p)) for p in reading],
                           mapped=defaults.MAPPED_FIELDS, required=defaults.REQUIRED_MAPPINGS,
                           types=defaults.ATTRIBUTE_TYPES, classes=defaults.EVENT_CLASSES,
                           keys=defaults.PROFILE_KEYS)


@app.route("/sources/<name>", methods=["GET", "POST"])
def source_edit(name):
    with store.conn() as c:
        if request.method == "POST":
            body = None
            try:
                sqlgen.check_source_name(name)
                body = source_from_form(request.form)
                rules = store.latest(c, "rules", "default")["default"]["body"]
                tables = sqlgen.source_tables(name, body)
                pipe = {k: v for k, v in tables.items() if sqlgen.split_key(k)[0] == sqlgen.SCORED}
                validate_or_warn(sqlgen.pipeline_job(name, body, rules), pipe)
                check_rescore_or_warn(name, body, rules)
            except (sqlgen.ConfigError, ServiceError, ValueError) as e:
                flash(f"Not saved: {e}", "error")
                return render_source(name, body or dict(EMPTY_SOURCE), None, False)
            v = store.save(c, "source", name, body)
            flash(f"Saved source {name} v{v}. Restart its jobs on the Pipelines page to apply it.", "ok")
            return redirect(url_for("source_edit", name=name))
        row = store.latest(c, "source", name).get(name)
        if row:
            seen(c, "source", name)
    body = row["body"] if row else dict(EMPTY_SOURCE, topic=f"raw.{name}")
    return render_source(name, body, row and row["version"], row is None)


@app.post("/sources/new")
def source_new():
    name = request.form["name"].strip()
    try:
        sqlgen.check_source_name(name)
    except sqlgen.ConfigError as e:
        flash(str(e), "error")
        return redirect(url_for("sources"))
    return redirect(url_for("source_edit", name=name))


@app.post("/sources/<name>/preview")
def source_preview(name):
    try:
        body = source_from_form(request.form)
        # Named, so the short batch job is not listed under its whole SQL text.
        cols, rows, _ = clients.run_script(sqlgen.parse_preview(name, body),
                                           {"pipeline.name": f"cyber.preview.{name}"}, timeout=90)
        return jsonify({"columns": cols, "rows": rows})
    except ERRORS as e:
        return jsonify({"error": str(e)}), 400


# ── Global rules and cross-source profiles ───────────────────────────────────

@app.route("/rules", methods=["GET", "POST"])
def rules():
    with store.conn() as c:
        if request.method == "POST":
            f = request.form
            out = []
            for i in range(int(f.get("count", 0))):
                name = f.get(f"name_{i}", "").strip()
                if not name or f.get(f"delete_{i}"):
                    continue
                out.append({"name": name, "condition": f.get(f"condition_{i}", "").strip(),
                            "score": float(f.get(f"score_{i}") or 0),
                            "enabled": bool(f.get(f"enabled_{i}"))})
            body = {"rules": out}
            try:
                # A global rule runs in every source's pipeline: it must compile in each one.
                for name, row in store.latest(c, "source").items():
                    try:
                        tables = sqlgen.source_tables(name, row["body"])
                        pipe = {k: v for k, v in tables.items() if sqlgen.split_key(k)[0] == sqlgen.SCORED}
                        validate_or_warn(sqlgen.pipeline_job(name, row["body"], body), pipe)
                        check_rescore_or_warn(name, row["body"], body)
                    except (ServiceError, sqlgen.ConfigError) as e:
                        raise ServiceError(f"in source {name}: {e}") from e
                v = store.save(c, "rules", "default", body)
                flash(f"Saved global rules v{v}. Restart all pipelines to apply them.", "ok")
            except (sqlgen.ConfigError, ServiceError, ValueError) as e:
                flash(f"Not saved: {e}", "error")
            return redirect(url_for("rules"))
        row = store.latest(c, "rules", "default")["default"]
        seen(c, "rules", "default")
    return render_template("rules.html", rules=row["body"]["rules"], version=row["version"],
                           fields=[n for n, _ in defaults.COMMON_FIELDS] + ["ti_tag", "ti_severity", "ti_ref"])


UNITS = {"s": 1, "m": 60, "h": 3600}


def profile_from_form(name, f):
    sources = f.getlist("sources")
    if sqlgen.ANY in sources:
        sources = [sqlgen.ANY]
    agg = f.get("aggregation", "COUNT")
    return {
        "sources": sources,
        "key_fields": [k for k in defaults.PROFILE_KEYS if k in f.getlist("key_fields")],
        "window_seconds": int(f.get("window") or 0) * UNITS.get(f.get("window_unit"), 60),
        "lateness_seconds": int(f.get("lateness") or 0) * UNITS.get(f.get("lateness_unit"), 1),
        "aggregation": agg,
        "field": "" if agg == "COUNT" else f.get("field", ""),
        "enabled": bool(f.get("enabled")),
    }


def split_seconds(seconds):
    """For the form: 300 -> (5, 'm'), 3600 -> (1, 'h'), 30 -> (30, 's')."""
    for unit in ("h", "m"):
        if seconds and seconds % UNITS[unit] == 0:
            return seconds // UNITS[unit], unit
    return seconds, "s"


@app.get("/profiles")
def profiles():
    with store.conn() as c:
        rows = [dict(p, summary=profile_summary(p), group=sqlgen.profile_group(p),
                     sources_label=sqlgen.profile_sources(p), key_label=sqlgen.profile_key_field(p),
                     window=sqlgen.window_label(p.get("window_seconds") or 60),
                     lateness=sqlgen.window_label(p.get("lateness_seconds") or 0))
                for p in all_profiles(c)]
        sources = sorted(store.latest(c, "source"))
    return render_template("profiles.html", profiles=rows, sources=sources,
                           topic=sqlgen.PROFILES_TOPIC, table=sqlgen.PROFILES_TABLE)


@app.post("/profiles/new")
def profile_new():
    name = request.form["name"].strip()
    try:
        sqlgen.check_name(name, "profile")
    except sqlgen.ConfigError as e:
        flash(str(e), "error")
        return redirect(url_for("profiles"))
    source = request.form.get("source")
    return redirect(url_for("profile_edit", name=name, source=source) if source else url_for("profile_edit", name=name))


@app.route("/profiles/<name>", methods=["GET", "POST"])
def profile_edit(name):
    with store.conn() as c:
        sources = sorted(store.latest(c, "source"))
        if request.method == "POST":
            body = None
            try:
                sqlgen.check_name(name, "profile")
                body = profile_from_form(name, request.form)
                p = sqlgen.check_profile(dict(body, name=name), set(sources))
                validate_or_warn(sqlgen.profile_job(p), sqlgen.profiles_tables())
            except (sqlgen.ConfigError, ServiceError, ValueError) as e:
                flash(f"Not saved: {e}", "error")
                return render_profile(name, body or {}, None, sources)
            v = store.save(c, "profiler", name, body)
            flash(f"Saved profile {name} v{v}. Deploy cyber.profile.{name} on the Pipelines page to apply it.", "ok")
            return redirect(url_for("profile_edit", name=name))
        row = store.latest(c, "profiler", name).get(name)
        if row:
            seen(c, "profile", name)
    if row:
        return render_profile(name, row["body"], row["version"], sources)
    pre = request.args.get("source")
    new = {"sources": [pre] if pre in sources else [], "key_fields": ["src_ip"], "window_seconds": 300,
           "lateness_seconds": 30, "aggregation": "COUNT", "field": "", "enabled": True}
    return render_profile(name, new, None, sources)


def render_profile(name, body, version, sources):
    win, win_unit = split_seconds(int(body.get("window_seconds") or 300))
    late, late_unit = split_seconds(int(body.get("lateness_seconds") or 0))
    return render_template("profile_edit.html", name=name, p=body, version=version, sources=sources,
                           keys=defaults.PROFILE_KEYS, aggregations=defaults.AGGREGATIONS,
                           numeric=defaults.PROFILE_NUMERIC_FIELDS, distinct=defaults.PROFILE_DISTINCT_FIELDS,
                           win=win, win_unit=win_unit, late=late, late_unit=late_unit,
                           job=sqlgen.job_name("profile", name), topic=sqlgen.PROFILES_TOPIC,
                           table=sqlgen.PROFILES_TABLE, any_source=sqlgen.ANY)


# ── Threat intelligence ──────────────────────────────────────────────────────

def now_utc():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def fmt(dt):
    return dt.strftime("%Y-%m-%d %H:%M:%S")


TS_INPUT = re.compile(r"^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}(:\d{2})?$")


def norm_ts(v):
    v = (v or "").strip().replace("T", " ")
    if not v:
        return ""
    if not TS_INPUT.match(v):
        raise ValueError(f"'{v}': use YYYY-MM-DD HH:MM")
    return v if len(v) > 16 else v + ":00"


def scored_sources(c):
    """The sources that have a scored table (their pipeline has been deployed)."""
    if not D.lakehouse_sql:
        return []
    existing = clients.trino_tables()
    return [n for n in sorted(store.latest(c, "source")) if sqlgen.table_key(sqlgen.SCORED, n) in existing]


@app.get("/intel")
def intel():
    history, pending, live, error, listed_from = [], 0, {}, None, None
    if not D.lakehouse_sql:
        # No SQL engine over the Iceberg history here (cdp): list from ti.updates itself, which
        # is what the ingest job turns into HBase and the history. HBase REST, if configured,
        # still gives the live values.
        try:
            history, live = tiview.build(clients.read_topic("ti.updates"))
            listed_from = "ti.updates"
        except ERRORS as e:
            error = str(e).splitlines()[0][:300]
        if clients.HBASE_REST:
            try:
                live = clients.hbase_scan(D.hbase_table, 200)
            except ERRORS:
                pass
    else:
        try:
            _, history = clients.trino_query(
                "SELECT ts, ref_id, enrichment_type, enrichment_key, tag, severity, start_ts, end_ts, op, log_apply_ts "
                f"FROM {sqlgen.trino_table(sqlgen.HISTORY)} ORDER BY ts DESC LIMIT 50")
            _, rows = clients.trino_query(f"SELECT count(*) FROM {sqlgen.trino_table(sqlgen.HISTORY)} WHERE log_apply_ts IS NULL")
            pending = rows[0][0]
        except Exception as e:  # the table appears once ti-ingest has been deployed
            error = str(e).splitlines()[0][:300]
        try:
            live = clients.hbase_scan(D.hbase_table, 200)
        except ERRORS:
            pass
    with store.conn() as c:
        tables = [sqlgen.table_key(sqlgen.SCORED, n) for n in scored_sources(c)]
    default_start = fmt(now_utc() - timedelta(hours=1))[:16]
    return render_template("intel.html", history=history, pending=pending, live=live, error=error,
                           default_start=default_start, tables=tables, listed_from=listed_from,
                           live_from_hbase=bool(clients.HBASE_REST))


@app.post("/intel/add")
def intel_add():
    f = request.form
    try:
        indicator = f["indicator"].strip().lower()
        if not indicator:
            raise ValueError("enter an indicator")
        rec = {
            "ref_id": f.get("ref_id", "").strip() or f"ti_{secrets.token_hex(3)}",
            "type": f["type"], "indicator": indicator, "tag": f["tag"].strip() or "malicious",
            "severity": f["severity"], "start_ts": norm_ts(f.get("start_ts")) or fmt(now_utc()),
            "end_ts": norm_ts(f.get("end_ts")), "op": f.get("op", "upsert"),
        }
        clients.produce("ti.updates", [rec])
        flash(f"Published {rec['op']} for {rec['type']} {indicator} ({rec['ref_id']}). "
              "Live events see it within seconds; past events change when you apply retroactively.", "ok")
    except ERRORS as e:
        flash(str(e), "error")
    return redirect(url_for("intel"))


@app.post("/intel/apply")
@lakehouse_sql_only
def intel_apply():
    """The Threat Intelligence Update job: apply pending history rows to past events, in
    every source's events table."""
    try:
        with store.conn() as c:
            names = scored_sources(c)
            configs = store.latest(c, "source")
            global_rules = store.latest(c, "rules", "default")["default"]["body"]
        if not names:
            raise ValueError("no source has a scored table yet: deploy a pipeline first")
        sources = {n: configs[n]["body"] for n in names}
        # The re-score reads the columns of the saved configuration: add any attribute saved
        # since the last deploy (the same ALTER a deploy runs; the pipeline INSERTs name columns).
        with deploy_lock:
            ensure_tables({t: v for n, cfg in sources.items()
                           for t, v in sqlgen.source_tables(n, cfg).items() if t == sqlgen.table_key(sqlgen.SCORED, n)})
        cutoff = fmt(now_utc()) + ".000000"
        _, before = clients.trino_query(
            f"SELECT count(*) FROM {sqlgen.trino_table(sqlgen.HISTORY)} WHERE log_apply_ts IS NULL AND ts <= TIMESTAMP '{cutoff}'")
        with lake_lock:      # never alongside a compaction of the same tables
            for stmt in sqlgen.retro_statements(cutoff, sources, global_rules):
                clients.trino_query(stmt)
        counts, rows = [], []
        for name in names:
            _, after = clients.trino_query(
                f"SELECT ti_status, count(*) FROM {sqlgen.trino_table(sqlgen.table_key(sqlgen.SCORED, name))} "
                "WHERE ti_status IN ('MODIFIED', 'CANCELLED') GROUP BY 1")
            counts += [f"{name}: {n} {s}" for s, n in after]
            rows += [(name, s, n) for s, n in after]
        summary = "; ".join(counts) or "no events matched"
        with store.conn() as c:
            store.audit(c, "ti-update", f"{before[0][0]} changes applied; {summary}")
            store.record_retro_run(c, rows)          # for Grafana: statuses now, changes applied
        flash(f"Applied {before[0][0]} pending change(s) to {len(names)} source(s). Events now: {summary}.", "ok")
        # Grafana's rollups counted these events as they arrived: rebuild the minutes this
        # run changed from the lakehouse, so MODIFIED, CANCELLED and new scores show there.
        try:
            rebuilt = refresh_dash_from_lake(names, lambda key: sqlgen.retro_minutes_where(key, cutoff))
            with store.conn() as c:
                store.audit(c, "dash-refresh", ", ".join(f"{n}: {m} minutes" for n, m in rebuilt.items()))
            flash("Dashboards updated: " + ", ".join(f"{n} {m} minute(s)" for n, m in rebuilt.items()) + ".", "ok")
        except Exception as e:
            flash(f"The Grafana rollups were not updated: {str(e).splitlines()[0][:300]}", "error")
    except Exception as e:
        flash(f"Retroactive update failed: {str(e).splitlines()[0][:400]}", "error")
    return redirect(url_for("intel"))


# ── On-demand enrichment ─────────────────────────────────────────────────────

@app.route("/ondemand", methods=["GET", "POST"])
@lakehouse_sql_only
def ondemand():
    with store.conn() as c:
        if request.method == "POST":
            f = request.form
            try:
                start, end = norm_ts(f["start_ts"]), norm_ts(f["end_ts"])
                sources = f.getlist("sources")
                if not start or not end:
                    raise ValueError("enter a start and an end")
                span = datetime.fromisoformat(end) - datetime.fromisoformat(start)
                if span <= timedelta(0):
                    raise ValueError("the end must be after the start")
                if span > timedelta(hours=defaults.ONDEMAND_MAX_HOURS):
                    raise ValueError(f"at most {defaults.ONDEMAND_MAX_HOURS} hours per request")
                if not sources:
                    raise ValueError("pick at least one source")
                rid = "r" + now_utc().strftime("%Y%m%d%H%M%S")
                c.execute("""INSERT INTO ondemand (id, start_ts, end_ts, sources, reason, status)
                             VALUES (%s, %s, %s, %s, %s, 'awaiting approval')""",
                          (rid, start, end, ",".join(sources), f.get("reason", "")))
                store.audit(c, "ondemand-request", rid)
                flash(f"Request {rid} created. An approver must approve it before it runs.", "ok")
            except ERRORS as e:
                flash(str(e), "error")
            return redirect(url_for("ondemand"))
        reqs = c.execute("SELECT * FROM ondemand ORDER BY created_at DESC LIMIT 50").fetchall()
        sources = sorted(store.latest(c, "source"))
    states = {}
    try:
        states = {j["jid"]: j["state"] for j in clients.jobs()}
    except ERRORS:
        pass
    for r in reqs:
        if r["job_id"] and r["status"] == "running":
            st = states.get(r["job_id"])
            if st in ("FINISHED", "FAILED", "CANCELED"):
                r["status"] = {"FINISHED": "done"}.get(st, st.lower())
                with store.conn() as c:
                    c.execute("UPDATE ondemand SET status = %s WHERE id = %s", (r["status"], r["id"]))
    now = now_utc()
    return render_template("ondemand.html", reqs=reqs, sources=sources,
                           default_start=fmt(now - timedelta(hours=1))[:16], default_end=fmt(now)[:16],
                           max_hours=defaults.ONDEMAND_MAX_HOURS)


@app.post("/ondemand/<rid>/approve")
@lakehouse_sql_only
def ondemand_approve(rid):
    with store.conn() as c:
        r = c.execute("SELECT * FROM ondemand WHERE id = %s", (rid,)).fetchone()
        if not r or r["status"] != "awaiting approval":
            flash(f"{rid} is not awaiting approval", "error")
            return redirect(url_for("ondemand"))
        try:
            configs = store.latest(c, "source")
            chosen = {n: configs[n]["body"] for n in r["sources"].split(",") if n in configs}
            existing = clients.trino_tables()
            missing = [n for n in chosen if sqlgen.table_key(sqlgen.SCORED, n) not in existing]
            if missing:
                raise ValueError(f"deploy the pipeline for {', '.join(missing)} first: it has no scored table yet")
            stmts = sqlgen.ondemand_job(rid, r["start_ts"], r["end_ts"], chosen)
            ensure_tables({sqlgen.ondemand_key(rid): (sqlgen.ONDEMAND_COLUMNS, True)})
            _, _, job_id = clients.run_script(stmts, {"pipeline.name": f"cyber.ondemand.{rid}"})
            c.execute("""UPDATE ondemand SET status = 'running', job_id = %s, table_name = %s,
                         approved_at = now() WHERE id = %s""",
                      (job_id, f"{sqlgen.CATALOG}.{sqlgen.ondemand_key(rid)}", rid))
            store.audit(c, "ondemand-approve", f"{rid} job {job_id}")
            flash(f"Approved {rid}: Flink batch job {job_id} started.", "ok")
        except ERRORS as e:
            c.execute("UPDATE ondemand SET status = 'failed', error = %s WHERE id = %s", (str(e), rid))
            flash(f"{rid}: {e}", "error")
    return redirect(url_for("ondemand"))


@app.post("/ondemand/<rid>/reject")
@lakehouse_sql_only
def ondemand_reject(rid):
    with store.conn() as c:
        c.execute("UPDATE ondemand SET status = 'rejected' WHERE id = %s AND status = 'awaiting approval'", (rid,))
        store.audit(c, "ondemand-reject", rid)
    return redirect(url_for("ondemand"))


# ── Explore ──────────────────────────────────────────────────────────────────

EXAMPLES = {
    "Highest-scoring events, all sources": "SELECT ts, source, event_class, src_ip, domain, dst_ip, ti_tag, ti_status, cyberscore, score_details\nFROM scored.all_sources ORDER BY cyberscore DESC, ts DESC LIMIT 50",
    "One host across sources": "SELECT source, event_class, count(*) AS events, max(cyberscore) AS max_score,\n  count(ti_tag) AS ti_hits\nFROM scored.all_sources WHERE src_ip = '10.0.0.23' GROUP BY 1, 2 ORDER BY 1",
    "Source-specific fields through the map": "SELECT ts, source, src_ip, attributes['qtype'] AS qtype, attributes['query_name'] AS query,\n  attributes['url'] AS url\nFROM scored.all_sources WHERE cyberscore >= 50 ORDER BY ts DESC LIMIT 50",
    "DNS: long and TXT queries": "SELECT ts, src_ip, query_name, qtype, rcode, cyberscore, score_details\nFROM scored.dns WHERE qtype = 'TXT' OR length(query_name) > 40 ORDER BY ts DESC LIMIT 50",
    "Events changed retroactively": "SELECT ts, source, domain, dst_ip, ti_tag, ti_ref, ti_status, modified_ts\nFROM scored.all_sources WHERE ti_status IN ('MODIFIED', 'CANCELLED') ORDER BY ts DESC LIMIT 100",
    "Profile results (proxy_host_1m)": "SELECT profile, key_field, profile_key, aggregation, field, value, window_size, window_start\nFROM profiles.all_profiles WHERE profile = 'proxy_host_1m'\nORDER BY window_start DESC, value DESC LIMIT 20",
    "Composite key over two sources": "SELECT window_start, profile_key AS src_and_dst, value AS bytes, events, sources\nFROM profiles.all_profiles WHERE profile = 'pair_bytes_5m'\nORDER BY window_start DESC, value DESC LIMIT 20",
    "Hosts across every source": "SELECT window_start, profile_key AS host, value AS destinations, distinct_sources, max_score, ti_hits\nFROM profiles.all_profiles WHERE profile = 'host_activity_5m'\nORDER BY window_start DESC, value DESC LIMIT 20",
    "Raw archive (proxy)": "SELECT kafka_ts, kafka_partition, kafka_offset, raw_value\nFROM raw.proxy ORDER BY kafka_ts DESC LIMIT 20",
    "Scored events with their raw line (proxy archive)": "SELECT s.ts, s.src_ip, s.domain, s.ti_tag, s.cyberscore, r.raw_value\nFROM scored.proxy s JOIN raw.proxy r ON r.event_id = s.event_id\nORDER BY s.ts DESC LIMIT 20",
    "Indicator history": "SELECT * FROM threatintel.indicator_history ORDER BY ts DESC LIMIT 50",
    "Tables by stage": "SELECT table_schema AS stage, table_name, table_type\nFROM information_schema.tables\nWHERE table_schema NOT IN ('information_schema', 'system')\nORDER BY CASE table_schema WHEN 'raw' THEN 1 WHEN 'scored' THEN 2 WHEN 'profiles' THEN 3\n  WHEN 'threatintel' THEN 4 WHEN 'ondemand' THEN 5 ELSE 6 END, table_name",
}


@app.route("/explore", methods=["GET", "POST"])
@lakehouse_sql_only
def explore():
    sql = request.form.get("sql") or request.args.get("sql") or EXAMPLES["Highest-scoring events, all sources"]
    cols, rows, error, took = [], [], None, None
    if request.method == "POST" or request.args.get("sql"):
        t0 = time.time()
        try:
            cols, rows = clients.trino_query(sql.strip().rstrip(";"))
            with store.conn() as c:
                for key in objects.query_tables(sql):
                    seen(c, "table", key)
        except Exception as e:
            error = str(e)[:1500]
        took = round(time.time() - t0, 2)
    return render_template("explore.html", sql=sql, cols=cols, rows=rows, error=error, took=took,
                           examples=EXAMPLES)


@app.get("/audit")
def audit():
    with store.conn() as c:
        rows = c.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 200").fetchall()
    return render_template("audit.html", rows=rows)


# ── Grafana rollups rebuilt from the lakehouse ──────────────────────────────

def settled_minute():
    """The first minute Flink may still write rollups for: rebuilds stop before it."""
    return fmt((now_utc() - timedelta(minutes=sqlgen.ROLLUP_SETTLE_MINUTES)).replace(second=0, microsecond=0))


def refresh_dash_from_lake(names, where_for):
    """Rebuild the dash rollups of each source's minutes that where_for(table key) selects,
    from scored.<source>. Returns {source: minutes rebuilt}."""
    before, done = settled_minute(), {}
    for name in names:
        key = sqlgen.table_key(sqlgen.SCORED, name)
        rows = {}
        for table, q in sqlgen.lake_rollup_queries(key, where_for(key), before).items():
            rows[table] = [tuple(r) for r in clients.trino_query(q, 1_000_000)[1]]
        with store.conn() as c:
            done[name] = store.replace_rollups(c, name, rows)
    return done


# ── Lakehouse maintenance ────────────────────────────────────────────────────

def _file_count(key):
    stage, name = sqlgen.split_key(key)
    _, rows = clients.trino_query(f'SELECT count(*) FROM "cyberlake"."{stage}"."{name}$files"')
    return rows[0][0]


def run_maintenance():
    """Compact every Iceberg table, expire old snapshots and orphan files (Trino), and trim
    the Grafana rollups past their retention. Returns [(table, files before, after, error)].
    Never raises: one table's failure is reported and the others still run."""
    results = []
    tables = sorted(t for t in clients.trino_tables() if not t.endswith(".all_sources"))   # those are views
    with lake_lock:
        for key in tables:
            try:
                before = _file_count(key)
                for st in sqlgen.maintenance_sql(key):
                    clients.trino_query(st)
                results.append((key, before, _file_count(key), None))
            except Exception as e:
                results.append((key, None, None, str(e).splitlines()[0][:200]))
    try:
        with store.conn() as c:
            for st in sqlgen.dash_retention_sql(defaults.DASH_RETENTION_DAYS):
                c.execute(st)
            done = [f"{t} {b}→{a}" for t, b, a, err in results if not err]
            failed = [f"{t}: {err}" for t, _, _, err in results if err]
            store.audit(c, "maintenance", "files " + ", ".join(done) + (("; failed " + "; ".join(failed)) if failed else ""))
    except Exception as e:
        app.logger.warning("maintenance: %s", e)
    return results


def maintenance_loop():
    while True:
        time.sleep(defaults.MAINTENANCE_MINUTES * 60)
        try:
            run_maintenance()
        except Exception as e:          # Trino down: try again next time
            app.logger.warning("maintenance skipped: %s", e)


@app.post("/dash/rebuild")
@lakehouse_sql_only
def dash_rebuild():
    """Rebuild every Grafana rollup of the retention window from the lakehouse (after a
    reset, a replay, or a change of the rollups' shape)."""
    since = fmt(now_utc() - timedelta(days=defaults.DASH_RETENTION_DAYS))
    try:
        with store.conn() as c:
            names = scored_sources(c)
        rebuilt = refresh_dash_from_lake(names, lambda key: sqlgen.since_where(since))
        with store.conn() as c:
            store.audit(c, "dash-refresh", "rebuild: " + ", ".join(f"{n}: {m} minutes" for n, m in rebuilt.items()))
        flash("Dashboards rebuilt from the lakehouse: " + ", ".join(f"{n} {m} minute(s)" for n, m in rebuilt.items())
              + ". The two newest minutes stay with the Flink job.", "ok")
    except Exception as e:
        flash(f"Rebuild failed: {str(e).splitlines()[0][:400]}", "error")
    return redirect(url_for("pipelines"))


@app.post("/maintenance")
@lakehouse_sql_only
def maintenance():
    results = run_maintenance()
    ok = [r for r in results if not r[3]]
    files = sum(r[1] for r in ok), sum(r[2] for r in ok)
    if ok:
        flash(f"Compacted {len(ok)} Iceberg table(s): {files[0]} files → {files[1]}; snapshots older than 1 hour "
              "expired. Grafana rollups trimmed to the retention.", "ok")
    for t, _, _, err in results:
        if err:
            flash(f"{t}: {err}", "error")
    if not results:
        flash("No Iceberg tables yet (or Trino did not answer).", "info")
    return redirect(url_for("pipelines"))


def wait_for_db(seconds=120):
    deadline = time.time() + seconds
    while True:
        try:
            store.init()
            return
        except Exception:
            if time.time() > deadline:
                raise
            time.sleep(2)


if __name__ == "__main__":
    wait_for_db()
    if D.lakehouse_sql:
        threading.Thread(target=maintenance_loop, daemon=True, name="maintenance").start()
    app.run(host=os.environ.get("CONSOLE_HOST", "0.0.0.0"), port=8090, threaded=True)
