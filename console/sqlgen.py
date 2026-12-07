"""Turns the console's configuration into Flink SQL and Trino SQL.

Pure functions, no I/O: each job function returns the list of statements one Flink SQL
Gateway session runs, in order; the last statement starts the job. Table and view DDL is
generated for Trino, which the console runs before deploying (Trino creates the Iceberg
tables, adds columns when a source gains attributes, and keeps the cross-source views).

Per source, all of them optional except the pipeline (Iceberg tables as <stage>.<table>
in the catalog `cyberlake`, one schema per stage):

    raw topic(s) ─ pipeline ─► Iceberg scored.<source>
     (Kafka)     │ (parse → enrich (HBase) → score → index)
                 │           └─► Kafka scored.<source> ─► profiles (one, several or ANY sources)
                 └ archive ──► Iceberg raw.<source>

Shared:
    ti.updates ─ ti-ingest ─► HBase `enrichment` (current) + Iceberg threatintel.indicator_history (every version)
    scored.<source> topics ─ profile jobs (one each) ─► Kafka profiles + Iceberg profiles.all_profiles
    Trino view scored.all_sources over every source's scored table
    On-demand results: Iceberg ondemand.<request id>
"""
import re

import deployment
from defaults import (AGGREGATIONS, ATTRIBUTE_TYPES, COMMON_FIELDS, MAPPED_FIELDS, PROFILE_DISTINCT_FIELDS,
                      PROFILE_KEYS, PROFILE_NUMERIC_FIELDS, REQUIRED_MAPPINGS)

# Where the services are comes from the deployment profile (deployment.py: oss or cdp),
# read when SQL is generated. CATALOG is the Trino catalog of the oss profile.
CATALOG = "cyberlake"

# ── The lakehouse layout: one schema (Iceberg namespace) per pipeline stage ─────
# A table is identified everywhere by its key "<stage>.<name>" (scored.proxy); the
# helpers below turn a key into a quoted Flink or Trino name. Names are always quoted:
# RAW is a reserved word in Flink SQL, and a source may be named like a keyword.
# Per source, Iceberg keeps only the raw records (the archive, when it is on) and the final
# scored events: no intermediate parsed table (decided 2026-12-03; it was `parsed`, and the
# events table was `enriched`).
RAW, SCORED, PROFILES, THREATINTEL, ONDEMAND = ("raw", "scored", "profiles", "threatintel", "ondemand")
STAGES = [RAW, SCORED, PROFILES, THREATINTEL, ONDEMAND]
ALL_SOURCES = "all_sources"          # the cross-source view scored.all_sources
# Not "history": that is an Iceberg metadata table name (as are snapshots, files...). Asked
# for a missing table so named, the Iceberg client looks for the metadata table of a base
# table named after the schema, and Lakekeeper rejects that lookup: CREATE TABLE fails.
HISTORY = f"{THREATINTEL}.indicator_history"
# Iceberg metadata table names (MetadataTableType): never usable as a table name here.
ICEBERG_METADATA_TABLES = {
    "entries", "files", "data_files", "delete_files", "history", "metadata_log_entries", "snapshots",
    "refs", "manifests", "partitions", "position_deletes", "all_data_files", "all_delete_files",
    "all_files", "all_manifests", "all_entries"}


def table_key(stage, name):
    return f"{stage}.{name}"


def split_key(key):
    stage, name = key.split(".", 1)
    return stage, name


def flink_database(stage):
    """The Iceberg namespace of a stage: the stage itself (oss), or prefixed (cdp: cyber_scored),
    since Hive databases on a CDP cluster are shared with everyone else."""
    return deployment.current().database_prefix + stage


def flink_table(key):
    """`cyberlake`.`scored`.`proxy` (oss), `cyberlake`.`cyber_scored`.`proxy` (cdp)"""
    stage, name = split_key(key)
    return ".".join(f"`{p}`" for p in (deployment.current().catalog, flink_database(stage), name))


def trino_table(key):
    """"cyberlake"."scored"."proxy\""""
    return ".".join(f'"{p}"' for p in (CATALOG, *split_key(key)))

ENRICHMENT_FIELDS = [
    ("ti_tag", "STRING"),
    ("ti_severity", "STRING"),
    ("ti_ref", "STRING"),
]
SCORE_FIELDS = [("cyberscore", "DOUBLE"), ("score_details", "STRING")]
ATTRIBUTES_MAP = ("attributes", "MAP<STRING, STRING>")
# What every source publishes on scored.<source>: the envelope, its attributes as text,
# and the enrichment and scoring results.
SCORED_FIELDS = COMMON_FIELDS + [ATTRIBUTES_MAP] + ENRICHMENT_FIELDS + SCORE_FIELDS

NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,40}$")
RESERVED_NAMES = {n for n, _ in COMMON_FIELDS + MAPPED_FIELDS + ENRICHMENT_FIELDS + SCORE_FIELDS} | {
    "attributes", "ti_status", "modified_ts", "dt", "line", "proc", "dkey", "ikey"}


class ConfigError(ValueError):
    """A configuration that would produce invalid or unsafe SQL."""


def check_name(name, what="name"):
    if not NAME_RE.match(name or ""):
        raise ConfigError(f"{what} '{name}': use lowercase letters, digits and _, starting with a letter")
    return name


def check_source_name(name):
    """A source names its tables in every stage schema, so some names are taken: the views'
    `all_sources`, and Iceberg's metadata-table names."""
    check_name(name, "source")
    if name == ALL_SOURCES:
        raise ConfigError(f"source '{name}': '{ALL_SOURCES}' is reserved for the cross-source views")
    if name in ICEBERG_METADATA_TABLES:
        raise ConfigError(f"source '{name}': reserved, Iceberg uses it for a metadata table (as $snapshots, $files...)")
    return name


# ── Profiles (the toolkit's profile.json) ─────────────────────────────────────
# A profile reads one source, several, or ANY; groups their scored events by one or more
# key fields over a tumbling period, waiting `lateness` for late events; and computes one
# aggregation (a second aggregation is a second profile). Every profile writes one Kafka
# topic and one Iceberg table, each row naming the profile and its settings.
ANY = "ANY"
PROFILES_TOPIC = "profiles"
PROFILES_TABLE = "profiles.all_profiles"        # not "all": ALL is reserved in Flink and Trino
WINDOW_MIN_SECONDS, WINDOW_MAX_SECONDS = 5, 86_400     # 5 seconds to 24 hours
LATENESS_MAX_SECONDS = 3600
MULTI_SOURCE_SETTINGS = {"table.exec.source.idle-timeout": "30 s"}   # a quiet source must not hold time back


def window_label(seconds):
    """30 -> '30s', 60 -> '1m', 900 -> '15m', 90 -> '90s': minutes when whole minutes."""
    seconds = int(seconds)
    return f"{seconds // 60}m" if seconds and seconds % 60 == 0 else f"{seconds}s"


def flink_interval(seconds):
    """A length as Flink SQL. Not INTERVAL 'n' SECOND (or MINUTE): their default precision
    is two digits, so 300 seconds or 120 minutes are refused. DAY TO SECOND takes any
    length: 300 -> INTERVAL '0 00:05:00' DAY TO SECOND."""
    days, rest = divmod(int(seconds), 86_400)
    hours, rest = divmod(rest, 3600)
    minutes, secs = divmod(rest, 60)
    return f"INTERVAL '{days} {hours:02d}:{minutes:02d}:{secs:02d}' DAY TO SECOND"


def profile_sources(p):
    """'ANY' or the source names, comma-separated, as rows and messages carry them."""
    return ANY if ANY in (p.get("sources") or []) else ",".join(p.get("sources") or [])


def profile_key_field(p):
    """The key fields, '+'-joined: src_ip+dst_ip for a composite key."""
    return "+".join(p.get("key_fields") or [])


def profile_group(p):
    """Where a profile sits on Pipelines and the Diagram: its source when it reads one,
    otherwise the shared group."""
    srcs = p.get("sources") or []
    return srcs[0] if len(srcs) == 1 and srcs[0] != ANY else "shared"


def check_profile(p, known_sources=None):
    """A profile's settings, as the toolkit's profile.json allows them (FIRST_SEEN: later)."""
    name = p.get("name") or ""
    check_name(name, "profile")
    label = f"profile '{name}'"
    srcs = p.get("sources") or []
    if not srcs:
        raise ConfigError(f"{label}: pick at least one source, or ANY")
    if ANY in srcs and len(srcs) > 1:
        raise ConfigError(f"{label}: ANY already reads every source; pick it alone")
    for src in srcs:
        if src != ANY:
            check_name(src, "source")
            if known_sources is not None and src not in known_sources:
                raise ConfigError(f"{label}: no source named '{src}'")
    keys = p.get("key_fields") or []
    if not keys:
        raise ConfigError(f"{label}: pick at least one key field")
    for k in keys:
        if k not in PROFILE_KEYS:
            raise ConfigError(f"{label}: key field '{k}': use {', '.join(PROFILE_KEYS)}")
    if len(set(keys)) != len(keys):
        raise ConfigError(f"{label}: a key field is listed twice")
    if not WINDOW_MIN_SECONDS <= int(p.get("window_seconds") or 0) <= WINDOW_MAX_SECONDS:
        raise ConfigError(f"{label}: the period must be 5 seconds to 24 hours")
    if not 0 <= int(p.get("lateness_seconds") or 0) <= LATENESS_MAX_SECONDS:
        raise ConfigError(f"{label}: the lateness tolerance must be 0 to 1 hour")
    agg, field = p.get("aggregation"), (p.get("field") or "")
    if agg == "FIRST_SEEN":
        raise ConfigError(f"{label}: FIRST_SEEN is not available yet")
    if agg not in AGGREGATIONS:
        raise ConfigError(f"{label}: aggregation must be one of {', '.join(AGGREGATIONS)}")
    if agg == "COUNT" and field:
        raise ConfigError(f"{label}: COUNT counts events; it takes no field")
    if agg in ("SUM", "MIN", "MAX") and field not in PROFILE_NUMERIC_FIELDS:
        raise ConfigError(f"{label}: {agg} needs a numeric field: {', '.join(PROFILE_NUMERIC_FIELDS)}")
    if agg == "COUNT_DISTINCT" and field not in PROFILE_DISTINCT_FIELDS:
        raise ConfigError(f"{label}: COUNT_DISTINCT needs a field: {', '.join(PROFILE_DISTINCT_FIELDS)}")
    return p


def profile_settings(p):
    """Job settings: several sources (or ANY) need the idle timeout."""
    srcs = p.get("sources") or []
    return dict(MULTI_SOURCE_SETTINGS) if ANY in srcs or len(srcs) > 1 else {}


def lit(value):
    """A SQL string literal."""
    return "'" + str(value).replace("'", "''") + "'"


def q(name):
    return f"`{name}`"


def cols(fields):
    return ",\n  ".join(f"`{n}` {t}" for n, t in fields)


def job_name(kind, name=None):
    return f"cyber.{kind}.{name}" if name else f"cyber.{kind}"


def group_id(job, name=None):
    """Consumer group, and Kafka client id, of one job: cyberlake.pipeline.proxy,
    cyberlake.profile.pair_bytes_5m, cyberlake.ti-ingest… (prefix: KAFKA_GROUP_PREFIX), so
    Streams Messaging Manager and Redpanda Console show which job reads and writes what."""
    return ".".join([deployment.current().kafka_group_prefix, job] + ([name] if name else []))


def kafka_table(table, fields, topic=None, pattern=None, group=None, extra="", fmt="json", client=None,
                schema_name=None):
    """A temporary Kafka table. `group` makes it a source that resumes from its consumer
    group, starting at the earliest offset the first time; its client ids are prefixed with
    the group. `client` names a sink's producer."""
    opts = {"connector": "kafka"}
    if pattern:
        opts["topic-pattern"] = pattern
        opts["scan.topic-partition-discovery.interval"] = "1 min"
    else:
        opts["topic"] = topic
    d = deployment.current()
    opts["properties.bootstrap.servers"] = d.kafka_bootstrap
    for k, v in d.kafka_properties.items():          # security settings, on a secured cluster
        opts[f"properties.{k}"] = v
    opts["format"] = fmt
    if fmt == "json":
        opts["json.ignore-parse-errors"] = "true"
    if fmt == "avro":                  # from the schema registry: the deployment's format
        d = deployment.current()
        if not d.schema_registry_url:
            raise ConfigError("an Avro source needs the schema registry: set SCHEMA_REGISTRY_URL")
        opts["format"] = d.avro_format
        if d.avro_format == "avro-cloudera":
            # The reader schema by name; each record's writer schema by the id in its header
            # (the Confluent wire format is one of the protocols Cloudera's serdes read).
            if not schema_name:
                raise ConfigError(f"{table}: an Avro source on Cloudera Schema Registry needs its schema name")
            opts["avro-cloudera.schema-name"] = schema_name
            opts["avro-cloudera.properties.schema.registry.url"] = d.registry_native_url
        else:
            opts["avro-confluent.url"] = d.schema_registry_url
    if group:
        opts["properties.group.id"] = group
        opts["properties.client.id.prefix"] = group     # Flink's Kafka source: <prefix>-<reader>
        opts["scan.startup.mode"] = "group-offsets"
        opts["properties.auto.offset.reset"] = "earliest"
    if client:
        opts["properties.client.id"] = client
    with_ = ",\n  ".join(f"{lit(k)} = {lit(v)}" for k, v in opts.items())
    body = cols(fields) if isinstance(fields, list) else fields
    if extra:
        body += ",\n  " + extra
    return f"CREATE TEMPORARY TABLE {q(table)} (\n  {body}\n) WITH (\n  {with_}\n)"


def hbase_enrichment_ddl():
    """The HBase table every pipeline looks indicators up in, and threat-intel ingest writes."""
    d = deployment.current()
    opts = {"connector": d.hbase_connector, "table-name": d.hbase_table, "zookeeper.quorum": d.hbase_zk_quorum}
    if d.hbase_znode_parent:
        opts["zookeeper.znode.parent"] = d.hbase_znode_parent
    opts["sink.buffer-flush.max-rows"] = "1"
    with_ = ",\n  ".join(f"{lit(k)} = {lit(v)}" for k, v in opts.items())
    return f"""CREATE TEMPORARY TABLE hbase_enrichment (
  rowkey STRING,
  e ROW<tag STRING, severity STRING, ref_id STRING, start_ts STRING, end_ts STRING>,
  PRIMARY KEY (rowkey) NOT ENFORCED
) WITH (
  {with_}
)"""


def catalog_ddl():
    """The Iceberg catalog: Lakekeeper over REST on MinIO (oss), or the Hive Metastore on
    HDFS (cdp). Tables are created before a job is deployed (through Trino, or through Flink
    in the cdp profile), so jobs only need the catalog."""
    d = deployment.current()
    with_ = ",\n  ".join(f"{lit(k)} = {lit(v)}" for k, v in d.catalog_options.items())
    return [f"CREATE CATALOG IF NOT EXISTS `{d.catalog}` WITH (\n  {with_}\n)"]


# ── Source configuration ─────────────────────────────────────────────────────

def attributes(name, cfg):
    """The source's attributes as (name, type, expr), validated."""
    out, seen = [], set()
    for a in cfg.get("attributes") or []:
        n = (a.get("name") or "").strip()
        if not n:
            continue
        check_name(n, f"source {name}: attribute")
        if n in RESERVED_NAMES:
            raise ConfigError(f"source {name}: attribute '{n}' clashes with a built-in field")
        if n in seen:
            raise ConfigError(f"source {name}: attribute '{n}' is defined twice")
        if a.get("type") not in ATTRIBUTE_TYPES:
            raise ConfigError(f"source {name}: attribute '{n}' type must be one of {', '.join(ATTRIBUTE_TYPES)}")
        if not (a.get("expr") or "").strip():
            raise ConfigError(f"source {name}: attribute '{n}' has no expression")
        seen.add(n)
        out.append((n, a["type"], a["expr"].strip()))
    return out


def attr_fields(name, cfg):
    return [(n, t) for n, t, _ in attributes(name, cfg)]


def attributes_map(name, cfg, prefix=""):
    """The typed attributes as a MAP<STRING, STRING> for scored.<source>."""
    a = attributes(name, cfg)
    if not a:
        return "CAST(NULL AS MAP<STRING, STRING>)"
    return "MAP[" + ", ".join(f"{lit(n)}, CAST({prefix}{q(n)} AS STRING)" for n, _, _ in a) + "]"


def regex_groups(pattern):
    try:
        return re.compile(pattern).groups
    except re.error as e:
        raise ConfigError(f"the pattern is not a valid regular expression: {e}") from e


# Where each record sits in Kafka: event_id is built from it.
KAFKA_POSITION = ("`kafka_topic` STRING METADATA FROM 'topic' VIRTUAL, "
                  "`kafka_partition` INT METADATA FROM 'partition' VIRTUAL, "
                  "`kafka_offset` BIGINT METADATA FROM 'offset' VIRTUAL")


def event_id_expr(name=None):
    """<topic>-<partition>-<offset>: the record's place in Kafka (raw.proxy-0-6186), unique
    across all the topics a source reads. Unlike UUID(), which Flink evaluates once per branch
    of a statement set, it is the same everywhere and when a job replays; the archive stores
    it too, so a scored event joins its raw record on event_id."""
    return "CONCAT(kafka_topic, '-', CAST(kafka_partition AS STRING), '-', CAST(kafka_offset AS STRING))"


def column_names(columns):
    """'ts STRING, a ROW<x INT, y INT>, `b` INT' -> ['ts', 'a', 'b'] (top-level names)."""
    out, depth, cur = [], 0, ""
    for ch in columns + ",":
        if ch == "," and depth == 0:
            if cur.strip():
                out.append(cur.strip().split()[0].strip("`"))
            cur = ""
            continue
        depth += ch in "<("
        depth -= ch in ">)"
        cur += ch
    return out


def avro_schema_name(name, cfg):
    """An Avro source's schema in the registry: `schema_name`, else <topic>-value (the
    Confluent topic-name strategy). Only Cloudera's format reads it."""
    if cfg.get("format") != "avro":
        return None
    return (cfg.get("schema_name") or "").strip() or (f"{cfg['topic']}-value" if cfg.get("topic") else None)


def source_topic(name, cfg):
    """Where a source reads: {"topic": name} or {"pattern": regex} (several topics, e.g.
    iot_devices\\..*), for kafka_table. Exactly one of `topic` and `topic_pattern`."""
    topic, pattern = (cfg.get("topic") or "").strip(), (cfg.get("topic_pattern") or "").strip()
    if bool(topic) == bool(pattern):
        raise ConfigError(f"source {name}: give a Kafka topic or a topic pattern, not both")
    if pattern:
        try:
            re.compile(pattern)
        except re.error as e:
            raise ConfigError(f"source {name}: topic pattern: {e}")
        return {"pattern": pattern}
    return {"topic": topic}


def source_table_ddl(name, cfg, group, bounded=False):
    table = f"raw_{name}"
    if cfg["format"] == "regex":
        ddl = kafka_table(table, [("line", "STRING")], group=group, fmt="raw", **source_topic(name, cfg),
                          extra=KAFKA_POSITION)
    elif cfg["format"] in ("json", "avro"):
        # Avro: the Confluent wire format, each record's schema fetched by id from the registry
        # (Cloudera Schema Registry speaks this API); its fields are read by these column names.
        if not (cfg.get("json_columns") or "").strip():
            raise ConfigError(f"source {name}: list the {cfg['format'].upper()} columns")
        ddl = kafka_table(table, cfg["json_columns"], group=group, extra=KAFKA_POSITION, **source_topic(name, cfg),
                          fmt=cfg["format"], schema_name=avro_schema_name(name, cfg))
    else:
        raise ConfigError(f"source {name}: unknown format {cfg['format']}")
    if bounded:
        ddl = ddl[:-1] + ",\n  'scan.bounded.mode' = 'latest-offset'\n)"
    return table, ddl


def parse_select(name, cfg, source_table):
    """The SELECT that turns raw records into the envelope, the typed attributes and the
    original text. An empty mapping means NULL; `ts` is required."""
    check_name(name, "source")
    if cfg.get("event_class") and not NAME_RE.match(cfg["event_class"]):
        raise ConfigError(f"source {name}: event class '{cfg['event_class']}' is not a valid name")
    mappings = cfg.get("mappings") or {}
    missing = [n for n in REQUIRED_MAPPINGS if not (mappings.get(n) or "").strip()]
    if missing:
        raise ConfigError(f"source {name}: no mapping for {', '.join(missing)}")
    expr = {n: (mappings.get(n) or "").strip() or "NULL" for n, _ in MAPPED_FIELDS}
    expr["event_id"] = event_id_expr(name)        # not a mapping: older configurations' one is ignored
    expr["source"] = lit(name)
    expr["event_class"] = lit(cfg.get("event_class") or "other")
    types = dict(COMMON_FIELDS + MAPPED_FIELDS)
    order = [n for n, _ in COMMON_FIELDS] + ["raw_line"]
    select = [f"CAST({expr[n]} AS {types[n]}) AS {q(n)}" for n in order]
    select += [f"CAST({e} AS {t}) AS {q(n)}" for n, t, e in attributes(name, cfg)]
    select = ",\n  ".join(select)
    if cfg["format"] == "regex":
        n = regex_groups(cfg["pattern"])
        if n == 0:
            raise ConfigError(f"source {name}: the pattern has no capture groups")
        groups = ",\n    ".join(
            f"REGEXP_EXTRACT(line, {lit(cfg['pattern'])}, {i}) AS g{i}" for i in range(1, n + 1))
        inner = f"(SELECT line, kafka_topic, kafka_partition, kafka_offset,\n    {groups}\n  FROM {q(source_table)}) AS r"
        return f"SELECT\n  {select}\nFROM {inner}\nWHERE g1 IS NOT NULL AND g1 <> ''"
    return f"SELECT\n  {select}\nFROM {q(source_table)}"


def parse_preview(name, cfg, limit=10):
    """A bounded read of the topic, through the parser, for the Preview button."""
    table, src = source_table_ddl(name, cfg, group=group_id("preview", name), bounded=True)
    src = src.replace("'group-offsets'", "'earliest-offset'")
    return [
        "SET 'execution.runtime-mode' = 'batch'",
        src,
        f"SELECT * FROM (\n{parse_select(name, cfg, table)}\n) LIMIT {int(limit)}",
    ]


# ── Scoring ──────────────────────────────────────────────────────────────────

def source_rules(cfg, global_rules):
    """The rules one source's pipeline scores with: the global ones, then its own."""
    return list(global_rules.get("rules", [])) + list(cfg.get("rules") or [])


# Rule conditions are written in Flink SQL. The retroactive update re-scores in Trino, so a
# condition is translated for the few differences that matter, outside string literals only.
_LITERAL_RE = re.compile(r"'(?:[^']|'')*'")


def trino_condition(cond):
    """A rule condition, from Flink SQL to Trino SQL:
    CHAR_LENGTH / CHARACTER_LENGTH -> length, and attributes['k'] -> element_at(attributes, 'k')
    (Trino's subscript fails on a missing key, where Flink returns NULL). Anything else
    Trino does not accept is caught when the rule is saved."""
    parts, pos = [], 0
    for m in _LITERAL_RE.finditer(cond):
        parts += [("code", cond[pos:m.start()]), ("lit", m.group(0))]
        pos = m.end()
    parts.append(("code", cond[pos:]))
    out = []
    for i, (kind, text) in enumerate(parts):
        if kind == "code":
            text = re.sub(r"\b(CHAR_LENGTH|CHARACTER_LENGTH)\s*\(", "length(", text, flags=re.I)
            # attributes[ <literal> ]: this piece ends with "attributes[", the next is the key,
            # and the one after starts with "]".
            m = re.search(r"\battributes\s*\[\s*$", text, flags=re.I)
            if (m and i + 2 < len(parts) and parts[i + 1][0] == "lit"
                    and re.match(r"\s*\]", parts[i + 2][1])):
                text = text[:m.start()] + "element_at(attributes, "
                parts[i + 2] = ("code", re.sub(r"^\s*\]", ")", parts[i + 2][1], count=1))
        out.append(text)
    return "".join(out)


def score_sql(rules, dialect="flink"):
    active = [r for r in rules if r.get("enabled", True)]
    for r in active:
        check_name(r["name"], "rule")
        if not str(r.get("condition", "")).strip():
            raise ConfigError(f"rule {r['name']}: empty condition")
        float(r["score"])
    trino = dialect == "trino"
    string = "varchar" if trino else "STRING"
    if not active:
        return "CAST(0 AS DOUBLE)", f"CAST(NULL AS {string})"
    cond = (lambda r: trino_condition(r["condition"])) if trino else (lambda r: r["condition"])
    terms = " +\n    ".join(
        f"CASE WHEN {cond(r)} THEN {float(r['score'])} ELSE 0.0 END" for r in active)
    names = ",\n    ".join(f"CASE WHEN {cond(r)} THEN {lit(r['name'])} END" for r in active)
    score = f"LEAST(100.0, {terms})"
    if trino:  # Trino reads 70.0 as a decimal; the column is a double
        score = f"CAST({score} AS double)"
    return score, f"CONCAT_WS(',',\n    {names})"


def valid(alias):
    """The enrichment row applies only between its start and end timestamps."""
    return (
        f"({alias}.rowkey IS NOT NULL"
        f" AND (COALESCE({alias}.e.start_ts, '') = '' OR t.ts >= TO_TIMESTAMP({alias}.e.start_ts))"
        f" AND (COALESCE({alias}.e.end_ts, '') = '' OR t.ts <= TO_TIMESTAMP({alias}.e.end_ts)))"
    )


# ── Tables (created through Trino) ───────────────────────────────────────────

def ts6(fields):
    """Iceberg stores timestamps as TIMESTAMP(6)."""
    return [(n, "TIMESTAMP(6)" if t.startswith("TIMESTAMP") else t) for n, t in fields]


def source_tables(name, cfg):
    """{table key: (columns, partitioned_by_dt)} for one source: scored.<name>, the final
    events, and raw.<name> when the archive is on. Profiles write one table for all of them,
    PROFILES_TABLE."""
    a = attr_fields(name, cfg)
    tables = {
        table_key(SCORED, name): (ts6(COMMON_FIELDS) + a + ENRICHMENT_FIELDS
                                  + [("ti_status", "STRING"), ("modified_ts", "TIMESTAMP(6)")]
                                  + SCORE_FIELDS + [("dt", "STRING")], True),
    }
    if (cfg.get("archive") or {}).get("enabled"):
        tables[table_key(RAW, name)] = (ARCHIVE_COLUMNS, True)
    return tables


def ondemand_key(request_id):
    return table_key(ONDEMAND, request_id)


ARCHIVE_COLUMNS = [("kafka_ts", "TIMESTAMP(6)"), ("kafka_topic", "STRING"), ("kafka_partition", "INT"),
                   ("kafka_offset", "BIGINT"), ("event_id", "STRING"), ("raw_value", "STRING"), ("dt", "STRING")]
# One row per profile, key and period, in the topic `profiles` and the table
# profiles.all_profiles: the profile and its settings, its one aggregation's result, then
# the fixed aggregates every profile keeps. `value` is quoted in Flink SQL (VALUE is reserved).
PROFILE_RESULT_FIELDS = [
    ("profile", "STRING"), ("sources", "STRING"), ("key_field", "STRING"), ("profile_key", "STRING"),
    ("aggregation", "STRING"), ("field", "STRING"), ("value", "DOUBLE"),
    ("window_size", "STRING"), ("lateness", "STRING"),
    ("window_start", "TIMESTAMP(3)"), ("window_end", "TIMESTAMP(3)"),
    ("events", "BIGINT"), ("bytes_total", "BIGINT"), ("distinct_dst", "BIGINT"),
    ("distinct_sources", "BIGINT"), ("max_score", "DOUBLE"), ("ti_hits", "BIGINT"),
]
PROFILE_RESULT_COLUMNS = ts6(PROFILE_RESULT_FIELDS)


def profiles_tables():
    """The one profile table, partitioned by profile."""
    return {PROFILES_TABLE: (PROFILE_RESULT_COLUMNS, ["profile"])}


HISTORY_COLUMNS = [
    ("ts", "TIMESTAMP(6)"), ("log_apply_ts", "TIMESTAMP(6)"), ("ref_id", "STRING"),
    ("enrichment_type", "STRING"), ("enrichment_key", "STRING"), ("tag", "STRING"),
    ("severity", "STRING"), ("start_ts", "TIMESTAMP(6)"), ("end_ts", "TIMESTAMP(6)"), ("op", "STRING"),
]
ONDEMAND_COLUMNS = ts6(COMMON_FIELDS) + [ATTRIBUTES_MAP] + ENRICHMENT_FIELDS + [("dt", "STRING")]

TRINO_TYPES = {"STRING": "varchar", "INT": "integer", "BIGINT": "bigint", "DOUBLE": "double",
               "BOOLEAN": "boolean", "TIMESTAMP(6)": "timestamp(6)",
               "MAP<STRING, STRING>": "map(varchar, varchar)"}


def trino_type(t):
    return TRINO_TYPES[t]


def trino_create_schema(stage):
    return f'CREATE SCHEMA IF NOT EXISTS "{CATALOG}"."{stage}"'


def trino_create_table(key, columns, partitioned):
    """`partitioned`: True for the dt partition, False for none, or a list of columns."""
    body = ",\n  ".join(f'"{n}" {trino_type(t)}' for n, t in columns)
    parts = ["dt"] if partitioned is True else list(partitioned or [])
    props = "format_version = 2" + (f", partitioning = ARRAY[{', '.join(lit(c) for c in parts)}]" if parts else "")
    return f"CREATE TABLE IF NOT EXISTS {trino_table(key)} (\n  {body}\n) WITH ({props})"


def trino_add_columns(key, columns, existing):
    """ALTER TABLE statements for the columns a table does not have yet (a source gained
    an attribute). A changed type is not migrated: rename the attribute instead."""
    return [f'ALTER TABLE {trino_table(key)} ADD COLUMN "{n}" {trino_type(t)}'
            for n, t in columns if n not in existing]


# ── Tables created by Flink (cdp profile: there is no Trino on CDP) ─────────────
# The same tables, in the Iceberg catalog the jobs use (the Hive Metastore on CDP), created
# through the SQL Gateway before a job is deployed. Flink jobs still only INSERT.

def flink_create_database(stage):
    return f"CREATE DATABASE IF NOT EXISTS `{deployment.current().catalog}`.`{flink_database(stage)}`"


def flink_create_table(key, columns, partitioned):
    """`partitioned`: True for the dt partition, False for none, or a list of columns
    (identity partitions, as in trino_create_table). Iceberg format version 2."""
    body = ",\n  ".join(f"{q(n)} {t}" for n, t in columns)
    parts = ["dt"] if partitioned is True else list(partitioned or [])
    by = f"\nPARTITIONED BY ({', '.join(q(c) for c in parts)})" if parts else ""
    return f"CREATE TABLE IF NOT EXISTS {flink_table(key)} (\n  {body}\n){by}\nWITH ('format-version' = '2')"


def flink_add_columns(key, columns, existing):
    """ALTER TABLE for the columns a table does not have yet (a source gained an attribute)."""
    missing = [(n, t) for n, t in columns if n not in existing]
    if not missing:
        return []
    return [f"ALTER TABLE {flink_table(key)} ADD ({', '.join(f'{q(n)} {t}' for n, t in missing)})"]


def flink_table_ddl(tables):
    """Every statement that creates `tables` ({key: (columns, partitioned)}), databases first."""
    stages = sorted({split_key(k)[0] for k in tables})
    return ([flink_create_database(st) for st in stages]
            + [flink_create_table(k, cols, parts) for k, (cols, parts) in tables.items()])


def trino_views(sources, existing_tables):
    """scored.all_sources: one query surface over every source's scored table. Each source's typed attributes become the `attributes` map, as on
    scored.<source>. `existing_tables` holds table keys (stage.name)."""
    def amap(name, cfg):
        a = attr_fields(name, cfg)
        if not a:
            return "CAST(MAP() AS map(varchar, varchar))"
        keys = ", ".join(lit(n) for n, _ in a)
        vals = ", ".join(f'CAST("{n}" AS varchar)' for n, _ in a)
        return f"MAP(ARRAY[{keys}], ARRAY[{vals}])"

    common = ", ".join(f'"{n}"' for n, _ in COMMON_FIELDS)
    out = []
    for stage, extra in ((SCORED, ENRICHMENT_FIELDS + [("ti_status", ""), ("modified_ts", "")] + SCORE_FIELDS),):
        parts = [f"SELECT {common}, {amap(n, c)} AS attributes, "
                 + ", ".join(f'"{x}"' for x, _ in extra) + f", dt FROM {trino_table(table_key(stage, n))}"
                 for n, c in sorted(sources.items()) if table_key(stage, n) in existing_tables]
        if parts:
            out.append(f"CREATE OR REPLACE VIEW {trino_table(table_key(stage, ALL_SOURCES))} AS\n"
                       + "\nUNION ALL\n".join(parts))
    return out


# ── Per-source jobs ──────────────────────────────────────────────────────────

def pipeline_job(name, cfg, global_rules):
    """Parse, enrich, score and index one source in one job. Two outputs from one read of
    the raw topic: the Iceberg table scored.<source>, and the Kafka topic scored.<source> for
    everything downstream (profiles, the Grafana rollups, a SIEM)."""
    check_name(name, "source")
    score, details = score_sql(source_rules(cfg, global_rules))
    table, src = source_table_ddl(name, cfg, group=group_id("pipeline", name))
    attrs = [n for n, _ in attr_fields(name, cfg)]
    common = [n for n, _ in COMMON_FIELDS]
    sink = kafka_table("scored_out", SCORED_FIELDS, topic=f"scored.{name}", client=group_id("pipeline", name))
    parsed_view = f"CREATE TEMPORARY VIEW parsed AS\n{parse_select(name, cfg, table)}"
    base = ", ".join(f"t.{q(n)}" for n in common + attrs)
    hbase = deployment.current().hbase
    pick = (lambda f: f"CASE WHEN {valid('d')} THEN d.e.{f} WHEN {valid('i')} THEN i.e.{f} END") if hbase \
        else (lambda f: "CAST(NULL AS STRING)")          # no HBase: no live threat-intel lookup
    joins = """
  LEFT JOIN hbase_enrichment FOR SYSTEM_TIME AS OF t.proc AS d ON t.dkey = d.rowkey
  LEFT JOIN hbase_enrichment FOR SYSTEM_TIME AS OF t.proc AS i ON t.ikey = i.rowkey""" if hbase else ""
    enriched = f"""SELECT {base},
    {attributes_map(name, cfg, 't.')} AS attributes,
    {pick('tag')} AS ti_tag,
    {pick('severity')} AS ti_severity,
    {pick('ref_id')} AS ti_ref
  FROM (
    SELECT *, CONCAT('domain:', COALESCE(domain, '')) AS dkey,
              CONCAT('ip:', COALESCE(dst_ip, '')) AS ikey, PROCTIME() AS proc
    FROM parsed
  ) AS t{joins}"""
    # `attributes` lets a global rule read a source-specific field safely:
    # attributes['qtype'] is NULL on sources without it, where `qtype` would not compile.
    scored_cols = ", ".join(q(n) for n in common + attrs + ["attributes", "ti_tag", "ti_severity", "ti_ref"])
    scored_view = f"""CREATE TEMPORARY VIEW scored AS
SELECT {scored_cols},
  {score} AS cyberscore,
  {details} AS score_details
FROM (
  {enriched}
) AS x"""
    dt = "DATE_FORMAT(ts, 'yyyy-MM-dd')"
    c6 = ", ".join("CAST(ts AS TIMESTAMP(6))" if n == "ts" else q(n) for n in common)
    a_cols = "".join(f", {q(n)}" for n in attrs)
    # Name the target columns: Flink inserts by position, and a column added later by
    # ALTER TABLE (a new attribute) sits at the end of the table, after dt.
    tables = source_tables(name, cfg)
    into = lambda key: f"INSERT INTO {flink_table(key)} ({', '.join(q(n) for n, _ in tables[key][0])})"
    to_events = f"""{into(table_key(SCORED, name))}
SELECT {c6}{a_cols}, ti_tag, ti_severity, ti_ref,
  CASE WHEN ti_tag IS NOT NULL THEN 'LIVE' END, CAST(NULL AS TIMESTAMP(6)),
  cyberscore, score_details, {dt}
FROM scored"""
    to_kafka = f"""INSERT INTO scored_out
SELECT {', '.join(q(n) for n in common)}, attributes,
  ti_tag, ti_severity, ti_ref, cyberscore, score_details
FROM scored"""
    return catalog_ddl() + [src] + ([hbase_enrichment_ddl()] if hbase else []) + [sink, parsed_view, scored_view,
                            f"EXECUTE STATEMENT SET\nBEGIN\n{to_events};\n{to_kafka};\nEND"]


def archive_job(name, cfg):
    """Copy the raw topic(s), record for record, with their Kafka coordinates and the
    event_id the pipeline gives the same record. Its own job, so a parser or rule change
    never pauses archiving."""
    check_name(name, "source")
    meta = "kafka_ts TIMESTAMP_LTZ(3) METADATA FROM 'timestamp' VIRTUAL,\n  " + KAFKA_POSITION
    if cfg.get("format") == "avro":
        # Avro bytes are not readable text: archive each record decoded, as JSON.
        cols = column_names(cfg["json_columns"])
        src = kafka_table("avro_archive", cfg["json_columns"], group=group_id("archive", name), fmt="avro",
                          extra=meta, schema_name=avro_schema_name(name, cfg), **source_topic(name, cfg))
        value = "JSON_OBJECT(" + ", ".join(f"KEY {lit(c)} VALUE {q(c)}" for c in cols) + ")"
        archive = (f"CREATE TEMPORARY VIEW raw_archive AS SELECT kafka_ts, kafka_topic, kafka_partition, kafka_offset, "
                   f"{value} AS raw_value FROM avro_archive")
        pre = [src, archive]
    else:
        pre = [kafka_table("raw_archive", [("raw_value", "STRING")], group=group_id("archive", name), fmt="raw",
                           extra=meta, **source_topic(name, cfg))]
    insert = f"""INSERT INTO {flink_table(table_key(RAW, name))} ({', '.join(q(n) for n, _ in ARCHIVE_COLUMNS)})
SELECT CAST(kafka_ts AS TIMESTAMP(6)), kafka_topic, kafka_partition, kafka_offset, {event_id_expr()}, raw_value,
  DATE_FORMAT(CAST(kafka_ts AS TIMESTAMP(3)), 'yyyy-MM-dd')
FROM raw_archive"""
    return catalog_ddl() + pre + [insert]


def _aggregation_sql(p):
    agg, f = p["aggregation"], p.get("field")
    if agg == "COUNT":
        return "CAST(COUNT(*) AS DOUBLE)"
    if agg == "COUNT_DISTINCT":
        return f"CAST(COUNT(DISTINCT {q(f)}) AS DOUBLE)"
    return f"{agg}(CAST({q(f)} AS DOUBLE))"           # SUM, MIN, MAX


def profile_job(p):
    """One profile's Flink job: its sources' scored topics, grouped by its key fields over
    tumbling periods, waiting its lateness; one row per key and period, with its aggregation
    as `value` and the fixed aggregates, to the topic `profiles` and profiles.all_profiles."""
    check_profile(p)
    name, srcs, keys = p["name"], p["sources"], p["key_fields"]
    if ANY in srcs:
        where = {"pattern": r"scored\..*"}
    else:
        where = {"topic": ";".join(f"scored.{s}" for s in srcs)}        # Kafka: ; separates topics
    src = kafka_table("scored_src", SCORED_FIELDS, group=group_id("profile", name),
                      extra=f"WATERMARK FOR `ts` AS `ts` - {flink_interval(p.get('lateness_seconds') or 0)}", **where)
    key_value = "CONCAT_WS('|', " + ", ".join(f"CAST({q(k)} AS STRING)" for k in keys) + ")"
    rows = f"""CREATE TEMPORARY VIEW profile_rows AS
SELECT {lit(name)} AS profile, {lit(profile_sources(p))} AS sources, {lit(profile_key_field(p))} AS key_field,
  {key_value} AS profile_key,
  {lit(p["aggregation"])} AS aggregation, {lit(p.get("field") or "")} AS field, {_aggregation_sql(p)} AS `value`,
  {lit(window_label(p["window_seconds"]))} AS window_size, {lit(window_label(p.get("lateness_seconds") or 0))} AS lateness,
  window_start, window_end,
  COUNT(*) AS events, SUM(byte_count) AS bytes_total, COUNT(DISTINCT dst_ip) AS distinct_dst,
  COUNT(DISTINCT source) AS distinct_sources, MAX(cyberscore) AS max_score, COUNT(ti_tag) AS ti_hits
FROM TABLE(TUMBLE(TABLE scored_src, DESCRIPTOR(ts), {flink_interval(p["window_seconds"])}))
WHERE {" AND ".join(f"{q(k)} IS NOT NULL" for k in keys)}
GROUP BY window_start, window_end, {", ".join(q(k) for k in keys)}"""
    names = [n for n, _ in PROFILE_RESULT_FIELDS]
    sel = ", ".join(f"CAST({q(n)} AS TIMESTAMP(6))" if n in ("window_start", "window_end") else q(n) for n in names)
    sink = kafka_table("profile_out", PROFILE_RESULT_FIELDS, topic=PROFILES_TOPIC, client=group_id("profile", name))
    to_kafka = f"INSERT INTO profile_out\nSELECT {', '.join(q(n) for n in names)} FROM profile_rows"
    to_lake = (f"INSERT INTO {flink_table(PROFILES_TABLE)} ({', '.join(q(n) for n in names)})\n"
               f"SELECT {sel} FROM profile_rows")
    return catalog_ddl() + [src, sink, rows, f"EXECUTE STATEMENT SET\nBEGIN\n{to_kafka};\n{to_lake};\nEND"]


# ── Threat intelligence ingest ───────────────────────────────────────────────

TI_FIELDS = [
    ("ref_id", "STRING"), ("type", "STRING"), ("indicator", "STRING"), ("tag", "STRING"),
    ("severity", "STRING"), ("start_ts", "STRING"), ("end_ts", "STRING"), ("op", "STRING"),
]


def ti_ingest_job():
    """Each indicator change goes to HBase (the current value, read by every pipeline) and
    to the Enrichment History table in Iceberg (every version, read by the retroactive
    update and by on-demand enrichment). An `expire` sets end_ts to now."""
    src = kafka_table("ti_updates", TI_FIELDS, topic="ti.updates", group=group_id("ti-ingest"))
    end = "CASE WHEN op = 'expire' THEN DATE_FORMAT(LOCALTIMESTAMP, 'yyyy-MM-dd HH:mm:ss') ELSE NULLIF(end_ts, '') END"
    to_hbase = f"""INSERT INTO hbase_enrichment
SELECT CONCAT(`type`, ':', `indicator`),
  ROW(tag, severity, ref_id, start_ts, {end})
FROM ti_updates WHERE `indicator` IS NOT NULL AND `type` IN ('domain', 'ip')"""
    to_lake = f"""INSERT INTO {flink_table(HISTORY)}
SELECT CAST(LOCALTIMESTAMP AS TIMESTAMP(6)), CAST(NULL AS TIMESTAMP(6)), ref_id, `type`, `indicator`, tag, severity,
  CAST(TO_TIMESTAMP(start_ts) AS TIMESTAMP(6)), CAST(TO_TIMESTAMP({end}) AS TIMESTAMP(6)), op
FROM ti_updates WHERE `indicator` IS NOT NULL AND `type` IN ('domain', 'ip')"""
    if not deployment.current().hbase:       # no HBase: the history only
        return catalog_ddl() + [src, to_lake]
    return catalog_ddl() + [src, hbase_enrichment_ddl(),
                            f"EXECUTE STATEMENT SET\nBEGIN\n{to_hbase};\n{to_lake};\nEND"]


# ── On-demand enrichment (Flink batch) ───────────────────────────────────────

TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}(:\d{2})?$")


def ondemand_job(request_id, start, end, sources):
    """Re-enrich a slice of the chosen sources' scored events with what is known now about each
    indicator: its newest-ingested history row, applied only to events inside that row's
    window. Older rows are superseded, not alternatives: if v2 narrows v1's window, events
    outside v2's window are untagged, as the retroactive update (CANCELLED) and live triage do.

    `sources` is {name: config}; each source's attributes become the `attributes` map. The
    scored table's own ti_* columns are ignored: this is a fresh enrichment."""
    check_name(request_id, "request")
    for v in (start, end):
        if not TS_RE.match(v or ""):
            raise ConfigError(f"'{v}': use YYYY-MM-DD HH:MM")
    if not sources:
        raise ConfigError("pick at least one source")
    start = start if len(start) > 16 else start + ":00"
    end = end if len(end) > 16 else end + ":00"
    common = ", ".join(q(n) for n, _ in COMMON_FIELDS)
    slices = "\n  UNION ALL\n  ".join(
        f"SELECT {common}, {attributes_map(n, c)} AS attributes, dt "
        f"FROM {flink_table(table_key(SCORED, check_name(n, 'source')))}\n"
        f"  WHERE ts BETWEEN TIMESTAMP {lit(start)} AND TIMESTAMP {lit(end)}"
        for n, c in sorted(sources.items()))

    # One row per indicator (its newest version), so each join matches at most one row.
    def join(alias, typ, col):
        return (f"LEFT JOIN (\n"
                f"    SELECT * FROM (\n"
                f"      SELECT h.*, ROW_NUMBER() OVER (PARTITION BY h.enrichment_key ORDER BY h.ts DESC) AS vn\n"
                f"      FROM {flink_table(HISTORY)} AS h WHERE h.enrichment_type = '{typ}'\n"
                f"    ) WHERE vn = 1\n"
                f"  ) AS {alias}\n"
                f"    ON {alias}.enrichment_key = p.{col}\n"
                f"   AND p.ts >= {alias}.start_ts AND ({alias}.end_ts IS NULL OR p.ts <= {alias}.end_ts)")

    pcols = ", ".join(f"p.{q(n)}" for n, _ in COMMON_FIELDS)
    select = f"""SELECT {pcols}, p.attributes,
  COALESCE(d.tag, i.tag) AS ti_tag, COALESCE(d.severity, i.severity) AS ti_severity,
  COALESCE(d.ref_id, i.ref_id) AS ti_ref, p.dt
FROM (
  {slices}
) AS p
{join('d', 'domain', 'domain')}
{join('i', 'ip', 'dst_ip')}"""
    return ["SET 'execution.runtime-mode' = 'batch'"] + catalog_ddl() + [
        f"INSERT INTO {flink_table(ondemand_key(request_id))}\n{select}"]


# ── Retroactive update (Trino) ───────────────────────────────────────────────

def rescore_check(name, cfg, global_rules):
    """Trino: plan the re-score over an empty row with the source's columns, so a rule
    Trino cannot evaluate is refused when it is saved, before any table exists."""
    columns = source_tables(name, cfg)[table_key(SCORED, name)][0]
    empty = "(SELECT " + ", ".join(f"CAST(NULL AS {trino_type(t)}) AS {q2(n)}" for n, t in columns) + ")"
    return "EXPLAIN " + rescore_select(name, cfg, global_rules, "false", relation=empty)


def rescore_select(name, cfg, global_rules, where, relation=None):
    """Trino: event_id, new_score, new_details for the rows of scored.<name> matching
    `where`, scored with the source's current rules as its pipeline would. A CANCELLED
    event is scored as if it had no threat-intel match; it keeps its ti_* values as a record."""
    check_name(name, "source")
    score, details = score_sql(source_rules(cfg, global_rules), dialect="trino")
    columns = [n for n, _ in source_tables(name, cfg)[table_key(SCORED, name)][0]]
    ti = {n for n, _ in ENRICHMENT_FIELDS}
    row = [f'CASE WHEN ti_status = \'CANCELLED\' THEN NULL ELSE "{n}" END AS "{n}"' if n in ti else f'"{n}"'
           for n in columns]
    a = attr_fields(name, cfg)
    amap = (f"MAP(ARRAY[{', '.join(lit(n) for n, _ in a)}], ARRAY[{', '.join(f'CAST({q2(n)} AS varchar)' for n, _ in a)}])"
            if a else "CAST(MAP() AS map(varchar, varchar))")
    return f"""SELECT event_id, {score} AS new_score,
  {details} AS new_details
FROM (
  SELECT {', '.join(row)},
    {amap} AS attributes
  FROM {relation or trino_table(table_key(SCORED, name))} AS t WHERE {where}
) AS x"""


def q2(name):
    """A Trino identifier."""
    return f'"{name}"'


def retro_statements(cutoff, sources, global_rules):
    """Trino statements that apply every pending history row up to `cutoff` (a timestamp
    literal string) to past events in each source's events table, re-score the events they
    changed, then mark those rows applied. `sources` is {name: config}, the sources that
    have an events table. One MERGE per table and indicator type, so an event matching both
    a domain and an IP update is never matched twice.

    Events inside the indicator's window get its values and status MODIFIED; events that
    carry this indicator but now fall outside the window are marked CANCELLED. Both get
    modified_ts = cutoff, which is how the re-score finds this run's rows.

    An event whose state would not change is left alone (no status, modified_ts or score
    change): one inside the window that already has exactly these values, as LIVE (triage
    tagged it) or MODIFIED (an earlier run did), and one already CANCELLED outside it. A
    CANCELLED event back inside the window does change, to MODIFIED. Trino's MERGE has no
    "do nothing" clause, so the CANCELLED clause repeats `NOT inside`: otherwise an
    unchanged event inside the window would fall through to it."""
    c = lit(cutoff)
    inside = "(e.ts >= u.start_ts AND (u.end_ts IS NULL OR e.ts <= u.end_ts))"
    unchanged = ("(COALESCE(e.ti_status, '') IN ('LIVE', 'MODIFIED') AND e.ti_tag IS NOT DISTINCT FROM u.tag"
                 " AND e.ti_severity IS NOT DISTINCT FROM u.severity AND e.ti_ref IS NOT DISTINCT FROM u.ref_id)")
    out = []
    for name, cfg in sorted(sources.items()):
        table = trino_table(table_key(SCORED, check_name(name, 'source')))
        for typ, col in (("domain", "domain"), ("ip", "dst_ip")):
            out.append(f"""MERGE INTO {table} AS e
USING (
  SELECT enrichment_key, tag, severity, ref_id, start_ts, end_ts FROM (
    SELECT h.*, row_number() OVER (PARTITION BY enrichment_key ORDER BY ts DESC) AS rn
    FROM {trino_table(HISTORY)} h
    WHERE log_apply_ts IS NULL AND enrichment_type = '{typ}' AND ts <= TIMESTAMP {c}
  ) WHERE rn = 1
) AS u
ON e.{col} = u.enrichment_key
WHEN MATCHED AND {inside} AND NOT {unchanged} THEN UPDATE SET
  ti_tag = u.tag, ti_severity = u.severity, ti_ref = u.ref_id,
  ti_status = 'MODIFIED', modified_ts = TIMESTAMP {c}
WHEN MATCHED AND NOT {inside} AND e.ti_ref = u.ref_id
     AND e.ti_status IS DISTINCT FROM 'CANCELLED' THEN UPDATE SET
  ti_status = 'CANCELLED', modified_ts = TIMESTAMP {c}""")
        # After both indicator types, so an event changed by each is scored on its final values.
        out.append(f"""MERGE INTO {table} AS e
USING (
{rescore_select(name, cfg, global_rules, f"modified_ts = TIMESTAMP {c}")}
) AS s
ON e.event_id = s.event_id AND e.modified_ts = TIMESTAMP {c}
WHEN MATCHED THEN UPDATE SET cyberscore = s.new_score, score_details = s.new_details""")
    out.append(f"""UPDATE {trino_table(HISTORY)} SET log_apply_ts = localtimestamp(6)
WHERE log_apply_ts IS NULL AND ts <= TIMESTAMP {c}""")
    return out


# ── Dashboards: per-minute rollups in PostgreSQL, for Grafana ─────────────────
# Grafana over Trino planned every panel over thousands of tiny Iceberg files and got Trino
# OOM-killed; dashboards read these small tables instead. One shared Flink job reads the
# scored topics, the profiles topic and ti.updates, and upserts into schema `dash` of the
# console's database. The console creates the tables (dash_ddl) before deploying the job.

DASH_SCHEMA = "dash"
DASH_JDBC_URL = "jdbc:postgresql://catalog-db:5432/cyber"
DASH_JDBC_USER = DASH_JDBC_PASSWORD = "lakekeeper"       # the console's own database user
HIGH_SCORE = 70
SCORE_BANDS = [(0, 0, "0"), (1, 39, "1-39"), (40, 69, "40-69"), (70, 100, "70-100")]

# name -> (Flink-written fields, primary key, Postgres-only columns). A primary key makes
# the JDBC sink an upsert (INSERT ... ON CONFLICT); none makes it append.
_T = "TIMESTAMP(3)"
DASH_TABLES = {
    "events_minute": ([("minute", _T), ("source", "STRING"), ("events", "BIGINT"), ("high_score", "BIGINT"),
                       ("ti_hits", "BIGINT"), ("bytes", "BIGINT"), ("hosts", "BIGINT")], ["minute", "source"], []),
    "scores_minute": ([("minute", _T), ("source", "STRING"), ("band", "STRING"), ("events", "BIGINT")],
                      ["minute", "source", "band"], []),
    "rules_minute": ([("minute", _T), ("source", "STRING"), ("rule", "STRING"), ("events", "BIGINT")],
                     ["minute", "source", "rule"], []),
    # ti_status: LIVE as Flink writes it; a retroactive update rebuilds its minutes from the
    # lakehouse with MODIFIED and CANCELLED (lake_rollup_queries).
    "ti_minute": ([("minute", _T), ("source", "STRING"), ("ti_ref", "STRING"), ("ti_tag", "STRING"),
                   ("ti_severity", "STRING"), ("src_ip", "STRING"), ("ti_status", "STRING"), ("events", "BIGINT")],
                  ["minute", "source", "ti_ref", "ti_tag", "ti_severity", "src_ip", "ti_status"], []),
    "high_events": ([("event_id", "STRING"), ("ts", _T), ("source", "STRING"), ("src_ip", "STRING"),
                     ("dst_ip", "STRING"), ("domain", "STRING"), ("dst_port", "INT"), ("action", "STRING"),
                     ("cyberscore", "DOUBLE"), ("score_details", "STRING"), ("ti_tag", "STRING")], ["event_id"], []),
    "profiles": ([("profile", "STRING"), ("profile_key", "STRING"), ("window_start", _T), ("window_end", _T),
                  ("sources", "STRING"), ("key_field", "STRING"), ("aggregation", "STRING"), ("field", "STRING"),
                  ("value", "DOUBLE"), ("window_size", "STRING"), ("events", "BIGINT"), ("bytes_total", "BIGINT"),
                  ("distinct_dst", "BIGINT"), ("distinct_sources", "BIGINT"), ("max_score", "DOUBLE"),
                  ("ti_hits", "BIGINT")], ["profile", "profile_key", "window_start"], []),
    # Keyed by the Kafka message: a job restarted before its first checkpoint re-reads
    # messages, and an upsert on (partition, offset) makes that harmless.
    "indicator_changes": ([("kafka_partition", "INT"), ("kafka_offset", "BIGINT"), ("received", _T),
                           ("ref_id", "STRING"), ("op", "STRING"), ("type", "STRING"), ("indicator", "STRING"),
                           ("tag", "STRING"), ("severity", "STRING"), ("start_ts", _T), ("end_ts", _T)],
                          ["kafka_partition", "kafka_offset"], ["applied_at timestamp"]),
    "indicators": ([("ref_id", "STRING"), ("type", "STRING"), ("indicator", "STRING"), ("tag", "STRING"),
                    ("severity", "STRING"), ("start_ts", _T), ("end_ts", _T), ("op", "STRING"), ("received", _T)],
                   ["ref_id"], []),
}
# Written by the console, not Flink: what each retroactive update changed.
DASH_CONSOLE_TABLES = {
    "retro_runs": "run_at timestamp NOT NULL, source text NOT NULL, status text NOT NULL, events bigint NOT NULL",
}
# Rollup tables trimmed to the retention window, by their time column.
DASH_RETENTION = {"events_minute": "minute", "scores_minute": "minute", "rules_minute": "minute",
                  "ti_minute": "minute", "high_events": "ts", "profiles": "window_start"}
_PG_TYPES = {"STRING": "text", "BIGINT": "bigint", "INT": "integer", "DOUBLE": "double precision", _T: "timestamp"}


def dash_ddl():
    """PostgreSQL statements creating schema dash and its tables (idempotent)."""
    out = [f"CREATE SCHEMA IF NOT EXISTS {DASH_SCHEMA}"]
    for name, (fields, pk, extra) in DASH_TABLES.items():
        body = list(extra) + [f'"{n}" {_PG_TYPES[t]}' + (" NOT NULL" if n in pk else "") for n, t in fields]
        if pk:
            body.append("PRIMARY KEY (" + ", ".join(f'"{k}"' for k in pk) + ")")
        out.append(f"CREATE TABLE IF NOT EXISTS {DASH_SCHEMA}.{name} (\n  " + ",\n  ".join(body) + "\n)")
    for name, body in DASH_CONSOLE_TABLES.items():
        out.append(f"CREATE TABLE IF NOT EXISTS {DASH_SCHEMA}.{name} ({body})")
    for name, col in DASH_RETENTION.items():
        out.append(f'CREATE INDEX IF NOT EXISTS {name}_{col} ON {DASH_SCHEMA}.{name} ("{col}")')
    return out


def dash_retention_sql(days):
    return [f'DELETE FROM {DASH_SCHEMA}.{t} WHERE "{c}" < now() - make_interval(days => {int(days)})'
            for t, c in DASH_RETENTION.items()]


def _jdbc_sink(name):
    fields, pk, _ = DASH_TABLES[name]
    body = cols(fields) + (f",\n  PRIMARY KEY ({', '.join(q(k) for k in pk)}) NOT ENFORCED" if pk else "")
    opts = {"connector": "jdbc", "url": DASH_JDBC_URL, "table-name": f"{DASH_SCHEMA}.{name}",
            "username": DASH_JDBC_USER, "password": DASH_JDBC_PASSWORD,
            "sink.buffer-flush.interval": "5s", "sink.buffer-flush.max-rows": "500"}
    with_ = ",\n  ".join(f"{lit(k)} = {lit(v)}" for k, v in opts.items())
    return f"CREATE TEMPORARY TABLE {q('dash_' + name)} (\n  {body}\n) WITH (\n  {with_}\n)"


def dashboards_job():
    """The shared job behind Grafana: 1-minute rollups of every scored topic, the high-score
    events themselves, every profile row, and the threat-intel changes, into schema dash."""
    scored = kafka_table("scored_src", SCORED_FIELDS, pattern=r"scored\..*", group=group_id("dashboards"),
                         extra=f"WATERMARK FOR `ts` AS `ts` - {flink_interval(30)}")
    profiles = kafka_table("profiles_src", PROFILE_RESULT_FIELDS, topic=PROFILES_TOPIC, group=group_id("dashboards"))
    ti = kafka_table("ti_src", TI_FIELDS, topic="ti.updates", group=group_id("dashboards"),
                     extra="`kafka_partition` INT METADATA FROM 'partition' VIRTUAL, "
                           "`kafka_offset` BIGINT METADATA FROM 'offset' VIRTUAL, "
                           "`kafka_ts` TIMESTAMP_LTZ(3) METADATA FROM 'timestamp' VIRTUAL")
    # Group windows (GROUP BY TUMBLE), not window TVFs: TVF aggregations buffer in managed
    # memory, and four of them in one slot (managed memory is ~8 MB a slot here) failed with
    # "minBucketMemorySize is not valid". Group windows keep their state on the heap.
    iv = flink_interval(60)
    minute, by = f"TUMBLE_START(ts, {iv})", f"TUMBLE(ts, {iv})"
    band = "CASE " + " ".join(f"WHEN cyberscore <= {hi} THEN {lit(label)}" for _, hi, label in SCORE_BANDS) + " END"
    tagged = "ti_tag IS NOT NULL"
    end = "CASE WHEN op = 'expire' THEN LOCALTIMESTAMP ELSE TO_TIMESTAMP(NULLIF(end_ts, '')) END"
    into = lambda name: f"INSERT INTO {q('dash_' + name)}"
    inserts = [
        f"""{into('events_minute')}
SELECT {minute}, source, COUNT(*), COUNT(*) FILTER (WHERE cyberscore >= {HIGH_SCORE}),
  COUNT(*) FILTER (WHERE {tagged}), COALESCE(SUM(byte_count), 0), COUNT(DISTINCT src_ip)
FROM scored_src GROUP BY {by}, source""",
        f"""{into('scores_minute')}
SELECT {minute}, source, {band}, COUNT(*)
FROM scored_src GROUP BY {by}, source, {band}""",
        f"""{into('rules_minute')}
SELECT {minute}, source, rule, COUNT(*)
FROM scored_src CROSS JOIN UNNEST(SPLIT(score_details, ',')) AS r(rule)
WHERE score_details IS NOT NULL AND score_details <> '' AND rule <> ''
GROUP BY {by}, source, rule""",
        f"""{into('ti_minute')}
SELECT {minute}, source, COALESCE(ti_ref, ''), ti_tag, COALESCE(ti_severity, ''), COALESCE(src_ip, ''), 'LIVE', COUNT(*)
FROM scored_src WHERE {tagged}
GROUP BY {by}, source, ti_ref, ti_tag, ti_severity, src_ip""",
        f"""{into('high_events')}
SELECT event_id, ts, source, src_ip, dst_ip, domain, dst_port, action, cyberscore, score_details, ti_tag
FROM scored_src WHERE cyberscore >= {HIGH_SCORE} AND event_id IS NOT NULL""",
        f"""{into('profiles')}
SELECT profile, profile_key, window_start, window_end, sources, key_field, aggregation, field, `value`,
  window_size, events, bytes_total, distinct_dst, distinct_sources, max_score, ti_hits
FROM profiles_src WHERE profile IS NOT NULL AND profile_key IS NOT NULL AND window_start IS NOT NULL""",
        f"""{into('indicator_changes')}
SELECT kafka_partition, kafka_offset, CAST(kafka_ts AS TIMESTAMP(3)), ref_id, op, `type`, `indicator`, tag, severity,
  TO_TIMESTAMP(NULLIF(start_ts, '')), {end}
FROM ti_src WHERE `indicator` IS NOT NULL AND ref_id IS NOT NULL""",
        f"""{into('indicators')}
SELECT ref_id, `type`, `indicator`, tag, severity, TO_TIMESTAMP(NULLIF(start_ts, '')), {end}, op,
  CAST(kafka_ts AS TIMESTAMP(3))
FROM ti_src WHERE `indicator` IS NOT NULL AND ref_id IS NOT NULL""",
    ]
    return ([scored, profiles, ti] + [_jdbc_sink(n) for n in DASH_TABLES]
            + ["EXECUTE STATEMENT SET\nBEGIN\n" + ";\n".join(inserts) + ";\nEND"])


DASHBOARDS_SETTINGS = dict(MULTI_SOURCE_SETTINGS)


# ── Iceberg maintenance (Trino) ───────────────────────────────────────────────
# Flink commits every checkpoint (30 s) from every job, so tables collect tiny files and
# snapshots; queries then spend their time and memory planning over metadata.

def maintenance_sql(key):
    """Compact one Iceberg table's small files and drop old snapshots and orphan files."""
    t = trino_table(key)
    return [f"ALTER TABLE {t} EXECUTE optimize(file_size_threshold => '32MB')",
            f"ALTER TABLE {t} EXECUTE expire_snapshots(retention_threshold => '1h')",
            f"ALTER TABLE {t} EXECUTE remove_orphan_files(retention_threshold => '1h')"]


# ── Rollups rebuilt from the lakehouse ────────────────────────────────────────
# The rollups count events as they arrive on Kafka. A retroactive update changes events
# afterwards (MODIFIED, CANCELLED, new scores), in Iceberg only: these queries recompute
# whole minutes of a source's rollups from scored.<source>, which the console then swaps
# into Postgres (app.refresh_dash_from_lake). Rows are returned in DASH_TABLES column order.

ROLLUP_SETTLE_MINUTES = 2      # minutes Flink may still write (window + 30 s lateness + flush)


def retro_minutes_where(key, cutoff):
    """The minutes of `key` holding an event this retroactive run changed (modified_ts = cutoff)."""
    return (f"date_trunc('minute', ts) IN (SELECT DISTINCT date_trunc('minute', ts) FROM {trino_table(key)} "
            f"WHERE modified_ts = TIMESTAMP {lit(cutoff)})")


def since_where(since):
    return f"ts >= TIMESTAMP {lit(since)}"


def lake_rollup_queries(key, where, before):
    """{dash table: Trino query} rebuilding the minutes of scored.<source> that `where`
    selects, up to `before` (exclusive; the minutes Flink has closed)."""
    t = trino_table(key)
    w = f"({where}) AND ts < TIMESTAMP {lit(before)}"
    m = "date_trunc('minute', ts)"
    live = "ti_tag IS NOT NULL AND COALESCE(ti_status, '') <> 'CANCELLED'"
    band = "CASE " + " ".join(f"WHEN cyberscore <= {hi} THEN {lit(label)}" for _, hi, label in SCORE_BANDS) + " END"
    return {
        "events_minute": f"""SELECT {m}, source, count(*), count_if(cyberscore >= {HIGH_SCORE}), count_if({live}),
  COALESCE(sum(byte_count), 0), count(DISTINCT src_ip)
FROM {t} WHERE {w} GROUP BY 1, 2""",
        "scores_minute": f"SELECT {m}, source, {band}, count(*) FROM {t} WHERE {w} GROUP BY 1, 2, 3",
        "rules_minute": f"""SELECT {m}, source, rule, count(*)
FROM {t} CROSS JOIN UNNEST(split(score_details, ',')) AS r(rule)
WHERE {w} AND score_details <> '' AND rule <> '' GROUP BY 1, 2, 3""",
        "ti_minute": f"""SELECT {m}, source, COALESCE(ti_ref, ''), ti_tag, COALESCE(ti_severity, ''), COALESCE(src_ip, ''),
  COALESCE(ti_status, 'LIVE'), count(*)
FROM {t} WHERE {w} AND ti_tag IS NOT NULL GROUP BY 1, 2, 3, 4, 5, 6, 7""",
        "high_events": f"""SELECT event_id, CAST(ts AS timestamp(3)), source, src_ip, dst_ip, domain, dst_port, action,
  cyberscore, score_details, ti_tag
FROM {t} WHERE {w} AND cyberscore >= {HIGH_SCORE}""",
    }
