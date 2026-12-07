"""The configuration the console seeds on first start.

Every value here is editable in the browser; these are only the starting point, written
to PostgreSQL as version 1 of each item.
"""

# The envelope every source produces: the fields cross-source rules, profiles and
# consumers rely on. Order matters: it is the column order of every events table and of
# the scored.<source> topics. `source` and `event_class` come from the source's settings;
# the rest are SQL expressions in each source's mappings.
COMMON_FIELDS = [
    ("event_id", "STRING"),
    ("ts", "TIMESTAMP(3)"),
    ("source", "STRING"),
    ("event_class", "STRING"),
    ("src_ip", "STRING"),
    ("dst_ip", "STRING"),
    ("dst_port", "INT"),
    ("domain", "STRING"),
    ("user_name", "STRING"),
    ("host_name", "STRING"),
    ("byte_count", "BIGINT"),
    ("action", "STRING"),
]

# Mapped per source (everything in COMMON_FIELDS but source and event_class), plus the
# original text: shown by Preview; the archive keeps the raw records (not the scored tables).
# event_id is not mapped either: the console derives it from the Kafka record,
# <source>-<partition>-<offset> (sqlgen.event_id_expr), the same in every table and on replay.
MAPPED_FIELDS = ([f for f in COMMON_FIELDS if f[0] not in ("event_id", "source", "event_class")]
                 + [("raw_line", "STRING")])
REQUIRED_MAPPINGS = ["ts"]

# Types a source-specific attribute can have. Each attribute becomes a typed column in
# the source's own tables, and a text value in the `attributes` map on scored.<source>.
ATTRIBUTE_TYPES = ["STRING", "INT", "BIGINT", "DOUBLE", "BOOLEAN"]

EVENT_CLASSES = ["http", "network", "dns", "auth", "process", "file", "iot", "other"]

# A squid access.log line:
# 1764504000.123 45 10.0.0.12 TCP_MISS/200 5120 GET http://example.com/x - DIRECT/93.184.216.34 text/html
SQUID_PATTERN = (
    r"^(\d+\.\d+)\s+(\d+)\s+(\S+)\s+(\S+)/(\d+)\s+(\d+)\s+(\S+)\s+(\S+)\s+\S+\s+\S+/(\S+)\s+(\S+)$"
)

SOURCES = {
    "proxy": {
        "topic": "raw.proxy",
        "format": "regex",
        "pattern": SQUID_PATTERN,
        "json_columns": "",
        "event_class": "http",
        "mappings": {
            "ts": "CAST(TO_TIMESTAMP_LTZ(CAST(CAST(g1 AS DOUBLE) * 1000 AS BIGINT), 3) AS TIMESTAMP(3))",
            "src_ip": "g3",
            "dst_ip": "g9",
            "dst_port": "CASE WHEN g8 LIKE 'https://%' THEN 443 WHEN g8 LIKE 'http://%' THEN 80 END",
            "domain": "REGEXP_EXTRACT(g8, '^[a-zA-Z]+://([^/:]+)', 1)",
            "user_name": "",
            "host_name": "",
            "byte_count": "CAST(g6 AS BIGINT)",
            "action": "g4",
            "raw_line": "line",
        },
        "attributes": [
            {"name": "url", "type": "STRING", "expr": "g8"},
            {"name": "http_method", "type": "STRING", "expr": "g7"},
            {"name": "status_code", "type": "INT", "expr": "CAST(g5 AS INT)"},
            {"name": "elapsed_ms", "type": "INT", "expr": "CAST(g2 AS INT)"},
            {"name": "content_type", "type": "STRING", "expr": "g10"},
        ],
        "rules": [
            {"name": "proxy_denied", "condition": "action LIKE 'TCP_DENIED%'", "score": 10, "enabled": True},
            {"name": "proxy_large_post", "condition": "http_method = 'POST' AND byte_count > 5000000",
             "score": 20, "enabled": True},
        ],
        "archive": {"enabled": True},
    },
    "netflow": {
        "topic": "raw.netflow",
        "format": "json",
        "pattern": "",
        "json_columns": "ts STRING, src_ip STRING, dst_ip STRING, dst_port INT, proto STRING, "
                        "byte_count BIGINT, packets INT, duration_ms INT",
        "event_class": "network",
        "mappings": {
            "ts": "TO_TIMESTAMP(ts, 'yyyy-MM-dd HH:mm:ss.SSS')",
            "src_ip": "src_ip",
            "dst_ip": "dst_ip",
            "dst_port": "dst_port",
            "domain": "",
            "user_name": "",
            "host_name": "",
            "byte_count": "byte_count",
            "action": "proto",
            "raw_line": "",
        },
        "attributes": [
            {"name": "proto", "type": "STRING", "expr": "proto"},
            {"name": "packets", "type": "INT", "expr": "packets"},
            {"name": "duration_ms", "type": "INT", "expr": "duration_ms"},
        ],
        "rules": [
            {"name": "outbound_ssh", "condition": "dst_port = 22", "score": 15, "enabled": True},
            {"name": "netflow_c2_port", "condition": "dst_port = 4444", "score": 30, "enabled": True},
        ],
        "archive": {"enabled": False},
    },
    # IoT devices: Avro records registered in the schema registry (Cloudera Schema Registry on
    # CDP, Redpanda's in Docker), on several topics, iot_devices.sensors and .gateways, read
    # by one pattern. `channel` keeps which topic an event came from.
    "iot_devices": {
        "topic": "",
        "topic_pattern": "iot_devices\\..*",
        "format": "avro",
        "schema_name": "iot_devices.sensors-value",     # both topics carry the same schema
        "pattern": "",
        "json_columns": "ts STRING, device_id STRING, device_ip STRING, endpoint_ip STRING, endpoint_port INT, "
                        "bytes_out BIGINT, status STRING, temperature DOUBLE, firmware STRING",
        "event_class": "iot",
        "mappings": {
            "ts": "TO_TIMESTAMP(ts, 'yyyy-MM-dd HH:mm:ss.SSS')",
            "src_ip": "device_ip",
            "dst_ip": "endpoint_ip",
            "dst_port": "endpoint_port",
            "domain": "",
            "user_name": "",
            "host_name": "device_id",
            "byte_count": "bytes_out",
            "action": "status",
            "raw_line": "",
        },
        "attributes": [
            {"name": "temperature", "type": "DOUBLE", "expr": "temperature"},
            {"name": "firmware", "type": "STRING", "expr": "firmware"},
            {"name": "channel", "type": "STRING", "expr": "SPLIT_INDEX(kafka_topic, '.', 1)"},
        ],
        "rules": [
            {"name": "iot_overheat", "condition": "temperature > 80", "score": 25, "enabled": True},
        ],
        "archive": {"enabled": True},
    },
    "dns": {
        "topic": "raw.dns",
        "format": "json",
        "pattern": "",
        "json_columns": "ts STRING, client_ip STRING, resolver_ip STRING, `query` STRING, "
                        "qtype STRING, rcode STRING, answer STRING",
        "event_class": "dns",
        "mappings": {
            "ts": "TO_TIMESTAMP(ts, 'yyyy-MM-dd HH:mm:ss.SSS')",
            "src_ip": "client_ip",
            "dst_ip": "resolver_ip",
            "dst_port": "53",
            # The registered domain (last two labels), so subdomains match a domain indicator.
            "domain": "REGEXP_EXTRACT(LOWER(`query`), '([^.]+\\.[^.]+)$', 1)",
            "user_name": "",
            "host_name": "",
            "byte_count": "",
            "action": "rcode",
            "raw_line": "",
        },
        "attributes": [
            {"name": "query_name", "type": "STRING", "expr": "LOWER(`query`)"},
            {"name": "qtype", "type": "STRING", "expr": "qtype"},
            {"name": "rcode", "type": "STRING", "expr": "rcode"},
            {"name": "answer", "type": "STRING", "expr": "answer"},
        ],
        "rules": [
            {"name": "dns_txt_query", "condition": "qtype = 'TXT'", "score": 10, "enabled": True},
            {"name": "dns_long_query", "condition": "CHAR_LENGTH(query_name) > 40", "score": 20, "enabled": True},
        ],
        "archive": {"enabled": False},
    },
}

# Global scoring rules: a SQL condition over the envelope fields and the enrichment
# results, applied in every source's pipeline together with that source's own rules.
# An event's cyberscore is the sum of the matching rules, capped at 100.
RULES = {
    "rules": [
        {"name": "threat_intel_hit", "condition": "ti_tag IS NOT NULL", "score": 70, "enabled": True},
        {"name": "threat_intel_high", "condition": "ti_severity = 'high'", "score": 20, "enabled": True},
        {"name": "large_transfer", "condition": "byte_count > 5000000", "score": 25, "enabled": True},
    ]
}

# Fields a profile can group by (one or more: a key can be composite): the envelope's
# entity fields.
PROFILE_KEYS = ["src_ip", "dst_ip", "domain", "user_name", "host_name"]

# The toolkit's aggregation methods (ProfileAggregationMethod), one per profile. FIRST_SEEN
# (first/last seen per key in HBase) is not available yet.
AGGREGATIONS = ["COUNT", "SUM", "MIN", "MAX", "COUNT_DISTINCT"]
# Fields SUM, MIN and MAX can take, and those COUNT_DISTINCT can (scored events' fields).
PROFILE_NUMERIC_FIELDS = ["byte_count", "dst_port", "cyberscore"]
PROFILE_DISTINCT_FIELDS = ["src_ip", "dst_ip", "dst_port", "domain", "user_name", "host_name",
                           "action", "event_class", "source", "ti_tag", "ti_severity", "ti_ref"]

# Profiles, as in the toolkit's profile.json: which sources (one, several, or ANY), key
# fields, period and lateness tolerance, and one aggregation. Each runs as its own Flink job
# (cyber.profile.<name>), writing the topic `profiles` and the table profiles.all_profiles.
PROFILES = {
    # Proxy: host activity every minute, bytes per domain every 5, clients per destination every 15.
    "proxy_host_1m": {"sources": ["proxy"], "key_fields": ["src_ip"], "window_seconds": 60,
                      "lateness_seconds": 30, "aggregation": "COUNT", "field": "", "enabled": True},
    "proxy_domain_bytes_5m": {"sources": ["proxy"], "key_fields": ["domain"], "window_seconds": 300,
                              "lateness_seconds": 30, "aggregation": "SUM", "field": "byte_count", "enabled": True},
    "proxy_dst_clients_15m": {"sources": ["proxy"], "key_fields": ["dst_ip"], "window_seconds": 900,
                              "lateness_seconds": 60, "aggregation": "COUNT_DISTINCT", "field": "src_ip",
                              "enabled": True},
    # Netflow: the riskiest flow per host every minute.
    "netflow_host_score_1m": {"sources": ["netflow"], "key_fields": ["src_ip"], "window_seconds": 60,
                              "lateness_seconds": 30, "aggregation": "MAX", "field": "cyberscore", "enabled": True},
    # Every source: how many destinations each host reaches (was the cross-source profile).
    "host_activity_5m": {"sources": ["ANY"], "key_fields": ["src_ip"], "window_seconds": 300,
                         "lateness_seconds": 30, "aggregation": "COUNT_DISTINCT", "field": "dst_ip", "enabled": True},
    # A composite key over two sources: bytes per host and destination pair.
    # IoT: bytes each device sends every 5 minutes, across both of its topics.
    "iot_device_bytes_5m": {"sources": ["iot_devices"], "key_fields": ["host_name"], "window_seconds": 300,
                            "lateness_seconds": 30, "aggregation": "SUM", "field": "byte_count", "enabled": True},
    "pair_bytes_5m": {"sources": ["proxy", "netflow"], "key_fields": ["src_ip", "dst_ip"], "window_seconds": 300,
                      "lateness_seconds": 60, "aggregation": "SUM", "field": "byte_count", "enabled": True},
}

# Threat intelligence published the first time the TI ingest job is deployed, so a new
# stack tags live events from the start. Both are destinations the generator uses. The
# README demo's own indicators (zhuodashufa.com, 203.0.113.66) are left for the operator.
# Each is valid from INDICATOR_LOOKBACK_HOURS before the seeding, open-ended.
INDICATORS = [
    {"ref_id": "ti_seed_cdn", "type": "domain", "indicator": "cdn-update.example.net",
     "tag": "malware", "severity": "high"},
    {"ref_id": "ti_seed_c2", "type": "ip", "indicator": "198.51.100.200",
     "tag": "c2", "severity": "high"},
]
INDICATOR_LOOKBACK_HOURS = 1

# The dashboards job (cyber.dashboards): per-minute rollups in PostgreSQL for Grafana.
DASHBOARDS_ENABLED = True
DASH_RETENTION_DAYS = 7
# Iceberg maintenance (compaction, snapshot and orphan-file expiry), every N minutes.
MAINTENANCE_MINUTES = 15

# Guardrails for on-demand enrichment, enforced before anything reaches Flink.
ONDEMAND_MAX_HOURS = 24
