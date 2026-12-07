"""The reference answer to the README walkthrough "Onboard a new source: the firewall".

Spoiler: this is the source configuration the walkthrough builds, in the shape of a
defaults.SOURCES entry. It is not seeded (the console starts without a firewall source);
tests/test_firewall_solution.py checks it against the generator's raw.firewall lines and
compiles it, and the README's solution blocks are copied from it.
"""

NAME = "firewall"

# date=2026-11-30 time=18:21:04 devname="fw-edge-01" logid="0000000013" type="traffic"
# subtype="forward" level="notice" srcip=10.0.0.42 srcport=51544 dstip=203.0.113.66
# dstport=4444 proto=6 action="deny" policyid=12 service="tcp/4444" sentbyte=0 rcvdbyte=0 user=""
#
#   g1 date  g2 time  g3 devname  g4 srcip  g5 srcport  g6 dstip  g7 dstport  g8 proto
#   g9 action  g10 policyid  g11 service  g12 sentbyte  g13 rcvdbyte  g14 user
PATTERN = (
    r'^date=(\S+) time=(\S+) devname="([^"]*)" .*?srcip=(\S+) srcport=(\d+) dstip=(\S+) dstport=(\d+) '
    r'proto=(\d+) action="([^"]*)" policyid=(\d+) service="([^"]*)" sentbyte=(\d+) rcvdbyte=(\d+) '
    r'user="([^"]*)"$'
)

FIREWALL = {
    "topic": "raw.firewall",
    "format": "regex",
    "pattern": PATTERN,
    "json_columns": "",
    "event_class": "network",
    "mappings": {
        "ts": "TO_TIMESTAMP(CONCAT(g1, ' ', g2))",
        "src_ip": "g4",
        "dst_ip": "g6",
        "dst_port": "CAST(g7 AS INT)",
        "domain": "",
        "user_name": "NULLIF(g14, '')",
        "host_name": "g3",
        "byte_count": "CAST(g12 AS BIGINT) + CAST(g13 AS BIGINT)",
        "action": "g9",
        "raw_line": "line",
    },
    "attributes": [
        {"name": "src_port", "type": "INT", "expr": "CAST(g5 AS INT)"},
        {"name": "proto", "type": "INT", "expr": "CAST(g8 AS INT)"},
        {"name": "policy_id", "type": "INT", "expr": "CAST(g10 AS INT)"},
        {"name": "service", "type": "STRING", "expr": "g11"},
        {"name": "sent_bytes", "type": "BIGINT", "expr": "CAST(g12 AS BIGINT)"},
        {"name": "rcvd_bytes", "type": "BIGINT", "expr": "CAST(g13 AS BIGINT)"},
    ],
    "rules": [
        {"name": "fw_deny", "condition": "action = 'deny'", "score": 10, "enabled": True},
        {"name": "fw_c2_port", "condition": "dst_port = 4444", "score": 30, "enabled": True},
        {"name": "fw_remote_admin", "condition": "dst_port IN (22, 3389) AND action = 'accept'",
         "score": 15, "enabled": True},
    ],
    "archive": {"enabled": True},
}

# Step 8: a profile of its own (Profiles page, "+ New profile for firewall"): how many
# destinations each source IP reaches every 5 minutes. The generator's internal sweeps (one
# host, many 10.0.1.x destinations, denied) stand out as a high value.
PROFILE = {
    "name": "fw_src_5m", "sources": ["firewall"], "key_fields": ["src_ip"], "window_seconds": 300,
    "lateness_seconds": 30, "aggregation": "COUNT_DISTINCT", "field": "dst_ip", "enabled": True,
}
