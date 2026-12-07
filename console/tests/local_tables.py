"""For the PyFlink scripts (flink_harness.py, flink_parse_check.py): they stand in a local
table for each Iceberg table, registered under a flat name. This maps the generated
`cyberlake`.`<stage>`.`<name>` references to those local names."""
import re

PREFIX = {"raw": "archive_", "scored": "events_", "profiles": "profile_",
          "ondemand": "ondemand_"}


def local_name(stage, name):
    if stage == "threatintel":
        return "enrichment_history"
    return PREFIX[stage] + name


def local_key(key):
    """'scored.proxy' -> 'events_proxy'"""
    return local_name(*key.split(".", 1))


def localize(statement):
    """Every `cyberlake`.`stage`.`name` in a statement -> its local table name."""
    return re.sub(r"`cyberlake`\.`([a-z]+)`\.`([a-z0-9_]+)`", lambda m: local_name(m.group(1), m.group(2)), statement)
