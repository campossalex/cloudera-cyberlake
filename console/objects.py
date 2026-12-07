"""Objects the Home page and the search box list: what each kind is called and drawn as,
which Iceberg tables an Explore query opens, and "2 minutes ago". Pure, so it is tested
without a database (tests/test_objects.py).

An object is (kind, name): a source, a profile, the global rule set, a Flink job (its SQL
page), or an Iceberg table (`<stage>.<table>`, opened in Explore).
"""
import re
from datetime import datetime, timezone

# kind -> (label, icon). Icons are drawn by base.html's `glyphs`.
KINDS = {
    "source": ("Source", "source"),
    "profile": ("Profile", "profile"),
    "rules": ("Rule set", "rules"),
    "job": ("Flink job", "job"),
    "table": ("Table", "table"),
}

STAGES = ("raw", "scored", "profiles", "threatintel", "ondemand")
TABLE_REF = re.compile(r'(?<![\w.])(?:"?cyberlake"?\s*\.\s*)?"?(' + "|".join(STAGES)
                       + r')"?\s*\.\s*"?([a-z][a-z0-9_]*)"?', re.IGNORECASE)


def query_tables(sql):
    """The `<stage>.<table>` keys an Explore query names, in order, once each.
    Text inside string literals is ignored ('scored.proxy' as a value is not a table)."""
    out = []
    for m in TABLE_REF.finditer(re.sub(r"'(?:[^']|'')*'", "''", sql)):
        key = f"{m.group(1).lower()}.{m.group(2).lower()}"
        if key not in out:
            out.append(key)
    return out


def label(kind):
    return KINDS.get(kind, (kind.title(), "table"))[0]


def icon(kind):
    return KINDS.get(kind, ("", "table"))[1]


def display_name(kind, name):
    return "Global rules" if kind == "rules" else name


def ago(at, now=None):
    """'just now', '1 minute ago', '3 hours ago', '2 days ago'."""
    now = now or datetime.now(timezone.utc)
    if at.tzinfo is None:
        at = at.replace(tzinfo=timezone.utc)
    secs = max(0, int((now - at).total_seconds()))
    for unit, size in (("day", 86400), ("hour", 3600), ("minute", 60)):
        if secs >= size:
            n = secs // size
            return f"{n} {unit}{'' if n == 1 else 's'} ago"
    return "just now"
