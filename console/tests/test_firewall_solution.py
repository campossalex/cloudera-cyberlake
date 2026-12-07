"""The walkthrough's reference answer (tests/firewall_solution.py) against the generator's
raw.firewall lines: the pattern parses every line, and the configuration compiles.
pip install pytest; pytest tests/test_firewall_solution.py
"""
import importlib.util
import os
import re
import sys
import types
from datetime import datetime, timezone

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))
sys.path.insert(0, HERE)
import defaults  # noqa: E402
import sqlgen  # noqa: E402
from firewall_solution import FIREWALL, NAME, PATTERN, PROFILE  # noqa: E402


def generator():
    """datagen/generator.py, imported without its HTTP client (only line builders are used)."""
    sys.modules.setdefault("requests", types.ModuleType("requests"))
    spec = importlib.util.spec_from_file_location("generator", os.path.join(HERE, "..", "..", "datagen", "generator.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def lines(n=2000):
    g = generator()
    now = datetime.now(timezone.utc)
    out = [g.firewall_line(now) for _ in range(n)]
    out += [g.firewall_line(now, sweep=("10.0.0.23", i)) for i in range(50)]
    return out


def test_pattern_parses_every_generated_line():
    rx = re.compile(PATTERN)
    assert rx.groups == 14
    parsed = [rx.match(line) for line in lines()]
    assert all(parsed), next(line for line, m in zip(lines(), parsed) if not m)
    actions = {m.group(9) for m in parsed}
    assert actions == {"accept", "deny"}
    assert any(m.group(14) == "" for m in parsed) and any(m.group(14) for m in parsed)   # user empty or set
    assert {m.group(3) for m in parsed} == {"fw-edge-01", "fw-dc-01"}


def test_generator_feeds_the_exercise():
    rx = re.compile(PATTERN)
    ms = [rx.match(line) for line in lines()]
    # Suspicious IPs as destinations, so an IP indicator tags firewall events.
    assert any(m.group(6) == "203.0.113.66" for m in ms)
    # The sweep: one host, many internal destinations, all denied.
    sweep = [m for m in ms if m.group(6).startswith("10.0.1.")]
    assert len({m.group(6) for m in sweep}) >= 40 and {m.group(9) for m in sweep} == {"deny"}


def test_configuration_compiles():
    sqlgen.check_source_name(NAME)
    assert sqlgen.regex_groups(FIREWALL["pattern"]) == 14
    tables = sqlgen.source_tables(NAME, FIREWALL)
    assert set(tables) == {"raw.firewall", "scored.firewall"}
    pipeline = sqlgen.pipeline_job(NAME, FIREWALL, defaults.RULES)
    assert "`cyberlake`.`scored`.`firewall`" in pipeline[-1]
    sqlgen.archive_job(NAME, FIREWALL)
    sqlgen.check_profile(PROFILE, {NAME})
    assert "'topic' = 'scored.firewall'" in "\n".join(sqlgen.profile_job(PROFILE))
    assert "fw_remote_admin" in sqlgen.rescore_check(NAME, FIREWALL, defaults.RULES)


def test_not_seeded():
    # The exercise starts from scratch: the console must not create this source by itself.
    assert NAME not in defaults.SOURCES
