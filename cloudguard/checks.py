"""The security checks, and the small language they are written in.

A check is one YAML file in `checks/`. It names a resource type, a condition that is
true when the resource is **mis**configured, the benchmark it comes from, and the fix.

The condition is data, not code: a tiny, safe matcher (no `eval`). A leaf tests one
field; `all` / `any` / `not` combine; `for_any` looks inside a list such as a network
security group's rules.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from .model import MISSING, Resource, get_path

ROOT = Path(__file__).resolve().parent.parent
CHECKS = ROOT / "checks"
SEVERITIES = ("critical", "high", "medium", "low")

# Address prefixes that mean "the whole internet" in an Azure network rule.
INTERNET = {"internet", "*", "0.0.0.0/0", "0.0.0.0", "any", "<nw>/0"}
LEAF_OPS = {"equals", "not_equals", "in", "present", "missing", "contains",
            "internet", "covers_port", "gt", "lt"}


# --------------------------------------------------------------------------- matcher
def _covers_port(spec: Any, port: int) -> bool:
    if isinstance(spec, list):
        return any(_covers_port(s, port) for s in spec)
    s = str(spec).strip()
    if s in ("*", "0-65535"):
        return True
    if "-" in s:
        try:
            lo, hi = (int(x) for x in s.split("-", 1))
            return lo <= port <= hi
        except ValueError:
            return False
    return s.isdigit() and int(s) == port


def _is_internet(val: Any) -> bool:
    vals = val if isinstance(val, list) else [val]
    return any(isinstance(v, str) and v.lower() in INTERNET for v in vals)


def _leaf(node: dict, data: dict) -> bool:
    val = get_path(data, node["path"])
    if "equals" in node:
        return val == node["equals"]
    if "not_equals" in node:
        return val is MISSING or val != node["not_equals"]
    if "in" in node:
        return val is not MISSING and val in node["in"]
    if "present" in node:
        return (val is not MISSING and val is not None) == node["present"]
    if "missing" in node:
        return (val is MISSING or val is None) == node["missing"]
    if "contains" in node:
        return isinstance(val, (list, str)) and node["contains"] in val
    if "internet" in node:
        return _is_internet(val) == node["internet"]
    if "covers_port" in node:
        return val is not MISSING and _covers_port(val, node["covers_port"])
    if "gt" in node:
        return isinstance(val, (int, float)) and val > node["gt"]
    if "lt" in node:
        return isinstance(val, (int, float)) and val < node["lt"]
    raise ValueError(f"leaf has no known operator: {node}")


def evaluate(match: dict, data: dict) -> bool:
    if "all" in match:
        return all(evaluate(m, data) for m in match["all"])
    if "any" in match:
        return any(evaluate(m, data) for m in match["any"])
    if "not" in match:
        return not evaluate(match["not"], data)
    if "for_any" in match:
        items = get_path(data, match["for_any"]["path"])
        items = items if isinstance(items, list) else []
        return any(evaluate(match["for_any"]["match"], it) for it in items if isinstance(it, dict))
    return _leaf(match, data)


# --------------------------------------------------------------------------- checks
@dataclass(frozen=True)
class Check:
    id: str
    title: str
    severity: str
    service: str
    resource_type: str
    benchmark: str
    rationale: str
    match: dict
    fix: dict

    def hits(self, resource: Resource) -> bool:
        return resource.type.lower() == self.resource_type.lower() and evaluate(self.match, resource.raw)


def _load_file(path: Path) -> Check:
    d = yaml.safe_load(path.read_text(encoding="utf-8"))
    return Check(
        id=d["id"], title=d["title"], severity=d["severity"], service=d["service"],
        resource_type=d["resource_type"], benchmark=d["benchmark"], rationale=d["rationale"],
        match=d["match"], fix=d.get("fix", {}),
    )


def load(folder: Path = CHECKS) -> list[Check]:
    return sorted((_load_file(p) for p in folder.glob("*.yaml")), key=lambda c: c.id)


def _match_problems(match: Any, where: str) -> list[str]:
    if not isinstance(match, dict):
        return [f"{where}: a match must be a mapping"]
    keys = set(match)
    if "all" in keys or "any" in keys:
        key = "all" if "all" in keys else "any"
        if not isinstance(match[key], list) or not match[key]:
            return [f"{where}: '{key}' must be a non-empty list"]
        out = []
        for i, m in enumerate(match[key]):
            out += _match_problems(m, f"{where}.{key}[{i}]")
        return out
    if "not" in keys:
        return _match_problems(match["not"], f"{where}.not")
    if "for_any" in keys:
        fa = match["for_any"]
        if not isinstance(fa, dict) or "path" not in fa or "match" not in fa:
            return [f"{where}.for_any: needs 'path' and 'match'"]
        return _match_problems(fa["match"], f"{where}.for_any.match")
    if "path" not in match:
        return [f"{where}: a leaf needs 'path'"]
    if not (set(match) - {"path"}) & LEAF_OPS:
        return [f"{where}: leaf on '{match['path']}' has no operator ({', '.join(sorted(LEAF_OPS))})"]
    return []


def problems(checks: list[Check]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    if not checks:
        out.append("No check was found.")
    for c in checks:
        if c.id in seen:
            out.append(f"{c.id}: duplicate id")
        seen.add(c.id)
        if c.severity not in SEVERITIES:
            out.append(f"{c.id}: severity '{c.severity}' is not one of {', '.join(SEVERITIES)}")
        if "/" not in c.resource_type:
            out.append(f"{c.id}: resource_type '{c.resource_type}' does not look like an Azure type")
        for field_name in ("title", "benchmark", "rationale"):
            if not getattr(c, field_name):
                out.append(f"{c.id}: missing {field_name}")
        if not c.fix.get("terraform") and not c.fix.get("cli"):
            out.append(f"{c.id}: no fix (terraform or cli)")
        out += _match_problems(c.match, c.id)
    return out
