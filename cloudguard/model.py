"""Load a cloud account as a flat list of resources, and read fields out of them.

The input is JSON. Two shapes are accepted, so no Azure account is needed to try it:
  - a plain list of resources, each ``{"type", "name", "location", "properties": {...}}``
    (the shape of `az resource list`), or
  - an ARM template, where the resources sit under ``"resources"``.

Everything is read offline. Nothing here talks to a cloud.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

MISSING = object()   # told apart from a real None in the data


@dataclass(frozen=True)
class Resource:
    type: str
    name: str
    location: str
    properties: dict[str, Any] = field(default_factory=dict)
    raw: dict[str, Any] = field(default_factory=dict)

    def get(self, path: str) -> Any:
        return get_path(self.raw, path)


def get_path(obj: Any, path: str) -> Any:
    """Walk a dotted path, e.g. 'properties.networkAcls.defaultAction'. MISSING if it stops."""
    cur = obj
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return MISSING
    return cur


def _one(raw: dict[str, Any]) -> Resource:
    return Resource(
        type=raw.get("type", ""),
        name=raw.get("name", ""),
        location=raw.get("location", ""),
        properties=raw.get("properties", {}) or {},
        raw=raw,
    )


def load(path: Path) -> list[Resource]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    items = data["resources"] if isinstance(data, dict) and "resources" in data else data
    if not isinstance(items, list):
        raise ValueError("Expected a list of resources, or an ARM template with 'resources'.")
    return [_one(r) for r in items]
