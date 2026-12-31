"""Write the files made from the checks: the catalog and a sample scan result.

`python -m cloudguard build` regenerates them; the tests check they are up to date.
"""
from __future__ import annotations

import json
from pathlib import Path

from .checks import SEVERITIES, Check
from .checks import load as load_checks
from .scan import scan_file

ROOT = Path(__file__).resolve().parent.parent


def catalog_md(checks: list[Check]) -> str:
    by_sev = {s: [c for c in checks if c.severity == s] for s in SEVERITIES}
    out = [
        "# The checks",
        "",
        "Written by `python -m cloudguard build`. Each check is a file in [`checks`](../checks): the",
        "resource it looks at, the condition that makes it a finding, the benchmark it comes from, and the fix.",
        "",
        f"**{len(checks)} checks** — "
        + ", ".join(f"{len(by_sev[s])} {s}" for s in SEVERITIES if by_sev[s]) + ".",
        "",
    ]
    for s in SEVERITIES:
        if not by_sev[s]:
            continue
        out += [f"## {s.capitalize()}", "", "| Check | Service | What it flags | Benchmark |", "|---|---|---|---|"]
        for c in by_sev[s]:
            out.append(f"| `{c.id}` | {c.service} | {c.title} | {c.benchmark} |")
        out.append("")
    return "\n".join(out).rstrip() + "\n"


def sample_scan_json(path: Path) -> str:
    r = scan_file(path)
    data = {
        "file": path.name,
        "score": r.score,
        "grade": r.grade,
        "resources": r.resources,
        "checks": r.checks,
        "counts": r.counts(),
        "findings": [
            {"severity": f.severity, "check": f.check.id, "resource": f.resource.name, "title": f.check.title}
            for f in r.findings
        ],
    }
    return json.dumps(data, indent=2) + "\n"


def build(root: Path = ROOT) -> list[str]:
    checks = load_checks()
    writes = {
        root / "docs" / "CHECKS.md": catalog_md(checks),
        root / "samples" / "insecure.scan.json": sample_scan_json(root / "samples" / "insecure.json"),
    }
    changed = []
    for p, text in writes.items():
        if (p.read_text(encoding="utf-8") if p.exists() else None) != text:
            p.write_text(text, encoding="utf-8", newline="\n")
            changed.append(p.name)
    return changed
