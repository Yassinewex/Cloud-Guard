"""Run every check against every resource and collect the findings, worst first."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from .checks import SEVERITIES, Check
from .checks import load as load_checks
from .model import Resource
from .model import load as load_resources

# How much each open door costs the posture score.
WEIGHT = {"critical": 15, "high": 8, "medium": 3, "low": 1}
RANK = {s: i for i, s in enumerate(SEVERITIES)}


@dataclass(frozen=True)
class Finding:
    check: Check
    resource: Resource

    @property
    def severity(self) -> str:
        return self.check.severity


@dataclass(frozen=True)
class Report:
    findings: tuple[Finding, ...]
    resources: int
    checks: int

    def counts(self) -> dict[str, int]:
        c = {s: 0 for s in SEVERITIES}
        for f in self.findings:
            c[f.severity] += 1
        return c

    @property
    def score(self) -> int:
        penalty = sum(WEIGHT[f.severity] for f in self.findings)
        return max(0, 100 - penalty)

    @property
    def grade(self) -> str:
        s = self.score
        return "A" if s >= 90 else "B" if s >= 75 else "C" if s >= 60 else "D" if s >= 40 else "F"


def scan(resources: list[Resource], checks: list[Check]) -> Report:
    findings = [Finding(c, r) for r in resources for c in checks if c.hits(r)]
    findings.sort(key=lambda f: (RANK[f.severity], f.check.id, f.resource.name))
    return Report(findings=tuple(findings), resources=len(resources), checks=len(checks))


def scan_file(path: Path, checks: list[Check] | None = None) -> Report:
    return scan(load_resources(path), checks if checks is not None else load_checks())
