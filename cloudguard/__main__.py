"""Command line for Cloud-Guard.

  python -m cloudguard scan   <file> [--format table|json]  find the misconfigurations
  python -m cloudguard fix    <file>                        print the fixes, worst first
  python -m cloudguard report <file> [--out F]              write the HTML report
  python -m cloudguard check                                check the check files are well formed
  python -m cloudguard build                                rewrite docs/CHECKS.md and the sample scan
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .checks import SEVERITIES, problems
from .checks import load as load_checks
from .docs import build as build_docs
from .model import load as load_resources
from .remediate import plan
from .report import write as write_report
from .scan import scan


def _scan(path: str):
    return scan(load_resources(Path(path)), load_checks())


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="cloudguard", description="Scan an Azure account for misconfigurations.")
    sub = p.add_subparsers(dest="cmd", required=True)
    for name in ("scan", "fix", "report"):
        q = sub.add_parser(name)
        q.add_argument("file")
        if name == "scan":
            q.add_argument("--format", choices=["table", "json"], default="table")
        if name == "report":
            q.add_argument("--out", default="report.html")
    sub.add_parser("check")
    sub.add_parser("build")
    args = p.parse_args(argv)

    if args.cmd == "check":
        errs = problems(load_checks())
        for e in errs:
            print("  -", e)
        print(f"{len(load_checks())} checks: {'all valid' if not errs else str(len(errs)) + ' problem(s)'}")
        return 1 if errs else 0

    if args.cmd == "build":
        changed = build_docs()
        print("Updated: " + (", ".join(changed) if changed else "nothing to change"))
        return 0

    if args.cmd == "scan":
        r = _scan(args.file)
        if args.format == "json":
            out = {"score": r.score, "grade": r.grade, "counts": r.counts(),
                   "findings": [{"severity": f.severity, "check": f.check.id,
                                 "resource": f.resource.name, "title": f.check.title} for f in r.findings]}
            print(json.dumps(out, indent=2))
            return 0
        c = r.counts()
        for f in r.findings:
            print(f"  {f.severity:8} {f.check.id:11} {f.resource.name:24} {f.check.title}")
        print(f"\nScore {r.score}/100 (grade {r.grade}) — "
              + ", ".join(f"{c[s]} {s}" for s in SEVERITIES) + f", across {r.resources} resources.")
        return 0

    if args.cmd == "fix":
        print(plan(_scan(args.file)))
        return 0

    if args.cmd == "report":
        out = write_report(Path(args.file), Path(args.out))
        print("Wrote", out)
        return 0

    return 0


if __name__ == "__main__":
    sys.exit(main())
