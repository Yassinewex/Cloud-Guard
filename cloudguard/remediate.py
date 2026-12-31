"""Turn the findings into a fix list: for each one, the Terraform setting and the az CLI line."""
from __future__ import annotations

from .scan import Report


def plan(report: Report) -> str:
    if not report.findings:
        return "Nothing to fix. The account passed every check.\n"
    out = [f"# {len(report.findings)} thing(s) to fix, worst first.\n"]
    for f in report.findings:
        out.append(f"## [{f.severity.upper()}] {f.check.id}  {f.resource.name}")
        out.append(f"# {f.check.title} ({f.check.benchmark})")
        tf = f.check.fix.get("terraform")
        cli = f.check.fix.get("cli")
        if tf:
            out.append("# Terraform:")
            out.append(tf)
        if cli:
            out.append(f"# az CLI:  {cli}")
        out.append("")
    return "\n".join(out)
