"""One self-contained HTML page: the posture score, the counts, and every finding with its fix."""
from __future__ import annotations

import html
from pathlib import Path

from .checks import SEVERITIES
from .checks import load as load_checks
from .model import load as load_resources
from .scan import Report, scan

COLOR = {"critical": "#e5484d", "high": "#f2893b", "medium": "#e0b23a", "low": "#5aa0d6"}
GRADE_COLOR = {"A": "#2ea36b", "B": "#6fae3f", "C": "#e0b23a", "D": "#f2893b", "F": "#e5484d"}

CSS = """
*{box-sizing:border-box}body{margin:0;background:#0b0f14;color:#dbe4ee;
font-family:'Segoe UI',system-ui,-apple-system,Helvetica,Arial,sans-serif;line-height:1.5}
.wrap{max-width:1000px;margin:0 auto;padding:40px 24px 80px}
h1{font-size:30px;margin:0 0 4px}.sub{color:#8aa0b6;margin:0 0 28px}
.top{display:flex;gap:20px;align-items:center;flex-wrap:wrap;margin:0 0 30px}
.grade{width:120px;height:120px;border-radius:20px;display:flex;flex-direction:column;
align-items:center;justify-content:center;color:#0b0f14;font-weight:800}
.grade b{font-size:48px;line-height:1}.grade span{font-size:13px;font-weight:700}
.counts{display:flex;gap:12px;flex-wrap:wrap}
.pill{border-radius:10px;padding:10px 16px;min-width:92px;background:#111926;border:1px solid #1f2d3d}
.pill b{font-size:24px;display:block}.pill span{font-size:12px;color:#8aa0b6}
.find{background:#111926;border:1px solid #1f2d3d;border-left-width:4px;border-radius:10px}
.find{padding:14px 18px;margin:10px 0}
.row{display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap;align-items:baseline}
.title{font-weight:600}.sev{font-size:12px;font-weight:700;text-transform:uppercase}
.meta{font-size:13px;color:#8aa0b6}.meta b{color:#dbe4ee}
.res{font-family:'Cascadia Code',Consolas,monospace;font-size:13px;color:#9db3c9}
pre{background:#0a1018;border:1px solid #1b2636;border-radius:8px;padding:8px 12px;overflow:auto}
pre{font-size:12px;color:#b9c7d6;margin:8px 0 0}a{color:#6fb7ff}
.clean{background:#10351f;border:1px solid #1d5636;border-radius:12px;padding:20px;color:#8ff0b5}
"""


def _find_html(f) -> str:
    c, col = f.check, COLOR[f.severity]
    tf = f.check.fix.get("terraform", "")
    cli = f.check.fix.get("cli", "")
    fix = html.escape((("# terraform\n" + tf + "\n") if tf else "") + (("# az cli\n" + cli) if cli else ""))
    meta = f"{html.escape(c.id)} · {html.escape(c.benchmark)}"
    return f"""
    <div class="find" style="border-left-color:{col}">
      <div class="row"><span class="title">{html.escape(c.title)}</span>
        <span class="sev" style="color:{col}">{f.severity}</span></div>
      <div class="meta"><span class="res">{html.escape(f.resource.name)}</span> · {meta}</div>
      <div class="meta" style="margin-top:6px">{html.escape(c.rationale)}</div>
      <pre>{fix}</pre>
    </div>"""


def render(report: Report, title: str) -> str:
    g = report.grade
    counts = report.counts()
    pills = "".join(
        f'<div class="pill" style="border-color:{COLOR[s]}44">'
        f'<b style="color:{COLOR[s]}">{counts[s]}</b><span>{s}</span></div>'
        for s in SEVERITIES
    )
    if report.findings:
        body = "".join(_find_html(f) for f in report.findings)
    else:
        body = '<div class="clean">✓ Clean. Every resource passed every check.</div>'
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Cloud-Guard report</title>
<style>{CSS}</style></head><body><div class="wrap">
<h1>Cloud-Guard report</h1>
<p class="sub">{html.escape(title)} · {report.resources} resources · {report.checks} checks</p>
<div class="top">
  <div class="grade" style="background:{GRADE_COLOR[g]}"><b>{g}</b><span>SCORE {report.score}</span></div>
  <div class="counts">{pills}</div>
</div>
{body}
</div></body></html>"""


def write(resource_file: Path, out: Path) -> Path:
    report = scan(load_resources(resource_file), load_checks())
    out.write_text(render(report, Path(resource_file).name), encoding="utf-8", newline="\n")
    return out
