"""Report renderers: console, JSON, SARIF 2.1.0 (GitHub Code Scanning), Markdown and HTML."""
from __future__ import annotations

import html
import json
from datetime import datetime, timezone

from . import __version__
from .models import ScanResult, Severity
from .rules import RULES_BY_ID

SARIF_LEVEL = {Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning",
               Severity.LOW: "note", Severity.INFO: "note"}
SECURITY_SEVERITY = {Severity.CRITICAL: "9.5", Severity.HIGH: "8.0", Severity.MEDIUM: "5.5",
                     Severity.LOW: "3.0", Severity.INFO: "1.0"}
COLORS = {Severity.CRITICAL: "\033[1;97;41m", Severity.HIGH: "\033[1;31m", Severity.MEDIUM: "\033[1;33m",
          Severity.LOW: "\033[1;36m", Severity.INFO: "\033[37m"}
EMOJI = {Severity.CRITICAL: "🟥", Severity.HIGH: "🟧", Severity.MEDIUM: "🟨", Severity.LOW: "🟦", Severity.INFO: "⬜"}
RESET, BOLD, DIM = "\033[0m", "\033[1m", "\033[2m"


def to_json(result: ScanResult) -> str:
    data = result.to_dict()
    data["tool"] = {"name": "CodeGuard", "version": __version__}
    data["generated_at"] = datetime.now(timezone.utc).isoformat()
    return json.dumps(data, indent=2)


def to_sarif(result: ScanResult) -> str:
    rules, index = [], {}
    for f in result.findings:
        if f.rule_id in index:
            continue
        index[f.rule_id] = len(rules)
        base = RULES_BY_ID.get(f.rule_id)
        rules.append({
            "id": f.rule_id,
            "name": f.title.replace(" ", ""),
            "shortDescription": {"text": f.title},
            "fullDescription": {"text": base.message if base else f.message},
            "help": {"text": f.fix, "markdown": f"**Fix:** {f.fix}"},
            "properties": {
                "tags": ["security", f.cwe, f.owasp],
                "security-severity": SECURITY_SEVERITY[f.severity],
                "precision": "high",
            },
        })
    results = [{
        "ruleId": f.rule_id,
        "ruleIndex": index[f.rule_id],
        "level": SARIF_LEVEL[f.severity],
        "message": {"text": f"{f.message} Fix: {f.fix}"},
        "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": f.file},
            "region": {"startLine": f.line, "startColumn": max(1, f.column)},
        }}],
    } for f in result.findings]
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "CodeGuard", "version": __version__, "semanticVersion": __version__,
                "informationUri": "https://github.com/heshanthiprasangika10-debug/codeguard",
                "rules": rules,
            }},
            "results": results,
        }],
    }
    return json.dumps(sarif, indent=2)


def to_markdown(result: ScanResult, limit: int = 50) -> str:
    c = result.counts()
    status = "✅ No security issues found" if not result.findings else f"⚠️ {len(result.findings)} security issue(s) found"
    out = [
        "## 🛡️ CodeGuard Security Report", "",
        f"**{status}** · Score **{result.score()}/100** (Grade **{result.grade()}**) · "
        f"{result.files_scanned} files · {result.lines_scanned:,} lines · {result.duration_ms} ms", "",
        "| 🟥 Critical | 🟧 High | 🟨 Medium | 🟦 Low |", "|:-:|:-:|:-:|:-:|",
        f"| {c['critical']} | {c['high']} | {c['medium']} | {c['low']} |", "",
    ]
    if result.baselined:
        out += [f"_{result.baselined} known finding(s) hidden by the baseline; only new issues are listed._", ""]
    if result.findings:
        out += ["| Severity | Rule | Location | Issue |", "|---|---|---|---|"]
        for f in result.findings[:limit]:
            msg = f.message.replace("|", "\\|")
            out.append(f"| {EMOJI[f.severity]} {str(f.severity).upper()} | `{f.rule_id}` | `{f.file}:{f.line}` | {msg} |")
        if len(result.findings) > limit:
            out.append(f"\n_…and {len(result.findings) - limit} more. Download the full HTML report artifact._")
    return "\n".join(out) + "\n"


def to_console(result: ScanResult, color: bool = True) -> str:
    def paint(text: str, code: str) -> str:
        return f"{code}{text}{RESET}" if color else text

    lines = [paint("\n🛡️  CodeGuard Security Scan", BOLD), paint(f"   Target: {result.target}\n", DIM)]
    for f in result.findings:
        tag = paint(f" {str(f.severity).upper():<8}", COLORS[f.severity])
        lines.append(f"{tag} {paint(f.title, BOLD)}  [{f.rule_id}]")
        lines.append(f"          {f.file}:{f.line}:{f.column}")
        lines.append(paint(f"          > {f.snippet}", DIM))
        lines.append(f"          {f.message}")
        lines.append(paint(f"          Fix: {f.fix}", "\033[32m" if color else ""))
        lines.append(paint("          " + " · ".join(x for x in (f.cwe, f.owasp) if x) + "\n", DIM))
    c = result.counts()
    lines.append(paint("─" * 64, DIM))
    lines.append(f"Files: {result.files_scanned}   Lines: {result.lines_scanned:,}   Time: {result.duration_ms} ms")
    lines.append("Findings: " + "  ".join(
        paint(f"{k.upper()} {v}", COLORS[Severity.parse(k)]) for k, v in c.items() if k != "info"))
    if result.baselined:
        lines.append(paint(f"Baseline: {result.baselined} known finding(s) hidden - showing new issues only", DIM))
    lines.append(paint(f"Security score: {result.score()}/100  (Grade {result.grade()})", BOLD))
    return "\n".join(lines)


def to_html(result: ScanResult) -> str:
    c = result.counts()
    e = html.escape
    rows = "\n".join(
        f"<tr class='sev-{f.severity}'><td><span class='badge {f.severity}'>{str(f.severity).upper()}</span></td>"
        f"<td><b>{e(f.title)}</b><br><small>{e(' · '.join(x for x in (f.rule_id, f.cwe) if x))}</small></td>"
        f"<td><code>{e(f.file)}:{f.line}</code><pre>{e(f.snippet)}</pre></td>"
        f"<td>{e(f.message)}<div class='fix'>✔ {e(f.fix)}</div></td></tr>"
        for f in result.findings
    ) or "<tr><td colspan='4' class='empty'>No security issues found 🎉</td></tr>"
    generated = datetime.now().strftime("%Y-%m-%d %H:%M")
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>CodeGuard report</title>
<style>
:root{{--bg:#0b0f17;--panel:#121826;--line:#232c3d;--text:#e6e9ef;--muted:#8a94a7;--accent:#7c5cff}}
*{{box-sizing:border-box}}body{{margin:0;font:14px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;background:var(--bg);color:var(--text)}}
.wrap{{max-width:1200px;margin:0 auto;padding:32px 16px}}h1{{margin:0 0 4px;font-size:26px}}.muted{{color:var(--muted)}}
.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:24px 0}}
.card{{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:16px}}.card b{{font-size:28px;display:block}}
table{{width:100%;border-collapse:collapse;background:var(--panel);border-radius:12px;overflow:hidden}}
th,td{{padding:12px;border-bottom:1px solid var(--line);vertical-align:top;text-align:left}}th{{color:var(--muted);font-weight:600}}
pre{{margin:6px 0 0;white-space:pre-wrap;word-break:break-all;color:#c9d1d9;background:#0d1320;padding:6px 8px;border-radius:6px}}
.fix{{margin-top:6px;color:#4ade80}}.badge{{padding:3px 8px;border-radius:999px;font-size:11px;font-weight:700}}
.critical{{background:#dc2626;color:#fff}}.high{{background:#f97316;color:#111}}.medium{{background:#eab308;color:#111}}
.low{{background:#38bdf8;color:#111}}.info{{background:#64748b}}.empty{{text-align:center;padding:40px}}
</style></head><body><div class="wrap">
<h1>🛡️ CodeGuard Security Report</h1>
<div class="muted">{e(result.target)} · generated {generated} · CodeGuard v{__version__}</div>
<div class="cards">
<div class="card"><span class="muted">Score</span><b>{result.score()}/100</b>Grade {result.grade()}</div>
<div class="card"><span class="muted">Critical</span><b style="color:#f87171">{c['critical']}</b></div>
<div class="card"><span class="muted">High</span><b style="color:#fb923c">{c['high']}</b></div>
<div class="card"><span class="muted">Medium</span><b style="color:#facc15">{c['medium']}</b></div>
<div class="card"><span class="muted">Low</span><b style="color:#38bdf8">{c['low']}</b></div>
<div class="card"><span class="muted">Files / Lines</span><b>{result.files_scanned}</b>{result.lines_scanned:,} lines</div>
</div>
<table><thead><tr><th>Severity</th><th>Issue</th><th>Location</th><th>Details &amp; fix</th></tr></thead>
<tbody>{rows}</tbody></table></div></body></html>"""


RENDERERS = {"console": to_console, "json": to_json, "sarif": to_sarif, "markdown": to_markdown, "html": to_html}
