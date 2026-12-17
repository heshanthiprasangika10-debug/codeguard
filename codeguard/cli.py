"""Command line interface.

Examples:
    python -m codeguard scan ./my-project
    python -m codeguard scan . --fail-on high --report sarif:codeguard.sarif --report html:report.html
    python -m codeguard rules
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import __version__
from .baseline import DEFAULT_BASELINE_NAME, BaselineError, load_baseline, save_baseline
from .models import Severity
from .report import RENDERERS, to_console
from .rules import RULES
from .scanner import scan_path

PY_RULES = [
    ("CG-PY-SQLI", "critical", "SQL Injection (f-string / concat in execute)"),
    ("CG-PY-CMDI", "critical", "OS Command Injection (os.system / os.popen)"),
    ("CG-PY-SHELL", "critical", "subprocess with shell=True"),
    ("CG-PY-EVAL", "high", "eval/exec on dynamic input"),
    ("CG-PY-SSTI", "high", "Server-side template injection"),
    ("CG-PY-DESER", "high", "pickle / marshal deserialization"),
    ("CG-PY-YAML", "high", "yaml.load without SafeLoader"),
    ("CG-PY-TLS", "high", "requests/httpx verify=False"),
    ("CG-PY-DEBUG", "high", "Flask app.run(debug=True)"),
    ("CG-PY-JWT", "high", "JWT decoded without signature check"),
    ("CG-PY-PATH", "high", "open() with request data"),
    ("CG-PY-WEAKHASH", "medium", "hashlib md5 / sha1"),
    ("CG-PY-TEMPFILE", "medium", "tempfile.mktemp"),
    ("CG-PY-XXE", "low", "Unsafe XML parser"),
    ("CG-TAINT-SQLI", "critical", "Taint: user input reaches SQL execute()"),
    ("CG-TAINT-CMDI", "critical", "Taint: user input reaches a shell command"),
    ("CG-TAINT-CODE", "critical", "Taint: user input reaches eval/exec"),
    ("CG-TAINT-PATH", "high", "Taint: user input reaches open()/file functions"),
    ("CG-TAINT-SSRF", "high", "Taint: user input reaches an outgoing HTTP request"),
    ("CG-TAINT-XSS", "high", "Taint: user input reflected in an HTML response"),
    ("CG-TAINT-SSTI", "high", "Taint: user input reaches render_template_string"),
    ("CG-TAINT-REDIRECT", "medium", "Taint: user input used as redirect target"),
]


def _cmd_scan(args: argparse.Namespace) -> int:
    writing = bool(args.write_baseline)
    try:
        baseline = load_baseline(args.baseline) if args.baseline and not writing else None
        # A baseline must record everything, so --min-severity is ignored while writing one
        result = scan_path(args.path, excludes=args.exclude, check_deps=args.deps, baseline=baseline,
                           min_severity=Severity.INFO if writing else Severity.parse(args.min_severity))
    except (FileNotFoundError, BaselineError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    for warning in result.warnings:
        print(f"warning: {warning}", file=sys.stderr)

    if writing:
        stored = save_baseline(args.write_baseline, result)
        print(f"Baseline written to {args.write_baseline}: {len(result.findings)} finding(s), {stored} distinct.")
        print(f"Commit it, then run with --baseline {args.write_baseline} to see only NEW issues.")
        return 0

    color = sys.stdout.isatty() and not os.getenv("NO_COLOR")
    if args.format == "console":
        print(to_console(result, color=color))
    else:
        output = RENDERERS[args.format](result)
        if args.output:
            Path(args.output).write_text(output, encoding="utf-8")
            print(f"Report written to {args.output}")
        else:
            print(output)

    for spec in args.report:
        fmt, _, path = spec.partition(":")
        if fmt not in RENDERERS or not path:
            print(f"error: invalid --report '{spec}' (use format:path)", file=sys.stderr)
            return 2
        # Append for GITHUB_STEP_SUMMARY, overwrite for normal files
        mode = "a" if path == os.getenv("GITHUB_STEP_SUMMARY") else "w"
        with open(path, mode, encoding="utf-8") as fh:
            fh.write(RENDERERS[fmt](result) if fmt != "console" else to_console(result, color=False))

    if args.fail_on != "none":
        threshold = Severity.parse(args.fail_on)
        worst = result.max_severity()
        if worst is not None and worst >= threshold:
            print(f"\n✖ Failing: found issues with severity >= {threshold}", file=sys.stderr)
            return 1
    return 0


def _cmd_rules(_: argparse.Namespace) -> int:
    print(f"{'RULE':<20}{'SEVERITY':<10}{'LANGUAGES':<32}TITLE")
    for r in RULES:
        print(f"{r.id:<20}{str(r.severity):<10}{', '.join(r.languages):<32}{r.title}")
    for rid, sev, title in PY_RULES:
        print(f"{rid:<20}{sev:<10}{'python (AST)':<32}{title}")
    print(f"{'CG-SECRET-*':<20}{'high+':<10}{'all files':<32}Hardcoded secrets (AWS, GitHub, Stripe, keys, passwords)")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="codeguard", description="CodeGuard - automated security code scanner (SAST)")
    parser.add_argument("--version", action="version", version=f"CodeGuard {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Scan a file or directory")
    scan.add_argument("path", nargs="?", default=".")
    scan.add_argument("-f", "--format", choices=list(RENDERERS), default="console")
    scan.add_argument("-o", "--output", help="Write the --format output to this file")
    scan.add_argument("--report", action="append", default=[], metavar="FORMAT:PATH",
                      help="Extra report file, repeatable (e.g. sarif:out.sarif html:report.html)")
    scan.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                      help="Exclude paths (repeatable), e.g. --exclude 'tests/*'")
    scan.add_argument("--deps", action="store_true",
                      help="Also check requirements.txt / package.json / composer.json against OSV.dev (needs internet)")
    scan.add_argument("--baseline", metavar="FILE",
                      help=f"Hide findings already recorded in this baseline file (e.g. {DEFAULT_BASELINE_NAME})")
    scan.add_argument("--write-baseline", metavar="FILE",
                      help="Save all current findings to FILE and exit 0. Use it once on an existing project")
    scan.add_argument("--min-severity", default="low", help="Hide findings below this severity")
    scan.add_argument("--fail-on", default="none",
                      help="Exit with code 1 if a finding >= this severity exists (critical/high/medium/low/none)")
    scan.set_defaults(func=_cmd_scan)

    rules = sub.add_parser("rules", help="List all detection rules")
    rules.set_defaults(func=_cmd_rules)
    return parser


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")  # emoji-safe on Windows terminals
    args = build_parser().parse_args(argv)
    return args.func(args)
