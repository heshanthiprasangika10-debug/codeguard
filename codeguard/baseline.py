"""Baseline mode: accept the findings that already exist and only report NEW ones.

Why: when you add a scanner to an old project it may report hundreds of issues, so CI would fail forever.
A baseline file records today's findings. Later scans hide those and fail only on code added afterwards.

A finding is identified by a fingerprint of (rule, file, normalised code line) and deliberately NOT by its
line number, so editing code above a known finding does not make it look new. If the same vulnerable line
is copied a second time, the copy is reported because the baseline stores how many times each one occurred.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from . import __version__
from .models import Finding, ScanResult

BASELINE_VERSION = 1
DEFAULT_BASELINE_NAME = ".codeguard-baseline.json"


class BaselineError(ValueError):
    """The baseline file is missing or not a valid CodeGuard baseline."""


def fingerprint(finding: Finding) -> str:
    code = " ".join(finding.snippet.split())
    raw = f"{finding.rule_id}|{finding.file}|{code}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def save_baseline(path: str | Path, result: ScanResult) -> int:
    """Write the current findings to *path* and return how many distinct entries were stored."""
    entries: dict[str, dict] = {}
    for f in sorted(result.findings, key=lambda f: (f.file, f.line, f.rule_id)):
        fp = fingerprint(f)
        if fp in entries:
            entries[fp]["count"] += 1
        else:
            entries[fp] = {"fingerprint": fp, "rule_id": f.rule_id, "file": f.file, "line": f.line,
                           "snippet": " ".join(f.snippet.split())[:80], "count": 1}
    data = {"version": BASELINE_VERSION, "generated_by": f"CodeGuard {__version__}",
            "findings": list(entries.values())}
    Path(path).write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return len(entries)


def load_baseline(path: str | Path) -> dict[str, int]:
    """Return {fingerprint: how many times it is accepted}."""
    try:
        raw = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise BaselineError(f"cannot read baseline file '{path}': {exc.strerror or exc}") from exc
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise BaselineError(f"baseline file '{path}' is not valid JSON") from exc

    if not isinstance(data, dict) or data.get("version") != BASELINE_VERSION or not isinstance(data.get("findings"), list):
        raise BaselineError(f"'{path}' is not a CodeGuard baseline (expected version {BASELINE_VERSION})")

    known: dict[str, int] = {}
    for entry in data["findings"]:
        if not isinstance(entry, dict) or not isinstance(entry.get("fingerprint"), str):
            raise BaselineError(f"'{path}' contains a malformed entry")
        count = entry.get("count", 1)
        known[entry["fingerprint"]] = known.get(entry["fingerprint"], 0) + (count if isinstance(count, int) and count > 0 else 1)
    return known


def apply_baseline(findings: list[Finding], known: dict[str, int]) -> tuple[list[Finding], int]:
    """Split findings into (new findings, number hidden because they are in the baseline)."""
    remaining = dict(known)
    new: list[Finding] = []
    hidden = 0
    for f in findings:
        fp = fingerprint(f)
        if remaining.get(fp, 0) > 0:
            remaining[fp] -= 1
            hidden += 1
        else:
            new.append(f)
    return new, hidden
