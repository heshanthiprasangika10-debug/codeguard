"""File discovery and the main scan pipeline."""
from __future__ import annotations

import fnmatch
import os
import time
from pathlib import Path

from .baseline import DEFAULT_BASELINE_NAME, apply_baseline
from .deps import DepsError, is_manifest, scan_manifests
from .models import Finding, ScanResult, Severity
from .python_ast import analyze_python
from .rules import RULES
from .secret_scanner import find_secrets

EXTENSIONS = {
    ".py": "python",
    ".js": "javascript", ".jsx": "javascript", ".ts": "javascript", ".tsx": "javascript",
    ".mjs": "javascript", ".cjs": "javascript", ".vue": "javascript",
    ".php": "php", ".phtml": "php",
    ".java": "java", ".kt": "java",
    ".env": "config", ".yml": "config", ".yaml": "config", ".json": "config", ".ini": "config",
    ".cfg": "config", ".conf": "config", ".toml": "config", ".xml": "config", ".properties": "config",
    ".sh": "config", ".tf": "config",
}
CONFIG_NAMES = {".env", ".env.local", ".env.production", ".env.development", "dockerfile", "docker-compose.yml"}

DEFAULT_EXCLUDED_DIRS = {
    ".git", "node_modules", "venv", ".venv", "env", "__pycache__", "dist", "build", "vendor", ".idea",
    ".vscode", "site-packages", ".next", ".nuxt", "coverage", ".pytest_cache", ".mypy_cache", "target", "bin", "obj",
}
DEFAULT_EXCLUDED_FILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "composer.lock", "poetry.lock",
                          DEFAULT_BASELINE_NAME}
MAX_FILE_BYTES = 1_000_000

SUPPRESS_MARKERS = ("codeguard: ignore", "codeguard:ignore", "codeguard-ignore", "nosec")
COMMENT_PREFIXES = ("#", "//", "*", "/*", "<!--")


def detect_language(path: Path) -> str | None:
    name = path.name.lower()
    if name in CONFIG_NAMES or name.startswith(".env"):
        return "config"
    if name.endswith(".min.js"):
        return None
    return EXTENSIONS.get(path.suffix.lower())


def iter_files(root: Path, excludes: list[str]) -> list[Path]:
    if root.is_file():
        return [root]
    files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in DEFAULT_EXCLUDED_DIRS]
        for fn in filenames:
            p = Path(dirpath) / fn
            rel = p.relative_to(root).as_posix()
            if fn in DEFAULT_EXCLUDED_FILES:
                continue
            if any(fnmatch.fnmatch(rel, pat) or rel.startswith(pat.rstrip("/*") + "/") for pat in excludes):
                continue
            if p.is_symlink():
                continue
            files.append(p)
    return sorted(files)


def _read_text(path: Path) -> str | None:
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return None
        raw = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in raw[:8192]:
        return None
    return raw.decode("utf-8", errors="ignore")


def scan_source(rel_path: str, source: str, language: str) -> list[Finding]:
    """Scan a single file's content. Public so it can be unit-tested and reused."""
    lines = source.splitlines()
    findings: list[Finding] = []
    # Minified/bundled JS is third-party build output - only look for secrets in it
    minified = language == "javascript" and any(len(line) > 1000 for line in lines)

    for no, line in enumerate(lines, start=1):
        if minified or len(line) > 2000:
            continue
        if line.lstrip().startswith(COMMENT_PREFIXES):
            continue
        for rule in RULES:
            if language not in rule.languages:
                continue
            m = rule.pattern.search(line)
            if m:
                findings.append(Finding(rule.id, rule.title, rule.severity, rel_path, no, m.start() + 1,
                                        line.strip()[:200], rule.message, rule.fix, rule.cwe, rule.owasp))

    if language == "python":
        findings.extend(analyze_python(rel_path, source))

    findings.extend(find_secrets(rel_path, lines))

    # Inline suppression:  some_call()  # codeguard: ignore
    kept = []
    for f in findings:
        text = lines[f.line - 1].lower() if 0 < f.line <= len(lines) else ""
        if not any(marker in text for marker in SUPPRESS_MARKERS):
            kept.append(f)
    return kept


def scan_path(target: str | os.PathLike, excludes: list[str] | None = None,
              min_severity: Severity = Severity.INFO, display_name: str | None = None,
              check_deps: bool = False, osv_client=None, baseline: dict[str, int] | None = None) -> ScanResult:
    """Scan a file or folder.

    check_deps=True also checks dependency manifests against OSV.dev.
    baseline (from baseline.load_baseline) hides findings that were already accepted earlier.
    """
    root = Path(target).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Path not found: {target}")

    started = time.perf_counter()
    result = ScanResult(target=display_name or str(target))
    seen: set[tuple] = set()
    base = root.parent if root.is_file() else root

    manifests: list[Path] = []

    for path in iter_files(root, excludes or []):
        if check_deps and is_manifest(path.name):
            manifests.append(path)
        language = detect_language(path)
        if not language:
            continue
        source = _read_text(path)
        if source is None:
            continue
        result.files_scanned += 1
        result.lines_scanned += source.count("\n") + 1
        rel = path.relative_to(base).as_posix()
        for f in scan_source(rel, source, language):
            if f.severity >= min_severity and f.key() not in seen:
                seen.add(f.key())
                result.findings.append(f)

    if manifests:
        try:
            dep_findings = scan_manifests(manifests, base, osv_client)
        except DepsError as exc:   # offline / OSV down: keep the code scan result and just warn
            result.warnings.append(f"Dependency check skipped: {exc}")
        else:
            for f in dep_findings:
                if f.severity >= min_severity and f.key() not in seen:
                    seen.add(f.key())
                    result.findings.append(f)

    result.findings.sort(key=lambda f: (-f.severity, f.file, f.line))
    if baseline:
        result.findings, result.baselined = apply_baseline(result.findings, baseline)
    result.duration_ms = int((time.perf_counter() - started) * 1000)
    return result
