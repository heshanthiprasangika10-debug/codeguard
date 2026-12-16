"""Dependency vulnerability scanning (SCA - Software Composition Analysis).

Reads dependency manifests (requirements.txt, package.json, composer.json) and asks the free
OSV.dev vulnerability database whether any declared library version has known CVEs / advisories.

Only the Python standard library is used (urllib), so the scanner keeps zero dependencies.
The OSV client is injectable, which lets the unit tests run fully offline.
"""
from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

from .models import Finding, Severity

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/"
OWASP = "A06:2021 Vulnerable and Outdated Components"

BATCH_SIZE = 500          # OSV accepts up to 1000 queries per request
MAX_DETAIL_LOOKUPS = 100  # cap on extra requests for advisory details
REQUEST_TIMEOUT = 15
MAX_MANIFEST_BYTES = 2_000_000

ECOSYSTEM_PYPI = "PyPI"
ECOSYSTEM_NPM = "npm"
ECOSYSTEM_PACKAGIST = "Packagist"


class DepsError(RuntimeError):
    """Raised when the vulnerability database cannot be reached."""


@dataclass(frozen=True)
class Package:
    name: str
    version: str
    ecosystem: str
    file: str
    line: int
    snippet: str
    exact: bool = True   # False when the version comes from a range like ^1.2.3 (minimum allowed version)


# ----------------------------------------------------------------------------- manifest parsing
def is_manifest(filename: str) -> bool:
    name = filename.lower()
    return name in {"package.json", "composer.json"} or (name.startswith("requirements") and name.endswith(".txt"))


def _normalise_pypi(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


_VERSION = re.compile(r"(\d+(?:\.\d+){0,2})([-+][0-9A-Za-z.\-]+)?")


def _clean_version(spec: str) -> tuple[str, bool] | None:
    """Turn '^4.17.20', '~2.0', '>=1.2' or '1.2.3' into a concrete version (and whether it was exact).

    Returns None for anything that is not a plain version (git URLs, '*', 'latest', multi-part ranges).
    """
    spec = spec.strip()
    exact = not spec.startswith(("^", "~", ">", "<"))
    match = _VERSION.fullmatch(spec.lstrip("^~=<>v ").strip())
    if not match:
        return None
    parts = match.group(1).split(".")
    exact = exact and len(parts) == 3
    parts += ["0"] * (3 - len(parts))
    return ".".join(parts) + (match.group(2) or ""), exact


_REQ_LINE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9._!+-]+)")


def parse_requirements(text: str, rel_path: str) -> list[Package]:
    """Only pinned (==) requirements have a known version, so only those can be checked."""
    packages = []
    for no, raw in enumerate(text.splitlines(), start=1):
        line = raw.split(" #", 1)[0]
        if line.lstrip().startswith(("-", "#")):
            continue
        m = _REQ_LINE.match(line)
        if m:
            packages.append(Package(_normalise_pypi(m.group(1)), m.group(2), ECOSYSTEM_PYPI, rel_path, no, raw.strip()[:200]))
    return packages


def _find_line(text: str, name: str) -> tuple[int, str]:
    pattern = re.compile(rf'"{re.escape(name)}"\s*:')
    for no, line in enumerate(text.splitlines(), start=1):
        if pattern.search(line):
            return no, line.strip()[:200]
    return 1, name


def _parse_json_manifest(text: str, rel_path: str, sections: tuple[str, ...], ecosystem: str,
                         skip=lambda name: False) -> list[Package]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    if not isinstance(data, dict):
        return []
    packages = []
    for section in sections:
        deps = data.get(section)
        if not isinstance(deps, dict):
            continue
        for name, spec in deps.items():
            if not isinstance(spec, str) or skip(name):
                continue
            cleaned = _clean_version(spec)
            if not cleaned:
                continue
            version, exact = cleaned
            line, snippet = _find_line(text, name)
            packages.append(Package(name, version, ecosystem, rel_path, line, snippet, exact))
    return packages


def parse_package_json(text: str, rel_path: str) -> list[Package]:
    return _parse_json_manifest(text, rel_path, ("dependencies", "devDependencies", "optionalDependencies"),
                                ECOSYSTEM_NPM)


def parse_composer_json(text: str, rel_path: str) -> list[Package]:
    def skip(name: str) -> bool:
        return name == "php" or name.startswith(("ext-", "lib-"))
    return _parse_json_manifest(text, rel_path, ("require", "require-dev"), ECOSYSTEM_PACKAGIST, skip)


def parse_manifest(rel_path: str, filename: str, text: str) -> list[Package]:
    name = filename.lower()
    if name == "package.json":
        return parse_package_json(text, rel_path)
    if name == "composer.json":
        return parse_composer_json(text, rel_path)
    return parse_requirements(text, rel_path)


# ----------------------------------------------------------------------------- OSV.dev client
class OsvClient:
    """Tiny OSV.dev API client built on urllib (no third-party packages)."""

    def __init__(self, timeout: int = REQUEST_TIMEOUT):
        self.timeout = timeout

    def query_batch(self, packages: list[Package]) -> list[list[str]]:
        """Return, for every package, the list of advisory ids that affect its version."""
        ids: list[list[str]] = []
        for start in range(0, len(packages), BATCH_SIZE):
            chunk = packages[start:start + BATCH_SIZE]
            payload = {"queries": [{"version": p.version, "package": {"name": p.name, "ecosystem": p.ecosystem}}
                                   for p in chunk]}
            results = self._request(OSV_BATCH_URL, payload).get("results", [])
            for i in range(len(chunk)):
                entry = results[i] if i < len(results) else {}
                ids.append([v["id"] for v in entry.get("vulns", []) if "id" in v])
        return ids

    def get_vuln(self, vuln_id: str) -> dict:
        return self._request(OSV_VULN_URL + urllib.parse.quote(vuln_id, safe=""))

    def _request(self, url: str, payload: dict | None = None) -> dict:
        body = json.dumps(payload).encode("utf-8") if payload is not None else None
        request = urllib.request.Request(
            url, data=body, method="POST" if body is not None else "GET",
            headers={"Content-Type": "application/json", "User-Agent": "CodeGuard-SCA/1.0"})
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:  # noqa: S310 - fixed https URLs
                return json.loads(response.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            raise DepsError(f"could not reach OSV.dev ({getattr(exc, 'reason', exc)})") from exc


# ----------------------------------------------------------------------------- turning advisories into findings
_SEVERITY_MAP = {"CRITICAL": Severity.CRITICAL, "HIGH": Severity.HIGH, "MODERATE": Severity.MEDIUM,
                 "MEDIUM": Severity.MEDIUM, "LOW": Severity.LOW}


def _severity(vuln: dict) -> Severity:
    raw = str((vuln.get("database_specific") or {}).get("severity", "")).upper()
    return _SEVERITY_MAP.get(raw, Severity.MEDIUM)


def _version_key(version: str) -> tuple:
    return tuple(int(n) for n in re.findall(r"\d+", version)[:4])


def _fixed_version(vuln: dict, pkg: Package) -> str | None:
    """Lowest fixed version that is newer than the version in use."""
    wanted = _normalise_pypi(pkg.name) if pkg.ecosystem == ECOSYSTEM_PYPI else pkg.name.lower()
    current = _version_key(pkg.version)
    candidates = []
    for affected in vuln.get("affected", []) or []:
        name = str((affected.get("package") or {}).get("name", ""))
        name = _normalise_pypi(name) if pkg.ecosystem == ECOSYSTEM_PYPI else name.lower()
        if name != wanted:
            continue
        for rng in affected.get("ranges", []) or []:
            for event in rng.get("events", []) or []:
                fixed = event.get("fixed")
                if fixed and _version_key(fixed) > current:
                    candidates.append(fixed)
    return min(candidates, key=_version_key) if candidates else None


def _label(vuln_id: str, vuln: dict) -> str:
    for alias in vuln.get("aliases", []) or []:
        if str(alias).startswith("CVE-"):
            return f"{alias} ({vuln_id})" if vuln_id.startswith("GHSA") else str(alias)
    return vuln_id


def _make_finding(pkg: Package, vuln_id: str, vuln: dict | None) -> Finding:
    vuln = vuln or {}
    summary = (vuln.get("summary") or (vuln.get("details") or "").strip().split("\n")[0]
               or f"Known vulnerability, see https://osv.dev/{vuln_id}")[:220]
    fixed = _fixed_version(vuln, pkg)
    fix = (f"Upgrade {pkg.name} to {fixed} or later." if fixed
           else f"Upgrade {pkg.name} to the latest release (details: https://osv.dev/{vuln_id}).")
    note = "" if pkg.exact else f" (version taken from the declared range, minimum {pkg.version}; check what is installed)"
    cwe_ids = (vuln.get("database_specific") or {}).get("cwe_ids") or []
    return Finding(
        rule_id=f"CG-DEP-{vuln_id}",
        title=f"Vulnerable dependency: {pkg.name} {pkg.version}",
        severity=_severity(vuln),
        file=pkg.file, line=pkg.line, column=1, snippet=pkg.snippet,
        message=f"{_label(vuln_id, vuln)}: {summary}{note}",
        fix=fix, cwe=str(cwe_ids[0]) if cwe_ids else "", owasp=OWASP)


def _dedupe(ids: list[str], details: dict[str, dict | None]) -> list[str]:
    """OSV often lists one flaw under several ids (GHSA-..., PYSEC-..., CVE-...). Keep one id per flaw.

    Ids are merged when they share an alias; the GitHub advisory (which carries severity and CWE) is preferred.
    """
    groups: list[tuple[set[str], list[str]]] = []
    for vid in ids:
        names = {vid, *((details.get(vid) or {}).get("aliases") or [])}
        members = [vid]
        remaining = []
        for group_names, group_members in groups:
            if group_names & names:
                names |= group_names
                members = group_members + members
            else:
                remaining.append((group_names, group_members))
        groups = remaining + [(names, members)]

    def rank(vid: str) -> tuple:
        info = details.get(vid) or {}
        return vid.startswith("GHSA-"), bool((info.get("database_specific") or {}).get("severity")), vid

    return [max(members, key=rank) for _, members in groups]


def scan_manifests(manifests: list[Path], base: Path, client: OsvClient | None = None) -> list[Finding]:
    """Check every dependency listed in the given manifest files. Raises DepsError when OSV is unreachable."""
    client = client or OsvClient()
    packages: list[Package] = []
    for path in manifests:
        try:
            if path.stat().st_size > MAX_MANIFEST_BYTES:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        packages.extend(parse_manifest(path.relative_to(base).as_posix(), path.name, text))
    if not packages:
        return []

    # Ask OSV once per unique (name, version, ecosystem)
    unique: dict[tuple, Package] = {}
    for p in packages:
        unique.setdefault((p.name, p.version, p.ecosystem), p)
    keys = list(unique)
    ids_by_key = dict(zip(keys, client.query_batch([unique[k] for k in keys])))

    vuln_ids = sorted({vid for ids in ids_by_key.values() for vid in ids})
    to_fetch = vuln_ids[:MAX_DETAIL_LOOKUPS]

    def fetch(vid: str) -> tuple[str, dict | None]:
        try:
            return vid, client.get_vuln(vid)
        except DepsError:
            return vid, None   # keep the finding, just without the advisory text

    with ThreadPoolExecutor(max_workers=8) as pool:
        details = dict(pool.map(fetch, to_fetch))

    findings = []
    for pkg in packages:
        for vid in _dedupe(ids_by_key.get((pkg.name, pkg.version, pkg.ecosystem), []), details):
            findings.append(_make_finding(pkg, vid, details.get(vid)))
    return findings
