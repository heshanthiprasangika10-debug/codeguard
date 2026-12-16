"""Dependency scanner tests. They run fully offline using a fake OSV client."""
import json
import urllib.error

import pytest

from codeguard import Severity, scan_path
from codeguard import deps
from codeguard.deps import (DepsError, OsvClient, Package, parse_composer_json, parse_package_json,
                            parse_requirements, scan_manifests)


class FakeOsv:
    """Stands in for OSV.dev: returns canned advisory ids and details."""

    def __init__(self, ids=None, details=None, fail=False):
        self.ids = ids or {}
        self.details = details or {}
        self.fail = fail
        self.batch_calls = 0

    def query_batch(self, packages):
        self.batch_calls += 1
        if self.fail:
            raise DepsError("could not reach OSV.dev (offline)")
        return [self.ids.get((p.name, p.version), []) for p in packages]

    def get_vuln(self, vuln_id):
        return self.details[vuln_id]


REQUESTS_ADVISORY = {
    "id": "GHSA-j8r2-6x86-q33q",
    "aliases": ["CVE-2023-32681"],
    "summary": "Unintended leak of Proxy-Authorization header in requests",
    "database_specific": {"severity": "MODERATE", "cwe_ids": ["CWE-200"]},
    "affected": [{
        "package": {"name": "requests", "ecosystem": "PyPI"},
        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.3.0"}, {"fixed": "2.31.0"}]}],
    }],
}


# ----------------------------------------------------------------------------- parsing
def test_parse_requirements_only_pinned_versions():
    text = "\n".join([
        "# comment",
        "requests==2.19.0",
        "PyYAML==5.1  # inline comment",
        "Flask_SQLAlchemy[extra]==2.5.1; python_version >= '3.6'",
        "flask>=2.0",
        "-r other.txt",
        "django",
    ])
    pkgs = parse_requirements(text, "requirements.txt")
    assert [(p.name, p.version, p.line) for p in pkgs] == [
        ("requests", "2.19.0", 2), ("pyyaml", "5.1", 3), ("flask-sqlalchemy", "2.5.1", 4)]
    assert all(p.ecosystem == "PyPI" and p.exact for p in pkgs)


def test_parse_package_json_versions_and_line_numbers():
    text = json.dumps({
        "dependencies": {"lodash": "4.17.15", "express": "^4.16.0", "local": "file:../x", "any": "*"},
        "devDependencies": {"mocha": "~8.0.1"},
    }, indent=2)
    pkgs = {p.name: p for p in parse_package_json(text, "package.json")}
    assert set(pkgs) == {"lodash", "express", "mocha"}
    assert pkgs["lodash"].version == "4.17.15" and pkgs["lodash"].exact
    assert pkgs["express"].version == "4.16.0" and not pkgs["express"].exact
    assert pkgs["mocha"].version == "8.0.1"
    assert text.splitlines()[pkgs["lodash"].line - 1].strip().startswith('"lodash"')
    assert all(p.ecosystem == "npm" for p in pkgs.values())


def test_parse_composer_skips_platform_requirements():
    text = json.dumps({"require": {"php": ">=7.4", "ext-json": "*", "monolog/monolog": "^2.0", "guzzlehttp/guzzle": "6.3.0"}})
    pkgs = {p.name: p for p in parse_composer_json(text, "composer.json")}
    assert set(pkgs) == {"monolog/monolog", "guzzlehttp/guzzle"}
    assert pkgs["guzzlehttp/guzzle"].ecosystem == "Packagist"


def test_broken_json_is_ignored():
    assert parse_package_json("{ not json", "package.json") == []
    assert parse_composer_json("[1, 2]", "composer.json") == []


# ----------------------------------------------------------------------------- findings
def test_vulnerable_requirement_becomes_finding(tmp_path):
    (tmp_path / "requirements.txt").write_text("flask==2.0.0\nrequests==2.19.0\n")
    client = FakeOsv(ids={("requests", "2.19.0"): ["GHSA-j8r2-6x86-q33q"]},
                     details={"GHSA-j8r2-6x86-q33q": REQUESTS_ADVISORY})
    findings = scan_manifests([tmp_path / "requirements.txt"], tmp_path, client)

    assert len(findings) == 1
    f = findings[0]
    assert f.rule_id == "CG-DEP-GHSA-j8r2-6x86-q33q"
    assert f.severity == Severity.MEDIUM            # GitHub's "MODERATE" maps to medium
    assert (f.file, f.line) == ("requirements.txt", 2)
    assert "CVE-2023-32681" in f.message
    assert f.fix == "Upgrade requests to 2.31.0 or later."
    assert f.cwe == "CWE-200" and f.owasp.startswith("A06:2021")


def test_severity_mapping_and_unknown_default(tmp_path):
    (tmp_path / "requirements.txt").write_text("a==1.0.0\nb==1.0.0\nc==1.0.0\n")
    client = FakeOsv(
        ids={("a", "1.0.0"): ["A-1"], ("b", "1.0.0"): ["B-1"], ("c", "1.0.0"): ["C-1"]},
        details={"A-1": {"database_specific": {"severity": "CRITICAL"}},
                 "B-1": {"database_specific": {"severity": "HIGH"}},
                 "C-1": {}})
    sev = {f.rule_id: f.severity for f in scan_manifests([tmp_path / "requirements.txt"], tmp_path, client)}
    assert sev == {"CG-DEP-A-1": Severity.CRITICAL, "CG-DEP-B-1": Severity.HIGH, "CG-DEP-C-1": Severity.MEDIUM}


def test_fix_picks_lowest_fixed_version_newer_than_current():
    pkg = Package("lodash", "4.17.15", "npm", "package.json", 1, "")
    vuln = {"affected": [{"package": {"name": "lodash", "ecosystem": "npm"},
                          "ranges": [{"events": [{"fixed": "3.0.0"}, {"fixed": "4.17.21"}, {"fixed": "5.0.0"}]}]}]}
    assert deps._fixed_version(vuln, pkg) == "4.17.21"
    assert deps._fixed_version({}, pkg) is None


def test_range_versions_are_flagged_as_approximate(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"minimist": "^1.2.0"}}))
    client = FakeOsv(ids={("minimist", "1.2.0"): ["GHSA-xvch-5gv4-984h"]},
                     details={"GHSA-xvch-5gv4-984h": {"summary": "Prototype Pollution",
                                                      "database_specific": {"severity": "CRITICAL"}}})
    [f] = scan_manifests([tmp_path / "package.json"], tmp_path, client)
    assert f.severity == Severity.CRITICAL
    assert "declared range" in f.message


def test_finding_is_kept_even_if_advisory_details_fail(tmp_path):
    class NoDetails(FakeOsv):
        def get_vuln(self, vuln_id):
            raise DepsError("details unavailable")

    (tmp_path / "requirements.txt").write_text("requests==2.19.0\n")
    client = NoDetails(ids={("requests", "2.19.0"): ["GHSA-x"]})
    [f] = scan_manifests([tmp_path / "requirements.txt"], tmp_path, client)
    assert f.rule_id == "CG-DEP-GHSA-x" and "osv.dev/GHSA-x" in f.message


def test_same_package_in_two_manifests_is_queried_once(tmp_path):
    (tmp_path / "requirements.txt").write_text("requests==2.19.0\n")
    (tmp_path / "requirements-dev.txt").write_text("requests==2.19.0\n")
    seen = []

    class Spy(FakeOsv):
        def query_batch(self, packages):
            seen.append(len(packages))
            return super().query_batch(packages)

    scan_manifests([tmp_path / "requirements.txt", tmp_path / "requirements-dev.txt"], tmp_path, Spy())
    assert seen == [1]


# ----------------------------------------------------------------------------- integration with scan_path
def test_scan_path_only_checks_dependencies_when_asked(tmp_path):
    (tmp_path / "requirements.txt").write_text("requests==2.19.0\n")
    client = FakeOsv(ids={("requests", "2.19.0"): ["GHSA-j8r2-6x86-q33q"]},
                     details={"GHSA-j8r2-6x86-q33q": REQUESTS_ADVISORY})

    assert scan_path(tmp_path, osv_client=client).findings == []
    assert client.batch_calls == 0

    result = scan_path(tmp_path, check_deps=True, osv_client=client)
    assert [f.rule_id for f in result.findings] == ["CG-DEP-GHSA-j8r2-6x86-q33q"]
    assert result.warnings == []


def test_offline_scan_degrades_to_a_warning(tmp_path):
    (tmp_path / "requirements.txt").write_text("requests==2.19.0\n")
    (tmp_path / "app.py").write_text("eval(user_input)\n")
    result = scan_path(tmp_path, check_deps=True, osv_client=FakeOsv(fail=True))
    assert [f.rule_id for f in result.findings] == ["CG-PY-EVAL"]     # code scan still works
    assert result.warnings and "OSV.dev" in result.warnings[0]
    assert result.to_dict()["warnings"] == result.warnings


def test_min_severity_filters_dependency_findings(tmp_path):
    (tmp_path / "requirements.txt").write_text("requests==2.19.0\n")
    client = FakeOsv(ids={("requests", "2.19.0"): ["GHSA-j8r2-6x86-q33q"]},
                     details={"GHSA-j8r2-6x86-q33q": REQUESTS_ADVISORY})
    assert scan_path(tmp_path, check_deps=True, osv_client=client, min_severity=Severity.HIGH).findings == []


# ----------------------------------------------------------------------------- real client (no network used)
def test_osv_client_splits_large_requests(monkeypatch):
    sizes = []

    def fake_request(self, url, payload=None):
        sizes.append(len(payload["queries"]))
        return {"results": [{"vulns": [{"id": "X-1"}]} for _ in payload["queries"]]}

    monkeypatch.setattr(OsvClient, "_request", fake_request)
    pkgs = [Package(f"p{i}", "1.0.0", "PyPI", "r.txt", 1, "") for i in range(1200)]
    ids = OsvClient().query_batch(pkgs)
    assert sizes == [500, 500, 200]
    assert len(ids) == 1200 and ids[0] == ["X-1"]


def test_osv_client_network_errors_become_depserror(monkeypatch):
    def boom(*args, **kwargs):
        raise urllib.error.URLError("no route to host")

    monkeypatch.setattr(deps.urllib.request, "urlopen", boom)
    with pytest.raises(DepsError, match="OSV.dev"):
        OsvClient().get_vuln("GHSA-x")


def test_osv_client_quotes_advisory_ids(monkeypatch):
    captured = {}

    class Resp:
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def read(self): return b"{}"

    def fake_urlopen(request, timeout=None):
        captured["url"] = request.full_url
        return Resp()

    monkeypatch.setattr(deps.urllib.request, "urlopen", fake_urlopen)
    OsvClient().get_vuln("../../etc/passwd")
    assert captured["url"] == "https://api.osv.dev/v1/vulns/..%2F..%2Fetc%2Fpasswd"


# ----------------------------------------------------------------------------- duplicate advisories
def test_same_flaw_under_several_ids_is_reported_once(tmp_path):
    (tmp_path / "requirements.txt").write_text("requests==2.19.0\n")
    client = FakeOsv(
        ids={("requests", "2.19.0"): ["PYSEC-2018-28", "GHSA-x84v-xcm2-53pg", "GHSA-other-flaw"]},
        details={
            "GHSA-x84v-xcm2-53pg": {"aliases": ["CVE-2018-18074"], "summary": "Credentials leak",
                                    "database_specific": {"severity": "HIGH", "cwe_ids": ["CWE-522"]}},
            "PYSEC-2018-28": {"aliases": ["CVE-2018-18074", "GHSA-x84v-xcm2-53pg"], "summary": "same flaw, no severity"},
            "GHSA-other-flaw": {"aliases": ["CVE-2099-0001"], "summary": "a different flaw"},
        })
    findings = scan_manifests([tmp_path / "requirements.txt"], tmp_path, client)
    by_id = {f.rule_id: f for f in findings}
    assert set(by_id) == {"CG-DEP-GHSA-x84v-xcm2-53pg", "CG-DEP-GHSA-other-flaw"}   # PYSEC duplicate dropped
    assert by_id["CG-DEP-GHSA-x84v-xcm2-53pg"].severity == Severity.HIGH
    assert by_id["CG-DEP-GHSA-x84v-xcm2-53pg"].cwe == "CWE-522"


def test_console_report_has_no_dangling_separator_when_cwe_is_empty():
    from codeguard.models import Finding, ScanResult
    from codeguard.report import to_console, to_html

    f = Finding("CG-DEP-X", "Vulnerable dependency: a 1.0.0", Severity.MEDIUM, "requirements.txt", 1, 1,
                "a==1.0.0", "CVE-1: demo", "Upgrade a to 2.0.0 or later.", "", "A06:2021 Vulnerable and Outdated Components")
    result = ScanResult(target="demo", findings=[f])
    out = to_console(result, color=False)
    assert "          A06:2021" in out and " · A06" not in out
    assert "CG-DEP-X</small>" in to_html(result)
