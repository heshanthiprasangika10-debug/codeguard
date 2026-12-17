import json
from pathlib import Path

import pytest

from codeguard import Severity, scan_path
from codeguard.cli import main
from codeguard.report import to_sarif
from codeguard.scanner import scan_source

SAMPLES = Path(__file__).parent / "samples"


def rule_ids(path):
    return {f.rule_id for f in scan_path(path).findings}


def test_python_ast_detections():
    ids = rule_ids(SAMPLES / "vulnerable_app.py")
    expected = {"CG-PY-SQLI", "CG-PY-CMDI", "CG-PY-SHELL", "CG-PY-EVAL", "CG-PY-SSTI", "CG-PY-DESER",
                "CG-PY-YAML", "CG-PY-PATH", "CG-PY-TLS", "CG-PY-WEAKHASH", "CG-PY-DEBUG", "CG-RANDOM",
                "CG-SECRET-GENERIC"}
    assert expected <= ids, f"missing: {expected - ids}"


def test_php_detections():
    ids = rule_ids(SAMPLES / "vulnerable.php")
    expected = {"CG-SQLI-PHP", "CG-XSS-PHP", "CG-LFI-PHP", "CG-CMDI-PHP", "CG-DESER-PHP", "CG-HASH-PHP",
                "CG-PATH-PHP", "CG-EVAL-PHP", "CG-TLS-PHP", "CG-DEBUG-PHP", "CG-SECRET-GENERIC"}
    assert expected <= ids, f"missing: {expected - ids}"


def test_php_safe_lines_not_flagged():
    lines = {f.line for f in scan_path(SAMPLES / "vulnerable.php").findings}
    source = (SAMPLES / "vulnerable.php").read_text().splitlines()
    safe_start = next(i for i, line in enumerate(source, 1) if "Safe examples" in line)
    assert not [n for n in lines if n > safe_start]


def test_javascript_detections():
    ids = rule_ids(SAMPLES / "vulnerable.js")
    expected = {"CG-SQLI-JS", "CG-NOSQLI-JS", "CG-CMDI-JS", "CG-PATH-JS", "CG-EVAL-JS", "CG-XSS-INNERHTML",
                "CG-XSS-AUTOESCAPE", "CG-CORS", "CG-RANDOM", "CG-HASH-JS", "CG-TLS-JS", "CG-COOKIE-HTTPONLY",
                "CG-SECRET-GENERIC"}
    assert expected <= ids, f"missing: {expected - ids}"


def test_innerhtml_empty_string_is_not_flagged():
    findings = scan_source("a.js", 'el.innerHTML = "";\nel.innerHTML = userInput;\n', "javascript")
    assert [f.line for f in findings] == [2]


def test_java_detections():
    ids = rule_ids(SAMPLES / "VulnerableDao.java")
    assert {"CG-SQLI-JAVA", "CG-CMDI-JAVA", "CG-DESER-JAVA", "CG-HASH-JAVA", "CG-CIPHER-JAVA",
            "CG-SECRET-GENERIC"} <= ids


def test_safe_python_has_no_findings():
    result = scan_path(SAMPLES / "safe_app.py")
    assert result.findings == [], [f.rule_id for f in result.findings]
    assert result.score() == 100 and result.grade() == "A"


# Secrets are built at runtime so this repo never contains real-looking tokens
# (GitHub push protection would otherwise block the push).
@pytest.mark.parametrize("line,rule", [
    ('aws_key = "' + "AKIA" + "Z" * 16 + '"', "CG-SECRET-AWS"),
    ('token = "' + "ghp_" + "a1B2" * 9 + '"', "CG-SECRET-GITHUB"),
    ('STRIPE = "' + "sk_" + "live_" + "x9" * 12 + '"', "CG-SECRET-STRIPE"),
    ("-----BEGIN RSA " + "PRIVATE KEY-----", "CG-SECRET-PRIVKEY"),
    ('DATABASE_URL = "postgres://admin:' + "S3cr3t" + '@db.internal:5432/app"', "CG-SECRET-DBURL"),
    ('$db_password = "' + "Hunter2024!" + '";', "CG-SECRET-GENERIC"),
])
def test_secret_detection(line, rule):
    ids = {f.rule_id for f in scan_source("config.txt", line, "config")}
    assert rule in ids


@pytest.mark.parametrize("line", [
    'password = os.getenv("DB_PASSWORD")',
    'api_key = "your_api_key_here"',
    'PASSWORD = "changeme"',
    'secret = "${SECRET}"',
    'password: "$2b$12$abcdefghijklmnopqrstuuJ0123456789abcdefghijklmno"',
])
def test_placeholders_and_hashes_are_ignored(line):
    assert scan_source("x.py", line, "python") == []


def test_secret_value_is_masked_in_snippet():
    finding = scan_source("x.js", 'const apiKey = "' + "Zq8" + 'xT4mP9wL2vB7nK5";', "javascript")[0]
    assert "xT4mP9wL2vB7" not in finding.snippet


def test_inline_suppression():
    code = 'eval(user_input)  # codeguard: ignore\neval(other)\n'
    findings = scan_source("x.py", code, "python")
    assert [f.line for f in findings] == [2]


def test_comments_are_skipped_for_code_rules():
    assert scan_source("x.js", "// never use eval(userInput) here", "javascript") == []


def test_yaml_safe_loader_not_flagged():
    code = "import yaml\nyaml.load(data, Loader=yaml.SafeLoader)\nyaml.load(data)\n"
    assert [f.line for f in scan_source("x.py", code, "python")] == [3]


def test_import_alias_resolution():
    code = "from os import system as run\nrun('ls ' + path)\n"
    assert {f.rule_id for f in scan_source("x.py", code, "python")} == {"CG-PY-CMDI"}


def test_findings_sorted_by_severity():
    sev = [f.severity for f in scan_path(SAMPLES).findings]
    assert sev == sorted(sev, reverse=True)


def test_sarif_output_is_valid():
    sarif = json.loads(to_sarif(scan_path(SAMPLES / "vulnerable.php")))
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["results"] and run["tool"]["driver"]["rules"]
    for res in run["results"]:
        assert run["tool"]["driver"]["rules"][res["ruleIndex"]]["id"] == res["ruleId"]
        assert res["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1


def test_cli_fail_on_exit_codes(tmp_path):
    assert main(["scan", str(SAMPLES / "safe_app.py"), "--fail-on", "low"]) == 0
    assert main(["scan", str(SAMPLES / "vulnerable.php"), "--fail-on", "critical",
                 "--report", f"sarif:{tmp_path / 'out.sarif'}", "--report", f"html:{tmp_path / 'r.html'}"]) == 1
    assert (tmp_path / "out.sarif").exists() and (tmp_path / "r.html").exists()


def test_exclude_and_min_severity():
    result = scan_path(SAMPLES, excludes=["vulnerable*", "taint_app*"], min_severity=Severity.HIGH)
    assert {f.file for f in result.findings} <= {"VulnerableDao.java"}
    assert all(f.severity >= Severity.HIGH for f in result.findings)


def test_php_query_with_plain_variable_not_flagged():
    code = '<?php\nmysqli_query($GLOBALS["db"], $create_db);\nmysqli_query($c, "SELECT * FROM t WHERE id = $id");\n'
    assert [f.line for f in scan_source("a.php", code, "php")] == [3]


def test_minified_js_only_checked_for_secrets():
    code = "var a=1;" * 200 + "eval(x);document.write(y);"
    assert scan_source("bundle.js", code, "javascript") == []
