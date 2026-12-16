import json

import pytest

from codeguard import Severity, scan_path
from codeguard.baseline import (BaselineError, apply_baseline, fingerprint, load_baseline, save_baseline)
from codeguard.cli import main
from codeguard.models import Finding

OLD_CODE = 'import os\nos.system("ping " + host)\neval(user_input)\n'


def make_project(tmp_path, code=OLD_CODE):
    (tmp_path / "app.py").write_text(code)
    return tmp_path


def new_project(tmp_path, name):
    folder = tmp_path / name
    folder.mkdir()
    return make_project(folder)


def baseline_for(project, tmp_path):
    path = tmp_path.parent / (tmp_path.name + "-baseline.json")   # kept outside the scanned folder
    save_baseline(path, scan_path(project))
    return path


def finding(line=1, snippet="eval(x)", rule="CG-PY-EVAL", file="a.py"):
    return Finding(rule, "t", Severity.HIGH, file, line, 1, snippet, "m", "f")


# ----------------------------------------------------------------------------- fingerprints
def test_fingerprint_ignores_line_number_and_whitespace():
    assert fingerprint(finding(line=3)) == fingerprint(finding(line=99))
    assert fingerprint(finding(snippet="a   =  eval(x)")) == fingerprint(finding(snippet="a = eval(x)"))


def test_fingerprint_changes_with_rule_file_or_code():
    base = fingerprint(finding())
    assert base != fingerprint(finding(rule="CG-OTHER"))
    assert base != fingerprint(finding(file="b.py"))
    assert base != fingerprint(finding(snippet="eval(y)"))


# ----------------------------------------------------------------------------- applying a baseline
def test_known_findings_are_hidden(tmp_path):
    project = make_project(tmp_path)
    known = load_baseline(baseline_for(project, tmp_path))
    result = scan_path(project, baseline=known)
    assert result.findings == []
    assert result.baselined == 2
    assert result.score() == 100 and result.to_dict()["baselined"] == 2


def test_new_findings_are_still_reported(tmp_path):
    project = make_project(tmp_path)
    known = load_baseline(baseline_for(project, tmp_path))
    (project / "app.py").write_text(OLD_CODE + 'exec(payload)\n')
    result = scan_path(project, baseline=known)
    assert [f.rule_id for f in result.findings] == ["CG-PY-EVAL"] and result.findings[0].line == 4
    assert "exec(payload)" in result.findings[0].snippet
    assert result.baselined == 2


def test_editing_code_above_a_known_finding_does_not_make_it_new(tmp_path):
    project = make_project(tmp_path)
    known = load_baseline(baseline_for(project, tmp_path))
    (project / "app.py").write_text("# a new comment\n\n\n" + OLD_CODE)   # every line number shifts by 3
    assert scan_path(project, baseline=known).findings == []


def test_copying_a_known_vulnerable_line_is_reported(tmp_path):
    project = make_project(tmp_path)
    known = load_baseline(baseline_for(project, tmp_path))
    (project / "app.py").write_text(OLD_CODE + "eval(user_input)\n")      # identical line added a second time
    result = scan_path(project, baseline=known)
    assert len(result.findings) == 1 and result.baselined == 2


def test_fixed_findings_are_simply_ignored(tmp_path):
    project = make_project(tmp_path)
    known = load_baseline(baseline_for(project, tmp_path))
    (project / "app.py").write_text("import os\n")                        # everything was fixed
    result = scan_path(project, baseline=known)
    assert result.findings == [] and result.baselined == 0


def test_same_line_in_another_file_is_new(tmp_path):
    project = make_project(tmp_path)
    known = load_baseline(baseline_for(project, tmp_path))
    (project / "other.py").write_text("eval(user_input)\n")
    assert [f.file for f in scan_path(project, baseline=known).findings] == ["other.py"]


def test_apply_baseline_counts():
    findings = [finding(1), finding(2), finding(3)]
    new, hidden = apply_baseline(findings, {fingerprint(finding()): 2})
    assert (len(new), hidden) == (1, 2)


# ----------------------------------------------------------------------------- the file itself
def test_baseline_file_format(tmp_path):
    project = make_project(tmp_path)
    path = baseline_for(project, tmp_path)
    data = json.loads(path.read_text())
    assert data["version"] == 1 and data["generated_by"].startswith("CodeGuard")
    assert {e["rule_id"] for e in data["findings"]} == {"CG-PY-CMDI", "CG-PY-EVAL"}
    assert all(e["count"] == 1 and e["file"] == "app.py" and len(e["fingerprint"]) == 16 for e in data["findings"])


def test_baseline_file_is_not_scanned_itself(tmp_path):
    project = make_project(tmp_path)
    save_baseline(project / ".codeguard-baseline.json", scan_path(project))
    assert scan_path(project).files_scanned == 1


@pytest.mark.parametrize("content", ["not json", "[]", '{"version": 99, "findings": []}',
                                     '{"version": 1, "findings": "x"}', '{"version": 1, "findings": [{"nope": 1}]}'])
def test_invalid_baselines_are_rejected(tmp_path, content):
    bad = tmp_path / "bad.json"
    bad.write_text(content)
    with pytest.raises(BaselineError):
        load_baseline(bad)


def test_missing_baseline_is_rejected(tmp_path):
    with pytest.raises(BaselineError, match="cannot read"):
        load_baseline(tmp_path / "nope.json")


# ----------------------------------------------------------------------------- command line
def test_cli_workflow(tmp_path, capsys):
    project = new_project(tmp_path, "proj")
    baseline = tmp_path / "base.json"

    # 1. today the project fails the build
    assert main(["scan", str(project), "--fail-on", "high"]) == 1
    # 2. record the existing findings (always exits 0, even with --fail-on)
    assert main(["scan", str(project), "--write-baseline", str(baseline), "--fail-on", "low"]) == 0
    assert baseline.exists()
    # 3. with the baseline nothing is new, so the build passes
    capsys.readouterr()
    assert main(["scan", str(project), "--baseline", str(baseline), "--fail-on", "low"]) == 0
    assert "Baseline: 2 known finding(s) hidden" in capsys.readouterr().out
    # 4. new vulnerable code fails the build again
    (project / "app.py").write_text(OLD_CODE + 'os.system("rm " + name)\n')
    assert main(["scan", str(project), "--baseline", str(baseline), "--fail-on", "high"]) == 1


def test_cli_write_baseline_ignores_min_severity(tmp_path):
    project = new_project(tmp_path, "p")
    (project / "weak.py").write_text("import hashlib\nhashlib.md5(b'x')\n")      # medium severity
    baseline = tmp_path / "b.json"
    assert main(["scan", str(project), "--write-baseline", str(baseline), "--min-severity", "critical"]) == 0
    assert {e["rule_id"] for e in json.loads(baseline.read_text())["findings"]} >= {"CG-PY-WEAKHASH", "CG-PY-EVAL"}


def test_cli_baseline_errors_exit_2(tmp_path, capsys):
    project = new_project(tmp_path, "p")
    assert main(["scan", str(project), "--baseline", str(tmp_path / "missing.json")]) == 2
    assert "error:" in capsys.readouterr().err
    broken = tmp_path / "broken.json"
    broken.write_text("{")
    assert main(["scan", str(project), "--baseline", str(broken)]) == 2
