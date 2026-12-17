"""Tests for the Python taint tracker (CG-TAINT-* rules)."""
from pathlib import Path

from codeguard.python_ast import analyze_python
from codeguard.scanner import scan_path

SAMPLES = Path(__file__).parent / "samples"


def ids(code: str) -> list[str]:
    return [f.rule_id for f in analyze_python("t.py", code) if f.rule_id.startswith("CG-TAINT")]


def every(code: str) -> list[str]:
    """All rule ids; the older pattern rules may report the same line first."""
    return [f.rule_id for f in analyze_python("t.py", code)]


FLASK = "from flask import Flask, request, redirect\nimport os, subprocess, sqlite3, requests\napp = Flask(__name__)\n"


def test_sql_injection_through_variable():
    code = FLASK + 'def f(db):\n    uid = request.args["id"]\n    q = "SELECT * FROM t WHERE id = " + uid\n    db.execute(q)\n'
    assert ids(code) == ["CG-TAINT-SQLI"]
    assert ids(FLASK + 'def f(db):\n    db.execute("SELECT " + request.args["id"])\n') == []  # pattern rule owns this


def test_parameterised_query_is_clean():
    code = FLASK + 'def f(db):\n    uid = request.args["id"]\n    db.execute("SELECT * FROM t WHERE id = ?", (uid,))\n'
    assert ids(code) == []


def test_sanitizer_cleans_value():
    code = FLASK + 'def f(db):\n    uid = int(request.args["id"])\n    db.execute("SELECT * FROM t WHERE id = " + str(uid))\n'
    assert ids(code) == []


def test_route_parameter_is_a_source_and_typed_fastapi_param_is_not():
    flask = FLASK + '@app.route("/p/<host>")\ndef p(host):\n    os.system("ping " + host)\n'
    assert every(flask) == ["CG-PY-CMDI"]  # reported once, not twice
    fast = ("from fastapi import FastAPI\nimport os\napp = FastAPI()\n"
            '@app.get("/n/{n}")\ndef n(n: int, name: str):\n    cmd = f"echo {n}"\n    os.system(cmd)\n')
    assert ids(fast) == []  # n is validated as int; cmd is built only from it


def test_taint_follows_several_hops_and_containers():
    code = FLASK + ('def f():\n    a = request.form["x"]\n    b = a.strip().lower()\n    parts = [b, "y"]\n'
                    '    path = "/data/" + parts[0]\n    open(path)\n')
    assert ids(code) == ["CG-TAINT-PATH"]


def test_clean_reassignment_untaints_at_top_level_only():
    top = FLASK + 'def f():\n    x = request.args["a"]\n    x = "safe"\n    os.system("echo " + x)\n'
    assert ids(top) == []
    branch = FLASK + 'def f(flag):\n    x = request.args["a"]\n    if flag:\n        x = "safe"\n    os.system("echo " + x)\n'
    assert every(branch) == ["CG-PY-CMDI"]


def test_ssrf_redirect_and_xss():
    code = FLASK + ('@app.route("/a")\ndef a():\n    u = request.args["u"]\n    return requests.get(u).text\n'
                    '@app.route("/b")\ndef b():\n    return redirect(request.args["n"])\n'
                    '@app.route("/c")\ndef c():\n    n = request.args["n"]\n    return f"<b>{n}</b>"\n')
    assert ids(code) == ["CG-TAINT-SSRF", "CG-TAINT-REDIRECT", "CG-TAINT-XSS"]


def test_escaped_html_is_clean():
    code = FLASK + 'import html\n@app.route("/c")\ndef c():\n    n = request.args["n"]\n    return f"<b>{html.escape(n)}</b>"\n'
    assert ids(code) == []


def test_no_duplicate_when_pattern_rule_already_fired():
    code = FLASK + 'def f(db):\n    db.execute(f"SELECT {request.args[\'a\']}")\n'
    rules = [f.rule_id for f in analyze_python("t.py", code)]
    assert rules == ["CG-PY-SQLI"]


def test_input_and_argv_are_sources():
    code = "import sys\nname = input()\npath = '/data/' + name\nopen(path)\nopen(sys.argv[1])\n"
    assert ids(code) == ["CG-TAINT-PATH", "CG-TAINT-PATH"]


def test_demo_sample_and_safe_sample():
    found = {f.rule_id for f in scan_path(SAMPLES / "taint_app.py").findings}
    assert {"CG-TAINT-SQLI", "CG-TAINT-SSRF", "CG-TAINT-REDIRECT", "CG-TAINT-XSS"} <= found
    assert not [f for f in scan_path(SAMPLES / "safe_app.py").findings if f.rule_id.startswith("CG-TAINT")]


def test_message_names_the_source():
    code = FLASK + 'def f(db):\n    uid = request.args["id"]\n    q = "SELECT " + uid\n    db.execute(q)\n'
    msg = next(f for f in analyze_python("t.py", code) if f.rule_id == "CG-TAINT-SQLI").message
    assert "request.args" in msg and "execute" in msg
