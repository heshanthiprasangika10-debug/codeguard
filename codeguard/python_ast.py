"""AST-based analysis for Python files.

Parsing the code (instead of only using regex) lets CodeGuard understand
imports, aliases, keyword arguments and string-building expressions, which
gives far fewer false positives.
"""
from __future__ import annotations

import ast

from .models import Finding, Severity
from .rules import A01, A02, A03, A05, A07, A08

SHELL_FUNCS = {"os.system", "os.popen", "commands.getoutput", "subprocess.getoutput", "subprocess.getstatusoutput"}
SUBPROCESS_FUNCS = {"subprocess.call", "subprocess.run", "subprocess.Popen", "subprocess.check_output", "subprocess.check_call"}
DESER_FUNCS = {"pickle.loads", "pickle.load", "cPickle.loads", "cPickle.load", "marshal.loads", "marshal.load",
               "dill.loads", "dill.load", "shelve.open", "jsonpickle.decode"}
HTTP_PREFIXES = ("requests.", "httpx.")
SQL_METHODS = {"execute", "executemany", "executescript", "raw", "extra"}
XML_FUNCS = {"xml.etree.ElementTree.parse", "xml.etree.ElementTree.fromstring", "xml.dom.minidom.parse",
             "xml.dom.minidom.parseString", "xml.sax.parse", "lxml.etree.parse", "lxml.etree.fromstring"}
WEAK_HASHES = {"hashlib.md5", "hashlib.sha1"}


def _dotted(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return f"{base}.{node.attr}" if base else None
    return None


def _kw(call: ast.Call, name: str) -> ast.expr | None:
    for kw in call.keywords:
        if kw.arg == name:
            return kw.value
    return None


def _is_true(node: ast.expr | None) -> bool:
    return isinstance(node, ast.Constant) and node.value is True


def _is_false(node: ast.expr | None) -> bool:
    return isinstance(node, ast.Constant) and node.value is False


def _is_dynamic_string(node: ast.expr) -> bool:
    """True when the expression builds a string from variables (f-string, +, %, .format)."""
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return not (isinstance(node.left, ast.Constant) and isinstance(node.right, ast.Constant))
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return True
    return False


def _uses_request(node: ast.AST) -> bool:
    for child in ast.walk(node):
        if isinstance(child, ast.Name) and child.id == "request":
            return True
    return False


class PythonAnalyzer(ast.NodeVisitor):
    def __init__(self, rel_path: str, lines: list[str]):
        self.path = rel_path
        self.lines = lines
        self.aliases: dict[str, str] = {}
        self.findings: list[Finding] = []

    # ---------------------------------------------------------------- helpers
    def _collect_imports(self, tree: ast.AST) -> None:
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    self.aliases[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
            elif isinstance(node, ast.ImportFrom) and node.module:
                for a in node.names:
                    self.aliases[a.asname or a.name] = f"{node.module}.{a.name}"

    def _resolve(self, func: ast.expr) -> str | None:
        name = _dotted(func)
        if not name:
            return None
        head, _, rest = name.partition(".")
        if head in self.aliases:
            full = self.aliases[head]
            return f"{full}.{rest}" if rest else full
        return name

    def _add(self, node: ast.AST, rule_id: str, title: str, sev: Severity, msg: str, fix: str, cwe: str, owasp: str):
        line = getattr(node, "lineno", 1)
        snippet = self.lines[line - 1].strip() if 0 < line <= len(self.lines) else ""
        self.findings.append(Finding(rule_id, title, sev, self.path, line, getattr(node, "col_offset", 0) + 1,
                                     snippet[:200], msg, fix, cwe, owasp))

    # ---------------------------------------------------------------- visitor
    def run(self, tree: ast.AST) -> list[Finding]:
        self._collect_imports(tree)
        self.visit(tree)
        return self.findings

    def visit_Call(self, node: ast.Call) -> None:  # noqa: C901 - one place for all call checks
        name = self._resolve(node.func) or ""
        attr = node.func.attr if isinstance(node.func, ast.Attribute) else ""
        args = node.args

        # Code injection
        if name in {"eval", "exec"} and args and not isinstance(args[0], ast.Constant):
            self._add(node, "CG-PY-EVAL", "Code Injection (eval/exec)", Severity.HIGH,
                      f"{name}() executes a dynamic string as Python code.",
                      "Use ast.literal_eval() for literals, or explicit logic / a dispatch dict.", "CWE-95", A03)

        # OS command injection
        if name in SHELL_FUNCS and args and not isinstance(args[0], ast.Constant):
            self._add(node, "CG-PY-CMDI", "OS Command Injection", Severity.CRITICAL,
                      f"{name}() runs a dynamically built command through the shell.",
                      "Use subprocess.run([...], shell=False) with an argument list and validate input.", "CWE-78", A03)
        if name in SUBPROCESS_FUNCS and _is_true(_kw(node, "shell")):
            dynamic = bool(args) and not isinstance(args[0], ast.Constant)
            self._add(node, "CG-PY-SHELL", "Subprocess with shell=True",
                      Severity.CRITICAL if dynamic else Severity.MEDIUM,
                      "shell=True passes the command to /bin/sh, enabling command injection.",
                      "Pass a list of arguments and drop shell=True: subprocess.run(['ls', path]).", "CWE-78", A03)

        # SQL injection
        if attr in SQL_METHODS and args and _is_dynamic_string(args[0]):
            self._add(node, "CG-PY-SQLI", "SQL Injection", Severity.CRITICAL,
                      "SQL query is built with an f-string / concatenation / format().",
                      "Use parameters: cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,)).", "CWE-89", A03)

        # Template injection
        if name.endswith("render_template_string") and args and not isinstance(args[0], ast.Constant):
            self._add(node, "CG-PY-SSTI", "Server-Side Template Injection", Severity.HIGH,
                      "render_template_string() with dynamic content can execute template code.",
                      "Use render_template() with a fixed template file and pass data as variables.", "CWE-1336", A03)

        # Insecure deserialization
        if name in DESER_FUNCS:
            self._add(node, "CG-PY-DESER", "Insecure Deserialization", Severity.HIGH,
                      f"{name}() can execute arbitrary code when loading untrusted data.",
                      "Use json for untrusted input; only unpickle data you created and signed.", "CWE-502", A08)
        if name == "yaml.unsafe_load" or (name == "yaml.load" and not self._safe_yaml(node)):
            self._add(node, "CG-PY-YAML", "Unsafe YAML Load", Severity.HIGH,
                      "yaml.load() without SafeLoader can construct arbitrary Python objects.",
                      "Use yaml.safe_load(data).", "CWE-502", A08)

        # TLS verification
        if name.startswith(HTTP_PREFIXES) and _is_false(_kw(node, "verify")):
            self._add(node, "CG-PY-TLS", "TLS Verification Disabled", Severity.HIGH,
                      "verify=False disables HTTPS certificate checks (MITM risk).",
                      "Remove verify=False; pass verify='/path/ca.pem' for custom CAs.", "CWE-295", A02)
        if name == "ssl._create_unverified_context":
            self._add(node, "CG-PY-TLS", "TLS Verification Disabled", Severity.HIGH,
                      "Unverified SSL context disables certificate validation.",
                      "Use ssl.create_default_context().", "CWE-295", A02)

        # Debug mode (Flask / FastAPI-uvicorn style)
        if attr == "run" and _is_true(_kw(node, "debug")):
            self._add(node, "CG-PY-DEBUG", "Debug Mode Enabled", Severity.HIGH,
                      "Running with debug=True exposes an interactive debugger (remote code execution).",
                      "Use debug=os.getenv('FLASK_DEBUG') == '1' and never enable it in production.", "CWE-489", A05)

        # Weak hashing
        weak = name in WEAK_HASHES or (name == "hashlib.new" and args and isinstance(args[0], ast.Constant)
                                       and str(args[0].value).lower() in {"md5", "sha1"})
        if weak and not _is_false(_kw(node, "usedforsecurity")):
            self._add(node, "CG-PY-WEAKHASH", "Weak Hash Algorithm", Severity.MEDIUM,
                      "MD5/SHA1 are broken for security purposes.",
                      "Use hashlib.sha256(); for passwords use bcrypt or argon2.", "CWE-328", A02)

        # JWT without signature verification
        if name.endswith("jwt.decode") or name == "jwt.decode":
            opts = _kw(node, "options")
            no_verify = _is_false(_kw(node, "verify"))
            if isinstance(opts, ast.Dict):
                for k, v in zip(opts.keys, opts.values):
                    if isinstance(k, ast.Constant) and k.value == "verify_signature" and _is_false(v):
                        no_verify = True
            if no_verify:
                self._add(node, "CG-PY-JWT", "JWT Signature Not Verified", Severity.HIGH,
                          "Token is decoded without verifying its signature - anyone can forge it.",
                          "Always verify: jwt.decode(token, key, algorithms=['HS256']).", "CWE-347", A07)

        # Path traversal
        if name == "open" and args and _uses_request(args[0]):
            self._add(node, "CG-PY-PATH", "Path Traversal", Severity.HIGH,
                      "File path built from request data allows '../' traversal.",
                      "Use werkzeug.utils.secure_filename() and check the resolved path stays in a base dir.", "CWE-22", A01)

        # Misc
        if name == "tempfile.mktemp":
            self._add(node, "CG-PY-TEMPFILE", "Insecure Temporary File", Severity.MEDIUM,
                      "mktemp() has a race condition between name creation and use.",
                      "Use tempfile.mkstemp() or NamedTemporaryFile().", "CWE-377", A01)
        if name in XML_FUNCS:
            self._add(node, "CG-PY-XXE", "XML External Entities (XXE)", Severity.LOW,
                      "Standard XML parsers can be abused with malicious entities.",
                      "Use the defusedxml package for untrusted XML.", "CWE-611", A05)

        self.generic_visit(node)

    def _safe_yaml(self, node: ast.Call) -> bool:
        loader = _kw(node, "Loader") or (node.args[1] if len(node.args) > 1 else None)
        name = (self._resolve(loader) or "") if loader is not None else ""
        return name.endswith(("SafeLoader", "CSafeLoader", "BaseLoader"))


def analyze_python(rel_path: str, source: str) -> list[Finding]:
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return []
    return PythonAnalyzer(rel_path, source.splitlines()).run(tree)
