"""Taint tracking for Python: follow untrusted input to dangerous functions.

The pattern rules in ``python_ast.py`` only see a dangerous call when the
bad expression is written *inside* it (``cursor.execute(f"... {x}")``).
Real code usually goes through variables::

    uid = request.args["id"]
    query = "SELECT * FROM users WHERE id = " + uid
    cursor.execute(query)            # <- found here

How it works (intra-procedural, in source order):

* **Sources** mark a value as tainted: ``request.args/form/json/...``,
  ``input()``, ``sys.argv`` and the parameters of web routes
  (Flask ``@app.route``, FastAPI ``@app.get`` ...).
* **Propagation**: assignments, string building, calls and containers pass
  the taint on.
* **Sanitizers** (``int()``, ``shlex.quote()``, ``html.escape()``,
  ``secure_filename()`` ...) clean it.
* **Sinks** (eval, shell commands, SQL execute, open, HTTP requests,
  redirects, HTML responses) produce a ``CG-TAINT-*`` finding when a tainted
  value reaches them.

Known limits (kept simple on purpose): no flow *between* functions, no
per-vulnerability sanitizer matching, and an ``if`` branch that cleans a
variable does not clean it for the code after the branch.
"""
from __future__ import annotations

import ast

from .astutil import collect_aliases, dotted, is_true, kw, resolve_name
from .models import Finding, Severity
from .rules import A01, A03, A10

REQUEST_ATTRS = {
    "args", "form", "values", "json", "get_json", "cookies", "headers", "data", "files", "stream",
    "get_data", "GET", "POST", "COOKIES", "META", "FILES", "body", "query_params", "path_params",
    "query_string", "url", "full_path", "path", "view_args",
}
SOURCE_CALLS = {"input", "raw_input"}
SOURCE_NAMES = {"sys.argv", "sys.stdin"}

# Values that are safe after these calls (type coercion or escaping)
SANITIZERS = {
    "int", "float", "bool", "len", "abs", "round", "ord", "hash", "id",
    "uuid.UUID", "ipaddress.ip_address", "ipaddress.ip_network",
    "shlex.quote", "pipes.quote", "html.escape", "markupsafe.escape", "flask.escape", "escape",
    "bleach.clean", "werkzeug.utils.secure_filename", "secure_filename",
    "os.path.basename", "urllib.parse.quote", "urllib.parse.quote_plus", "quote", "quote_plus",
}

ROUTE_METHODS = {"route", "get", "post", "put", "delete", "patch", "api_route", "websocket"}
SAFE_ANNOTATIONS = {"int", "float", "bool", "UUID", "date", "datetime", "Decimal", "Request", "Response"}
SKIP_PARAMS = {"self", "cls", "request", "response", "db", "session", "background_tasks"}

SHELL_FUNCS = {"os.system", "os.popen", "commands.getoutput", "subprocess.getoutput", "subprocess.getstatusoutput"}
SUBPROCESS_FUNCS = {"subprocess.call", "subprocess.run", "subprocess.Popen", "subprocess.check_output",
                    "subprocess.check_call"}
SQL_METHODS = {"execute", "executemany", "executescript", "raw", "extra"}
FILE_FUNCS = {"open", "send_file", "flask.send_file", "os.remove", "os.unlink", "shutil.rmtree", "os.rmdir"}
HTTP_METHODS = {"get", "post", "put", "delete", "head", "patch", "options", "request"}
REDIRECTS = {"redirect", "RedirectResponse", "HttpResponseRedirect"}
HTML_WRAPPERS = {"Markup", "mark_safe", "HTMLResponse", "make_response"}


def _is_html_wrapper(name: str) -> bool:
    return name.rsplit(".", 1)[-1] in HTML_WRAPPERS


class TaintAnalyzer:
    def __init__(self, rel_path: str, lines: list[str], aliases: dict[str, str]):
        self.path = rel_path
        self.lines = lines
        self.aliases = aliases
        self.findings: list[Finding] = []

    # ---------------------------------------------------------------- reporting
    def _add(self, node: ast.AST, rule_id: str, title: str, sev: Severity, origin: str, sink: str,
             fix: str, cwe: str, owasp: str) -> None:
        line = getattr(node, "lineno", 1)
        snippet = self.lines[line - 1].strip() if 0 < line <= len(self.lines) else ""
        msg = f"Untrusted data from {origin} reaches {sink} without sanitisation."
        self.findings.append(Finding(rule_id, title, sev, self.path, line, getattr(node, "col_offset", 0) + 1,
                                     snippet[:200], msg, fix, cwe, owasp))

    # ---------------------------------------------------------------- taint of expressions
    def _name(self, node: ast.expr) -> str:
        return resolve_name(self.aliases, node) or ""

    def _norm_request(self, name: str) -> str:
        """``flask.request.args`` -> ``request.args``."""
        return name.replace("flask.request", "request", 1) if name.startswith("flask.request") else name

    def _taint(self, node: ast.AST | None, env: dict[str, str]) -> str | None:  # noqa: C901
        """Return a description of where the value comes from, or None when it is clean."""
        if node is None or isinstance(node, ast.Constant):
            return None
        if isinstance(node, ast.Name):
            return env.get(node.id)
        if isinstance(node, ast.Attribute):
            full = self._norm_request(self._name(node))
            parts = full.split(".")
            if parts[0] == "request" and len(parts) > 1 and parts[1] in REQUEST_ATTRS:
                return f"{'.'.join(parts[:2])} (line {node.lineno})"
            if full in SOURCE_NAMES:
                return f"{full} (line {node.lineno})"
            return self._taint(node.value, env)
        if isinstance(node, ast.Subscript):
            full = self._name(node.value)
            if full in SOURCE_NAMES:
                return f"{full} (line {node.lineno})"
            return self._taint(node.value, env) or self._taint(node.slice, env)
        if isinstance(node, ast.Call):
            name = self._name(node.func)
            if name in SOURCE_CALLS:
                return f"{name}() (line {node.lineno})"
            if name in SANITIZERS or name.rsplit(".", 1)[-1] in SANITIZERS:
                return None
            found = self._taint(node.func, env) if isinstance(node.func, ast.Attribute) else None
            if found:
                return found
            for arg in [*node.args, *(k.value for k in node.keywords)]:
                found = self._taint(arg, env)
                if found:
                    return found
            return None
        if isinstance(node, (ast.Compare, ast.Lambda)):
            return None
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                found = self._taint(child, env)
                if found:
                    return found
        return None

    # ---------------------------------------------------------------- sinks
    def _check_call(self, node: ast.Call, env: dict[str, str]) -> None:  # noqa: C901
        name = self._name(node.func)
        attr = node.func.attr if isinstance(node.func, ast.Attribute) else ""
        first = node.args[0] if node.args else None
        origin = self._taint(first, env) if first is not None else None

        if name in {"eval", "exec"} and origin:
            self._add(node, "CG-TAINT-CODE", "Code Injection (tainted data)", Severity.CRITICAL, origin,
                      f"{name}()", "Never evaluate user input; use ast.literal_eval() or an explicit dispatch table.",
                      "CWE-95", A03)
        elif origin and (name in SHELL_FUNCS or (name in SUBPROCESS_FUNCS and is_true(kw(node, "shell")))):
            self._add(node, "CG-TAINT-CMDI", "OS Command Injection (tainted data)", Severity.CRITICAL, origin,
                      f"{name}()", "Pass an argument list with shell=False and validate or shlex.quote() the input.",
                      "CWE-78", A03)
        elif origin and attr in SQL_METHODS:
            self._add(node, "CG-TAINT-SQLI", "SQL Injection (tainted data)", Severity.CRITICAL, origin,
                      f"{name or attr}()", "Use parameterised queries: execute('... WHERE id = %s', (value,)).",
                      "CWE-89", A03)
        elif origin and name in FILE_FUNCS:
            self._add(node, "CG-TAINT-PATH", "Path Traversal (tainted data)", Severity.HIGH, origin,
                      f"{name}()", "Use secure_filename() and verify the resolved path stays inside a base directory.",
                      "CWE-22", A01)
        elif origin and name.endswith("render_template_string"):
            self._add(node, "CG-TAINT-SSTI", "Server-Side Template Injection (tainted data)", Severity.HIGH, origin,
                      f"{name}()", "Use render_template() with a fixed template and pass data as variables.",
                      "CWE-1336", A03)
        elif origin and name.rsplit(".", 1)[-1] in REDIRECTS:
            self._add(node, "CG-TAINT-REDIRECT", "Open Redirect", Severity.MEDIUM, origin, f"{name}()",
                      "Only redirect to relative paths or to hosts on an allow-list.", "CWE-601", A01)
        elif origin and _is_html_wrapper(name):
            self._add(node, "CG-TAINT-XSS", "Cross-Site Scripting (tainted data)", Severity.HIGH, origin,
                      f"{name}()", "Escape the value (html.escape / template auto-escaping) before marking it safe.",
                      "CWE-79", A03)
        elif name.startswith(("requests.", "httpx.")) or name.startswith("urllib.request."):
            url = first
            if attr == "request" and len(node.args) > 1:
                url = node.args[1]
            url_origin = self._taint(url, env) if url is not None else None
            if url_origin and (attr in HTTP_METHODS or name.endswith("urlopen")):
                self._add(node, "CG-TAINT-SSRF", "Server-Side Request Forgery", Severity.HIGH, url_origin,
                          f"{name}()", "Validate the URL against an allow-list of hosts and block internal addresses.",
                          "CWE-918", A10)

    def _check_return(self, node: ast.Return, env: dict[str, str]) -> None:
        """Flag HTML built from user input and returned straight from a route."""
        value = node.value
        if value is None or not isinstance(value, (ast.JoinedStr, ast.BinOp, ast.Call)):
            return
        has_html = any(isinstance(c, ast.Constant) and isinstance(c.value, str) and "<" in c.value
                       for c in ast.walk(value))
        origin = self._taint(value, env) if has_html else None
        if origin:
            self._add(node, "CG-TAINT-XSS", "Cross-Site Scripting (tainted data)", Severity.HIGH, origin,
                      "an HTML response", "Escape the value with html.escape() or render a template with auto-escaping.",
                      "CWE-79", A03)

    def _scan(self, nodes: list[ast.AST | None], env: dict[str, str]) -> None:
        """Check every call in the given expressions (walrus targets become tainted)."""
        for top in nodes:
            if top is None:
                continue
            for node in ast.walk(top):
                if isinstance(node, ast.NamedExpr):
                    self._assign(node.target, self._taint(node.value, env), env, True)
                elif isinstance(node, ast.Call):
                    self._check_call(node, env)

    # ---------------------------------------------------------------- statements
    def _assign(self, target: ast.AST, origin: str | None, env: dict[str, str], top_level: bool) -> None:
        if isinstance(target, ast.Name):
            if origin:
                env[target.id] = origin
            elif top_level:  # a clean value inside an if/loop must not hide earlier taint
                env.pop(target.id, None)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self._assign(elt, origin, env, top_level)
        elif isinstance(target, ast.Starred):
            self._assign(target.value, origin, env, top_level)
        elif isinstance(target, (ast.Subscript, ast.Attribute)) and origin:
            base = target.value
            while isinstance(base, (ast.Subscript, ast.Attribute)):
                base = base.value
            if isinstance(base, ast.Name):  # data["k"] = tainted -> the container is tainted
                env[base.id] = origin

    def _route_params(self, fn: ast.FunctionDef | ast.AsyncFunctionDef) -> tuple[bool, dict[str, str]]:
        is_route = False
        for dec in fn.decorator_list:
            func = dec.func if isinstance(dec, ast.Call) else dec
            if isinstance(func, ast.Attribute) and func.attr in ROUTE_METHODS:
                is_route = True
        if not is_route:
            return False, {}
        args = fn.args
        positional = [*args.posonlyargs, *args.args]
        defaults = [None] * (len(positional) - len(args.defaults)) + list(args.defaults)
        params = list(zip(positional, defaults)) + list(zip(args.kwonlyargs, args.kw_defaults))
        tainted: dict[str, str] = {}
        for arg, default in params:
            ann = dotted(arg.annotation) if arg.annotation is not None else None
            if arg.arg in SKIP_PARAMS or (ann and ann.rsplit(".", 1)[-1] in SAFE_ANNOTATIONS):
                continue
            if isinstance(default, ast.Call) and (dotted(default.func) or "").rsplit(".", 1)[-1] in {"Depends", "Security"}:
                continue
            tainted[arg.arg] = f"route parameter '{arg.arg}' (line {fn.lineno})"
        return True, tainted

    def run_body(self, body: list[ast.stmt], env: dict[str, str], depth: int = 0, in_route: bool = False) -> None:
        top = depth == 0
        for stmt in body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                is_route, params = self._route_params(stmt)
                self._scan(stmt.decorator_list, env)
                self.run_body(stmt.body, {**env, **params}, 0, in_route=is_route or in_route)
            elif isinstance(stmt, ast.ClassDef):
                self.run_body(stmt.body, dict(env), 0, in_route)
            elif isinstance(stmt, ast.Assign):
                self._scan([stmt.value], env)
                origin = self._taint(stmt.value, env)
                for target in stmt.targets:
                    self._assign(target, origin, env, top)
            elif isinstance(stmt, ast.AnnAssign):
                self._scan([stmt.value], env)
                if stmt.value is not None:
                    self._assign(stmt.target, self._taint(stmt.value, env), env, top)
            elif isinstance(stmt, ast.AugAssign):
                self._scan([stmt.value], env)
                origin = self._taint(stmt.value, env)
                if origin:
                    self._assign(stmt.target, origin, env, top)
            elif isinstance(stmt, (ast.For, ast.AsyncFor)):
                self._scan([stmt.iter], env)
                self._assign(stmt.target, self._taint(stmt.iter, env), env, False)
                self.run_body(stmt.body, env, depth + 1, in_route)
                self.run_body(stmt.orelse, env, depth + 1, in_route)
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                for item in stmt.items:
                    self._scan([item.context_expr], env)
                    if item.optional_vars is not None:
                        self._assign(item.optional_vars, self._taint(item.context_expr, env), env, top)
                self.run_body(stmt.body, env, depth, in_route)
            elif isinstance(stmt, (ast.If, ast.While)):
                self._scan([stmt.test], env)
                self.run_body(stmt.body, env, depth + 1, in_route)
                self.run_body(stmt.orelse, env, depth + 1, in_route)
            elif isinstance(stmt, ast.Try):
                self.run_body(stmt.body, env, depth + 1, in_route)
                for handler in stmt.handlers:
                    self.run_body(handler.body, env, depth + 1, in_route)
                self.run_body(stmt.orelse, env, depth + 1, in_route)
                self.run_body(stmt.finalbody, env, depth + 1, in_route)
            elif isinstance(stmt, ast.Return):
                self._scan([stmt.value], env)
                if in_route:
                    self._check_return(stmt, env)
            else:  # Expr, Delete, Assert, Raise ... : just look for dangerous calls
                self._scan([c for c in ast.iter_child_nodes(stmt) if isinstance(c, ast.expr)], env)


def analyze_taint(rel_path: str, lines: list[str], tree: ast.AST) -> list[Finding]:
    analyzer = TaintAnalyzer(rel_path, lines, collect_aliases(tree))
    if isinstance(tree, ast.Module):
        analyzer.run_body(tree.body, {})
    return analyzer.findings
