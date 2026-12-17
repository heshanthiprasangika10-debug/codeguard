"""Pattern-based (regex) security rules for PHP, JavaScript/TypeScript, Java and Python.

Python additionally gets precise AST-based checks (see ``python_ast.py``).
Each rule maps to a CWE and an OWASP Top 10 (2021) category.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from .models import Severity

A01 = "A01:2021 Broken Access Control"
A02 = "A02:2021 Cryptographic Failures"
A03 = "A03:2021 Injection"
A05 = "A05:2021 Security Misconfiguration"
A07 = "A07:2021 Identification and Authentication Failures"
A08 = "A08:2021 Software and Data Integrity Failures"
A10 = "A10:2021 Server-Side Request Forgery"

PHP_INPUT = r"\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)"
JS_INPUT = r"req(?:uest)?\.(?:query|params|body|cookies|headers)"


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: Severity
    languages: tuple[str, ...]
    pattern: re.Pattern
    message: str
    fix: str
    cwe: str
    owasp: str


def _r(pattern: str, flags: int = 0) -> re.Pattern:
    return re.compile(pattern, flags)


RULES: list[Rule] = [
    # ------------------------------------------------------------------ Injection: SQL
    Rule(
        "CG-SQLI-PHP", "SQL Injection", Severity.CRITICAL, ("php",),
        _r(r"(?:mysqli_query|mysql_query|pg_query|->query|->exec)\s*\(.*(?:" + PHP_INPUT
           + r"|[\"']\s*\.\s*\$|(?i:\"\s*(?:select|insert|update|delete|replace)\b[^\"]*\$\w+))"),
        "SQL query is built from variables or user input instead of using a prepared statement.",
        "Use prepared statements: $stmt = $conn->prepare('SELECT * FROM users WHERE id = ?'); $stmt->bind_param('i', $id);",
        "CWE-89", A03,
    ),
    Rule(
        "CG-SQLI-JS", "SQL Injection", Severity.CRITICAL, ("javascript",),
        _r(r"\.(?:query|execute|raw)\s*\(\s*(?:`[^`]*(?:select|insert|update|delete)[^`]*\$\{|[\"'][^\"']*(?:select|insert|update|delete)[^\"']*[\"']\s*\+)", re.I),
        "SQL query is built with string concatenation / template literals.",
        "Use parameterized queries: db.query('SELECT * FROM users WHERE id = ?', [id]).",
        "CWE-89", A03,
    ),
    Rule(
        "CG-SQLI-JAVA", "SQL Injection", Severity.CRITICAL, ("java",),
        _r(r"(?:executeQuery|executeUpdate|execute|addBatch|createQuery|createNativeQuery)\s*\(\s*\"[^\"]*\"\s*\+"),
        "SQL query is concatenated with variables.",
        "Use PreparedStatement with '?' placeholders and setString()/setInt().",
        "CWE-89", A03,
    ),
    Rule(
        "CG-NOSQLI-JS", "NoSQL Injection", Severity.CRITICAL, ("javascript",),
        _r(r"[\"']?\$where[\"']?\s*:\s*(?:`[^`]*\$\{|[\"'][^\"']*[\"']\s*\+|\w+\s*\+)"),
        "MongoDB $where with interpolated input executes attacker-controlled JavaScript.",
        "Avoid $where; use normal query operators: { userId: parseInt(id, 10) }.",
        "CWE-943", A03,
    ),
    # ------------------------------------------------------------------ Injection: XSS
    Rule(
        "CG-XSS-PHP", "Cross-Site Scripting (XSS)", Severity.HIGH, ("php",),
        _r(r"\b(?:echo|print|printf)\b[^;]*" + PHP_INPUT),
        "User input is written to the page without output encoding.",
        "Escape output: echo htmlspecialchars($value, ENT_QUOTES, 'UTF-8');",
        "CWE-79", A03,
    ),
    Rule(
        "CG-XSS-INNERHTML", "Cross-Site Scripting (XSS)", Severity.MEDIUM, ("javascript",),
        _r(r"\.(?:innerHTML|outerHTML)\s*\+?=(?!=)(?!\s*[\"'][^\"'`$]*[\"']\s*;?\s*$)"),
        "Dynamic value assigned to innerHTML/outerHTML can execute injected scripts.",
        "Use element.textContent, or sanitize with DOMPurify.sanitize(html) before assigning.",
        "CWE-79", A03,
    ),
    Rule(
        "CG-XSS-DOCWRITE", "Cross-Site Scripting (XSS)", Severity.MEDIUM, ("javascript",),
        _r(r"\bdocument\.write(?:ln)?\s*\("),
        "document.write() with dynamic data is a classic DOM XSS sink.",
        "Build DOM nodes with createElement() and textContent instead.",
        "CWE-79", A03,
    ),
    Rule(
        "CG-XSS-REACT", "Cross-Site Scripting (XSS)", Severity.MEDIUM, ("javascript",),
        _r(r"dangerouslySetInnerHTML\s*="),
        "dangerouslySetInnerHTML bypasses React's built-in XSS protection.",
        "Render text normally, or sanitize the HTML with DOMPurify first.",
        "CWE-79", A03,
    ),
    Rule(
        "CG-XSS-AUTOESCAPE", "Template Auto-Escaping Disabled", Severity.HIGH, ("javascript", "python"),
        _r(r"autoescape[\"']?\s*[:=]\s*(?:false|False)\b"),
        "Turning off template auto-escaping makes every rendered variable an XSS risk.",
        "Keep autoescape enabled and mark only trusted, sanitized HTML as safe.",
        "CWE-79", A03,
    ),
    # ------------------------------------------------------------------ Injection: OS command
    Rule(
        "CG-CMDI-PHP", "OS Command Injection", Severity.CRITICAL, ("php",),
        _r(r"(?<![\w>])(?:exec|system|shell_exec|passthru|popen|proc_open)\s*\([^)]*\$"),
        "Shell command is built with a variable - attackers may inject extra commands.",
        "Avoid shell calls; if required, wrap every argument with escapeshellarg() and validate against an allow-list.",
        "CWE-78", A03,
    ),
    Rule(
        "CG-CMDI-JS", "OS Command Injection", Severity.CRITICAL, ("javascript",),
        _r(r"\b(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{|[\"'][^\"']*[\"']\s*\+)"),
        "child_process.exec() with interpolated input runs through a shell.",
        "Use execFile()/spawn() with an argument array (no shell) and validate inputs.",
        "CWE-78", A03,
    ),
    Rule(
        "CG-CMDI-JAVA", "OS Command Injection", Severity.HIGH, ("java",),
        _r(r"Runtime\.getRuntime\(\)\.exec\s*\("),
        "Runtime.exec() can lead to command injection when arguments contain user input.",
        "Use ProcessBuilder with a fixed command and separate, validated arguments.",
        "CWE-78", A03,
    ),
    # ------------------------------------------------------------------ Injection: code
    Rule(
        "CG-EVAL-JS", "Code Injection (eval)", Severity.HIGH, ("javascript",),
        _r(r"(?<![\w.$])eval\s*\(|\bnew\s+Function\s*\("),
        "eval()/new Function() executes arbitrary strings as code.",
        "Remove eval. Use JSON.parse() for data, or a lookup table for dynamic behaviour.",
        "CWE-95", A03,
    ),
    Rule(
        "CG-EVAL-TIMER", "Code Injection (string timer)", Severity.MEDIUM, ("javascript",),
        _r(r"\bset(?:Timeout|Interval)\s*\(\s*[\"'`]"),
        "Passing a string to setTimeout/setInterval behaves like eval().",
        "Pass a function instead: setTimeout(() => doWork(), 1000).",
        "CWE-95", A03,
    ),
    Rule(
        "CG-EVAL-PHP", "Code Injection (eval)", Severity.CRITICAL, ("php",),
        _r(r"(?<![\w>$])(?:eval|assert|create_function)\s*\("),
        "eval()/assert()/create_function() executes strings as PHP code.",
        "Remove dynamic code execution; use explicit logic or a whitelist of callables.",
        "CWE-95", A03,
    ),
    # ------------------------------------------------------------------ File inclusion / path traversal
    Rule(
        "CG-LFI-PHP", "File Inclusion (LFI/RFI)", Severity.CRITICAL, ("php",),
        _r(r"\b(?:include|require)(?:_once)?\b\s*\(?[^;]*" + PHP_INPUT),
        "include/require with user input allows loading arbitrary (even remote) files.",
        "Map user choices to a fixed allow-list of file names; never pass raw input to include.",
        "CWE-98", A03,
    ),
    Rule(
        "CG-PATH-PHP", "Path Traversal", Severity.HIGH, ("php",),
        _r(r"\b(?:file_get_contents|fopen|readfile|file|unlink|copy|rename|move_uploaded_file)\s*\([^)]*" + PHP_INPUT),
        "File path comes from user input - '../' sequences can access any file.",
        "Use basename(), resolve with realpath() and verify the path stays inside an allowed directory.",
        "CWE-22", A01,
    ),
    Rule(
        "CG-PATH-JS", "Path Traversal", Severity.HIGH, ("javascript",),
        _r(r"\b(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync|sendFile|unlink|unlinkSync)\s*\([^)]*" + JS_INPUT),
        "File path is taken from the request - attackers can use '../' to read other files.",
        "Resolve with path.resolve(base, name) and ensure result.startsWith(base); prefer an allow-list.",
        "CWE-22", A01,
    ),
    # ------------------------------------------------------------------ Deserialization
    Rule(
        "CG-DESER-PHP", "Insecure Deserialization", Severity.HIGH, ("php",),
        _r(r"\bunserialize\s*\("),
        "unserialize() on untrusted data can trigger object injection / RCE.",
        "Use json_decode() for data exchange, or unserialize($data, ['allowed_classes' => false]).",
        "CWE-502", A08,
    ),
    Rule(
        "CG-DESER-JAVA", "Insecure Deserialization", Severity.HIGH, ("java",),
        _r(r"\bnew\s+ObjectInputStream\s*\("),
        "Java native deserialization of untrusted data can lead to remote code execution.",
        "Use JSON (Jackson/Gson) or apply an ObjectInputFilter allow-list.",
        "CWE-502", A08,
    ),
    # ------------------------------------------------------------------ Cryptography
    Rule(
        "CG-HASH-PHP", "Weak Password Hashing", Severity.HIGH, ("php",),
        _r(r"\b(?:md5|sha1)\s*\(\s*\$\w*(?:pass|pwd)", re.I),
        "MD5/SHA1 are fast hashes and unsuitable for storing passwords.",
        "Use password_hash($password, PASSWORD_DEFAULT) and password_verify().",
        "CWE-916", A02,
    ),
    Rule(
        "CG-HASH-JS", "Weak Hash Algorithm", Severity.MEDIUM, ("javascript",),
        _r(r"createHash\s*\(\s*[\"'](?:md5|sha1)[\"']", re.I),
        "MD5/SHA1 are cryptographically broken.",
        "Use SHA-256+ for integrity, and bcrypt/argon2 for passwords.",
        "CWE-328", A02,
    ),
    Rule(
        "CG-HASH-JAVA", "Weak Hash Algorithm", Severity.MEDIUM, ("java",),
        _r(r"MessageDigest\.getInstance\s*\(\s*\"(?:MD5|SHA-?1)\"", re.I),
        "MD5/SHA-1 are cryptographically broken.",
        "Use SHA-256 or stronger; use BCrypt/Argon2 for passwords.",
        "CWE-328", A02,
    ),
    Rule(
        "CG-CIPHER-JAVA", "Weak Cipher", Severity.HIGH, ("java",),
        _r(r"Cipher\.getInstance\s*\(\s*\"(?:DES|DESede|RC4|RC2|Blowfish|[^\"]*/ECB/)", re.I),
        "Weak cipher or ECB mode leaks patterns in encrypted data.",
        "Use AES/GCM/NoPadding with a random 12-byte IV.",
        "CWE-327", A02,
    ),
    Rule(
        "CG-RANDOM", "Insecure Randomness", Severity.MEDIUM, ("javascript", "python", "php"),
        _r(r"\b\$?\w*(?:token|secret|password|passwd|otp|salt|nonce|session_?id|api_?key)\w*\s*=.*(?:Math\.random\s*\(|\brandom\.(?:random|randint|choice|choices|randrange)\s*\(|\b(?:rand|mt_rand)\s*\()", re.I),
        "Security-sensitive value generated with a non-cryptographic random generator.",
        "Use crypto.randomBytes()/crypto.randomUUID() (Node), secrets.token_urlsafe() (Python), random_bytes() (PHP).",
        "CWE-338", A02,
    ),
    # ------------------------------------------------------------------ Misconfiguration
    Rule(
        "CG-TLS-JS", "TLS Verification Disabled", Severity.HIGH, ("javascript",),
        _r(r"rejectUnauthorized\s*:\s*false"),
        "Certificate validation is turned off, enabling man-in-the-middle attacks.",
        "Remove rejectUnauthorized:false; add the CA certificate via the 'ca' option if needed.",
        "CWE-295", A02,
    ),
    Rule(
        "CG-TLS-ENV", "TLS Verification Disabled", Severity.HIGH, ("javascript", "config", "python"),
        _r(r"NODE_TLS_REJECT_UNAUTHORIZED[\"']?\s*[:=]\s*[\"']?0"),
        "Setting NODE_TLS_REJECT_UNAUTHORIZED to 0 disables TLS checks for the whole process.",
        "Remove this setting and fix the certificate chain instead.",
        "CWE-295", A02,
    ),
    Rule(
        "CG-TLS-PHP", "TLS Verification Disabled", Severity.HIGH, ("php",),
        _r(r"CURLOPT_SSL_VERIFY(?:PEER|HOST)\s*,\s*(?:false|0)\b", re.I),
        "cURL certificate verification is disabled.",
        "Keep CURLOPT_SSL_VERIFYPEER=true and CURLOPT_SSL_VERIFYHOST=2.",
        "CWE-295", A02,
    ),
    Rule(
        "CG-CORS", "Permissive CORS Policy", Severity.MEDIUM, ("javascript", "python", "php", "java", "config"),
        _r(r"Access-Control-Allow-Origin[\"']?\s*[:,]\s*[\"']?\*|\bcors\s*\(\s*\{[^}]*origin\s*:\s*(?:[\"']\*[\"']|true)|\bCORS\s*\([^)]*origins\s*=\s*[\"']\*[\"']|allowedOrigins\s*\(\s*\"\*\"", re.I),
        "CORS allows any origin to read responses from this API.",
        "Restrict origins to your trusted front-end domains.",
        "CWE-942", A05,
    ),
    Rule(
        "CG-DEBUG-DJANGO", "Debug Mode Enabled", Severity.MEDIUM, ("python",),
        _r(r"^\s*DEBUG\s*=\s*True\b"),
        "DEBUG=True exposes stack traces, settings and SQL to attackers.",
        "Read it from the environment: DEBUG = os.getenv('DEBUG', 'False') == 'True'.",
        "CWE-489", A05,
    ),
    Rule(
        "CG-DEBUG-PHP", "Error Display Enabled", Severity.LOW, ("php",),
        _r(r"ini_set\s*\(\s*[\"']display_errors[\"']\s*,\s*[\"']?(?:1|on|true)", re.I),
        "Displaying errors in production leaks paths and internals.",
        "Set display_errors=0 in production and log errors instead.",
        "CWE-209", A05,
    ),
    # ------------------------------------------------------------------ Authentication
    Rule(
        "CG-COOKIE-HTTPONLY", "Cookie Without HttpOnly", Severity.MEDIUM, ("javascript", "python", "php"),
        _r(r"httpOnly[\"']?\s*[:=]\s*(?:false|False)\b|SESSION_COOKIE_HTTPONLY\s*=\s*False", re.I),
        "Session cookie readable from JavaScript - XSS can steal the session.",
        "Set httpOnly: true (and secure: true, sameSite: 'lax') on session cookies.",
        "CWE-1004", A05,
    ),
    Rule(
        "CG-JWT-NONE", "JWT 'none' Algorithm Allowed", Severity.HIGH, ("javascript", "python", "java"),
        _r(r"algorithms?[\"']?\s*[:=]\s*\[?[^\]\n]*[\"']none[\"']", re.I),
        "Accepting the 'none' algorithm lets attackers forge unsigned tokens.",
        "Explicitly allow only strong algorithms, e.g. algorithms: ['HS256'] or ['RS256'].",
        "CWE-347", A07,
    ),
]

RULES_BY_ID = {r.id: r for r in RULES}
