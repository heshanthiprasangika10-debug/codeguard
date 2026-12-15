"""Hardcoded secret detection (API keys, tokens, passwords, private keys)."""
from __future__ import annotations

import math
import re
from collections import Counter

from .models import Finding, Severity

OWASP = "A07:2021 Identification and Authentication Failures"
FIX_GENERIC = ("Move the secret to an environment variable or secret manager (e.g. os.getenv('API_KEY'), "
               "process.env.API_KEY, getenv() in PHP), add .env to .gitignore, and ROTATE the exposed value.")

# (rule_id, title, severity, pattern)
PROVIDER_PATTERNS = [
    ("CG-SECRET-AWS", "AWS Access Key", Severity.CRITICAL, re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("CG-SECRET-GITHUB", "GitHub Token", Severity.CRITICAL,
     re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b|\bgithub_pat_[A-Za-z0-9_]{60,}")),
    ("CG-SECRET-GOOGLE", "Google API Key", Severity.HIGH, re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("CG-SECRET-SLACK", "Slack Token", Severity.HIGH, re.compile(r"\bxox[abprs]-[0-9A-Za-z\-]{10,}")),
    ("CG-SECRET-STRIPE", "Stripe Live Key", Severity.CRITICAL, re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{20,}")),
    ("CG-SECRET-OPENAI", "OpenAI / Anthropic API Key", Severity.CRITICAL,
     re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_\-]{32,}")),
    ("CG-SECRET-PRIVKEY", "Private Key", Severity.CRITICAL,
     re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----")),
    ("CG-SECRET-DBURL", "Database URL with Credentials", Severity.HIGH,
     re.compile(r"\b(?:mysql|postgres(?:ql)?|mongodb(?:\+srv)?|redis|amqp|mssql)://[^\s:/'\"@]+:[^\s@'\"/]+@")),
    ("CG-SECRET-JWT", "Hardcoded JWT", Severity.MEDIUM,
     re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}")),
]

ASSIGNMENT = re.compile(
    r"""(?ix)
    (?P<name>[\w.\-$]*(?:password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?token|auth[_-]?token
                      |private[_-]?key|client[_-]?secret|db[_-]?pass)[\w.\-]*)
    ["']?\s*(?:=|:|=>)\s*
    ["'](?P<value>[^"'\s]{4,})["']
    """
)
PHP_DEFINE = re.compile(
    r"""(?i)define\s*\(\s*["'](?P<name>\w*(?:PASS|SECRET|API_?KEY|TOKEN)\w*)["']\s*,\s*["'](?P<value>[^"']{4,})["']"""
)

PLACEHOLDER_WORDS = ("change", "example", "placeholder", "dummy", "your", "xxx", "***", "<", "${", "{{", "%(",
                     "process.env", "getenv", "environ", "redacted", "todo", "sample", "fake", "insert", "replace")
PLACEHOLDER_EXACT = {"password", "secret", "none", "null", "true", "false", "string", "required", "optional"}


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    return -sum((c / len(value)) * math.log2(c / len(value)) for c in counts.values())


PASSWORD_HASH_PREFIXES = ("$2a$", "$2b$", "$2y$", "$argon2", "$pbkdf2", "$scrypt", "pbkdf2_sha256$")


def _is_placeholder(value: str) -> bool:
    low = value.lower()
    if low.startswith(PASSWORD_HASH_PREFIXES):  # already-hashed password, not a usable secret
        return True
    if value.startswith("$") or value.startswith("#{"):  # PHP / Ruby variable interpolation
        return True
    if low in PLACEHOLDER_EXACT or any(w in low for w in PLACEHOLDER_WORDS):
        return True
    return len(set(value)) <= 2  # e.g. "aaaaaa", "000000"


def _mask(value: str) -> str:
    return value[:3] + "*" * max(4, len(value) - 6) + value[-3:] if len(value) > 8 else "*" * len(value)


def find_secrets(rel_path: str, lines: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    for no, line in enumerate(lines, start=1):
        if len(line) > 2000:
            continue
        hit_on_line = False
        for rule_id, title, sev, pattern in PROVIDER_PATTERNS:
            m = pattern.search(line)
            if m:
                hit_on_line = True
                findings.append(Finding(
                    rule_id, f"Hardcoded Secret: {title}", sev, rel_path, no, m.start() + 1,
                    line.replace(m.group(0), _mask(m.group(0))).strip()[:200],
                    f"A {title} is committed in source code. Anyone with repo access can use it.",
                    FIX_GENERIC, "CWE-798", OWASP))
        if hit_on_line:
            continue
        for pattern in (ASSIGNMENT, PHP_DEFINE):
            m = pattern.search(line)
            if not m:
                continue
            value = m.group("value")
            if _is_placeholder(value):
                continue
            sev = Severity.CRITICAL if shannon_entropy(value) >= 4.0 and len(value) >= 20 else Severity.HIGH
            findings.append(Finding(
                "CG-SECRET-GENERIC", "Hardcoded Credential", sev, rel_path, no, m.start() + 1,
                line.replace(value, _mask(value)).strip()[:200],
                f"'{m.group('name')}' is assigned a hardcoded value.",
                FIX_GENERIC, "CWE-798", OWASP))
            break
    return findings
