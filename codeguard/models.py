"""Core data models: severities, findings and scan results."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import IntEnum


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str) -> "Severity":
        try:
            return cls[value.strip().upper()]
        except KeyError as exc:
            valid = ", ".join(s.name.lower() for s in cls)
            raise ValueError(f"Unknown severity '{value}'. Use one of: {valid}") from exc

    def __str__(self) -> str:
        return self.name.lower()


# Points deducted from the 100-point security score per finding
SEVERITY_WEIGHTS = {
    Severity.CRITICAL: 15,
    Severity.HIGH: 8,
    Severity.MEDIUM: 3,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: Severity
    file: str
    line: int
    column: int
    snippet: str
    message: str
    fix: str
    cwe: str = ""
    owasp: str = ""

    def key(self) -> tuple:
        return (self.rule_id, self.file, self.line)

    def to_dict(self) -> dict:
        data = asdict(self)
        data["severity"] = str(self.severity)
        return data


@dataclass
class ScanResult:
    target: str
    files_scanned: int = 0
    lines_scanned: int = 0
    duration_ms: int = 0
    findings: list[Finding] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    baselined: int = 0   # known findings hidden by a baseline file

    def counts(self) -> dict[str, int]:
        result = {str(s): 0 for s in sorted(Severity, reverse=True)}
        for f in self.findings:
            result[str(f.severity)] += 1
        return result

    def score(self) -> int:
        penalty = sum(SEVERITY_WEIGHTS[f.severity] for f in self.findings)
        return max(0, 100 - penalty)

    def grade(self) -> str:
        s = self.score()
        if s >= 90:
            return "A"
        if s >= 75:
            return "B"
        if s >= 60:
            return "C"
        if s >= 40:
            return "D"
        return "F"

    def max_severity(self) -> Severity | None:
        return max((f.severity for f in self.findings), default=None)

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "files_scanned": self.files_scanned,
            "lines_scanned": self.lines_scanned,
            "duration_ms": self.duration_ms,
            "score": self.score(),
            "grade": self.grade(),
            "counts": self.counts(),
            "findings": [f.to_dict() for f in self.findings],
            "warnings": self.warnings,
            "baselined": self.baselined,
        }
