"""Versioned observations. Evidence contains locations, never matched text."""
from dataclasses import asdict, dataclass
from typing import Literal, Optional, Tuple

from .config import VERSION
from .errors import Code, MESSAGES

Outcome = Literal["PASS", "FAIL", "INCOMPLETE", "NOT APPLICABLE"]
Confidence = Literal["Confirmed", "High", "Medium", "Low"]
Severity = Literal["high", "medium", "low", "info", "unknown"]
SCHEMA = "opensiteguard.report/1"


@dataclass(frozen=True)
class Evidence:
    kind: Literal["file", "resource", "headers", "package"]
    location: str
    line: Optional[int] = None


@dataclass(frozen=True)
class Finding:
    rule: str
    category: str
    severity: Severity
    confidence: Confidence
    evidence: Evidence
    recommendation: str
    rule_version: int = 1

    def legacy(self) -> dict:
        item = {"file" if self.evidence.kind == "file" else "url": self.evidence.location}
        if self.evidence.line is not None:
            item["line"] = self.evidence.line
        item["rule"] = self.rule
        return item


@dataclass(frozen=True)
class Check:
    name: str
    outcome: Outcome
    inspected: int
    errors: Tuple[Code, ...] = ()


@dataclass(frozen=True)
class Report:
    checks: Tuple[Check, ...]
    findings: Tuple[Finding, ...]

    @property
    def outcome(self) -> Outcome:
        if any(c.errors or c.outcome == "INCOMPLETE" for c in self.checks):
            return "INCOMPLETE"
        if self.findings or any(c.outcome == "FAIL" for c in self.checks):
            return "FAIL"
        if any(c.outcome == "PASS" for c in self.checks):
            return "PASS"
        return "NOT APPLICABLE"

    @property
    def exit_code(self) -> int:
        return {"PASS": 0, "FAIL": 1, "INCOMPLETE": 2, "NOT APPLICABLE": 0}[self.outcome]

    def to_dict(self) -> dict:
        return {
            "schema": SCHEMA, "version": VERSION, "outcome": self.outcome,
            "exit_code": self.exit_code,
            "checks": [{"name": c.name, "outcome": c.outcome, "inspected": c.inspected,
                        "errors": [{"code": e.value, "message": MESSAGES[e]} for e in c.errors]}
                       for c in self.checks],
            "findings": [asdict(f) for f in self.findings],
        }
