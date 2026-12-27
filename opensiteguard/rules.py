"""Extension boundary for trusted in-process detectors."""
from dataclasses import dataclass
import re
from typing import Iterable, Protocol, Tuple

from .credentials import detect
from .models import Confidence, Evidence, Finding, Severity

SOURCE_MAP = re.compile(r'sourceMappingURL\s*=')


@dataclass(frozen=True)
class Rule:
    id: str
    category: str
    severity: Severity
    confidence: Confidence
    recommendation: str
    version: int = 1

    def __post_init__(self) -> None:
        if (not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,95}", self.id)
                or self.severity not in ("high", "medium", "low", "info", "unknown")
                or self.confidence not in ("Confirmed", "High", "Medium", "Low")
                or type(self.version) is not int or self.version < 1
                or not self.category.strip() or not self.recommendation.strip()):
            raise ValueError("Invalid rule metadata")

    def finding(self, evidence: Evidence) -> Finding:
        return Finding(self.id, self.category, self.severity, self.confidence,
                       evidence, self.recommendation, self.version)


class Detector(Protocol):
    def __call__(self, line: str) -> Iterable[Rule]: ...


def exposure(rule: str) -> Rule:
    if rule in ("source-map-reference", "sensitive-file-or-source-map"):
        return Rule(rule, "Exposure", "medium", "High",
                    "Review public files and remove sensitive artifacts if unnecessary.")
    return Rule(rule, "Credentials", "high",
                "Medium" if rule == "possible-credential" else "High",
                "Verify the finding privately. Revoke and rotate exposed credentials "
                "and remove them from public files.")


def credentials(line: str) -> Iterable[Rule]:
    for identifier in detect(line):
        yield exposure(identifier)


def source_maps(line: str) -> Iterable[Rule]:
    if SOURCE_MAP.search(line):
        yield exposure("source-map-reference")


DEFAULT_DETECTORS: Tuple[Detector, ...] = (credentials, source_maps)


def line_rules(line: str) -> list:
    return [rule.id for detector in DEFAULT_DETECTORS for rule in detector(line)]
