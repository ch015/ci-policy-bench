"""Core records shared across the pipeline."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}
CONFIDENCE_ORDER = {"low": 1, "medium": 2, "high": 3}


@dataclass(frozen=True)
class Alert:
    """A normalized static-analysis alert. Never carries code snippets (DESIGN §4.5-5)."""

    tool: str
    rule: str
    path: str
    start: int
    end: int
    cwes: tuple[int, ...] = ()
    severity: str | None = None  # low|medium|high|critical, None = no security severity
    confidence: str | None = None  # low|medium|high, None = unknown

    def key(self) -> tuple:
        return (self.tool, self.rule, self.path, self.start, self.end)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["cwes"] = list(self.cwes)
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "Alert":
        return cls(tool=d["tool"], rule=d["rule"], path=d["path"], start=int(d["start"]),
                   end=int(d["end"]), cwes=tuple(int(c) for c in d.get("cwes", ())),
                   severity=d.get("severity"), confidence=d.get("confidence"))


@dataclass
class Target:
    """One CVE fix-commit ground-truth item after selection (G1)."""

    cve_id: str
    project: str
    repo: str  # local repository path
    fix: str  # V+ commit SHA
    parent: str  # V- commit SHA
    cwes: list[int]
    published: str  # YYYY-MM-DD
    language: str  # primary language (most changed source files)
    split: str = "test"
    extra: dict = field(default_factory=dict)
    languages: list[str] = field(default_factory=list)  # every target language the fix touches

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Target":
        return cls(**{k: d[k] for k in ("cve_id", "project", "repo", "fix", "parent", "cwes",
                                        "published", "language")},
                   split=d.get("split", "test"), extra=d.get("extra", {}),
                   languages=list(d.get("languages") or [d["language"]]))
