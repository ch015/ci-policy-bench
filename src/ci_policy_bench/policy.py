"""Policies and post-filters (DESIGN §8.2, §9.2).

A policy is a set of tools plus thresholds. Alert sets for a policy are
computed by filtering the widest run of each tool; no tool is re-run.
v0.1 supports scope=full only (diff scope is v0.3/v0.4).
"""

from __future__ import annotations

from dataclasses import dataclass

from .model import CONFIDENCE_ORDER, SEVERITY_ORDER, Alert
from .util import CpbError


@dataclass(frozen=True)
class Policy:
    id: str
    tools: tuple[str, ...]
    severity_min: str = "all"  # all|low|medium|high|critical
    confidence_min: str = "all"  # all|low|medium|high
    rules: tuple[str, ...] | None = None  # optional rule-ID allowlist
    scope: str = "full"

    @classmethod
    def from_dict(cls, d: dict, known_tools: set[str]) -> "Policy":
        pid = d.get("id")
        if not pid:
            raise CpbError("policy without id")
        tools = tuple(d.get("tools") or ())
        if not tools:
            raise CpbError(f"policy {pid}: tools must not be empty")
        for t in tools:
            if t not in known_tools:
                raise CpbError(f"policy {pid}: unknown tool {t!r}")
        sev = str(d.get("severity_min", "all")).lower()
        if sev != "all" and sev not in SEVERITY_ORDER:
            raise CpbError(f"policy {pid}: bad severity_min {sev!r}")
        conf = str(d.get("confidence_min", "all")).lower()
        if conf != "all" and conf not in CONFIDENCE_ORDER:
            raise CpbError(f"policy {pid}: bad confidence_min {conf!r}")
        scope = d.get("scope", "full")
        if scope != "full":
            raise CpbError(f"policy {pid}: scope {scope!r} is not implemented in v0.1 (full only)")
        rules = tuple(d["rules"]) if d.get("rules") else None
        return cls(pid, tools, sev, conf, rules, scope)

    def admits(self, a: Alert) -> bool:
        if a.tool not in self.tools:
            return False
        if self.rules is not None and a.rule not in self.rules:
            return False
        if self.severity_min != "all":
            if a.severity is None or SEVERITY_ORDER[a.severity] < SEVERITY_ORDER[self.severity_min]:
                return False
        if self.confidence_min != "all":
            if a.confidence is None or CONFIDENCE_ORDER[a.confidence] < CONFIDENCE_ORDER[self.confidence_min]:
                return False
        return True

    def filter(self, alerts: list[Alert]) -> list[Alert]:
        return [a for a in alerts if self.admits(a)]


def union(policies: list[Policy], pid: str | None = None) -> "UnionPolicy":
    return UnionPolicy(pid or "+".join(p.id for p in policies), tuple(policies))


@dataclass(frozen=True)
class UnionPolicy:
    id: str
    parts: tuple[Policy, ...]

    @property
    def tools(self) -> tuple[str, ...]:
        return tuple(sorted({t for p in self.parts for t in p.tools}))

    def admits(self, a: Alert) -> bool:
        return any(p.admits(a) for p in self.parts)

    def filter(self, alerts: list[Alert]) -> list[Alert]:
        return [a for a in alerts if self.admits(a)]
