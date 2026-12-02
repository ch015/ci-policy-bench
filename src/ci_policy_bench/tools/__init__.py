"""Tool adapters (DESIGN §9.2). Every adapter writes SARIF 2.1.0."""

from __future__ import annotations

from pathlib import Path

from ..util import CpbError
from .base import RunResult, ToolAdapter
from .external import BanditAdapter, CodeQLAdapter, GosecAdapter, SemgrepAdapter
from .grep_baseline import GrepBaselineAdapter
from .recorded import RecordedAdapter

ADAPTERS = {
    "grep": GrepBaselineAdapter,
    "recorded": RecordedAdapter,
    "semgrep": SemgrepAdapter,
    "codeql": CodeQLAdapter,
    "bandit": BanditAdapter,
    "gosec": GosecAdapter,
}


def make_adapter(cfg: dict, base: Path) -> ToolAdapter:
    kind = cfg.get("adapter")
    if kind not in ADAPTERS:
        raise CpbError(f"tool {cfg.get('id')!r}: unknown adapter {kind!r}; expected {sorted(ADAPTERS)}")
    return ADAPTERS[kind](cfg, base)


__all__ = ["ADAPTERS", "RunResult", "ToolAdapter", "make_adapter"]
