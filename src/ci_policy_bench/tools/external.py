"""Adapters for installed external tools (Semgrep CE, CodeQL CLI, Bandit).

These tools are NOT bundled. CodeQL must be downloaded by the user after
accepting the GitHub CodeQL Terms (DESIGN §4.5-3, §10.3). The test suite only
checks command construction; it never executes these binaries.
"""

from __future__ import annotations

from pathlib import Path

import yaml

from ..util import CpbError
from .base import ExternalTool, RunResult


class SemgrepAdapter(ExternalTool):
    """Semgrep CE (or Opengrep with binary: opengrep) with a local rules directory."""

    binary = "semgrep"
    fmt = "semgrep"

    def __init__(self, cfg: dict, base: Path):
        super().__init__(cfg, base)
        if not cfg.get("rules"):
            raise CpbError(f"tool {self.id}: semgrep adapter needs 'rules' (local directory at a pinned SHA)")

    def command(self, snapshot: Path, out_sarif: Path) -> list[list[str]]:
        # --metrics off is documented; the rules come from a local directory so
        # no registry download happens (DESIGN §8.2, §10.3).
        return [[self.bin() or self.binary, "scan", "--config", str(self.path("rules")),
                 "--sarif", "--output", str(out_sarif), "--metrics", "off", str(snapshot)]]

    def severity_overrides(self) -> dict[str, str]:
        """rule id -> severity from rule YAML (SARIF merges CRITICAL and HIGH)."""
        out: dict[str, str] = {}
        root = self.path("rules")
        if root is None or not root.exists():
            return out
        for f in sorted(list(root.rglob("*.yaml")) + list(root.rglob("*.yml"))):
            try:
                data = yaml.safe_load(f.read_text(encoding="utf-8"))
            except (yaml.YAMLError, UnicodeDecodeError):
                continue
            if not isinstance(data, dict):
                continue
            for r in data.get("rules") or []:
                if isinstance(r, dict) and r.get("id") and r.get("severity"):
                    out[str(r["id"])] = str(r["severity"]).lower()
        return out

    def run(self, snapshot: Path, out_sarif: Path, ctx: dict) -> RunResult:
        out_sarif.parent.mkdir(parents=True, exist_ok=True)
        # semgrep exits 0 with or without findings unless --error is given
        return self._exec(self.command(snapshot, out_sarif), out_sarif, ok_codes=(0,))


class CodeQLAdapter(ExternalTool):
    """CodeQL CLI: create a database (build-mode none) and analyze one suite."""

    binary = "codeql"
    fmt = "codeql"

    def __init__(self, cfg: dict, base: Path):
        super().__init__(cfg, base)
        for key in ("language", "suite"):
            if not cfg.get(key):
                raise CpbError(f"tool {self.id}: codeql adapter needs '{key}'")

    def command(self, snapshot: Path, out_sarif: Path) -> list[list[str]]:
        b = self.bin() or self.binary
        db = out_sarif.parent / (out_sarif.stem + ".codeql-db")
        return [
            [b, "database", "create", str(db), f"--language={self.cfg['language']}",
             f"--source-root={snapshot}", f"--build-mode={self.cfg.get('build_mode', 'none')}",
             "--overwrite"],
            [b, "database", "analyze", str(db), self.cfg["suite"], "--format=sarif-latest",
             f"--output={out_sarif}"],
        ]

    def run(self, snapshot: Path, out_sarif: Path, ctx: dict) -> RunResult:
        out_sarif.parent.mkdir(parents=True, exist_ok=True)
        return self._exec(self.command(snapshot, out_sarif), out_sarif)


class BanditAdapter(ExternalTool):
    """Bandit (needs the SARIF formatter extra: bandit[sarif])."""

    binary = "bandit"
    fmt = "bandit"

    def command(self, snapshot: Path, out_sarif: Path) -> list[list[str]]:
        return [[self.bin() or self.binary, "-r", str(snapshot), "-f", "sarif", "-o", str(out_sarif)]]

    def run(self, snapshot: Path, out_sarif: Path, ctx: dict) -> RunResult:
        out_sarif.parent.mkdir(parents=True, exist_ok=True)
        # bandit exits 1 when it reports issues
        return self._exec(self.command(snapshot, out_sarif), out_sarif, ok_codes=(0, 1))
