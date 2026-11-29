"""Adapter base class and run result."""

from __future__ import annotations

import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

from ..util import CpbError


@dataclass
class RunResult:
    status: str  # ok | fail | timeout
    wall_ms: int
    sarif_path: str | None
    message: str = ""

    def to_dict(self) -> dict:
        # wall_ms is a measurement and varies between runs; it is kept in the
        # run log but excluded from deterministic score outputs.
        return {"status": self.status, "wall_ms": self.wall_ms, "message": self.message}


class ToolAdapter:
    """Run one tool on one snapshot directory and write SARIF."""

    fmt = "generic"

    def __init__(self, cfg: dict, base: Path):
        self.cfg = cfg
        self.id = cfg["id"]
        self.base = base
        self.timeout_s = int(cfg.get("timeout_s", 1800))
        self.fmt = cfg.get("format", self.fmt)

    def path(self, key: str) -> Path | None:
        v = self.cfg.get(key)
        return None if v is None else (self.base / v)

    def version(self) -> dict:
        return {"adapter": self.cfg["adapter"]}

    def severity_overrides(self) -> dict[str, str]:
        return {}

    def languages(self) -> set[str] | None:
        langs = self.cfg.get("languages")
        return set(langs) if langs else None

    def run(self, snapshot: Path, out_sarif: Path, ctx: dict) -> RunResult:
        raise NotImplementedError


class ExternalTool(ToolAdapter):
    """Adapter that shells out to an installed binary."""

    binary = ""

    def bin(self) -> str | None:
        return shutil.which(self.cfg.get("binary", self.binary))

    def version(self) -> dict:
        b = self.bin()
        v = {"adapter": self.cfg["adapter"], "binary": self.cfg.get("binary", self.binary)}
        if b is None:
            v["version"] = None
            return v
        try:
            proc = subprocess.run([b, "--version"], capture_output=True, text=True, timeout=60)
            v["version"] = (proc.stdout or proc.stderr).strip().splitlines()[0] if (proc.stdout or proc.stderr) else None
        except (OSError, subprocess.TimeoutExpired):
            v["version"] = None
        pinned = self.cfg.get("version")
        if pinned and v["version"] and pinned not in v["version"]:
            raise CpbError(f"tool {self.id}: installed version {v['version']!r} does not match pinned {pinned!r}")
        return v

    def _exec(self, cmds: list[list[str]], out_sarif: Path, ok_codes=(0,)) -> RunResult:
        if self.bin() is None:
            return RunResult("fail", 0, None, f"{self.cfg.get('binary', self.binary)} not installed")
        t0 = time.monotonic()
        for cmd in cmds:
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=self.timeout_s)
            except subprocess.TimeoutExpired:
                return RunResult("timeout", int((time.monotonic() - t0) * 1000), None, "timeout")
            if proc.returncode not in ok_codes:
                tail = (proc.stderr or "")[-500:]
                return RunResult("fail", int((time.monotonic() - t0) * 1000), None, tail)
        ms = int((time.monotonic() - t0) * 1000)
        if not out_sarif.exists():
            return RunResult("fail", ms, None, "no SARIF written")
        return RunResult("ok", ms, str(out_sarif))
