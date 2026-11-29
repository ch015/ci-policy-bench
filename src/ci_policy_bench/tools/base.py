"""Adapter base class and run result."""

from __future__ import annotations

import re
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

from ..util import CpbError

_VERSION = re.compile(r"(?<![\d.])(\d+(?:\.\d+)+)(?![\d])")


def version_matches(pinned: str, reported: str | None) -> bool:
    """Exact comparison of a pinned version with a tool's --version output.

    The first dotted number in the output must equal the pin (review M-04:
    a substring test accepted 2.27.60 for 2.27.6 and 1.187.01 for 1.187.0).
    """
    if not reported:
        return False
    m = _VERSION.search(reported.replace("v", " "))
    return bool(m) and m.group(1) == pinned.lstrip("v")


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
        """Versions and content fingerprints that identify this tool's behaviour.

        Goes into the run id and the manifest (review M-05). Must be cheap and
        deterministic; raises CpbError when a pin does not match.
        """
        return {"adapter": self.cfg["adapter"]}

    def severity_overrides(self) -> dict[str, str]:
        return {}

    def rule_ids(self) -> set[str] | None:
        return None

    def languages(self) -> set[str] | None:
        langs = self.cfg.get("languages")
        return set(langs) if langs else None

    def supports(self, target) -> bool:
        """True if the tool handles any language the fix touches (review m-08)."""
        langs = self.languages()
        if langs is None:
            return True
        touched = set(getattr(target, "languages", None) or [target.language])
        return bool(langs & touched)

    def run(self, snapshot: Path, out_sarif: Path, ctx: dict) -> RunResult:
        raise NotImplementedError


def clear_output(out_sarif: Path) -> None:
    """Remove outputs of an earlier run before running again (review M-03)."""
    if out_sarif.exists():
        out_sarif.unlink()
    db = out_sarif.parent / (out_sarif.stem + ".codeql-db")
    if db.exists():
        shutil.rmtree(db)
    out_sarif.parent.mkdir(parents=True, exist_ok=True)


class ExternalTool(ToolAdapter):
    """Adapter that shells out to an installed binary."""

    binary = ""

    def bin(self) -> str | None:
        return shutil.which(self.cfg.get("binary", self.binary))

    def reported_version(self) -> str | None:
        b = self.bin()
        if b is None:
            return None
        try:
            proc = subprocess.run([b, "--version"], capture_output=True, text=True, timeout=60)
        except (OSError, subprocess.TimeoutExpired):
            return None
        text = (proc.stdout or proc.stderr or "").strip()
        return text.split("\n")[0] if text else None

    def version(self) -> dict:
        v = {"adapter": self.cfg["adapter"], "binary": self.cfg.get("binary", self.binary),
             "version": self.reported_version()}
        pinned = self.cfg.get("version")
        if pinned:
            if self.bin() is None:
                raise CpbError(f"tool {self.id}: {v['binary']} not installed (pinned version {pinned})")
            if not version_matches(str(pinned), v["version"]):
                raise CpbError(f"tool {self.id}: installed version {v['version']!r} "
                               f"does not match pinned version {pinned!r}")
        v["pinned"] = pinned
        return v

    def _exec(self, cmds: list[list[str]], out_sarif: Path, ok_codes=(0,), cwd: Path | None = None) -> RunResult:
        clear_output(out_sarif)
        if self.bin() is None:
            return RunResult("fail", 0, None, f"{self.cfg.get('binary', self.binary)} not installed")
        t0 = time.monotonic()
        for cmd in cmds:
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=self.timeout_s, cwd=cwd)
            except subprocess.TimeoutExpired:
                return RunResult("timeout", int((time.monotonic() - t0) * 1000), None, "timeout")
            if proc.returncode not in ok_codes:
                tail = (proc.stderr or "")[-500:]
                return RunResult("fail", int((time.monotonic() - t0) * 1000), None, tail)
        ms = int((time.monotonic() - t0) * 1000)
        if not out_sarif.exists():
            return RunResult("fail", ms, None, "no SARIF written")
        return RunResult("ok", ms, str(out_sarif))
