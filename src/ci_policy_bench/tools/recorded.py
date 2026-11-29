"""Replay recorded SARIF instead of running a tool.

Used for the offline sample and for re-scoring runs made elsewhere. Files are
looked up as <sarif_dir>/<cve_id>/<role>.sarif with role "pre" (V-) or
"post" (V+). A missing file is reported as a tool failure, not as "no alerts"
(DESIGN §8.1).
"""

from __future__ import annotations

import shutil
from pathlib import Path

from ..util import CpbError, sha256_file
from .base import RunResult, ToolAdapter, clear_output


class RecordedAdapter(ToolAdapter):
    def __init__(self, cfg: dict, base: Path):
        super().__init__(cfg, base)
        if not cfg.get("sarif_dir"):
            raise CpbError(f"tool {self.id}: recorded adapter needs 'sarif_dir'")

    def version(self) -> dict:
        d = self.path("sarif_dir")
        files = sorted(p for p in d.rglob("*.sarif")) if d and d.exists() else []
        return {"adapter": "recorded",
                "files": {p.relative_to(d).as_posix(): sha256_file(p) for p in files}}

    def run(self, snapshot: Path, out_sarif: Path, ctx: dict) -> RunResult:
        clear_output(out_sarif)
        src = self.path("sarif_dir") / ctx["cve_id"] / f"{ctx['role']}.sarif"
        if not src.exists():
            return RunResult("fail", 0, None, f"recorded SARIF missing: {ctx['cve_id']}/{ctx['role']}")
        out_sarif.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, out_sarif)
        return RunResult("ok", 0, str(out_sarif))
