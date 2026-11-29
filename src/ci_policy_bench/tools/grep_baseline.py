"""B2 simple sink grep baseline (DESIGN §8.3). Pure Python, no external tool."""

from __future__ import annotations

import json
import re
import time
from pathlib import Path

import yaml

from ..functions import language_of
from ..model import Alert
from ..sarif import to_sarif
from ..util import CpbError
from .base import RunResult, ToolAdapter

_COMMENT = {"python": ("#",), "javascript": ("//",), "typescript": ("//",), "java": ("//",), "go": ("//",)}


class GrepBaselineAdapter(ToolAdapter):
    fmt = "grep"

    def __init__(self, cfg: dict, base: Path):
        super().__init__(cfg, base)
        self.patterns: list[dict] = []
        files = cfg.get("patterns") or []
        if isinstance(files, str):
            files = [files]
        if not files:
            raise CpbError(f"tool {self.id}: grep adapter needs 'patterns'")
        for f in files:
            data = yaml.safe_load((base / f).read_text(encoding="utf-8"))
            langs = data.get("languages") or [data["language"]]
            for p in data["patterns"]:
                self.patterns.append({
                    "id": p["id"], "languages": set(langs), "re": re.compile(p["regex"]),
                    "cwes": [int(c) for c in p.get("cwes", [])], "severity": p.get("severity"),
                })
        self._files = [str(base / f) for f in files]

    def version(self) -> dict:
        return {"adapter": "grep", "patterns": sorted(self._files),
                "n_patterns": len(self.patterns)}

    def scan(self, root: Path) -> list[Alert]:
        alerts = []
        for path in sorted(p for p in root.rglob("*") if p.is_file()):
            rel = path.relative_to(root).as_posix()
            lang = language_of(rel)
            pats = [p for p in self.patterns if lang in p["languages"]]
            if not pats:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            prefixes = _COMMENT.get(lang, ())
            for n, line in enumerate(text.splitlines(), 1):
                if line.lstrip().startswith(prefixes):
                    continue
                for p in pats:
                    if p["re"].search(line):
                        alerts.append(Alert(self.id, p["id"], rel, n, n, tuple(p["cwes"]), p["severity"], None))
        return alerts

    def run(self, snapshot: Path, out_sarif: Path, ctx: dict) -> RunResult:
        t0 = time.monotonic()
        alerts = self.scan(snapshot)
        meta = {p["id"]: {"cwes": p["cwes"], "severity": p["severity"]} for p in self.patterns}
        out_sarif.parent.mkdir(parents=True, exist_ok=True)
        out_sarif.write_text(json.dumps(to_sarif(alerts, "cpb-grep-baseline", meta), indent=1),
                             encoding="utf-8")
        return RunResult("ok", int((time.monotonic() - t0) * 1000), str(out_sarif))
