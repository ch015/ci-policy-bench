"""Shared helpers for stages that run every tool on a snapshot (E2, E3).

E1 (pipeline.stage_tools) keeps its own loop because it also computes fix
locations and provenance per CVE.
"""

from __future__ import annotations

import os
import platform
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import __version__
from .config import config_hash
from .model import Alert
from .sarif import load_sarif, normalize_sarif
from .tools import make_adapter
from .tools.base import ToolAdapter
from .util import CpbError, canonical_json, git, sha256_bytes, sha256_file

ROOT = Path(".")
TOOLS_LOCK = Path("specs/tools.lock.yaml")


class ToolSet:
    """Adapters of an experiment, with pins checked before anything runs."""

    def __init__(self, cfg: dict):
        self.adapters: list[ToolAdapter] = [make_adapter(t, ROOT) for t in cfg["tools"]]
        self.fingerprints = {a.id: a.version() for a in self.adapters}  # raises on pin mismatch
        self.overrides = {a.id: a.severity_overrides() for a in self.adapters}
        self.known = {a.id: a.rule_ids() for a in self.adapters}
        self.fmt = {a.id: a.fmt for a in self.adapters}

    def run_all(self, snap: Path, sarif_dir: Path, ctx: dict, languages: set[str] | None = None):
        """Run every applicable tool on `snap`. Returns (alerts, runs)."""
        alerts: list[Alert] = []
        runs: list[dict] = []
        for ad in self.adapters:
            langs = ad.languages()
            if languages is not None and langs is not None and not (langs & languages):
                runs.append({**ctx, "tool": ad.id, "status": "na", "message": "", "wall_ms": 0})
                continue
            rr = ad.run(snap, sarif_dir / f"{ad.id}.sarif", ctx)
            runs.append({**ctx, "tool": ad.id, "status": rr.status, "message": rr.message, "wall_ms": rr.wall_ms})
            if rr.status != "ok":
                continue
            alerts += normalize_sarif(load_sarif(Path(rr.sarif_path)), ad.id, ad.fmt, ad.sarif_root(snap),
                                      self.overrides[ad.id], self.known[ad.id])
        return alerts, runs


def parallel_map(fn, items: list, workers: int) -> list:
    """Ordered map; workers <= 1 runs inline (deterministic order either way)."""
    if workers <= 1:
        return [fn(x) for x in items]
    with ThreadPoolExecutor(max_workers=workers) as ex:
        return list(ex.map(fn, items))


def content_run_id(cfg: dict, extra: object, fingerprints: dict) -> str:
    clean = {k: v for k, v in cfg.items()
             if k not in ("workdir", "results_dir", "repo_root", "parallel") and not k.startswith("_")}
    h = sha256_bytes((canonical_json(clean) + canonical_json(extra) + canonical_json(fingerprints)
                      + __version__).encode())
    return f"{cfg['name']}-{h[:12]}"


def manifest(cfg: dict, run_id: str, fingerprints: dict, started: str, extra: dict) -> dict:
    try:
        repo_commit = git(ROOT, "rev-parse", "HEAD").strip()
        dirty = bool(git(ROOT, "status", "--porcelain").strip())
    except CpbError:
        repo_commit, dirty = None, None
    lock = Path("uv.lock")
    return {
        "cpb_version": __version__,
        "run_id": run_id,
        "kind": cfg.get("kind", "recall"),
        "experiment": cfg.get("_path"),
        "config_sha256": config_hash(cfg),
        "uv_lock_sha256": sha256_file(lock) if lock.exists() else None,
        "tools_lock_sha256": sha256_file(TOOLS_LOCK) if TOOLS_LOCK.exists() else None,
        "tools": fingerprints,
        "seed": cfg["seed"],
        "command": " ".join(sys.argv),
        "python": platform.python_version(),
        "platform": platform.platform(),
        "cpu_count": os.cpu_count(),
        "repo_commit": repo_commit,
        "repo_dirty": dirty,
        "started_utc": started,
        "finished_utc": now_utc(),
        **extra,
        "note": "timestamps and timing vary between runs; the score files must not",
    }


def now_utc() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
