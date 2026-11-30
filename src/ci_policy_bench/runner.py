"""Shared helpers for stages that run every tool on a snapshot (E2, E3).

E1 (pipeline.stage_tools) keeps its own loop because it also computes fix
locations and provenance per CVE.
"""

from __future__ import annotations

import json
import os
import platform
import shutil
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


def cached_run(ad: ToolAdapter, fingerprint: dict, snap: Path, out: Path, ctx: dict, cache_dir: str | None):
    """Run `ad`, or reuse a successful earlier SARIF for the same tool and commit.

    The cache key is the tool's full fingerprint (engine version, image id,
    rules HEAD, suite, ...) plus the commit SHA, so any change to the tool
    misses the cache (DESIGN §10.4 run cache). Only `ok` runs are cached.
    The wall time of the original run is returned with the cached SARIF.
    """
    from .tools.base import RunResult
    sha = ctx.get("sha")
    if not cache_dir or not sha or ad.cfg.get("adapter") == "recorded":  # recorded SARIF is keyed by CVE/role
        return ad.run(snap, out, ctx)
    key = sha256_bytes(canonical_json(fingerprint).encode())[:16]
    base = Path(cache_dir) / ad.id / key
    hit, meta = base / f"{sha}.sarif", base / f"{sha}.json"
    roots = [str(snap.resolve()), str(snap)]
    if hit.exists() and meta.exists():
        m = json.loads(meta.read_text())
        text = hit.read_text(encoding="utf-8")
        # Host tools write absolute paths under the snapshot directory, which
        # is a fresh temporary directory each run: map the cached run's root
        # onto this one, or every alert path would differ (2026-11-30: all
        # head alerts became "new" in PR replay).
        for old, cur in zip(m.get("roots") or [], roots):
            if old != cur:
                text = text.replace(old, cur)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
        return RunResult("ok", int(m["wall_ms"]), str(out), "")
    rr = ad.run(snap, out, ctx)
    if rr.status == "ok" and rr.sarif_path:
        base.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(rr.sarif_path, hit)
        meta.write_text(json.dumps({"wall_ms": rr.wall_ms, "roots": roots}))
    return rr


class ToolSet:
    """Adapters of an experiment, with pins checked before anything runs."""

    def __init__(self, cfg: dict):
        self.cache_dir = cfg.get("tool_cache")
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
            rr = cached_run(ad, self.fingerprints[ad.id], snap, sarif_dir / f"{ad.id}.sarif", ctx, self.cache_dir)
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
             if k not in ("workdir", "results_dir", "repo_root", "parallel", "keep_snapshots", "tool_cache")
             and not k.startswith("_")}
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
