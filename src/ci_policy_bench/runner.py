"""Shared helpers for stages that run every tool on a snapshot (E2, E3).

E1 (pipeline.stage_tools) keeps its own loop because it also computes fix
locations and provenance per CVE.
"""

from __future__ import annotations

import hashlib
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


_CODE_FP: str | None = None


def code_fingerprint() -> str:
    """sha256 over this package's source files (review MJ-03, MN-01).

    `__version__` stays 0.2.0 while code changes, so the run id and the run
    cache key also hash the code itself.
    """
    global _CODE_FP
    if _CODE_FP is None:
        root = Path(__file__).resolve().parent
        h = hashlib.sha256()
        for f in sorted(root.rglob("*.py")):
            h.update(f.relative_to(root).as_posix().encode() + b"\0" + f.read_bytes() + b"\0")
        _CODE_FP = h.hexdigest()
    return _CODE_FP


_TOOL_CODE_FP: str | None = None


def tool_code_fingerprint() -> str:
    """sha256 over the code that decides what a cached SARIF contains: the
    adapters (commands, flags, environment) and snapshot materialization.

    v0.2 keyed the run cache on the whole package (review MJ-03). A cached
    entry is the raw SARIF of one tool on one commit, so code that only reads
    SARIF (normalizing, matching, scoring, reports, `advise`) cannot change
    it; keying on that code too made every unrelated edit discard hours of
    tool runs (v0.3, DESIGN §10.4). Run ids still hash the whole package.
    """
    global _TOOL_CODE_FP
    if _TOOL_CODE_FP is None:
        root = Path(__file__).resolve().parent
        h = hashlib.sha256()
        for f in sorted([*(root / "tools").glob("*.py"), root / "snapshot.py"]):
            h.update(f.relative_to(root).as_posix().encode() + b"\0" + f.read_bytes() + b"\0")
        _TOOL_CODE_FP = h.hexdigest()
    return _TOOL_CODE_FP


def cache_key(fingerprint: dict) -> str:
    from .snapshot import SNAPSHOT_FORMAT
    return sha256_bytes(canonical_json({"tool": fingerprint, "tool_code": tool_code_fingerprint(),
                                        "snapshot_format": SNAPSHOT_FORMAT}).encode())[:16]


def cached_run(ad: ToolAdapter, fingerprint: dict, snap: Path, out: Path, ctx: dict, cache_dir: str | None):
    """Run `ad`, or reuse a successful earlier SARIF for the same tool and commit.

    The cache key is the tool's full fingerprint (engine version, image id,
    rules HEAD, suite, scan flags), the hash of the adapter and snapshot code
    and the snapshot format version, plus the commit SHA, so a change to the
    tool, to how cpb runs it or to how snapshots are made misses the cache
    (DESIGN §10.4; review MJ-03).
    Only `ok` runs are cached.
    The wall time of the original run is returned with the cached SARIF.
    """
    from .tools.base import RunResult
    sha = ctx.get("sha")
    if not cache_dir or not sha or ad.cfg.get("adapter") == "recorded":  # recorded SARIF is keyed by CVE/role
        return ad.run(snap, out, ctx)
    key = cache_key(fingerprint)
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
        return RunResult("ok", int(m["wall_ms"]), str(out), "", cached=True)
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
                runs.append({**ctx, "tool": ad.id, "status": "na", "message": "", "wall_ms": 0, "cached": False})
                continue
            k = repeats(ad)
            per_rep, wall, cached, status, message = [], 0, True, "ok", ""
            for i in range(k):
                name = f"{ad.id}.sarif" if k == 1 else f"{ad.id}.r{i}.sarif"
                fp = self.fingerprints[ad.id] if k == 1 else {**self.fingerprints[ad.id], "rep": i}
                rr = cached_run(ad, fp, snap, sarif_dir / name, {**ctx, "rep": i}, self.cache_dir)
                wall, cached = wall + rr.wall_ms, cached and rr.cached
                if rr.status != "ok":
                    status, message = rr.status, rr.message
                    break
                try:
                    per_rep.append(normalize_sarif(load_sarif(Path(rr.sarif_path)), ad.id, ad.fmt,
                                                   ad.sarif_root(snap), self.overrides[ad.id], self.known[ad.id]))
                except CpbError as exc:  # one unreadable SARIF fails that tool, not the run
                    status, message = "fail", str(exc)[:500]
                    break
            # wall_ms of a repeated tool is the mean over its runs (time of one CI run)
            runs.append({**ctx, "tool": ad.id, "status": status, "message": message, "wall_ms": wall // max(1, k),
                         "cached": cached, **({"repeat": k, "unstable": _unstable(per_rep)} if k > 1 else {})})
            if status != "ok":
                continue
            alerts += majority(per_rep)
        return alerts, runs


def repeats(ad) -> int:
    """Runs per snapshot for a tool (`repeat:` in the tool config, default 1).

    Semgrep CE 1.187.0 was not deterministic even with per-rule timeouts off
    (DESIGN §9.5: 13 of ~6,100 E1 alerts differed between two runs), so v0.3
    runs the Semgrep-engine tools 3 times and reports the majority (DESIGN §10.4).
    """
    k = int(ad.cfg.get("repeat", 1))
    if k < 1 or k % 2 == 0:
        raise CpbError(f"tool {ad.id}: repeat must be an odd number >= 1 (majority rule), got {k}")
    return k


def majority(per_rep: list[list]) -> list:
    """Alerts present in more than half of the runs (all of them when k = 1)."""
    if len(per_rep) == 1:
        return per_rep[0]
    seen: dict = {}
    for al in per_rep:
        for a in set(al):
            seen[a] = seen.get(a, 0) + 1
    return sorted((a for a, n in seen.items() if 2 * n > len(per_rep)), key=lambda a: a.key())


def _unstable(per_rep: list[list]) -> int:
    """Alerts not found in every run."""
    if len(per_rep) < 2:
        return 0
    sets = [set(x) for x in per_rep]
    return len(set().union(*sets) - set.intersection(*sets))


def parallel_map(fn, items: list, workers: int, label: str | None = None) -> list:
    """Ordered map; workers <= 1 runs inline (deterministic order either way).

    With `label`, one progress line per finished item goes to stderr (long
    runs: E1 at full scale takes hours).
    """
    import threading
    done = [0]
    lock = threading.Lock()
    t0 = time.monotonic()

    def wrapped(x):
        t = time.monotonic()
        r = fn(x)
        if label:
            with lock:
                done[0] += 1
                print(f"[{label}] {done[0]}/{len(items)} {_item_name(x)} {time.monotonic() - t:.0f}s "
                      f"(elapsed {time.monotonic() - t0:.0f}s)", file=sys.stderr, flush=True)
        return r

    if workers <= 1:
        return [wrapped(x) for x in items]
    with ThreadPoolExecutor(max_workers=workers) as ex:
        return list(ex.map(wrapped, items))


def _item_name(x) -> str:
    if isinstance(x, dict):
        return str(x.get("pr") or x.get("cve_id") or "")
    return str(getattr(x, "cve_id", "") or "")


def content_run_id(cfg: dict, extra: object, fingerprints: dict) -> str:
    clean = {k: v for k, v in cfg.items()
             if k not in ("workdir", "results_dir", "repo_root", "parallel", "keep_snapshots", "tool_cache", "keep_codeql_db")
             and not k.startswith("_")}
    h = sha256_bytes((canonical_json(clean) + canonical_json(extra) + canonical_json(fingerprints)
                      + __version__ + code_fingerprint()).encode())
    return f"{cfg['name']}-{h[:12]}"


def manifest(cfg: dict, run_id: str, fingerprints: dict, started: str, extra: dict) -> dict:
    try:
        repo_commit = git(ROOT, "rev-parse", "HEAD").strip()
        dirty = repo_dirty(ROOT)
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
        "code_sha256": code_fingerprint(),
        "started_utc": started,
        "finished_utc": now_utc(),
        **extra,
        "note": "timestamps and timing vary between runs; the score files must not",
    }


def now_utc() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def repo_dirty(path: Path) -> bool:
    """Tracked files modified. Untracked files (run logs, local data) do not
    count: new or changed source files are covered by code_sha256 anyway."""
    return bool(git(path, "status", "--porcelain", "--untracked-files=no").strip())


def provenance_line(run_dir: Path) -> str:
    """One report line saying which code produced the run (review MN-01)."""
    from .util import read_json
    m = Path(run_dir) / "manifest.json"
    if not m.exists():
        return "- Code: unknown (no manifest)"
    man = read_json(m)
    commit = (man.get("repo_commit") or "unknown")[:12]
    code = (man.get("code_sha256") or "unknown")[:12]
    warn = " — **uncommitted changes: not a publishable run**" if man.get("repo_dirty") else ""
    return f"- Code: commit `{commit}`, cpb source sha256 `{code}`{warn}"
