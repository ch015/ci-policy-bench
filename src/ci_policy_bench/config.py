"""Experiment configuration (experiments/*.yaml). Paths are relative to the
current working directory, which should be the repository root."""

from __future__ import annotations

from pathlib import Path

import yaml

from .util import CpbError, canonical_json, sha256_bytes

# Required keys per experiment kind: recall (E1, default), benchmark (E2),
# replay (E3, DESIGN §8.1).
REQUIRED = {
    "recall": ("name", "seed", "dataset", "repos_meta", "repo_root", "workdir", "tools", "policies"),
    "benchmark": ("name", "seed", "benchmark", "workdir", "tools", "policies"),
    "replay": ("name", "seed", "replay", "repos_meta", "repo_root", "workdir", "tools", "policies"),
}


def _merge_includes(cfg: dict, path: Path, depth: int = 0) -> dict:
    """`include: [file, ...]` supplies defaults (e.g. shared tool definitions).

    Keys in the including file win. Includes are resolved relative to the
    current directory like every other path, and merged before hashing, so
    the run id covers their content.
    """
    inc = cfg.pop("include", None) or []
    if isinstance(inc, str):
        inc = [inc]
    if depth > 3:
        raise CpbError(f"{path}: includes nested too deeply")
    merged: dict = {}
    for f in inc:
        fp = Path(f)
        if not fp.exists():
            raise CpbError(f"{path}: included file not found: {fp}")
        sub = _merge_includes(yaml.safe_load(fp.read_text(encoding="utf-8")) or {}, fp, depth + 1)
        merged.update(sub)
    merged.update(cfg)
    return merged


def load_experiment(path: Path) -> dict:
    path = Path(path)
    if not path.exists():
        raise CpbError(f"experiment file not found: {path}")
    cfg = _merge_includes(yaml.safe_load(path.read_text(encoding="utf-8")) or {}, path)
    kind = cfg.get("kind", "recall")
    if kind not in REQUIRED:
        raise CpbError(f"{path}: unknown experiment kind {kind!r}; expected {sorted(REQUIRED)}")
    missing = [k for k in REQUIRED[kind] if k not in cfg]
    if missing:
        raise CpbError(f"{path}: missing keys {missing}")
    ids = [t.get("id") for t in cfg["tools"]]
    if len(ids) != len(set(ids)) or None in ids:
        raise CpbError(f"{path}: tool ids must be present and unique")
    cfg.setdefault("results_dir", "results")
    cfg.setdefault("report_split", "test")
    cfg["_path"] = str(path)
    return cfg


def config_hash(cfg: dict) -> str:
    clean = {k: v for k, v in cfg.items() if not k.startswith("_")}
    return sha256_bytes(canonical_json(clean).encode())


def require_file(p: str | Path, hint: str = "") -> Path:
    path = Path(p)
    if not path.exists():
        raise CpbError(f"required file not found: {path}" + (f" ({hint})" if hint else ""))
    return path
