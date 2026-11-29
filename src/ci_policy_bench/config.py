"""Experiment configuration (experiments/*.yaml). Paths are relative to the
current working directory, which should be the repository root."""

from __future__ import annotations

from pathlib import Path

import yaml

from .util import CpbError, canonical_json, sha256_bytes

REQUIRED = ("name", "seed", "dataset", "repos_meta", "repo_root", "workdir", "tools", "policies")


def load_experiment(path: Path) -> dict:
    path = Path(path)
    if not path.exists():
        raise CpbError(f"experiment file not found: {path}")
    cfg = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    missing = [k for k in REQUIRED if k not in cfg]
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
