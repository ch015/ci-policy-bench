"""Build small synthetic git repositories from a recipe (tests and the sample).

Commits use a fixed identity, an empty e-mail and fixed dates, so commit SHAs
are reproducible. Every commit is tagged with its recipe id so datasets can
refer to it by name.

Recipe format (YAML):

    repos:
      <name>:
        commits:
          - id: base
            date: "2023-01-02T10:00:00Z"
            message: "..."
            files: {path: "content" | null}   # null deletes the file
            renames: {old: new}               # applied before `files`
"""

from __future__ import annotations

import shutil
from pathlib import Path

import yaml

from .util import CpbError, git

IDENTITY = "cpb-fixture"


def build_repo(dest: Path, commits: list[dict]) -> dict[str, str]:
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    git(dest, "init", "-q", "-b", "main")
    shas: dict[str, str] = {}
    for c in commits:
        cid = c["id"]
        for old, new in (c.get("renames") or {}).items():
            (dest / new).parent.mkdir(parents=True, exist_ok=True)
            git(dest, "mv", old, new)
        for rel, content in (c.get("files") or {}).items():
            p = dest / rel
            if content is None:
                git(dest, "rm", "-q", rel)
                continue
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")
            git(dest, "add", rel)
        env = {
            "GIT_AUTHOR_NAME": IDENTITY, "GIT_AUTHOR_EMAIL": "",
            "GIT_COMMITTER_NAME": IDENTITY, "GIT_COMMITTER_EMAIL": "",
            "GIT_AUTHOR_DATE": c["date"], "GIT_COMMITTER_DATE": c["date"],
        }
        git(dest, "commit", "-q", "--allow-empty", "-m", c.get("message", cid), env=env)
        sha = git(dest, "rev-parse", "HEAD").strip()
        git(dest, "tag", cid)
        shas[cid] = sha
    return shas


def build_from_recipe(recipe_path: Path, out_dir: Path) -> dict[str, dict[str, str]]:
    data = yaml.safe_load(Path(recipe_path).read_text(encoding="utf-8")) or {}
    repos = data.get("repos")
    if not repos:
        raise CpbError(f"{recipe_path}: no repos in recipe")
    return {name: build_repo(out_dir / name, spec["commits"]) for name, spec in sorted(repos.items())}
