"""Snapshots of a repository at one commit: file index and checkout for tools."""

from __future__ import annotations

import io
import re
import shutil
import tarfile
from dataclasses import dataclass
from pathlib import Path

from .functions import Func, functions_for, language_of
from .util import git, git_bytes

_TEST_PATH = re.compile(
    r"(^|/)(tests?|__tests__|testing|spec)(/|$)"
    r"|(^|/)test_[^/]*\.py$|_test\.(py|go)$|\.(test|spec)\.(js|jsx|ts|tsx|mjs|cjs)$"
)


def is_test_path(path: str) -> bool:
    return bool(_TEST_PATH.search(path.lower()))


@dataclass
class FileInfo:
    n_lines: int
    funcs: list[Func] | None  # None = no parser for this language

    def to_dict(self) -> dict:
        return {"n": self.n_lines,
                "funcs": None if self.funcs is None else [[f.name, f.start, f.end] for f in self.funcs]}

    @classmethod
    def from_dict(cls, d: dict) -> "FileInfo":
        funcs = None if d["funcs"] is None else [Func(n, s, e) for n, s, e in d["funcs"]]
        return cls(d["n"], funcs)


def read_blobs(repo: Path, sha: str, paths: list[str]) -> dict[str, str]:
    """Read many files at one commit with a single `git cat-file --batch`."""
    if not paths:
        return {}
    req = "".join(f"{sha}:{p}\n" for p in paths).encode()
    out = git_batch(repo, req)
    result: dict[str, str] = {}
    pos = 0
    for p in paths:
        nl = out.index(b"\n", pos)
        header = out[pos:nl].decode()
        pos = nl + 1
        if header.endswith(" missing"):
            continue
        size = int(header.split()[-1])
        result[p] = out[pos:pos + size].decode("utf-8", errors="replace")
        pos += size + 1
    return result


def git_batch(repo: Path, req: bytes) -> bytes:
    import os
    import subprocess
    from .util import _GIT_ENV
    env = dict(os.environ)
    env.update(_GIT_ENV)
    proc = subprocess.run(["git", "-C", str(repo), "cat-file", "--batch"], input=req,
                          capture_output=True, env=env, check=True)
    return proc.stdout


def list_files(repo: Path, sha: str) -> list[str]:
    out = git(repo, "ls-tree", "-r", "--name-only", "-z", sha)
    return sorted(p for p in out.split("\0") if p)


def index_snapshot(repo: Path, sha: str, languages: set[str]) -> tuple[dict[str, FileInfo], dict[str, str]]:
    """Index target-language files: line counts and function boundaries.

    Returns (index, texts). Texts are used in memory only (fixture-leak and
    grep checks) and are never written to results.
    """
    paths = [p for p in list_files(repo, sha) if language_of(p) in languages]
    texts = read_blobs(repo, sha, paths)
    index = {}
    for p, t in texts.items():
        index[p] = FileInfo(n_lines=len(t.splitlines()), funcs=functions_for(p, t))
    return index, texts


def checkout(repo: Path, sha: str, dest: Path) -> Path:
    """Materialize the tree of `sha` into `dest` (no .git, read by tools)."""
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    data = git_bytes(repo, "archive", "--format=tar", sha)
    with tarfile.open(fileobj=io.BytesIO(data)) as tf:
        tf.extractall(dest, filter="data")
    return dest


def commit_parents(repo: Path, sha: str) -> list[str]:
    out = git(repo, "rev-list", "--parents", "-n", "1", sha).split()
    return out[1:]


def rev_parse(repo: Path, ref: str) -> str:
    return git(repo, "rev-parse", "--verify", ref + "^{commit}").strip()
