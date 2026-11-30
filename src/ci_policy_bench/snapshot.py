"""Snapshots of a repository at one commit: file index and checkout for tools."""

from __future__ import annotations

import re
import shutil
from dataclasses import dataclass
from pathlib import Path

from .functions import Func, functions_for, language_of
from .util import CpbError, git, split_lines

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
        index[p] = FileInfo(n_lines=len(split_lines(t)), funcs=functions_for(p, t))
    return index, texts


# Version of how tool snapshots are materialized. Part of the run-cache key
# (review MJ-03): 1 = git archive (v0.1 before M-02), 2 = blobs from the tree,
# symlinks and submodules skipped, outside any git work tree (v0.2).
SNAPSHOT_FORMAT = 2


def checkout(repo: Path, sha: str, dest: Path) -> Path:
    """Materialize the tree of `sha` into `dest` for tools (no .git).

    Files are written from the tree's blobs, not with `git archive`: archive
    honours the target repository's `.gitattributes` (`export-ignore`,
    `export-subst`), so tools would see a different tree than the ground truth
    index (review M-02). Symlinks and submodules are skipped because target
    repositories are untrusted input; regular and executable files are kept.
    """
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    out = git(repo, "ls-tree", "-r", "-z", "--full-tree", sha)
    blobs: list[tuple[str, str, str]] = []
    for entry in out.split("\0"):
        if not entry:
            continue
        meta, path = entry.split("\t", 1)
        mode, kind, obj = meta.split()
        if kind != "blob" or mode == "120000":
            continue
        parts = path.split("/")
        if path.startswith("/") or ".." in parts or ".git" in parts:
            continue
        blobs.append((mode, obj, path))
    if not blobs:
        return dest
    data = git_batch(repo, "".join(f"{o}\n" for _, o, _ in blobs).encode())
    pos = 0
    for mode, obj, path in blobs:
        nl = data.index(b"\n", pos)
        size = int(data[pos:nl].split()[-1])
        pos = nl + 1
        target = dest / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data[pos:pos + size])
        if mode == "100755":
            target.chmod(0o755)
        pos += size + 1
    return dest


def commit_parents(repo: Path, sha: str) -> list[str]:
    out = git(repo, "rev-list", "--parents", "-n", "1", sha).split()
    return out[1:]


def rev_parse(repo: Path, ref: str) -> str:
    return git(repo, "rev-parse", "--verify", ref + "^{commit}").strip()


def inside_git_worktree(path: Path) -> bool:
    p = Path(path).resolve()
    return any((q / ".git").exists() for q in [p, *p.parents])


def snapshot_root(work: Path) -> tuple[Path, bool]:
    """Where tool snapshots go: `work/snapshots`, unless that is inside a git work tree.

    Semgrep on the host finds the enclosing repository by itself and applies
    its ignore rules, so a snapshot under this repository's gitignored
    `work/` was scanned as 0 files, and even with --no-git-ignore it lost 14
    of 62 files of one target (2026-11-30). In that case a fresh temporary
    directory outside any repository is used. Returns (root, is_temporary).
    """
    import tempfile
    root = Path(work) / "snapshots"
    if not inside_git_worktree(Path(work)):
        return root, False
    tmp = Path(tempfile.mkdtemp(prefix="cpb-snapshots-"))
    if inside_git_worktree(tmp):
        raise CpbError(f"temporary directory {tmp} is inside a git work tree; set TMPDIR elsewhere")
    return tmp, True
