"""Small shared helpers: canonical JSON, hashing, git CLI wrapper."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from pathlib import Path
from typing import Any, Iterable


class CpbError(Exception):
    """User-facing error with a clear message (no traceback in the CLI)."""


def canonical_json(obj: Any) -> str:
    """Key-sorted, compact-but-readable JSON used for every deterministic output."""
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, indent=2) + "\n"


def write_json(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(canonical_json(obj), encoding="utf-8")


def read_json(path: Path) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def write_jsonl(path: Path, rows: Iterable[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row, sort_keys=True, ensure_ascii=False) + "\n")


def read_jsonl(path: Path) -> list[dict]:
    rows = []
    with Path(path).open(encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise CpbError(f"{path}:{n}: invalid JSON line ({exc})") from exc
    return rows


def split_lines(text: str) -> list[str]:
    """Split on "\n" only, like git and line-oriented tools.

    str.splitlines() also breaks on \f, \x1c-\x1e, \x85 and U+2028/9, which
    shifts line numbers against git (review m-01). A trailing newline does not
    start a new line.
    """
    if not text:
        return []
    parts = text.split("\n")
    if parts[-1] == "":
        parts.pop()
    return parts


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with Path(path).open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def stable_int(*parts: object) -> int:
    """Deterministic 64-bit integer from arbitrary parts (used for seeds)."""
    digest = hashlib.sha256("\x1f".join(str(p) for p in parts).encode()).digest()
    return int.from_bytes(digest[:8], "big")


# Fixed identity and environment for every git call we make. This keeps the
# pipeline independent of the user's global git configuration (hooks, signing,
# templates) and makes synthetic fixture commits reproducible.
_GIT_ENV = {
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_TERMINAL_PROMPT": "0",
    "LC_ALL": "C",
    "TZ": "UTC",
}


def git(repo: Path | None, *args: str, env: dict | None = None, check: bool = True,
        input_bytes: bytes | None = None) -> str:
    cmd = ["git"]
    if repo is not None:
        cmd += ["-C", str(repo)]
    cmd += ["-c", "core.hooksPath=" + os.devnull, "-c", "commit.gpgsign=false",
            "-c", "core.quotepath=false"]
    cmd += list(args)
    full_env = dict(os.environ)
    full_env.update(_GIT_ENV)
    if env:
        full_env.update(env)
    proc = subprocess.run(cmd, capture_output=True, env=full_env, input=input_bytes)
    if check and proc.returncode != 0:
        raise CpbError(f"git {' '.join(args)} failed: {proc.stderr.decode(errors='replace').strip()}")
    return proc.stdout.decode("utf-8", errors="replace")


def git_bytes(repo: Path, *args: str) -> bytes:
    cmd = ["git", "-C", str(repo), *args]
    env = dict(os.environ)
    env.update(_GIT_ENV)
    proc = subprocess.run(cmd, capture_output=True, env=env)
    if proc.returncode != 0:
        raise CpbError(f"git {' '.join(args)} failed: {proc.stderr.decode(errors='replace').strip()}")
    return proc.stdout
