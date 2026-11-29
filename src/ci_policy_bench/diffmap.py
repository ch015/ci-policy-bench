"""Diff-hunk line mapping map_c: V- line -> set of V+ lines (DESIGN §6.1-3).

The same mapping serves residual detection (§7.1) and, later, new-alert
detection in PR replay (§7.3). It is computed from `git diff -M --unified=0`
without whitespace-ignoring options.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from .util import git

_HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


@dataclass
class FileDiff:
    old_path: str | None  # None for added files
    new_path: str | None  # None for deleted files
    hunks: list[tuple[int, int, int, int]] = field(default_factory=list)  # (os, ol, ns, nl)

    def to_dict(self) -> dict:
        return {"old_path": self.old_path, "new_path": self.new_path,
                "hunks": [list(h) for h in self.hunks]}

    @classmethod
    def from_dict(cls, d: dict) -> "FileDiff":
        return cls(d["old_path"], d["new_path"], [tuple(h) for h in d["hunks"]])

    # --- mapping -----------------------------------------------------------
    def map_line(self, line: int) -> set[int]:
        """Map one V- line of old_path to V+ lines of new_path."""
        if self.new_path is None:
            return set()  # file deleted: no correspondence
        offset = 0
        for os_, ol, ns, nl in self.hunks:
            if ol > 0 and os_ <= line <= os_ + ol - 1:
                # deleted/changed line: the whole V+ side of the hunk
                if nl > 0:
                    return set(range(ns, ns + nl))
                # pure deletion: the V+ lines just before and after the deletion point
                return {x for x in (ns, ns + 1) if x >= 1}
            hunk_before = (line > os_ + ol - 1) if ol > 0 else (line > os_)
            if hunk_before:
                offset = _offset_after(os_, ol, ns, nl)
            else:
                break
        return {line + offset}

    def changed_old_lines(self) -> set[int]:
        out: set[int] = set()
        for os_, ol, _ns, _nl in self.hunks:
            if ol > 0:
                out.update(range(os_, os_ + ol))
        return out

    def insertion_anchors(self) -> set[int]:
        """V- lines adjacent to pure insertions (old side empty)."""
        out: set[int] = set()
        for os_, ol, _ns, nl in self.hunks:
            if ol == 0 and nl > 0:
                out.update(x for x in (os_, os_ + 1) if x >= 1)
        return out


def _offset_after(os_: int, ol: int, ns: int, nl: int) -> int:
    """Offset to add to V- lines that come after this hunk."""
    # For ol > 0 the first V- line after the hunk is os_+ol, and the first
    # V+ line after it is ns+nl. For ol == 0 git reports os_ as the line
    # *before* the insertion and ns as the first inserted line, so the first
    # following V- line os_+1 maps to ns+nl.
    if ol > 0:
        return (ns + nl) - (os_ + ol) if nl > 0 else (ns + 1) - (os_ + ol)
    return (ns + nl) - (os_ + 1)


def parse_unified_diff(text: str) -> list[FileDiff]:
    files: list[FileDiff] = []
    cur: FileDiff | None = None
    in_body = False  # after the first @@ of a file, ---/+++ lines are content, not headers
    for raw in text.split("\n"):
        if raw.startswith("diff --git "):
            cur = FileDiff(None, None)
            files.append(cur)
            in_body = False
            continue
        if cur is None:
            continue
        if in_body:
            m = _HUNK.match(raw)
            if m:
                cur.hunks.append(_hunk(m))
            continue
        if raw.startswith("rename from "):
            cur.old_path = raw[len("rename from "):]
        elif raw.startswith("rename to "):
            cur.new_path = raw[len("rename to "):]
        elif raw.startswith("--- "):
            p = raw[4:]
            cur.old_path = None if p == "/dev/null" else _strip_prefix(p, "a/")
        elif raw.startswith("+++ "):
            p = raw[4:]
            cur.new_path = None if p == "/dev/null" else _strip_prefix(p, "b/")
        else:
            m = _HUNK.match(raw)
            if m:
                cur.hunks.append(_hunk(m))
                in_body = True
    # pure renames without content change have no ---/+++ lines but do have
    # rename from/to; files with only mode changes have neither path: drop them
    return [f for f in files if f.old_path is not None or f.new_path is not None]


def _hunk(m: re.Match) -> tuple[int, int, int, int]:
    return (int(m.group(1)), int(m.group(2) or 1), int(m.group(3)), int(m.group(4) or 1))


def _strip_prefix(p: str, prefix: str) -> str:
    if p.startswith('"') and p.endswith('"'):
        p = p[1:-1]
    return p[len(prefix):] if p.startswith(prefix) else p


def diff_commits(repo: Path, old: str, new: str) -> list[FileDiff]:
    out = git(repo, "diff", "-M", "--no-color", "--no-ext-diff", "--unified=0", old, new)
    return parse_unified_diff(out)


class LineMap:
    """map_c for one V- -> V+ pair, keyed by V- path."""

    def __init__(self, diffs: list[FileDiff]):
        self.by_old: dict[str, FileDiff] = {d.old_path: d for d in diffs if d.old_path}

    def new_path(self, old_path: str) -> str | None:
        d = self.by_old.get(old_path)
        return old_path if d is None else d.new_path

    def map_line(self, old_path: str, line: int) -> set[int]:
        d = self.by_old.get(old_path)
        return {line} if d is None else d.map_line(line)

    def map_lines(self, old_path: str, lines) -> set[int]:
        out: set[int] = set()
        for ln in lines:
            out |= self.map_line(old_path, ln)
        return out
