"""Fix locations L_c, alert matching loc/loc+/cwe, and residual detection.

Definitions follow DESIGN §6.4 and §7.1. An alert in V- that matches the fix
location *persists* iff the same tool's same rule fires in V+ at the mapped
location (map_c) with a matching CWE. Line text is never compared.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .cwe import CweMatcher
from .diffmap import FileDiff, LineMap
from .functions import Func, innermost
from .model import Alert
from .snapshot import FileInfo, is_test_path

LOC_LEVELS = ("line", "func", "file")
CWE_LEVELS = ("strict", "family", "any")


@dataclass
class FixLocation:
    lines: dict[str, set[int]] = field(default_factory=dict)  # V- coordinates
    funcs: dict[str, list[Func]] = field(default_factory=dict)
    orphan: dict[str, set[int]] = field(default_factory=dict)  # L lines outside any function
    plus_lines: dict[str, set[int]] = field(default_factory=dict)  # V+ coordinates
    plus_funcs: dict[str, list[Func]] = field(default_factory=dict)
    plus_orphan: dict[str, set[int]] = field(default_factory=dict)
    func_fallback: bool = False  # some L file had no function parser

    @property
    def empty(self) -> bool:
        return not any(self.lines.values())

    def to_dict(self) -> dict:
        def lines(d):
            return {k: sorted(v) for k, v in sorted(d.items())}

        def funcs(d):
            return {k: [[f.name, f.start, f.end] for f in v] for k, v in sorted(d.items())}

        return {"lines": lines(self.lines), "funcs": funcs(self.funcs), "orphan": lines(self.orphan),
                "plus_lines": lines(self.plus_lines), "plus_funcs": funcs(self.plus_funcs),
                "plus_orphan": lines(self.plus_orphan), "func_fallback": self.func_fallback}

    @classmethod
    def from_dict(cls, d: dict) -> "FixLocation":
        def lines(x):
            return {k: set(v) for k, v in x.items()}

        def funcs(x):
            return {k: [Func(n, s, e) for n, s, e in v] for k, v in x.items()}

        return cls(lines(d["lines"]), funcs(d["funcs"]), lines(d["orphan"]), lines(d["plus_lines"]),
                   funcs(d["plus_funcs"]), lines(d["plus_orphan"]), bool(d["func_fallback"]))


def build_fix_location(diffs: list[FileDiff], pre: dict[str, FileInfo],
                       post: dict[str, FileInfo]) -> FixLocation:
    lm = LineMap(diffs)
    L = FixLocation()
    for d in diffs:
        old = d.old_path
        if old is None or old not in pre or is_test_path(old):
            continue
        n = pre[old].n_lines
        lines = {x for x in (d.changed_old_lines() | d.insertion_anchors()) if 1 <= x <= max(n, 1)}
        if not lines:
            continue
        L.lines[old] = lines
        funcs_pre = pre[old].funcs
        lfuncs: list[Func] = []
        orphan: set[int] = set()
        if funcs_pre is None:
            orphan = set(lines)
            L.func_fallback = True
        else:
            for ln in sorted(lines):
                f = innermost(funcs_pre, ln)
                if f is None:
                    orphan.add(ln)
                elif f not in lfuncs:
                    lfuncs.append(f)
        L.funcs[old] = lfuncs
        L.orphan[old] = orphan
        new = d.new_path
        if new is None or new not in post:
            continue  # file deleted (or not a target-language file any more)
        L.plus_lines[new] = lm.map_lines(old, lines)
        L.plus_orphan[new] = lm.map_lines(old, orphan)
        post_funcs = post[new].funcs or []
        chosen: list[Func] = []
        for f in lfuncs:
            same = [g for g in post_funcs if g.name == f.name]
            if same:
                cands = same
            else:
                mapped = lm.map_lines(old, range(f.start, f.end + 1))
                cands = [g for g in (innermost(post_funcs, ln) for ln in sorted(mapped)) if g]
            for g in cands:
                if g not in chosen:
                    chosen.append(g)
        L.plus_funcs[new] = chosen
    return L


def _overlaps(start: int, end: int, lines: set[int], k: int = 0) -> bool:
    return any(start - k <= ln <= end + k for ln in lines)


def loc(a: Alert, L: FixLocation, level: str, k: int = 0) -> bool:
    if level == "file":
        return a.path in L.lines
    if level == "line":
        return _overlaps(a.start, a.end, L.lines.get(a.path, set()), k)
    if level == "func":
        if any(f.contains(a.start) for f in L.funcs.get(a.path, [])):
            return True
        return _overlaps(a.start, a.end, L.orphan.get(a.path, set()), k)
    raise ValueError(level)


def loc_plus(b: Alert, L: FixLocation, level: str, k: int = 0) -> bool:
    if level == "file":
        return b.path in L.plus_lines
    if level == "line":
        return _overlaps(b.start, b.end, L.plus_lines.get(b.path, set()), k)
    if level == "func":
        if any(f.contains(b.start) for f in L.plus_funcs.get(b.path, [])):
            return True
        return _overlaps(b.start, b.end, L.plus_orphan.get(b.path, set()), k)
    raise ValueError(level)


@dataclass
class Outcome:
    det_loc: bool
    det_fix: bool
    res: bool
    matched: list[Alert]
    persistent: list[Alert]
    new_in_fix: int

    def to_dict(self) -> dict:
        return {"det_loc": self.det_loc, "det_fix": self.det_fix, "res": self.res,
                "matched": len(self.matched), "persistent": len(self.persistent),
                "new_in_fix": self.new_in_fix}


def evaluate(pre: list[Alert], post: list[Alert], L: FixLocation, target_cwes,
             cwe: CweMatcher, loc_level: str = "func", cwe_level: str = "family", k: int = 0,
             diffs: list[FileDiff] | None = None) -> Outcome:
    matched = [a for a in pre if loc(a, L, loc_level, k) and cwe.match(a.cwes, target_cwes, cwe_level)]
    post_match = [b for b in post if loc_plus(b, L, loc_level, k) and cwe.match(b.cwes, target_cwes, cwe_level)]
    keys_post = {(b.tool, b.rule) for b in post_match}
    persistent = [a for a in matched if (a.tool, a.rule) in keys_post]
    det_loc = bool(matched)
    det_fix = any((a.tool, a.rule) not in keys_post for a in matched)
    new = 0
    if diffs is not None:
        lm = LineMap(diffs)
        for b in post_match:
            prior = False
            for a in pre:
                if a.tool == b.tool and a.rule == b.rule and lm.new_path(a.path) == b.path:
                    if _overlaps(b.start, b.end, lm.map_lines(a.path, range(a.start, a.end + 1))):
                        prior = True
                        break
            new += 0 if prior else 1
    return Outcome(det_loc, det_fix, det_loc and not det_fix, matched, persistent, new)
