"""Rule provenance: rule birth dates born(a) and fixture-leak flags (DESIGN §7.1).

born(rule) = date of the commit that first added the rule file
(`git log --follow --diff-filter=A`). A detection is flagged `fixture-leak`
when the rule's test file contains the CVE ID, the target repository name,
or 3+ consecutive normalized lines that also appear in V- at the fix location.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

import yaml

from .util import git, split_lines

_WS = re.compile(r"\s+")


def born_dates(rules_repo: Path, rule_files: dict[str, str], workers: int = 8) -> dict[str, str]:
    """rule id -> YYYY-MM-DD of the commit that added its file (first add, following renames).

    One `git log --follow` per file, run in parallel threads. A single
    history pass without --follow was tried and gave later dates for 143 of
    1,918 semgrep-rules files (renames --follow detects and plain -M does
    not), so it is not used.
    """
    from concurrent.futures import ThreadPoolExecutor

    def one(rel: str) -> str | None:
        log = git(rules_repo, "log", "--follow", "--diff-filter=A", "--format=%cs", "--", rel)
        dates = [d for d in log.split() if d]
        return min(dates) if dates else None

    items = sorted(rule_files.items())
    with ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
        found = list(ex.map(one, [rel for _, rel in items]))
    return {rid: d for (rid, _), d in zip(items, found) if d}


def semgrep_rule_files(rules_repo: Path, subdir: str = ".") -> dict[str, str]:
    """Map Semgrep rule ids to their YAML paths (relative to the rules repo)."""
    root = rules_repo / subdir
    out: dict[str, str] = {}
    for f in sorted(list(root.rglob("*.yaml")) + list(root.rglob("*.yml"))):
        try:
            data = yaml.safe_load(f.read_text(encoding="utf-8"))
        except (yaml.YAMLError, UnicodeDecodeError):
            continue
        if isinstance(data, dict):
            for r in data.get("rules") or []:
                if isinstance(r, dict) and r.get("id"):
                    out[str(r["id"])] = f.relative_to(rules_repo).as_posix()
    return out


def semgrep_test_file(rule_yaml: Path) -> list[Path]:
    """Semgrep keeps tests next to the rule: same stem, different extension."""
    return sorted(p for p in rule_yaml.parent.glob(rule_yaml.stem + ".*")
                  if p.suffix not in (".yaml", ".yml") and p.is_file())


def _norm(line: str) -> str:
    return _WS.sub(" ", line.strip())


def window_hashes(lines: list[str], size: int = 3, min_chars: int = 12) -> set[str]:
    """Hashes of windows of `size` consecutive normalized non-empty lines."""
    norm = [_norm(x) for x in lines]
    norm = [x for x in norm if x]
    out = set()
    for i in range(len(norm) - size + 1):
        w = norm[i:i + size]
        if sum(len(x) for x in w) < min_chars:
            continue
        out.add(hashlib.sha256("\n".join(w).encode()).hexdigest())
    return out


def fixture_leak(test_texts: list[str], cve_id: str, repo_name: str, l_windows: set[str]) -> list[str]:
    """Return the reasons a rule's tests leak the CVE (empty list = no leak)."""
    reasons = []
    blob = "\n".join(test_texts)
    if cve_id and cve_id.lower() in blob.lower():
        reasons.append("cve_id")
    if repo_name and len(repo_name) >= 4 and repo_name.lower() in blob.lower():
        reasons.append("repo_name")
    if l_windows:
        tw = set()
        for t in test_texts:
            tw |= window_hashes(split_lines(t))
        if tw & l_windows:
            reasons.append("code_overlap")
    return reasons


def load_born_file(path: Path) -> dict[str, dict[str, str]]:
    """tool id -> rule id -> YYYY-MM-DD (precomputed provenance)."""
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    return {str(t): {str(r): str(d) for r, d in (rules or {}).items()} for t, rules in data.items()}
