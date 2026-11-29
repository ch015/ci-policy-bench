"""Ground truth G1: ingest, filters, project-level split, sealed time holdout.

DESIGN §4.4, §4.5-5, §6.1. Every filter step records how many items it
removed so the data card can publish the attrition.
"""

from __future__ import annotations

import re
import sqlite3
from pathlib import Path

import yaml

from .cwe import parse_cwes
from .diffmap import diff_commits
from .functions import language_of
from .model import Target
from .snapshot import commit_parents, is_test_path, read_blobs, list_files, rev_parse
from .util import CpbError, sha256_bytes, stable_int

# --------------------------------------------------------------------------
# ingest: CVEfixes SQLite -> allowlisted JSONL (no code, no author data)
# --------------------------------------------------------------------------

# Only these output fields leave the ingest step (DESIGN §4.5-5). Code bodies
# (diff, code_before/after, method code), author/committer names and commit
# messages are never read into the output.
INGEST_FIELDS = ("cve_id", "repo_url", "fix_commit", "cwes", "published", "project")

_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


def ingest_cvefixes(db_path: Path) -> list[dict]:
    """Read (cve, repo, fix commit, CWE, published) from a CVEfixes SQLite DB.

    Column names follow CVEfixes `Doc/DataDictionary.md` and
    `Code/collect_commits.py` (DESIGN §14.6). The query selects allowlisted
    columns only.
    """
    if not Path(db_path).exists():
        raise CpbError(f"CVEfixes database not found: {db_path} (see `cpb fetch`)")
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        rows = con.execute(
            "SELECT f.cve_id, f.repo_url, f.hash, c.published_date "
            "FROM fixes f LEFT JOIN cve c ON c.cve_id = f.cve_id").fetchall()
        cwe_rows = con.execute("SELECT cve_id, cwe_id FROM cwe_classification").fetchall()
    except sqlite3.DatabaseError as exc:
        raise CpbError(f"unexpected CVEfixes schema: {exc}") from exc
    finally:
        con.close()
    cwes: dict[str, set[int]] = {}
    for cve, cwe in cwe_rows:
        cwes.setdefault(cve, set()).update(parse_cwes(cwe))
    out = {}
    for cve, url, sha, pub in rows:
        url = (url or "").rstrip("/")
        project = "/".join(url.split("/")[-2:]) if url else ""
        rec = {"cve_id": cve, "repo_url": url, "fix_commit": sha, "cwes": sorted(cwes.get(cve, ())),
               "published": (pub or "")[:10], "project": project}
        out[(cve, url, sha)] = rec
    result = [out[k] for k in sorted(out)]
    assert_clean(result)
    return result


def assert_clean(rows: list[dict]) -> None:
    """Fail if ingest output has non-allowlisted fields or e-mail-like values."""
    for r in rows:
        extra = set(r) - set(INGEST_FIELDS)
        if extra:
            raise CpbError(f"ingest produced non-allowlisted fields: {sorted(extra)}")
        for v in r.values():
            if isinstance(v, str) and _EMAIL.search(v):
                raise CpbError("ingest output contains an e-mail-like value")


# --------------------------------------------------------------------------
# filters and selection
# --------------------------------------------------------------------------

# Minimal license text signatures used to confirm the license at V- (§4.4-2).
LICENSE_SIGNATURES = {
    "MIT": ["permission is hereby granted, free of charge"],
    "Apache-2.0": ["apache license", "version 2.0"],
    "BSD-3-Clause": ["redistribution and use in source and binary forms", "neither the name"],
    "BSD-2-Clause": ["redistribution and use in source and binary forms"],
    "ISC": ["permission to use, copy, modify, and/or distribute this software"],
}

_LICENSE_FILE = re.compile(r"^(licen[cs]e|copying)(\.[a-z0-9]+)?$", re.I)


def license_at(repo: Path, sha: str, spdx: str) -> bool:
    files = [p for p in list_files(repo, sha) if "/" not in p and _LICENSE_FILE.match(p)]
    sig = LICENSE_SIGNATURES.get(spdx)
    if not files or sig is None:
        return False
    texts = read_blobs(repo, sha, files)
    return any(all(s in t.lower() for s in sig) for t in texts.values())


def load_list(path: Path, key: str) -> set:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    return set(data.get(key) or [])


def project_split(project: str, seed: int, dev_fraction: float) -> str:
    """Deterministic project-level split: the same project is never on both sides."""
    u = (stable_int("split", seed, project) % 10_000) / 10_000
    return "dev" if u < dev_fraction else "test"


def seal_holdout(cve_ids: list[str], salt: str) -> list[str]:
    """Salted SHA-256 of each held-out CVE ID (published; salt stays private)."""
    return sorted(sha256_bytes(f"{salt}:{c}".encode()) for c in cve_ids)


def select(rows: list[dict], repos_meta: dict, repo_root: Path, cfg: dict) -> tuple[list[Target], dict, list[str]]:
    """Apply DESIGN §6.1-2 filters. Returns (targets, attrition counts, held-out IDs)."""
    languages = set(cfg.get("languages", ["python", "javascript", "typescript"]))
    max_files = int(cfg.get("max_lang_files", 10))
    applicable = {int(x) for x in cfg["applicable_cwes"]}
    osi = cfg["osi_allowlist"]
    holdout_from = str(cfg.get("holdout_from", "2026-01-01"))
    seed = int(cfg["seed"])
    dev_fraction = float(cfg.get("dev_fraction", 0.2))

    counts: dict[str, int] = {"input": len(rows)}
    held: list[str] = []
    by_cve: dict[str, list[dict]] = {}
    for r in rows:
        by_cve.setdefault(r["cve_id"], []).append(r)

    def drop(reason: str) -> None:
        counts[reason] = counts.get(reason, 0) + 1

    out: list[Target] = []
    for cve in sorted(by_cve):
        items = by_cve[cve]
        r = items[0]
        if str(r.get("published", "")) >= holdout_from:
            held.append(cve)
            drop("holdout_sealed")
            continue
        if len({(i["repo_url"], i["fix_commit"]) for i in items}) > 1:
            drop("multiple_fix_commits")  # v0.1 excludes; v0.3 "cumulative fix"
            continue
        meta = repos_meta.get(r["project"])
        if meta is None:
            drop("no_repo_metadata")
            continue
        if meta.get("spdx") not in osi:
            drop("license_not_osi_allowlisted")
            continue
        if meta.get("is_mirror") or not meta.get("github_maintained", True):
            drop("mirror_or_not_github_maintained")
            continue
        repo = repo_root / meta["local"]
        if not (repo / ".git").exists() and not (repo / "HEAD").exists():
            drop("repo_unavailable")
            continue
        try:
            fix = rev_parse(repo, r["fix_commit"])
        except CpbError:
            drop("fix_commit_unavailable")
            continue
        parents = commit_parents(repo, fix)
        if len(parents) != 1:
            drop("not_single_parent")
            continue
        parent = parents[0]
        if not license_at(repo, parent, meta["spdx"]):
            drop("license_at_parent_unconfirmed")
            continue
        cwes = [int(c) for c in r.get("cwes", [])]
        if not cwes or not (set(cwes) & applicable):
            drop("cwe_not_sast_applicable")
            continue
        diffs = diff_commits(repo, parent, fix)
        lang_files = []
        for d in diffs:
            p = d.old_path or d.new_path
            if language_of(p) in languages and not is_test_path(p):
                lang_files.append(p)
        if not lang_files:
            drop("no_target_language_source_change")
            continue
        if len(lang_files) > max_files:
            drop("tangled_too_many_files")
            continue
        langs = sorted({language_of(p) for p in lang_files})
        language = "typescript" if langs == ["typescript"] else langs[0]
        out.append(Target(cve_id=cve, project=r["project"], repo=str(repo), fix=fix, parent=parent,
                          cwes=sorted(set(cwes)), published=str(r.get("published", "")),
                          language=language, split=project_split(r["project"], seed, dev_fraction)))
    counts["selected"] = len(out)
    return out, counts, held
