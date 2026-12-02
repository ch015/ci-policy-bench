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
INGEST_FIELDS = ("cve_id", "repo_url", "fix_commit", "cwes", "published", "project", "ecosystems")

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
               "published": (pub or "")[:10], "project": project, "ecosystems": []}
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

# License text signatures used to confirm the license at V- (DESIGN §4.4-2).
# Keyed by license family (SPDX id without -only/-or-later). "head" phrases
# must appear in the first 300 characters (the title line, because the GNU,
# Mozilla and Eclipse texts mention each other in their bodies), "body"
# phrases anywhere, "not" phrases nowhere in the head. Checked against the
# SPDX License List 3.29.0 license texts on 2026-11-29 (review M-08).
LICENSE_SIGNATURES: dict[str, dict[str, list[str]]] = {
    "MIT": {"body": ["permission is hereby granted, free of charge"]},
    "Apache-2.0": {"head": ["apache license", "version 2.0"]},
    "BSD-3-Clause": {"body": ["redistribution and use in source and binary forms", "neither the name"]},
    "BSD-2-Clause": {"body": ["redistribution and use in source and binary forms"], "not_body": ["neither the name"]},
    "ISC": {"body": ["permission to use, copy, modify, and/or distribute this software",
                     "provided that the above copyright notice"]},
    "0BSD": {"body": ["permission to use, copy, modify, and/or distribute this software"],
             "not_body": ["provided that the above copyright notice"]},
    "Zlib": {"body": ["altered source versions must be plainly marked as such"]},
    "Unlicense": {"body": ["this is free and unencumbered software released into the public domain"]},
    "MPL-2.0": {"head": ["mozilla public license", "version 2.0"]},
    "EPL-2.0": {"head": ["eclipse public license", "2.0"]},
    "LGPL-2.1": {"head": ["gnu lesser general public license", "version 2.1"]},
    "LGPL-3.0": {"head": ["gnu lesser general public license", "version 3"]},
    "GPL-2.0": {"head": ["gnu general public license", "version 2"], "not": ["lesser", "affero"]},
    "GPL-3.0": {"head": ["gnu general public license", "version 3"], "not": ["lesser", "affero"]},
    "AGPL-3.0": {"head": ["gnu affero general public license", "version 3"]},
}

# GitHub's `license.spdx_id` still returns deprecated SPDX ids for the GNU
# family. They are deprecated (not removed) in SPDX 3.29.0 and do not say
# "only" or "or later", so both current ids are candidates (review M-08).
LEGACY_SPDX = {
    "GPL-2.0": ["GPL-2.0-only", "GPL-2.0-or-later"], "GPL-2.0+": ["GPL-2.0-or-later"],
    "GPL-3.0": ["GPL-3.0-only", "GPL-3.0-or-later"], "GPL-3.0+": ["GPL-3.0-or-later"],
    "LGPL-2.1": ["LGPL-2.1-only", "LGPL-2.1-or-later"], "LGPL-2.1+": ["LGPL-2.1-or-later"],
    "LGPL-3.0": ["LGPL-3.0-only", "LGPL-3.0-or-later"], "LGPL-3.0+": ["LGPL-3.0-or-later"],
    "AGPL-3.0": ["AGPL-3.0-only", "AGPL-3.0-or-later"],
}

_LICENSE_FILE = re.compile(r"^(licen[cs]e|copying)(\.[a-z0-9]+)?$", re.I)
_WS = re.compile(r"\s+")


def normalize_spdx(spdx: str | None) -> list[str]:
    if not spdx:
        return []
    return list(LEGACY_SPDX.get(spdx, [spdx]))


def license_family(spdx: str) -> str:
    return re.sub(r"(-only|-or-later|\+)$", "", spdx)


def matches_signature(text: str, family: str) -> bool:
    sig = LICENSE_SIGNATURES.get(family)
    if sig is None:
        return False
    body = _WS.sub(" ", text.lower())
    head = body[:300]
    return (all(p in head for p in sig.get("head", [])) and all(p in body for p in sig.get("body", []))
            and not any(p in head for p in sig.get("not", []))
            and not any(p in body for p in sig.get("not_body", [])))


def license_at(repo: Path, sha: str, family: str) -> bool:
    files = [p for p in list_files(repo, sha) if "/" not in p and _LICENSE_FILE.match(p)]
    if not files:
        return False
    return any(matches_signature(t, family) for t in read_blobs(repo, sha, files).values())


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
    max_kb = int(cfg.get("max_repo_kb") or 0)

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
        if not str(r.get("published") or "").strip():
            drop("no_published_date")  # cannot place it before/after the holdout or rules
            continue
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
        if meta.get("unavailable"):
            drop("repo_unavailable_api")  # GitHub API 404/451 (review MN-08)
            continue
        cands = normalize_spdx(meta.get("spdx"))
        if not cands or not all(c in osi for c in cands):
            drop("license_not_osi_allowlisted")
            continue
        family = license_family(cands[0])
        if family not in LICENSE_SIGNATURES:
            drop("license_signature_missing")  # allowlisted but cannot be confirmed at V-
            continue
        if meta.get("is_mirror") or not meta.get("github_maintained", True):
            drop("mirror_or_not_github_maintained")
            continue
        if max_kb and int(meta.get("size_kb") or 0) > max_kb:
            drop("repo_too_large")  # DESIGN §10.5 single-repository cap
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
        if not license_at(repo, parent, family):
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
        per_lang: dict[str, int] = {}
        for p in lang_files:
            per_lang[language_of(p)] = per_lang.get(language_of(p), 0) + 1
        langs = sorted(per_lang)
        language = sorted(per_lang, key=lambda lg: (-per_lang[lg], lg))[0]
        if len(langs) > 1:
            counts["multi_language_selected"] = counts.get("multi_language_selected", 0) + 1
        out.append(Target(cve_id=cve, project=r["project"], repo=str(repo), fix=fix, parent=parent,
                          cwes=sorted(set(cwes)), published=str(r.get("published", "")),
                          language=language, split=project_split(r["project"], seed, dev_fraction),
                          languages=langs))
    limit = int(cfg.get("limit") or 0)
    if limit and len(out) > limit:
        # seeded uniform subset (DESIGN §10.5 축소 규칙); the cut is recorded
        out.sort(key=lambda t: stable_int(seed, "limit", t.cve_id))
        counts["over_limit"] = len(out) - limit
        out = sorted(out[:limit], key=lambda t: t.cve_id)
    counts["selected"] = len(out)
    return out, counts, held


# --------------------------------------------------------------------------
# metadata-only pre-sample (before cloning; DESIGN §10.5 "축소 규칙")
# --------------------------------------------------------------------------

def presample(rows: list[dict], applicable: set[int], before: str, per_group: int, seed: int,
              group_key: str = "ecosystems", max_per_project: int = 1) -> tuple[list[dict], dict]:
    """Draw up to `per_group` CVEs per group (e.g. ecosystem) from metadata alone.

    Applies the filters that need no clone, in the order `select` uses
    (publication date, holdout cut-off, single fix commit, SAST-applicable
    CWE) and then a seeded uniform draw per group, at most
    `max_per_project` CVEs per project (default 1) so that one repository
    cannot dominate the sample; 0 means no cap (v0.3 full E1: every eligible
    CVE, clustering handled by the project-cluster bootstrap). The full
    `select` filters still run on the drawn rows after cloning. Counts are
    returned for the data card.
    """
    counts: dict[str, int] = {"input_cves": 0}
    by_cve: dict[str, list[dict]] = {}
    for r in rows:
        by_cve.setdefault(r["cve_id"], []).append(r)
    counts["input_cves"] = len(by_cve)
    pool: dict[str, list[tuple[int, str]]] = {}

    def drop(k):
        counts[k] = counts.get(k, 0) + 1

    for cve, items in sorted(by_cve.items()):
        r = items[0]
        pub = str(r.get("published") or "")
        if not pub:
            drop("no_published_date")
            continue
        if pub >= before:
            drop("on_or_after_holdout_cutoff")
            continue
        if len({(i["repo_url"].lower(), i["fix_commit"]) for i in items}) > 1:
            drop("multiple_fix_commits")
            continue
        if not set(int(c) for c in r.get("cwes", [])) & applicable:
            drop("cwe_not_sast_applicable")
            continue
        groups = r.get(group_key) or ["all"]
        if len(groups) != 1:
            drop("several_groups")
            continue
        pool.setdefault(groups[0], []).append((stable_int(seed, "presample", cve), cve))
    out: list[dict] = []
    for g, items in sorted(pool.items()):
        counts[f"eligible[{g}]"] = len(items)
        seen: dict[str, int] = {}
        taken = 0
        for _, cve in sorted(items):
            proj = by_cve[cve][0]["project"].lower()
            if max_per_project and seen.get(proj, 0) >= max_per_project:
                continue
            if taken >= per_group:
                break
            seen[proj] = seen.get(proj, 0) + 1
            out.append(by_cve[cve][0])
            taken += 1
        counts[f"drawn[{g}]"] = taken
    out.sort(key=lambda r: r["cve_id"])
    return out, counts
