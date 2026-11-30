"""GitHub Advisory Database (OSV JSON, CC BY 4.0) -> allowlisted dataset rows.

v0.2 real-data source (DESIGN §4.1, §6.1-1). The repository
`github/advisory-database` is pinned by commit SHA (specs/datasets/ghsa.yaml).
Only reviewed advisories are read (`advisories/github-reviewed/`).

An advisory becomes a candidate fix item when
  * it is not withdrawn and has a CVE alias,
  * an affected package is in one of the requested ecosystems (PyPI, npm),
  * exactly one distinct GitHub commit is referenced (`.../commit/<40 hex>`,
    also inside `/pull/<n>/commits/<sha>`). Advisories that cite several
    commits are dropped as `multiple_fix_commits`, like DESIGN §6.1-2.

GHSA tags fix commits as reference type `WEB`, not `FIX`, so "the one commit
an advisory cites is its fix" is a heuristic. It is label noise of the kind
DESIGN §6.5 expects and the G1 human check (still to do) measures.

The output has the same allowlisted fields as the CVEfixes ingest. Advisory
text (summary, details), credits and any names are never read into it.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path

from .cwe import parse_cwes
from .targets import assert_clean
from .util import CpbError

_COMMIT = re.compile(r"^https?://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/"
                     r"(?:commit|pull/\d+/commits)/([0-9a-fA-F]{7,40})(?:[/?#].*)?$")


def _commits(adv: dict) -> tuple[set[tuple[str, str, str]], int]:
    """Distinct referenced commits and the number of short-SHA references.

    Review MN-07: http:// links are accepted, owner/name compare
    case-insensitively (the first spelling is kept), and a short-SHA link
    that is not a prefix of a full SHA counts as another commit.
    """
    full: dict[tuple[str, str, str], tuple[str, str, str]] = {}
    short: set[tuple[str, str, str]] = set()
    for ref in adv.get("references") or []:
        m = _COMMIT.match(str(ref.get("url", "")))
        if not m:
            continue
        owner, name, sha = m.group(1), m.group(2).removesuffix(".git"), m.group(3).lower()
        k = (owner.lower(), name.lower(), sha)
        if len(sha) == 40:
            full.setdefault(k, (owner, name, sha))
        else:
            short.add(k)
    extra = {k for k in short if not any(f[:2] == k[:2] and f[2].startswith(k[2]) for f in full)}
    return set(full.values()), len(extra)


def _published(adv: dict) -> str:
    """Earliest public date: GHSA `published` or NVD publication, whichever is first.

    Taking the earlier date is the conservative choice for Recall_fix^pre:
    fewer rules count as written before the CVE was public.
    """
    dates = [str(adv.get("published") or "")[:10],
             str((adv.get("database_specific") or {}).get("nvd_published_at") or "")[:10]]
    dates = [d for d in dates if re.match(r"^\d{4}-\d{2}-\d{2}$", d)]
    return min(dates) if dates else ""


def ingest_ghsa(root: Path, ecosystems: list[str], years: list[int] | None = None) -> tuple[list[dict], dict]:
    """Read reviewed advisories under `root` (an advisory-database checkout).

    Returns (rows, counts). Rows use the allowlisted fields of
    targets.INGEST_FIELDS. One row per (CVE, repository, commit); a CVE that
    several advisories describe with different commits keeps all its rows, so
    `select` later drops it as `multiple_fix_commits`.
    """
    base = Path(root) / "advisories" / "github-reviewed"
    if not base.is_dir():
        raise CpbError(f"not an advisory-database checkout: {root} (see `cpb fetch ghsa`)")
    wanted = set(ecosystems)
    counts: Counter = Counter()
    rows: dict[tuple, dict] = {}
    dirs = [base / str(y) for y in years] if years else [base]
    files = sorted(p for d in dirs if d.is_dir() for p in d.rglob("*.json"))
    for f in files:
        counts["advisories_read"] += 1
        try:
            adv = json.loads(f.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            counts["unreadable"] += 1
            continue
        if adv.get("withdrawn"):
            counts["withdrawn"] += 1
            continue
        eco = {str((a.get("package") or {}).get("ecosystem")) for a in adv.get("affected") or []}
        if not eco & wanted:
            counts["other_ecosystem"] += 1
            continue
        cves = sorted(a for a in adv.get("aliases") or [] if re.match(r"^CVE-\d{4}-\d+$", str(a)))
        if not cves:
            counts["no_cve_alias"] += 1
            continue
        commits, n_short = _commits(adv)
        if not commits:
            counts["short_sha_commit_only" if n_short else "no_commit_reference"] += 1
            continue
        if len(commits) + n_short > 1:
            counts["multiple_commit_references"] += 1
            continue
        owner, name, sha = next(iter(commits))
        cwes = sorted(parse_cwes((adv.get("database_specific") or {}).get("cwe_ids") or []))
        pub = _published(adv)
        for cve in cves:
            url = f"https://github.com/{owner}/{name}"
            rows[(cve, url.lower(), sha)] = {"cve_id": cve, "repo_url": url, "fix_commit": sha, "cwes": cwes,
                                             "published": pub, "project": f"{owner}/{name}",
                                             "ecosystems": sorted(eco & wanted)}
        counts["candidate_advisories"] += 1
    out = [rows[k] for k in sorted(rows)]
    assert_clean(out)
    counts["rows"] = len(out)
    return out, dict(sorted(counts.items()))
