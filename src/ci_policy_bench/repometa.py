"""Collect repository metadata for the §4.4 filters from the GitHub REST API.

Network step (read-only `GET /repos/{owner}/{repo}`). Writes a repos.yaml
that `select` reads; the file is hashed into the selection, so a later
metadata change gives a different selection hash instead of silently
changing results.

Mapping to DESIGN §4.4:
  1. `license.spdx_id` -> `spdx` (checked against the OSI allowlist later).
  3. `mirror_url` non-null or a description that says "mirror" -> `is_mirror`.
     `archived`, or no push in the 2 years before retrieval ->
     `github_maintained: false`. **Differs from the design**: the design asks
     for PR or issue activity in the last 2 years; v0.2 uses `pushed_at` as
     the proxy (one request per repository instead of paging PRs and issues).
     README first-line mirror check is not done.
  Repositories GitHub reports as renamed or moved keep the dataset's project
  key; the canonical `full_name` is recorded.

The token is read from GITHUB_TOKEN (see .env_template) and only sent to
api.github.com. Nothing else is sent: no user name or e-mail.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import urllib.error
import urllib.request
from pathlib import Path

import yaml

from .util import CpbError

API = "https://api.github.com"
MIRROR_WORDS = ("mirror of", "read-only mirror", "readonly mirror", "mirror repository", "this is a mirror")


def _get(url: str, token: str | None) -> dict | None:
    req = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json",
                                               "X-GitHub-Api-Version": "2022-11-28",
                                               "User-Agent": "ci-policy-bench"})
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:  # noqa: S310 (fixed API host)
            return json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code in (404, 451):
            return None
        raise CpbError(f"GitHub API {exc.code} for {url}") from exc
    except OSError as exc:
        raise CpbError(f"GitHub API request failed for {url}: {exc}") from exc


def meta_from_api(project: str, data: dict | None, today: dt.date) -> dict:
    """Pure mapping of one API response to a repos.yaml entry (tested offline)."""
    local = project.replace("/", "__")
    if data is None:
        # not "unmaintained": select counts it as repo_unavailable_api (review MN-08)
        return {"spdx": None, "is_mirror": False, "github_maintained": None, "local": local,
                "unavailable": True, "retrieved": today.isoformat()}
    desc = str(data.get("description") or "").lower()
    pushed = str(data.get("pushed_at") or "")[:10]
    recent = False
    if pushed:
        recent = (today - dt.date.fromisoformat(pushed)).days <= 730
    return {
        "spdx": (data.get("license") or {}).get("spdx_id"),
        "is_mirror": bool(data.get("mirror_url")) or any(w in desc for w in MIRROR_WORDS),
        "github_maintained": (not data.get("archived")) and recent,
        "archived": bool(data.get("archived")),
        "pushed_at": pushed,
        "size_kb": int(data.get("size") or 0),
        "full_name": data.get("full_name"),
        "local": local,
        "retrieved": today.isoformat(),  # per entry: entries added later have their own date (MN-08)
    }


def collect(projects: list[str], out: Path, token: str | None = None, today: dt.date | None = None) -> dict:
    token = token if token is not None else os.environ.get("GITHUB_TOKEN")
    today = today or dt.date.today()
    existing = yaml.safe_load(out.read_text(encoding="utf-8")) if out.exists() else None
    meta = dict((existing or {}).get("repos") or {})
    for p in sorted(set(projects)):
        if p in meta:
            continue
        meta[p] = meta_from_api(p, _get(f"{API}/repos/{p}", token), today)
    doc = {"retrieved": (existing or {}).get("retrieved") or today.isoformat(), "repos": dict(sorted(meta.items()))}
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(yaml.safe_dump(doc, sort_keys=True, allow_unicode=True), encoding="utf-8")
    return doc
