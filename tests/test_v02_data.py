"""v0.2 data path, offline: GHSA ingest, pre-sample, repository metadata, pinned fetch."""

from __future__ import annotations

import datetime as dt
import json
import tarfile

import pytest
import yaml

from ci_policy_bench.ghsa import ingest_ghsa
from ci_policy_bench.repometa import meta_from_api
from ci_policy_bench.targets import INGEST_FIELDS, presample
from ci_policy_bench.util import CpbError





def _adv(tmp, year, gid, **kw):
    d = tmp / "advisories" / "github-reviewed" / str(year) / "01" / gid
    d.mkdir(parents=True, exist_ok=True)
    doc = {"id": gid, "aliases": kw.get("aliases", ["CVE-2023-0001"]),
           "published": kw.get("published", "2023-03-01T00:00:00Z"),
           "summary": "secret summary text", "details": "by someone@example.invalid",
           "affected": [{"package": {"ecosystem": kw.get("eco", "PyPI"), "name": "p"}}],
           "references": [{"type": "WEB", "url": u} for u in kw.get("urls", [])],
           "database_specific": {"cwe_ids": kw.get("cwes", ["CWE-79"]),
                                 "nvd_published_at": kw.get("nvd")},
           "credits": [{"name": "Some Person"}]}
    if kw.get("withdrawn"):
        doc["withdrawn"] = "2023-04-01T00:00:00Z"
    (d / f"{gid}.json").write_text(json.dumps(doc))


C1 = "https://github.com/o/r/commit/" + "a" * 40


C2 = "https://github.com/o/r/commit/" + "b" * 40


def test_ghsa_ingest_keeps_allowlisted_fields_and_single_commit(tmp_path):
    _adv(tmp_path, 2023, "GHSA-1", urls=[C1, "https://example.invalid/x"], nvd="2023-02-27T00:00:00Z")
    _adv(tmp_path, 2023, "GHSA-2", aliases=["CVE-2023-0002"], urls=[C1, C2])
    _adv(tmp_path, 2023, "GHSA-3", aliases=[], urls=[C1])
    _adv(tmp_path, 2023, "GHSA-4", aliases=["CVE-2023-0004"], urls=[C1], eco="Maven")
    _adv(tmp_path, 2023, "GHSA-5", aliases=["CVE-2023-0005"], urls=[C1], withdrawn=True)
    _adv(tmp_path, 2023, "GHSA-6", aliases=["CVE-2023-0006"], eco="npm",
         urls=["https://github.com/o/r/pull/7/commits/" + "c" * 40])
    rows, counts = ingest_ghsa(tmp_path, ["PyPI", "npm"])
    assert [r["cve_id"] for r in rows] == ["CVE-2023-0001", "CVE-2023-0006"]
    assert rows[0] == {"cve_id": "CVE-2023-0001", "repo_url": "https://github.com/o/r", "fix_commit": "a" * 40,
                       "cwes": [79], "published": "2023-02-27", "project": "o/r", "ecosystems": ["PyPI"]}
    assert rows[1]["fix_commit"] == "c" * 40
    assert counts["multiple_commit_references"] == 1 and counts["no_cve_alias"] == 1
    assert counts["other_ecosystem"] == 1 and counts["withdrawn"] == 1
    blob = json.dumps(rows)
    for bad in ("secret summary", "example.invalid", "Some Person"):
        assert bad not in blob
    assert all(set(r) <= set(INGEST_FIELDS) for r in rows)
    with pytest.raises(CpbError, match="advisory-database"):
        ingest_ghsa(tmp_path / "nope", ["PyPI"])


def test_presample_filters_and_one_cve_per_project():
    def row(cve, proj, pub="2023-01-01", cwes=(79,), eco="PyPI", sha="a"):
        return {"cve_id": cve, "repo_url": f"https://github.com/{proj}", "fix_commit": sha, "cwes": list(cwes),
                "published": pub, "project": proj, "ecosystems": [eco]}
    rows = [row("CVE-1", "o/a"), row("CVE-2", "o/a"), row("CVE-3", "o/b", pub="2026-02-01"),
            row("CVE-4", "o/c", cwes=(400,)), row("CVE-5", "o/d", eco="npm"),
            row("CVE-6", "o/e"), row("CVE-6", "o/e", sha="b"), row("CVE-7", "o/f", pub="")]
    out, counts = presample(rows, {79}, "2026-01-01", 5, seed=1)
    assert sorted(r["project"] for r in out) == ["o/a", "o/d"]  # o/a only once
    assert counts["on_or_after_holdout_cutoff"] == 1 and counts["cwe_not_sast_applicable"] == 1
    assert counts["multiple_fix_commits"] == 1 and counts["no_published_date"] == 1
    assert counts["eligible[PyPI]"] == 2 and counts["drawn[PyPI]"] == 1
    assert presample(rows, {79}, "2026-01-01", 5, seed=1) == (out, counts)  # deterministic


def test_repo_meta_mapping():
    today = dt.date(2026, 11, 30)
    m = meta_from_api("o/r", {"license": {"spdx_id": "MIT"}, "mirror_url": None, "archived": False,
                              "pushed_at": "2026-01-01T00:00:00Z", "size": 1234, "full_name": "o/r",
                              "description": "A tool"}, today)
    assert m["spdx"] == "MIT" and not m["is_mirror"] and m["github_maintained"] and m["local"] == "o__r"
    old = meta_from_api("o/r", {"pushed_at": "2023-01-01T00:00:00Z", "description": "Read-only mirror of x"}, today)
    assert old["is_mirror"] and not old["github_maintained"]
    assert meta_from_api("o/r", {"archived": True, "pushed_at": "2026-11-01"}, today)["github_maintained"] is False
    gone = meta_from_api("o/r", None, today)
    assert gone["unavailable"] and gone["github_maintained"] is None and gone["retrieved"] == "2026-11-30"
    assert m["retrieved"] == "2026-11-30"


def test_fetch_pinned_git_and_codeql_terms(make_repo, tmp_path):
    from ci_policy_bench.fetch import fetch_codeql, fetch_pinned_git
    src, shas = make_repo("src", [{"id": "c0", "date": "2023-01-01T00:00:00Z", "files": {"a": "1"}},
                                  {"id": "c1", "date": "2023-01-02T00:00:00Z", "files": {"a": "2"}}])
    dest = fetch_pinned_git(src.as_uri(), tmp_path / "pin", shas["c0"])
    assert (dest / "a").read_text() == "1"
    with pytest.raises(CpbError, match="full 40-hex"):
        fetch_pinned_git(src.as_uri(), tmp_path / "pin2", "abc")
    # CodeQL: refuses without explicit acceptance; verifies the checksum
    bundle = tmp_path / "b.tar.gz"
    with tarfile.open(bundle, "w:gz") as tf:
        (tmp_path / "codeql").mkdir()
        (tmp_path / "codeql/codeql").write_text("#!/bin/sh\n")
        tf.add(tmp_path / "codeql", arcname="codeql")
    import hashlib
    good = hashlib.sha256(bundle.read_bytes()).hexdigest()
    spec = tmp_path / "s.yaml"
    spec.write_text(yaml.safe_dump({"files": [{"platform": "p", "name": "b.tar.gz", "url": bundle.as_uri(),
                                               "checksum": f"sha256:{good}"}]}))
    with pytest.raises(CpbError, match="accept-codeql-terms"):
        fetch_codeql(spec, tmp_path / "dl", False, "p")
    out = fetch_codeql(spec, tmp_path / "dl", True, "p")
    assert (out / "codeql").exists()
    spec.write_text(yaml.safe_dump({"files": [{"platform": "p", "name": "c.tar.gz", "url": bundle.as_uri(),
                                               "checksum": "sha256:" + "0" * 64}]}))
    with pytest.raises(CpbError, match="checksum mismatch"):
        fetch_codeql(spec, tmp_path / "dl", True, "p")
    assert not (tmp_path / "dl/c.tar.gz").exists()


def test_mn07_commit_reference_variants(tmp_path):
    """Review MN-07: http:// links, owner/name case, and short-SHA links."""
    full = "a" * 40
    _adv(tmp_path, 2023, "GHSA-h", aliases=["CVE-2023-0101"], urls=["http://github.com/o/r/commit/" + full])
    _adv(tmp_path, 2023, "GHSA-c", aliases=["CVE-2023-0102"],
         urls=["https://github.com/O/R/commit/" + full, "https://github.com/o/r/commit/" + full])
    _adv(tmp_path, 2023, "GHSA-s", aliases=["CVE-2023-0103"],
         urls=["https://github.com/o/r/commit/" + full, "https://github.com/o/r/commit/bbbbbbb"])
    _adv(tmp_path, 2023, "GHSA-p", aliases=["CVE-2023-0104"],
         urls=["https://github.com/o/r/commit/" + full, "https://github.com/o/r/commit/aaaaaaa"])
    _adv(tmp_path, 2023, "GHSA-o", aliases=["CVE-2023-0105"], urls=["https://github.com/o/r/commit/ccccccc"])
    rows, counts = ingest_ghsa(tmp_path, ["PyPI"])
    assert sorted(r["cve_id"] for r in rows) == ["CVE-2023-0101", "CVE-2023-0102", "CVE-2023-0104"]
    assert counts["multiple_commit_references"] == 1 and counts["short_sha_commit_only"] == 1


def test_mn08_api_unavailable_repo_has_its_own_drop_reason(tmp_path):
    """Review MN-08: a 404 repository was counted as mirror_or_not_github_maintained."""
    from ci_policy_bench.targets import select
    meta = {"o/r": meta_from_api("o/r", None, dt.date(2026, 11, 30))}
    rows = [{"cve_id": "CVE-1", "repo_url": "https://github.com/o/r", "fix_commit": "a" * 40, "cwes": [79],
             "published": "2023-01-01", "project": "o/r", "ecosystems": ["PyPI"]}]
    _, counts, _ = select(rows, meta, tmp_path, {"applicable_cwes": [79], "osi_allowlist": {"MIT"}, "seed": 1})
    assert counts.get("repo_unavailable_api") == 1 and "mirror_or_not_github_maintained" not in counts
