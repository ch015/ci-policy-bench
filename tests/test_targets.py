import sqlite3

import pytest

from ci_policy_bench.targets import (INGEST_FIELDS, assert_clean, ingest_cvefixes, project_split,
                                     seal_holdout, select)
from ci_policy_bench.util import CpbError, git

MIT = "Permission is hereby granted, free of charge, to any person (fixture)\n"


def make_db(path):
    """Synthetic SQLite with CVEfixes table/column names (DESIGN §14.6) and
    sensitive columns filled with obviously fake values."""
    con = sqlite3.connect(path)
    con.executescript("""
    CREATE TABLE fixes (cve_id TEXT, hash TEXT, repo_url TEXT);
    CREATE TABLE cve (cve_id TEXT, published_date TEXT, description TEXT);
    CREATE TABLE cwe_classification (cve_id TEXT, cwe_id TEXT);
    CREATE TABLE commits (hash TEXT, repo_url TEXT, author TEXT, committer TEXT, msg TEXT);
    CREATE TABLE file_change (file_change_id TEXT, hash TEXT, diff TEXT, code_before TEXT, code_after TEXT);
    INSERT INTO fixes VALUES ('SYN-1', 'aaa', 'https://example.invalid/o/r1'),
                             ('SYN-1', 'aaa', 'https://example.invalid/o/r1'),
                             ('SYN-2', 'bbb', 'https://example.invalid/o/r2/');
    INSERT INTO cve VALUES ('SYN-1', '2023-01-05T10:00Z', 'd'), ('SYN-2', '2024-02-01T00:00Z', 'd');
    INSERT INTO cwe_classification VALUES ('SYN-1', 'CWE-89'), ('SYN-1', 'NVD-CWE-Other'), ('SYN-2', 'CWE-79');
    INSERT INTO commits VALUES ('aaa', 'u', 'Fake Person', 'Fake Person', 'fix by fake.person@example.invalid');
    INSERT INTO file_change VALUES ('1', 'aaa', '-x\\n+y', 'secret_old_code()', 'secret_new_code()');
    """)
    con.commit()
    con.close()


def test_ingest_keeps_only_allowlisted_fields(tmp_path):
    db = tmp_path / "cvefixes.db"
    make_db(db)
    rows = ingest_cvefixes(db)
    assert [r["cve_id"] for r in rows] == ["SYN-1", "SYN-2"]
    assert rows[0] == {"cve_id": "SYN-1", "repo_url": "https://example.invalid/o/r1", "fix_commit": "aaa",
                       "cwes": [89], "published": "2023-01-05", "project": "o/r1", "ecosystems": []}
    blob = repr(rows)
    for bad in ("Fake Person", "example.invalid/o/r1@", "secret_old_code", "fake.person@"):
        assert bad not in blob
    assert all(set(r) == set(INGEST_FIELDS) for r in rows)


def test_assert_clean_rejects_extra_fields_and_emails():
    with pytest.raises(CpbError):
        assert_clean([{"cve_id": "x", "author": "y"}])
    with pytest.raises(CpbError):
        assert_clean([{"cve_id": "x", "project": "someone@example.invalid"}])


def test_ingest_missing_db(tmp_path):
    with pytest.raises(CpbError):
        ingest_cvefixes(tmp_path / "nope.db")


def test_split_is_deterministic_and_per_project():
    s = {p: project_split(p, 1, 0.5) for p in (f"o/p{i}" for i in range(50))}
    assert s == {p: project_split(p, 1, 0.5) for p in s}
    assert 10 < sum(v == "dev" for v in s.values()) < 40


def test_seal_holdout_hides_ids():
    sealed = seal_holdout(["SYN-9"], "salt")
    assert len(sealed) == 1 and "SYN-9" not in sealed[0] and len(sealed[0]) == 64
    assert seal_holdout(["SYN-9"], "other") != sealed


CFG = {"languages": ["python"], "max_lang_files": 2, "applicable_cwes": {89, 79},
       "osi_allowlist": {"MIT"}, "holdout_from": "2026-01-01", "dev_fraction": 0.0, "seed": 1}


def test_select_filters(make_repo, tmp_path):
    vuln = "def f(q):\n    run('%s' % q)\n"
    repo, shas = make_repo("r", [
        {"id": "base", "date": "2023-01-01T00:00:00Z", "files": {"LICENSE": MIT, "a.py": vuln, "b.py": "x=1\n",
                                                                  "c.py": "y=1\n", "README": "r\n"}},
        {"id": "fix", "date": "2023-01-02T00:00:00Z", "files": {"a.py": vuln.replace("%", ",")}},
        {"id": "docs", "date": "2023-01-03T00:00:00Z", "files": {"README": "r2\n"}},
        {"id": "tangled", "date": "2023-01-04T00:00:00Z", "files": {"a.py": "1\n", "b.py": "2\n", "c.py": "3\n"}},
    ])
    meta = {"o/r": {"spdx": "MIT", "is_mirror": False, "local": "r"},
            "o/m": {"spdx": "MIT", "is_mirror": True, "local": "m"},
            "o/n": {"spdx": "CC-BY-4.0", "local": "n"}}
    rows = [
        {"cve_id": "SYN-1", "repo_url": "u", "fix_commit": "fix", "cwes": [89], "published": "2023-02-01", "project": "o/r"},
        {"cve_id": "SYN-2", "repo_url": "u", "fix_commit": "docs", "cwes": [89], "published": "2023-02-01", "project": "o/r"},
        {"cve_id": "SYN-3", "repo_url": "u", "fix_commit": "tangled", "cwes": [89], "published": "2023-02-01", "project": "o/r"},
        {"cve_id": "SYN-4", "repo_url": "u", "fix_commit": "fix", "cwes": [400], "published": "2023-02-01", "project": "o/r"},
        {"cve_id": "SYN-5", "repo_url": "u", "fix_commit": "fix", "cwes": [89], "published": "2026-02-01", "project": "o/r"},
        {"cve_id": "SYN-6", "repo_url": "u", "fix_commit": "x", "cwes": [89], "published": "2023-02-01", "project": "o/m"},
        {"cve_id": "SYN-7", "repo_url": "u", "fix_commit": "x", "cwes": [89], "published": "2023-02-01", "project": "o/n"},
        {"cve_id": "SYN-8", "repo_url": "u", "fix_commit": "fix", "cwes": [89], "published": "2023-02-01", "project": "o/r"},
        {"cve_id": "SYN-8", "repo_url": "u", "fix_commit": "docs", "cwes": [89], "published": "2023-02-01", "project": "o/r"},
        {"cve_id": "SYN-9", "repo_url": "u", "fix_commit": "nosuch", "cwes": [89], "published": "2023-02-01", "project": "o/r"},
        {"cve_id": "SYN-10", "repo_url": "u", "fix_commit": "base", "cwes": [89], "published": "2023-02-01", "project": "o/r"},
    ]
    targets, counts, held = select(rows, meta, tmp_path, CFG)
    assert [t.cve_id for t in targets] == ["SYN-1"]
    t = targets[0]
    assert t.fix == shas["fix"] and t.parent == shas["base"] and t.language == "python" and t.split == "test"
    assert held == ["SYN-5"]
    assert counts == {"input": 11, "selected": 1, "no_target_language_source_change": 1,
                      "tangled_too_many_files": 1, "cwe_not_sast_applicable": 1, "holdout_sealed": 1,
                      "mirror_or_not_github_maintained": 1, "license_not_osi_allowlisted": 1,
                      "multiple_fix_commits": 1, "fix_commit_unavailable": 1, "not_single_parent": 1}


def test_license_must_exist_at_parent(make_repo, tmp_path):
    repo, _ = make_repo("r", [
        {"id": "base", "date": "2023-01-01T00:00:00Z", "files": {"a.py": "eval(x)\n"}},
        {"id": "fix", "date": "2023-01-02T00:00:00Z", "files": {"a.py": "x\n", "LICENSE": MIT}},
    ])
    rows = [{"cve_id": "SYN-1", "repo_url": "u", "fix_commit": "fix", "cwes": [89], "published": "2023-02-01",
             "project": "o/r"}]
    targets, counts, _ = select(rows, {"o/r": {"spdx": "MIT", "local": "r"}}, tmp_path, CFG)
    assert not targets and counts["license_at_parent_unconfirmed"] == 1


def test_merge_commit_is_not_single_parent(make_repo, tmp_path):
    repo, shas = make_repo("r", [{"id": "base", "date": "2023-01-01T00:00:00Z",
                                  "files": {"LICENSE": MIT, "a.py": "1\n"}}])
    env = {"GIT_AUTHOR_NAME": "f", "GIT_AUTHOR_EMAIL": "", "GIT_COMMITTER_NAME": "f", "GIT_COMMITTER_EMAIL": "",
           "GIT_AUTHOR_DATE": "2023-01-05T00:00:00Z", "GIT_COMMITTER_DATE": "2023-01-05T00:00:00Z"}
    git(repo, "checkout", "-q", "-b", "side")
    (repo / "a.py").write_text("2\n")
    git(repo, "commit", "-qam", "side", env=env)
    git(repo, "checkout", "-q", "main")
    (repo / "b.py").write_text("3\n")
    git(repo, "add", "b.py")
    git(repo, "commit", "-qm", "main", env=env)
    git(repo, "merge", "-q", "--no-ff", "side", "-m", "merge", env=env)
    git(repo, "tag", "merged")
    rows = [{"cve_id": "SYN-1", "repo_url": "u", "fix_commit": "merged", "cwes": [89], "published": "2023-02-01",
             "project": "o/r"}]
    _, counts, _ = select(rows, {"o/r": {"spdx": "MIT", "local": "r"}}, tmp_path, CFG)
    assert counts["not_single_parent"] == 1
