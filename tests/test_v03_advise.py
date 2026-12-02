"""`cpb advise` offline: synthetic repositories and a fake Semgrep (tests/conftest.py).

These check the mechanics (input checks, PR selection, sparse snapshots,
new-alert counting, recommendation, outputs, exit codes). The real-tool runs
on public repositories are recorded in docs/advise-validation.md.
"""

from __future__ import annotations

import json
import os
import subprocess

import pytest

from ci_policy_bench import cli
from ci_policy_bench.advise import (EXIT_INPUT, EXIT_NO_POLICY, EXIT_OK, Options, candidate_policies,
                                    detect_languages, landing_points, materialize, recommend, validate_repo)
from ci_policy_bench.util import CpbError, git

from .conftest import commits


def _home(tmp_path, fake_semgrep):
    """A CPB_HOME with rules and the fake scanner standing in for Opengrep."""
    home = tmp_path / "home"
    rules = home / "rules" / "semgrep-rules" / "python"
    rules.mkdir(parents=True)
    (rules / "r.yaml").write_text("rules:\n- id: eval-use\n  severity: ERROR\n  languages: [python]\n"
                                  "  message: m\n  pattern: eval(...)\n")
    tools = home / "tools" / "opengrep-2.1.0"
    tools.mkdir(parents=True)
    (tools / "opengrep").symlink_to(fake_semgrep)
    return home


@pytest.fixture
def repo(make_repo):
    path, shas = make_repo("app", commits(
        {"app/a.py": "def f(x):\n    return x\n", "app/b.py": "print(1)\n", "README.md": "x\n"},
        {"app/a.py": "def f(x):\n    return eval(x)\n"},           # PR 1: new eval -> blocks
        {"README.md": "docs only\n"},                                # PR 2: no target-language change
        {"app/b.py": "print(2)\n"},                                   # PR 3: clean change
        {"app/a.py": "# moved\ndef f(x):\n    return eval(x)\n"},    # PR 4: existing alert moves -> not new
    ))
    return path, shas


def test_validate_repo_errors(tmp_path, repo):
    path, _ = repo
    with pytest.raises(CpbError, match="no such directory"):
        validate_repo(tmp_path / "missing", "HEAD")
    (tmp_path / "plain").mkdir()
    with pytest.raises(CpbError, match="not a git repository"):
        validate_repo(tmp_path / "plain", "HEAD")
    with pytest.raises(CpbError, match="no such commit"):
        validate_repo(path, "nope")
    shallow = tmp_path / "shallow"
    git(None, "clone", "-q", "--depth", "1", path.as_uri(), str(shallow))
    with pytest.raises(CpbError, match="shallow clone"):
        validate_repo(shallow, "HEAD")


def test_languages_and_landing_points(repo):
    path, shas = repo
    langs = detect_languages(path, shas["c4"], 0.05)
    assert list(langs) == ["python"] and langs["python"]["selected"]
    mode, pts = landing_points(path, shas["c4"], Options(repo=path, prs=3))
    assert mode == "first_parent" and [h for _, h in pts] == [shas["c4"], shas["c3"], shas["c2"]]


def test_landing_points_prefers_merge_commits(tmp_path, make_repo):
    path, shas = make_repo("m", commits({"app/a.py": "x = 0\n"}))
    env = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": ""}
    for i in range(3):
        git(path, "checkout", "-q", "-b", f"f{i}")
        (path / "app" / f"c{i}.py").write_text("x = 1\n")
        git(path, "add", f"app/c{i}.py")
        git(path, "commit", "-q", "-m", f"feature {i}", env=env)
        git(path, "checkout", "-q", "main")
        git(path, "merge", "-q", "--no-ff", "-m", f"merge {i}", f"f{i}", env=env)
    mode, pts = landing_points(path, "HEAD", Options(repo=path, prs=5))
    assert mode == "merges" and len(pts) == 3
    assert pts[-1][0] == shas["c0"]  # oldest merge's first parent is the base commit


def test_materialize_writes_only_requested_files(tmp_path, repo):
    path, shas = repo
    d = materialize(path, shas["c1"], ["app/a.py", "../evil.py"], tmp_path / "snap")
    files = sorted(p.relative_to(d).as_posix() for p in d.rglob("*") if p.is_file())
    assert files == ["app/a.py"]


def test_advise_end_to_end_with_fake_scanner(tmp_path, repo, fake_semgrep, monkeypatch, capsys):
    path, shas = repo
    home = _home(tmp_path, fake_semgrep)
    monkeypatch.setenv("PATH", "/usr/bin:/bin")  # no real scanners
    out = tmp_path / "out"
    code = cli.main(["advise", "--repo", str(path), "--prs", "4", "--home", str(home), "--out", str(out),
                     "--max-block-rate", "0.5", "--quiet"])
    assert code == EXIT_OK
    doc = json.loads((out / "advise.json").read_text())
    assert [t["id"] for t in doc["tools"]] == ["opengrep"]
    prs = {p["head"]: p for p in doc["prs"]}
    assert [a["rule"] for a in prs[shas["c1"]]["new"]] == ["eval-use"]
    assert prs[shas["c2"]]["changed_files"] == 0 and prs[shas["c2"]]["new"] == []
    assert prs[shas["c4"]]["new"] == []  # moved, not new
    rows = {r["policy"]: r for r in doc["recommendation"]["candidates"]}
    assert rows["opengrep:all"]["blocked_prs"] == 1 and rows["opengrep:all"]["n_prs"] == 4
    assert rows["opengrep:all"]["alerts_at_head"] == 1
    assert doc["recommendation"]["blocking"] in ("opengrep:all", "opengrep:high")
    for f in ("advise.md", "advise.html", "new-alerts.sarif", "configs/github-actions.yml", "configs/README.md"):
        assert (out / f).exists(), f
    wf = (out / "configs" / "github-actions.yml").read_text()
    assert "--baseline-commit ${{ github.event.pull_request.base.sha }}" in wf and "sha256sum -c" in wf
    import yaml
    jobs = yaml.safe_load(wf)["jobs"]
    steps = next(iter(jobs.values()))["steps"]
    assert steps[0]["uses"].startswith("actions/checkout@") and len(steps[0]["uses"].split("@")[1]) == 40
    html = (out / "advise.html").read_text()
    assert "<script" not in html and "http" not in html.split("</style>")[0]
    sarif = json.loads((out / "new-alerts.sarif").read_text())
    assert sum(len(r["results"]) for r in sarif["runs"]) == 1
    # stricter limit, no rescanning: nothing fits -> exit 3, reports still written
    out2 = tmp_path / "out2"
    code = cli.main(["advise", "--rescore", str(out), "--max-block-rate", "0.2", "--out", str(out2), "--quiet"])
    assert code == EXIT_NO_POLICY
    assert "No candidate policy meets the limits" in (out2 / "advise.md").read_text()


def test_advise_input_errors_exit_2(tmp_path, capsys):
    assert cli.main(["advise", "--repo", str(tmp_path / "nope"), "--quiet"]) == EXIT_INPUT
    assert "no such directory" in capsys.readouterr().err
    assert cli.main(["advise", "--rescore", str(tmp_path), "--quiet"]) == EXIT_INPUT


def test_advise_without_scanners_explains_setup(tmp_path, repo, monkeypatch, capsys):
    path, _ = repo
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    assert cli.main(["advise", "--repo", str(path), "--home", str(tmp_path / "empty"), "--quiet"]) == EXIT_INPUT
    assert "cpb setup" in capsys.readouterr().err


def _row(pid, br, det, tools=("t",), full=10.0, n=20, upper=None):
    return {"policy": pid, "tools": list(tools), "n_prs": n, "failed_tools": [], "block_rate": br,
            "block_rate_ci": [max(0, br - 0.1), upper if upper is not None else min(1, br + 0.2)],
            "full_scan_seconds": full,
            "detection": {"recall_loc_weighted": det, "e2": {}}}


def test_recommend_respects_limits_and_preferences():
    rows = [_row("a", 0.30, 0.40), _row("b", 0.05, 0.20), _row("c", 0.0, 0.10, full=1.0, upper=0.08)]
    rec = recommend([dict(r) for r in rows], Options(repo=".", max_block_rate=0.10))
    assert rec["blocking"] == "b" and rec["report_only"] == "a"
    rec = recommend([dict(r) for r in rows], Options(repo=".", max_block_rate=0.10, bound="upper"))
    assert rec["blocking"] == "c"  # b's upper bound 25% > 10%
    rec = recommend([dict(r) for r in rows], Options(repo=".", max_block_rate=0.5, prefer="speed"))
    assert rec["blocking"] == "c"
    rec = recommend([dict(r) for r in rows], Options(repo=".", max_block_rate=0.10, max_ci_seconds=5))
    assert rec["blocking"] == "c"
    rec = recommend([dict(r) for r in rows], Options(repo=".", max_block_rate=0.0, max_ci_seconds=0.5))
    assert rec["blocking"] is None


def test_recommend_and_render_with_e2_only_summary():
    """A summary without E1 (v0.3 ships E2 only): rank and pick report-only by the E2 score."""
    from ci_policy_bench.advise_render import _bench_cell, _bench_line
    rows = [_row("low", 0.0, None), _row("high", 0.30, None), _row("mid", 0.05, None)]
    for r, sc in zip(rows, (10.0, 60.0, 30.0)):
        r["detection"]["e2"] = {"python": {"score": sc}}
    rec = recommend(rows, Options(repo=".", max_block_rate=0.10))
    assert rec["blocking"] == "mid" and rec["report_only"] == "high"
    mid = next(r for r in rec["candidates"] if r["policy"] == "mid")
    assert _bench_cell(mid) == "no E1 data; E2 OWASP Benchmark score python 30.0"
    assert _bench_line({"version": "0.3.0", "e1": None, "e2": {"python": {}, "java": {}}}).startswith(
        "E1: not included in this summary; E2 languages: java, python")


def test_configs_for_union_policies():
    """A union recommendation (e.g. semgrep+codeql-ext) writes both workflows (rescore of flask crashed)."""
    import yaml
    from ci_policy_bench.advise_render import codeql_workflow, github_actions
    doc = {"cpb_version": "0.3.0", "head": "a" * 40, "branch": "main",
           "languages": {"python": {"selected": True, "share": 1.0, "files": 3}},
           "policies": [{"id": "semgrep:all", "tools": ["semgrep"]},
                        {"id": "codeql:security-extended", "tools": ["codeql-extended-python"]},
                        {"id": "semgrep+codeql-ext", "union": ["semgrep:all", "codeql:security-extended"]}],
           "recommendation": {"blocking": "semgrep+codeql-ext", "report_only": None}}
    wf = yaml.safe_load(github_actions(doc))
    assert list(wf["jobs"]) == ["block-semgrep-codeql-ext"]
    assert "semgrep" in str(wf["jobs"]["block-semgrep-codeql-ext"]["steps"])
    cq = yaml.safe_load(codeql_workflow(doc, "semgrep+codeql-ext", True))
    assert "security-extended" in str(cq)


def test_candidate_policies_match_benchmark_ids():
    ids = [p["id"] for p in candidate_policies(["semgrep", "bandit", "codeql-default-python",
                                                "codeql-extended-python"])]
    assert ids == ["semgrep:all", "semgrep:high", "bandit:all", "bandit:high", "codeql:default",
                   "codeql:security-extended", "codeql:security-extended:high", "semgrep+codeql-ext",
                   "semgrep+bandit"]


def test_every_command_has_help():
    for cmd in ("setup", "tools", "advise", "select", "run", "score", "report", "ingest", "sample", "meta",
                "fetch", "triage", "fixtures"):
        p = subprocess.run(["cpb", cmd, "--help"], capture_output=True, text=True, env=dict(os.environ))
        assert p.returncode == 0 and "usage: cpb " + cmd in p.stdout, cmd


def test_gosec_suppressions_counted_in_go_files_only(make_repo):
    from ci_policy_bench.replay import suppressions
    path, shas = make_repo("g", commits({
        "main.go": 'package main\n// #nosec G204,G304\nfunc f() {}\n//#nosec\nvar s = "#nosec G101"\n',
        "a.py": "x = 1  # #nosec G999 is not gosec in Python\n"}))
    r = suppressions(path, shas["c0"], {"go", "python"})
    assert r["counts"]["gosec"] == 2
    assert r["by_rule"]["gosec"] == {"G204": 1, "G304": 1}


def test_auto_mode_uses_recent_history(tmp_path, make_repo):
    """A repository that merged with merge commits long ago and squash-merges
    now is replayed by first-parent commits (the newest PRs), not by old merges."""
    path, shas = make_repo("sq", commits({"a.py": "x = 0\n"}))
    env = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": ""}
    git(path, "checkout", "-q", "-b", "f")
    (path / "b.py").write_text("y = 1\n")
    git(path, "add", "b.py")
    git(path, "commit", "-q", "-m", "f", env=env)
    git(path, "checkout", "-q", "main")
    git(path, "merge", "-q", "--no-ff", "-m", "old merge", "f", env=env)
    for i in range(6):
        (path / "a.py").write_text(f"x = {i + 1}\n")
        git(path, "commit", "-q", "-am", f"squashed PR {i}", env=env)
    mode, pts = landing_points(path, "HEAD", Options(repo=path, prs=3))
    assert mode == "first_parent" and len(pts) == 3
    assert all(len(git(path, "rev-list", "--parents", "-n", "1", h).split()) == 2 for _, h in pts)


def test_generated_codeql_and_gosec_configs_parse():
    import yaml
    from ci_policy_bench.advise_render import codeql_workflow, github_actions
    doc = {"cpb_version": "t", "languages": {"go": {"selected": True}, "python": {"selected": True}},
           "policies": candidate_policies(["gosec", "codeql-default-python", "codeql-extended-python",
                                           "codeql-extended-go", "codeql-default-go"]),
           "recommendation": {"blocking": "gosec:high", "report_only": "codeql:security-extended:high"}}
    wf = yaml.safe_load(github_actions(doc))
    steps = wf["jobs"]["block-gosec-high"]["steps"]
    assert any("gosec -severity high ./..." in (s.get("run") or "") for s in steps)
    cq = yaml.safe_load(codeql_workflow(doc, "codeql:security-extended:high", False))
    inc = cq["jobs"]["analyze"]["strategy"]["matrix"]["include"]
    assert {"language": "go", "build-mode": "autobuild"} in inc and {"language": "python", "build-mode": "none"} in inc
    init = next(s for s in cq["jobs"]["analyze"]["steps"] if "codeql-action/init" in s.get("uses", ""))
    assert init["with"]["queries"] == "security-extended"
