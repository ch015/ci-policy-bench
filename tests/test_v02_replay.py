"""v0.2 PR replay (E3), friction metrics and blinded triage tooling, offline."""

from __future__ import annotations

import csv

import pytest
import yaml

from ci_policy_bench.model import Alert
from ci_policy_bench.scoring.agreement import agreement
from ci_policy_bench.scoring.friction import score_friction, stratified_precision
from ci_policy_bench.scoring.recall import build_policies
from ci_policy_bench.util import CpbError, read_json, read_jsonl

from .conftest import REPO_ROOT




def _replay_repo(make_repo):
    return make_repo("proj", [
        {"id": "c0", "date": "2025-01-01T00:00:00Z", "files": {"app.py": "a = 1\nx = eval(y)\n",
                                                                "LICENSE": "MIT License\n\nPermission is hereby granted, free of charge\n"}},
        {"id": "c1", "date": "2025-02-01T00:00:00Z", "files": {"app.py": "import os\na = 1\nx = eval(y)\n"}},
        {"id": "c2", "date": "2025-03-01T00:00:00Z", "files": {"app.py": "import os\na = 1\nx = eval(y)\nz = eval(w)\n",
                                                                "util.py": "# nosec B602\nq = 1  # nosemgrep: r.a\n"}},
        {"id": "c3", "date": "2025-04-01T00:00:00Z", "files": {"README": "docs\n"}},
    ])


def test_new_alerts_follow_the_line_map(make_repo):
    from ci_policy_bench.diffmap import LineMap, diff_commits
    from ci_policy_bench.replay import new_alerts
    repo, s = _replay_repo(make_repo)
    lm = LineMap(diff_commits(repo, s["c0"], s["c1"]))
    base = [Alert("g", "py.eval", "app.py", 2, 2)]
    head = [Alert("g", "py.eval", "app.py", 3, 3), Alert("g", "other", "app.py", 3, 3)]
    assert new_alerts(base, head, lm) == [Alert("g", "other", "app.py", 3, 3)]  # moved line is not new


def _replay_cfg(tmp_path, repo, head, meta_path):
    return {"kind": "replay", "name": "rp", "seed": 3, "workdir": str(tmp_path / "w"),
            "results_dir": str(tmp_path / "res"), "repo_root": str(repo.parent), "repos_meta": str(meta_path),
            "replay": {"since": "2025-01-15", "until": "2025-12-31", "mode": "first_parent", "max_prs": 10,
                       "repos": [{"project": "o/proj", "head": head}, {"project": "o/gone", "head": "x"}]},
            "bootstrap": {"B": 50},
            "tools": [{"id": "g", "adapter": "grep", "patterns": ["specs/grep-baseline/python.yaml"]}],
            "policies": [{"id": "grep:all", "tools": ["g"]}, {"id": "grep:critical", "tools": ["g"],
                                                               "severity_min": "critical"}]}


def test_replay_stage_and_friction_scores(make_repo, tmp_path, monkeypatch):
    repo, s = _replay_repo(make_repo)
    meta = tmp_path / "repos.yaml"
    meta.write_text(yaml.safe_dump({"o/proj": {"spdx": "MIT", "local": "proj", "github_maintained": True}}))
    monkeypatch.chdir(REPO_ROOT)
    from ci_policy_bench.pipeline import _load_meta
    from ci_policy_bench.replay import score_replay, stage_replay
    cfg = _replay_cfg(tmp_path, repo, s["c3"], meta)
    run = stage_replay(cfg, _load_meta(meta))
    prs = read_jsonl(run / "prs.jsonl")
    assert sorted(p["head"] for p in prs) == sorted([s["c1"], s["c2"], s["c3"]])
    assert read_json(run / "plan.json")["skipped_repos"] == {"o/gone": "no_repo_metadata"}
    new = read_jsonl(run / "new_alerts.jsonl")
    assert [(a["pr"].split("@")[1], a["start"]) for a in new] == [(s["c2"][:12], 4)]  # only the added eval
    doc = read_json(score_replay(run))
    g = doc["policies"]["grep:all"]
    assert g["n_prs"] == 3 and g["block_rate"]["est"] == pytest.approx(1 / 3)
    assert g["alerts_per_pr"]["median"] == 0 and g["fbr"] is None and "none" in g["labels"]
    sup = doc["suppressions"]["o/proj"]
    assert sup["counts"]["bandit"] == 1 and sup["counts"]["semgrep"] == 1
    assert sup["by_rule"]["semgrep"] == {"r.a": 1} and sup["by_rule"]["bandit"] == {"B602": 1}
    first = (run / "friction.json").read_bytes()
    score_replay(run)
    assert (run / "friction.json").read_bytes() == first
    assert "No labels exist yet" in (run / "report.md").read_text()


def test_fbr_with_labels_and_stratified_precision():
    prs = [{"pr": "p1", "project": "a"}, {"pr": "p2", "project": "b"}]
    a1 = {"pr": "p1", "tool": "t", "rule": "r", "path": "x.py", "start": 1, "end": 1, "severity": "high", "cwes": []}
    a2 = {"pr": "p2", "tool": "t", "rule": "r", "path": "y.py", "start": 1, "end": 1, "severity": "high", "cwes": []}
    pol = build_policies([{"id": "p", "tools": ["t"]}], {"t"})
    runs = [{"pr": "p1", "role": "head", "tool": "t", "status": "ok"}]
    labels = {"p1|t|r|x.py|1|1": "TP-sec", "p2|t|r|y.py|1|1": "FP"}
    r = score_friction(prs, [a1, a2], runs, pol, labels, B=20, seed=1)["p"]
    assert r["block_rate"]["est"] == 1.0 and r["fbr"]["est"] == pytest.approx(0.5)
    assert r["fb_per_100"]["est"] == pytest.approx(50)
    assert r["block_precision"]["est"] == pytest.approx(0.5)
    assert stratified_precision([a1], {})["unlabelled_strata"] == ["t|high|python"]
    failed = score_friction(prs, [a1, a2], runs + [{"pr": "p2", "role": "base", "tool": "t", "status": "fail"}],
                            pol, None, B=20, seed=1)["p"]
    assert failed["n_prs"] == 1 and failed["n_excluded_failed"] == 1


def test_triage_form_is_blinded_and_labels_round_trip(make_repo, tmp_path, monkeypatch):
    repo, s = _replay_repo(make_repo)
    meta = tmp_path / "repos.yaml"
    meta.write_text(yaml.safe_dump({"o/proj": {"spdx": "MIT", "local": "proj", "github_maintained": True}}))
    monkeypatch.chdir(REPO_ROOT)
    from ci_policy_bench import triage
    from ci_policy_bench.pipeline import _load_meta
    from ci_policy_bench.replay import score_replay, stage_replay
    run = stage_replay(_replay_cfg(tmp_path, repo, s["c3"], meta), _load_meta(meta))
    info = triage.sample(run, tmp_path / "t", n_per_stratum=5, seed=1)
    assert info["items"] == 1
    rows = list(csv.DictReader((tmp_path / "t/form.csv").open()))
    assert set(rows[0]) == {"item", "path", "line", "claimed_weakness", "label", "note"}
    form_text = (tmp_path / "t/form.csv").read_text()
    for hidden in ("grep", "py.eval", "high", "head", "base"):
        assert hidden not in form_text
    assert "CWE-" not in form_text and rows[0]["line"] == "4"  # start line only, no CWE list (MJ-01)
    ctx = (tmp_path / "t/context" / f"{rows[0]['item']}.txt").read_text()
    assert "> " in ctx and "eval(w)" in ctx
    rows[0]["label"] = "FP"
    with (tmp_path / "filled.csv").open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    n = triage.import_labels(tmp_path / "filled.csv", tmp_path / "t/key.jsonl", "R1", tmp_path / "l.jsonl")
    assert n == 1
    doc = read_json(score_replay(run, tmp_path / "l.jsonl"))
    assert doc["policies"]["grep:all"]["fbr"]["est"] == 1.0
    assert doc["labels"] == {"n_labelled": 1, "n_double": 0, "double_share": 0.0, "preliminary": True}
    rows[0]["label"] = "maybe"
    with (tmp_path / "bad.csv").open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    with pytest.raises(CpbError, match="not in"):
        triage.import_labels(tmp_path / "bad.csv", tmp_path / "t/key.jsonl", "R1", tmp_path / "l2.jsonl")


def test_replay_marks_tools_for_absent_languages_not_applicable(make_repo, tmp_path, monkeypatch):
    """A tool for a language the snapshot does not contain is `na`, not a
    failure that drops the PR (JS CodeQL on a Python repo, 2026-11-30)."""
    repo, s = _replay_repo(make_repo)
    meta = tmp_path / "repos.yaml"
    meta.write_text(yaml.safe_dump({"o/proj": {"spdx": "MIT", "local": "proj", "github_maintained": True}}))
    monkeypatch.chdir(REPO_ROOT)
    from ci_policy_bench.pipeline import _load_meta
    from ci_policy_bench.replay import score_replay, stage_replay
    cfg = _replay_cfg(tmp_path, repo, s["c3"], meta)
    cfg["tools"].append({"id": "js-only", "adapter": "grep", "languages": ["javascript", "typescript"],
                         "patterns": ["specs/grep-baseline/javascript.yaml"]})
    cfg["policies"].append({"id": "js:all", "tools": ["js-only"]})
    run = stage_replay(cfg, _load_meta(meta))
    runs = [r for r in read_jsonl(run / "runs.jsonl") if r["tool"] == "js-only"]
    assert runs and all(r["status"] == "na" for r in runs)
    doc = read_json(score_replay(run))
    assert doc["policies"]["js:all"]["n_excluded_failed"] == 0


def test_mj01_claimed_weakness_does_not_reveal_the_tool(tmp_path, monkeypatch):
    """Review MJ-01: CodeQL tags path injection 22,23,36,73,99 and Semgrep
    only 22; the form must show the same phrase for both, and no CWE list
    or span length."""
    monkeypatch.chdir(REPO_ROOT)
    from ci_policy_bench.triage import blinded_weakness, load_categories
    cats, fallback = load_categories()
    codeql = blinded_weakness([22, 23, 36, 73, 99], cats, fallback)
    semgrep = blinded_weakness([22], cats, fallback)
    assert codeql == semgrep == "path traversal / unsafe file access"
    assert blinded_weakness([94, 95, 116], cats, fallback) == blinded_weakness([95], cats, fallback)
    assert blinded_weakness([], cats, fallback) == "other weakness"
    assert "CWE" not in codeql


def _blocked_pool(n_pr=12, per_pr=2):
    """12 PRs in 4 projects, 2 blocking alerts each (same rule within a PR)."""
    prs, rows = [], []
    for i in range(n_pr):
        pr = f"p{i}"
        prs.append({"pr": pr, "project": f"proj{i % 4}"})
        for j in range(per_pr):
            rows.append({"pr": pr, "tool": "t", "rule": "r", "path": f"f{i}.py", "start": j + 1, "end": j + 1,
                         "severity": "high", "cwes": []})
    return prs, rows


def test_mj02_fbr_imputation_rubin_interval_and_variants():
    """Review MJ-02: partial labels exercise imputation; FBR has a Rubin
    interval; NB and (PR, rule) variants and degeneracy are reported."""
    prs, rows = _blocked_pool()
    pol = build_policies([{"id": "p", "tools": ["t"]}], {"t"})
    runs = [{"pr": p["pr"], "role": "head", "tool": "t", "status": "ok"} for p in prs]
    from ci_policy_bench.scoring.friction import alert_key, degeneracy
    labels = {}
    for i, a in enumerate(rows[:8]):  # 8 of 24 alerts labelled: 4 PRs fully
        labels[alert_key(a["pr"], a)] = ["FP", "NB", "TP-sec", "FP"][i % 4]
    r = score_friction(prs, rows, runs, pol, labels, B=50, seed=3)["p"]
    f = r["fbr"]
    assert f["imputations"] == 50 and f["between_var"] > 0  # unlabelled alerts were imputed
    assert 0 <= f["ci"][0] <= f["est"] <= f["ci"][1] <= 1 and f["ci"][0] < f["ci"][1]
    assert r["fbr_nb"]["est"] < f["est"]  # NB counted as justified lowers FBR
    assert r["fbr_by_pr_rule"]["est"] is not None
    assert r["block_precision_nb"]["est"] > r["block_precision"]["est"]
    d = degeneracy({"p": r})
    assert d["evaluable"] and d["degenerate"] is (f["ci"][0] > 0.9)
    assert score_friction(prs, rows, runs, pol, labels, B=50, seed=3)["p"] == r  # seeded, deterministic


def test_mj02_double_label_share_and_agreement_coverage(tmp_path):
    from ci_policy_bench.triage import agree, label_stats
    from ci_policy_bench.util import write_jsonl
    a = [{"item": f"T{i}", "key": f"k{i}", "label": "FP", "rater": "R1"} for i in range(10)]
    b = [{"item": f"T{i}", "key": f"k{i}", "label": "FP" if i else "NB", "rater": "R2"} for i in range(3)]
    write_jsonl(tmp_path / "a.jsonl", a)
    write_jsonl(tmp_path / "b.jsonl", b)
    write_jsonl(tmp_path / "ab.jsonl", a + b)
    st = label_stats(tmp_path / "ab.jsonl")
    assert st == {"n_labelled": 10, "n_double": 3, "double_share": 0.3, "preliminary": False}
    assert label_stats(tmp_path / "a.jsonl")["preliminary"] is True
    g = agree(tmp_path / "a.jsonl", tmp_path / "b.jsonl")
    assert (g["n_common"], g["only_a"], g["only_b"], g["coverage"]) == (3, 7, 0, 0.3)


def test_mn04_suppression_mining_uses_comments_only(make_repo):
    """Review MN-04: comma lists, '#nosec' inside strings, JS block comments,
    and codeql[...] / lgtm[...] markers."""
    from ci_policy_bench.replay import suppressions
    py = ('url = "http://h/#nosec"  # nosemgrep: rule-a, rule-b\n'
          'x = run(y)  # nosec B602, B607\n'
          's = """\n# nosec inside a docstring\n"""\n'
          'z = 1  # lgtm[py/unused-import]\n')
    js = ('const u = "// nosemgrep";\n/*\n  nosemgrep: js.rule-c\n*/\nf(); // codeql[js/xss]\n'
          "const t = `/* nosemgrep */`;\n")
    repo, s = make_repo("supp", [{"id": "c0", "date": "2025-01-01T00:00:00Z",
                                 "files": {"a.py": py, "b.js": js}}])
    r = suppressions(repo, s["c0"], {"python", "javascript"})
    assert r["counts"] == {"semgrep": 2, "bandit": 1, "codeql": 2, "gosec": 0}
    assert r["by_rule"]["semgrep"] == {"js.rule-c": 1, "rule-a": 1, "rule-b": 1}
    assert r["by_rule"]["bandit"] == {"B602": 1, "B607": 1}
    assert r["by_rule"]["codeql"] == {"js/xss": 1, "py/unused-import": 1}


def test_mn11_merges_mode_uses_the_first_parent_as_base(make_repo):
    """Review MN-11: `merges` mode (used for GitPython and guarddog) had no test."""
    from ci_policy_bench.fixtures import IDENTITY
    from ci_policy_bench.replay import landing_points
    from ci_policy_bench.util import git
    repo, s = make_repo("m", [{"id": "c0", "date": "2025-01-01T00:00:00Z", "files": {"a.py": "1\n"}}])
    env = {"GIT_AUTHOR_NAME": IDENTITY, "GIT_AUTHOR_EMAIL": "", "GIT_COMMITTER_NAME": IDENTITY,
           "GIT_COMMITTER_EMAIL": "", "GIT_AUTHOR_DATE": "2025-02-01T00:00:00Z",
           "GIT_COMMITTER_DATE": "2025-02-01T00:00:00Z"}
    git(repo, "checkout", "-q", "-b", "feature")
    (repo / "b.py").write_text("2\n")
    git(repo, "add", "b.py")
    git(repo, "commit", "-q", "-m", "feature", env=env)
    feature = git(repo, "rev-parse", "HEAD").strip()
    git(repo, "checkout", "-q", "main")
    (repo / "c.py").write_text("3\n")
    git(repo, "add", "c.py")
    git(repo, "commit", "-q", "-m", "main work", env=env)
    main_tip = git(repo, "rev-parse", "HEAD").strip()
    env.update(GIT_AUTHOR_DATE="2025-03-01T00:00:00Z", GIT_COMMITTER_DATE="2025-03-01T00:00:00Z")
    git(repo, "merge", "-q", "--no-ff", "-m", "merge feature", "feature", env=env)
    merge = git(repo, "rev-parse", "HEAD").strip()
    pts = landing_points(repo, merge, "2025-01-15", "2025-12-31", "merges")
    assert pts == [(main_tip, merge)]  # base = first parent, not the feature tip
    assert feature not in {b for b, _ in pts}
    fp = landing_points(repo, merge, "2025-01-15", "2025-12-31", "first_parent")
    assert [h for _, h in fp] == [merge, main_tip]


def test_mn11_agreement_matches_a_published_worked_example():
    """Review MN-11: expected values from the standard worked example of
    Cohen's kappa (50 items; yes/yes 20, yes/no 5, no/yes 10, no/no 15:
    p_o = 0.70, p_e = 0.50, kappa = 0.40), not recomputed from the formula."""
    a = ["Y"] * 25 + ["N"] * 25
    b = ["Y"] * 20 + ["N"] * 5 + ["Y"] * 10 + ["N"] * 15
    r = agreement(a, b, ["Y", "N"])
    assert r["observed"] == pytest.approx(0.70)
    assert r["kappa"] == pytest.approx(0.40)
    assert r["pabak"] == pytest.approx(0.40)  # 2 * 0.70 - 1
    assert r["ac1"] == pytest.approx(0.4059, abs=1e-4)  # (0.70 - 0.495) / 0.505
