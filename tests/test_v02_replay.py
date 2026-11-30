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
    assert r["block_rate"]["est"] == 1.0 and r["fbr"] == pytest.approx(0.5) and r["fb_per_100"] == pytest.approx(50)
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
    assert set(rows[0]) == {"item", "path", "lines", "claimed_cwe", "label", "note"}
    form_text = (tmp_path / "t/form.csv").read_text()
    for hidden in ("grep", "py.eval", "high", "head", "base"):
        assert hidden not in form_text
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
    assert doc["policies"]["grep:all"]["fbr"] == 1.0
    rows[0]["label"] = "maybe"
    with (tmp_path / "bad.csv").open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    with pytest.raises(CpbError, match="not in"):
        triage.import_labels(tmp_path / "bad.csv", tmp_path / "t/key.jsonl", "R1", tmp_path / "l2.jsonl")


def test_agreement_statistics():
    a = ["TP-sec", "FP", "FP", "NB", "FP", "FP"]
    b = ["TP-sec", "FP", "NB", "NB", "FP", "FP"]
    r = agreement(a, b, ["TP-sec", "FP", "NB"])
    assert r["observed"] == pytest.approx(5 / 6)
    pe = (1 / 6) * (1 / 6) + (4 / 6) * (3 / 6) + (1 / 6) * (2 / 6)
    assert r["kappa"] == pytest.approx((5 / 6 - pe) / (1 - pe))
    assert r["pabak"] == pytest.approx((3 * 5 / 6 - 1) / 2)
    pi = {"TP-sec": 2 / 12, "FP": 7 / 12, "NB": 3 / 12}
    peg = sum(p * (1 - p) for p in pi.values()) / 2
    assert r["ac1"] == pytest.approx((5 / 6 - peg) / (1 - peg))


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
