"""v0.2 experiment kinds/includes, select limit and parallel determinism."""

from __future__ import annotations

from pathlib import Path

import pytest

from ci_policy_bench.config import load_experiment
from ci_policy_bench.util import CpbError, read_json, read_jsonl

from .conftest import REPO_ROOT




def test_experiment_include_and_kinds(tmp_path):
    (tmp_path / "tools.yaml").write_text("tools: [{id: g, adapter: grep, patterns: []}]\npolicies: [{id: p, tools: [g]}]\n")
    (tmp_path / "e.yaml").write_text(f"kind: benchmark\nname: n\nseed: 1\nworkdir: w\nbenchmark: {{}}\n"
                                     f"include: [{tmp_path / 'tools.yaml'}]\n")
    cfg = load_experiment(tmp_path / "e.yaml")
    assert cfg["tools"][0]["id"] == "g" and "include" not in cfg
    (tmp_path / "bad.yaml").write_text("kind: nope\nname: n\n")
    with pytest.raises(CpbError, match="unknown experiment kind"):
        load_experiment(tmp_path / "bad.yaml")
    (tmp_path / "r.yaml").write_text("kind: replay\nname: n\nseed: 1\nworkdir: w\ntools: []\npolicies: []\n")
    with pytest.raises(CpbError, match="missing keys"):
        load_experiment(tmp_path / "r.yaml")


def test_parallel_recall_run_is_byte_identical(tmp_path, monkeypatch):
    """`parallel` must not change scores (DESIGN §10.4)."""
    monkeypatch.chdir(REPO_ROOT)
    from ci_policy_bench.pipeline import stage_score, stage_tools
    outs = []
    for par in (1, 3):
        cfg = load_experiment(Path("examples/sample/experiment.yaml"))
        cfg.update(workdir=str(tmp_path / f"w{par}"), results_dir=str(tmp_path / f"r{par}"),
                   repo_root=str(tmp_path / f"repos{par}"), parallel=par)
        run = stage_tools(cfg)
        outs.append((run.name, (Path(stage_score(run))).read_bytes()))
    assert outs[0] == outs[1]


def test_select_limit_is_a_seeded_subset(tmp_path, monkeypatch):
    monkeypatch.chdir(REPO_ROOT)
    from ci_policy_bench.pipeline import stage_select
    picks = []
    for i in range(2):
        cfg = load_experiment(Path("examples/sample/experiment.yaml"))
        cfg.update(workdir=str(tmp_path / f"w{i}"), repo_root=str(tmp_path / f"r{i}"))
        cfg["select"] = dict(cfg["select"], limit=3)
        stage_select(cfg)
        sel = read_json(tmp_path / f"w{i}/select.json")["attrition"]
        picks.append([t["cve_id"] for t in read_jsonl(tmp_path / f"w{i}/targets.jsonl")])
        assert sel["selected"] == 3 and sel["over_limit"] >= 1
    assert picks[0] == picks[1] and picks[0] == sorted(picks[0])


def test_mn12_limit_subset_depends_on_the_seed(tmp_path, monkeypatch):
    """Review MN-12: the old assertion could not tell a seeded draw from the
    first N ids. Different seeds must give different subsets, and at least
    one subset must differ from the alphabetical first N."""
    monkeypatch.chdir(REPO_ROOT)
    from ci_policy_bench.pipeline import stage_select
    picks = {}
    for seed in range(1, 7):
        cfg = load_experiment(Path("examples/sample/experiment.yaml"))
        cfg.update(seed=seed, workdir=str(tmp_path / f"w{seed}"), repo_root=str(tmp_path / f"r{seed}"))
        full = dict(cfg["select"])
        cfg["select"] = dict(full, limit=3)
        stage_select(cfg)
        picks[seed] = tuple(t["cve_id"] for t in read_jsonl(tmp_path / f"w{seed}/targets.jsonl"))
    cfg = load_experiment(Path("examples/sample/experiment.yaml"))
    cfg.update(workdir=str(tmp_path / "wall"), repo_root=str(tmp_path / "rall"))
    stage_select(cfg)
    first3 = tuple(sorted(t["cve_id"] for t in read_jsonl(tmp_path / "wall/targets.jsonl"))[:3])
    assert len(set(picks.values())) > 1
    assert any(p != first3 for p in picks.values())


def test_mn01_run_id_and_report_track_the_code(tmp_path, monkeypatch):
    """Review MN-01: run ids hashed config, tools and __version__ only, so a
    code change overwrote results/<run_id>; reports did not show the commit."""
    monkeypatch.chdir(REPO_ROOT)
    import ci_policy_bench.runner as runner
    from ci_policy_bench.pipeline import stage_score, stage_tools
    from ci_policy_bench.report import write_report
    ids = []
    for fp in (None, "f" * 64):
        if fp:
            monkeypatch.setattr(runner, "_CODE_FP", fp)
        cfg = load_experiment(Path("examples/sample/experiment.yaml"))
        cfg.update(workdir=str(tmp_path / "w"), results_dir=str(tmp_path / "r"), repo_root=str(tmp_path / "repos"))
        run = stage_tools(cfg)
        ids.append(run.name)
    assert ids[0] != ids[1]
    stage_score(run)
    text = write_report(run).read_text()
    assert "cpb source sha256 `ffffffffffff`" in text and "- Code: commit" in text


def test_mn02_degenerate_intervals_are_shown_as_exact_intervals(tmp_path, monkeypatch):
    """Review MN-02: with 3 projects the bootstrap gives [0.0%, 0.0%] or other
    degenerate intervals; the report shows Clopper-Pearson (CP) instead."""
    monkeypatch.chdir(REPO_ROOT)
    from ci_policy_bench.pipeline import stage_score, stage_tools
    from ci_policy_bench.report import write_report
    cfg = load_experiment(Path("examples/sample/experiment.yaml"))
    cfg.update(workdir=str(tmp_path / "w"), results_dir=str(tmp_path / "r"), repo_root=str(tmp_path / "repos"))
    run = stage_tools(cfg)
    stage_score(run)
    row = next(l for l in write_report(run).read_text().splitlines() if l.startswith("| `grep:all` | 7 | 0 / 0"))
    assert "85.7% [42.1%, 99.6%] CP" in row and "0.0% [0.0%, 9.2%]" not in row
    assert "[0.0%, 0.0%]" not in row  # Recall_fix^pre 0/7 -> CP [0.0%, 41.0%]
    from ci_policy_bench.scoring.friction import score_friction
    from ci_policy_bench.scoring.recall import build_policies
    prs = [{"pr": f"p{i}", "project": f"q{i % 2}"} for i in range(5)]
    r = score_friction(prs, [], [], build_policies([{"id": "p", "tools": ["t"]}], {"t"}), None, B=20, seed=1)["p"]
    assert r["block_rate"]["ci"] == [0.0, 0.0] and r["block_rate"]["cp_ci"][1] > 0.4


def test_mn01_dirty_means_modified_tracked_files(make_repo):
    """Untracked run logs made a clean checkout look unpublishable; a modified
    tracked file must still count."""
    from ci_policy_bench.runner import repo_dirty
    repo, _ = make_repo("d", [{"id": "c0", "date": "2025-01-01T00:00:00Z", "files": {"a.py": "1\n"}}])
    (repo / "e1.log").write_text("log\n")
    assert repo_dirty(repo) is False
    (repo / "a.py").write_text("2\n")
    assert repo_dirty(repo) is True
