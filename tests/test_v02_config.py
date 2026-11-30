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
