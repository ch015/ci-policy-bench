"""End-to-end run of the synthetic sample, isolated under tmp_path."""

import pytest

from ci_policy_bench import __version__, cli
from ci_policy_bench.config import load_experiment
from ci_policy_bench.cwe import CweMatcher
from ci_policy_bench.pipeline import stage_score, stage_select, stage_tools
from ci_policy_bench.report import write_report
from ci_policy_bench.scoring.recall import Scorer, build_policies
from ci_policy_bench.util import read_json, read_jsonl

from .conftest import REPO_ROOT

SAMPLE = REPO_ROOT / "examples/sample/experiment.yaml"


def sample_cfg(tmp_path, **over):
    cfg = load_experiment(SAMPLE)
    cfg["workdir"] = str(tmp_path / "work")
    cfg["repo_root"] = str(tmp_path / "work/repos")
    cfg["results_dir"] = str(tmp_path / "results")
    cfg["provenance"]["rules_repos"]["syn-pattern"]["path"] = str(tmp_path / "work/repos/syn-rules")
    cfg["bootstrap"] = {"B": 300}
    cfg["permutation"] = {"reps": 50}
    cfg.update(over)
    return cfg


def full_run(cfg):
    stage_select(cfg)
    run_dir = stage_tools(cfg)
    stage_score(run_dir)
    write_report(run_dir)
    return run_dir


@pytest.fixture
def sample_run(tmp_path, monkeypatch):
    monkeypatch.chdir(REPO_ROOT)
    return full_run(sample_cfg(tmp_path))


def test_selection_attrition(sample_run, tmp_path):
    att = read_json(tmp_path / "work/select.json")["attrition"]
    assert att == {"input": 11, "selected": 7, "holdout_sealed": 1, "cwe_not_sast_applicable": 1,
                   "mirror_or_not_github_maintained": 1, "license_not_osi_allowlisted": 1}
    sealed = (tmp_path / "work/holdout.sha256.txt").read_text().split()
    assert len(sealed) == 1 and "SYN-2026-0008" not in sealed[0]


def test_expected_outcomes_and_identity(sample_run):
    s = read_json(sample_run / "scores.json")
    pol = s["policies"]
    for m in pol.values():
        assert m["recall_loc"]["est"] == pytest.approx(m["recall_fix"]["est"] + m["rar"]["est"])
        lo, hi = m["recall_fix"]["ci"]
        assert lo <= m["recall_fix"]["est"] <= hi
    sp = pol["syn-pattern:all"]["counts"]
    # residuals by design: SYN-2023-0002 (shell=True kept) and SYN-2024-0004 (path join kept)
    assert (sp["det_loc"], sp["det_fix"], sp["res"]) == (7, 5, 2)
    assert sp["det_fix_pre"] == 4  # dom-xss rule was added after SYN-2023-0006 was published
    assert sp["leak_flagged"] == 2  # CVE id in a test (0003) and copied code (0005)
    assert pol["syn-pattern:all"]["recall_fix_noleak"]["est"] == pytest.approx(3 / 7, abs=1e-6)
    assert pol["grep:all"]["counts"]["det_fix_pre"] == 0  # patterns written after every CVE
    assert pol["syn-flow:all"]["counts"]["new_in_fix"] == 1  # literal-eval audit rule (G-7 shape)
    assert pol["syn-flow:high"]["by_language"]["javascript"]["recall_fix"] == 0.5
    assert pol["grep:all"]["sensitivity_recall_fix"]["func/strict"] < pol["grep:all"]["sensitivity_recall_fix"]["func/family"]
    for m in pol.values():
        assert m["chance_recall_loc"]["func"] <= m["recall_loc"]["est"]
    assert s["hypotheses"]["H2"]["family_m"] == 3
    assert s["hypotheses"]["H4"]["items"][0]["verdict"] in ("supported", "rejected", "inconclusive")


def test_results_contain_no_code_or_email(sample_run):
    blob = "".join(p.read_text() for p in sample_run.iterdir() if p.is_file())
    for code in ("pickle.loads(raw)", "os.path.join(BASE, name)", "el.innerHTML", "SELECT id, name"):
        assert code not in blob
    assert "@" not in "".join(p.read_text() for p in sample_run.iterdir() if p.name != "manifest.json")


def test_rerun_is_byte_identical(tmp_path, monkeypatch):
    monkeypatch.chdir(REPO_ROOT)
    a = full_run(sample_cfg(tmp_path / "a"))
    b = full_run(sample_cfg(tmp_path / "b"))
    for name in ("scores.json", "report.md", "alerts.jsonl", "runs.jsonl", "born.json"):
        assert (a / name).read_bytes() == (b / name).read_bytes(), name


def test_failures_count_as_misses_and_can_be_excluded(sample_run):
    cfg = read_json(sample_run / "experiment.json")
    runs = read_jsonl(sample_run / "runs.jsonl")
    for r in runs:
        if r["cve_id"] == "SYN-2023-0001" and r["tool"] == "syn-flow" and r["role"] == "post":
            r["status"] = "fail"
    cfg["bootstrap"] = {"B": 50}
    cfg["permutation"] = {"reps": 10}
    cfg["hypotheses"] = {}
    sc = Scorer(read_json(sample_run / "cves.json"), read_jsonl(sample_run / "alerts.jsonl"), runs,
                read_json(sample_run / "born.json"), cfg, CweMatcher(compat=[{94, 95}]))
    pols = build_policies(cfg["policies"], {t["id"] for t in cfg["tools"]})
    m = sc.run({"syn-flow:all": pols["syn-flow:all"]})["policies"]["syn-flow:all"]
    assert m["n_failed"] == 1
    assert m["recall_fix"]["est"] == pytest.approx(6 / 7, abs=1e-6)
    assert m["recall_fix_excl_failed"] == 1.0


def test_report_mentions_synthetic_and_missing_verification(sample_run):
    text = (sample_run / "report.md").read_text()
    assert "Synthetic sample" in text and "no G1 human-verification labels" in text


def test_committed_recorded_sarif_is_up_to_date(tmp_path):
    import importlib.util
    spec = importlib.util.spec_from_file_location("gen_sarif", REPO_ROOT / "examples/sample/gen_sarif.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    for p in mod.generate(tmp_path):
        rel = p.relative_to(tmp_path)
        assert (REPO_ROOT / "examples/sample/sarif" / rel).read_text() == p.read_text(), rel


def test_cli_errors_and_version(tmp_path, capsys):
    assert cli.main(["run", str(tmp_path / "missing.yaml")]) == 2
    assert "experiment file not found" in capsys.readouterr().err
    assert cli.main(["score", str(tmp_path)]) == 2
    with pytest.raises(SystemExit):
        cli.main(["--version"])
    assert f"cpb {__version__}" in capsys.readouterr().out


def test_real_experiment_fails_clearly_without_data(tmp_path, monkeypatch):
    monkeypatch.chdir(REPO_ROOT)
    cfg = load_experiment(REPO_ROOT / "experiments/v0.1-recall.yaml")
    cfg["workdir"] = str(tmp_path / "w")
    from ci_policy_bench.util import CpbError
    with pytest.raises(CpbError, match="required file not found"):
        stage_select(cfg)
