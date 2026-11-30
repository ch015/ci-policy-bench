"""v0.2 OWASP Benchmark scoring (E2), offline."""

from __future__ import annotations


import pytest

from ci_policy_bench.model import Alert
from ci_policy_bench.scoring.synthetic import load_expected, score
from ci_policy_bench.util import CpbError, read_json

from .conftest import REPO_ROOT




def test_owasp_youden_and_cwe_exceptions(tmp_path):
    csv_ = tmp_path / "exp.csv"
    csv_.write_text("# test name, category, real vulnerability, cwe, Benchmark version: x\n"
                    "BenchmarkTest00001,sqli,true,89\nBenchmarkTest00002,sqli,false,89\n"
                    "BenchmarkTest00003,hash,true,328\nBenchmarkTest00004,hash,false,328\n"
                    "BenchmarkTest00005,hql,true,564\n")
    exp = load_expected(csv_)
    A = lambda tool, n, cwe: Alert(tool, "r", f"testcode/BenchmarkTest0000{n}.py", 1, 1, (cwe,))  # noqa: E731
    alerts = [A("sg", 1, 89), A("sg", 2, 89), A("sg", 3, 327), A("cq", 3, 327), A("sg", 5, 89)]
    fmt = {"sg": "semgrep", "cq": "codeql"}
    s_sg = score([a for a in alerts if a.tool == "sg"], exp, fmt)
    assert s_sg["categories"]["sqli"]["J"] == 0.0  # TPR 1, FPR 1
    assert s_sg["categories"]["hash"]["TPR"] == 0.0  # 327 does not count for Semgrep
    assert s_sg["categories"]["hql"]["TPR"] == 1.0 and s_sg["categories"]["hql"]["J"] is None  # 564 <- 89, no negatives
    s_cq = score([a for a in alerts if a.tool == "cq"], exp, fmt)
    assert s_cq["categories"]["hash"]["J"] == 1.0  # 328 <- 327 for CodeQL
    assert s_cq["n_categories_scored"] == 2 and s_cq["score"] == pytest.approx(50.0)


def test_benchmark_stage_end_to_end_with_grep(make_repo, tmp_path, monkeypatch):
    repo, shas = make_repo("bench", [{"id": "c0", "date": "2023-01-01T00:00:00Z", "files": {
        "expected.csv": "# h\nBenchmarkTest00001,codeinj,true,95\nBenchmarkTest00002,codeinj,false,95\n",
        "testcode/BenchmarkTest00001.py": "x = eval(y)\n",
        "testcode/BenchmarkTest00002.py": "x = 1\n",
        "app.py": "eval(z)\n"}}])
    monkeypatch.chdir(REPO_ROOT)
    from ci_policy_bench.benchmark import score_benchmark, stage_benchmark
    cfg = {"kind": "benchmark", "name": "b", "seed": 1, "workdir": str(tmp_path / "w"),
           "results_dir": str(tmp_path / "res"),
           "benchmark": {"name": "toy", "repo": str(repo), "sha": shas["c0"], "expected": "expected.csv",
                         "testcode": "testcode", "language": "python"},
           "tools": [{"id": "g", "adapter": "grep", "patterns": ["specs/grep-baseline/python.yaml"]}],
           "policies": [{"id": "grep:all", "tools": ["g"]}]}
    run = stage_benchmark(cfg)
    doc = read_json(score_benchmark(run))
    r = doc["policies"]["grep:all"]
    assert r["categories"]["codeinj"]["TP"] == 1 and r["categories"]["codeinj"]["TN"] == 1
    assert r["score"] == pytest.approx(100.0) and r["n_alerts"] == 1  # app.py is outside testcode/
    first = (run / "benchmark.json").read_bytes()
    score_benchmark(run)
    assert (run / "benchmark.json").read_bytes() == first
    cfg["benchmark"]["sha"] = "0" * 40
    with pytest.raises(CpbError, match="not found"):
        stage_benchmark(cfg)
