"""Build the benchmark summary that `cpb advise` ships (resources/benchmark-summary.json).

    cpb bench-summary --e1 results/<v0.3-recall run> --e2 python=results/<owasp-python run> \
        --e2 java=results/<owasp-java run> --out src/ci_policy_bench/resources/benchmark-summary.json

Only aggregate numbers go in: per policy E1 Recall_loc / Recall_fix / RAR with
their 95% project-cluster bootstrap intervals, per-language recall (JS and TS
pooled as "javascript": E1 targets are labelled by their dominant language
and TypeScript alone is a small group), and E2 Score / average TPR / FPR per
benchmark language. No code, no alerts, no CVE list.
"""

from __future__ import annotations

from pathlib import Path

from . import __version__
from .util import CpbError, read_json, write_json


def _lang_group(lang: str | None) -> str:
    return "javascript" if lang in ("javascript", "typescript") else (lang or "unknown")


def e1_summary(run_dir: Path) -> dict:
    run_dir = Path(run_dir)
    s = read_json(run_dir / "scores.json")
    man = read_json(run_dir / "manifest.json")
    pols = {}
    for pid, m in s["policies"].items():
        groups: dict[str, dict] = {}
        for lg, c in m["by_language"].items():
            g = groups.setdefault(_lang_group(lg), {"n": 0, "det_loc": 0.0, "det_fix": 0.0})
            g["n"] += c["n"]
            g["det_loc"] += c["recall_loc"] * c["n"]
            g["det_fix"] += c["recall_fix"] * c["n"]
        pols[pid] = {
            "n": m["n"], "n_failed": m["n_failed"],
            "recall_loc": m["recall_loc"]["est"], "recall_loc_ci": m["recall_loc"]["ci"],
            "recall_fix": m["recall_fix"]["est"], "recall_fix_ci": m["recall_fix"]["ci"],
            "rar": m["rar"]["est"], "rar_ci": m["rar"]["ci"],
            "chance_recall_loc": m["chance_recall_loc"].get(s["matching"]["loc"]),
            "by_language": {g: {"n": v["n"], "recall_loc": round(v["det_loc"] / v["n"], 6),
                                "recall_fix": round(v["det_fix"] / v["n"], 6)}
                            for g, v in sorted(groups.items()) if v["n"]},
        }
        if s.get("repeat") and pid in s["repeat"]["policies"]:
            r = s["repeat"]["policies"][pid]
            pols[pid]["repeat_range"] = {k: [r[k]["min"], r[k]["max"]] for k in ("recall_loc", "recall_fix")}
    return {"run_id": man["run_id"], "repo_commit": man.get("repo_commit"), "n_cves": s["n_cves"],
            "n_projects": s["n_projects"], "matching": s["matching"], "split": s["split"], "policies": pols}


def e2_summary(run_dir: Path) -> dict:
    run_dir = Path(run_dir)
    b = read_json(run_dir / "benchmark.json")
    man = read_json(run_dir / "manifest.json")
    pols = {pid: {k: r.get(k) for k in ("score", "avg_TPR", "avg_FPR", "n_categories_scored")}
            for pid, r in b["policies"].items() if "failed_tools" not in r}
    return {"run_id": man["run_id"], "repo_commit": man.get("repo_commit"), "benchmark": b["benchmark"],
            "policies": pols}


def build(e1: Path | None, e2: dict[str, Path], out: Path) -> dict:
    if e1 is None and not e2:
        raise CpbError("bench-summary needs --e1 and/or --e2 LANG=RUN_DIR")
    doc = {"version": __version__,
           "source": "ci-policy-bench results (README 'v0.3 벤치마크 결과'); pinned tool versions in "
                     "experiments/v0.3-tools.yaml",
           "notes": [("E1 = GHSA fix commits (PyPI, npm), Recall_loc at (func, CWE family) matching; "
                      "not measured on the user's repository") if e1 else
                     "E1 not included in this summary: advise ranks by E2 where E1 is missing",
                     "E2 = OWASP Benchmark Score (100 x mean category Youden J), synthetic test cases"],
           "e1": e1_summary(e1) if e1 else None,
           "e2": {lang: e2_summary(p) for lang, p in sorted(e2.items())}}
    write_json(Path(out), doc)
    return doc
