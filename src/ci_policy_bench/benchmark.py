"""E2: run policies on OWASP Benchmark and score Youden J (DESIGN §6.2, §7.2a, §8.1).

The benchmark repository is GPL and is never copied into this repository:
the user clones it (`cpb fetch benchmark`), the experiment pins its commit
SHA, and only aggregate counts are written to results. Alerts are kept by
test-case name, line and rule id (no code, no messages).
"""

from __future__ import annotations

import shutil
from pathlib import Path

from .config import require_file
from .model import Alert
from .runner import ToolSet, content_run_id, manifest, now_utc
from .scoring.recall import build_policies
from .scoring.synthetic import load_expected, score
from .snapshot import checkout, read_blobs, rev_parse, snapshot_root
from .util import CpbError, read_json, read_jsonl, write_json, write_jsonl


def stage_benchmark(cfg: dict) -> Path:
    b = cfg["benchmark"]
    repo = require_file(b["repo"], "run `cpb fetch benchmark` (see README)")
    sha = str(b["sha"])
    try:
        got = rev_parse(repo, sha)
    except CpbError as exc:
        raise CpbError(f"benchmark commit {sha} not found in {repo}") from exc
    if got != sha:
        raise CpbError(f"benchmark sha must be a full commit id, got {sha!r}")
    tools = ToolSet(cfg)  # pins checked before anything runs
    run_id = content_run_id(cfg, {"benchmark_sha": sha}, tools.fingerprints)
    work = Path(cfg["workdir"])
    out = Path(cfg.get("results_dir", "results")) / run_id
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    started = now_utc()
    snaps, snaps_tmp = snapshot_root(work)
    snap = checkout(repo, sha, snaps / "benchmark")
    load_expected(require_file(snap / b["expected"]))  # fail before running tools if the CSV is missing
    lang = set(b.get("languages") or [b.get("language", "python")])
    try:
        alerts, runs = tools.run_all(snap, work / "sarif", {"sha": sha}, lang)
    finally:
        if snaps_tmp:
            shutil.rmtree(snaps, ignore_errors=True)
    prefix = str(b.get("testcode", "testcode")).rstrip("/") + "/"
    kept = [a for a in alerts if a.path.startswith(prefix)]
    kept.sort(key=lambda a: a.key())
    write_json(out / "experiment.json", {k: v for k, v in cfg.items() if not k.startswith("_")})
    write_jsonl(out / "alerts.jsonl", [a.to_dict() for a in kept])
    write_jsonl(out / "runs.jsonl", [{k: v for k, v in r.items() if k not in ("wall_ms", "cached")} for r in runs])
    write_jsonl(out / "timing.jsonl", [{"tool": r["tool"], "wall_ms": r["wall_ms"], "cached": r.get("cached", False)}
                                       for r in runs])
    write_json(out / "manifest.json", manifest(cfg, run_id, tools.fingerprints, started,
                                               {"benchmark": {"repo_name": b.get("name"), "sha": sha,
                                                              "expected": b["expected"]}}))
    return out


def score_benchmark(run_dir: Path) -> Path:
    run_dir = Path(run_dir)
    require_file(run_dir / "manifest.json", "the run is incomplete; rerun `cpb benchmark`")
    cfg = read_json(run_dir / "experiment.json")
    b = cfg["benchmark"]
    # the expected-results CSV is read from the pinned commit, not a working copy
    text = read_blobs(Path(b["repo"]), b["sha"], [b["expected"]]).get(b["expected"])
    if text is None:
        raise CpbError(f"{b['expected']} not found at {b['sha']}")
    tmp = run_dir / ".expected.csv"
    tmp.write_text(text, encoding="utf-8")
    try:
        expected = load_expected(tmp)
    finally:
        tmp.unlink()
    alerts = [Alert.from_dict(a) for a in read_jsonl(run_dir / "alerts.jsonl")]
    runs = read_jsonl(run_dir / "runs.jsonl")
    failed = {r["tool"] for r in runs if r["status"] not in ("ok", "na")}
    fmt = {t["id"]: t.get("format") or {"semgrep": "semgrep", "codeql": "codeql", "bandit": "bandit"}.get(
        t["adapter"], "generic") for t in cfg["tools"]}
    policies = build_policies(cfg["policies"], {t["id"] for t in cfg["tools"]})
    res = {}
    for pid, pol in policies.items():
        bad = sorted(set(pol.tools) & failed)
        if bad:
            res[pid] = {"failed_tools": bad}
            continue
        sel = pol.filter(alerts)
        res[pid] = {"n_alerts": len(sel), **score(sel, expected, fmt)}
    doc = {"benchmark": {"name": b.get("name"), "sha": b["sha"], "n_tests": len(expected),
                         "n_real": sum(1 for e in expected.values() if e["real"])},
           "matching": "test-case file + CWE (564<-89; 328<-327 for CodeQL), DESIGN §6.2",
           "policies": res}
    write_json(run_dir / "benchmark.json", doc)
    (run_dir / "report.md").write_text(render(doc, cfg, run_dir), encoding="utf-8")
    return run_dir / "benchmark.json"


def _p(x):
    return "—" if x is None else f"{100 * x:.1f}%"


def render(doc: dict, cfg: dict, run_dir: Path | None = None) -> str:
    from .runner import provenance_line
    b = doc["benchmark"]
    lines = [f"# ci-policy-bench benchmark report: {cfg['name']}", "",
             *([provenance_line(run_dir)] if run_dir else []),
             f"- Benchmark: {b['name']} @ `{b['sha']}`, test cases: {b['n_tests']} (real vulnerabilities: {b['n_real']})",
             f"- Matching: {doc['matching']}", "- Score = 100 × mean over categories of J = TPR − FPR "
             "(point estimates; no CI in v0.2)", "",
             "| policy | alerts in test cases | categories | avg TPR | avg FPR | Score (Youden ×100) |",
             "|---|---|---|---|---|---|"]
    for pid, r in doc["policies"].items():
        if "failed_tools" in r:
            lines.append(f"| `{pid}` | failed: {', '.join(r['failed_tools'])} | | | | |")
            continue
        sc = "—" if r["score"] is None else f"{r['score']:.1f}"
        lines.append(f"| `{pid}` | {r['n_alerts']} | {r['n_categories_scored']} | {_p(r['avg_TPR'])} | "
                     f"{_p(r['avg_FPR'])} | {sc} |")
    cats = sorted({c for r in doc["policies"].values() for c in r.get("categories", {})})
    pols = [p for p, r in doc["policies"].items() if "categories" in r]
    if pols:
        lines += ["", "## Youden J by category", "", "| category (CWE) | " + " | ".join(f"`{p}`" for p in pols) + " |",
                  "|---|" + "---|" * len(pols)]
        for c in cats:
            cwe = next(doc["policies"][p]["categories"][c]["cwe"] for p in pols if c in doc["policies"][p]["categories"])
            cells = []
            for p in pols:
                k = doc["policies"][p]["categories"].get(c)
                cells.append("—" if not k or k["J"] is None else
                             f"{k['J']:+.2f} (TPR {_p(k['TPR'])}, FPR {_p(k['FPR'])})")
            lines.append(f"| {c} ({cwe}) | " + " | ".join(cells) + " |")
    lines.append("")
    return "\n".join(lines)
