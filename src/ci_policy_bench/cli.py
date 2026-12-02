"""Command line: cpb select | run | score | report | ingest | sample | meta | fetch | triage | fixtures."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .config import load_experiment
from .util import CpbError, read_jsonl, write_jsonl


def _cmd_select(a):
    cfg = load_experiment(a.experiment)
    from .pipeline import stage_select
    p = stage_select(cfg)
    print(f"targets: {p} ({len(read_jsonl(p))} selected)")


def _cmd_run(a):
    cfg = load_experiment(a.experiment)
    kind = cfg.get("kind", "recall")
    if kind == "benchmark":
        from .benchmark import score_benchmark, stage_benchmark
        run_dir = stage_benchmark(cfg)
        print(f"run: {run_dir}")
        print(f"scores: {score_benchmark(run_dir)}")
        print(f"report: {run_dir / 'report.md'}")
        return
    if kind == "replay":
        from .pipeline import _load_meta
        from .replay import score_replay, stage_replay
        run_dir = stage_replay(cfg, _load_meta(Path(cfg["repos_meta"])))
        print(f"run: {run_dir}")
        print(f"scores: {score_replay(run_dir, Path(a.labels) if a.labels else None)}")
        print(f"report: {run_dir / 'report.md'}")
        return
    from .pipeline import stage_score, stage_select, stage_tools
    from .report import write_report
    if a.stage in ("all", "select"):
        stage_select(cfg)
        if a.stage == "select":
            return
    run_dir = stage_tools(cfg)
    print(f"run: {run_dir}")
    if a.stage == "all":
        stage_score(run_dir)
        rep = write_report(run_dir)
        print(f"scores: {run_dir / 'scores.json'}")
        print(f"report: {rep}")


def _cmd_score(a):
    from .util import read_json
    run_dir = Path(a.run_dir)
    kind = read_json(run_dir / "manifest.json").get("kind", "recall") if (run_dir / "manifest.json").exists() else "recall"
    if kind == "benchmark":
        from .benchmark import score_benchmark
        print(f"scores: {score_benchmark(run_dir)}")
    elif kind == "replay":
        from .replay import score_replay
        print(f"scores: {score_replay(run_dir, Path(a.labels) if a.labels else None)}")
    else:
        from .pipeline import stage_score
        print(f"scores: {stage_score(run_dir)}")


def _cmd_report(a):
    from .report import write_report
    print(f"report: {write_report(Path(a.run_dir))}")


def _cmd_ingest(a):
    if a.source == "cvefixes":
        if not a.db:
            raise CpbError("ingest cvefixes needs --db")
        from .targets import ingest_cvefixes
        rows = ingest_cvefixes(Path(a.db))
    else:
        if not a.root:
            raise CpbError("ingest ghsa needs --root (an advisory-database checkout)")
        from .ghsa import ingest_ghsa
        from .util import write_json
        years = [int(y) for y in a.years.split(",")] if a.years else None
        rows, counts = ingest_ghsa(Path(a.root), a.ecosystems.split(","), years)
        write_json(Path(a.out).with_suffix(".counts.json"), counts)
    write_jsonl(Path(a.out), rows)
    print(f"wrote {len(rows)} rows to {a.out}")


def _cmd_sample(a):
    from .targets import load_list, presample
    from .util import write_json
    rows = read_jsonl(Path(a.dataset))
    out, counts = presample(rows, load_list(Path(a.applicable), "cwes"), a.before, a.per_group, a.seed,
                            max_per_project=a.max_per_project)
    write_jsonl(Path(a.out), out)
    write_json(Path(a.out).with_suffix(".counts.json"), counts)
    print(f"wrote {len(out)} rows to {a.out}: {counts}")


def _cmd_meta(a):
    from .repometa import collect
    rows = read_jsonl(Path(a.dataset))
    doc = collect([r["project"] for r in rows], Path(a.out))
    print(f"wrote metadata for {len(doc['repos'])} repositories to {a.out}")


def _need(a, *names):
    for n in names:
        if not getattr(a, n):
            raise CpbError(f"fetch {a.what} needs --{n.replace('_', '-')}")


def _cmd_fetch(a):
    import yaml
    from .fetch import clone_repo, fetch_codeql, fetch_dataset, fetch_pinned_git
    if a.what == "dataset":
        _need(a, "spec")
        for p in fetch_dataset(Path(a.spec), Path(a.dest)):
            print(f"ok {p}")
    elif a.what == "repos":
        _need(a, "dataset")
        rows = read_jsonl(Path(a.dataset))
        meta = {}
        if a.meta:
            from .pipeline import _load_meta
            meta = _load_meta(Path(a.meta))
        for url in sorted({r["repo_url"] for r in rows}):
            proj = "/".join(url.rstrip("/").split("/")[-2:])
            m = meta.get(proj)
            if a.meta and (m is None or m.get("unavailable") or m.get("is_mirror")
                           or not m.get("github_maintained", True)
                           or (a.max_repo_kb and int(m.get("size_kb") or 0) > a.max_repo_kb)):
                print(f"skip {url} (metadata filter)")
                continue
            name = "__".join(url.rstrip("/").split("/")[-2:])
            try:
                print(f"clone {url} -> {clone_repo(url, Path(a.dest) / name, blobless=not a.full)}")
            except CpbError as exc:
                print(f"fail {url}: {str(exc)[:200]}")
    elif a.what in ("git", "ghsa"):
        _need(a, "spec")
        spec = yaml.safe_load(Path(a.spec).read_text(encoding="utf-8"))
        p = fetch_pinned_git(spec["url"], Path(a.dest), spec["commit"], spec.get("sparse"))
        print(f"ok {p} @ {spec['commit']}")
    elif a.what == "tool":
        _need(a, "spec")
        from .fetch import fetch_tool
        print(f"ok {fetch_tool(Path(a.spec), Path(a.dest), a.platform)}")
    elif a.what == "codeql":
        _need(a, "spec", "platform")
        print(f"ok {fetch_codeql(Path(a.spec), Path(a.dest), a.accept_codeql_terms, a.platform)}")


def _cmd_triage(a):
    import json
    from . import triage
    if a.action == "sample":
        print(json.dumps(triage.sample(Path(a.target), Path(a.out), a.n_per_stratum, a.seed), indent=1))
    elif a.action == "import":
        if not (a.key and a.rater and a.out):
            raise CpbError("triage import needs --key, --rater and --out")
        print(f"imported {triage.import_labels(Path(a.target), Path(a.key), a.rater, Path(a.out))} labels")
    else:
        if not a.other:
            raise CpbError("triage agree needs two label files")
        print(json.dumps(triage.agree(Path(a.target), Path(a.other)), indent=1))


def _cmd_fixtures(a):
    from .fixtures import build_from_recipe
    out = build_from_recipe(Path(a.recipe), Path(a.out))
    for repo, shas in out.items():
        print(f"{repo}: {len(shas)} commits")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="cpb", description="ci-policy-bench")
    p.add_argument("--version", action="version", version=f"cpb {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("select", help="select CVE targets (filters, split, holdout)")
    s.add_argument("experiment")
    s.set_defaults(fn=_cmd_select)

    s = sub.add_parser("run", help="run an experiment (recall: select -> tools -> score -> report; "
                                   "benchmark: OWASP Benchmark; replay: PR replay)")
    s.add_argument("experiment")
    s.add_argument("--stage", choices=["all", "select", "tools"], default="all", help="recall experiments only")
    s.add_argument("--labels", help="replay: triage labels JSONL (cpb triage import)")
    s.set_defaults(fn=_cmd_run)

    s = sub.add_parser("score", help="compute metrics for a run directory")
    s.add_argument("run_dir")
    s.add_argument("--labels", help="replay: triage labels JSONL")
    s.set_defaults(fn=_cmd_score)

    s = sub.add_parser("report", help="write report.md for a scored run directory")
    s.add_argument("run_dir")
    s.set_defaults(fn=_cmd_report)

    s = sub.add_parser("ingest", help="CVEfixes SQLite or GHSA checkout -> allowlisted dataset JSONL")
    s.add_argument("source", choices=["cvefixes", "ghsa"])
    s.add_argument("--db", help="cvefixes: CVEfixes.db")
    s.add_argument("--root", help="ghsa: advisory-database checkout (cpb fetch ghsa)")
    s.add_argument("--ecosystems", default="PyPI,npm", help="ghsa: comma-separated OSV ecosystems")
    s.add_argument("--years", help="ghsa: comma-separated advisory years (directory names)")
    s.add_argument("--out", required=True)
    s.set_defaults(fn=_cmd_ingest)

    s = sub.add_parser("sample", help="metadata-only seeded pre-sample per ecosystem (before cloning)")
    s.add_argument("--dataset", required=True)
    s.add_argument("--out", required=True)
    s.add_argument("--per-group", type=int, required=True)
    s.add_argument("--seed", type=int, required=True)
    s.add_argument("--before", default="2026-01-01", help="holdout cut-off: keep CVEs published before this")
    s.add_argument("--applicable", default="specs/cwe/sast-applicable.yaml")
    s.add_argument("--max-per-project", type=int, default=1,
                   help="at most this many CVEs per project (0 = no cap; default 1)")
    s.set_defaults(fn=_cmd_sample)

    s = sub.add_parser("meta", help="network: repository metadata from the GitHub API (GITHUB_TOKEN)")
    s.add_argument("what", choices=["repos"])
    s.add_argument("--dataset", required=True)
    s.add_argument("--out", required=True)
    s.set_defaults(fn=_cmd_meta)

    s = sub.add_parser("fetch", help="network: datasets (checksum-verified), repos, pinned git sources, CodeQL")
    s.add_argument("what", choices=["dataset", "repos", "git", "ghsa", "codeql", "tool"])
    s.add_argument("--spec", help="spec YAML (specs/datasets/*.yaml, specs/sources/*.yaml, specs/tools/*.yaml)")
    s.add_argument("--dataset", help="repos: dataset JSONL with repo_url")
    s.add_argument("--meta", help="repos: skip repositories filtered by this repos.yaml")
    s.add_argument("--max-repo-kb", type=int, help="repos: skip repositories larger than this (GitHub size)")
    s.add_argument("--full", action="store_true", help="repos: full clone instead of blobless")
    s.add_argument("--platform", help="codeql: bundle platform key, e.g. linux-arm64, linux64, osx64; "
                        "tool: osx-arm64, osx-x86_64, linux-arm64, linux-x86_64 (default: this machine)")
    s.add_argument("--accept-codeql-terms", action="store_true",
                   help="codeql: confirm you read and accept the GitHub CodeQL Terms and Conditions")
    s.add_argument("--dest", required=True)
    s.set_defaults(fn=_cmd_fetch)

    s = sub.add_parser("triage", help="blinded human triage: sample a form, import labels, agreement")
    s.add_argument("action", choices=["sample", "import", "agree"])
    s.add_argument("target", help="sample: replay run dir; import: filled form.csv; agree: labels A")
    s.add_argument("other", nargs="?", help="agree: labels B")
    s.add_argument("--out", help="sample: output dir; import: labels JSONL")
    s.add_argument("--n-per-stratum", type=int, default=96)
    s.add_argument("--seed", type=int, default=20261130)
    s.add_argument("--key", help="import: key.jsonl written by sample")
    s.add_argument("--rater", help="import: pseudonymous rater id")
    s.set_defaults(fn=_cmd_triage)

    s = sub.add_parser("fixtures", help="build synthetic git repositories from a recipe")
    s.add_argument("action", choices=["build"])
    s.add_argument("recipe")
    s.add_argument("--out", required=True)
    s.set_defaults(fn=_cmd_fixtures)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        args.fn(args)
    except CpbError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
