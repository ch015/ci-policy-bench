"""Command line: cpb select | run | score | report | ingest | fetch | fixtures."""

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
    from .pipeline import stage_score
    print(f"scores: {stage_score(Path(a.run_dir))}")


def _cmd_report(a):
    from .report import write_report
    print(f"report: {write_report(Path(a.run_dir))}")


def _cmd_ingest(a):
    from .targets import ingest_cvefixes
    rows = ingest_cvefixes(Path(a.db))
    write_jsonl(Path(a.out), rows)
    print(f"wrote {len(rows)} rows to {a.out}")


def _cmd_fetch(a):
    from .fetch import clone_repo, fetch_dataset
    if a.what == "dataset":
        for p in fetch_dataset(Path(a.spec), Path(a.dest)):
            print(f"ok {p}")
    elif a.what == "repos":
        rows = read_jsonl(Path(a.dataset))
        for url in sorted({r["repo_url"] for r in rows}):
            name = "__".join(url.rstrip("/").split("/")[-2:])
            print(f"clone {url} -> {clone_repo(url, Path(a.dest) / name)}")


def _cmd_fixtures(a):
    from .fixtures import build_from_recipe
    out = build_from_recipe(Path(a.recipe), Path(a.out))
    for repo, shas in out.items():
        print(f"{repo}: {len(shas)} commits")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="cpb", description="ci-policy-bench v0.1")
    p.add_argument("--version", action="version", version=f"cpb {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("select", help="select CVE targets (filters, split, holdout)")
    s.add_argument("experiment")
    s.set_defaults(fn=_cmd_select)

    s = sub.add_parser("run", help="run select -> tools -> score -> report (or one stage)")
    s.add_argument("experiment")
    s.add_argument("--stage", choices=["all", "select", "tools"], default="all")
    s.set_defaults(fn=_cmd_run)

    s = sub.add_parser("score", help="compute metrics and CIs for a run directory")
    s.add_argument("run_dir")
    s.set_defaults(fn=_cmd_score)

    s = sub.add_parser("report", help="write report.md for a scored run directory")
    s.add_argument("run_dir")
    s.set_defaults(fn=_cmd_report)

    s = sub.add_parser("ingest", help="CVEfixes SQLite -> allowlisted dataset JSONL")
    s.add_argument("source", choices=["cvefixes"])
    s.add_argument("--db", required=True)
    s.add_argument("--out", required=True)
    s.set_defaults(fn=_cmd_ingest)

    s = sub.add_parser("fetch", help="network: download datasets (checksum-verified) or clone repos")
    s.add_argument("what", choices=["dataset", "repos"])
    s.add_argument("--spec", help="dataset spec YAML (specs/datasets/*.yaml)")
    s.add_argument("--dataset", help="dataset JSONL with repo_url (for repos)")
    s.add_argument("--dest", required=True)
    s.set_defaults(fn=_cmd_fetch)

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
