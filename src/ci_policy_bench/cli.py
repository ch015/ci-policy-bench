"""Command line: cpb setup | advise (use the tool on your repository) and the benchmark commands
select | run | score | report | ingest | sample | meta | fetch | triage | fixtures."""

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


def _cmd_setup(a):
    from . import toolchain
    home = Path(a.home).expanduser() if a.home else toolchain.cpb_home()
    print(f"installing into {home}")
    out = toolchain.setup([t for t in (a.with_tools or "").split(",") if t], home, a.accept_codeql_terms)
    for k, v in out.items():
        print(f"ok {k}: {v}")
    print("next: cpb advise --repo <path to a local clone>")


def _cmd_tools(a):
    from . import toolchain
    home = Path(a.home).expanduser() if a.home else toolchain.cpb_home()
    print(f"CPB_HOME: {home}")
    print(f"rules: {toolchain.rules_root(home) or 'missing (cpb setup)'}")
    for n in ("semgrep", "opengrep", "bandit", "gosec", "codeql"):
        f = toolchain.find(n, home)
        mark = "" if f.path is None or f.matches_benchmark else f" (benchmark used {f.pinned})"
        print(f"{n:9} {f.version or '-':10} {f.source:9} {f.path or ''}{mark}")
    go = toolchain.go_bin_dir(home)
    print(f"{'go':9} {'':10} {'':9} {go or 'missing (needed by gosec: cpb setup --with gosec)'}")


def _cmd_advise(a):
    from .advise import Options, advise, rescore
    opts = Options(repo=Path(a.repo or "."), prs=a.prs, since=a.since, until=a.until, branch=a.branch,
                   mode=a.mode, tools=[t for t in a.tools.split(",") if t] if a.tools else None,
                   languages=[x for x in a.languages.split(",") if x] if a.languages else None,
                   max_block_rate=a.max_block_rate, max_ci_seconds=a.max_ci_seconds, bound=a.bound,
                   prefer=a.prefer, out=Path(a.out), jobs=a.jobs, scope=a.scope,
                   home=Path(a.home).expanduser() if a.home else None)
    if a.since and not a.prs_given:
        opts.prs = 10_000  # --since alone: every landing point since that date
    log = (lambda *x, **k: None) if a.quiet else (lambda m: print(m, file=sys.stderr, flush=True))
    _, code = rescore(Path(a.rescore), opts, log) if a.rescore else advise(opts, log)
    return code


def _cmd_bench_summary(a):
    from .benchsum import build
    e2 = {}
    for item in a.e2 or []:
        lang, _, path = item.partition("=")
        if not path:
            raise CpbError(f"--e2 expects LANG=RUN_DIR, got {item!r}")
        e2[lang] = Path(path)
    doc = build(Path(a.e1) if a.e1 else None, e2, Path(a.out))
    print(f"wrote {a.out}: e1 {'yes' if doc['e1'] else 'no'}, e2 {sorted(doc['e2'])}")


def _cmd_fixtures(a):
    from .fixtures import build_from_recipe
    out = build_from_recipe(Path(a.recipe), Path(a.out))
    for repo, shas in out.items():
        print(f"{repo}: {len(shas)} commits")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="cpb", description="ci-policy-bench")
    p.add_argument("--version", action="version", version=f"cpb {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("setup", help="install the pinned rules and scanners for `cpb advise` (network)",
                       description="Downloads the frozen semgrep-rules snapshot (2024-12-13), Opengrep 2.1.0 and "
                                   "Bandit 1.9.4 into CPB_HOME (default ~/.cache/ci-policy-bench); every download "
                                   "is checked against a pinned sha256 or a hash-locked requirements file.")
    s.add_argument("--with", dest="with_tools", metavar="TOOLS",
                   help="also install: semgrep, gosec (with the Go toolchain), codeql (with a JDK for Java), "
                        "jdk (comma-separated)")
    s.add_argument("--accept-codeql-terms", action="store_true",
                   help="with --with codeql: confirm you read and accept the GitHub CodeQL Terms and Conditions")
    s.add_argument("--home", help="install location (default: $CPB_HOME or ~/.cache/ci-policy-bench)")
    s.set_defaults(fn=_cmd_setup)

    s = sub.add_parser("tools", help="show which scanners `cpb advise` would use")
    s.add_argument("--home", help="default: $CPB_HOME or ~/.cache/ci-policy-bench")
    s.set_defaults(fn=_cmd_tools)

    s = sub.add_parser(
        "advise", help="recommend a SAST CI policy for your repository by replaying its recent PRs",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description="Replays the last N landing points (merge commits, or first-parent commits for "
                    "squash-merge histories) of a local clone, runs the installed scanners on base and head, "
                    "and reports per candidate policy how many PRs it would have blocked, new alerts per PR, "
                    "alerts already at head and scan time, next to this project's benchmark recall. Picks the "
                    "policy with the best benchmark recall that stays under your limits and writes CI configs.",
        epilog="outputs (in --out): advise.html, advise.md, advise.json, new-alerts.sarif, configs/\n"
               "exit codes: 0 recommendation made; 2 bad input; 3 no policy meets the limits "
               "(reports still written);\n            4 a scanner failed on some PRs (results partial); "
               "1 unexpected error\n"
               "example: cpb advise --repo ~/src/myapp --prs 30 --max-block-rate 0.05")
    s.add_argument("--repo", help="local git clone to analyse (default: current directory)")
    s.add_argument("--prs", type=int, default=20, help="number of most recent PRs to replay (default 20)")
    s.add_argument("--since", help="replay PRs landed on or after this date (YYYY-MM-DD)")
    s.add_argument("--until", help="replay PRs landed on or before this date (YYYY-MM-DD)")
    s.add_argument("--branch", default="HEAD", help="branch or commit whose history is replayed (default HEAD)")
    s.add_argument("--mode", choices=["auto", "merges", "first_parent"], default="auto",
                   help="PR = merge commit, or every first-parent commit (squash merges); default: auto")
    s.add_argument("--tools", help="scanners to use, comma-separated: semgrep, opengrep, bandit, gosec, codeql "
                                   "(default: every installed one except codeql)")
    s.add_argument("--languages", help="override detection: python, javascript, typescript, java, go")
    s.add_argument("--max-block-rate", type=float, default=0.10,
                   help="largest acceptable share of PRs blocked by the policy (default 0.10)")
    s.add_argument("--max-ci-seconds", type=float, help="largest acceptable full-scan time in seconds")
    s.add_argument("--bound", choices=["point", "upper"], default="point",
                   help="compare the block-rate estimate (point) or its 95%% upper bound (upper) with the limit")
    s.add_argument("--prefer", choices=["detection", "friction", "speed"], default="detection",
                   help="ranking among policies within the limits (default: detection)")
    s.add_argument("--out", default="cpb-advise", help="output directory (default ./cpb-advise)")
    s.add_argument("--jobs", type=int, default=2, help="PRs scanned in parallel (default 2)")
    s.add_argument("--scope", choices=["changed", "full"], default="changed",
                   help="changed (default): Semgrep/Opengrep/Bandit scan only the files a PR changed; "
                        "full: every scanner scans the full tree at base and head (slower, same new alerts "
                        "for file-local rules)")
    s.add_argument("--home", help="tool location (default: $CPB_HOME or ~/.cache/ci-policy-bench)")
    s.add_argument("--rescore", metavar="DIR", help="recompute the recommendation from an earlier --out "
                                                    "directory with new limits, without scanning")
    s.add_argument("--quiet", action="store_true", help="no progress output")
    s.set_defaults(fn=_cmd_advise)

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
    s.add_argument("target", help="sample: replay (E3) or recall (E1) run dir; import: filled form.csv; agree: labels A")
    s.add_argument("other", nargs="?", help="agree: labels B")
    s.add_argument("--out", help="sample: output dir; import: labels JSONL")
    s.add_argument("--n-per-stratum", type=int, default=96)
    s.add_argument("--seed", type=int, default=20261130)
    s.add_argument("--key", help="import: key.jsonl written by sample")
    s.add_argument("--rater", help="import: pseudonymous rater id")
    s.set_defaults(fn=_cmd_triage)

    s = sub.add_parser("bench-summary", help="write the benchmark summary that `cpb advise` ships")
    s.add_argument("--e1", help="scored E1 recall run directory")
    s.add_argument("--e2", action="append", metavar="LANG=RUN_DIR", help="scored E2 benchmark run (repeatable)")
    s.add_argument("--out", default="src/ci_policy_bench/resources/benchmark-summary.json")
    s.set_defaults(fn=_cmd_bench_summary)

    s = sub.add_parser("fixtures", help="build synthetic git repositories from a recipe")
    s.add_argument("action", choices=["build"])
    s.add_argument("recipe")
    s.add_argument("--out", required=True)
    s.set_defaults(fn=_cmd_fixtures)
    return p


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    args = build_parser().parse_args(argv)
    args.prs_given = "--prs" in argv or any(x.startswith("--prs=") for x in argv)
    try:
        code = args.fn(args)
    except CpbError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130
    return int(code or 0)


if __name__ == "__main__":
    sys.exit(main())
