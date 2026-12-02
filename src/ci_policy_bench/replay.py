"""E3: PR replay (DESIGN §6.3-1, §7.3, §8.1).

For each friction-sample repository the experiment pins a head commit.
Landing points on the first-parent history of that commit inside
[since, until] are the "PRs": in `merges` mode the merge commits (base =
first parent), in `first_parent` mode every first-parent commit (for
repositories that squash-merge). Up to `max_prs` points per repository are
drawn with the experiment seed.

At each point every tool runs on base and head. A head alert is **new** when
no base alert of the same tool and rule sits on a line that the base->head
diff maps onto it (the same map as §6.1-3; fingerprints are not used).
Only new alerts, per-snapshot alert counts and tool wall times are stored.

Also mines suppression comments at each repository's head (Suppression
Density, §7.3 / E5).
"""

from __future__ import annotations

import re
import shutil
from pathlib import Path

from .config import require_file
from .diffmap import LineMap, diff_commits
from .functions import language_of
from .model import Alert
from .runner import ToolSet, content_run_id, manifest, now_utc, parallel_map
from .snapshot import checkout, list_files, read_blobs, rev_parse, snapshot_root
from .targets import load_list, normalize_spdx
from .tools.external import drop_codeql_dbs
from .util import CpbError, git, split_lines, stable_int, write_json, write_jsonl


def landing_points(repo: Path, head: str, since: str, until: str, mode: str) -> list[tuple[str, str]]:
    args = ["rev-list", "--first-parent", f"--since={since}T00:00:00Z", f"--until={until}T23:59:59Z"]
    if mode == "merges":
        args.append("--merges")
    elif mode != "first_parent":
        raise CpbError(f"replay mode must be 'merges' or 'first_parent', got {mode!r}")
    out = []
    for sha in git(repo, *args, head).split():
        parents = git(repo, "rev-list", "--parents", "-n", "1", sha).split()[1:]
        if parents:
            out.append((parents[0], sha))
    return out


def new_alerts(base: list[Alert], head: list[Alert], lm: LineMap) -> list[Alert]:
    index: dict[tuple[str, str, str], list[Alert]] = {}
    for a in base:
        np_ = lm.new_path(a.path)
        if np_ is not None:
            index.setdefault((a.tool, a.rule, np_), []).append(a)
    out = []
    for b in head:
        prior = False
        for a in index.get((b.tool, b.rule, b.path), []):
            mapped = lm.map_lines(a.path, range(a.start, a.end + 1))
            if any(b.start <= x <= b.end for x in mapped):
                prior = True
                break
        if not prior:
            out.append(b)
    return out


# Suppression tokens (DESIGN §7.3, each documented by its tool). Matched only
# inside comments, found with a tokenizer (review MN-04).
SUPPRESSION = {
    "semgrep": re.compile(r"\bnosem(?:grep)?\b(?::\s*([\w.\-/]+(?:\s*,\s*[\w.\-/]+)*))?"),
    "bandit": re.compile(r"#\s*nosec\b(?:[ \t]+(B\d{3}(?:\s*,\s*B\d{3})*))?|^\s*nosec\b(?:[ \t]+(B\d{3}(?:\s*,\s*B\d{3})*))?"),
    "codeql": re.compile(r"\b(?:codeql|lgtm)\[([\w/\-.]+)\]"),
    # gosec: `// #nosec`, `//#nosec G101,G204` (Go files only)
    "gosec": re.compile(r"#nosec\b(?:[ \t]+(G\d{3}(?:\s*,\s*G\d{3})*))?"),
}


def python_comments(text: str) -> list[str]:
    """Comment texts of a Python file (strings are not comments)."""
    import io
    import tokenize
    out = []
    try:
        for tok in tokenize.generate_tokens(io.StringIO(text).readline):
            if tok.type == tokenize.COMMENT:
                out.append(tok.string)
    except (tokenize.TokenError, IndentationError, SyntaxError):
        # untokenizable file: fall back to line comments outside obvious strings
        out = [ln[ln.index("#"):] for ln in split_lines(text) if "#" in ln and not re.search(r"[\"'].*#.*[\"']", ln)]
    return out


def js_comments(text: str) -> list[str]:
    """Comment texts of a JS/TS file: `//` and multi-line `/* */`, skipping
    '...', "..." and `...` string literals. Regex literals are not parsed
    (a `//` inside a regex literal is rare and would be over-counted)."""
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if c in "'\"`":
            q = c
            i += 1
            while i < n and text[i] != q:
                i += 2 if text[i] == "\\" else 1
            i += 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            out.append(text[i:j])
            i = j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append(text[i:j])
            i = j
        else:
            i += 1
    return out


def suppressions(repo: Path, sha: str, languages: set[str]) -> dict:
    paths = [p for p in list_files(repo, sha) if language_of(p) in languages]
    texts = read_blobs(repo, sha, paths)
    kloc_lines = 0
    counts = {k: 0 for k in SUPPRESSION}
    by_rule: dict[str, dict[str, int]] = {k: {} for k in SUPPRESSION}
    for p, t in texts.items():
        kloc_lines += sum(1 for line in split_lines(t) if line.strip())
        comments = python_comments(t) if language_of(p) == "python" else js_comments(t)
        for c in comments:
            for tool, rx in SUPPRESSION.items():
                if (tool == "bandit" and language_of(p) != "python") or (tool == "gosec" and language_of(p) != "go"):
                    continue
                for m in rx.finditer(c):
                    counts[tool] += 1
                    ids = next((g for g in m.groups() if g), None)
                    if ids:
                        for rid in re.split(r"\s*,\s*", ids):
                            by_rule[tool][rid] = by_rule[tool].get(rid, 0) + 1
    kloc = kloc_lines / 1000
    return {"files": len(texts), "nonblank_lines": kloc_lines,
            "per_kloc": {k: (v / kloc if kloc else None) for k, v in counts.items()},
            "counts": counts, "by_rule": {k: dict(sorted(v.items())) for k, v in by_rule.items()}}


def plan(cfg: dict, meta: dict) -> tuple[list[dict], dict]:
    r = cfg["replay"]
    seed = int(cfg["seed"])
    osi = load_list(Path(cfg.get("select", {}).get("osi_allowlist", "specs/spdx/osi-allowlist.yaml")), "licenses")
    repo_root = Path(cfg["repo_root"])
    prs: list[dict] = []
    skipped: dict[str, str] = {}
    for item in r["repos"]:
        proj = item["project"]
        m = meta.get(proj)
        if m is None:
            skipped[proj] = "no_repo_metadata"
            continue
        cands = normalize_spdx(m.get("spdx"))
        if not cands or not all(c in osi for c in cands):
            skipped[proj] = "license_not_osi_allowlisted"
            continue
        if m.get("is_mirror") or not m.get("github_maintained", True):
            skipped[proj] = "mirror_or_not_github_maintained"
            continue
        repo = repo_root / m["local"]
        try:
            head = rev_parse(repo, item["head"])
        except CpbError:
            skipped[proj] = "head_commit_unavailable"
            continue
        pts = landing_points(repo, head, str(r["since"]), str(r["until"]), item.get("mode", r.get("mode", "merges")))
        pts.sort(key=lambda bh: stable_int(seed, "replay", proj, bh[1]))
        for base, h in pts[: int(item.get("max_prs", r.get("max_prs", 20)))]:
            prs.append({"pr": f"{proj}@{h[:12]}", "project": proj, "repo": str(repo), "base": base, "head": h,
                        "head_ref": head})
    prs.sort(key=lambda p: p["pr"])
    return prs, skipped


def stage_replay(cfg: dict, meta: dict) -> Path:
    tools = ToolSet(cfg)
    prs, skipped = plan(cfg, meta)
    if not prs:
        raise CpbError(f"no replay points selected (skipped: {skipped})")
    run_id = content_run_id(cfg, {"prs": [{k: v for k, v in p.items() if k != "repo"} for p in prs],
                                  "skipped": skipped}, tools.fingerprints)
    work = Path(cfg["workdir"])
    out = Path(cfg.get("results_dir", "results")) / run_id
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    started = now_utc()
    langs = set(cfg.get("select", {}).get("languages", ["python", "javascript", "typescript"]))
    keep = bool(cfg["replay"].get("keep_snapshots", False))

    snaps, snaps_tmp = snapshot_root(work)

    def one(p: dict):
        repo = Path(p["repo"])
        res: dict[str, list[Alert]] = {}
        runs: list[dict] = []
        for role in ("base", "head"):
            d = snaps / p["pr"].replace("/", "__") / role
            snap = checkout(repo, p[role], d)
            # Only tools for languages present in this snapshot run; others are
            # "na". CodeQL fails, not skips, on a tree without its language
            # (seen 2026-11-30: JS CodeQL on GitPython excluded 15 of 20 PRs).
            present = {language_of(f) for f in list_files(repo, p[role])} & langs
            al, rr = tools.run_all(snap, d.parent / f"sarif-{role}", {"pr": p["pr"], "role": role, "sha": p[role]},
                                   present)
            res[role], runs = al, runs + rr
            if not cfg.get("keep_codeql_db", False):
                drop_codeql_dbs(tools.adapters, p[role])
            if not keep:
                shutil.rmtree(snap, ignore_errors=True)
        diffs = diff_commits(repo, p["base"], p["head"])
        changed = sorted({d.new_path or d.old_path for d in diffs if language_of(d.new_path or d.old_path or "") in langs})
        new = new_alerts(res["base"], res["head"], LineMap(diffs))
        counts = {role: {} for role in res}
        for role, al in res.items():
            for a in al:
                counts[role][a.tool] = counts[role].get(a.tool, 0) + 1
        if not keep:
            shutil.rmtree(snaps / p["pr"].replace("/", "__"), ignore_errors=True)
        rec = {"pr": p["pr"], "project": p["project"], "base": p["base"], "head": p["head"],
               "changed_target_files": len(changed), "alert_counts": counts}
        return rec, [{"pr": p["pr"], **a.to_dict()} for a in new], runs

    workers = int(cfg.get("parallel", 1))
    try:
        results = parallel_map(one, prs, workers, label=cfg["name"])
    finally:
        if snaps_tmp:
            shutil.rmtree(snaps, ignore_errors=True)
    pr_rows = [r for r, _, _ in results]
    new_rows = sorted((a for _, al, _ in results for a in al),
                      key=lambda a: (a["pr"], a["tool"], a["rule"], a["path"], a["start"], a["end"]))
    run_rows = [r for _, _, rr in results for r in rr]
    sup = {}
    for item in cfg["replay"]["repos"]:
        m = meta.get(item["project"])
        if m is None or item["project"] in skipped:
            continue
        repo = Path(cfg["repo_root"]) / m["local"]
        sup[item["project"]] = suppressions(repo, rev_parse(repo, item["head"]), langs)
    write_json(out / "experiment.json", {k: v for k, v in cfg.items() if not k.startswith("_")})
    write_jsonl(out / "prs.jsonl", pr_rows)
    write_jsonl(out / "new_alerts.jsonl", new_rows)
    write_jsonl(out / "runs.jsonl", sorted(({k: v for k, v in r.items() if k not in ("wall_ms", "cached")} for r in run_rows),
                                           key=lambda r: (r["pr"], r["role"], r["tool"])))
    write_jsonl(out / "timing.jsonl", sorted(({"pr": r["pr"], "role": r["role"], "tool": r["tool"],
                                              "wall_ms": r["wall_ms"], "cached": r.get("cached", False)} for r in run_rows),
                                            key=lambda r: (r["pr"], r["role"], r["tool"])))
    write_json(out / "suppressions.json", sup)
    write_json(out / "plan.json", {"skipped_repos": skipped, "n_prs": len(prs)})
    write_json(out / "manifest.json", manifest(cfg, run_id, tools.fingerprints, started,
                                               {"prs": [{k: v for k, v in p.items() if k != "repo"} for p in prs]}))
    return out


def require_run(run_dir: Path) -> None:
    require_file(Path(run_dir) / "manifest.json", "the replay run is incomplete; rerun `cpb replay`")


def score_replay(run_dir: Path, labels_path: Path | None = None) -> Path:
    from .scoring.friction import degeneracy, score_friction, timing_summary
    from .scoring.recall import build_policies
    from .triage import label_stats, load_labels
    from .util import read_json, read_jsonl
    run_dir = Path(run_dir)
    require_run(run_dir)
    cfg = read_json(run_dir / "experiment.json")
    policies = build_policies(cfg["policies"], {t["id"] for t in cfg["tools"]})
    labels = load_labels(labels_path) if labels_path else None
    prs = read_jsonl(run_dir / "prs.jsonl")
    fr = score_friction(prs, read_jsonl(run_dir / "new_alerts.jsonl"), read_jsonl(run_dir / "runs.jsonl"),
                        policies, labels, int(cfg.get("bootstrap", {}).get("B", 2000)), int(cfg["seed"]))
    doc = {"n_prs": len(prs), "n_projects": len({p["project"] for p in prs}),
           "new_alert_rule": "same tool+rule on a base line the base->head diff maps onto it = not new (§7.3)",
           "policies": fr, "suppressions": read_json(run_dir / "suppressions.json"),
           "labels": label_stats(labels_path) if labels_path else None,
           "fbr_degeneracy": degeneracy(fr) if labels_path else None}
    write_json(run_dir / "friction.json", doc)
    timing = timing_summary(read_jsonl(run_dir / "timing.jsonl"), policies)
    write_json(run_dir / "timing_summary.json", timing)
    (run_dir / "report.md").write_text(render_replay(doc, timing, cfg, run_dir), encoding="utf-8")
    return run_dir / "friction.json"


def _pc(x):
    return "—" if x is None else f"{100 * x:.1f}%"


def _n(x, d=1):
    return "—" if x is None else (f"{x:.{d}f}" if isinstance(x, float) else str(x))


def render_replay(doc: dict, timing: dict, cfg: dict, run_dir: Path | None = None) -> str:
    from .runner import provenance_line
    lines = [f"# ci-policy-bench PR replay report: {cfg['name']}", "",
             *([provenance_line(run_dir)] if run_dir else []),
             f"- PR landing points: {doc['n_prs']}, repositories: {doc['n_projects']}",
             f"- New alert: {doc['new_alert_rule']}",
             "- Block = the PR has at least one new alert the policy admits. 95% CI: project-cluster bootstrap.",
             "- Intervals marked CP are Clopper-Pearson (ignoring clustering), shown when the bootstrap interval "
             "has zero width or there are fewer than 10 clusters (review MN-02).",
             *(["- FBR and FB/100 need human triage labels (TP-sec / FP / NB). **No labels exist yet**, "
                "so they are not reported."] if not doc.get("labels") else
               [f"- Labels: {doc['labels']['n_labelled']} alerts, double-labelled share "
                f"{doc['labels']['double_share']:.0%}" + (" — **preliminary (1 rater)**" if doc['labels']['preliminary'] else ""),
                "- FBR: multiple imputation (M=50) + project-cluster bootstrap, Rubin's rules. "
                f"Degenerate (§7.3): {doc['fbr_degeneracy']}"]),
             "",
             "| policy | PRs (excl. failed) | alerts/PR mean | median | p95 | PR Block Rate [95% CI] | blocking alerts | FBR | FB/100 |",
             "|---|---|---|---|---|---|---|---|---|"]
    for pid, r in doc["policies"].items():
        ap = r["alerts_per_pr"]
        br = r["block_rate"]
        ci = br["ci"]
        if br.get("cp_ci") and (br.get("n_clusters", 0) < 10 or ci[0] == ci[1]):
            ci, tag = br["cp_ci"], " CP"
        else:
            tag = ""
        f, f100 = r.get("fbr"), r.get("fb_per_100")
        fcell = "—" if not isinstance(f, dict) or f.get("est") is None else \
            f"{_pc(f['est'])} [{_pc(f['ci'][0])}, {_pc(f['ci'][1])}]"
        f100cell = "—" if not f100 else f"{f100['est']:.1f} [{_n(f100['ci'][0])}, {_n(f100['ci'][1])}]"
        lines.append(f"| `{pid}` | {r['n_prs']} ({r['n_excluded_failed']}) | {_n(ap['mean'], 2)} | {_n(ap['median'])} | "
                     f"{_n(ap['p95'])} | {_pc(br['est'])} [{_pc(ci[0])}, {_pc(ci[1])}]{tag} | {r['n_blocking_alerts']} | "
                     f"{fcell} | {f100cell} |")
    lines += ["", "## CI overhead (measurement, varies between runs)", "",
              "Wall time of the policy's tools on the head snapshot, full configuration (post-filtered "
              "policies share one run, so this is an upper bound for narrower policies; E3t not done).", "",
              "`cached` counts PRs whose time comes from an earlier run via the run cache (review MN-06).", "",
              "| policy | n | median s | p95 s | cached |", "|---|---|---|---|---|"]
    for pid, t in timing.items():
        lines.append(f"| `{pid}` | {t['n']} | {_n(t['median_s'])} | {_n(t['p95_s'])} | {t.get('n_with_cached_runs', 0)} |")
    lines += ["", "## Suppression density at the pinned head (per KLOC of non-blank target-language lines)", "",
              "| repository | non-blank lines | semgrep (nosemgrep/nosem) | bandit (# nosec) | codeql (codeql[]/lgtm[]) |",
              "|---|---|---|---|---|"]
    for proj, s in sorted(doc["suppressions"].items()):
        c, k = s["counts"], s["per_kloc"]
        lines.append(f"| {proj} | {s['nonblank_lines']} | {c['semgrep']} ({_n(k['semgrep'], 2)}) | "
                     f"{c['bandit']} ({_n(k['bandit'], 2)}) | {c['codeql']} ({_n(k['codeql'], 2)}) |")
    lines.append("")
    return "\n".join(lines)
