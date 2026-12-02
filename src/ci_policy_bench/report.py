"""Markdown report from scores.json (deterministic: no timestamps)."""

from __future__ import annotations

from pathlib import Path

from .util import read_json, read_jsonl


def _f(x, pct=True):
    if x is None:
        return "—"
    return f"{100 * x:.1f}%" if pct else f"{x:.3f}"


def _ci(m, pct=True, k=None, n=None, clusters=None):
    """Point estimate and CI. A zero-width bootstrap interval, or one from
    fewer than 10 clusters, is shown as a Clopper-Pearson interval from the
    counts and marked CP (review MN-02)."""
    lo, hi = m["ci"]
    tag = ""
    if k is not None and n and (lo == hi or (clusters is not None and clusters < 10)):
        from .scoring.stats import clopper_pearson
        lo, hi = clopper_pearson(int(k), int(n), 0.05)
        tag = " CP"
    return f"{_f(m['est'], pct)} [{_f(lo, pct)}, {_f(hi, pct)}]{tag}"


def _pre(m, k=None, n=None, clusters=None):
    """Recall_fix^pre: unknown rule/publication dates are not shown as 0 (review M-07)."""
    if m["est"] is None and m.get("n_unknown_cves"):
        return f"n/a ({m['n_unknown_cves']} unknown; bounds {_f(m['lower'])}–{_f(m['upper'])})"
    return _ci(m, k=k, n=n, clusters=clusters)


def render(run_dir: Path) -> str:
    run_dir = Path(run_dir)
    s = read_json(run_dir / "scores.json")
    cfg = read_json(run_dir / "experiment.json")
    runs = read_jsonl(run_dir / "runs.jsonl")
    sel = run_dir / "select.json"
    lines = [f"# ci-policy-bench report: {cfg['name']}", ""]
    if cfg.get("synthetic"):
        lines += ["> **Synthetic sample.** Repositories, CVE-like IDs and recorded SARIF are made-up",
                  "> fixtures. The numbers below check that the pipeline works; they say nothing",
                  "> about any real tool or project.", ""]
    from .runner import provenance_line
    lines += [f"- Run: `{run_dir.name}`", provenance_line(run_dir),
              f"- Split: `{s['split']}`, CVEs: {s['n_cves']}, projects: {s['n_projects']}",
              f"- Matching: loc=`{s['matching']['loc']}`, cwe=`{s['matching']['cwe']}`, k={s['matching']['k']}",
              f"- CWE hierarchy: {s.get('cwe_hierarchy')}",
              f"- 95% CIs: project-cluster bootstrap, B={s['bootstrap_B']}; chance level: B1 permutation, {s['permutation_reps']} reps",
              ""]
    if sel.exists():
        att = read_json(sel)["attrition"]
        lines += ["## Selection attrition", "", "| step | count |", "|---|---|"]
        order = ["input"] + sorted(k for k in att if k not in ("input", "selected")) + ["selected"]
        lines += [f"| {k} | {att[k]} |" for k in order if k in att]
        lines.append("")
    fails = [r for r in runs if r["status"] not in ("ok", "na")]
    lines += ["## Tool runs", "",
              f"- snapshot × tool runs: {len(runs)}, failed or timed out: {len(fails)}, not applicable: "
              f"{sum(1 for r in runs if r['status'] == 'na')}", ""]
    for r in fails:
        lines.append(f"  - {r['cve_id']} {r['role']} {r['tool']}: {r['status']} {r['message']}")
    if fails:
        lines.append("")
    lines += ["## Recall and residual alerts (RQ1, RQ2b)", "",
              "Recall_loc = Recall_fix + RAR. Failed runs count as misses; `excl. failed` drops them. "
              "A union whose parts partly failed uses the parts that ran (`partial`). "
              "Recall_fix^pre is n/a when a rule or publication date is unknown; the bounds treat unknown as miss / hit. "
              "CP marks a Clopper-Pearson interval (no clustering), shown when the bootstrap interval has zero width "
              "or there are fewer than 10 projects.", "",
              "| policy | n | failed / partial | Recall_loc | Recall_fix | RAR | Pers | Recall_fix^pre | chance Recall_loc | excess | Recall_fix excl. failed | project-weighted Recall_fix |",
              "|---|---|---|---|---|---|---|---|---|---|---|---|"]
    lvl = s["matching"]["loc"]
    ncl = s["n_projects"]
    for pid, m in s["policies"].items():
        c, n = m["counts"], m["n"]
        lines.append(
            f"| `{pid}` | {m['n']} | {m['n_failed']} / {m['n_partial']} | {_ci(m['recall_loc'], k=c['det_loc'], n=n, clusters=ncl)} | "
            f"{_ci(m['recall_fix'], k=c['det_fix'], n=n, clusters=ncl)} | {_ci(m['rar'], k=c['res'], n=n, clusters=ncl)} | "
            f"{_ci(m['pers'], k=c['res'], n=c['det_loc'], clusters=ncl)} | {_pre(m['recall_fix_pre'], k=c['det_fix_pre'], n=n, clusters=ncl)} | {_f(m['chance_recall_loc'].get(lvl))} | "
            f"{_f(m['excess_loc'])} | {_f(m['recall_fix_excl_failed'])} | {_f(m['project_weighted']['recall_fix'])} |")
    lines += ["", "### Counts and flags", "",
              "| policy | det_loc | det_fix | res | det_fix^pre | matched alerts with unknown rule date | fixture-leak flagged | Recall_fix without leak-flagged | new alerts at fix location | func→line fallback CVEs |",
              "|---|---|---|---|---|---|---|---|---|---|"]
    for pid, m in s["policies"].items():
        c = m["counts"]
        lines.append(f"| `{pid}` | {c['det_loc']} | {c['det_fix']} | {c['res']} | {c['det_fix_pre']} | "
                     f"{c['born_unknown']} | {c['leak_flagged']} | {_f(m['recall_fix_noleak']['est'])} | "
                     f"{c['new_in_fix']} | {c['func_fallback']} |")
    lines += ["", "### By language (Recall_fix)", "", "| policy | " + " | ".join(
        sorted({lg for m in s["policies"].values() for lg in m["by_language"]})) + " |"]
    langs = sorted({lg for m in s["policies"].values() for lg in m["by_language"]})
    lines.append("|---|" + "---|" * len(langs))
    for pid, m in s["policies"].items():
        cells = [f"{_f(m['by_language'][lg]['recall_fix'])} (n={m['by_language'][lg]['n']})"
                 if lg in m["by_language"] else "—" for lg in langs]
        lines.append(f"| `{pid}` | " + " | ".join(cells) + " |")
    grid_keys = list(next(iter(s["policies"].values()))["sensitivity_recall_fix"]) if s["policies"] else []
    lines += ["", "### Sensitivity: Recall_fix by (loc / cwe)", "",
              "| policy | " + " | ".join(grid_keys) + " |", "|---|" + "---|" * len(grid_keys)]
    for pid, m in s["policies"].items():
        lines.append(f"| `{pid}` | " + " | ".join(_f(m["sensitivity_recall_fix"][k]) for k in grid_keys) + " |")
    rep = s.get("repeat")
    if rep:
        lines += ["", f"### Repeated runs ({', '.join(rep['tools'])}: {rep['runs']} runs per snapshot)", "",
                  f"Headline numbers above: {rep['rule']}. Below, each run scored on its own "
                  "(point estimates, min–max over runs), and the alerts not found in every run.", "",
                  "| tool | distinct alerts | not in every run | in a minority of runs only |", "|---|---|---|---|"]
        for tool, u in rep["unstable_alerts"].items():
            lines.append(f"| `{tool}` | {u['alerts']} | {u['not_in_every_run']} | {u['minority_only']} |")
        lines += ["", "| policy | Recall_loc per run | Recall_fix per run | RAR per run |", "|---|---|---|---|"]
        for pid, m in rep["policies"].items():
            cells = [" / ".join(_f(x) for x in m[k]["per_run"]) for k in ("recall_loc", "recall_fix", "rar")]
            lines.append(f"| `{pid}` | " + " | ".join(cells) + " |")
    h = s.get("hypotheses", {})
    lines += ["", "## Preregistered hypotheses (detection part)", ""]
    if not h:
        lines.append("No hypotheses configured.")
    if "H2" in h:
        g = h["H2"]["guards"]
        lines += [f"**H2** ({h['H2']['rule']}; Bonferroni m={h['H2']['family_m']}). Inconclusive unless "
                  f"n ≥ {g['min_n']}, clusters ≥ {g['min_clusters']}, defined bootstrap replicates ≥ "
                  f"{g['min_defined_frac']:.0%} and the CI has non-zero width.", "",
                  "| policy | n (det_loc) | clusters | Pers CI (bootstrap) | Clopper-Pearson (no clustering) | verdict | alt thresholds |",
                  "|---|---|---|---|---|---|---|"]
        for it in h["H2"]["items"]:
            alt = ", ".join(f"{k}: {v}" for k, v in it["alt_verdicts"].items())
            lines.append(f"| `{it['policy']}` | {it['n']} | {it['n_clusters']} | [{_f(it['ci'][0])}, {_f(it['ci'][1])}] | "
                         f"[{_f(it['cp_ci'][0])}, {_f(it['cp_ci'][1])}] | **{it['verdict']}** | {alt} |")
        lines.append("")
    if "H4" in h:
        lines += [f"**H4** ({h['H4']['rule']}; Bonferroni m={h['H4']['family_m']})", "",
                  "| pair | n (both ran) | excluded (a tool failed) | ΔRecall_union | CI | verdict | McNemar b/c, p (aux.) |",
                  "|---|---|---|---|---|---|---|"]
        for it, ax in zip(h["H4"]["items"], h["H4"]["auxiliary_mcnemar"]):
            lines.append(f"| `{it['pair'][0]}` ∪ `{it['pair'][1]}` | {it['n']} | {it['n_excluded_failed']} | "
                         f"{_f(it['delta_recall_union'])} | "
                         f"[{_f(it['ci'][0])}, {_f(it['ci'][1])}] | **{it['verdict']}** | "
                         f"{ax['mcnemar_b']}/{ax['mcnemar_c']}, {ax['p']:.3f} |")
        lines.append("")
    lines += ["## Verified subset (DESIGN §6.5)", ""]
    lines.append("Not available: no G1 human-verification labels were provided."
                 if s.get("verified_subset") is None else
                 f"Verified CVEs: {s['verified_subset']['n_cves']} (see scores.json → verified_subset).")
    lines.append("")
    return "\n".join(lines)


def write_report(run_dir: Path) -> Path:
    out = Path(run_dir) / "report.md"
    out.write_text(render(run_dir), encoding="utf-8")
    return out
