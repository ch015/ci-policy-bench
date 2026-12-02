"""Outputs of `cpb advise`: Markdown and single-file HTML reports, CI
configuration snippets and a SARIF file of the new alerts."""

from __future__ import annotations

import html
import json
from pathlib import Path

from .sarif import to_sarif

RULES_URL = "https://github.com/semgrep/semgrep-rules"
RULES_SHA = "0f5a85ceab1b82b193d0eaa418784c932d237d68"
OPENGREP = {"url": "https://github.com/opengrep/opengrep/releases/download/v2.1.0/opengrep_linux_x86",
            "sha256": "d6a68a84c01a3d8ee933f60847decf1b4d0fd7791a26833b32b95922baf28974"}
# GitHub Actions pinned to commit SHAs (release tags checked 2026-12-02).
CHECKOUT = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1  # v7.0.1"
SETUP_GO = "actions/setup-go@d8cbb8045d7f43706b9177cceb36c1f91a6644d5  # v7.1.0"
CODEQL_ACTION = "915412ff23e8b7659517e607487dbeae018f2934  # v4.39.5"


def _pc(x, d=0):
    return "—" if x is None else f"{100 * x:.{d}f}%"


def _n(x, d=1):
    if x is None:
        return "—"
    return f"{x:.{d}f}" if isinstance(x, float) else str(x)


def _rows(doc: dict) -> list[dict]:
    return doc["recommendation"]["candidates"]


def _det_cell(r: dict) -> str:
    d = r["detection"]
    w = d["recall_loc_weighted"]
    if w is None:
        return "no benchmark data"
    parts = [f"{lg} {_pc(c['recall_loc'])} (n={c['n']})" for lg, c in d["e1_by_language"].items() if c]
    return f"{_pc(w)} — " + ", ".join(parts)


def _bench_cell(r: dict) -> str:
    """E1 recall, or the E2 score when only E2 covers the repository's languages."""
    if r["detection"]["recall_loc_weighted"] is not None:
        return _det_cell(r)
    e2 = _e2_cell(r)
    return "no benchmark data" if e2 == "—" else f"no E1 data; E2 OWASP Benchmark score {e2}"


def _e2_cell(r: dict) -> str:
    e2 = r["detection"]["e2"]
    return ", ".join(f"{lg} {v['score']:.1f}" for lg, v in e2.items() if v.get("score") is not None) or "—"


def _block_cell(r: dict) -> str:
    if r["block_rate"] is None:
        return "—"
    lo, hi = r["block_rate_ci"]
    return f"{_pc(r['block_rate'])} ({r['blocked_prs']}/{r['n_prs']}; 95% CI {_pc(lo)}–{_pc(hi)})"


def summary_lines(doc: dict) -> list[str]:
    rec = doc["recommendation"]
    pr = rec["priorities"]
    lim = f"block at most {100 * pr['max_block_rate']:.0f}% of PRs" + (
        " (95% upper bound)" if pr["bound"] == "upper" else "") + (
        f", full scan ≤ {pr['max_ci_seconds']:.0f}s" if pr["max_ci_seconds"] else "")
    out = [f"Limits: {lim}; preference: {pr['prefer']}."]
    if rec["blocking"]:
        r = next(x for x in _rows(doc) if x["policy"] == rec["blocking"])
        out.append(f"**Block PRs with `{rec['blocking']}`.** On the last {r['n_prs']} PRs it would have blocked "
                   f"{_block_cell(r)}; benchmark detection for your languages: {_bench_cell(r)}.")
    else:
        out.append("**No candidate policy meets the limits** (exit code 3). Consider report-only mode below, a "
                   "higher --max-block-rate, or more PRs (--prs) for a tighter estimate.")
    if all(r["detection"]["recall_loc_weighted"] is None for r in _rows(doc)):
        if any(_e2_cell(r) != "—" for r in _rows(doc)):
            out.append("No E1 recall (real CVE fixes) is available for these languages or policies, so candidates "
                       "within the limits are ranked by the E2 OWASP Benchmark score (synthetic test cases), then "
                       "block rate, then scan time.")
        else:
            out.append("No benchmark data is available for these languages or policies, so candidates within the "
                       "limits are ranked by block rate, then scan time.")
    if rec["report_only"]:
        r = next(x for x in _rows(doc) if x["policy"] == rec["report_only"])
        out.append(f"**Also run `{rec['report_only']}` without blocking** (annotations / SARIF upload): it has "
                   f"higher benchmark detection ({_bench_cell(r)}) but would block {_block_cell(r)}.")
    return out


def render_md(doc: dict, bench: dict) -> str:
    L = [f"# cpb advise: {Path(doc['repo']).name} @ `{doc['head'][:12]}`", ""]
    L += summary_lines(doc) + [""]
    langs = {lg: v for lg, v in doc["languages"].items() if v["selected"]}
    L += ["## Repository", "",
          f"- Languages (share of source bytes): " + ", ".join(f"{lg} {100 * v['share']:.0f}% ({v['files']} files)"
                                                               for lg, v in langs.items()),
          f"- PRs replayed: {len(doc['prs'])} {'merge commits' if doc['mode'] == 'merges' else 'first-parent commits'}"
          f" on `{doc['branch']}` (newest first: `{doc['prs'][0]['head'][:12]}` … `{doc['prs'][-1]['head'][:12]}`); "
          f"{sum(1 for p in doc['prs'] if p['changed_files'])} of them changed target-language files "
          "(the others cannot block and were not scanned)",
          "- Scanners: " + ", ".join(f"`{t['id']}` {t['version'] or '?'}" +
                                     ("" if t["matches_benchmark"] else f" (benchmark ran {t['benchmark_version']})")
                                     for t in doc["tools"])]
    for n in doc.get("tool_notes") or []:
        L.append(f"- Not used: {n}")
    L += ["", "## Candidate policies", "",
          "Measured on this repository: blocked PRs, new alerts, alerts already at head, scan time. "
          "From the ci-policy-bench benchmark (not this repository): E1 recall on real CVE fixes, E2 OWASP "
          "Benchmark score.", "",
          "| policy | would block | new alerts/PR mean (p95) | alerts at head | full scan s | PR scan s (median) "
          "| E1 Recall_loc (benchmark) | E2 score | fits limits? |",
          "|---|---|---|---|---|---|---|---|---|"]
    for r in _rows(doc):
        ap = r["alerts_per_pr"]
        ok = "yes" if r["blocking_ok"] else "no: " + "; ".join(x for x in r["reasons"] if not x.startswith("no bench"))
        L.append(f"| `{r['policy']}` | {_block_cell(r)} | {_n(ap['mean'], 2)} ({_n(ap['p95'])}) | "
                 f"{_n(r['alerts_at_head'])} | {_n(r['full_scan_seconds'])} | {_n(r['pr_scan_seconds']['median'])} | "
                 f"{_det_cell(r)} | {_e2_cell(r)} | {ok} |")
    L += ["", "### Rules behind the blocks", ""]
    any_rule = False
    for r in _rows(doc):
        if r["top_rules"]:
            any_rule = True
            L.append(f"- `{r['policy']}`: " + ", ".join(f"`{k}` ×{v}" for k, v in r["top_rules"]))
    if not any_rule:
        L.append("No policy produced a new alert on the replayed PRs.")
    s = doc["suppressions"]
    L += ["", "## Suppression comments at head", "",
          f"{s['nonblank_lines']} non-blank lines in {s['files']} files. "
          + ", ".join(f"{k}: {v}" for k, v in s["counts"].items())
          + ". Existing suppressions show which tools the team already silences.", ""]
    th = doc["throughput"]
    L += ["## How this was measured", "",
          f"- {th['prs']} PRs, {th['changed_files']} changed target-language files, replay {th['replay_seconds']} s "
          f"({th['prs_per_minute']} PRs/min), total {th['total_seconds']} s.",
          "- A PR is blocked when the policy reports at least one **new** alert: a head alert with no alert of the "
          "same tool and rule on a base line that the diff maps onto it.",
          ("- Semgrep, Opengrep and Bandit scanned only the changed files (their rules see one file at a time); "
           "CodeQL and gosec scanned the full tree." if doc.get("scope", "changed") == "changed" else
           "- Every scanner scanned the full tree at base and head (--scope full).")
          + " `PR scan s` is base + head for one PR. `full scan s` is one full scan of the newest head: the CI "
          "time of a full-scan job, and `alerts at head` is what it would report on day one without a baseline.",
          "- The 95% interval of the block rate is Clopper-Pearson over PRs of this one repository.",
          "- Benchmark columns describe the pinned tool versions on public CVE fixes (E1) and OWASP Benchmark (E2), "
          "not your code. " + (_bench_line(bench) if bench else "No benchmark summary is installed."),
          ""]
    L += ["## Configuration", "",
          "`configs/` holds a GitHub Actions workflow for the recommended policy (`github-actions.yml`), a CodeQL "
          "workflow when CodeQL is part of it (`codeql.yml`) and notes (`README.md`). Review them before use.", ""]
    return "\n".join(L)


def _bench_line(bench: dict) -> str:
    e1 = bench.get("e1")
    e1s = (f"E1: {e1.get('n_cves', '?')} CVEs from {e1.get('n_projects', '?')} projects" if e1 else
           "E1: not included in this summary")
    e2s = ", ".join(sorted(bench.get("e2") or {})) or "none"
    return f"{e1s}; E2 languages: {e2s} (ci-policy-bench {bench.get('version', '?')}, {bench.get('source', '')})."


_CSS = """body{font:15px/1.5 system-ui,sans-serif;max-width:1200px;margin:2em auto;padding:0 1em;color:#1b1f24}
table{border-collapse:collapse;width:100%;font-size:13px}th,td{border:1px solid #d0d7de;padding:4px 6px;
text-align:left;vertical-align:top}th{background:#f6f8fa}tr.pick td{background:#eef6ee}code{font-size:12px}
.note{color:#57606a}@media(prefers-color-scheme:dark){body{background:#0d1117;color:#e6edf3}th{background:#161b22}
th,td{border-color:#30363d}tr.pick td{background:#12261a}.note{color:#8b949e}}"""


def render_html(doc: dict, bench: dict) -> str:
    """Single self-contained HTML page (no scripts, no external resources)."""
    import re

    def md_inline(s: str) -> str:
        s = html.escape(s)
        s = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", s)
        return re.sub(r"`(.+?)`", r"<code>\1</code>", s)

    rec = doc["recommendation"]
    picks = {rec["blocking"], rec["report_only"]}
    out = ["<!doctype html><html lang=en><head><meta charset=utf-8>",
           "<meta name=viewport content='width=device-width,initial-scale=1'>",
           f"<title>cpb advise: {html.escape(Path(doc['repo']).name)}</title><style>{_CSS}</style></head><body>",
           f"<h1>cpb advise: {html.escape(Path(doc['repo']).name)} @ <code>{doc['head'][:12]}</code></h1>"]
    out += [f"<p>{md_inline(x)}</p>" for x in summary_lines(doc)]
    out.append("<h2>Candidate policies</h2><p class=note>Measured on this repository: would block, new alerts, "
               "alerts at head, scan time. From the benchmark (not this repository): E1 recall, E2 score.</p>")
    out.append("<table><tr><th>policy<th>would block<th>new alerts/PR mean (p95)<th>alerts at head<th>full scan s"
               "<th>PR scan s<th>E1 Recall_loc<th>E2 score<th>fits limits?</tr>")
    for r in _rows(doc):
        ap = r["alerts_per_pr"]
        ok = "yes" if r["blocking_ok"] else "no: " + "; ".join(x for x in r["reasons"] if not x.startswith("no bench"))
        cls = " class=pick" if r["policy"] in picks else ""
        out.append(f"<tr{cls}><td><code>{html.escape(r['policy'])}</code><td>{html.escape(_block_cell(r))}"
                   f"<td>{_n(ap['mean'], 2)} ({_n(ap['p95'])})<td>{_n(r['alerts_at_head'])}"
                   f"<td>{_n(r['full_scan_seconds'])}<td>{_n(r['pr_scan_seconds']['median'])}"
                   f"<td>{html.escape(_det_cell(r))}<td>{html.escape(_e2_cell(r))}<td>{html.escape(ok)}</tr>")
    out.append("</table>")
    md = render_md(doc, bench)
    tail = md.split("### Rules behind the blocks", 1)[1]
    out.append("<h3>Rules behind the blocks</h3>")
    for line in tail.split("\n"):
        if line.startswith("## "):
            out.append(f"<h2>{html.escape(line[3:])}</h2>")
        elif line.startswith("- "):
            out.append(f"<li>{md_inline(line[2:])}</li>")
        elif line.strip():
            out.append(f"<p>{md_inline(line)}</p>")
    out.append(f"<p class=note>ci-policy-bench {html.escape(doc['cpb_version'])}. Data: advise.json.</p></body></html>")
    return "\n".join(out)


# ---------------------------------------------------------------- configs
def _policy(doc: dict, pid: str | None) -> dict | None:
    if not pid:
        return None
    for p in doc["policies"]:
        if p["id"] == pid:
            if "union" in p:
                # flat member specs: each part has "tools" (a union of unions is flattened too)
                return {"id": pid, "parts": [part for q in p["union"] for part in _policy(doc, q)["parts"]]}
            return {"id": pid, "parts": [p]}
    return None


def _langs(doc: dict) -> list[str]:
    return [lg for lg, v in doc["languages"].items() if v["selected"]]


def _rule_dirs(doc: dict) -> list[str]:
    from .advise import RULE_DIRS
    return sorted({d for lg in _langs(doc) for d in RULE_DIRS.get(lg, [])})


def _steps(doc: dict, part: dict, blocking: bool) -> list[str]:
    tools = part["tools"]
    sev = part.get("severity_min", "all")
    fail = blocking
    dirs = _rule_dirs(doc)
    cfg = " ".join(f"--config /tmp/semgrep-rules/{d}" for d in dirs)
    base = "${{ github.event.pull_request.base.sha }}"
    s: list[str] = []
    if tools == ["semgrep"] or tools == ["opengrep"]:
        eng = tools[0]
        s += ["      - name: \"Fetch the pinned semgrep-rules snapshot (2024-12-13, LGPL-2.1 + Commons Clause)\"",
              "        run: |",
              f"          git clone -q --filter=blob:none --no-checkout {RULES_URL} /tmp/semgrep-rules",
              f"          git -C /tmp/semgrep-rules sparse-checkout set {' '.join(dirs)}",
              f"          git -C /tmp/semgrep-rules checkout -q {RULES_SHA}"]
        if eng == "semgrep":
            s += ["      - run: pip install semgrep==1.187.0", "      - name: Semgrep CE (new findings only)",
                  "        env: {SEMGREP_SEND_METRICS: \"off\", SEMGREP_ENABLE_VERSION_CHECK: \"0\"}"]
            exe = "semgrep scan --metrics off"
        else:
            s += ["      - name: Install Opengrep 2.1.0 (sha256-checked)", "        run: |",
                  f"          curl -fsSL -o \"$RUNNER_TEMP/opengrep\" {OPENGREP['url']}",
                  f"          echo \"{OPENGREP['sha256']}  $RUNNER_TEMP/opengrep\" | sha256sum -c -",
                  "          chmod +x \"$RUNNER_TEMP/opengrep\"", "      - name: Opengrep (new findings only)"]
            exe = '"$RUNNER_TEMP/opengrep" scan'
        flags = [cfg, f"--baseline-commit {base}", "--sarif --output scan.sarif"]
        if sev == "high":
            flags.append("--severity ERROR")
        if fail:
            flags.append("--error")
        s += ["        run: |", f"          {exe} {' '.join(flags)} ."]
    elif tools == ["bandit"]:
        lvl = " --severity-level high" if sev == "high" else ""
        s += ["      - run: pip install 'bandit[sarif]==1.9.4'",
              "      - name: \"Bandit on the files this PR changes, against the same files at base\"",
              "        run: |",
              f"          git diff --name-only --diff-filter=AMR {base} HEAD -- '*.py' > /tmp/changed.txt",
              "          [ -s /tmp/changed.txt ] || exit 0",
              f"          git worktree add -q /tmp/base {base}",
              "          (cd /tmp/base && while read -r f; do [ -f \"$f\" ] && echo \"$f\"; done < /tmp/changed.txt"
              " > /tmp/base-files.txt; [ -s /tmp/base-files.txt ] && xargs bandit -q -f json -o /tmp/base.json"
              " < /tmp/base-files.txt) || true",
              f"          xargs bandit{lvl} $( [ -s /tmp/base.json ] && echo -b /tmp/base.json ) < /tmp/changed.txt"
              + ("" if fail else " || true")]
    elif tools == ["gosec"]:
        lvl = " -severity high" if sev == "high" else ""
        s += [f"      - uses: {SETUP_GO}", "        with: {go-version: '1.27.4'}",
              "      - run: go install github.com/securego/gosec/v2/cmd/gosec@v2.30.0",
              "      - name: \"gosec (no baseline mode, so existing findings are reported too; see advise.md)\"",
              f"        run: gosec{lvl}{'' if fail else ' -no-fail'} ./..."]
    return s


def _workflow(doc: dict, pid: str, blocking: bool) -> list[str]:
    pol = _policy(doc, pid)
    name = ("block" if blocking else "report") + "-" + pid.replace(":", "-").replace("+", "-")
    lines = [f"  {name}:", "    runs-on: ubuntu-latest", "    permissions: {contents: read}", "    steps:",
             f"      - uses: {CHECKOUT}", "        with: {fetch-depth: 0}"]
    has = False
    for part in pol["parts"]:
        if any(t.startswith("codeql") for t in part["tools"]):
            continue
        lines += _steps(doc, part, blocking)
        has = True
    return lines if has else []


def github_actions(doc: dict) -> str:
    rec = doc["recommendation"]
    head = ["# Generated by `cpb advise` (ci-policy-bench " + doc["cpb_version"] + "). Review before use.",
            "# Policy choice and its evidence: advise.md. Actions are pinned to commit SHAs.",
            "name: sast", "on:", "  pull_request:", "jobs:"]
    body: list[str] = []
    if rec["blocking"]:
        body += _workflow(doc, rec["blocking"], True)
    if rec["report_only"]:
        body += _workflow(doc, rec["report_only"], False)
    if not body:
        body = ["  none:", "    runs-on: ubuntu-latest", "    steps:",
                "      - run: echo 'No non-CodeQL policy recommended; see codeql.yml and advise.md'"]
    return "\n".join(head + body) + "\n"


def codeql_workflow(doc: dict, pid: str, blocking: bool) -> str | None:
    pol = _policy(doc, pid)
    parts = [p for p in (pol or {}).get("parts", []) if any(t.startswith("codeql") for t in p["tools"])]
    if not parts:
        return None
    part = parts[0]
    suite = "security-extended" if any("extended" in t for t in part["tools"]) else "default"
    langs = sorted({t.rsplit("-", 1)[1] for t in part["tools"]})
    thr = "High or higher" if part.get("severity_min") == "high" else "Any"
    mode = {"go": "autobuild"}
    return "\n".join([
        f"# Generated by `cpb advise`. CodeQL `{suite}` for {', '.join(langs)} ({'blocking' if blocking else 'report-only'}).",
        "# Blocking is configured in the repository, not here: Settings → Rules → Rulesets → 'Require code scanning",
        f"# results' → CodeQL, security alerts threshold '{thr}'" + ("" if blocking else " (or leave unset: report only)") + ".",
        "# CodeQL is free for public repositories; private repositories need GitHub Code Security.",
        "name: codeql", "on:", "  pull_request:", "  push:", "    branches: [main]", "jobs:", "  analyze:",
        "    runs-on: ubuntu-latest", "    permissions: {security-events: write, contents: read}",
        "    strategy:", "      matrix:", "        include:"] +
        [f"          - {{language: {lg}, build-mode: {mode.get(lg, 'none')}}}" for lg in langs] +
        ["    steps:", f"      - uses: {CHECKOUT}", f"      - uses: github/codeql-action/init@{CODEQL_ACTION}",
         "        with:", "          languages: ${{ matrix.language }}", "          build-mode: ${{ matrix.build-mode }}",
         f"          queries: {'security-extended' if suite == 'security-extended' else ''}".rstrip(),
         f"      - uses: github/codeql-action/analyze@{CODEQL_ACTION}", ""])


def write_configs(doc: dict, d: Path) -> None:
    d.mkdir(parents=True, exist_ok=True)
    rec = doc["recommendation"]
    (d / "github-actions.yml").write_text(github_actions(doc), encoding="utf-8")
    cq = None
    for pid, blocking in ((rec["blocking"], True), (rec["report_only"], False)):
        if pid and cq is None:
            cq = codeql_workflow(doc, pid, blocking)
    if cq:
        (d / "codeql.yml").write_text(cq, encoding="utf-8")
    elif (d / "codeql.yml").exists():
        (d / "codeql.yml").unlink()
    notes = ["# Configuration notes (cpb advise)", "",
             f"- Blocking policy: `{rec['blocking'] or 'none'}`; report-only: `{rec['report_only'] or 'none'}`.",
             "- `github-actions.yml`: Semgrep/Opengrep use `--baseline-commit` so only findings new in the PR fail the "
             "job, like the replay that measured the block rate. Semgrep matches findings by its own fingerprint, not "
             "by the line mapping cpb used, so counts can differ slightly.",
             "- `--severity ERROR` is how the `:high` policies map to Semgrep/Opengrep: the 2024-12 rules mark high "
             "severity as ERROR.",
             "- Bandit has no diff mode; the job compares the changed files with the same files at the PR base "
             "(`-b`, matched by file, test id and code, not line).",
             "- gosec has no baseline: the job reports every finding in the module; see 'alerts at head' in advise.md.",
             "- The rules are the frozen 2024-12-13 semgrep-rules snapshot the benchmark used (LGPL-2.1 + Commons "
             "Clause v1.0). Current semgrep-rules are under the Semgrep Rules License v1.0 and give different results.",
             ""]
    (d / "README.md").write_text("\n".join(notes), encoding="utf-8")


def write_sarif(doc: dict, path: Path) -> None:
    from .model import Alert
    by_tool: dict[str, list] = {}
    for p in doc["prs"]:
        for a in p["new"]:
            by_tool.setdefault(a["tool"], []).append(Alert.from_dict(a))
    runs = []
    for tool, al in sorted(by_tool.items()):
        meta = {a.rule: {"cwes": list(a.cwes), "severity": a.severity} for a in al}
        runs += to_sarif(sorted(set(al), key=lambda a: a.key()), tool, meta)["runs"]
    path.write_text(json.dumps({"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
                                "runs": runs}, indent=1), encoding="utf-8")
