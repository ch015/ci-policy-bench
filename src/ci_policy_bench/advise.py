"""`cpb advise`: pick a SAST CI policy for one repository (v0.3).

Replays the repository's recent landing points (merge commits, or
first-parent commits for squash-merge histories), runs the installed
scanners on base and head, and counts per candidate policy the new alerts
per PR, the share of PRs it would block, the suppression comments already in
the code and the scanner time. These are measured on the user's repository.
Detection power comes from this project's benchmark (E1 real CVE fixes, E2
OWASP Benchmark), shipped with the package (resources/benchmark-summary.json);
it is NOT measured on the user's repository.

Scan scope per PR:
  * file-local scanners (Semgrep CE, Opengrep, Bandit) scan only the files
    the PR changed, at base and at head. Their rules see one file at a time
    (Semgrep CE / Opengrep without --enable-interfile, Bandit), so a new
    alert can only appear in a changed file, and the result equals a full
    scan for the purpose of new alerts.
  * whole-program scanners (CodeQL, gosec) scan the full tree at base and
    at head (cached by commit).
A new alert is a head alert with no alert of the same tool and rule on a
base line the diff maps onto it (the E3 rule, DESIGN §7.3).

The repository is read with git only (`git cat-file`, `git diff`); nothing
is written into it, nothing is sent anywhere, and scanners run with network
features off (Semgrep metrics/version check off, Go module downloads off,
CodeQL --no-download).
"""

from __future__ import annotations

import json
import os
import shutil
import statistics
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import __version__
from .diffmap import LineMap, diff_commits
from .functions import language_of
from .model import Alert
from .policy import Policy, UnionPolicy, union
from .replay import new_alerts, suppressions
from .runner import cached_run, parallel_map
from .sarif import load_sarif, normalize_sarif
from .scoring.stats import clopper_pearson
from .snapshot import checkout, git_batch, list_files
from .tools import make_adapter
from .util import CpbError, git, write_json

LANGS = ("python", "javascript", "typescript", "java", "go")
FILE_LOCAL = {"semgrep", "opengrep", "bandit"}
CODEQL_LANG = {"python": "python", "javascript": "javascript", "typescript": "javascript", "java": "java",
               "go": "go"}
CODEQL_PACK = {"python": "codeql/python-queries@1.9.2", "javascript": "codeql/javascript-queries@2.5.2",
               "java": "codeql/java-queries@1.12.2", "go": "codeql/go-queries@1.6.16"}
RULE_DIRS = {"python": ["python"], "javascript": ["javascript"], "typescript": ["typescript", "javascript"],
             "java": ["java"], "go": ["go"]}
EXIT_OK, EXIT_INPUT, EXIT_NO_POLICY, EXIT_TOOL_FAILED = 0, 2, 3, 4


@dataclass
class Options:
    repo: Path
    prs: int = 20
    since: str | None = None
    until: str | None = None
    branch: str = "HEAD"
    mode: str = "auto"
    tools: list[str] | None = None  # None = every installed scanner except CodeQL
    languages: list[str] | None = None
    max_block_rate: float = 0.10
    max_ci_seconds: float | None = None
    bound: str = "point"  # point | upper: compare the block-rate estimate or its 95% upper bound
    prefer: str = "detection"  # detection | friction | speed
    out: Path = Path("cpb-advise")
    jobs: int = 2
    scope: str = "changed"  # changed: file-local scanners scan only changed files; full: every scanner, full tree
    min_lang_share: float = 0.05
    home: Path | None = None
    extra: dict = field(default_factory=dict)


# ---------------------------------------------------------------- input
def validate_repo(repo: Path, branch: str) -> str:
    repo = Path(repo).expanduser()
    if not repo.exists():
        raise CpbError(f"--repo {repo}: no such directory")
    try:
        top = git(repo, "rev-parse", "--show-toplevel", check=True).strip()
    except CpbError:
        top = ""
    try:
        is_bare = git(repo, "rev-parse", "--is-bare-repository").strip() == "true"
    except CpbError as exc:
        raise CpbError(f"--repo {repo}: not a git repository (clone it with `git clone <url>` first)") from exc
    if not top and not is_bare:
        raise CpbError(f"--repo {repo}: not a git repository")
    if git(repo, "rev-parse", "--is-shallow-repository").strip() == "true":
        raise CpbError(f"--repo {repo}: shallow clone; PR history is incomplete. Run `git fetch --unshallow` "
                       "in that clone (or clone without --depth) and try again")
    try:
        return git(repo, "rev-parse", "--verify", f"{branch}^{{commit}}").strip()
    except CpbError as exc:
        raise CpbError(f"--branch {branch!r}: no such commit in {repo}") from exc


def detect_languages(repo: Path, sha: str, min_share: float) -> dict[str, dict]:
    """Languages by bytes of tracked source files at `sha` (git ls-tree sizes)."""
    out = git(repo, "ls-tree", "-r", "-l", "-z", sha)
    by: dict[str, dict] = {}
    for entry in out.split("\0"):
        if not entry or "\t" not in entry:
            continue
        meta, path = entry.split("\t", 1)
        parts = meta.split()
        if len(parts) < 4 or parts[1] != "blob" or not parts[3].isdigit():
            continue
        lang = language_of(path)
        if lang is None or _vendored(path):
            continue
        d = by.setdefault(lang, {"files": 0, "bytes": 0})
        d["files"] += 1
        d["bytes"] += int(parts[3])
    total = sum(d["bytes"] for d in by.values()) or 1
    for d in by.values():
        d["share"] = round(d["bytes"] / total, 4)
        d["selected"] = d["share"] >= min_share
    return dict(sorted(by.items(), key=lambda kv: -kv[1]["bytes"]))


def _vendored(path: str) -> bool:
    p = "/" + path.lower()
    return any(s in p for s in ("/node_modules/", "/vendor/", "/third_party/", "/dist/", ".min.js"))


def landing_points(repo: Path, head: str, opts: Options) -> tuple[str, list[tuple[str, str]]]:
    """Most recent landing points first.

    mode auto: merge commits when at least half of the recent first-parent
    commits in range (the last max(2N, 50)) are merges, else every
    first-parent commit (squash or rebase merging). Repositories that
    switched from merge commits to squash merges long ago would otherwise
    replay years-old merges.
    """
    base = ["rev-list", "--first-parent"]
    if opts.since:
        base.append(f"--since={opts.since}T00:00:00")
    if opts.until:
        base.append(f"--until={opts.until}T23:59:59")
    mode = opts.mode
    if mode == "auto":
        recent = git(repo, *base, "--parents", "-n", str(max(2 * opts.prs, 50)), head).split("\n")
        recent = [ln.split() for ln in recent if ln.strip()]
        n_merge = sum(1 for ln in recent if len(ln) > 2)
        mode = "merges" if recent and 2 * n_merge >= len(recent) else "first_parent"
    args = base + (["--merges"] if mode == "merges" else [])
    if not opts.since:
        args += ["-n", str(opts.prs)]
    shas = git(repo, *args, head).split()
    out = []
    for sha in shas:
        parents = git(repo, "rev-list", "--parents", "-n", "1", sha).split()[1:]
        if parents:
            out.append((parents[0], sha))
        if len(out) >= opts.prs:
            break
    return mode, out


# ---------------------------------------------------------------- tools
def tool_configs(found: dict, langs: list[str], rules: Path | None, wanted: list[str] | None,
                 with_codeql: bool, cache: Path) -> tuple[list[dict], list[str]]:
    """Adapter configs for the installed scanners that fit the languages."""
    notes, cfgs = [], []
    want = set(wanted) if wanted else None

    def asked(name):
        return (want is None and name != "codeql") or (want is not None and name in want) or \
            (name == "codeql" and with_codeql)

    dirs = sorted({d for lg in langs for d in RULE_DIRS.get(lg, [])})
    for eng in ("semgrep", "opengrep"):
        if not asked(eng):
            continue
        f = found[eng]
        if f.path is None:
            notes.append(f"{eng}: not installed" + (" (cpb setup)" if eng == "opengrep" else
                                                     " (cpb setup --with semgrep)"))
            continue
        if rules is None:
            notes.append(f"{eng}: no rules (run `cpb setup`)")
            continue
        if not dirs:
            continue
        cfgs.append({"id": eng, "adapter": "semgrep", "engine": eng, "binary": f.path, "rules_root": str(rules),
                     "rules_dirs": dirs, "languages": list(langs), "timeout_s": 3600})
    if "python" in langs and asked("bandit"):
        f = found["bandit"]
        if f.path:
            cfgs.append({"id": "bandit", "adapter": "bandit", "binary": f.path, "languages": ["python"],
                         "timeout_s": 3600})
        else:
            notes.append("bandit: not installed (cpb setup)")
    if "go" in langs and asked("gosec"):
        f = found["gosec"]
        if f.path:
            cfgs.append({"id": "gosec", "adapter": "gosec", "binary": f.path, "languages": ["go"],
                         "timeout_s": 3600})
        else:
            notes.append("gosec: not installed (cpb setup --with gosec)")
    if asked("codeql"):
        f = found["codeql"]
        if f.path is None:
            notes.append("codeql: not installed (cpb setup --with codeql --accept-codeql-terms)")
        else:
            for cl in sorted({CODEQL_LANG[lg] for lg in langs if lg in CODEQL_LANG}):
                pack = CODEQL_PACK[cl]
                lang_ids = [lg for lg in langs if CODEQL_LANG.get(lg) == cl]
                for suite, sid in (("code-scanning", "default"), ("security-extended", "extended")):
                    # CodeQL 2.27.6: "Go does not support the none build mode" (seen 2026-12-02),
                    # so Go is extracted with autobuild (`go build`), module downloads off.
                    cfgs.append({"id": f"codeql-{sid}-{cl}", "adapter": "codeql", "binary": f.path,
                                 "language": cl, "languages": lang_ids,
                                 "build_mode": "autobuild" if cl == "go" else "none",
                                 "suite": f"{pack}:codeql-suites/{cl}-{suite}.qls",
                                 "db_cache": str(cache / "codeql-db"), "ram_mb": 4096, "timeout_s": 3600})
    return cfgs, notes


def candidate_policies(tool_ids: list[str]) -> list[dict]:
    """Policies named like the benchmark's (experiments/v0.3-tools.yaml)."""
    ps: list[dict] = []
    for eng in ("semgrep", "opengrep", "bandit", "gosec"):
        if eng in tool_ids:
            ps += [{"id": f"{eng}:all", "tools": [eng]}, {"id": f"{eng}:high", "tools": [eng], "severity_min": "high"}]
    cd = [t for t in tool_ids if t.startswith("codeql-default-")]
    ce = [t for t in tool_ids if t.startswith("codeql-extended-")]
    if cd:
        ps.append({"id": "codeql:default", "tools": cd})
    if ce:
        ps += [{"id": "codeql:security-extended", "tools": ce},
               {"id": "codeql:security-extended:high", "tools": ce, "severity_min": "high"}]
    if "semgrep" in tool_ids and ce:
        ps.append({"id": "semgrep+codeql-ext", "union": ["semgrep:all", "codeql:security-extended"]})
    if "opengrep" in tool_ids and ce:
        ps.append({"id": "opengrep+codeql-ext", "union": ["opengrep:all", "codeql:security-extended"]})
    if "semgrep" in tool_ids and "bandit" in tool_ids:
        ps.append({"id": "semgrep+bandit", "union": ["semgrep:all", "bandit:all"]})
    if "opengrep" in tool_ids and "bandit" in tool_ids:
        ps.append({"id": "opengrep+bandit", "union": ["opengrep:all", "bandit:all"]})
    return ps


def build(policies: list[dict], tool_ids: set[str]) -> dict[str, Policy | UnionPolicy]:
    out: dict = {}
    for d in policies:
        if "union" not in d:
            out[d["id"]] = Policy.from_dict(d, tool_ids)
    for d in policies:
        if "union" in d:
            out[d["id"]] = union([out[p] for p in d["union"]], d["id"])
    return out


# ---------------------------------------------------------------- scanning
def materialize(repo: Path, sha: str, paths: list[str], dest: Path) -> Path:
    """Write only `paths` (and the repository's .semgrepignore) at `sha` into dest."""
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    want = sorted(p for p in set(paths) | {".semgrepignore"}
                  if p and not p.startswith("/") and ".." not in p.split("/") and "\n" not in p)
    data = git_batch(repo, "".join(f"{sha}:{p}\n" for p in want).encode())
    pos = 0
    for p in want:
        nl = data.index(b"\n", pos)
        header = data[pos:nl].decode()
        pos = nl + 1
        if header.endswith(" missing"):
            continue
        kind, size = header.split()[1], int(header.split()[2])
        if kind == "blob":
            t = dest / p
            t.parent.mkdir(parents=True, exist_ok=True)
            t.write_bytes(data[pos:pos + size])
        pos += size + 1
    return dest


class Scanner:
    def __init__(self, cfgs: list[dict], cache: Path, log):
        self.adapters = [make_adapter(c, Path("/")) for c in cfgs]
        self.fp = {a.id: a.version() for a in self.adapters}
        self.over = {a.id: a.severity_overrides() for a in self.adapters}
        self.known = {a.id: a.rule_ids() for a in self.adapters}
        self.cache = cache
        self.log = log

    def kind(self, ad) -> str:
        return ad.cfg.get("engine") or ad.cfg["adapter"]

    def run(self, ad, snap: Path, out: Path, ctx: dict, use_cache: bool):
        rr = cached_run(ad, self.fp[ad.id], snap, out, ctx, str(self.cache / "runs") if use_cache else None)
        alerts = []
        if rr.status == "ok":
            try:
                alerts = normalize_sarif(load_sarif(Path(rr.sarif_path)), ad.id, ad.fmt, ad.sarif_root(snap),
                                         self.over[ad.id], self.known[ad.id])
            except CpbError as exc:  # unreadable SARIF: that scanner failed on this snapshot
                from .tools.base import RunResult
                rr = RunResult("fail", rr.wall_ms, None, str(exc)[:300])
        return rr, alerts


def replay_pr(repo: Path, base: str, head: str, langs: list[str], scanner: Scanner, work: Path,
              scope: str = "changed") -> dict:
    diffs = diff_commits(repo, base, head)
    lm = LineMap(diffs)
    changed_new = sorted({d.new_path for d in diffs if d.new_path and language_of(d.new_path) in langs})
    changed_old = sorted({d.old_path for d in diffs if d.old_path and language_of(d.old_path) in langs})
    rec = {"pr": head[:12], "base": base, "head": head, "changed_files": len(set(changed_new) | set(changed_old)),
           "runs": [], "new": []}
    if not changed_new:
        for ad in scanner.adapters:
            rec["runs"].append({"tool": ad.id, "status": "skipped", "wall_ms": 0, "note": "no target-language change"})
        return rec
    d = Path(tempfile.mkdtemp(prefix="cpb-pr-", dir=work))
    try:
        res: dict[str, dict[str, list[Alert]]] = {}
        for role, sha, paths in (("base", base, changed_old), ("head", head, changed_new)):
            sparse = materialize(repo, sha, paths, d / f"{role}-sparse")
            full = None
            for ad in scanner.adapters:
                local = scanner.kind(ad) in FILE_LOCAL and scope == "changed"
                if not local and full is None:
                    full = checkout(repo, sha, d / f"{role}-full")
                snap = sparse if local else full
                rr, al = scanner.run(ad, snap, d / "sarif" / f"{ad.id}-{role}.sarif",
                                     {"sha": sha, "role": role}, use_cache=not local)
                res.setdefault(ad.id, {})[role] = al
                rec["runs"].append({"tool": ad.id, "role": role, "status": rr.status, "wall_ms": rr.wall_ms,
                                    "cached": rr.cached, "scope": "changed files" if local else "full tree",
                                    "message": rr.message[-300:]})
            shutil.rmtree(sparse, ignore_errors=True)
            if full is not None:
                shutil.rmtree(full, ignore_errors=True)
        for tool, r in res.items():
            if "base" in r and "head" in r:
                rec["new"] += [a.to_dict() for a in new_alerts(r["base"], r["head"], lm)]
    finally:
        shutil.rmtree(d, ignore_errors=True)
    return rec


def head_scan(repo: Path, head: str, scanner: Scanner, work: Path) -> dict:
    """Full scan of the newest head: CI time of a full scan and alerts already present."""
    d = Path(tempfile.mkdtemp(prefix="cpb-head-", dir=work))
    out = {}
    try:
        snap = checkout(repo, head, d / "snap")
        for ad in scanner.adapters:
            rr, al = scanner.run(ad, snap, d / f"{ad.id}.sarif", {"sha": head, "role": "head"}, use_cache=True)
            out[ad.id] = {"status": rr.status, "wall_ms": rr.wall_ms, "cached": rr.cached,
                          "alerts": [a.to_dict() for a in al], "message": rr.message[-300:]}
    finally:
        shutil.rmtree(d, ignore_errors=True)
    return out


# ---------------------------------------------------------------- scoring
def load_benchmark() -> dict:
    p = Path(__file__).resolve().parent / "resources" / "benchmark-summary.json"
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}


def detection(bench: dict, pid: str, langs: dict[str, dict]) -> dict:
    """E1 recall and E2 score of a policy for the repository's languages."""
    e1 = (bench.get("e1") or {}).get("policies", {}).get(pid)
    per_lang, wsum, acc = {}, 0.0, 0.0
    for lg, info in langs.items():
        key = "javascript" if lg == "typescript" else lg
        cell = (e1 or {}).get("by_language", {}).get(key)
        if cell is None and lg == "typescript":
            cell = (e1 or {}).get("by_language", {}).get("typescript")
        per_lang[lg] = cell
        if cell and cell.get("recall_loc") is not None:
            wsum += info["share"]
            acc += info["share"] * cell["recall_loc"]
    e2 = {}
    for lg in langs:
        b = (bench.get("e2") or {}).get(lg, {}).get("policies", {}).get(pid)
        if b is not None:
            e2[lg] = b
    return {"recall_loc_weighted": (acc / wsum) if wsum else None, "coverage_share": wsum,
            "e1_by_language": per_lang, "e1_overall": None if e1 is None else
            {k: e1.get(k) for k in ("recall_loc", "recall_fix", "rar", "n")}, "e2": e2}


def _pctl(xs, q):
    if not xs:
        return None
    v = sorted(xs)
    import math
    return v[min(len(v) - 1, max(0, math.ceil(q * len(v)) - 1))]


def score(doc: dict, opts: Options, bench: dict) -> dict:
    prs = doc["prs"]
    tool_ids = {c["id"] for c in doc["tools"]}
    pols = build(doc["policies"], tool_ids)
    langs = {lg: v for lg, v in doc["languages"].items() if v.get("selected")}
    failed_tools = {r["tool"] for p in prs for r in p["runs"] if r["status"] not in ("ok", "skipped", "na")}
    head = doc.get("head_scan") or {}
    rows = []
    for pid, pol in pols.items():
        tools = tuple(pol.tools)
        bad = sorted(set(tools) & failed_tools)
        valid = [p for p in prs if not any(r["tool"] in tools and r["status"] not in ("ok", "skipped")
                                           for r in p["runs"])]
        counts, by_rule, blocked = [], {}, 0
        scan_ms = []
        for p in valid:
            sel = [a for a in p["new"] if pol.admits(Alert.from_dict(a))]
            counts.append(len(sel))
            blocked += 1 if sel else 0
            for a in sel:
                by_rule[f"{a['tool']}:{a['rule']}"] = by_rule.get(f"{a['tool']}:{a['rule']}", 0) + 1
            scan_ms.append(sum(r["wall_ms"] for r in p["runs"] if r["tool"] in tools))
        n = len(valid)
        lo, hi = clopper_pearson(blocked, n, 0.05) if n else (None, None)
        full_s = None
        existing = None
        if head and all(t in head and head[t]["status"] == "ok" for t in tools):
            full_s = sum(head[t]["wall_ms"] for t in tools) / 1000
            existing = sum(1 for t in tools for a in head[t]["alerts"] if pol.admits(Alert.from_dict(a)))
        det = detection(bench, pid, langs)
        rows.append({
            "policy": pid, "tools": list(tools), "n_prs": n, "n_excluded": len(prs) - n, "failed_tools": bad,
            "alerts_per_pr": {"mean": (sum(counts) / n) if n else None,
                              "median": statistics.median(counts) if counts else None, "p95": _pctl(counts, 0.95),
                              "max": max(counts) if counts else None},
            "blocked_prs": blocked, "block_rate": (blocked / n) if n else None, "block_rate_ci": [lo, hi],
            "top_rules": sorted(by_rule.items(), key=lambda kv: (-kv[1], kv[0]))[:5],
            "pr_scan_seconds": {"median": statistics.median(scan_ms) / 1000 if scan_ms else None,
                                "p95": (_pctl(scan_ms, 0.95) or 0) / 1000 if scan_ms else None},
            "full_scan_seconds": full_s, "alerts_at_head": existing, "detection": det})
    return recommend(rows, opts)


def recommend(rows: list[dict], opts: Options) -> dict:
    def br(r):
        if r["block_rate"] is None:
            return None
        return r["block_rate_ci"][1] if opts.bound == "upper" else r["block_rate"]

    def time_ok(r):
        return opts.max_ci_seconds is None or (r["full_scan_seconds"] is not None and
                                               r["full_scan_seconds"] <= opts.max_ci_seconds)

    def det(r):
        v = r["detection"]["recall_loc_weighted"]
        return -1.0 if v is None else v

    def e2(r):
        xs = [v.get("score") for v in r["detection"]["e2"].values() if v.get("score") is not None]
        return sum(xs) / len(xs) if xs else -1e9

    def speed(r):
        return r["full_scan_seconds"] if r["full_scan_seconds"] is not None else 1e12

    def key(r):
        b = br(r) if br(r) is not None else 1.0
        if opts.prefer == "friction":
            return (-b, det(r), e2(r), -speed(r))
        if opts.prefer == "speed":
            return (-speed(r), det(r), e2(r), -b)
        return (det(r), e2(r), -b, -speed(r), -len(r["tools"]))

    for r in rows:
        reasons = []
        if r["failed_tools"]:
            reasons.append("tool failed: " + ", ".join(r["failed_tools"]))
        if r["n_prs"] == 0:
            reasons.append("no PR could be evaluated")
        elif br(r) is not None and br(r) > opts.max_block_rate:
            reasons.append(f"block rate {'upper bound ' if opts.bound == 'upper' else ''}"
                           f"{100 * br(r):.0f}% > {100 * opts.max_block_rate:.0f}%")
        if not time_ok(r):
            reasons.append("full-scan time unknown" if r["full_scan_seconds"] is None else
                           f"full scan {r['full_scan_seconds']:.0f}s > {opts.max_ci_seconds:.0f}s")
        if r["detection"]["recall_loc_weighted"] is None:
            reasons.append("no benchmark recall for these languages")
        r["blocking_ok"] = not any(x for x in reasons if not x.startswith("no benchmark"))
        r["reasons"] = reasons
    rows.sort(key=lambda r: tuple(-x if isinstance(x, (int, float)) else x for x in key(r)))
    blocking = next((r for r in rows if r["blocking_ok"]), None)
    report_ok = [r for r in rows if not r["failed_tools"] and r["n_prs"] and time_ok(r)]
    report_ok.sort(key=lambda r: (-det(r), -e2(r), speed(r)))
    report_only = report_ok[0] if report_ok else None
    # E1 recall first; E2 (synthetic OWASP score) decides when E1 is absent or tied
    if report_only and blocking and (report_only["policy"] == blocking["policy"] or
                                     (det(report_only), e2(report_only)) <= (det(blocking), e2(blocking))):
        report_only = None
    return {"candidates": rows, "blocking": blocking["policy"] if blocking else None,
            "report_only": report_only["policy"] if report_only else None,
            "priorities": {"max_block_rate": opts.max_block_rate, "bound": opts.bound,
                           "max_ci_seconds": opts.max_ci_seconds, "prefer": opts.prefer}}


# ---------------------------------------------------------------- driver
def advise(opts: Options, log=print) -> tuple[Path, int]:
    from . import toolchain
    t0 = time.monotonic()
    repo = Path(opts.repo).expanduser().resolve()
    head = validate_repo(repo, opts.branch)
    if opts.prs < 1:
        raise CpbError("--prs must be at least 1")
    if not 0 <= opts.max_block_rate <= 1:
        raise CpbError("--max-block-rate must be between 0 and 1 (e.g. 0.1 for 10%)")
    langs = detect_languages(repo, head, opts.min_lang_share)
    if opts.languages:
        bad = sorted(set(opts.languages) - set(LANGS))
        if bad:
            raise CpbError(f"--languages: unsupported {bad}; supported: {list(LANGS)}")
        for lg, v in langs.items():
            v["selected"] = lg in opts.languages
    sel = [lg for lg, v in langs.items() if v["selected"]]
    if not sel:
        raise CpbError(f"no supported language found in {repo} at {head[:12]} "
                       f"(supported: {', '.join(LANGS)}; found: {sorted(langs) or 'none'})")
    log(f"repository {repo} @ {head[:12]}; languages: " +
        ", ".join(f"{lg} {100 * langs[lg]['share']:.0f}%" for lg in sel))
    mode, points = landing_points(repo, head, opts)
    if not points:
        raise CpbError("no landing points (merge or first-parent commits) in the chosen range; "
                       "widen --since/--until or check --branch")
    log(f"PRs: {len(points)} {'merge commits' if mode == 'merges' else 'first-parent commits'} "
        f"from {points[-1][1][:12]} to {points[0][1][:12]}")
    home = opts.home or toolchain.cpb_home()
    found = {n: toolchain.find(n, home) for n in ("semgrep", "opengrep", "bandit", "gosec", "codeql")}
    out = Path(opts.out)
    out.mkdir(parents=True, exist_ok=True)
    cache = home / "cache"
    with_codeql = bool(opts.tools and "codeql" in opts.tools)
    cfgs, notes = tool_configs(found, sel, toolchain.rules_root(home), opts.tools, with_codeql, cache)
    if not cfgs:
        raise CpbError("no scanner available for " + ", ".join(sel) + ": " + "; ".join(notes) +
                       ". Run `cpb setup` first")
    if "go" in sel:
        # gosec and CodeQL's Go autobuild call the Go toolchain: never download
        # modules or toolchains; packages whose dependencies are not in the local
        # module cache are analyzed with type errors (gosec) or fail (CodeQL).
        for k, v in (("GOPROXY", "off"), ("GOTOOLCHAIN", "local"), ("GOFLAGS", "-mod=mod"), ("GOTELEMETRY", "off")):
            os.environ.setdefault(k, v)
    jh = toolchain.java_home(home)
    if "java" in sel and jh and "JAVA_HOME" not in os.environ:
        os.environ["JAVA_HOME"] = str(jh)
        os.environ["PATH"] = f"{jh / 'bin'}{os.pathsep}{os.environ.get('PATH', '')}"
    gobin = toolchain.go_bin_dir(home)
    if gobin and str(gobin) not in os.environ.get("PATH", ""):
        os.environ["PATH"] = f"{gobin}{os.pathsep}{os.environ.get('PATH', '')}"
    for n in notes:
        log(f"note: {n}")
    scanner = Scanner(cfgs, cache, log)
    work = Path(tempfile.mkdtemp(prefix="cpb-advise-"))
    try:
        log(f"scanners: {', '.join(a.id for a in scanner.adapters)}")
        done = [0]

        def one(pt):
            r = replay_pr(repo, pt[0], pt[1], sel, scanner, work, opts.scope)
            done[0] += 1
            log(f"[{done[0]}/{len(points)}] {r['pr']}: {r['changed_files']} changed files, "
                f"{len(r['new'])} new alerts")
            return r

        t_pr = time.monotonic()
        prs = parallel_map(one, points, max(1, opts.jobs))
        pr_s = time.monotonic() - t_pr
        log("full scan of the newest head (CI time, alerts already present)")
        hs = head_scan(repo, head, scanner, work)
        sup = suppressions(repo, head, set(sel))
    finally:
        shutil.rmtree(work, ignore_errors=True)
    policies = candidate_policies([a.id for a in scanner.adapters])
    files_scanned = sum(p["changed_files"] for p in prs)
    doc = {"cpb_version": __version__, "repo": str(repo), "head": head, "branch": opts.branch,
           "mode": mode, "scope": opts.scope, "languages": langs,
           "tools": [{"id": a.id, "kind": scanner.kind(a), **_tool_meta(found, scanner.kind(a), scanner.fp[a.id])}
                     for a in scanner.adapters],
           "tool_notes": notes, "policies": policies, "prs": prs, "head_scan": hs, "suppressions": sup,
           "throughput": {"prs": len(prs), "changed_files": files_scanned, "replay_seconds": round(pr_s, 1),
                          "prs_per_minute": round(60 * len(prs) / pr_s, 2) if pr_s else None,
                          "total_seconds": round(time.monotonic() - t0, 1)}}
    return finish(doc, opts, out, log)


def _tool_meta(found: dict, kind: str, fp: dict) -> dict:
    name = "codeql" if kind == "codeql" else kind
    f = found.get(name)
    return {"version": f.version if f else None, "benchmark_version": f.pinned if f else None,
            "matches_benchmark": bool(f and f.matches_benchmark), "path_source": f.source if f else None}


def finish(doc: dict, opts: Options, out: Path, log=print) -> tuple[Path, int]:
    from .advise_render import render_html, render_md, write_configs, write_sarif
    bench = load_benchmark()
    doc["recommendation"] = score(doc, opts, bench)
    doc["benchmark"] = {k: bench.get(k) for k in ("version", "source", "notes")} if bench else None
    write_json(out / "advise.json", doc)
    (out / "advise.md").write_text(render_md(doc, bench), encoding="utf-8")
    (out / "advise.html").write_text(render_html(doc, bench), encoding="utf-8")
    write_configs(doc, out / "configs")
    write_sarif(doc, out / "new-alerts.sarif")
    rec = doc["recommendation"]
    failed = any(r["status"] not in ("ok", "skipped", "na") for p in doc["prs"] for r in p["runs"])
    log(f"blocking policy: {rec['blocking'] or 'none meets the limits'}"
        + (f"; report-only: {rec['report_only']}" if rec["report_only"] else ""))
    log(f"report: {out / 'advise.html'} (also advise.md, advise.json, configs/)")
    code = EXIT_OK
    if failed:
        code = EXIT_TOOL_FAILED
    if rec["blocking"] is None:
        code = EXIT_NO_POLICY
    return out, code


def rescore(prev: Path, opts: Options, log=print) -> tuple[Path, int]:
    """Re-run only the recommendation on an earlier advise.json (new limits, no scanning)."""
    p = Path(prev)
    if p.is_dir():
        p = p / "advise.json"
    if not p.exists():
        raise CpbError(f"--rescore: {p} not found")
    doc = json.loads(p.read_text(encoding="utf-8"))
    for k in ("prs", "tools", "policies", "languages"):
        if k not in doc:
            raise CpbError(f"--rescore: {p} is not an advise.json (missing {k!r})")
    out = Path(opts.out)
    out.mkdir(parents=True, exist_ok=True)
    return finish(doc, opts, out, log)
