"""Pipeline stages: select -> run (tools) -> score -> report (DESIGN §9.1)."""

from __future__ import annotations

import json
import os
import platform
import shutil
import sys
import time
from pathlib import Path

import yaml

from . import __version__
from .config import config_hash, require_file
from .cwe import CweMatcher
from .diffmap import diff_commits
from .fixtures import build_from_recipe
from .matching import build_fix_location
from .model import Target
from .provenance import (born_dates, fixture_leak, load_born_file, semgrep_rule_files,
                         semgrep_test_file, window_hashes)
from .sarif import load_sarif, normalize_sarif
from .scoring.recall import Scorer, build_policies
from .snapshot import checkout, index_snapshot, snapshot_root
from .targets import load_list, seal_holdout, select
from .tools import make_adapter
from .tools.base import version_matches
from .tools.external import drop_codeql_dbs
from .runner import cached_run, code_fingerprint, parallel_map, repo_dirty
from .util import (CpbError, canonical_json, git, read_json, read_jsonl, sha256_bytes, sha256_file, split_lines,
                   write_json, write_jsonl)

ROOT = Path(".")


def _load_meta(path: Path) -> dict:
    text = Path(path).read_text(encoding="utf-8")
    data = json.loads(text) if str(path).endswith(".json") else (yaml.safe_load(text) or {})
    # `cpb meta repos` writes {retrieved, repos: {...}}; hand-written files are flat
    return data["repos"] if isinstance(data.get("repos"), dict) and "retrieved" in data else data


# ---------------------------------------------------------------------------
def _select_settings(cfg: dict) -> dict:
    s = cfg.get("select", {})
    return {
        "languages": s.get("languages", ["python", "javascript", "typescript"]),
        "max_lang_files": s.get("max_lang_files", 10),
        "applicable_cwes_file": s.get("applicable_cwes", "specs/cwe/sast-applicable.yaml"),
        "osi_allowlist_file": s.get("osi_allowlist", "specs/spdx/osi-allowlist.yaml"),
        "holdout_from": s.get("holdout_from", "2026-01-01"),
        "dev_fraction": s.get("dev_fraction", 0.2),
        "seed": cfg["seed"],
        **({"max_repo_kb": s["max_repo_kb"]} if s.get("max_repo_kb") else {}),
        **({"limit": s["limit"]} if s.get("limit") else {}),
    }


def selection_hash(cfg: dict) -> str:
    """Hash of everything that decides the selection (review m-04)."""
    st = _select_settings(cfg)
    parts = {"settings": st,
             "dataset": sha256_file(require_file(cfg["dataset"], "run `cpb ingest` or see README")),
             "repos_meta": sha256_file(require_file(cfg["repos_meta"])),
             "fixtures": sha256_file(Path(cfg["fixtures"])) if cfg.get("fixtures") else None,
             "applicable_cwes": sha256_file(require_file(st["applicable_cwes_file"])),
             "osi_allowlist": sha256_file(require_file(st["osi_allowlist_file"])),
             "cpb_version": __version__}
    return sha256_bytes(canonical_json(parts).encode())


def stage_select(cfg: dict) -> Path:
    work = Path(cfg["workdir"])
    repo_root = Path(cfg["repo_root"])
    key = selection_hash(cfg)
    if cfg.get("fixtures"):
        build_from_recipe(require_file(cfg["fixtures"]), repo_root)
    rows = read_jsonl(Path(cfg["dataset"]))
    meta = _load_meta(Path(cfg["repos_meta"]))
    st = _select_settings(cfg)
    scfg = dict(st, applicable_cwes=load_list(Path(st["applicable_cwes_file"]), "cwes"),
                osi_allowlist=load_list(Path(st["osi_allowlist_file"]), "licenses"))
    targets, counts, held = select(rows, meta, repo_root, scfg)
    s = cfg.get("select", {})
    salt = os.environ.get(s.get("holdout_salt_env", "CPB_HOLDOUT_SALT")) or s.get("holdout_salt")
    if held and not salt:
        raise CpbError("held-out CVEs found but no holdout salt: set CPB_HOLDOUT_SALT (see .env_template)")
    work.mkdir(parents=True, exist_ok=True)
    write_jsonl(work / "targets.jsonl", [t.to_dict() for t in targets])
    write_json(work / "select.json", {"attrition": counts, "selection_hash": key})
    (work / "holdout.sha256.txt").write_text("".join(h + "\n" for h in seal_holdout(held, salt or "")),
                                             encoding="utf-8")
    return work / "targets.jsonl"


def _ensure_selection(cfg: dict) -> Path:
    """Reuse the workdir selection only if it was made with the same inputs."""
    work = Path(cfg["workdir"])
    sel = work / "select.json"
    if not (work / "targets.jsonl").exists() or not sel.exists() or \
            read_json(sel).get("selection_hash") != selection_hash(cfg):
        stage_select(cfg)
    return work / "targets.jsonl"


# ---------------------------------------------------------------------------
_LOCATION_KEYS = ("workdir", "results_dir", "repo_root")


def _provenance_fingerprint(cfg: dict) -> dict:
    prov = cfg.get("provenance", {}) or {}
    out: dict = {}
    if prov.get("born_file"):
        out["born_file"] = sha256_file(require_file(prov["born_file"]))
    for tool_id, rr in sorted((prov.get("rules_repos") or {}).items()):
        repo = Path(rr["path"])
        if (repo / ".git").exists():
            out[tool_id] = {"git_head": git(repo, "rev-parse", "HEAD").strip(),
                            "dirty": bool(git(repo, "status", "--porcelain").strip())}
        else:
            out[tool_id] = None
    return out


def _run_id(cfg: dict, targets: list[Target], fingerprints: dict) -> str:
    """Content-addressed run id (review M-05).

    Hashes the experiment settings, the selected targets, the code version and
    a content fingerprint of every tool (pattern and recorded-SARIF hashes,
    engine versions, rules checkout HEAD) and of the provenance inputs.
    Output locations and local clone paths are excluded so the same
    experiment gets the same id on any machine or checkout location.
    """
    clean = {k: v for k, v in cfg.items()
             if k not in _LOCATION_KEYS and k not in ("parallel", "keep_snapshots", "tool_cache", "keep_codeql_db")
             and not k.startswith("_")}
    prov = dict(clean.get("provenance") or {})
    if prov.get("rules_repos"):
        prov["rules_repos"] = sorted(prov["rules_repos"])
    clean["provenance"] = prov
    tgt = [{k: v for k, v in t.to_dict().items() if k != "repo"} for t in sorted(targets, key=lambda x: x.cve_id)]
    h = sha256_bytes((canonical_json(clean) + canonical_json(tgt) + canonical_json(fingerprints)
                      + __version__ + code_fingerprint()).encode())
    return f"{cfg['name']}-{h[:12]}"


def repeats(ad) -> int:
    """Runs per snapshot for a tool (`repeat:` in the tool config, default 1).

    Semgrep CE 1.187.0 was not deterministic even with per-rule timeouts off
    (DESIGN §9.5: 13 of ~6,100 E1 alerts differed between two runs), so v0.3
    runs the Semgrep-engine tools 3 times and reports the majority (DESIGN §10.4).
    """
    k = int(ad.cfg.get("repeat", 1))
    if k < 1 or k % 2 == 0:
        raise CpbError(f"tool {ad.id}: repeat must be an odd number >= 1 (majority rule), got {k}")
    return k


def majority(per_rep: list[list]) -> list:
    """Alerts present in more than half of the runs (all of them when k = 1)."""
    if len(per_rep) == 1:
        return per_rep[0]
    seen: dict = {}
    for al in per_rep:
        for a in set(al):
            seen[a] = seen.get(a, 0) + 1
    return sorted((a for a, n in seen.items() if 2 * n > len(per_rep)), key=lambda a: a.key())


def _l_windows(texts: dict[str, str], L) -> set[str]:
    out: set[str] = set()
    for path, lines in L.lines.items():
        src = split_lines(texts.get(path, ""))
        spans = [(f.start, f.end) for f in L.funcs.get(path, [])]
        spans += [(max(1, x - 2), x + 2) for x in L.orphan.get(path, set())]
        for s, e in spans:
            out |= window_hashes(src[s - 1:e])
    return out


TOOLS_LOCK = Path("specs/tools.lock.yaml")


def stage_tools(cfg: dict) -> Path:
    work = Path(cfg["workdir"])
    targets_path = _ensure_selection(cfg)
    targets = [Target.from_dict(r) for r in read_jsonl(targets_path)]
    adapters = [make_adapter(t, ROOT) for t in cfg["tools"]]
    # Pins and fingerprints are checked BEFORE any tool runs; a mismatch stops
    # the run with nothing written (review M-04).
    fingerprints = {"tools": {a.id: a.version() for a in adapters}, "provenance": _provenance_fingerprint(cfg)}
    run_id = _run_id(cfg, targets, fingerprints)
    out = Path(cfg["results_dir"]) / run_id
    if out.exists():
        shutil.rmtree(out)  # never mix files of an earlier, interrupted run
    out.mkdir(parents=True)
    languages = set(cfg.get("select", {}).get("languages", ["python", "javascript", "typescript"]))
    started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    # provenance
    born: dict[str, dict[str, str]] = {}
    prov = cfg.get("provenance", {}) or {}
    if prov.get("born_file"):
        born.update(load_born_file(require_file(prov["born_file"])))
    rule_tests: dict[str, dict[str, list[str]]] = {}
    per_repo: dict[tuple, tuple] = {}  # tools sharing one rules checkout are computed once
    for tool_id, rr in sorted((prov.get("rules_repos") or {}).items()):
        repo = Path(rr["path"])
        key = (str(repo.resolve()), rr.get("subdir", "."))
        if key not in per_repo:
            files = semgrep_rule_files(repo, rr.get("subdir", "."))
            tests = {rid: [p.read_text(encoding="utf-8", errors="replace") for p in semgrep_test_file(repo / rel)]
                     for rid, rel in files.items()}
            per_repo[key] = (born_dates(repo, files), tests)
        dates, tests = per_repo[key]
        born.setdefault(tool_id, {}).update(dates)
        rule_tests[tool_id] = tests
    known_ids = {a.id: a.rule_ids() for a in adapters}
    overrides = {a.id: a.severity_overrides() for a in adapters}

    snaps, snaps_tmp = snapshot_root(work)

    def one(t: Target):
        cves_, alerts_, runs_, timing_, reps_ = [], [], [], [], []
        repo = Path(t.repo)
        pre_index, pre_texts = index_snapshot(repo, t.parent, languages)
        post_index, _ = index_snapshot(repo, t.fix, languages)
        diffs = diff_commits(repo, t.parent, t.fix)
        L = build_fix_location(diffs, pre_index, post_index)
        lw = _l_windows(pre_texts, L)
        leak: dict[str, dict[str, list[str]]] = {}
        for role, sha in (("pre", t.parent), ("post", t.fix)):
            snap = checkout(repo, sha, snaps / t.cve_id / role)
            for ad in adapters:
                ctx = {"cve_id": t.cve_id, "role": role, "sha": sha, "language": t.language,
                       "languages": t.languages}
                if not ad.supports(t):
                    runs_.append({"cve_id": t.cve_id, "role": role, "tool": ad.id, "status": "na", "message": ""})
                    continue
                k = repeats(ad)
                per_rep: list[list] = []
                status, message = "ok", ""
                for i in range(k):
                    name = f"{role}.sarif" if k == 1 else f"{role}.r{i}.sarif"
                    sarif_path = work / "sarif" / ad.id / t.cve_id / name
                    fp = fingerprints["tools"][ad.id] if k == 1 else {**fingerprints["tools"][ad.id], "rep": i}
                    rr = cached_run(ad, fp, snap, sarif_path, {**ctx, "rep": i}, cfg.get("tool_cache"))
                    timing_.append({"cve_id": t.cve_id, "role": role, "tool": ad.id, "wall_ms": rr.wall_ms,
                                    "cached": rr.cached, **({"rep": i} if k > 1 else {})})
                    if rr.status != "ok":
                        status, message = rr.status, rr.message
                        break
                    per_rep.append(normalize_sarif(load_sarif(Path(rr.sarif_path)), ad.id, ad.fmt,
                                                   ad.sarif_root(snap), overrides[ad.id], known_ids[ad.id]))
                runs_.append({"cve_id": t.cve_id, "role": role, "tool": ad.id, "status": status,
                              "message": message})
                if status != "ok":
                    continue
                found = majority(per_rep)
                if k > 1:
                    for i, al in enumerate(per_rep):
                        reps_ += [{"cve_id": t.cve_id, "role": role, "rep": i, **a.to_dict()} for a in al]
                for a in found:
                    alerts_.append({"cve_id": t.cve_id, "role": role, **a.to_dict()})
                    if role == "pre" and ad.id in rule_tests and a.rule not in leak.get(ad.id, {}):
                        reasons = fixture_leak(rule_tests[ad.id].get(a.rule, []), t.cve_id,
                                               t.project.split("/")[-1], lw)
                        if reasons:
                            leak.setdefault(ad.id, {})[a.rule] = reasons
            if not cfg.get("keep_codeql_db", False):
                drop_codeql_dbs(adapters, sha)
            if not cfg.get("keep_snapshots", True):
                shutil.rmtree(snap, ignore_errors=True)
        cves_.append({"cve_id": t.cve_id, "project": t.project, "language": t.language,
                      "languages": t.languages, "published": t.published, "cwes": t.cwes, "split": t.split,
                      "fix": t.fix, "parent": t.parent,
                      "L": L.to_dict(), "pre_index": {p: v.to_dict() for p, v in sorted(pre_index.items())},
                      "diffs": [d.to_dict() for d in diffs], "leak": leak})
        return cves_, alerts_, runs_, timing_, reps_

    cves, alerts, runs, timing, rep_alerts = [], [], [], [], []
    # CVEs are independent; results are sorted below, so the output does not
    # depend on `parallel` (DESIGN §10.4).
    try:
        for c_, a_, r_, t_, p_ in parallel_map(one, sorted(targets, key=lambda x: x.cve_id),
                                               int(cfg.get("parallel", 1)), label=cfg["name"]):
            cves += c_
            alerts += a_
            runs += r_
            timing += t_
            rep_alerts += p_
    finally:
        if snaps_tmp:
            shutil.rmtree(snaps, ignore_errors=True)

    alerts.sort(key=lambda a: (a["cve_id"], a["role"], a["tool"], a["rule"], a["path"], a["start"], a["end"]))
    runs.sort(key=lambda r: (r["cve_id"], r["role"], r["tool"]))
    write_json(out / "experiment.json", {k: v for k, v in cfg.items() if not k.startswith("_")})
    write_jsonl(out / "targets.jsonl", [t.to_dict() for t in sorted(targets, key=lambda x: x.cve_id)])
    shutil.copyfile(work / "select.json", out / "select.json")  # the report reads this copy (review m-03)
    write_json(out / "cves.json", cves)
    write_jsonl(out / "alerts.jsonl", alerts)
    write_jsonl(out / "runs.jsonl", runs)
    write_jsonl(out / "timing.jsonl", timing)
    if rep_alerts:
        rep_alerts.sort(key=lambda a: (a["cve_id"], a["role"], a["tool"], a["rep"], a["rule"], a["path"], a["start"],
                                       a["end"]))
        write_jsonl(out / "alerts_reps.jsonl", rep_alerts)
    write_json(out / "born.json", born)
    # written last: stage_score treats a run without a manifest as incomplete
    write_json(out / "manifest.json", _manifest(cfg, out, fingerprints, targets, started))
    return out


def _manifest(cfg, out: Path, fingerprints: dict, targets, started) -> dict:
    try:
        repo_commit = git(Path("."), "rev-parse", "HEAD").strip()
        dirty = repo_dirty(Path("."))
    except CpbError:
        repo_commit, dirty = None, None
    lock = Path("uv.lock")
    return {
        "cpb_version": __version__,
        "run_id": out.name,
        "experiment": cfg.get("_path"),
        "config_sha256": config_hash(cfg),
        "dataset_sha256": sha256_file(Path(cfg["dataset"])),
        "uv_lock_sha256": sha256_file(lock) if lock.exists() else None,
        "tools_lock_sha256": sha256_file(TOOLS_LOCK) if TOOLS_LOCK.exists() else None,
        "tools": fingerprints["tools"],
        "tool_fingerprints": fingerprints["tools"],
        "provenance": fingerprints["provenance"],
        "targets": [{"cve_id": t.cve_id, "repo": t.project, "parent": t.parent, "fix": t.fix}
                    for t in sorted(targets, key=lambda x: x.cve_id)],
        "seed": cfg["seed"],
        "command": " ".join(sys.argv),
        "python": platform.python_version(),
        "platform": platform.platform(),
        "cpu_count": os.cpu_count(),
        "repo_commit": repo_commit,
        "repo_dirty": dirty,
        "code_sha256": code_fingerprint(),
        "started_utc": started,
        "finished_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "note": "timestamps and timing.jsonl vary between runs; scores.json and report.md must not",
    }


# ---------------------------------------------------------------------------
CWE_FETCH_HINT = "run `cpb fetch dataset --spec specs/datasets/cwe-4.21.yaml --dest data/cwe`"


def _check_manifest(run_dir: Path) -> dict:
    man = read_json(require_file(run_dir / "manifest.json",
                                 "the run is incomplete or failed; rerun `cpb run <experiment> --stage tools`"))
    if man.get("run_id") != run_dir.name:
        raise CpbError(f"manifest run_id {man.get('run_id')!r} does not match directory {run_dir.name!r}")
    for tid, v in (man.get("tools") or {}).items():
        pinned = v.get("pinned")
        if pinned and not version_matches(str(pinned), v.get("version")):
            raise CpbError(f"tool {tid}: recorded version {v.get('version')!r} does not match pinned {pinned!r}")
    return man


def stage_score(run_dir: Path) -> Path:
    run_dir = Path(run_dir)
    for f in ("experiment.json", "cves.json", "alerts.jsonl", "runs.jsonl", "born.json"):
        require_file(run_dir / f, "run `cpb run <experiment> --stage tools` first")
    _check_manifest(run_dir)
    cfg = read_json(run_dir / "experiment.json")
    c = cfg.get("cwe", {}) or {}
    hier = c.get("hierarchy")
    if hier and not Path(hier).exists():
        if c.get("hierarchy_required"):
            raise CpbError(f"CWE hierarchy not found: {hier} ({CWE_FETCH_HINT})")
        hier = None
    matcher = CweMatcher.from_files(Path(c["compat"]) if c.get("compat") else None,
                                    Path(hier) if hier else None, int(c.get("max_depth", 2)))
    scorer = Scorer(read_json(run_dir / "cves.json"), read_jsonl(run_dir / "alerts.jsonl"),
                    read_jsonl(run_dir / "runs.jsonl"), read_json(run_dir / "born.json"), cfg, matcher)
    known = {t["id"] for t in cfg["tools"]}
    policies = build_policies(cfg["policies"], known)
    scores = scorer.run(policies)
    scores["cwe_hierarchy"] = "pinned file" if hier else "not loaded (compat table and exact match only)"
    verified = cfg.get("verified")
    if verified and Path(verified).exists():
        ids = {r["cve_id"] for r in read_jsonl(Path(verified)) if r.get("valid")}
        scores["verified_subset"] = scorer.run(policies, subset_ids=ids)
    else:
        scores["verified_subset"] = None
    reps_path = run_dir / "alerts_reps.jsonl"
    scores["repeat"] = repeat_summary(scorer, read_jsonl(run_dir / "alerts.jsonl"), read_jsonl(reps_path),
                                      policies) if reps_path.exists() else None
    write_json(run_dir / "scores.json", scores)
    return run_dir / "scores.json"


def repeat_summary(scorer: Scorer, alerts: list[dict], rep_rows: list[dict], policies: dict) -> dict:
    """Spread of the point estimates over the repeated runs (DESIGN §10.4).

    The headline numbers use the majority alert set. Here each run's own
    alerts (for the repeated tools; other tools unchanged) are scored once,
    without intervals, and the alerts that were not found in every run are
    counted per tool.
    """
    from .model import Alert
    k = 1 + max(r["rep"] for r in rep_rows)
    tools = sorted({r["tool"] for r in rep_rows})
    keep = [a for a in alerts if a["tool"] not in tools]
    seen: dict[tuple, set[int]] = {}
    for r in rep_rows:
        key = (r["cve_id"], r["role"], Alert.from_dict({x: v for x, v in r.items() if x not in ("cve_id", "role", "rep")}))
        seen.setdefault(key, set()).add(r["rep"])
    unstable: dict[str, dict] = {}
    for (cve, role, a), reps in seen.items():
        u = unstable.setdefault(a.tool, {"alerts": 0, "not_in_every_run": 0, "minority_only": 0})
        u["alerts"] += 1
        if len(reps) < k:
            u["not_in_every_run"] += 1
        if 2 * len(reps) <= k:
            u["minority_only"] += 1
    per_policy: dict[str, dict] = {pid: {"recall_loc": [], "recall_fix": [], "rar": []} for pid in sorted(policies)}
    for i in range(k):
        rows = keep + [{x: v for x, v in r.items() if x != "rep"} for r in rep_rows if r["rep"] == i]
        sc = Scorer(scorer.raw_cves, rows, scorer.raw_runs, scorer.born, scorer.cfg, scorer.cwe)
        for pid, pol in sorted(policies.items()):
            for m, v in sc.point(pol).items():
                per_policy[pid][m].append(v)
    return {"runs": k, "tools": tools, "rule": "headline = alerts found in a majority of the runs",
            "unstable_alerts": dict(sorted(unstable.items())),
            "policies": {pid: {m: {"per_run": v, "min": min(v) if v else None, "max": max(v) if v else None}
                               for m, v in d.items()} for pid, d in per_policy.items()}}
