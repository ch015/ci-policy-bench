"""Pipeline stages: select -> run (tools) -> score -> report (DESIGN §9.1)."""

from __future__ import annotations

import json
import os
import platform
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
from .model import Alert, Target
from .provenance import (born_dates, fixture_leak, load_born_file, semgrep_rule_files,
                         semgrep_test_file, window_hashes)
from .sarif import load_sarif, normalize_sarif
from .scoring.recall import Scorer, build_policies
from .snapshot import checkout, index_snapshot
from .targets import load_list, seal_holdout, select
from .tools import make_adapter
from .util import (CpbError, canonical_json, git, read_json, read_jsonl, sha256_bytes, sha256_file,
                   write_json, write_jsonl)

ROOT = Path(".")


def _load_meta(path: Path) -> dict:
    text = Path(path).read_text(encoding="utf-8")
    return json.loads(text) if str(path).endswith(".json") else (yaml.safe_load(text) or {})


# ---------------------------------------------------------------------------
def stage_select(cfg: dict) -> Path:
    work = Path(cfg["workdir"])
    repo_root = Path(cfg["repo_root"])
    if cfg.get("fixtures"):
        build_from_recipe(require_file(cfg["fixtures"]), repo_root)
    rows = read_jsonl(require_file(cfg["dataset"], "run `cpb ingest` or see README"))
    meta = _load_meta(require_file(cfg["repos_meta"]))
    s = cfg.get("select", {})
    scfg = {
        "languages": s.get("languages", ["python", "javascript", "typescript"]),
        "max_lang_files": s.get("max_lang_files", 10),
        "applicable_cwes": load_list(require_file(s.get("applicable_cwes", "specs/cwe/sast-applicable.yaml")), "cwes"),
        "osi_allowlist": load_list(require_file(s.get("osi_allowlist", "specs/spdx/osi-allowlist.yaml")), "licenses"),
        "holdout_from": s.get("holdout_from", "2026-01-01"),
        "dev_fraction": s.get("dev_fraction", 0.2),
        "seed": cfg["seed"],
    }
    targets, counts, held = select(rows, meta, repo_root, scfg)
    salt = os.environ.get(s.get("holdout_salt_env", "CPB_HOLDOUT_SALT")) or s.get("holdout_salt")
    if held and not salt:
        raise CpbError("held-out CVEs found but no holdout salt: set CPB_HOLDOUT_SALT (see .env_template)")
    work.mkdir(parents=True, exist_ok=True)
    write_jsonl(work / "targets.jsonl", [t.to_dict() for t in targets])
    write_json(work / "select.json", {"attrition": counts})
    (work / "holdout.sha256.txt").write_text("".join(h + "\n" for h in seal_holdout(held, salt or "")),
                                             encoding="utf-8")
    return work / "targets.jsonl"


# ---------------------------------------------------------------------------
_LOCATION_KEYS = ("workdir", "results_dir", "repo_root")


def _run_id(cfg: dict, targets: list[Target]) -> str:
    """Content-addressed run id: experiment settings + targets + code version.

    Output locations and local clone paths are excluded so the same experiment
    gets the same id on any machine or checkout location.
    """
    clean = {k: v for k, v in cfg.items() if k not in _LOCATION_KEYS and not k.startswith("_")}
    prov = dict(clean.get("provenance") or {})
    if prov.get("rules_repos"):
        prov["rules_repos"] = sorted(prov["rules_repos"])
    clean["provenance"] = prov
    tgt = [{k: v for k, v in t.to_dict().items() if k != "repo"} for t in sorted(targets, key=lambda x: x.cve_id)]
    h = sha256_bytes((canonical_json(clean) + canonical_json(tgt) + __version__).encode())
    return f"{cfg['name']}-{h[:12]}"


def _l_windows(texts: dict[str, str], L) -> set[str]:
    out: set[str] = set()
    for path, lines in L.lines.items():
        src = texts.get(path, "").splitlines()
        spans = [(f.start, f.end) for f in L.funcs.get(path, [])]
        spans += [(max(1, x - 2), x + 2) for x in L.orphan.get(path, set())]
        for s, e in spans:
            out |= window_hashes(src[s - 1:e])
    return out


def stage_tools(cfg: dict) -> Path:
    work = Path(cfg["workdir"])
    targets_path = work / "targets.jsonl"
    if not targets_path.exists():
        stage_select(cfg)
    targets = [Target.from_dict(r) for r in read_jsonl(targets_path)]
    run_id = _run_id(cfg, targets)
    out = Path(cfg["results_dir"]) / run_id
    out.mkdir(parents=True, exist_ok=True)
    adapters = [make_adapter(t, ROOT) for t in cfg["tools"]]
    languages = set(cfg.get("select", {}).get("languages", ["python", "javascript", "typescript"]))
    started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    # provenance
    born: dict[str, dict[str, str]] = {}
    prov = cfg.get("provenance", {}) or {}
    if prov.get("born_file"):
        born.update(load_born_file(require_file(prov["born_file"])))
    rule_tests: dict[str, dict[str, list[str]]] = {}
    for tool_id, rr in sorted((prov.get("rules_repos") or {}).items()):
        repo = Path(rr["path"])
        files = semgrep_rule_files(repo, rr.get("subdir", "."))
        born.setdefault(tool_id, {}).update(born_dates(repo, files))
        rule_tests[tool_id] = {}
        for rid, rel in files.items():
            rule_tests[tool_id][rid] = [p.read_text(encoding="utf-8", errors="replace")
                                        for p in semgrep_test_file(repo / rel)]

    cves, alerts, runs, timing = [], [], [], []
    for t in sorted(targets, key=lambda x: x.cve_id):
        repo = Path(t.repo)
        pre_index, pre_texts = index_snapshot(repo, t.parent, languages)
        post_index, _ = index_snapshot(repo, t.fix, languages)
        diffs = diff_commits(repo, t.parent, t.fix)
        L = build_fix_location(diffs, pre_index, post_index)
        lw = _l_windows(pre_texts, L)
        leak: dict[str, dict[str, list[str]]] = {}
        for role, sha in (("pre", t.parent), ("post", t.fix)):
            snap = checkout(repo, sha, work / "snapshots" / t.cve_id / role)
            for ad in adapters:
                ctx = {"cve_id": t.cve_id, "role": role, "sha": sha, "language": t.language}
                langs = ad.languages()
                if langs is not None and t.language not in langs:
                    runs.append({"cve_id": t.cve_id, "role": role, "tool": ad.id, "status": "na", "message": ""})
                    continue
                sarif_path = work / "sarif" / ad.id / t.cve_id / f"{role}.sarif"
                rr = ad.run(snap, sarif_path, ctx)
                runs.append({"cve_id": t.cve_id, "role": role, "tool": ad.id, "status": rr.status,
                             "message": rr.message})
                timing.append({"cve_id": t.cve_id, "role": role, "tool": ad.id, "wall_ms": rr.wall_ms})
                if rr.status != "ok":
                    continue
                found = normalize_sarif(load_sarif(Path(rr.sarif_path)), ad.id, ad.fmt, snap,
                                        ad.severity_overrides())
                for a in found:
                    alerts.append({"cve_id": t.cve_id, "role": role, **a.to_dict()})
                    if role == "pre" and ad.id in rule_tests and a.rule not in leak.get(ad.id, {}):
                        reasons = fixture_leak(rule_tests[ad.id].get(a.rule, []), t.cve_id,
                                               t.project.split("/")[-1], lw)
                        if reasons:
                            leak.setdefault(ad.id, {})[a.rule] = reasons
        cves.append({"cve_id": t.cve_id, "project": t.project, "language": t.language,
                     "published": t.published, "cwes": t.cwes, "split": t.split,
                     "fix": t.fix, "parent": t.parent,
                     "L": L.to_dict(), "pre_index": {p: v.to_dict() for p, v in sorted(pre_index.items())},
                     "diffs": [d.to_dict() for d in diffs], "leak": leak})

    alerts.sort(key=lambda a: (a["cve_id"], a["role"], a["tool"], a["rule"], a["path"], a["start"], a["end"]))
    runs.sort(key=lambda r: (r["cve_id"], r["role"], r["tool"]))
    write_json(out / "experiment.json", {k: v for k, v in cfg.items() if not k.startswith("_")})
    write_jsonl(out / "targets.jsonl", [t.to_dict() for t in sorted(targets, key=lambda x: x.cve_id)])
    write_json(out / "cves.json", cves)
    write_jsonl(out / "alerts.jsonl", alerts)
    write_jsonl(out / "runs.jsonl", runs)
    write_jsonl(out / "timing.jsonl", timing)
    write_json(out / "born.json", born)
    write_json(out / "manifest.json", _manifest(cfg, out, adapters, targets, started))
    return out


def _manifest(cfg, out: Path, adapters, targets, started) -> dict:
    try:
        repo_commit = git(Path("."), "rev-parse", "HEAD").strip()
        dirty = bool(git(Path("."), "status", "--porcelain").strip())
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
        "tools": {a.id: a.version() for a in adapters},
        "targets": [{"cve_id": t.cve_id, "repo": t.project, "parent": t.parent, "fix": t.fix}
                    for t in sorted(targets, key=lambda x: x.cve_id)],
        "seed": cfg["seed"],
        "command": " ".join(sys.argv),
        "python": platform.python_version(),
        "platform": platform.platform(),
        "cpu_count": os.cpu_count(),
        "repo_commit": repo_commit,
        "repo_dirty": dirty,
        "started_utc": started,
        "finished_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "note": "timestamps and timing.jsonl vary between runs; scores.json and report.md must not",
    }


# ---------------------------------------------------------------------------
def stage_score(run_dir: Path) -> Path:
    run_dir = Path(run_dir)
    for f in ("experiment.json", "cves.json", "alerts.jsonl", "runs.jsonl", "born.json"):
        require_file(run_dir / f, "run `cpb run <experiment> --stage tools` first")
    cfg = read_json(run_dir / "experiment.json")
    c = cfg.get("cwe", {}) or {}
    hier = c.get("hierarchy")
    if hier and not Path(hier).exists():
        if c.get("hierarchy_required"):
            raise CpbError(f"CWE hierarchy not found: {hier} (run `cpb fetch cwe`)")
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
    write_json(run_dir / "scores.json", scores)
    return run_dir / "scores.json"
