"""Blinded triage of alerts (G3, DESIGN §6.3). Tooling only: no labels ship.

    cpb triage sample  <replay or recall run> --out <dir>   stratified sample + blinded form
    cpb triage import  <form.csv> --key <dir>/key.jsonl --rater R1 --out labels.jsonl
    cpb triage agree   <labels A> <labels B>

`sample` draws up to n per stratum (tool × common severity × language) with
the seed. The pool depends on the run:

  replay (E3)  new alerts of the replayed PRs (FBR, block precision).
  recall (E1)  V+ residual alerts (v0.3): alerts in the fixed version, at the
               fix location (L+) and of the CWE family, from a rule that also
               matched the vulnerable version. Each is either a false
               positive on fixed code or a sign of an incomplete fix, which
               is what real-code precision and eFPR need (DESIGN §6.3, §7.2).
               Pool items are keyed "<CVE>@V+".

It writes three files into a work directory (never commit it; it holds code
excerpts of third-party repositories):

  form.csv     what the rater sees, in random order: item id, file path,
               start line, one fixed weakness phrase
               (specs/cwe/triage-categories.yaml) and empty `label` / `note`
               columns. Tool, rule id, message, severity, policy, snapshot
               role, the raw CWE list and the span length are hidden (§6.3-4,
               review MJ-01: CWE lists and spans identify the tool).
  context/     one text file per item: 8 lines around the start line, read
               from the local clone. For reading only.
  key.jsonl    item id -> alert identity and stratum. Not shown to raters.

Allowed labels: TP-sec, FP, NB (§6.3-3). docs/triage-guide.md has the rules.
"""

from __future__ import annotations

import csv
import hashlib
from pathlib import Path

from .scoring.agreement import agreement
from .scoring.friction import LABELS, alert_key, stratum
from .snapshot import read_blobs
from .util import CpbError, read_json, read_jsonl, split_lines, stable_int, write_jsonl

FORM_FIELDS = ("item", "path", "line", "claimed_weakness", "label", "note")
CATEGORIES = Path("specs/cwe/triage-categories.yaml")


def load_categories(path: Path = CATEGORIES) -> tuple[list[tuple[str, set[int]]], str]:
    import yaml
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    return [(c["phrase"], {int(x) for x in c["cwes"]}) for c in data["categories"]], data["fallback"]


def blinded_weakness(cwes, categories: list[tuple[str, set[int]]], fallback: str) -> str:
    """One fixed phrase per alert (review MJ-01): the category covering most of
    the alert's CWEs, ties by table order. Tools that tag the same weakness
    with different CWE lists get the same phrase."""
    cw = {int(c) for c in cwes or ()}
    best, n = fallback, 0
    for phrase, members in categories:
        k = len(cw & members)
        if k > n:
            best, n = phrase, k
    return best


def _item_id(key: str) -> str:
    return "T" + hashlib.sha256(key.encode()).hexdigest()[:10]


def residual_pool(run_dir: Path) -> list[dict]:
    """V+ residual alerts of a recall run, one row per alert (see module doc).

    Uses the run's matching levels; each tool is evaluated on its own, so the
    pool does not depend on policies.
    """
    from .cwe import CweMatcher
    from .matching import FixLocation, evaluate, loc_plus
    from .model import Alert
    run_dir = Path(run_dir)
    cfg = read_json(run_dir / "experiment.json")
    c = cfg.get("cwe", {}) or {}
    hier = c.get("hierarchy")
    matcher = CweMatcher.from_files(Path(c["compat"]) if c.get("compat") else None,
                                    Path(hier) if hier and Path(hier).exists() else None, int(c.get("max_depth", 2)))
    m = cfg.get("matching", {})
    lvl, cl, k = m.get("loc", "func"), m.get("cwe", "family"), int(m.get("k", 0))
    targets = {t["cve_id"]: t for t in read_jsonl(run_dir / "targets.jsonl")}
    by: dict[tuple[str, str, str], list[Alert]] = {}
    for a in read_jsonl(run_dir / "alerts.jsonl"):
        by.setdefault((a["cve_id"], a["role"], a["tool"]), []).append(
            Alert.from_dict({x: v for x, v in a.items() if x not in ("cve_id", "role")}))
    out = []
    for rec in read_json(run_dir / "cves.json"):
        L = FixLocation.from_dict(rec["L"])
        for tool in sorted({t for (cv, _, t) in by if cv == rec["cve_id"]}):
            pre, post = by.get((rec["cve_id"], "pre", tool), []), by.get((rec["cve_id"], "post", tool), [])
            o = evaluate(pre, post, L, rec["cwes"], matcher, lvl, cl, k)
            keys = {(a.tool, a.rule) for a in o.persistent}
            for b in post:
                if (b.tool, b.rule) in keys and loc_plus(b, L, lvl, k) and matcher.match(b.cwes, rec["cwes"], cl):
                    t = targets.get(rec["cve_id"], {})
                    out.append({"pr": f"{rec['cve_id']}@V+", "project": rec["project"], "repo": t.get("repo"),
                                "sha": rec["fix"], **b.to_dict()})
    return sorted(out, key=lambda a: alert_key(a["pr"], a))


def _pool(run_dir: Path, repo_root: Path | None) -> tuple[list[dict], str]:
    """Rows with the alert fields plus `pr`, and `repo`/`sha` for the context excerpt."""
    run_dir = Path(run_dir)
    if (run_dir / "new_alerts.jsonl").exists():
        rows = read_jsonl(run_dir / "new_alerts.jsonl")
        prs = {p["pr"]: p for p in read_jsonl(run_dir / "prs.jsonl")}
        cfg = read_json(run_dir / "experiment.json")
        from .pipeline import _load_meta  # local import: avoid a cycle
        meta = _load_meta(Path(cfg["repos_meta"]))
        root = Path(repo_root or cfg.get("repo_root", "."))
        for a in rows:
            pr = prs[a["pr"]]
            m = meta.get(pr["project"])
            a["repo"] = str(root / m["local"]) if m else None
            a["sha"] = pr["head"]
        return rows, "replay"
    if (run_dir / "cves.json").exists():
        rows = residual_pool(run_dir)
        if repo_root:
            for a in rows:
                if a.get("repo"):
                    a["repo"] = str(Path(repo_root) / Path(a["repo"]).name)
        return rows, "recall"
    raise CpbError(f"{run_dir}: neither a replay run (new_alerts.jsonl) nor a recall run (cves.json)")


def sample(run_dir: Path, out: Path, n_per_stratum: int, seed: int, repo_root: Path | None = None,
           context: int = 8) -> dict:
    rows, kind = _pool(Path(run_dir), repo_root)
    strata: dict[str, list[dict]] = {}
    for a in rows:
        strata.setdefault(stratum(a), []).append(a)
    chosen = []
    for h, items in sorted(strata.items()):
        items = sorted(items, key=lambda a: stable_int(seed, "triage", alert_key(a["pr"], a)))
        chosen += [(h, a) for a in items[:n_per_stratum]]
    chosen.sort(key=lambda ha: stable_int(seed, "order", alert_key(ha[1]["pr"], ha[1])))
    out = Path(out)
    (out / "context").mkdir(parents=True, exist_ok=True)
    key_rows = []
    cats, fallback = load_categories()
    with (out / "form.csv").open("w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(FORM_FIELDS)
        for h, a in chosen:
            k = alert_key(a["pr"], a)
            iid = _item_id(k)
            # Only the start line and a fixed weakness phrase: span length and the
            # raw CWE list both differ by tool and would break blinding (MJ-01).
            w.writerow([iid, a["path"], a["start"], blinded_weakness(a.get("cwes"), cats, fallback), "", ""])
            key_rows.append({"item": iid, "key": k, "stratum": h, "pr": a["pr"], "pool": kind})
            if a.get("repo") and Path(a["repo"]).exists():
                text = read_blobs(Path(a["repo"]), a["sha"], [a["path"]]).get(a["path"], "")
                src = split_lines(text)
                lo, hi = max(1, a["start"] - context), min(len(src), a["start"] + context)
                body = "".join(f"{'>' if i == a['start'] else ' '} {i:6d}  {src[i - 1]}\n"
                               for i in range(lo, hi + 1))
                (out / "context" / f"{iid}.txt").write_text(f"{a['path']}\n\n{body}", encoding="utf-8")
    write_jsonl(out / "key.jsonl", key_rows)
    return {"pool_kind": kind, "items": len(key_rows), "strata": {h: len(v) for h, v in sorted(strata.items())},
            "pool": len(rows)}


def import_labels(form: Path, key: Path, rater: str, out: Path) -> int:
    keys = {r["item"]: r for r in read_jsonl(key)}
    rows = []
    with Path(form).open(encoding="utf-8", newline="") as fh:
        for r in csv.DictReader(fh):
            lab = (r.get("label") or "").strip()
            if not lab:
                continue
            if lab not in LABELS:
                raise CpbError(f"item {r['item']}: label {lab!r} not in {LABELS}")
            if r["item"] not in keys:
                raise CpbError(f"item {r['item']} not in key file")
            rows.append({"item": r["item"], "key": keys[r["item"]]["key"], "label": lab, "rater": rater})
    write_jsonl(Path(out), sorted(rows, key=lambda x: x["item"]))
    return len(rows)


def load_labels(path: Path) -> dict[str, str]:
    """alert key -> label. With several raters, the first by rater name wins (adjudication is manual)."""
    out: dict[str, str] = {}
    for r in sorted(read_jsonl(path), key=lambda x: (x["key"], x.get("rater", ""))):
        out.setdefault(r["key"], r["label"])
    return out


def label_stats(path: Path) -> dict:
    """How many alerts are labelled, and by how many raters (DESIGN §6.3-5).

    Numbers are "preliminary (1 rater)" until at least 20% of the labelled
    items have two independent raters (review MJ-02: computed, not a fixed
    string).
    """
    raters: dict[str, set[str]] = {}
    for r in read_jsonl(path):
        raters.setdefault(r["key"], set()).add(r.get("rater", ""))
    n = len(raters)
    two = sum(1 for v in raters.values() if len(v) >= 2)
    share = two / n if n else 0.0
    return {"n_labelled": n, "n_double": two, "double_share": share, "preliminary": share < 0.2}


def agree(a_path: Path, b_path: Path) -> dict:
    a = {r["item"]: r["label"] for r in read_jsonl(a_path)}
    b = {r["item"]: r["label"] for r in read_jsonl(b_path)}
    common = sorted(set(a) & set(b))
    out = agreement([a[i] for i in common], [b[i] for i in common], list(LABELS))
    # items only one rater labelled are not silently dropped (review MJ-02)
    out.update({"n_rater_a": len(a), "n_rater_b": len(b), "n_common": len(common),
                "only_a": len(set(a) - set(b)), "only_b": len(set(b) - set(a)),
                "coverage": len(common) / len(set(a) | set(b)) if (a or b) else None})
    return out
