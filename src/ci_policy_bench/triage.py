"""Blinded triage of alerts (G3, DESIGN §6.3). Tooling only: no labels ship.

    cpb triage sample  <replay run> --out <dir>   stratified sample + blinded form
    cpb triage import  <form.csv> --key <dir>/key.jsonl --rater R1 --out labels.jsonl
    cpb triage agree   <labels A> <labels B>

`sample` draws up to n per stratum (tool × common severity × language) with
the seed and writes three files into a work directory (never commit it; it
holds code excerpts of third-party repositories):

  form.csv     what the rater sees, in random order: item id, file path,
               line range, the CWE the alert claims (as "CWE-<n>") and empty
               `label` / `note` columns. Tool, rule id, message, severity,
               policy and snapshot role are hidden (§6.3-4).
  context/     one text file per item: the alerted lines with 8 lines around
               them, read from the local clone. For reading only.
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

FORM_FIELDS = ("item", "path", "lines", "claimed_cwe", "label", "note")


def _item_id(key: str) -> str:
    return "T" + hashlib.sha256(key.encode()).hexdigest()[:10]


def sample(run_dir: Path, out: Path, n_per_stratum: int, seed: int, repo_root: Path | None = None,
           context: int = 8) -> dict:
    run_dir = Path(run_dir)
    rows = read_jsonl(run_dir / "new_alerts.jsonl")
    prs = {p["pr"]: p for p in read_jsonl(run_dir / "prs.jsonl")}
    cfg = read_json(run_dir / "experiment.json")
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
    meta_root = Path(repo_root or cfg.get("repo_root", "."))
    from .pipeline import _load_meta  # local import: avoid a cycle
    meta = _load_meta(Path(cfg["repos_meta"]))
    key_rows = []
    with (out / "form.csv").open("w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(FORM_FIELDS)
        for h, a in chosen:
            k = alert_key(a["pr"], a)
            iid = _item_id(k)
            cwe = ", ".join(f"CWE-{c}" for c in a.get("cwes", [])) or "unspecified"
            w.writerow([iid, a["path"], f"{a['start']}-{a['end']}", cwe, "", ""])
            key_rows.append({"item": iid, "key": k, "stratum": h, "pr": a["pr"]})
            pr = prs[a["pr"]]
            m = meta.get(pr["project"])
            if m:
                text = read_blobs(meta_root / m["local"], pr["head"], [a["path"]]).get(a["path"], "")
                src = split_lines(text)
                lo, hi = max(1, a["start"] - context), min(len(src), a["end"] + context)
                body = "".join(f"{'>' if a['start'] <= i <= a['end'] else ' '} {i:6d}  {src[i - 1]}\n"
                               for i in range(lo, hi + 1))
                (out / "context" / f"{iid}.txt").write_text(f"{a['path']}\n\n{body}", encoding="utf-8")
    write_jsonl(out / "key.jsonl", key_rows)
    return {"items": len(key_rows), "strata": {h: len(v) for h, v in sorted(strata.items())},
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


def agree(a_path: Path, b_path: Path) -> dict:
    a = {r["item"]: r["label"] for r in read_jsonl(a_path)}
    b = {r["item"]: r["label"] for r in read_jsonl(b_path)}
    common = sorted(set(a) & set(b))
    return agreement([a[i] for i in common], [b[i] for i in common], list(LABELS))
