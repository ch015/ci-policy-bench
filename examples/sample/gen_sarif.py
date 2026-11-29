"""Regenerate the recorded SARIF of the synthetic sample tools.

Usage (from the repository root):
    uv run python examples/sample/gen_sarif.py

Reads recipes.yaml and recorded-alerts.yaml next to this file and writes
sarif/<tool>/<cve>/<pre|post>.sarif. Output is deterministic; a test checks
that the committed files match.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent


def file_states(commits: list[dict]) -> dict[str, dict[str, str]]:
    """Recipe commit id -> {path: content} after applying commits in order."""
    state: dict[str, str] = {}
    out = {}
    for c in commits:
        for old, new in (c.get("renames") or {}).items():
            state[new] = state.pop(old)
        for p, content in (c.get("files") or {}).items():
            if content is None:
                state.pop(p, None)
            else:
                state[p] = content
        out[c["id"]] = dict(state)
    return out


def line_of(text: str, needle: str, where: str) -> int:
    for n, line in enumerate(text.splitlines(), 1):
        if needle in line:
            return n
    raise SystemExit(f"{where}: {needle!r} not found")


def sarif_for(tool: dict, alerts: list[dict], files: dict[str, str], where: str) -> dict:
    rules = []
    for rid, meta in sorted(tool["rules"].items()):
        props = {"tags": ["security"] + [f"external/cwe/cwe-{c:03d}" for c in meta["cwes"]]}
        if "security_severity" in meta:
            props["security-severity"] = f"{meta['security_severity']:.1f}"
        if "severity" in meta:
            props["severity"] = meta["severity"]
        rules.append({"id": rid, "properties": props})
    results = []
    for a in alerts:
        ln = line_of(files[a["file"]], a["at"], f"{where} {a['file']}")
        results.append({
            "ruleId": a["rule"],
            "message": {"text": "synthetic alert"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": a["file"]},
                                                "region": {"startLine": ln, "endLine": ln}}}],
        })
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{"tool": {"driver": {"name": tool["driver"], "rules": rules}}, "results": results}]}


def generate(out_root: Path) -> list[Path]:
    recipes = yaml.safe_load((HERE / "recipes.yaml").read_text(encoding="utf-8"))["repos"]
    spec = yaml.safe_load((HERE / "recorded-alerts.yaml").read_text(encoding="utf-8"))
    states = {name: file_states(r["commits"]) for name, r in recipes.items()}
    written = []
    for cve, snap in sorted(spec["snapshots"].items()):
        for tool_id, by_role in sorted(snap["alerts"].items()):
            for role in ("pre", "post"):
                files = states[snap["repo"]][snap[role]]
                doc = sarif_for(spec["tools"][tool_id], by_role.get(role) or [], files, f"{cve}/{role}")
                p = out_root / tool_id / cve / f"{role}.sarif"
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n", encoding="utf-8")
                written.append(p)
    return written


if __name__ == "__main__":
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE / "sarif"
    for p in generate(out):
        print(p)
