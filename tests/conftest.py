from __future__ import annotations

from pathlib import Path

import pytest

from ci_policy_bench.fixtures import build_repo

REPO_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def make_repo(tmp_path):
    """Build a synthetic git repo from a list of commit dicts; returns (path, shas)."""

    def _make(name: str, commits: list[dict]):
        dest = tmp_path / name
        shas = build_repo(dest, commits)
        return dest, shas

    return _make


def commits(*states: dict, renames: dict | None = None) -> list[dict]:
    """Helper: sequential commits from file-state dicts (second may rename)."""
    out = []
    for i, files in enumerate(states):
        c = {"id": f"c{i}", "date": f"2023-01-0{i + 1}T00:00:00Z", "files": files}
        if i == 1 and renames:
            c["renames"] = renames
        out.append(c)
    return out


FAKE_SEMGREP = r'''#!{python}
"""Fake `semgrep` for tests. Not the real tool.

--version prints $FAKE_SEMGREP_VERSION (default 1.187.0).
scan: emits rule `eval-use` (CWE-95) at every line containing "eval(" in
.py/.js files under the target, as SARIF. The rule id is prefixed with
$FAKE_RULE_PREFIX (imitating Semgrep's rule-id rewriting). When
$FAKE_ONCE names a file that exists, exits 0 without writing SARIF.
"""
import json, os, sys
from pathlib import Path
args = sys.argv[1:]
if "--version" in args:
    print(os.environ.get("FAKE_SEMGREP_VERSION", "1.187.0")); sys.exit(0)
log = os.environ.get("FAKE_ARGS_LOG")
if log:
    Path(log).write_text(json.dumps(args))
once = os.environ.get("FAKE_ONCE")
if once:
    if Path(once).exists():
        sys.exit(0)
    Path(once).write_text("x")
out = args[args.index("--output") + 1]
target = Path(args[-1])
prefix = os.environ.get("FAKE_RULE_PREFIX", "")
rid = prefix + "eval-use"
results = []
for p in sorted(target.rglob("*")):
    if p.suffix in (".py", ".js") and p.is_file():
        for n, line in enumerate(p.read_text().split("\n"), 1):
            if "eval(" in line and "literal_eval" not in line:
                results.append({{"ruleId": rid, "message": {{"text": "m"}}, "locations": [{{"physicalLocation": {{
                    "artifactLocation": {{"uri": str(p)}}, "region": {{"startLine": n}}}}}}]}})
rules = [{{"id": rid, "defaultConfiguration": {{"level": "error"}}, "properties": {{"tags": ["CWE-95: eval"]}}}}]
Path(out).write_text(json.dumps({{"version": "2.1.0", "runs": [{{"tool": {{"driver": {{"name": "semgrep", "rules": rules}}}}, "results": results}}]}}))
'''


@pytest.fixture
def fake_semgrep(tmp_path):
    import sys
    p = tmp_path / "bin" / "fake-semgrep"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(FAKE_SEMGREP.format(python=sys.executable))
    p.chmod(0o755)
    return p
