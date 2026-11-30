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


FAKE_DOCKER = r'''#!{python}
"""Fake `docker run` for tests. Not the real tool.

Checks the hardening flags, maps -v guest paths back to host paths and runs
the requested program: `semgrep` -> $FAKE_SEMGREP; `*/codeql` -> a tiny
CodeQL imitation (database create / analyze / --version). Every call is
appended to $FAKE_DOCKER_LOG as JSON.
"""
import json, os, subprocess, sys
from pathlib import Path
a = sys.argv[1:]
if a[:2] == ["image", "inspect"]:
    print("sha256:" + "0" * 64); sys.exit(0)
assert a[0] == "run", a
i, flags, mounts = 1, {{}}, []
while i < len(a) and a[i].startswith("-"):
    f = a[i]
    if f in ("--rm", "--read-only"):
        flags[f] = True; i += 1; continue
    v = a[i + 1]
    if f == "-v":
        host, guest, mode = v.rsplit(":", 2); mounts.append((guest, host, mode))
    else:
        flags.setdefault(f, []).append(v)
    i += 2
image, cmd = a[i], a[i + 1:]
log = os.environ.get("FAKE_DOCKER_LOG")
if log:
    with open(log, "a") as fh:
        fh.write(json.dumps({{"flags": flags, "mounts": mounts, "image": image, "cmd": cmd}}) + "\n")
if flags.get("--network") != ["none"] or "--read-only" not in flags:
    print("hardening flags missing", file=sys.stderr); sys.exit(3)
def host(s):
    for g, h, _ in sorted(mounts, key=lambda m: -len(m[0])):
        s = s.replace(g, h)
    return s
cmd = [host(x) for x in cmd]
def guest(s):
    for g, h, _ in sorted(mounts, key=lambda m: -len(m[1])):
        s = s.replace(h, g)
    return s
if cmd[0] == "semgrep":
    rc = subprocess.call([os.environ["FAKE_SEMGREP"]] + cmd[1:])
    if "--output" in cmd:  # like the real tool in a container: paths as the container saw them
        out = Path(cmd[cmd.index("--output") + 1])
        if out.exists():
            out.write_text(guest(out.read_text()))
    sys.exit(rc)
if cmd[0].endswith("/codeql"):
    if "--version" in cmd:
        print("CodeQL command-line toolchain release " + os.environ.get("FAKE_CODEQL_VERSION", "2.27.6") + "."); sys.exit(0)
    if cmd[1:3] == ["database", "create"]:
        db = Path(cmd[3]); db.mkdir(parents=True, exist_ok=True)
        src = next(x.split("=", 1)[1] for x in cmd if x.startswith("--source-root="))
        (db / "src.txt").write_text(src)
        c = os.environ.get("FAKE_CODEQL_CREATES")
        if c:
            with open(c, "a") as fh: fh.write(cmd[3] + "\n")
        sys.exit(0)
    if cmd[1:3] == ["database", "analyze"]:
        db = Path(cmd[3]); src = Path((db / "src.txt").read_text())
        out = next(x.split("=", 1)[1] for x in cmd if x.startswith("--output="))
        res = []
        for p in sorted(src.rglob("*.py")):
            for n, line in enumerate(p.read_text().split("\n"), 1):
                if "eval(" in line and "literal_eval" not in line:
                    res.append({{"ruleId": "py/code-injection", "message": {{"text": "m"}}, "locations": [{{"physicalLocation": {{
                        "artifactLocation": {{"uri": p.relative_to(src).as_posix()}}, "region": {{"startLine": n}}}}}}]}})
        rules = [{{"id": "py/code-injection", "properties": {{"security-severity": "9.3",
                   "tags": ["security", "external/cwe/cwe-094"]}}}}]
        Path(out).write_text(json.dumps({{"version": "2.1.0", "runs": [{{"tool": {{"driver": {{"name": "CodeQL", "rules": rules}}}}, "results": res}}]}}))
        sys.exit(0)
print("unknown command", cmd, file=sys.stderr); sys.exit(2)
'''


@pytest.fixture
def fake_docker(tmp_path, fake_semgrep, monkeypatch):
    import sys
    p = tmp_path / "bin" / "fake-docker"
    p.write_text(FAKE_DOCKER.format(python=sys.executable))
    p.chmod(0o755)
    monkeypatch.setenv("FAKE_SEMGREP", str(fake_semgrep))
    monkeypatch.setenv("FAKE_DOCKER_LOG", str(tmp_path / "docker.log"))
    monkeypatch.setenv("CPB_DOCKER", str(p))
    monkeypatch.delenv("CPB_DOCKER_HOST", raising=False)
    return p


DIGEST = "sha256:" + "a" * 64
