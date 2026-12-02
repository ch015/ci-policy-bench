"""v0.3: Opengrep engine, gosec adapter, repeated runs, run-cache key scope, tool fetch."""

from __future__ import annotations

import hashlib
import json
import os
import stat
from pathlib import Path

import pytest

from ci_policy_bench import runner
from ci_policy_bench.model import Alert
from ci_policy_bench.runner import majority, repeats
from ci_policy_bench.tools import make_adapter
from ci_policy_bench.util import CpbError


def _rules(root: Path) -> None:
    (root / "rules" / "python").mkdir(parents=True)
    (root / "rules" / "python" / "r.yaml").write_text(
        "rules:\n- id: r1\n  severity: ERROR\n  languages: [python]\n  message: m\n  pattern: eval(...)\n")


def test_opengrep_engine_drops_metrics_flag(tmp_path):
    _rules(tmp_path)
    sg = make_adapter({"id": "s", "adapter": "semgrep", "rules_root": "rules"}, tmp_path)
    og = make_adapter({"id": "o", "adapter": "semgrep", "engine": "opengrep", "rules_root": "rules"}, tmp_path)
    assert "--metrics" in sg.scan_flags() and "--metrics" not in og.scan_flags()
    assert og.binary == "opengrep" and "--no-rewrite-rule-ids" in og.scan_flags()
    with pytest.raises(CpbError):
        make_adapter({"id": "x", "adapter": "semgrep", "engine": "other", "rules_root": "rules"}, tmp_path)


def test_cache_key_ignores_scoring_code_but_not_adapter_code(monkeypatch):
    """v0.3: editing scoring/report/advise code keeps cached SARIF usable;
    editing adapter or snapshot code does not (tool_code_fingerprint)."""
    fp = {"v": 1}
    k0 = runner.cache_key(fp)
    monkeypatch.setattr(runner, "_CODE_FP", "f" * 64)  # whole-package hash changes
    assert runner.cache_key(fp) == k0
    monkeypatch.setattr(runner, "_TOOL_CODE_FP", "e" * 64)
    assert runner.cache_key(fp) != k0


def _a(rule, line=1):
    return Alert(tool="t", rule=rule, path="a.py", start=line, end=line, cwes=(), severity=None, confidence=None)


def test_majority_keeps_alerts_seen_in_most_runs():
    runs = [[_a("x"), _a("y")], [_a("x")], [_a("x"), _a("z")]]
    assert majority(runs) == [_a("x")]
    assert majority([[_a("x"), _a("y")], [_a("x"), _a("y")], [_a("y")]]) == [_a("x"), _a("y")]
    assert majority([[_a("q")]]) == [_a("q")]


def test_repeat_must_be_odd(tmp_path):
    class Ad:
        id = "t"
        cfg = {"repeat": 2}
    with pytest.raises(CpbError):
        repeats(Ad())
    Ad.cfg = {}
    assert repeats(Ad()) == 1


def _script(path: Path, body: str) -> Path:
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return path


def test_gosec_runs_in_snapshot_dir_offline(tmp_path, monkeypatch):
    """gosec resolves ./... from its working directory and must not download modules."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    _script(bindir / "go", "echo go version go1.27.4\n")
    log = tmp_path / "log"
    sarif = json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "gosec", "rules": [
        {"id": "G204", "properties": {"tags": ["security", "MEDIUM"]},
         "relationships": [{"target": {"id": "78", "toolComponent": {"name": "CWE"}}}]}]}},
        "results": [{"ruleId": "G204", "level": "warning", "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": "cmd/main.go"}, "region": {"startLine": 3}}}]}]}]})
    fake = _script(bindir / "gosec", f"""
if [ "$1" = "--version" ] || [ "$1" = "-version" ]; then echo "Version: 2.30.0"; exit 0; fi
pwd > {log}; env | grep -E '^(GOPROXY|GOTOOLCHAIN|GOFLAGS)=' | sort >> {log}
out=""; while [ $# -gt 0 ]; do [ "$1" = "-out" ] && out="$2"; shift; done
cat > "$out" <<'J'
{sarif}
J
""")
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
    ad = make_adapter({"id": "g", "adapter": "gosec", "binary": str(fake)}, tmp_path)
    snap = tmp_path / "snap"
    snap.mkdir()
    rr = ad.run(snap, tmp_path / "out" / "g.sarif", {})
    assert rr.status == "ok", rr.message
    text = log.read_text().split("\n")
    assert Path(text[0]).resolve() == snap.resolve()
    assert "GOPROXY=off" in text and "GOTOOLCHAIN=local" in text
    from ci_policy_bench.sarif import load_sarif, normalize_sarif
    al = normalize_sarif(load_sarif(Path(rr.sarif_path)), "g", "gosec", snap)
    assert [(a.rule, a.path, a.cwes, a.severity) for a in al] == [("G204", "cmd/main.go", (78,), "medium")]


def test_gosec_requires_go_toolchain(tmp_path, monkeypatch):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    fake = _script(bindir / "gosec", "echo 'Version: 2.30.0'\n")
    monkeypatch.setenv("PATH", str(bindir))
    ad = make_adapter({"id": "g", "adapter": "gosec", "binary": str(fake)}, tmp_path)
    with pytest.raises(CpbError, match="Go toolchain"):
        ad.version()


def test_fetch_tool_binary_verifies_checksum(tmp_path, monkeypatch):
    from ci_policy_bench import fetch
    payload = b"#!/bin/sh\necho 2.1.0\n"
    good = hashlib.sha256(payload).hexdigest()
    src = tmp_path / "src.bin"
    src.write_bytes(payload)
    spec = tmp_path / "t.yaml"
    for checksum, ok in ((good, True), ("0" * 64, False)):
        spec.write_text(f"name: og\nversion: '1'\nkind: binary\nbinary: og\nfiles:\n"
                        f"  - platform: p\n    url: {src.as_uri()}\n    checksum: sha256:{checksum}\n")
        dest = tmp_path / ("d-ok" if ok else "d-bad")
        if ok:
            exe = fetch.fetch_tool(spec, dest, "p")
            assert exe.read_bytes() == payload and os.access(exe, os.X_OK)
        else:
            with pytest.raises(CpbError, match="checksum mismatch"):
                fetch.fetch_tool(spec, dest, "p")
            assert not (dest / "og-1" / "og").exists()
    with pytest.raises(CpbError, match="no og build"):
        fetch.fetch_tool(spec, tmp_path / "d2", "other")


def test_presample_max_per_project():
    """v0.3 full E1: `--max-per-project 0` keeps every eligible CVE of a project."""
    from ci_policy_bench.targets import presample
    rows = [{"cve_id": f"CVE-2024-{i:04d}", "repo_url": f"https://github.com/o/{p}", "fix_commit": "a" * 40,
             "cwes": [79], "published": "2024-01-01", "project": f"o/{p}", "ecosystems": ["npm"]}
            for i, p in enumerate(["x", "x", "x", "y"])]
    one, _ = presample(rows, {79}, "2026-01-01", 100, 1)
    assert sorted(r["project"] for r in one) == ["o/x", "o/y"]
    two, _ = presample(rows, {79}, "2026-01-01", 100, 1, max_per_project=2)
    assert sorted(r["project"] for r in two) == ["o/x", "o/x", "o/y"]
    every, counts = presample(rows, {79}, "2026-01-01", 100, 1, max_per_project=0)
    assert len(every) == 4 and counts["drawn[npm]"] == 4


def test_drop_codeql_dbs_removes_only_that_commit(tmp_path):
    from ci_policy_bench.tools.external import drop_codeql_dbs
    ad = make_adapter({"id": "c", "adapter": "codeql", "language": "python", "suite": "p@1:s.qls",
                       "db_cache": "dbs"}, tmp_path)
    for name in ("host-x-python-none-" + "a" * 40, "host-x-javascript-none-" + "a" * 40, "host-x-python-none-" + "b" * 40):
        (tmp_path / "dbs" / name).mkdir(parents=True)
    assert drop_codeql_dbs([ad], "a" * 40) == 2
    assert [p.name for p in (tmp_path / "dbs").iterdir()] == ["host-x-python-none-" + "b" * 40]


def test_repeated_runs_score_majority_and_report_spread(tmp_path, monkeypatch):
    """`repeat: 3` on a tool: headline scores equal a single run for a
    deterministic tool, and scores.json/report carry the per-run spread."""
    from ci_policy_bench.util import read_json
    from tests.conftest import REPO_ROOT
    from tests.test_pipeline_e2e import full_run, sample_cfg
    monkeypatch.chdir(REPO_ROOT)
    base = read_json(full_run(sample_cfg(tmp_path / "a")) / "scores.json")
    cfg = sample_cfg(tmp_path / "b")
    for t in cfg["tools"]:
        if t["adapter"] == "grep":
            t["repeat"] = 3
    run = full_run(cfg)
    sc = read_json(run / "scores.json")
    assert sc["repeat"]["runs"] == 3 and sc["repeat"]["tools"] == ["grep-baseline"]
    assert sc["repeat"]["unstable_alerts"]["grep-baseline"]["not_in_every_run"] == 0
    g = sc["repeat"]["policies"]["grep:all"]["recall_fix"]
    assert g["min"] == g["max"] == base["policies"]["grep:all"]["recall_fix"]["est"]
    assert base["repeat"] is None
    assert {k: v for k, v in sc["policies"]["grep:all"].items()} == base["policies"]["grep:all"]
    assert "Repeated runs (grep-baseline: 3 runs per snapshot)" in (run / "report.md").read_text()


def test_triage_pool_from_recall_run_holds_v_plus_residuals(tmp_path, monkeypatch):
    """v0.3: `cpb triage sample <recall run>` samples E1 V+ residual alerts."""
    import csv
    from ci_policy_bench import triage
    from ci_policy_bench.util import read_json, read_jsonl
    from tests.conftest import REPO_ROOT
    from tests.test_pipeline_e2e import full_run, sample_cfg
    monkeypatch.chdir(REPO_ROOT)
    run = full_run(sample_cfg(tmp_path))
    pool = triage.residual_pool(run)
    assert pool and all(a["pr"].endswith("@V+") for a in pool)
    sc = read_json(run / "scores.json")
    # every CVE with a residual alert for a tool is counted in that tool's RAR
    cves = {a["pr"][:-3] for a in pool}
    assert len(cves) >= max(m["counts"]["res"] for m in sc["policies"].values())
    post = {(a["cve_id"], a["tool"], a["rule"], a["path"], a["start"]) for a in read_jsonl(run / "alerts.jsonl")
            if a["role"] == "post"}
    assert all((a["pr"][:-3], a["tool"], a["rule"], a["path"], a["start"]) in post for a in pool)
    info = triage.sample(run, tmp_path / "t", n_per_stratum=50, seed=1)
    assert info["pool_kind"] == "recall" and info["items"] == len(pool)
    with (tmp_path / "t" / "form.csv").open() as fh:
        rows = list(csv.DictReader(fh))
    assert set(rows[0]) == set(triage.FORM_FIELDS)
    assert all(r["claimed_weakness"] and not r["label"] for r in rows)
    keys = read_jsonl(tmp_path / "t" / "key.jsonl")
    assert {k["pool"] for k in keys} == {"recall"}


def test_toolset_repeats_for_benchmark_and_replay(tmp_path, monkeypatch):
    """E2/E3 (runner.ToolSet) apply the same repeat/majority rule as E1."""
    from ci_policy_bench.runner import ToolSet
    from tests.conftest import REPO_ROOT
    monkeypatch.chdir(REPO_ROOT)
    snap = tmp_path / "snap"
    snap.mkdir()
    (snap / "a.py").write_text("import pickle\npickle.loads(x)\n")
    cfg = {"tools": [{"id": "g", "adapter": "grep", "patterns": ["specs/grep-baseline/python.yaml"], "repeat": 3}]}
    ts = ToolSet(cfg)
    alerts, runs = ts.run_all(snap, tmp_path / "sarif", {"sha": "x"})
    assert runs[0]["repeat"] == 3 and runs[0]["unstable"] == 0 and runs[0]["status"] == "ok"
    once, _ = ToolSet({"tools": [dict(cfg["tools"][0], repeat=1)]}).run_all(snap, tmp_path / "s1", {"sha": "x"})
    assert alerts == once and len(list((tmp_path / "sarif").glob("g.r*.sarif"))) == 3


def test_bandit_uses_json_and_survives_a_crashing_formatter(tmp_path):
    """Bandit 1.9.4's SARIF formatter crashed (empty file, exit 1 = 'issues
    found'); v0.3 runs the JSON formatter and converts it."""
    import sys
    fake = tmp_path / "bandit"
    out_json = json.dumps({"errors": [], "results": [{
        "filename": "{SNAP}/pkg/a.py", "test_id": "B602", "test_name": "subprocess_popen_with_shell_equals_true",
        "issue_severity": "HIGH", "issue_confidence": "HIGH", "issue_cwe": {"id": 78},
        "issue_text": "t", "line_number": 3, "line_range": [3, 4]}]})
    fake.write_text(f"""#!{sys.executable}
import sys
a = sys.argv[1:]
if "--version" in a: print("bandit 1.9.4"); sys.exit(0)
fmt, out, snap = a[a.index("-f") + 1], a[a.index("-o") + 1], a[a.index("-r") + 1]
if fmt == "sarif":
    open(out, "w").close(); sys.exit(1)   # the crashed formatter
open(out, "w").write({out_json!r}.replace("{{SNAP}}", snap)); sys.exit(1)
""")
    fake.chmod(0o755)
    ad = make_adapter({"id": "b", "adapter": "bandit", "binary": str(fake)}, tmp_path)
    snap = tmp_path / "snap"
    (snap / "pkg").mkdir(parents=True)
    rr = ad.run(snap, tmp_path / "o" / "b.sarif", {})
    assert rr.status == "ok", rr.message
    from ci_policy_bench.sarif import load_sarif, normalize_sarif
    al = normalize_sarif(load_sarif(Path(rr.sarif_path)), "b", "bandit", snap)
    assert [(a.rule, a.path, a.start, a.end, a.cwes, a.severity, a.confidence) for a in al] == \
        [("B602", "pkg/a.py", 3, 4, (78,), "high", "high")]


def test_empty_or_invalid_sarif_is_a_tool_failure(tmp_path, fake_semgrep, monkeypatch):
    from ci_policy_bench.tools.base import valid_sarif
    (tmp_path / "e.sarif").write_text("")
    (tmp_path / "x.sarif").write_text("{\"version\": 1}")
    (tmp_path / "ok.sarif").write_text("{\"runs\": []}")
    assert not valid_sarif(tmp_path / "e.sarif") and not valid_sarif(tmp_path / "x.sarif")
    assert valid_sarif(tmp_path / "ok.sarif")
