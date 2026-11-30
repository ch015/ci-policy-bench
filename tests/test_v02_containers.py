"""v0.2 containerized tools, offline (fake docker standing in for Rancher/moby)."""

from __future__ import annotations

import json

import pytest

from ci_policy_bench.tools.container import Container
from ci_policy_bench.tools.external import CodeQLAdapter, SemgrepAdapter
from ci_policy_bench.util import CpbError

from .conftest import DIGEST




def test_container_requires_digest_and_hardening(tmp_path):
    with pytest.raises(CpbError, match="digest"):
        Container.from_cfg({"image": "semgrep/semgrep:1.187.0"}, "t")
    c = Container.from_cfg({"image": f"img@{DIGEST}", "memory": "2g"}, "t")
    argv = c.argv(["semgrep", "--version"], [])
    for flag in ("--network", "none", "--read-only", "--rm", "--memory"):
        assert flag in argv
    assert argv[argv.index("--network") + 1] == "none"
    assert argv[-3:] == [f"img@{DIGEST}", "semgrep", "--version"]


def _rules(tmp_path):
    (tmp_path / "rules/python").mkdir(parents=True)
    (tmp_path / "rules/python/e.yaml").write_text("rules:\n  - id: eval-use\n    severity: CRITICAL\n")


def test_semgrep_in_container_runs_offline_with_readonly_mounts(tmp_path, fake_docker):
    _rules(tmp_path)
    snap = tmp_path / "snap"
    snap.mkdir()
    (snap / "a.py").write_text("x = eval(y)\n")
    ad = SemgrepAdapter({"id": "s", "adapter": "semgrep", "rules_root": "rules", "rules_dirs": ["python"],
                         "version": "1.187.0", "container": {"image": f"semgrep/semgrep@{DIGEST}"}}, tmp_path)
    v = ad.version()
    assert v["version"] == "1.187.0" and v["container_image"].endswith(DIGEST)
    out = tmp_path / "out" / "s.sarif"
    r = ad.run(snap, out, {})
    assert r.status == "ok", r.message
    calls = [json.loads(x) for x in (tmp_path / "docker.log").read_text().splitlines()]
    scan = calls[-1]
    assert scan["cmd"][:3] == ["semgrep", "scan", "--config"] and scan["cmd"][3] == "/rules/python"
    modes = {g: m for g, _h, m in scan["mounts"]}
    assert modes == {"/src": "ro", "/out": "rw", "/rules": "ro"}
    from ci_policy_bench.sarif import load_sarif, normalize_sarif
    doc = load_sarif(out)
    assert doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "/src/a.py"
    # guest paths must map back to snapshot-relative paths (0 alerts on OWASP otherwise, 2026-11-30)
    found = normalize_sarif(doc, "s", ad.fmt, ad.sarif_root(snap), ad.severity_overrides(), ad.rule_ids())
    assert [(a.path, a.start, a.severity) for a in found] == [("a.py", 1, "critical")]


def test_semgrep_container_version_pin_mismatch_stops(tmp_path, fake_docker, monkeypatch):
    _rules(tmp_path)
    monkeypatch.setenv("FAKE_SEMGREP_VERSION", "1.187.01")
    ad = SemgrepAdapter({"id": "s", "adapter": "semgrep", "rules_root": "rules", "version": "1.187.0",
                         "container": {"image": f"semgrep/semgrep@{DIGEST}"}}, tmp_path)
    with pytest.raises(CpbError, match="does not match pinned version"):
        ad.version()


def test_codeql_container_shares_db_across_suites(tmp_path, fake_docker, monkeypatch):
    monkeypatch.setenv("FAKE_CODEQL_CREATES", str(tmp_path / "creates.txt"))
    (tmp_path / "bundle").mkdir()
    snap = tmp_path / "snap"
    snap.mkdir()
    (snap / "a.py").write_text("eval(x)\n")
    base = {"adapter": "codeql", "language": "python", "version": "2.27.6", "bundle": "bundle",
            "db_cache": "dbc", "container": {"image": f"python@{DIGEST}"}}
    a1 = CodeQLAdapter({**base, "id": "d", "suite": "codeql/python-queries@1.9.2:a.qls"}, tmp_path)
    a2 = CodeQLAdapter({**base, "id": "e", "suite": "codeql/python-queries@1.9.2:b.qls"}, tmp_path)
    assert a1.version()["version"].endswith("2.27.6.")
    for ad in (a1, a2):
        r = ad.run(snap, tmp_path / ad.id / "pre.sarif", {"sha": "f" * 40})
        assert r.status == "ok", r.message
    assert len((tmp_path / "creates.txt").read_text().splitlines()) == 1  # one database, two analyses
    calls = [json.loads(x) for x in (tmp_path / "docker.log").read_text().splitlines()]
    analyze = [c for c in calls if c["cmd"][1:3] == ["database", "analyze"]]
    assert len(analyze) == 2 and all("--no-download" in c["cmd"] for c in analyze)
    assert all(dict((g, m) for g, _h, m in c["mounts"])["/opt/codeql"] == "ro" for c in analyze)
    with pytest.raises(CpbError, match="bundle"):
        CodeQLAdapter({**base, "id": "x", "suite": "codeql/python-queries@1.9.2:a.qls", "bundle": None},
                      tmp_path).exe()
