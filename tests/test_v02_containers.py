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


def test_run_cache_reuses_sarif_only_for_the_same_tool_fingerprint(tmp_path, fake_docker, monkeypatch):
    """DESIGN §10.4 run cache: a second run of the same tool on the same commit
    does not execute the tool; a different fingerprint misses the cache."""
    from ci_policy_bench.runner import cached_run
    _rules(tmp_path)
    snap = tmp_path / "snap"
    snap.mkdir()
    (snap / "a.py").write_text("x = eval(y)\n")
    monkeypatch.setenv("FAKE_ONCE", str(tmp_path / "once"))  # the fake writes SARIF only on its first call
    ad = SemgrepAdapter({"id": "s", "adapter": "semgrep", "rules_root": "rules", "rules_dirs": ["python"],
                         "container": {"image": f"semgrep/semgrep@{DIGEST}"}}, tmp_path)
    fp = {"version": "1.187.0"}
    ctx = {"sha": "e" * 40}
    r1 = cached_run(ad, fp, snap, tmp_path / "o1.sarif", ctx, str(tmp_path / "cache"))
    r2 = cached_run(ad, fp, snap, tmp_path / "o2.sarif", ctx, str(tmp_path / "cache"))
    assert r1.status == r2.status == "ok" and r2.wall_ms == r1.wall_ms
    assert (tmp_path / "o2.sarif").read_bytes() == (tmp_path / "o1.sarif").read_bytes()
    r3 = cached_run(ad, {"version": "1.187.1"}, snap, tmp_path / "o3.sarif", ctx, str(tmp_path / "cache"))
    assert r3.status == "fail"  # cache miss -> the tool ran again (and the fake wrote nothing)


def test_no_container_switch_runs_on_host_with_offline_env(tmp_path, fake_semgrep, monkeypatch):
    """CPB_NO_CONTAINER=1: same adapter on the host; the fingerprint shows no
    container and Semgrep still gets the no-version-check environment."""
    _rules(tmp_path)
    monkeypatch.setenv("CPB_NO_CONTAINER", "1")
    cfg = {"id": "s", "adapter": "semgrep", "rules_root": "rules", "binary": str(fake_semgrep),
           "container": {"image": f"semgrep/semgrep@{DIGEST}"}}
    ad = SemgrepAdapter(cfg, tmp_path)
    assert ad.container is None and "container_image" not in ad.version()
    assert ad.env["SEMGREP_ENABLE_VERSION_CHECK"] == "0"
    snap = tmp_path / "snap"
    snap.mkdir()
    (snap / "a.py").write_text("eval(x)\n")
    assert ad.run(snap, tmp_path / "o.sarif", {}).status == "ok"
    monkeypatch.delenv("CPB_NO_CONTAINER")
    assert SemgrepAdapter(cfg, tmp_path).container is not None


def test_snapshots_never_land_inside_a_git_work_tree(tmp_path):
    """Host Semgrep applies the enclosing repository's ignore rules: snapshots
    under this repo's gitignored work/ were scanned as 0 files (2026-11-30)."""
    import shutil as _sh
    from ci_policy_bench.snapshot import inside_git_worktree, snapshot_root
    from ci_policy_bench.util import git
    plain = tmp_path / "plain"
    plain.mkdir()
    root, tmp = snapshot_root(plain)
    assert (root, tmp) == (plain / "snapshots", False)
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    (repo / "work").mkdir()
    root, tmp = snapshot_root(repo / "work")
    try:
        assert tmp and not inside_git_worktree(root)
    finally:
        _sh.rmtree(root, ignore_errors=True)


def test_run_cache_maps_absolute_snapshot_paths_to_the_new_root(tmp_path, fake_semgrep):
    """Host Semgrep writes absolute paths; a cache hit in a new snapshot
    directory must normalize to the same relative paths (2026-11-30)."""
    from ci_policy_bench.runner import cached_run
    from ci_policy_bench.sarif import load_sarif, normalize_sarif
    _rules(tmp_path)
    ad = SemgrepAdapter({"id": "s", "adapter": "semgrep", "rules_root": "rules", "binary": str(fake_semgrep)}, tmp_path)
    paths = []
    for i in range(2):
        snap = tmp_path / f"snap{i}" / "head"
        snap.mkdir(parents=True)
        (snap / "a.py").write_text("eval(x)\n")
        out = tmp_path / f"o{i}.sarif"
        assert cached_run(ad, {"v": 1}, snap, out, {"sha": "d" * 40}, str(tmp_path / "cache")).status == "ok"
        paths.append([a.path for a in normalize_sarif(load_sarif(out), "s", ad.fmt, ad.sarif_root(snap))])
    assert paths[0] == paths[1] == ["a.py"]


def test_semgrep_has_no_per_rule_timeout_and_flags_key_the_cache(tmp_path):
    """Default per-rule timeouts made findings depend on machine load
    (two identical E1 runs differed by 473 alerts, 2026-11-30)."""
    _rules(tmp_path)
    ad = SemgrepAdapter({"id": "s", "adapter": "semgrep", "rules_root": "rules"}, tmp_path)
    cmd = ad.command(tmp_path / "snap", tmp_path / "o.sarif")[0]
    assert cmd[cmd.index("--timeout") + 1] == "0" and cmd[cmd.index("--timeout-threshold") + 1] == "0"
    other = SemgrepAdapter({"id": "s", "adapter": "semgrep", "rules_root": "rules", "rule_timeout_s": 5}, tmp_path)
    assert ad.scan_flags() != other.scan_flags()


def test_mj03_run_cache_misses_when_code_or_snapshot_format_changes(tmp_path, fake_semgrep, monkeypatch):
    """Review MJ-03(a): the run cache key covers cpb's tool-running code and
    the snapshot format, not only the tool fingerprint and commit (v0.3:
    adapter + snapshot code, see test_v03_tools.py)."""
    import ci_policy_bench.runner as runner
    import ci_policy_bench.snapshot as snapshot
    _rules(tmp_path)
    ad = SemgrepAdapter({"id": "s", "adapter": "semgrep", "rules_root": "rules", "binary": str(fake_semgrep)}, tmp_path)
    fp = {"v": 1}
    k0 = runner.cache_key(fp)
    monkeypatch.setattr(runner, "_TOOL_CODE_FP", "0" * 64)
    k1 = runner.cache_key(fp)
    monkeypatch.setattr(snapshot, "SNAPSHOT_FORMAT", 99)
    k2 = runner.cache_key(fp)
    assert len({k0, k1, k2}) == 3
    # an entry written under one key is not returned under another
    snap = tmp_path / "snap"
    snap.mkdir()
    (snap / "a.py").write_text("eval(x)\n")
    monkeypatch.setenv("FAKE_ONCE", str(tmp_path / "once"))
    assert runner.cached_run(ad, fp, snap, tmp_path / "o1.sarif", {"sha": "c" * 40}, str(tmp_path / "c")).status == "ok"
    monkeypatch.setattr(snapshot, "SNAPSHOT_FORMAT", 100)
    assert runner.cached_run(ad, fp, snap, tmp_path / "o2.sarif", {"sha": "c" * 40}, str(tmp_path / "c")).status == "fail"


def test_mj03_codeql_db_cache_rebuilds_for_another_cli_version(tmp_path, fake_docker, monkeypatch):
    """Review MJ-03(b): a database built by 2.27.6 is not analyzed by 2.28.0."""
    monkeypatch.setenv("FAKE_CODEQL_CREATES", str(tmp_path / "creates.txt"))
    (tmp_path / "bundle").mkdir()
    snap = tmp_path / "snap"
    snap.mkdir()
    (snap / "a.py").write_text("eval(x)\n")
    cfg = {"adapter": "codeql", "language": "python", "bundle": "bundle", "db_cache": "dbc", "id": "d",
           "suite": "codeql/python-queries@1.9.2:a.qls", "container": {"image": f"python@{DIGEST}"}}
    assert CodeQLAdapter(cfg, tmp_path).run(snap, tmp_path / "d1/pre.sarif", {"sha": "f" * 40}).status == "ok"
    monkeypatch.setenv("FAKE_CODEQL_VERSION", "2.28.0")
    assert CodeQLAdapter(cfg, tmp_path).run(snap, tmp_path / "d2/pre.sarif", {"sha": "f" * 40}).status == "ok"
    (tmp_path / "bundle" / "extra.jar").write_text("x")  # same version, different bundle content
    CodeQLAdapter._dist_cache.clear()
    assert CodeQLAdapter(cfg, tmp_path).run(snap, tmp_path / "d3/pre.sarif", {"sha": "f" * 40}).status == "ok"
    assert len((tmp_path / "creates.txt").read_text().splitlines()) == 3


def test_mn06_cache_hits_are_marked(tmp_path, fake_semgrep):
    """Review MN-06: a cache hit returns the earlier run's wall time and must say so."""
    from ci_policy_bench.runner import cached_run
    _rules(tmp_path)
    ad = SemgrepAdapter({"id": "s", "adapter": "semgrep", "rules_root": "rules", "binary": str(fake_semgrep)}, tmp_path)
    snap = tmp_path / "snap"
    snap.mkdir()
    (snap / "a.py").write_text("eval(x)\n")
    r1 = cached_run(ad, {"v": 1}, snap, tmp_path / "o1.sarif", {"sha": "b" * 40}, str(tmp_path / "c"))
    r2 = cached_run(ad, {"v": 1}, snap, tmp_path / "o2.sarif", {"sha": "b" * 40}, str(tmp_path / "c"))
    assert (r1.cached, r2.cached) == (False, True)
    from ci_policy_bench.scoring.friction import timing_summary
    from ci_policy_bench.scoring.recall import build_policies
    pol = build_policies([{"id": "p", "tools": ["s"]}], {"s"})
    t = timing_summary([{"pr": "a", "role": "head", "tool": "s", "wall_ms": 5, "cached": True},
                        {"pr": "b", "role": "head", "tool": "s", "wall_ms": 5, "cached": False}], pol)
    assert t["p"]["n_with_cached_runs"] == 1
