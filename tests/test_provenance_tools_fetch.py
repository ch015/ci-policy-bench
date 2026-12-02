import hashlib
import json
from pathlib import Path

import pytest

from ci_policy_bench.fetch import clone_repo, fetch_dataset, verify
from ci_policy_bench.provenance import (born_dates, fixture_leak, semgrep_rule_files, semgrep_test_file,
                                        window_hashes)
from ci_policy_bench.tools import make_adapter
from ci_policy_bench.tools.external import BanditAdapter, CodeQLAdapter, SemgrepAdapter
from ci_policy_bench.util import CpbError, git

from .conftest import REPO_ROOT


def test_born_dates_follow_renames(make_repo):
    repo, _ = make_repo("rules", [
        {"id": "a", "date": "2021-03-04T00:00:00Z", "files": {"old/r.yaml": "rules:\n  - id: x.r\n    severity: HIGH\n"}},
        {"id": "b", "date": "2022-05-06T00:00:00Z", "renames": {"old/r.yaml": "new/r.yaml"}, "files": {}},
        {"id": "c", "date": "2023-07-08T00:00:00Z", "files": {"new/s.yaml": "rules:\n  - id: x.s\n", "new/s.py": "t\n"}},
    ])
    files = semgrep_rule_files(repo)
    assert files == {"x.r": "new/r.yaml", "x.s": "new/s.yaml"}
    assert born_dates(repo, files) == {"x.r": "2021-03-04", "x.s": "2023-07-08"}
    assert [p.name for p in semgrep_test_file(repo / "new/s.yaml")] == ["s.py"]


def test_fixture_leak_reasons():
    code = "def f(x):\n    y = clean(x)\n    return run(y)\n"
    lw = window_hashes(code.splitlines())
    assert fixture_leak(["# for SYN-2023-1\nrun(1)"], "SYN-2023-1", "acme-web", set()) == ["cve_id"]
    assert fixture_leak(["# seen in Acme-Web\n"], "SYN-1", "acme-web", set()) == ["repo_name"]
    test = "def f(x):\n        y   =  clean(x)\n    return run(y)\n"  # whitespace differs
    assert fixture_leak([test], "SYN-1", "zz", lw) == ["code_overlap"]
    assert fixture_leak(["a\nb\nc\n"], "SYN-1", "zz", window_hashes(["a", "b", "c"])) == []  # too short


def test_grep_adapter_scans_and_skips_comments(tmp_path):
    snap = tmp_path / "s"
    (snap / "pkg").mkdir(parents=True)
    (snap / "pkg/a.py").write_text("x = eval(y)\n# eval(z)\nliteral_eval(w)\n")
    (snap / "pkg/b.ts").write_text("el.innerHTML = v;\n")
    ad = make_adapter({"id": "g", "adapter": "grep", "patterns": ["specs/grep-baseline/python.yaml",
                                                                    "specs/grep-baseline/javascript.yaml"]}, REPO_ROOT)
    found = ad.scan(snap)
    assert [(a.path, a.rule, a.start) for a in found] == [("pkg/a.py", "py.eval", 1), ("pkg/b.ts", "js.inner-html", 1)]
    out = tmp_path / "o.sarif"
    assert ad.run(snap, out, {}).status == "ok" and json.loads(out.read_text())["version"] == "2.1.0"


def test_recorded_adapter_missing_file_is_failure(tmp_path):
    (tmp_path / "d/SYN-1").mkdir(parents=True)
    (tmp_path / "d/SYN-1/pre.sarif").write_text("{}")
    ad = make_adapter({"id": "r", "adapter": "recorded", "sarif_dir": "d"}, tmp_path)
    assert ad.run(tmp_path, tmp_path / "o1.sarif", {"cve_id": "SYN-1", "role": "pre"}).status == "ok"
    r = ad.run(tmp_path, tmp_path / "o2.sarif", {"cve_id": "SYN-1", "role": "post"})
    assert r.status == "fail" and "missing" in r.message


def test_external_commands_and_missing_binary(tmp_path):
    (tmp_path / "rules").mkdir()
    (tmp_path / "rules/a.yaml").write_text("rules:\n  - id: a.b\n    severity: CRITICAL\n")
    sg = SemgrepAdapter({"id": "s", "adapter": "semgrep", "rules": "rules", "binary": "cpb-no-such-binary"}, tmp_path)
    cmd = sg.command(Path("/snap"), Path("/o.sarif"))[0]
    assert cmd[1:3] == ["scan", "--config"] and cmd[-1] == "/snap"
    assert cmd[cmd.index("--metrics") + 1] == "off"
    assert sg.severity_overrides() == {"a.b": "critical"}
    r = sg.run(tmp_path, tmp_path / "o.sarif", {})
    assert r.status == "fail" and "not installed" in r.message
    cq = CodeQLAdapter({"id": "c", "adapter": "codeql", "language": "python",
                        "suite": "codeql/python-queries@1.9.2:codeql-suites/python-security-extended.qls"}, tmp_path)
    create, analyze = cq.command(Path("/snap"), Path("/w/pre.sarif"))
    assert "--build-mode=none" in create and "--format=sarif-latest" in analyze
    bd = BanditAdapter({"id": "b", "adapter": "bandit"}, tmp_path)
    # v0.3: JSON formatter, converted to SARIF (the SARIF formatter crashed on real code)
    assert bd.command(Path("/snap"), Path("/o.sarif"))[0][1:] == ["-r", "/snap", "-f", "json", "-o", "/o.bandit.json"]
    with pytest.raises(CpbError):
        make_adapter({"id": "x", "adapter": "nope"}, tmp_path)
    with pytest.raises(CpbError):
        CodeQLAdapter({"id": "c", "adapter": "codeql"}, tmp_path)


def test_fetch_dataset_verifies_checksum(tmp_path):
    src = tmp_path / "src.bin"
    src.write_bytes(b"synthetic dataset bytes")
    good = hashlib.sha256(src.read_bytes()).hexdigest()
    spec = tmp_path / "spec.yaml"
    spec.write_text(f"name: t\nfiles:\n  - name: d.bin\n    url: {src.as_uri()}\n    checksum: sha256:{good}\n")
    (p,) = fetch_dataset(spec, tmp_path / "out")
    assert p.read_bytes() == src.read_bytes()
    bad = tmp_path / "bad.yaml"
    bad.write_text(f"name: t\nfiles:\n  - name: e.bin\n    url: {src.as_uri()}\n    checksum: md5:{'0' * 32}\n")
    with pytest.raises(CpbError, match="checksum mismatch"):
        fetch_dataset(bad, tmp_path / "out")
    assert not (tmp_path / "out/e.bin").exists() and not (tmp_path / "out/e.bin.part").exists()
    with pytest.raises(CpbError):
        verify(src, "crc32:1")


def test_clone_repo_from_local_path(make_repo, tmp_path):
    src, shas = make_repo("origin", [{"id": "c0", "date": "2023-01-01T00:00:00Z", "files": {"a.py": "1\n"}}])
    dest = clone_repo(str(src), tmp_path / "clones/o__r")
    assert git(dest, "rev-parse", "c0^{commit}").strip() == shas["c0"]
    assert clone_repo(str(src), dest) == dest  # second call fetches instead of cloning
