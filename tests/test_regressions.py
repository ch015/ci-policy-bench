"""Regression tests for the v0.1 implementation review (IMPL-REVIEW.md).

Each test is named after the finding ID it covers. All use local fixtures;
external tools are replaced by a fake script (tests/conftest.py).
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from ci_policy_bench.config import load_experiment
from ci_policy_bench.cwe import CweMatcher
from ci_policy_bench.diffmap import diff_commits
from ci_policy_bench.matching import FixLocation
from ci_policy_bench.model import Alert, Target
from ci_policy_bench.pipeline import stage_score, stage_select, stage_tools
from ci_policy_bench.report import write_report
from ci_policy_bench.sarif import normalize_sarif
from ci_policy_bench.scoring.baseline import perm_det_prob
from ci_policy_bench.scoring.recall import Scorer, build_policies
from ci_policy_bench.snapshot import FileInfo, checkout, index_snapshot
from ci_policy_bench.targets import select
from ci_policy_bench.tools import make_adapter
from ci_policy_bench.tools.external import CodeQLAdapter, SemgrepAdapter
from ci_policy_bench.tools.grep_baseline import GrepBaselineAdapter
from ci_policy_bench.util import CpbError, read_json, read_jsonl

from .conftest import REPO_ROOT, commits
from .test_pipeline_e2e import full_run, sample_cfg

MIT = "Permission is hereby granted, free of charge, to any person (fixture)\n"


# --------------------------------------------------------------------- M-01
def test_m01_diff_body_lines_that_look_like_file_headers(make_repo):
    before = "".join(f"x{i} = {i}\n" for i in range(1, 6)) + "Q = '''\n-- old comment\n'''\n" + \
        "".join(f"y{i} = {i}\n" for i in range(1, 9))
    after = before.replace("-- old comment\n", "").replace("y4 = 4\n", "y4 = 4\n++ added\n")
    repo, shas = make_repo("r", commits({"app.py": before}, {"app.py": after}))
    (d,) = diff_commits(repo, shas["c0"], shas["c1"])
    assert (d.old_path, d.new_path) == ("app.py", "app.py")
    # V- line 16 ("y8 = 8") moves up one (deleted line) and down one (added line)
    assert d.map_line(16) == {16}
    assert d.map_line(10) == {9}  # y1 sits right after the deleted line


# --------------------------------------------------------------------- M-02
def test_m02_tool_snapshot_ignores_export_attributes(make_repo, tmp_path):
    files = {".gitattributes": "lib/ export-ignore\nsubst.py export-subst\n", "app.py": "x = 1\n",
             "lib/db.py": "y = 2\n", "subst.py": "V = '$Format:%H$'\n"}
    repo, shas = make_repo("r", [{"id": "c0", "date": "2023-01-01T00:00:00Z", "files": files}])
    dest = checkout(repo, shas["c0"], tmp_path / "snap")
    assert (dest / "lib/db.py").read_text() == "y = 2\n"
    assert (dest / "subst.py").read_text() == "V = '$Format:%H$'\n"
    index, _ = index_snapshot(repo, shas["c0"], {"python"})
    on_disk = sorted(p.relative_to(dest).as_posix() for p in dest.rglob("*.py"))
    assert on_disk == sorted(index)


# --------------------------------------------------------------------- M-03
def test_m03_stale_sarif_is_not_reused(fake_semgrep, tmp_path, monkeypatch):
    (tmp_path / "rules").mkdir()
    (tmp_path / "rules/a.yaml").write_text("rules:\n  - id: eval-use\n    severity: HIGH\n")
    snap = tmp_path / "snap"
    snap.mkdir()
    (snap / "a.py").write_text("eval(x)\n")
    monkeypatch.setenv("FAKE_ONCE", str(tmp_path / "once"))
    ad = SemgrepAdapter({"id": "s", "adapter": "semgrep", "rules": "rules", "binary": str(fake_semgrep)}, tmp_path)
    out = tmp_path / "out/pre.sarif"
    assert ad.run(snap, out, {}).status == "ok"
    second = ad.run(snap, out, {})
    assert second.status == "fail" and not out.exists()


# --------------------------------------------------------------------- M-04
def semgrep_cfg(tmp_path, fake, rules_repo, **tool):
    cfg = sample_cfg(tmp_path)
    t = {"id": "sg", "adapter": "semgrep", "binary": str(fake), "rules_root": str(rules_repo),
         "rules_dirs": ["python", "js"], "version": "1.187.0"}
    t.update(tool)
    cfg["tools"] = [t]
    cfg["policies"] = [{"id": "sg:all", "tools": ["sg"]}]
    cfg["hypotheses"] = {}
    cfg["provenance"] = {"rules_repos": {"sg": {"path": str(rules_repo), "id_style": "semgrep"}}}
    return cfg


@pytest.fixture
def rules_repo(make_repo):
    repo, shas = make_repo("sg-rules", [{"id": "r0", "date": "2021-06-01T00:00:00Z", "files": {
        "python/eval-use.yaml": "rules:\n  - id: eval-use\n    severity: HIGH\n",
        "python/eval-use.py": "# regression test for SYN-2023-0005\nreturn eval(expr)\n",
        "js/.keep": "\n"}}])
    return repo


def test_m04_version_mismatch_stops_before_any_result(fake_semgrep, rules_repo, tmp_path, monkeypatch):
    monkeypatch.chdir(REPO_ROOT)
    monkeypatch.setenv("FAKE_SEMGREP_VERSION", "1.187.01")
    log = tmp_path / "args.json"
    monkeypatch.setenv("FAKE_ARGS_LOG", str(log))
    cfg = semgrep_cfg(tmp_path, fake_semgrep, rules_repo)
    stage_select(cfg)
    with pytest.raises(CpbError, match="does not match pinned version"):
        stage_tools(cfg)
    assert not log.exists()  # the tool never ran
    assert not list((tmp_path / "results").glob("*/alerts.jsonl"))


def test_m04_exact_version_comparison_and_score_needs_manifest(tmp_path):
    from ci_policy_bench.tools.base import version_matches
    assert version_matches("2.27.6", "CodeQL command-line toolchain release 2.27.6.")
    assert not version_matches("2.27.6", "release 2.27.60")
    assert not version_matches("1.187.0", "1.187.01")
    for f in ("experiment.json", "cves.json", "alerts.jsonl", "runs.jsonl", "born.json"):
        (tmp_path / f).write_text("[]" if f.endswith("json") else "")
    with pytest.raises(CpbError, match="manifest.json"):
        stage_score(tmp_path)


# --------------------------------------------------------------------- M-05
def test_m05_run_id_tracks_tool_content(tmp_path, monkeypatch):
    monkeypatch.chdir(REPO_ROOT)
    cfg = sample_cfg(tmp_path / "a")
    first = full_run(cfg)
    pat = tmp_path / "py.yaml"
    pat.write_text((REPO_ROOT / "specs/grep-baseline/python.yaml").read_text().replace("py.eval", "py.eval2"))
    cfg2 = sample_cfg(tmp_path / "b")
    cfg2["tools"][0]["patterns"] = [str(pat), "specs/grep-baseline/javascript.yaml"]
    second = full_run(cfg2)
    assert first.name != second.name
    man = read_json(first / "manifest.json")
    assert len(man["tools_lock_sha256"]) == 64
    assert man["tool_fingerprints"]["grep-baseline"]["patterns"]


def test_m05_rules_repo_must_match_locked_sha(fake_semgrep, rules_repo, tmp_path, monkeypatch):
    monkeypatch.chdir(REPO_ROOT)
    cfg = semgrep_cfg(tmp_path, fake_semgrep, rules_repo, rules_sha="0" * 40)
    stage_select(cfg)
    with pytest.raises(CpbError, match="rules_sha"):
        stage_tools(cfg)


def test_m05_codeql_suite_must_pin_pack_version(tmp_path):
    with pytest.raises(CpbError, match="@"):
        CodeQLAdapter({"id": "c", "adapter": "codeql", "language": "python",
                       "suite": "codeql/python-queries:codeql-suites/python-security-extended.qls"}, tmp_path)
    CodeQLAdapter({"id": "c", "adapter": "codeql", "language": "python",
                   "suite": "codeql/python-queries@1.9.2:codeql-suites/python-security-extended.qls"}, tmp_path)


# --------------------------------------------------------------- M-06, M-11
@pytest.mark.parametrize("prefix", ["", "python.", "data.rules.python."])
def test_m06_semgrep_rule_ids_link_to_born_and_leak(fake_semgrep, rules_repo, tmp_path, monkeypatch, prefix):
    monkeypatch.chdir(REPO_ROOT)
    monkeypatch.setenv("FAKE_RULE_PREFIX", prefix)
    log = tmp_path / "args.json"
    monkeypatch.setenv("FAKE_ARGS_LOG", str(log))
    run = full_run(semgrep_cfg(tmp_path, fake_semgrep, rules_repo))
    args = json.loads(log.read_text())
    assert "--no-rewrite-rule-ids" in args and "--disable-version-check" in args
    assert args.count("--config") == 2  # one per language directory (M-11)
    rules = {a["rule"] for a in read_jsonl(run / "alerts.jsonl")}
    assert rules == {"eval-use"}
    m = read_json(run / "scores.json")["policies"]["sg:all"]
    assert m["counts"]["born_unknown"] == 0
    assert m["counts"]["leak_flagged"] == 1  # the rule test names SYN-2023-0005
    assert m["counts"]["det_fix_pre"] >= 1


# --------------------------------------------------------------------- M-07
def test_m07_unknown_rule_dates_are_not_reported_as_zero(tmp_path, monkeypatch):
    monkeypatch.chdir(REPO_ROOT)
    run = full_run(sample_cfg(tmp_path))
    cfg = read_json(run / "experiment.json")
    cfg["hypotheses"] = {}
    born = read_json(run / "born.json")
    born.pop("syn-flow")
    sc = Scorer(read_json(run / "cves.json"), read_jsonl(run / "alerts.jsonl"), read_jsonl(run / "runs.jsonl"),
                born, cfg, CweMatcher(compat=[{94, 95}]))
    pols = build_policies(cfg["policies"], {t["id"] for t in cfg["tools"]})
    m = sc.run({"syn-flow:all": pols["syn-flow:all"]})["policies"]["syn-flow:all"]["recall_fix_pre"]
    assert m["est"] is None and m["n_unknown_cves"] == 7
    assert (m["lower"], m["upper"]) == (0.0, 1.0)


# --------------------------------------------------------------------- M-08
def test_m08_github_legacy_spdx_ids_are_normalized():
    from ci_policy_bench.targets import normalize_spdx
    assert normalize_spdx("GPL-2.0") == ["GPL-2.0-only", "GPL-2.0-or-later"]
    assert normalize_spdx("LGPL-2.1") == ["LGPL-2.1-only", "LGPL-2.1-or-later"]
    assert normalize_spdx("MIT") == ["MIT"]


CFG = {"languages": ["python"], "max_lang_files": 2, "applicable_cwes": {89},
       "osi_allowlist": {"MIT", "GPL-2.0-only", "GPL-2.0-or-later", "WEIRD-1.0"},
       "holdout_from": "2026-01-01", "dev_fraction": 0.0, "seed": 1}


def two_commit_repo(make_repo, name, license_text):
    return make_repo(name, [
        {"id": "base", "date": "2023-01-01T00:00:00Z", "files": {"LICENSE": license_text, "a.py": "q % 1\n"}},
        {"id": "fix", "date": "2023-01-02T00:00:00Z", "files": {"a.py": "q, 1\n"}}])


def test_m08_copyleft_targets_are_not_silently_dropped(make_repo, tmp_path):
    two_commit_repo(make_repo, "g", "GNU GENERAL PUBLIC LICENSE\nVersion 2, June 1991\n(fixture)\n")
    two_commit_repo(make_repo, "w", "Weird license (fixture)\n")
    row = {"repo_url": "u", "fix_commit": "fix", "cwes": [89], "published": "2023-02-01"}
    rows = [dict(row, cve_id="SYN-1", project="o/g"), dict(row, cve_id="SYN-2", project="o/w")]
    meta = {"o/g": {"spdx": "GPL-2.0", "local": "g"}, "o/w": {"spdx": "WEIRD-1.0", "local": "w"}}
    targets, counts, _ = select(rows, meta, tmp_path, CFG)
    assert [t.cve_id for t in targets] == ["SYN-1"]
    assert counts["license_signature_missing"] == 1


def test_m08_every_allowlisted_license_has_a_signature():
    import yaml
    from ci_policy_bench.targets import LICENSE_SIGNATURES, license_family
    allow = yaml.safe_load((REPO_ROOT / "specs/spdx/osi-allowlist.yaml").read_text())["licenses"]
    assert {license_family(x) for x in allow} <= set(LICENSE_SIGNATURES)


# ------------------------------------------------------------- M-09, m-13
def test_m09_degenerate_or_small_samples_are_inconclusive():
    from ci_policy_bench.scoring.recall import decide
    from ci_policy_bench.scoring.stats import clopper_pearson
    g = {"min_n": 30, "min_clusters": 10, "min_defined_frac": 0.95}
    assert decide(0.0, 0.0, 0.10, n=7, n_clusters=3, defined_frac=1.0, **g) == "inconclusive"
    assert decide(0.0, 0.0, 0.10, n=500, n_clusters=50, defined_frac=1.0, **g) == "inconclusive"  # zero width
    assert decide(0.02, 0.05, 0.10, n=500, n_clusters=50, defined_frac=1.0, **g) == "rejected"
    assert decide(0.2, 0.4, 0.10, n=500, n_clusters=50, defined_frac=0.5, **g) == "inconclusive"
    assert decide(0.2, 0.4, 0.10, n=500, n_clusters=50, defined_frac=1.0, **g) == "supported"
    lo, hi = clopper_pearson(0, 7, 0.05)
    assert lo == 0.0 and hi == pytest.approx(1 - 0.025 ** (1 / 7), abs=1e-6)  # 0.4096


def test_m13_sample_verdicts_are_fixed(tmp_path, monkeypatch):
    monkeypatch.chdir(REPO_ROOT)
    h = read_json(full_run(sample_cfg(tmp_path)) / "scores.json")["hypotheses"]
    assert [i["verdict"] for i in h["H2"]["items"]] == ["inconclusive"] * 3
    assert [i["verdict"] for i in h["H4"]["items"]] == ["inconclusive"]
    assert all("cp_ci" in i for i in h["H2"]["items"])


# --------------------------------------------------------------------- m-01
def test_m01_line_numbers_split_on_newline_only(tmp_path):
    snap = tmp_path / "s"
    snap.mkdir()
    (snap / "a.py").write_text("import os\n\x0c\ndef f(x):\n    return eval(x)\n")
    ad = GrepBaselineAdapter({"id": "g", "adapter": "grep", "patterns": ["specs/grep-baseline/python.yaml"]}, REPO_ROOT)
    assert [a.start for a in ad.scan(snap)] == [4]


def test_m01_snapshot_line_count_matches_git(make_repo):
    repo, shas = make_repo("r", commits({"a.py": "a\n\x0cb\nc\x85d\n"}))
    index, _ = index_snapshot(repo, shas["c0"], {"python"})
    assert index["a.py"].n_lines == 3


# --------------------------------------------------------------------- m-02
def test_m02_relative_uris_are_percent_decoded():
    doc = {"runs": [{"tool": {"driver": {"rules": [{"id": "r"}]}}, "results": [{"ruleId": "r", "locations": [
        {"physicalLocation": {"artifactLocation": {"uri": "src/my%20app/%ED%95%9C.py"}, "region": {"startLine": 1}}}]}]}]}
    assert normalize_sarif(doc, "b", "bandit", Path("/snap"))[0].path == "src/my app/한.py"


# ------------------------------------------------------------- m-03, m-04
def test_m03_report_uses_the_runs_own_selection(tmp_path, monkeypatch):
    monkeypatch.chdir(REPO_ROOT)
    cfg = sample_cfg(tmp_path)
    run = full_run(cfg)
    before = (run / "report.md").read_text()
    (tmp_path / "work/select.json").write_text(json.dumps({"attrition": {"input": 99}}))
    write_report(run)
    assert (run / "report.md").read_text() == before


def test_m04_changed_selection_settings_trigger_reselection(tmp_path, monkeypatch):
    monkeypatch.chdir(REPO_ROOT)
    cfg = sample_cfg(tmp_path)
    stage_select(cfg)
    cfg2 = copy.deepcopy(cfg)
    cfg2["select"]["holdout_from"] = "2023-06-01"
    run = stage_tools(cfg2)  # must not reuse the old targets.jsonl
    assert len(read_jsonl(run / "targets.jsonl")) < 7


# --------------------------------------------------------------------- m-05
def test_m05_chance_level_uses_k():
    a = [Alert("t", "r", "a.py", 5, 5, (89,), "high")]
    pre = {"a.py": FileInfo(10, None)}
    L = FixLocation(lines={"a.py": {5}}, funcs={"a.py": []}, orphan={"a.py": {5}})
    cwe = CweMatcher()
    p0 = perm_det_prob(a, L, pre, [89], cwe, "line", "strict", 400, 1, "k")
    p3 = perm_det_prob(a, L, pre, [89], cwe, "line", "strict", 400, 1, "k", k=3)
    assert p3 > p0 + 0.3  # about 0.1 vs 0.7


# --------------------------------------------------------------------- m-06
def test_m06_union_with_one_failed_part_uses_the_other(tmp_path, monkeypatch):
    monkeypatch.chdir(REPO_ROOT)
    run = full_run(sample_cfg(tmp_path))
    cfg = read_json(run / "experiment.json")
    cfg["hypotheses"] = {}
    runs = read_jsonl(run / "runs.jsonl")
    for r in runs:
        if r["tool"] == "syn-pattern":
            r["status"] = "fail"
    sc = Scorer(read_json(run / "cves.json"), read_jsonl(run / "alerts.jsonl"), runs,
                read_json(run / "born.json"), cfg, CweMatcher(compat=[{94, 95}]))
    pols = build_policies(cfg["policies"], {t["id"] for t in cfg["tools"]})
    u = sc.run({"u": pols["syn-pattern+syn-flow"]})["policies"]["u"]
    assert u["n_failed"] == 0 and u["n_partial"] == 7
    assert u["recall_fix"]["est"] == 1.0


# --------------------------------------------------------------------- m-07
def test_m07_missing_published_date_is_its_own_drop_reason(make_repo, tmp_path):
    two_commit_repo(make_repo, "r", MIT)
    rows = [{"cve_id": "SYN-1", "repo_url": "u", "fix_commit": "fix", "cwes": [89], "published": "", "project": "o/r"}]
    _, counts, held = select(rows, {"o/r": {"spdx": "MIT", "local": "r"}}, tmp_path, CFG)
    assert counts.get("no_published_date") == 1 and held == []


# --------------------------------------------------------------------- m-08
def test_m08_multi_language_fix_runs_every_supporting_tool(make_repo, tmp_path):
    make_repo("r", [
        {"id": "base", "date": "2023-01-01T00:00:00Z", "files": {"LICENSE": MIT, "a.py": "x % 1\n", "b.js": "y\n"}},
        {"id": "fix", "date": "2023-01-02T00:00:00Z", "files": {"a.py": "x, 1\n", "b.js": "z\n"}}])
    rows = [{"cve_id": "SYN-1", "repo_url": "u", "fix_commit": "fix", "cwes": [89], "published": "2023-02-01",
             "project": "o/r"}]
    cfg = dict(CFG, languages=["python", "javascript"])
    (t,) = select(rows, {"o/r": {"spdx": "MIT", "local": "r"}}, tmp_path, cfg)[0]
    assert t.languages == ["javascript", "python"]
    py_only = make_adapter({"id": "b", "adapter": "grep", "languages": ["python"],
                            "patterns": ["specs/grep-baseline/python.yaml"]}, REPO_ROOT)
    assert py_only.supports(t)


# ------------------------------------------------------------- m-09, M-11
def test_m09_semgrep_disables_version_check_and_uses_language_dirs(tmp_path):
    (tmp_path / "r/python").mkdir(parents=True)
    ad = SemgrepAdapter({"id": "s", "adapter": "semgrep", "rules_root": "r", "rules_dirs": ["python"]}, tmp_path)
    cmd = ad.command(Path("/snap"), Path("/o.sarif"))[0]
    assert "--disable-version-check" in cmd and "--no-rewrite-rule-ids" in cmd
    assert cmd[cmd.index("--config") + 1] == str(tmp_path / "r/python")


# --------------------------------------------------------------------- m-10
def test_m10_rules_in_tool_extensions_are_found():
    doc = {"runs": [{"tool": {"driver": {"name": "CodeQL", "rules": []}, "extensions": [
        {"name": "codeql/python-queries", "rules": [
            {"id": "py/sql-injection", "properties": {"tags": ["external/cwe/cwe-089"], "security-severity": "8.8"}}]}]},
        "results": [{"ruleId": "py/sql-injection", "rule": {"id": "py/sql-injection", "index": 0,
                                                           "toolComponent": {"index": 0}},
                     "locations": [{"physicalLocation": {"artifactLocation": {"uri": "a.py"},
                                                         "region": {"startLine": 2}}}]}]}]}
    (a,) = normalize_sarif(doc, "codeql", "codeql")
    assert (a.cwes, a.severity) == ((89,), "high")


# --------------------------------------------------------------- m-15..17
def test_m15_ci_pins_uv_version():
    assert 'version: "0.12.19"' in (REPO_ROOT / ".github/workflows/ci.yml").read_text()


def test_m16_cwe_terms_are_reproduced():
    text = (REPO_ROOT / "third_party/LICENSES/CWE-TERMS-OF-USE.txt").read_text()
    assert "Copyright © 2006–2026, The MITRE Corporation." in text
    assert "reproduce MITRE’s copyright designation and this license" in text


def test_m17_missing_cwe_hierarchy_message_names_a_real_command(tmp_path, monkeypatch):
    monkeypatch.chdir(REPO_ROOT)
    run = full_run(sample_cfg(tmp_path))
    exp = read_json(run / "experiment.json")
    exp["cwe"]["hierarchy_required"] = True
    exp["cwe"]["hierarchy"] = str(tmp_path / "missing.zip")
    (run / "experiment.json").write_text(json.dumps(exp))
    with pytest.raises(CpbError, match=r"cpb fetch dataset --spec specs/datasets/cwe-4\.21\.yaml"):
        stage_score(run)


def test_target_roundtrip_keeps_languages():
    t = Target("S", "p", "r", "f", "pa", [1], "2023-01-01", "python", languages=["python"])
    assert Target.from_dict(t.to_dict()).languages == ["python"]
