"""SARIF normalization per tool format. SARIF shapes follow each tool's
writer as checked in DESIGN §14.6; the documents here are handmade."""

import pytest

from ci_policy_bench.sarif import bucket_security_severity, normalize_sarif, to_sarif
from ci_policy_bench.util import CpbError


def log(rules, results, name="x"):
    return {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": name, "rules": rules}}, "results": results}]}


def res(rule_id, uri="src/a.py", line=3, end=None, **extra):
    region = {"startLine": line, **({"endLine": end} if end else {}),
              "snippet": {"text": "secret_code_here()"}}
    r = {"ruleId": rule_id, "message": {"text": "m"},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": region}}]}
    r.update(extra)
    return r


def test_codeql_security_severity_buckets_and_cwe_tags():
    doc = log([{"id": "py/sql-injection", "properties": {"tags": ["security", "external/cwe/cwe-089"],
                                                         "security-severity": "8.8", "precision": "high"}},
               {"id": "py/unused-import", "properties": {"tags": ["maintainability"]}}],
              [res("py/sql-injection"), res("py/unused-import", line=1)])
    sec, quality = normalize_sarif(doc, "codeql", "codeql")  # sorted by rule id
    assert (sec.rule, sec.cwes, sec.severity, sec.confidence) == ("py/sql-injection", (89,), "high", "high")
    assert quality.severity is None  # quality query: no security severity


@pytest.mark.parametrize("score,level", [("9.8", "critical"), ("9.0", "critical"), ("8.9", "high"),
                                         ("7.0", "high"), ("6.9", "medium"), ("0.1", "low"),
                                         ("0.0", None), ("11", None), ("x", None)])
def test_security_severity_bucket(score, level):
    assert bucket_security_severity(score) == level


def test_semgrep_severity_from_rule_yaml_not_sarif_level():
    # Semgrep SARIF writes level=error for both CRITICAL and HIGH.
    rules = [{"id": "rules.python.crit", "defaultConfiguration": {"level": "error"},
              "properties": {"tags": ["CWE-78: OS Command Injection", "HIGH CONFIDENCE"]}},
             {"id": "rules.python.hi", "defaultConfiguration": {"level": "error"}, "properties": {"tags": []}}]
    doc = log(rules, [res("rules.python.crit"), res("rules.python.hi", line=4)])
    with_yaml = normalize_sarif(doc, "semgrep", "semgrep", severity_overrides={"crit": "CRITICAL", "hi": "HIGH"})
    assert [(a.rule, a.severity) for a in with_yaml] == [("rules.python.crit", "critical"), ("rules.python.hi", "high")]
    assert with_yaml[0].cwes == (78,) and with_yaml[0].confidence == "high"
    no_yaml = normalize_sarif(doc, "semgrep", "semgrep")
    assert {a.severity for a in no_yaml} == {"high"}


def test_bandit_result_properties():
    doc = log([{"id": "B602", "properties": {"tags": ["security", "external/cwe/cwe-078"]}}],
              [res("B602", properties={"issue_severity": "HIGH", "issue_confidence": "MEDIUM"}, level="error")])
    (a,) = normalize_sarif(doc, "bandit", "bandit")
    assert (a.severity, a.confidence, a.cwes) == ("high", "medium", (78,))


def test_gosec_rule_tags_precision_and_relationships():
    rule = {"id": "G101", "properties": {"tags": ["security", "HIGH"], "precision": "low"},
            "relationships": [{"target": {"id": "798", "toolComponent": {"name": "CWE"}}}]}
    (a,) = normalize_sarif(log([rule], [res("G101", uri="main.go")]), "gosec", "gosec")
    assert (a.severity, a.confidence, a.cwes) == ("high", "low", (798,))


def test_suppressed_results_are_dropped_and_snippets_never_kept():
    doc = log([{"id": "r"}], [res("r"), res("r", line=9, suppressions=[{"kind": "inSource"}])])
    (a,) = normalize_sarif(doc, "t", "generic")
    assert a.start == 3 and "secret_code_here" not in str(a.to_dict())


def test_uri_normalization_against_snapshot_root(tmp_path):
    root = tmp_path / "snap"
    root.mkdir()
    doc = log([{"id": "r"}], [res("r", uri=f"file://{root}/src/a.py"), res("r", uri="./src/b.py", line=2, end=4)])
    a, b = normalize_sarif(doc, "t", "generic", root)
    assert (a.path, b.path, b.end) == ("src/a.py", "src/b.py", 4)


def test_ruleindex_lookup_and_missing_location_skipped():
    doc = log([{"id": "first"}, {"id": "second", "properties": {"tags": ["CWE-22"]}}],
              [{"ruleIndex": 1, "ruleId": "second", "locations": [{"physicalLocation": {
                  "artifactLocation": {"uri": "a.py"}, "region": {"startLine": 1}}}]},
               {"ruleId": "first", "locations": []}])
    (a,) = normalize_sarif(doc, "t", "generic")
    assert a.cwes == (22,)


def test_bad_input():
    with pytest.raises(CpbError):
        normalize_sarif({"no": "runs"}, "t")
    with pytest.raises(CpbError):
        normalize_sarif(log([], []), "t", "nope")


def test_to_sarif_roundtrip():
    from ci_policy_bench.model import Alert
    alerts = [Alert("g", "py.eval", "a.py", 2, 2, (95,), "high")]
    doc = to_sarif(alerts, "g", {"py.eval": {"cwes": [95], "severity": "high"}})
    assert normalize_sarif(doc, "g", "grep") == alerts
