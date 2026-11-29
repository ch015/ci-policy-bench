import zipfile

import pytest

from ci_policy_bench.cwe import CweMatcher, load_hierarchy, parse_cwes
from ci_policy_bench.model import Alert
from ci_policy_bench.policy import Policy, union
from ci_policy_bench.scoring.stats import ClusterBootstrap, mcnemar_exact, percentile_ci, ratio
from ci_policy_bench.util import CpbError

# A tiny handmade catalogue in the CWE XML shape (not MITRE content).
XML = """<?xml version="1.0"?>
<Weakness_Catalog xmlns="http://cwe.mitre.org/cwe-7" Name="CWE" Version="test">
<Weaknesses>
 <Weakness ID="89"><Related_Weaknesses>
  <Related_Weakness Nature="ChildOf" CWE_ID="943" View_ID="1000"/>
  <Related_Weakness Nature="ChildOf" CWE_ID="1" View_ID="699"/>
 </Related_Weaknesses></Weakness>
 <Weakness ID="943"><Related_Weaknesses>
  <Related_Weakness Nature="ChildOf" CWE_ID="74" View_ID="1000"/></Related_Weaknesses></Weakness>
 <Weakness ID="74"><Related_Weaknesses>
  <Related_Weakness Nature="ChildOf" CWE_ID="707" View_ID="1000"/></Related_Weaknesses></Weakness>
</Weaknesses></Weakness_Catalog>
"""


def test_parse_cwes_variants():
    assert parse_cwes(["CWE-89: SQLi", "external/cwe/cwe-079", "cwe_22", 502, "nothing"]) == (22, 79, 89, 502)
    assert parse_cwes(None) == ()


def test_hierarchy_depth_and_zip(tmp_path):
    x = tmp_path / "c.xml"
    x.write_text(XML)
    z = tmp_path / "c.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.write(x, "c.xml")
    for src in (x, z):
        parents = load_hierarchy(src)
        assert parents[89] == {943}  # view 699 relation ignored
        m = CweMatcher(parents, max_depth=2)
        assert m.related(89, 74) and m.related(74, 89)
        assert not m.related(89, 707)  # depth 3


def test_match_levels():
    m = CweMatcher(compat=[{94, 95}])
    assert m.match((95,), [94], "family") and not m.match((95,), [94], "strict")
    assert m.match((), [94], "any") and not m.match((), [94], "family")
    with pytest.raises(ValueError):
        m.match((1,), [1], "bogus")


def alert(tool="t", sev="high", conf=None, rule="r"):
    return Alert(tool, rule, "a.py", 1, 1, (), sev, conf)


def test_policy_filters():
    tools = {"t", "u"}
    p = Policy.from_dict({"id": "p", "tools": ["t"], "severity_min": "high", "confidence_min": "medium"}, tools)
    assert p.admits(alert(sev="critical", conf="high"))
    assert not p.admits(alert(sev="medium", conf="high"))
    assert not p.admits(alert(sev=None, conf="high"))
    assert not p.admits(alert(sev="high", conf=None))
    assert not p.admits(alert(tool="u", sev="high", conf="high"))
    q = Policy.from_dict({"id": "q", "tools": ["u"], "rules": ["only"]}, tools)
    assert q.admits(alert(tool="u", rule="only")) and not q.admits(alert(tool="u", rule="other"))
    u = union([p, q])
    assert u.tools == ("t", "u") and u.admits(alert(tool="u", rule="only"))


@pytest.mark.parametrize("bad", [{"id": "x", "tools": []}, {"id": "x", "tools": ["zz"]},
                                 {"id": "x", "tools": ["t"], "severity_min": "huge"},
                                 {"id": "x", "tools": ["t"], "scope": "diff"}, {"tools": ["t"]}])
def test_policy_validation(bad):
    with pytest.raises(CpbError):
        Policy.from_dict(bad, {"t"})


def test_bootstrap_is_deterministic_and_paired():
    rows = [{"project": p, "one": 1, "x": v} for p, v in [("a", 1), ("a", 0), ("b", 1), ("c", 0), ("d", 1)]]
    b1 = ClusterBootstrap([r["project"] for r in rows], 500, seed=7)
    b2 = ClusterBootstrap([r["project"] for r in rows], 500, seed=7)
    assert b1.samples == b2.samples
    vals = b1.replicate(b1.sums(rows, ("one", "x")), ratio(1, 0))
    lo, hi = percentile_ci(vals, 0.05)
    assert 0 <= lo <= 0.6 <= hi <= 1
    assert percentile_ci([], 0.05) == (None, None)


def test_mcnemar_exact():
    x = [True] * 6 + [False] * 4
    y = [False] * 6 + [False] * 3 + [True]
    r = mcnemar_exact(x, y)
    assert (r["b"], r["c"]) == (6, 1)
    assert abs(r["p"] - 0.125) < 1e-9  # 2 * P(X<=1), X~Bin(7, .5) = 2*8/128
    assert mcnemar_exact([True], [True])["p"] == 1.0
