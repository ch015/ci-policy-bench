"""Golden tests G-1..G-8 from DESIGN §7.1 on small synthetic git repositories."""

from ci_policy_bench.cwe import CweMatcher
from ci_policy_bench.diffmap import diff_commits
from ci_policy_bench.matching import build_fix_location, evaluate
from ci_policy_bench.model import Alert
from ci_policy_bench.snapshot import index_snapshot

from .conftest import commits

CWE = CweMatcher()


def setup(make_repo, before: dict, after: dict, renames=None):
    repo, shas = make_repo("g", commits(before, after, renames=renames))
    pre, _ = index_snapshot(repo, shas["c0"], {"python"})
    post, _ = index_snapshot(repo, shas["c1"], {"python"})
    diffs = diff_commits(repo, shas["c0"], shas["c1"])
    return build_fix_location(diffs, pre, post), diffs


def A(rule, path, line, tool="t", cwe=89):
    return Alert(tool, rule, path, line, line, (cwe,), "high", None)


def run(L, diffs, pre, post, level="func"):
    return evaluate(pre, post, L, [89], CWE, level, "strict", 0, diffs)


VULN = """import db


def find(name):
    q = "SELECT * FROM t WHERE n = '%s'" % name
    return db.run(q)
"""


def test_g1_fix_changes_alert_line_and_alert_disappears(make_repo):
    fixed = VULN.replace("'%s'\" % name", "?\", (name,)")
    L, diffs = setup(make_repo, {"app.py": VULN}, {"app.py": fixed})
    o = run(L, diffs, [A("sqli", "app.py", 5)], [])
    assert (o.det_loc, o.det_fix, o.res) == (True, True, False)


def test_g2_same_rule_still_fires_on_changed_line(make_repo):
    # The fix wraps the value in a sanitizer the rule does not know; a
    # line-text fingerprint would call this "gone", the line map does not.
    fixed = VULN.replace("% name", "% clean(name)")
    L, diffs = setup(make_repo, {"app.py": VULN}, {"app.py": fixed})
    o = run(L, diffs, [A("sqli", "app.py", 5)], [A("sqli", "app.py", 5)])
    assert (o.det_loc, o.det_fix, o.res) == (True, False, True)


def test_g3_alert_moves_down_after_insertion_above(make_repo):
    fixed = VULN.replace("def find(name):\n", "def find(name):\n    name = clean(name)\n")
    L, diffs = setup(make_repo, {"app.py": VULN}, {"app.py": fixed})
    # V- line 5 is now V+ line 6; the same rule keeps firing there
    o = run(L, diffs, [A("sqli", "app.py", 5)], [A("sqli", "app.py", 6)])
    assert (o.det_loc, o.res) == (True, True)


def test_g4_function_renamed_and_same_rule_fires(make_repo):
    fixed = VULN.replace("def find(name):", "def find_user(name):").replace("% name", "% esc(name)")
    L, diffs = setup(make_repo, {"app.py": VULN}, {"app.py": fixed})
    assert [f.name for f in L.plus_funcs["app.py"]] == ["find_user"]
    o = run(L, diffs, [A("sqli", "app.py", 5)], [A("sqli", "app.py", 5)])
    assert o.res is True


def test_g5_file_renamed_with_fix(make_repo):
    body = VULN + "".join(f"\n\ndef helper{i}():\n    return {i}\n" for i in range(6))
    fixed = body.replace("'%s'\" % name", "?\", (name,)")
    L, diffs = setup(make_repo, {"app.py": body}, {"core/app.py": fixed}, renames={"app.py": "core/app.py"})
    assert "core/app.py" in L.plus_lines
    # same rule at the mapped location in the new path -> residual
    o = run(L, diffs, [A("sqli", "app.py", 5)], [A("sqli", "core/app.py", 5)])
    assert o.res is True
    # an alert on the old path in V+ cannot match (that path no longer exists)
    o2 = run(L, diffs, [A("sqli", "app.py", 5)], [A("sqli", "app.py", 5)])
    assert o2.det_fix is True


def test_g6_vulnerable_function_deleted(make_repo):
    after = "import db\n\n\ndef other():\n    return 1\n"
    L, diffs = setup(make_repo, {"app.py": VULN}, {"app.py": after})
    o = run(L, diffs, [A("sqli", "app.py", 5)], [])
    assert (o.det_fix, o.res) == (True, False)


def test_g7_other_rule_fires_at_mapped_location(make_repo):
    fixed = VULN.replace("% name", "% clean(name)")
    L, diffs = setup(make_repo, {"app.py": VULN}, {"app.py": fixed})
    o = run(L, diffs, [A("rule-a", "app.py", 5)], [A("rule-b", "app.py", 5)])
    assert o.det_fix is True and o.res is False
    assert o.new_in_fix == 1  # rule B is counted separately as a new alert


def test_g8_two_matched_alerts_one_persists(make_repo):
    fixed = VULN.replace("% name", "% clean(name)")
    L, diffs = setup(make_repo, {"app.py": VULN}, {"app.py": fixed})
    pre = [A("rule-a", "app.py", 5), A("rule-b", "app.py", 5)]
    post = [A("rule-b", "app.py", 5)]
    o = run(L, diffs, pre, post)
    assert (o.det_fix, o.res, len(o.persistent)) == (True, False, 1)


def test_tool_matters_for_persistence(make_repo):
    fixed = VULN.replace("% name", "% clean(name)")
    L, diffs = setup(make_repo, {"app.py": VULN}, {"app.py": fixed})
    o = run(L, diffs, [A("r", "app.py", 5, tool="x")], [A("r", "app.py", 5, tool="y")])
    assert o.det_fix is True


def test_levels_line_func_file(make_repo):
    fixed = VULN.replace("'%s'\" % name", "?\", (name,)")
    L, diffs = setup(make_repo, {"app.py": VULN}, {"app.py": fixed})
    in_func_other_line = A("sqli", "app.py", 6)  # same function, not a changed line
    other_func = A("sqli", "app.py", 1)
    assert run(L, diffs, [in_func_other_line], [], "line").det_loc is False
    assert run(L, diffs, [in_func_other_line], [], "func").det_loc is True
    assert run(L, diffs, [other_func], [], "func").det_loc is False
    assert run(L, diffs, [other_func], [], "file").det_loc is True


def test_test_files_are_not_fix_locations(make_repo):
    L, _ = setup(make_repo, {"app.py": VULN, "tests/test_app.py": "x = 1\n"},
                 {"app.py": VULN.replace("% name", "% esc(name)"), "tests/test_app.py": "x = 2\n"})
    assert set(L.lines) == {"app.py"}
