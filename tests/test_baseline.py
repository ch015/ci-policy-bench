from ci_policy_bench.cwe import CweMatcher
from ci_policy_bench.functions import Func, functions_for
from ci_policy_bench.matching import FixLocation
from ci_policy_bench.model import Alert
from ci_policy_bench.scoring.baseline import perm_det_prob
from ci_policy_bench.snapshot import FileInfo


def test_chance_level_extremes_and_determinism():
    a = [Alert("t", "r", "a.py", 3, 3, (89,), "high")]
    pre = {"a.py": FileInfo(4, None), "b.py": FileInfo(1000, None)}
    everywhere = FixLocation(lines={"a.py": {1, 2, 3, 4}}, funcs={"a.py": []}, orphan={"a.py": {1, 2, 3, 4}})
    nowhere = FixLocation(lines={"a.py": set()}, funcs={"a.py": []}, orphan={"a.py": set()})
    cwe = CweMatcher()
    assert perm_det_prob(a, everywhere, pre, [89], cwe, "line", "strict", 50, 1, "k") == 1.0
    assert perm_det_prob(a, nowhere, pre, [89], cwe, "line", "strict", 50, 1, "k") == 0.0
    assert perm_det_prob(a, everywhere, pre, [22], cwe, "line", "strict", 50, 1, "k") == 0.0
    p1 = perm_det_prob(a, everywhere, pre, [89], cwe, "file", "strict", 200, 1, "k", across_files=True)
    p2 = perm_det_prob(a, everywhere, pre, [89], cwe, "file", "strict", 200, 1, "k", across_files=True)
    assert p1 == p2 and p1 < 0.1  # b.py is 250x larger, so most moves leave a.py


def test_python_functions_nested_and_decorated():
    src = "class C:\n    @staticmethod\n    def m():\n        def inner():\n            pass\n\n\ndef f():\n    pass\n"
    assert functions_for("x.py", src) == [Func("C.m", 2, 5), Func("C.m.inner", 4, 5), Func("f", 8, 9)]
    assert functions_for("x.js", "function f() {}") is None
    assert functions_for("x.py", "def (:") is None
