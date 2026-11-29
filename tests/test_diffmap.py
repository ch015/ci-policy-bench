from ci_policy_bench.diffmap import FileDiff, LineMap, diff_commits, parse_unified_diff

from .conftest import commits


def fd(hunks, old="a.py", new="a.py"):
    return FileDiff(old, new, hunks)


def test_lines_outside_hunks_shift_by_offset():
    d = fd([(3, 0, 4, 2)])  # two lines inserted after V- line 3
    assert d.map_line(1) == {1}
    assert d.map_line(3) == {3}
    assert d.map_line(4) == {6}


def test_changed_line_maps_to_whole_new_side_of_hunk():
    d = fd([(5, 2, 5, 3)])
    assert d.map_line(5) == {5, 6, 7}
    assert d.map_line(6) == {5, 6, 7}
    assert d.map_line(7) == {8}


def test_pure_deletion_maps_to_neighbours():
    d = fd([(5, 2, 4, 0)])  # V- lines 5-6 deleted; V+ line 4 is before the gap
    assert d.map_line(5) == {4, 5}
    assert d.map_line(7) == {5}
    assert fd([(1, 2, 0, 0)]).map_line(1) == {1}


def test_insertion_at_top_and_anchors():
    d = fd([(0, 0, 1, 1)])
    assert d.map_line(1) == {2}
    assert d.insertion_anchors() == {1}
    assert fd([(7, 0, 8, 2)]).insertion_anchors() == {7, 8}


def test_deleted_file_has_no_correspondence():
    assert FileDiff("a.py", None, [(1, 3, 0, 0)]).map_line(2) == set()


def test_parse_rename_and_hunks():
    text = """diff --git a/old.py b/new.py
similarity index 80%
rename from old.py
rename to new.py
index 1..2 100644
--- a/old.py
+++ b/new.py
@@ -1,0 +2 @@
+import x
@@ -6 +7 @@
-a
+b
diff --git a/gone.py b/gone.py
deleted file mode 100644
--- a/gone.py
+++ /dev/null
@@ -1,2 +0,0 @@
-x
-y
"""
    files = parse_unified_diff(text)
    assert [(f.old_path, f.new_path) for f in files] == [("old.py", "new.py"), ("gone.py", None)]
    assert files[0].hunks == [(1, 0, 2, 1), (6, 1, 7, 1)]
    lm = LineMap(files)
    assert lm.new_path("old.py") == "new.py"
    assert lm.map_line("old.py", 6) == {7}
    assert lm.map_line("untouched.py", 9) == {9}


def test_against_real_git_rename(make_repo):
    body = "".join(f"line{i}\n" for i in range(1, 21))
    new_body = body.replace("line10\n", "line10 changed\n")
    repo, shas = make_repo("r", commits({"src/a.py": body}, {"src/b.py": new_body}, renames={"src/a.py": "src/b.py"}))
    diffs = diff_commits(repo, shas["c0"], shas["c1"])
    assert len(diffs) == 1 and diffs[0].old_path == "src/a.py" and diffs[0].new_path == "src/b.py"
    assert diffs[0].map_line(10) == {10}
    assert diffs[0].changed_old_lines() == {10}
