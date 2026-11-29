"""CWE parsing and type matching cwe(a, c): strict | family | any (DESIGN §6.4)."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

import yaml

_CWE_RE = re.compile(r"(?i)\bcwe[-_/ ]?0*(\d{1,5})\b")


def parse_cwes(values) -> tuple[int, ...]:
    """Extract CWE numbers from tags such as 'CWE-89: ...' or 'external/cwe/cwe-089'."""
    if values is None:
        return ()
    if isinstance(values, (str, int)):
        values = [values]
    out: set[int] = set()
    for v in values:
        if isinstance(v, int):
            out.add(v)
            continue
        for m in _CWE_RE.finditer(str(v)):
            out.add(int(m.group(1)))
    return tuple(sorted(out))


class CweMatcher:
    """CWE compatibility.

    family = equal, or ancestor/descendant within `max_depth` ChildOf steps in
    the pinned hierarchy (Research Concepts view 1000), or listed as
    compatible in the project's compatibility table.
    """

    def __init__(self, parents: dict[int, set[int]] | None = None,
                 compat: list[set[int]] | None = None, max_depth: int = 2):
        self.parents = parents or {}
        self.compat = compat or []
        self.max_depth = max_depth

    @classmethod
    def from_files(cls, compat_path: Path | None, hierarchy_path: Path | None,
                   max_depth: int = 2) -> "CweMatcher":
        compat = []
        if compat_path:
            data = yaml.safe_load(Path(compat_path).read_text(encoding="utf-8")) or {}
            for group in data.get("groups", []):
                compat.append({int(x) for x in group["cwes"]})
        parents = load_hierarchy(hierarchy_path) if hierarchy_path else {}
        return cls(parents, compat, max_depth)

    def _ancestors(self, cwe: int) -> dict[int, int]:
        seen = {cwe: 0}
        frontier = [cwe]
        for depth in range(1, self.max_depth + 1):
            nxt = []
            for c in frontier:
                for p in self.parents.get(c, ()):
                    if p not in seen:
                        seen[p] = depth
                        nxt.append(p)
            frontier = nxt
        return seen

    def related(self, a: int, b: int) -> bool:
        if a == b:
            return True
        if b in self._ancestors(a) or a in self._ancestors(b):
            return True
        return any(a in g and b in g for g in self.compat)

    def match(self, alert_cwes, target_cwes, level: str) -> bool:
        if level == "any":
            return True
        if not alert_cwes or not target_cwes:
            return False
        if level == "strict":
            return bool(set(alert_cwes) & set(target_cwes))
        if level == "family":
            return any(self.related(a, t) for a in alert_cwes for t in target_cwes)
        raise ValueError(f"unknown cwe level: {level}")


def load_hierarchy(path: Path) -> dict[int, set[int]]:
    """Read ChildOf relations (view 1000) from a CWE XML file or its .zip."""
    path = Path(path)
    if path.suffix == ".zip":
        with zipfile.ZipFile(path) as zf:
            name = next(n for n in zf.namelist() if n.endswith(".xml"))
            with zf.open(name) as fh:
                return _parse_hierarchy(fh)
    with path.open("rb") as fh:
        return _parse_hierarchy(fh)


def _parse_hierarchy(fh) -> dict[int, set[int]]:
    parents: dict[int, set[int]] = {}
    current: int | None = None
    for event, elem in ET.iterparse(fh, events=("start", "end")):
        tag = elem.tag.rsplit("}", 1)[-1]
        if event == "start" and tag == "Weakness":
            current = int(elem.get("ID"))
        elif event == "start" and tag == "Related_Weakness" and current is not None:
            if elem.get("Nature") == "ChildOf" and elem.get("View_ID") == "1000":
                parents.setdefault(current, set()).add(int(elem.get("CWE_ID")))
        elif event == "end" and tag == "Weakness":
            current = None
            elem.clear()
    return parents
