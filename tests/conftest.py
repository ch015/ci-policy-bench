from __future__ import annotations

from pathlib import Path

import pytest

from ci_policy_bench.fixtures import build_repo

REPO_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def make_repo(tmp_path):
    """Build a synthetic git repo from a list of commit dicts; returns (path, shas)."""

    def _make(name: str, commits: list[dict]):
        dest = tmp_path / name
        shas = build_repo(dest, commits)
        return dest, shas

    return _make


def commits(*states: dict, renames: dict | None = None) -> list[dict]:
    """Helper: sequential commits from file-state dicts (second may rename)."""
    out = []
    for i, files in enumerate(states):
        c = {"id": f"c{i}", "date": f"2023-01-0{i + 1}T00:00:00Z", "files": files}
        if i == 1 and renames:
            c["renames"] = renames
        out.append(c)
    return out
