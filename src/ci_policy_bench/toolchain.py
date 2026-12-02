"""Find and install the scanners `cpb advise` uses (v0.3).

Everything lives under CPB_HOME (default: $XDG_CACHE_HOME/ci-policy-bench or
~/.cache/ci-policy-bench):

    tools/opengrep-2.1.0/opengrep         cpb setup (default)
    tools/bandit-1.9.4/bin/bandit         cpb setup (default)
    tools/semgrep-1.187.0/bin/semgrep     cpb setup --with semgrep
    tools/gosec-2.30.0/gosec              cpb setup --with gosec (also installs Go)
    tools/go-1.27.4/go/bin/go
    rules/semgrep-rules                   cpb setup (default): the 2024-12-13 rule
                                          snapshot (LGPL-2.1 + Commons Clause)
    tools/temurin-jdk-21.0.13.1/...       cpb setup --with jdk (also with codeql): CodeQL's
                                          Java extraction needs a JDK on PATH
    codeql/codeql/codeql                  cpb setup --with codeql --accept-codeql-terms

A scanner already on PATH is used when CPB_HOME has none. Versions other than
the benchmarked ones work, but the benchmark columns of the advise report
then describe a different version, and the report says so.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .util import CpbError

# The versions the v0.3 benchmark ran (specs/tools/*.yaml, experiments/v0.3-tools.yaml).
PINNED = {"semgrep": "1.187.0", "opengrep": "2.1.0", "bandit": "1.9.4", "gosec": "2.30.0", "codeql": "2.27.6"}
RULES_SHA = "0f5a85ceab1b82b193d0eaa418784c932d237d68"
RULES_DIRS = ["python", "javascript", "typescript", "java", "go"]
DEFAULT_SETUP = ("opengrep", "bandit")
OPTIONAL_SETUP = ("semgrep", "gosec", "codeql", "jdk")
JDK_SPEC = "temurin-jdk-21.0.13.1.yaml"


def cpb_home() -> Path:
    env = os.environ.get("CPB_HOME")
    if env:
        return Path(env).expanduser()
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "ci-policy-bench"


def spec_dir() -> Path:
    """`specs/` from the installed wheel (ci_policy_bench/_specs) or the source tree."""
    pkg = Path(__file__).resolve().parent
    for cand in (pkg / "_specs", pkg.parent.parent / "specs"):
        if (cand / "tools").is_dir():
            return cand
    raise CpbError("cannot find the specs directory (broken installation?)")


@dataclass
class Found:
    name: str
    path: str | None
    version: str | None
    source: str  # "cpb-home", "PATH" or "missing"

    @property
    def pinned(self) -> str:
        return PINNED.get(self.name, "")

    @property
    def matches_benchmark(self) -> bool:
        return bool(self.version) and self.version == self.pinned


def _home_binary(name: str, home: Path) -> Path | None:
    v = PINNED.get(name)
    cands = {
        "opengrep": [home / "tools" / f"opengrep-{v}" / "opengrep"],
        "bandit": [home / "tools" / f"bandit-{v}" / "bin" / "bandit"],
        "semgrep": [home / "tools" / f"semgrep-{v}" / "bin" / "semgrep"],
        "gosec": [home / "tools" / f"gosec-{v}" / "gosec"],
        "codeql": [home / "codeql" / "codeql" / "codeql"],
    }.get(name, [])
    return next((c for c in cands if c.exists()), None)


def go_bin_dir(home: Path | None = None) -> Path | None:
    home = home or cpb_home()
    d = home / "tools" / "go-1.27.4" / "go" / "bin"
    if (d / "go").exists():
        return d
    go = shutil.which("go")
    return Path(go).parent if go else None


def java_home(home: Path | None = None) -> Path | None:
    """JAVA_HOME of the JDK `cpb setup --with jdk` installed, if any."""
    home = home or cpb_home()
    for java in sorted((home / "tools").glob("temurin-jdk-*/*/Contents/Home/bin/java")) + \
            sorted((home / "tools").glob("temurin-jdk-*/*/bin/java")):
        return java.parent.parent
    return None


def _version(name: str, path: str) -> str | None:
    import re
    arg = {"gosec": "-version"}.get(name, "--version")
    env = dict(os.environ, SEMGREP_ENABLE_VERSION_CHECK="0", SEMGREP_SEND_METRICS="off")
    try:
        p = subprocess.run([path, arg], capture_output=True, text=True, timeout=120, env=env)
    except (OSError, subprocess.TimeoutExpired):
        return None
    m = re.search(r"(\d+\.\d+\.\d+)", (p.stdout or "") + (p.stderr or ""))
    return m.group(1) if m else None


def find(name: str, home: Path | None = None) -> Found:
    home = home or cpb_home()
    hb = _home_binary(name, home)
    if hb is not None:
        path, src = str(hb), "cpb-home"
    else:
        path, src = shutil.which(name), "PATH"
    if path is None:
        return Found(name, None, None, "missing")
    return Found(name, path, _version(name, path), src)


def rules_root(home: Path | None = None) -> Path | None:
    r = (home or cpb_home()) / "rules" / "semgrep-rules"
    return r if (r / "python").is_dir() else None


def setup(with_tools: list[str], home: Path | None = None, accept_codeql_terms: bool = False,
          log=print) -> dict:
    """Install the pinned rules and scanners into CPB_HOME (network)."""
    import yaml

    from .fetch import fetch_codeql, fetch_pinned_git, fetch_tool, host_platform
    home = home or cpb_home()
    specs = spec_dir()
    wanted = list(DEFAULT_SETUP) + [t for t in with_tools if t not in DEFAULT_SETUP]
    bad = sorted(set(wanted) - set(DEFAULT_SETUP) - set(OPTIONAL_SETUP))
    if bad:
        raise CpbError(f"unknown tools {bad}; choose from {list(DEFAULT_SETUP + OPTIONAL_SETUP)}")
    if "codeql" in wanted and not accept_codeql_terms:
        raise CpbError("CodeQL is licensed under the GitHub CodeQL Terms and Conditions "
                       "(https://github.com/github/codeql-cli-binaries/blob/main/LICENSE.md). "
                       "Read them; if you accept, rerun with --accept-codeql-terms.")
    out = {}
    log(f"rules: semgrep-rules @ {RULES_SHA[:8]} (2024-12-13 snapshot, LGPL-2.1 + Commons Clause)")
    src = yaml.safe_load((specs / "sources" / "semgrep-rules-2024-12.yaml").read_text(encoding="utf-8"))
    out["rules"] = str(fetch_pinned_git(src["url"], home / "rules" / "semgrep-rules", src["commit"],
                                        sparse=RULES_DIRS))
    tools = home / "tools"
    if "codeql" in wanted and "jdk" not in wanted:
        wanted.append("jdk")  # CodeQL Java extraction needs a JDK (DESIGN §9.6)
    for name in wanted:
        log(f"{name}: installing")
        if name == "jdk":
            out[name] = str(fetch_tool(specs / "tools" / JDK_SPEC, tools))
            continue
        if name == "codeql":
            plat = {"osx-arm64": "osx64", "osx-x86_64": "osx64", "linux-x86_64": "linux64",
                    "linux-arm64": "linux-arm64"}[host_platform()]
            out[name] = str(fetch_codeql(specs / "tools" / "codeql-bundle-2.27.6.yaml", home / "codeql",
                                         True, plat) / "codeql")
            continue
        if name == "gosec":
            out["go"] = str(fetch_tool(specs / "tools" / "go-1.27.4.yaml", tools))
        spec = specs / "tools" / f"{name}-{PINNED[name]}.yaml"
        out[name] = str(fetch_tool(spec, tools))
    return out
