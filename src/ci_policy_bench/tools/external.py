"""Adapters for installed external tools (Semgrep CE, CodeQL CLI, Bandit).

These tools are NOT bundled. CodeQL must be downloaded by the user after
accepting the GitHub CodeQL Terms (DESIGN §4.5-3, §10.3). The test suite
checks command construction and drives the Semgrep adapter with a fake
script; it never executes the real binaries.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import yaml

from ..util import CpbError, git
from .base import ExternalTool, RunResult


def _dir_fingerprint(root: Path, rel_dirs: list[str]) -> dict:
    """Identify a rules directory: git HEAD + dirty flag, else a content hash."""
    if (root / ".git").exists():
        head = git(root, "rev-parse", "HEAD").strip()
        dirty = bool(git(root, "status", "--porcelain", "--", *rel_dirs).strip())
        return {"git_head": head, "dirty": dirty}
    h = hashlib.sha256()
    for d in rel_dirs:
        for f in sorted((root / d).rglob("*")):
            if f.is_file():
                h.update(f.relative_to(root).as_posix().encode() + b"\0" + f.read_bytes() + b"\0")
    return {"content_sha256": h.hexdigest()}


class SemgrepAdapter(ExternalTool):
    """Semgrep CE (or Opengrep with binary: opengrep) on local rule directories.

    Config: `rules_root` (a semgrep-rules checkout) and `rules_dirs` (language
    directories inside it, DESIGN §8.2 "language directory"; review M-11).
    `rules` is accepted as a shorthand for rules_root with rules_dirs ["."].
    `rules_sha` pins the checkout (review M-05).
    """

    binary = "semgrep"
    fmt = "semgrep"

    def __init__(self, cfg: dict, base: Path):
        super().__init__(cfg, base)
        root = cfg.get("rules_root") or cfg.get("rules")
        if not root:
            raise CpbError(f"tool {self.id}: semgrep adapter needs 'rules_root' (a rules checkout)")
        self.root = base / root
        self.dirs = list(cfg.get("rules_dirs") or ["."])

    def config_dirs(self) -> list[Path]:
        return [self.root / d if d != "." else self.root for d in self.dirs]

    def command(self, snapshot: Path, out_sarif: Path) -> list[list[str]]:
        # --metrics off and --disable-version-check keep Semgrep from contacting
        # its servers (version_check defaults to true, review m-09).
        # --no-rewrite-rule-ids keeps rule ids equal to the ids in the rule
        # files (rewrite_rule_ids defaults to true, review M-06).
        cmd = [self.bin() or self.binary, "scan"]
        for d in self.config_dirs():
            cmd += ["--config", str(d)]
        cmd += ["--sarif", "--output", str(out_sarif), "--metrics", "off", "--disable-version-check",
                "--no-rewrite-rule-ids", str(snapshot)]
        return [cmd]

    def _rule_files(self):
        for d in self.config_dirs():
            yield from sorted(list(d.rglob("*.yaml")) + list(d.rglob("*.yml")))

    def _rules(self) -> list[dict]:
        out = []
        for f in self._rule_files():
            try:
                data = yaml.safe_load(f.read_text(encoding="utf-8"))
            except (yaml.YAMLError, UnicodeDecodeError):
                continue
            if isinstance(data, dict):
                out += [r for r in data.get("rules") or [] if isinstance(r, dict) and r.get("id")]
        return out

    def severity_overrides(self) -> dict[str, str]:
        """rule id -> severity from rule YAML (SARIF merges CRITICAL and HIGH)."""
        return {str(r["id"]): str(r["severity"]).lower() for r in self._rules() if r.get("severity")}

    def rule_ids(self) -> set[str]:
        return {str(r["id"]) for r in self._rules()}

    def version(self) -> dict:
        v = super().version()
        if not self.root.exists():
            raise CpbError(f"tool {self.id}: rules_root not found: {self.root}")
        fp = _dir_fingerprint(self.root, self.dirs)
        pinned = self.cfg.get("rules_sha")
        if pinned:
            if fp.get("git_head") != pinned or fp.get("dirty"):
                raise CpbError(f"tool {self.id}: rules checkout {fp} does not match rules_sha {pinned}")
        v.update({"rules_root": str(self.cfg.get("rules_root") or self.cfg.get("rules")),
                  "rules_dirs": self.dirs, "rules": fp, "rules_sha": pinned})
        return v

    def run(self, snapshot: Path, out_sarif: Path, ctx: dict) -> RunResult:
        # semgrep exits 0 with or without findings unless --error is given
        return self._exec(self.command(snapshot, out_sarif), out_sarif, ok_codes=(0,))


class CodeQLAdapter(ExternalTool):
    """CodeQL CLI: create a database (build-mode none) and analyze one suite.

    The suite must name a pinned query pack version, e.g.
    `codeql/python-queries@1.9.2:codeql-suites/python-security-extended.qls`
    (query specifier `scope/name@range:path`; review M-05). The packs must be
    available offline, e.g. from the CodeQL bundle or `codeql pack download`
    (review m-11).
    """

    binary = "codeql"
    fmt = "codeql"

    def __init__(self, cfg: dict, base: Path):
        super().__init__(cfg, base)
        for key in ("language", "suite"):
            if not cfg.get(key):
                raise CpbError(f"tool {self.id}: codeql adapter needs '{key}'")
        pack = cfg["suite"].split(":", 1)[0]
        if "@" not in pack:
            raise CpbError(f"tool {self.id}: suite must pin the query pack version as pack@version:path "
                           f"(got {cfg['suite']!r})")

    def command(self, snapshot: Path, out_sarif: Path) -> list[list[str]]:
        b = self.bin() or self.binary
        db = out_sarif.parent / (out_sarif.stem + ".codeql-db")
        return [
            [b, "database", "create", str(db), f"--language={self.cfg['language']}",
             f"--source-root={snapshot}", f"--build-mode={self.cfg.get('build_mode', 'none')}",
             "--overwrite"],
            [b, "database", "analyze", str(db), self.cfg["suite"], "--format=sarif-latest",
             f"--output={out_sarif}"],
        ]

    def version(self) -> dict:
        v = super().version()
        v["suite"] = self.cfg["suite"]
        return v

    def run(self, snapshot: Path, out_sarif: Path, ctx: dict) -> RunResult:
        return self._exec(self.command(snapshot, out_sarif), out_sarif)


class BanditAdapter(ExternalTool):
    """Bandit (needs the SARIF formatter extra: bandit[sarif])."""

    binary = "bandit"
    fmt = "bandit"

    def command(self, snapshot: Path, out_sarif: Path) -> list[list[str]]:
        return [[self.bin() or self.binary, "-r", str(snapshot), "-f", "sarif", "-o", str(out_sarif)]]

    def run(self, snapshot: Path, out_sarif: Path, ctx: dict) -> RunResult:
        # bandit exits 1 when it reports issues
        return self._exec(self.command(snapshot, out_sarif), out_sarif, ok_codes=(0, 1))
