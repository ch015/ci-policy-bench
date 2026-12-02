"""Adapters for installed external tools (Semgrep CE / Opengrep, CodeQL CLI,
Bandit, gosec).

These tools are NOT bundled. CodeQL must be downloaded by the user after
accepting the GitHub CodeQL Terms (DESIGN §4.5-3, §10.3; `cpb fetch codeql`).
Each adapter runs on the host or, with a `container:` block, in a
network-off container (tools/container.py). The default test suite checks
command construction and drives the adapters with fake scripts; the real
tools run only in the v0.2 experiments (README).
"""

from __future__ import annotations

import hashlib
import os
import shutil
import threading
from pathlib import Path

import yaml

from ..util import CpbError, git
from .base import ExternalTool, RunResult
from .container import Mount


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
        # `engine: opengrep` runs the Opengrep fork with the same rules and
        # flags, minus `--metrics` (Opengrep 2.1.0 has no such option and
        # rejects it; it has no metrics upload, checked 2026-12-02).
        self.engine = str(cfg.get("engine", "semgrep"))
        if self.engine not in ("semgrep", "opengrep"):
            raise CpbError(f"tool {cfg.get('id')}: engine must be semgrep or opengrep, got {self.engine!r}")
        if self.engine == "opengrep":
            self.binary = "opengrep"
        super().__init__(cfg, base)
        root = cfg.get("rules_root") or cfg.get("rules")
        if not root:
            raise CpbError(f"tool {self.id}: semgrep adapter needs 'rules_root' (a rules checkout)")
        self.root = base / root
        self.dirs = list(cfg.get("rules_dirs") or ["."])
        # Without these, `semgrep --version` waits ~2 minutes in a network-off
        # container for a version check (seen 2026-11-30); on the host it
        # would contact Semgrep's servers.
        self.env.update({"SEMGREP_ENABLE_VERSION_CHECK": "0", "SEMGREP_SEND_METRICS": "off"})

    def config_dirs(self) -> list[Path]:
        return [self.root / d if d != "." else self.root for d in self.dirs]

    def _guest_config_dirs(self) -> list[str]:
        if self.container is None:
            return [str(d) for d in self.config_dirs()]
        return ["/rules" if d == "." else f"/rules/{d}" for d in self.dirs]

    def extra_mounts(self) -> list[Mount]:
        return [Mount(self.root, "/rules", True)] if self.container is not None else []

    def command(self, snapshot: Path, out_sarif: Path) -> list[list[str]]:
        # --metrics off and --disable-version-check keep Semgrep from contacting
        # its servers (version_check defaults to true, review m-09).
        # --no-rewrite-rule-ids keeps rule ids equal to the ids in the rule
        # files (rewrite_rule_ids defaults to true, review M-06).
        cmd = [self.exe(), "scan"]
        for d in self._guest_config_dirs():
            cmd += ["--config", d]
        cmd += ["--sarif", "--output", str(out_sarif), *self.scan_flags(), str(snapshot)]
        return [cmd]

    def scan_flags(self) -> list[str]:
        # --timeout 0 / --timeout-threshold 0: no per-rule time limit. With the
        # defaults (5 s, 3 rules) findings in large files depended on machine
        # load: two E1 runs on 2026-11-30 differed by 473 Semgrep alerts.
        # The whole run is still bounded by timeout_s.
        t = str(self.cfg.get("rule_timeout_s", 0))
        metrics = ["--metrics", "off"] if self.engine == "semgrep" else []
        return [*metrics, "--disable-version-check", "--no-rewrite-rule-ids",
                "--timeout", t, "--timeout-threshold", "0" if t == "0" else "3"]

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
                  "rules_dirs": self.dirs, "rules": fp, "rules_sha": pinned, "engine": self.engine,
                  "scan_flags": self.scan_flags()})  # flags change results, so they key the run cache
        return v

    def run(self, snapshot: Path, out_sarif: Path, ctx: dict) -> RunResult:
        # semgrep exits 0 with or without findings unless --error is given
        return self._exec(snapshot, out_sarif, ok_codes=(0,))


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

    def extra_mounts(self) -> list[Mount]:
        if self.container is None:
            return []
        bundle = self.path("bundle")
        if bundle is None:
            raise CpbError(f"tool {self.id}: containerized codeql needs 'bundle' (directory of the "
                           "extracted CodeQL bundle, see `cpb fetch codeql`)")
        return [Mount(bundle, "/opt/codeql", True)]

    def exe(self) -> str:
        if self.container is not None:
            self.extra_mounts()  # validates 'bundle'
            return "/opt/codeql/codeql"
        return super().exe()

    def command(self, snapshot: Path, out_sarif: Path, db: Path | None = None,
                create: bool = True) -> list[list[str]]:
        b = self.exe()
        db = db or out_sarif.parent / (out_sarif.stem + ".codeql-db")
        threads = str(self.cfg.get("threads", 0))
        tune = [f"--threads={threads}"] + ([f"--ram={self.cfg['ram_mb']}"] if self.cfg.get("ram_mb") else [])
        cmds = []
        if create:
            cmds.append([b, "database", "create", str(db), f"--language={self.cfg['language']}",
                         f"--source-root={snapshot}", f"--build-mode={self.cfg.get('build_mode', 'none')}",
                         "--overwrite", *tune])
        # --no-download: query packs must come from the bundle (offline, review m-11)
        cmds.append([b, "database", "analyze", str(db), self.cfg["suite"], "--format=sarif-latest",
                     f"--output={out_sarif}", "--no-download", *tune])
        return cmds

    _dist_cache: dict[str, str] = {}

    def dist_root(self) -> Path | None:
        if self.container is not None:
            return self.path("bundle")
        b = self.bin()
        return Path(b).resolve().parent if b else None

    def dist_fingerprint(self) -> str:
        """Hash of the CodeQL distribution's file list (paths and sizes).

        Cheaper than hashing ~GBs of content and enough to tell bundles apart;
        the bundle archive's sha256 is checked by `cpb fetch codeql`.
        """
        root = self.dist_root()
        if root is None or not root.exists():
            return "missing"
        k = str(root)
        if k not in self._dist_cache:
            h = hashlib.sha256()
            for dirpath, dirnames, filenames in sorted(os.walk(root)):
                dirnames.sort()
                for fn in sorted(filenames):
                    fp = Path(dirpath) / fn
                    try:
                        size = fp.stat().st_size
                    except OSError:
                        continue
                    h.update(f"{fp.relative_to(root).as_posix()}:{size}\n".encode())
            self._dist_cache[k] = h.hexdigest()
        return self._dist_cache[k]

    def version(self) -> dict:
        v = super().version()
        v["suite"] = self.cfg["suite"]
        v["dist_fingerprint"] = self.dist_fingerprint()
        return v

    _locks: dict[str, threading.Lock] = {}
    _locks_guard = threading.Lock()

    def run(self, snapshot: Path, out_sarif: Path, ctx: dict) -> RunResult:
        """With `db_cache`, tools of the same language share one database per
        commit (`ctx["sha"]`): the database depends on the source tree and the
        extractor only, not on the query suite. Created once, then analyzed
        by each suite."""
        cache = self.path("db_cache")
        sha = ctx.get("sha")
        if cache is None or not sha:
            return self._exec(snapshot, out_sarif)
        # Database depends on where it was built, the CLI and its bundled
        # extractors (review MJ-03: the bundle is mounted separately from the
        # image, so the image digest alone did not cover it).
        where = "c" + hashlib.sha256(self.container.image.encode()).hexdigest()[:8] if self.container else "host"
        dist = hashlib.sha256(f"{self.reported_version()}|{self.dist_fingerprint()}".encode()).hexdigest()[:12]
        key = f"{where}-{dist}-{self.cfg['language']}-{self.cfg.get('build_mode', 'none')}-{sha}"
        host_db = cache / key
        with self._locks_guard:
            lock = self._locks.setdefault(str(host_db), threading.Lock())
        with lock:
            cache.mkdir(parents=True, exist_ok=True)
            done = host_db / ".cpb-complete"
            create = not done.exists()

            def cmds(snap, out, paths):
                return self.command(snap, out, db=paths[cache] / key, create=create)

            rr = self._exec(snapshot, out_sarif, cmds_fn=cmds, extra=[(cache, "/dbcache")])
            if create and rr.status == "ok":
                done.write_text("ok\n", encoding="utf-8")
            return rr


def drop_codeql_dbs(adapters: list, sha: str) -> int:
    """Remove the shared CodeQL databases of one commit after every suite ran.

    A database of a mid-size repository is 100-300 MB; E1 at full scale
    builds two per CVE and language, so v0.3 deletes them unless the
    experiment sets `keep_codeql_db: true`. Returns the number removed.
    """
    n = 0
    for ad in adapters:
        cache = ad.path("db_cache") if isinstance(ad, CodeQLAdapter) else None
        if cache is None or not cache.exists():
            continue
        for d in cache.glob(f"*-{sha}"):
            if d.is_dir():
                shutil.rmtree(d, ignore_errors=True)
                n += 1
    return n


class BanditAdapter(ExternalTool):
    """Bandit, run with its JSON formatter and converted to SARIF here.

    Bandit 1.9.4's SARIF formatter crashed on rohe/pysaml2 at 78261b9a
    (IndexError while cutting a code snippet), wrote an empty file and
    exited 1, which is also its "issues found" code (seen 2026-12-02). The
    JSON formatter wrote all 2,485 results for the same tree. Conversion
    keeps what the SARIF formatter carried: rule = test id, CWE, severity
    and confidence, file and line range.
    """

    binary = "bandit"
    fmt = "bandit"

    def command(self, snapshot: Path, out_sarif: Path) -> list[list[str]]:
        return [[self.exe(), "-r", str(snapshot), "-f", "json", "-o", str(out_sarif.with_suffix(".bandit.json"))]]

    def run(self, snapshot: Path, out_sarif: Path, ctx: dict) -> RunResult:
        raw = out_sarif.with_suffix(".bandit.json")
        if raw.exists():
            raw.unlink()

        def cmds(snap, out, _paths):
            return self.command(snap, out)

        rr = self._exec(snapshot, out_sarif, ok_codes=(0, 1), cmds_fn=cmds, sarif_check=False)
        host_raw = raw if self.container is None else out_sarif.parent / raw.name
        if rr.status == "fail" and rr.message == "no SARIF written" and host_raw.exists():
            try:
                bandit_json_to_sarif(host_raw, out_sarif)
            except (OSError, ValueError, KeyError) as exc:
                return RunResult("fail", rr.wall_ms, None, f"unreadable bandit JSON: {exc}")
            return RunResult("ok", rr.wall_ms, str(out_sarif))
        return rr


def bandit_json_to_sarif(raw: Path, out: Path) -> None:
    import json
    data = json.loads(Path(raw).read_text(encoding="utf-8"))
    rules: dict[str, dict] = {}
    results = []
    for r in data.get("results", []):
        tid = r["test_id"]
        cwe = (r.get("issue_cwe") or {}).get("id")
        rules.setdefault(tid, {"id": tid, "name": r.get("test_name"), "properties": {
            "tags": ["security"] + ([f"external/cwe/cwe-{cwe}"] if cwe else [])}})
        lines = r.get("line_range") or [r["line_number"]]
        results.append({"ruleId": tid, "level": {"HIGH": "error", "MEDIUM": "warning"}.get(r.get("issue_severity"), "note"),
                        "message": {"text": r.get("issue_text", "")},
                        "properties": {"issue_severity": r.get("issue_severity"),
                                       "issue_confidence": r.get("issue_confidence")},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": r["filename"]},
                                                            "region": {"startLine": int(r["line_number"]),
                                                                       "endLine": int(max(lines))}}}]})
    doc = {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
           "runs": [{"tool": {"driver": {"name": "Bandit", "rules": sorted(rules.values(), key=lambda x: x["id"])}},
                     "results": results}]}
    Path(out).write_text(json.dumps(doc), encoding="utf-8")


class GosecAdapter(ExternalTool):
    """gosec on a Go module tree (`gosec -fmt sarif ./...` from the snapshot root).

    gosec type-checks packages through the Go toolchain: `go` must be on PATH
    (`cpb fetch tool --spec specs/tools/go-<v>.yaml`), or gosec finds nothing
    and still exits 0 (seen 2026-12-02). Module downloads are switched off
    (GOPROXY=off, GOFLAGS=-mod=mod, GOTOOLCHAIN=local): packages whose
    dependencies are not in the local module cache are analyzed with type
    errors, and gosec's own per-package errors are kept in the SARIF run.
    """

    binary = "gosec"
    fmt = "gosec"

    def __init__(self, cfg: dict, base: Path):
        super().__init__(cfg, base)
        self.env.update({"GOPROXY": "off", "GOFLAGS": "-mod=mod", "GOTOOLCHAIN": "local",
                         "GOTELEMETRY": "off"})

    def command(self, snapshot: Path, out_sarif: Path) -> list[list[str]]:
        return [[self.exe(), "-fmt", "sarif", "-out", str(out_sarif), "-no-fail", "-quiet", "./..."]]

    def version(self) -> dict:
        v = super().version()
        go = shutil.which("go") if self.container is None else None
        if self.container is None and go is None:
            raise CpbError(f"tool {self.id}: gosec needs the Go toolchain on PATH "
                           "(cpb fetch tool --spec specs/tools/go-1.27.4.yaml)")
        if go:
            import subprocess
            v["go"] = subprocess.run([go, "version"], capture_output=True, text=True).stdout.strip()
        return v

    def run(self, snapshot: Path, out_sarif: Path, ctx: dict) -> RunResult:
        return self._exec(snapshot, out_sarif, ok_codes=(0, 1), cwd=True)
