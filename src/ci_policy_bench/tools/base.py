"""Adapter base class and run result."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

from ..util import CpbError
from .container import Container, Mount

_VERSION = re.compile(r"(?<![\d.])(\d+(?:\.\d+)+)(?![\d])")


def version_matches(pinned: str, reported: str | None) -> bool:
    """Exact comparison of a pinned version with a tool's --version output.

    The first dotted number in the output must equal the pin (review M-04:
    a substring test accepted 2.27.60 for 2.27.6 and 1.187.01 for 1.187.0).
    """
    if not reported:
        return False
    m = _VERSION.search(reported.replace("v", " "))
    return bool(m) and m.group(1) == pinned.lstrip("v")


@dataclass
class RunResult:
    status: str  # ok | fail | timeout
    wall_ms: int
    sarif_path: str | None
    message: str = ""
    cached: bool = False  # wall_ms is from the earlier run that produced the cached SARIF

    def to_dict(self) -> dict:
        # wall_ms is a measurement and varies between runs; it is kept in the
        # run log but excluded from deterministic score outputs.
        return {"status": self.status, "wall_ms": self.wall_ms, "message": self.message}


class ToolAdapter:
    """Run one tool on one snapshot directory and write SARIF."""

    fmt = "generic"

    def __init__(self, cfg: dict, base: Path):
        self.cfg = cfg
        self.id = cfg["id"]
        self.base = base
        self.timeout_s = int(cfg.get("timeout_s", 1800))
        self.fmt = cfg.get("format", self.fmt)

    def path(self, key: str) -> Path | None:
        v = self.cfg.get(key)
        return None if v is None else (self.base / v)

    def version(self) -> dict:
        """Versions and content fingerprints that identify this tool's behaviour.

        Goes into the run id and the manifest (review M-05). Must be cheap and
        deterministic; raises CpbError when a pin does not match.
        """
        return {"adapter": self.cfg["adapter"]}

    def severity_overrides(self) -> dict[str, str]:
        return {}

    def rule_ids(self) -> set[str] | None:
        return None

    def languages(self) -> set[str] | None:
        langs = self.cfg.get("languages")
        return set(langs) if langs else None

    def supports(self, target) -> bool:
        """True if the tool handles any language the fix touches (review m-08)."""
        langs = self.languages()
        if langs is None:
            return True
        touched = set(getattr(target, "languages", None) or [target.language])
        return bool(langs & touched)

    def run(self, snapshot: Path, out_sarif: Path, ctx: dict) -> RunResult:
        raise NotImplementedError

    def sarif_root(self, snapshot: Path) -> Path:
        """Directory the SARIF artifact paths are relative to."""
        return snapshot


def valid_sarif(path: Path) -> bool:
    import json
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return isinstance(doc, dict) and isinstance(doc.get("runs"), list)


def clear_output(out_sarif: Path) -> None:
    """Remove outputs of an earlier run before running again (review M-03)."""
    if out_sarif.exists():
        out_sarif.unlink()
    db = out_sarif.parent / (out_sarif.stem + ".codeql-db")
    if db.exists():
        shutil.rmtree(db)
    out_sarif.parent.mkdir(parents=True, exist_ok=True)


class ExternalTool(ToolAdapter):
    """Adapter that shells out to a binary, on the host or in a container.

    With a `container:` block (DESIGN §10.3) every command runs through
    `docker run --network none` with the snapshot mounted read-only at /src
    and the output directory at /out; adapters add their own read-only
    mounts (rules, CodeQL bundle). Without it the binary runs on the host.
    """

    binary = ""

    def __init__(self, cfg: dict, base: Path):
        super().__init__(cfg, base)
        # CPB_NO_CONTAINER=1 runs the same pinned tools on the host (fallback when
        # the container runtime is unavailable). The fingerprint then has no
        # container fields, so run ids and cache keys differ from container runs.
        use = cfg.get("container") and os.environ.get("CPB_NO_CONTAINER") != "1"
        self.container = Container.from_cfg(cfg["container"], self.id) if use else None
        self.env: dict[str, str] = {}  # extra environment for the tool, host or container

    # -- binary location -------------------------------------------------
    def bin(self) -> str | None:
        if self.container is not None:
            return self.container.docker if self.container.available() else None
        return shutil.which(self.cfg.get("binary", self.binary))

    def exe(self) -> str:
        """The program name used inside commands (container path or host binary)."""
        if self.container is not None:
            return self.cfg["container"].get("binary") or self.cfg.get("binary") or self.binary
        return self.bin() or self.cfg.get("binary", self.binary)

    def extra_mounts(self) -> list[Mount]:
        return []

    def sarif_root(self, snapshot: Path) -> Path:
        # In a container the tool saw the snapshot at /src and may write
        # absolute guest paths (Semgrep: "/src/app.py").
        return Path("/src") if self.container is not None else snapshot

    def guest(self, host: Path) -> str:
        """Path of a host file as the command should see it."""
        return str(host)

    # -- version -----------------------------------------------------------
    def _run_raw(self, cmd: list[str], timeout: int, mounts: list[Mount] | None = None,
                 cwd: str | None = None):
        if self.container is not None:
            for k, v in self.env.items():
                self.container.env.setdefault(k, v)
            return self.container.run(cmd, (mounts or []) + self.extra_mounts(), timeout, workdir=cwd)
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env={**os.environ, **self.env},
                              cwd=cwd)

    def reported_version(self) -> str | None:
        if "_reported" not in self.__dict__:
            self._reported = self._query_version()
        return self._reported

    def _query_version(self) -> str | None:
        if self.bin() is None:
            return None
        try:
            proc = self._run_raw([self.exe(), "--version"], 120)
        except (OSError, subprocess.TimeoutExpired):
            return None
        text = (proc.stdout or proc.stderr or "").strip()
        return text.split("\n")[0] if text else None

    def version(self) -> dict:
        v = {"adapter": self.cfg["adapter"], "binary": self.cfg.get("binary", self.binary),
             "version": self.reported_version()}
        if self.container is not None:
            v["container_image"] = self.container.image
            v["container_image_id"] = self.container.image_id()
        pinned = self.cfg.get("version")
        if pinned:
            if self.bin() is None:
                what = self.container.docker if self.container is not None else v["binary"]
                raise CpbError(f"tool {self.id}: {what} not installed (pinned version {pinned})")
            if not version_matches(str(pinned), v["version"]):
                raise CpbError(f"tool {self.id}: installed version {v['version']!r} "
                               f"does not match pinned version {pinned!r}")
        v["pinned"] = pinned
        return v

    # -- execution -----------------------------------------------------------
    def command(self, snapshot: Path, out_sarif: Path) -> list[list[str]]:
        raise NotImplementedError

    def _exec(self, snapshot: Path, out_sarif: Path, ok_codes=(0,), cmds_fn=None,
              extra: list[tuple[Path, str]] | None = None, cwd: bool = False,
              sarif_check: bool = True) -> RunResult:
        """Run the commands. `cmds_fn(snapshot, out_sarif, paths)` may replace
        `command`; `extra` lists additional read-write (host dir, guest dir)
        mounts, and `paths` maps each host dir to the path the command uses.
        With `cwd`, commands run in the snapshot directory."""
        clear_output(out_sarif)
        if self.bin() is None:
            what = self.container.docker if self.container is not None else self.cfg.get("binary", self.binary)
            return RunResult("fail", 0, None, f"{what} not installed")
        fn = cmds_fn or (lambda snap, out, _paths: self.command(snap, out))
        extra = extra or []
        if self.container is not None:
            cmds = fn(Path("/src"), Path("/out") / out_sarif.name, {h: Path(g) for h, g in extra})
            mounts = [Mount(snapshot, "/src", True), Mount(out_sarif.parent, "/out", False)]
            mounts += [Mount(h, g, False) for h, g in extra]
            workdir = "/src" if cwd else None
        else:
            out_sarif = out_sarif.resolve()  # commands may run in another directory
            cmds, mounts = fn(snapshot, out_sarif, {h: h for h, _ in extra}), []
            workdir = str(snapshot) if cwd else None
        t0 = time.monotonic()
        for cmd in cmds:
            try:
                proc = self._run_raw(cmd, self.timeout_s, mounts, workdir)
            except subprocess.TimeoutExpired:
                return RunResult("timeout", int((time.monotonic() - t0) * 1000), None, "timeout")
            if proc.returncode not in ok_codes:
                tail = (proc.stderr or proc.stdout or "")[-500:]
                return RunResult("fail", int((time.monotonic() - t0) * 1000), None, tail)
        ms = int((time.monotonic() - t0) * 1000)
        if not out_sarif.exists() or (sarif_check and out_sarif.stat().st_size == 0):
            return RunResult("fail", ms, None, "no SARIF written")
        if sarif_check and not valid_sarif(out_sarif):
            # an exit code that also means "findings" (Bandit) can hide a crashed formatter
            return RunResult("fail", ms, None, "invalid SARIF written")
        return RunResult("ok", ms, str(out_sarif))
