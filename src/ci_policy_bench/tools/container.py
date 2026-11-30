"""Run external tools in a container with networking disabled (DESIGN §10.3).

The image must be pinned by digest (`name@sha256:...`). Host directories are
bind-mounted: the snapshot and rule/query directories read-only, the output
directory read-write. The container runs as the calling user with
`--network none`, a read-only root filesystem and a tmpfs HOME, so a tool
cannot reach the network or keep state between runs.

No tool binary is put into an image by this project. CodeQL in particular is
mounted from a bundle the user downloaded after accepting the GitHub CodeQL
Terms (`cpb fetch codeql`), never baked into an image (DESIGN §4.5-3).
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from ..util import CpbError

_DIGEST = re.compile(r"^[^@\s]+@sha256:[0-9a-f]{64}$")


@dataclass
class Mount:
    host: Path
    guest: str
    read_only: bool = True


@dataclass
class Container:
    image: str
    docker: str = "docker"
    docker_host: str | None = None
    memory: str | None = None
    cpus: str | None = None
    env: dict = field(default_factory=dict)

    @classmethod
    def from_cfg(cls, cfg: dict, tool_id: str) -> "Container":
        image = str(cfg.get("image") or "")
        if not _DIGEST.match(image):
            raise CpbError(f"tool {tool_id}: container image must be pinned by digest "
                           f"(name@sha256:<64 hex>), got {image!r}")
        docker = os.environ.get("CPB_DOCKER") or cfg.get("docker") or "docker"
        docker = os.path.expanduser(docker)
        host = os.environ.get("CPB_DOCKER_HOST") or cfg.get("docker_host")
        return cls(image=image, docker=docker, docker_host=os.path.expanduser(host) if host else None,
                   memory=cfg.get("memory"), cpus=str(cfg["cpus"]) if cfg.get("cpus") else None,
                   env=dict(cfg.get("env") or {}))

    def available(self) -> bool:
        return shutil.which(self.docker) is not None or Path(self.docker).exists()

    def _proc_env(self) -> dict:
        env = dict(os.environ)
        if self.docker_host:
            env["DOCKER_HOST"] = self.docker_host
        return env

    def argv(self, cmd: list[str], mounts: list[Mount], workdir: str | None = None) -> list[str]:
        out = [self.docker, "run", "--rm", "--network", "none", "--read-only",
               "--tmpfs", "/tmp:rw,exec,size=2g", "-e", "HOME=/tmp"]
        if hasattr(os, "getuid"):
            out += ["--user", f"{os.getuid()}:{os.getgid()}"]
        if self.memory:
            out += ["--memory", self.memory]
        if self.cpus:
            out += ["--cpus", self.cpus]
        for k, v in sorted(self.env.items()):
            out += ["-e", f"{k}={v}"]
        for m in mounts:
            out += ["-v", f"{Path(m.host).resolve()}:{m.guest}:{'ro' if m.read_only else 'rw'}"]
        if workdir:
            out += ["-w", workdir]
        return out + [self.image] + cmd

    def run(self, cmd: list[str], mounts: list[Mount], timeout: int, workdir: str | None = None):
        return subprocess.run(self.argv(cmd, mounts, workdir), capture_output=True, text=True,
                              timeout=timeout, env=self._proc_env())

    def image_id(self) -> str | None:
        """Local image id of the pinned reference, or None if not pulled."""
        try:
            p = subprocess.run([self.docker, "image", "inspect", "--format", "{{.Id}}", self.image],
                               capture_output=True, text=True, timeout=60, env=self._proc_env())
        except (OSError, subprocess.TimeoutExpired):
            return None
        return p.stdout.strip() or None if p.returncode == 0 else None
