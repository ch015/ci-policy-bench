"""Network steps, kept apart from tests and scoring: dataset download with
checksum verification, and cloning target repositories."""

from __future__ import annotations

import hashlib
import shutil
import urllib.request
from pathlib import Path

import yaml

from .util import CpbError, git


def load_spec(path: Path) -> dict:
    spec = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    for k in ("name", "files"):
        if k not in spec:
            raise CpbError(f"{path}: dataset spec needs '{k}'")
    return spec


def verify(path: Path, checksum: str) -> None:
    algo, _, expected = checksum.partition(":")
    if algo not in ("sha256", "md5") or not expected:
        raise CpbError(f"unsupported checksum {checksum!r} (use sha256:<hex> or md5:<hex>)")
    h = hashlib.new(algo)
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    if h.hexdigest() != expected.lower():
        raise CpbError(f"checksum mismatch for {path.name}: expected {algo}:{expected}, got {algo}:{h.hexdigest()}")


def fetch_dataset(spec_path: Path, dest_dir: Path) -> list[Path]:
    """Download every file in a dataset spec and verify its checksum.

    Downloads go to a temporary name first and are only moved into place
    after the checksum matches.
    """
    spec = load_spec(spec_path)
    dest_dir.mkdir(parents=True, exist_ok=True)
    out = []
    for f in spec["files"]:
        target = dest_dir / f["name"]
        if target.exists():
            verify(target, f["checksum"])
            out.append(target)
            continue
        tmp = target.with_suffix(target.suffix + ".part")
        try:
            with urllib.request.urlopen(f["url"]) as resp, tmp.open("wb") as fh:  # noqa: S310 (pinned URL)
                shutil.copyfileobj(resp, fh, 1 << 20)
        except OSError as exc:
            tmp.unlink(missing_ok=True)
            raise CpbError(f"download failed for {f['url']}: {exc}") from exc
        try:
            verify(tmp, f["checksum"])
        except CpbError:
            tmp.unlink(missing_ok=True)
            raise
        tmp.replace(target)
        out.append(target)
    return out


def clone_repo(url: str, dest: Path, blobless: bool = True) -> Path:
    """Clone without a working tree. Blobless by default (blobs fetched on demand).

    Real runs use `blobless=False`: snapshots read thousands of blobs with
    `git cat-file --batch`, and a partial clone would fetch them one by one.
    """
    if (dest / ".git").exists():
        git(dest, "fetch", "-q", "--tags", "origin")
        return dest
    dest.parent.mkdir(parents=True, exist_ok=True)
    args = ["clone", "-q", "--no-checkout"] + (["--filter=blob:none"] if blobless else [])
    git(None, *args, url, str(dest))
    return dest


def fetch_pinned_git(url: str, dest: Path, sha: str, sparse: list[str] | None = None) -> Path:
    """Clone `url` (if needed), fetch exactly `sha` and check it out detached.

    With `sparse`, a blobless sparse checkout of only those directories
    (used for the advisory database). Fails unless HEAD equals `sha`.
    """
    if len(sha) != 40:
        raise CpbError(f"pin a full 40-hex commit sha, got {sha!r}")
    if not (dest / ".git").exists():
        dest.parent.mkdir(parents=True, exist_ok=True)
        args = ["clone", "-q", "--no-checkout"]
        if sparse:
            args += ["--filter=blob:none", "--sparse", "--depth", "1"]
        git(None, *args, url, str(dest))
    git(dest, "fetch", "-q", "--depth", "1", "origin", sha) if sparse else git(dest, "fetch", "-q", "origin", sha)
    if sparse:
        git(dest, "sparse-checkout", "set", *sparse)
    git(dest, "checkout", "-q", "--detach", sha)
    head = git(dest, "rev-parse", "HEAD").strip()
    if head != sha:
        raise CpbError(f"{dest}: HEAD {head} != pinned {sha}")
    return dest


CODEQL_TERMS = "https://github.com/github/codeql-cli-binaries/blob/main/LICENSE.md"


def fetch_codeql(spec_path: Path, dest: Path, accept_terms: bool, platform_key: str) -> Path:
    """Download the pinned CodeQL bundle, verify sha256, extract to dest/codeql.

    Requires explicit acceptance of the GitHub CodeQL Terms and Conditions
    (DESIGN §4.5-3, §10.3): `--accept-codeql-terms`. The bundle is never
    redistributed by this project.
    """
    if not accept_terms:
        raise CpbError("CodeQL is licensed under the GitHub CodeQL Terms and Conditions "
                       f"({CODEQL_TERMS}). Read them; if you accept, rerun with --accept-codeql-terms.")
    spec = yaml.safe_load(Path(spec_path).read_text(encoding="utf-8"))
    files = {f["platform"]: f for f in spec["files"]}
    if platform_key not in files:
        raise CpbError(f"no bundle for platform {platform_key!r} in {spec_path}; have {sorted(files)}")
    f = files[platform_key]
    dest.mkdir(parents=True, exist_ok=True)
    archive = dest / f["name"]
    if not archive.exists():
        tmp = archive.with_suffix(archive.suffix + ".part")
        try:
            with urllib.request.urlopen(f["url"]) as resp, tmp.open("wb") as fh:  # noqa: S310 (pinned URL)
                shutil.copyfileobj(resp, fh, 1 << 20)
            verify(tmp, f["checksum"])
        except (OSError, CpbError):
            tmp.unlink(missing_ok=True)
            raise
        tmp.replace(archive)
    else:
        verify(archive, f["checksum"])
    out = dest / "codeql"
    if not (out / "codeql").exists():
        import tarfile
        with tarfile.open(archive, "r:gz") as tf:
            tf.extractall(dest, filter="data")
    return out


def host_platform() -> str:
    """`osx-arm64`, `osx-x86_64`, `linux-arm64` or `linux-x86_64` for this machine."""
    import platform
    system = {"Darwin": "osx", "Linux": "linux"}.get(platform.system())
    machine = {"arm64": "arm64", "aarch64": "arm64", "x86_64": "x86_64", "AMD64": "x86_64"}.get(platform.machine())
    if not system or not machine:
        raise CpbError(f"no prebuilt tool for {platform.system()} {platform.machine()}; pass --platform")
    return f"{system}-{machine}"


def _download(url: str, target: Path, checksum: str) -> Path:
    """Download to a temporary name, verify, then move into place."""
    if target.exists():
        verify(target, checksum)
        return target
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix(target.suffix + ".part")
    try:
        with urllib.request.urlopen(url) as resp, tmp.open("wb") as fh:  # noqa: S310 (pinned URL)
            shutil.copyfileobj(resp, fh, 1 << 20)
        verify(tmp, checksum)
    except OSError as exc:
        tmp.unlink(missing_ok=True)
        raise CpbError(f"download failed for {url}: {exc}") from exc
    except CpbError:
        tmp.unlink(missing_ok=True)
        raise
    tmp.replace(target)
    return target


def fetch_tool(spec_path: Path, dest: Path, platform_key: str | None = None) -> Path:
    """Install a pinned scanner from `specs/tools/<name>-<version>.yaml`.

    kinds: `binary` (one executable, sha256-checked), `tar.gz` (archive,
    sha256-checked, executable extracted), `pip` (own virtual environment,
    `pip install --require-hashes` from the hash-locked requirements file next
    to the spec). Returns the path of the executable: put its directory on
    PATH or point the tool config's `binary` at it.
    """
    import os
    import subprocess
    import sys
    spec_path = Path(spec_path)
    spec = yaml.safe_load(spec_path.read_text(encoding="utf-8")) or {}
    for k in ("name", "version", "kind", "binary"):
        if k not in spec:
            raise CpbError(f"{spec_path}: tool spec needs '{k}'")
    home = Path(dest) / f"{spec['name']}-{spec['version']}"
    kind = spec["kind"]
    if kind == "pip":
        req = spec_path.parent / spec["requirements"]
        exe = home / ("Scripts" if os.name == "nt" else "bin") / spec["binary"]
        if not exe.exists():
            subprocess.run([sys.executable, "-m", "venv", str(home)], check=True)
            py = home / ("Scripts" if os.name == "nt" else "bin") / "python"
            proc = subprocess.run([str(py), "-m", "pip", "install", "-q", "--require-hashes", "--no-deps",
                                   "-r", str(req)], capture_output=True, text=True)
            if proc.returncode != 0:
                raise CpbError(f"pip install of {spec['name']} failed: {proc.stderr[-500:]}")
        return exe
    files = {f["platform"]: f for f in spec.get("files") or []}
    key = platform_key or host_platform()
    if key not in files:
        raise CpbError(f"no {spec['name']} build for platform {key!r} in {spec_path}; have {sorted(files)}")
    f = files[key]
    exe = home / f.get("binary", spec["binary"])  # per-platform layout (e.g. macOS JDK Contents/Home)
    if kind == "binary":
        _download(f["url"], exe, f["checksum"])
        exe.chmod(0o755)
        return exe
    if kind == "tar.gz":
        archive = _download(f["url"], home / f["url"].rsplit("/", 1)[-1], f["checksum"])
        if not exe.exists():
            import tarfile
            with tarfile.open(archive, "r:gz") as tf:
                tf.extractall(home, filter="data")
        if not exe.exists():
            raise CpbError(f"{archive.name} has no {exe.relative_to(home)}")
        exe.chmod(0o755)
        return exe
    raise CpbError(f"{spec_path}: unknown tool kind {kind!r} (binary, tar.gz, pip)")
