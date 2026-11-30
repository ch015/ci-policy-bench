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
