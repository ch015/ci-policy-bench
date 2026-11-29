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


def clone_repo(url: str, dest: Path) -> Path:
    """Blobless clone (fetches blobs on demand at checkout)."""
    if (dest / ".git").exists():
        git(dest, "fetch", "-q", "--tags", "origin")
        return dest
    dest.parent.mkdir(parents=True, exist_ok=True)
    git(None, "clone", "-q", "--filter=blob:none", "--no-checkout", url, str(dest))
    return dest
