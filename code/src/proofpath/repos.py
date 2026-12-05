"""Plan task 4.1: repository registry (one folder = one snapshot) and file/line locator.

Local-only and read-only: URLs, absolute paths, '..' traversal and anything outside the
supplied samples are refused. Nothing is ever cloned, fetched or written.
"""

from __future__ import annotations

import json
import re
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Optional

from proofpath.datapaths import REPOS_DIR, official_zip
from proofpath.models import Finding

_URL = re.compile(r"^[a-z][a-z0-9+.-]*://|^git@|^[\w.-]+@[\w.-]+:", re.I)


class UnsafePathError(ValueError):
    """Raised for any path that could reach outside the supplied samples."""


def safe_relpath(path: str) -> str:
    """Validate a path inside a snapshot and return it in normal posix form."""
    if not path or not path.strip():
        raise UnsafePathError("empty path")
    if _URL.search(path.strip()):
        raise UnsafePathError(f"remote locations are not allowed: {path!r}")
    p = PurePosixPath(path.strip().replace("\\", "/"))
    if p.is_absolute() or re.match(r"^[a-zA-Z]:", str(p)):
        raise UnsafePathError(f"absolute paths are not allowed: {path!r}")
    if ".." in p.parts:
        raise UnsafePathError(f"'..' is not allowed: {path!r}")
    return str(p)


class Snapshot:
    snapshot_id: str
    commit: Optional[str] = None
    branch: Optional[str] = None

    def files(self) -> list[str]:
        raise NotImplementedError

    def _load(self, rel: str) -> Optional[str]:
        raise NotImplementedError

    def read(self, path: str) -> Optional[str]:
        """File text, or None if it is not in the snapshot."""
        rel = safe_relpath(path)
        if rel not in self._cache:
            self._cache[rel] = self._load(rel)
        return self._cache[rel]

    def line_count(self, path: str) -> Optional[int]:
        text = self.read(path)
        return None if text is None else len(text.splitlines())


class DirectorySnapshot(Snapshot):
    def __init__(self, root: Path, name: Optional[str] = None):
        self.root = root.resolve()
        self.snapshot_id = name or self.root.name
        self._cache: dict[str, Optional[str]] = {}
        manifest = self.root / "snapshot.json"
        if manifest.is_file():
            data = json.loads(manifest.read_text(encoding="utf-8"))
            self.commit, self.branch = data.get("commit"), data.get("branch")

    def files(self) -> list[str]:
        return sorted(p.relative_to(self.root).as_posix() for p in self.root.rglob("*")
                      if p.is_file() and p.name != "snapshot.json")

    def _load(self, rel: str) -> Optional[str]:
        target = (self.root / rel).resolve()
        if not target.is_relative_to(self.root):  # symlink escape
            raise UnsafePathError(f"{rel!r} resolves outside the snapshot")
        if not target.is_file():
            return None
        with open(target, "r", encoding="utf-8") as fh:  # read-only
            return fh.read()


class ZipFolderSnapshot(Snapshot):
    """One case folder inside the organisers' zip, read in place (never extracted)."""

    def __init__(self, zip_path: Path, prefix: str):
        self.zip_path, self.prefix = zip_path, prefix.rstrip("/") + "/"
        self.snapshot_id = PurePosixPath(self.prefix).name
        self._cache: dict[str, Optional[str]] = {}
        with zipfile.ZipFile(zip_path) as z:
            self._names = sorted(n[len(self.prefix):] for n in z.namelist()
                                 if n.startswith(self.prefix) and not n.endswith("/"))

    def files(self) -> list[str]:
        return list(self._names)

    def _load(self, rel: str) -> Optional[str]:
        if rel not in self._names:
            return None
        with zipfile.ZipFile(self.zip_path) as z:
            return z.read(self.prefix + rel).decode("utf-8")


class RepoRegistry:
    def __init__(self, samples_root: Optional[Path] = REPOS_DIR, zip_path: Optional[Path] = None,
                 load_official: bool = True, upload_root: Optional[Path] = None):
        """samples_root=None starts without the shipped samples (a dataset given on the command line)."""
        self.samples_root = samples_root.resolve() if samples_root else None
        self.upload_root = upload_root.resolve() if upload_root else None
        self._snapshots: dict[str, Snapshot] = {}
        self.uploaded: set[str] = set()  # snapshot ids that came from uploads (may be replaced)
        for d in sorted(p for p in self.samples_root.iterdir() if p.is_dir()) if self.samples_root else []:
            self._snapshots[d.name] = DirectorySnapshot(d)
        if self.upload_root and self.upload_root.is_dir():  # code uploaded earlier (kept across restarts)
            for d in sorted(p for p in self.upload_root.iterdir() if p.is_dir() and not p.name.startswith(".")):
                if d.name not in self._snapshots:
                    self._snapshots[d.name] = DirectorySnapshot(d)
                    self.uploaded.add(d.name)
        zip_path = zip_path or (official_zip() if load_official else None)
        if zip_path:
            with zipfile.ZipFile(zip_path) as z:
                marker = "/03_source_code/"
                prefixes = sorted({head + marker + tail.split("/")[0]
                                   for head, _, tail in (n.partition(marker) for n in z.namelist())
                                   if tail.startswith("CASE-")})
            for prefix in prefixes:
                snap = ZipFolderSnapshot(zip_path, prefix)
                self._snapshots[snap.snapshot_id] = snap

    def register_directory(self, path: str) -> Snapshot:
        """Add a snapshot folder. Only folders inside the samples root are accepted."""
        if _URL.search(path.strip()):
            raise UnsafePathError(f"remote repositories are never contacted: {path!r}")
        root = Path(path).resolve()
        allowed = [r for r in (self.samples_root, self.upload_root) if r]
        if not any(root.is_relative_to(r) and root != r for r in allowed):
            raise UnsafePathError(f"{path!r} is outside the supplied samples folder")
        if not root.is_dir():
            raise FileNotFoundError(f"no snapshot folder at {path!r}")
        snap = DirectorySnapshot(root)
        self._snapshots[snap.snapshot_id] = snap
        if self.upload_root and root.is_relative_to(self.upload_root):
            self.uploaded.add(snap.snapshot_id)
        return snap

    def add_local(self, path: Path, name: Optional[str] = None) -> Snapshot:
        """Add a code folder given on the command line (a trusted local path, read only). Names must be unique."""
        root = Path(path).resolve()
        if not root.is_dir():
            raise FileNotFoundError(f"no code folder at {str(path)!r}")
        snap = DirectorySnapshot(root, name)
        if snap.snapshot_id in self._snapshots:
            raise ValueError(f"two code folders are both named {snap.snapshot_id!r}; name one with NAME=PATH")
        self._snapshots[snap.snapshot_id] = snap
        return snap

    def ids(self) -> list[str]:
        return sorted(self._snapshots)

    def get(self, snapshot_id: Optional[str]) -> Optional[Snapshot]:
        return self._snapshots.get(snapshot_id or "")


@dataclass
class Location:
    snapshot_found: bool
    file_found: bool
    in_range: Optional[bool]  # None = no line number to check
    message: str
    lines: list[tuple[int, str, bool]]  # (line number, text, flagged?)


def locate(finding: Finding, registry: RepoRegistry, context: int = 3) -> Location:
    """Check the scanner's file and line range against the snapshot and return the code around it."""
    snap = registry.get(finding.snapshot_id)
    if snap is None:
        return Location(False, False, None, f"No snapshot {finding.snapshot_id!r} is loaded.", [])
    if not finding.file_path:
        return Location(True, False, None, "The scanner did not report a file.", [])
    text = snap.read(finding.file_path)
    if text is None:
        return Location(True, False, None, f"{finding.file_path} is not in snapshot {snap.snapshot_id}.", [])
    all_lines = text.splitlines()
    if finding.line_number is None:
        return Location(True, True, None, "File found; the scanner gave no line number.", [])
    start, end = finding.line_number, finding.end_line or finding.line_number
    if end > len(all_lines):
        return Location(True, True, False, f"Lines {start}-{end} are past the end of the file ({len(all_lines)} lines).", [])
    lo, hi = max(1, start - context), min(len(all_lines), end + context)
    lines = [(n, all_lines[n - 1], start <= n <= end) for n in range(lo, hi + 1)]
    return Location(True, True, True, f"Found {finding.file_path}:{start}-{end}.", lines)
