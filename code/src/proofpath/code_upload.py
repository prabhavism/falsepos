"""Add a source-code snapshot from an uploaded zip. The zip is untrusted.

Refused outright (nothing is written): entries with '..', absolute or drive paths, URLs, symbolic links or
other special files, encrypted entries, duplicate paths, more than MAX_FILES files, a file over
MAX_FILE_BYTES, more than MAX_TOTAL_BYTES in all, or a file that expands more than MAX_RATIO times
(a zip bomb). Sizes are counted while reading, not taken from the zip's own headers.
The code is unpacked into a temporary folder inside the upload folder and moved into place only when
every entry has passed, so a refused zip leaves nothing behind. One shared top folder is removed
(`myrepo/src/...` becomes `src/...`) unless it is a source root such as `src`. Uploaded code is only
ever read afterwards, never run.
"""

from __future__ import annotations

import io
import re
import shutil
import stat
import uuid
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from proofpath.repos import UnsafePathError, safe_relpath

MAX_ZIP_BYTES = 50_000_000
MAX_TOTAL_BYTES = 200_000_000
MAX_FILE_BYTES = 20_000_000
MAX_FILES = 20_000
MAX_RATIO = 200  # uncompressed / compressed, for files over 1 MB
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
JUNK = ("__MACOSX/",)
JUNK_NAMES = {".DS_Store", "Thumbs.db"}
SOURCE_ROOTS = {"src", "source", "sources", "lib", "app", "main", "test", "tests", "java", "python", "pkg"}


class CodeUploadError(ValueError):
    """The zip or the name was refused; nothing was written."""


@dataclass
class Unpacked:
    snapshot_id: str
    path: Path
    files: int
    bytes: int
    stripped_prefix: str | None


def check_name(name: str) -> str:
    name = (name or "").strip()
    if not NAME.match(name) or name in (".", ".."):
        raise CodeUploadError(f"code folder name {name!r} must be 1-64 letters, digits, '.', '_' or '-', "
                              f"starting with a letter or digit")
    return name


def _entries(z: zipfile.ZipFile) -> list[tuple[zipfile.ZipInfo, str]]:
    out, seen = [], set()
    infos = z.infolist()
    if len([i for i in infos if not i.is_dir()]) > MAX_FILES:
        raise CodeUploadError(f"the zip has more than {MAX_FILES} files")
    declared = 0
    for info in infos:
        mode = info.external_attr >> 16
        if mode and stat.S_IFMT(mode) not in (0, stat.S_IFREG, stat.S_IFDIR):
            raise CodeUploadError(f"{info.filename!r} is a link or special file; only plain files are accepted")
        if info.flag_bits & 0x1:
            raise CodeUploadError(f"{info.filename!r} is encrypted")
        if "\x00" in info.filename:
            raise CodeUploadError("a file name contains a NUL character")
        try:
            rel = safe_relpath(info.filename)
        except UnsafePathError as e:
            raise CodeUploadError(f"unsafe path in zip: {e}") from None
        if info.is_dir() or rel.startswith(JUNK) or PurePosixPath(rel).name in JUNK_NAMES:
            continue
        if rel in seen:
            raise CodeUploadError(f"{rel!r} appears twice in the zip")
        seen.add(rel)
        if info.file_size > MAX_FILE_BYTES:
            raise CodeUploadError(f"{rel!r} is larger than {MAX_FILE_BYTES // 1_000_000} MB")
        if info.file_size > 1_000_000 and info.file_size > MAX_RATIO * max(info.compress_size, 1):
            raise CodeUploadError(f"{rel!r} expands more than {MAX_RATIO} times (possible zip bomb)")
        declared += info.file_size
        if declared > MAX_TOTAL_BYTES:
            raise CodeUploadError(f"the zip unpacks to more than {MAX_TOTAL_BYTES // 1_000_000} MB")
        out.append((info, rel))
    if not out:
        raise CodeUploadError("the zip contains no files")
    return out


def _strip_prefix(rels: list[str]) -> str | None:
    heads = {PurePosixPath(r).parts[0] for r in rels}
    if len(heads) == 1 and all(len(PurePosixPath(r).parts) > 1 for r in rels):
        head = heads.pop()
        if head.lower() not in SOURCE_ROOTS:  # `src/...` is part of the code's own paths: keep it
            return head
    return None


def unpack_zip(data: bytes, root: Path, name: str, replace: bool = False) -> Unpacked:
    """Unpack an untrusted zip into root/<name>. Raises CodeUploadError and writes nothing on refusal."""
    name = check_name(name)
    if len(data) > MAX_ZIP_BYTES:
        raise CodeUploadError(f"the zip is larger than {MAX_ZIP_BYTES // 1_000_000} MB")
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise CodeUploadError("the file is not a valid zip") from None
    root.mkdir(parents=True, exist_ok=True)
    root = root.resolve()
    dest = root / name
    if dest.exists() and not replace:
        raise FileExistsError(f"a code folder named {name!r} already exists")
    with z:
        entries = _entries(z)
        prefix = _strip_prefix([r for _, r in entries])
        tmp = root / f".tmp-{uuid.uuid4().hex}"
        total = 0
        try:
            tmp.mkdir()
            for info, rel in entries:
                if prefix:
                    rel = str(PurePosixPath(*PurePosixPath(rel).parts[1:]))
                target = (tmp / rel).resolve()
                if not target.is_relative_to(tmp):
                    raise CodeUploadError(f"unsafe path in zip: {rel!r}")
                target.parent.mkdir(parents=True, exist_ok=True)
                size = 0
                with z.open(info) as src, open(target, "wb") as out:
                    while chunk := src.read(65536):
                        size += len(chunk)
                        total += len(chunk)
                        if size > MAX_FILE_BYTES or total > MAX_TOTAL_BYTES:
                            raise CodeUploadError(f"{rel!r} unpacks to more than the zip says (refused)")
                        out.write(chunk)
            if dest.exists():
                shutil.rmtree(dest)
            tmp.rename(dest)
        except BaseException:
            shutil.rmtree(tmp, ignore_errors=True)
            raise
    return Unpacked(name, dest, len(entries), total, prefix)
