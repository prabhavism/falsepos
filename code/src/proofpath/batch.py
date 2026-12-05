"""Batch run: every finding of a dataset in one call, with an on-disk cache and timing.

A cached verdict is reused only when nothing that could change it has changed. The cache key of a
finding is a SHA-256 over:
  * the finding record itself,
  * every file of its code snapshot (path and content),
  * the engine: all source files of the `proofpath` package and the YAML/JSON settings in code/src/data
    (catalogue, weights, thresholds, engine config, history map; the sample repositories are covered by
    the snapshot part),
  * the application inventory in use and the official package (past cases are read from it).
Change any of them and the finding is analysed again. The cache only stores results: it never feeds
back into an analysis, so a cached and a fresh run give the same record.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional

from proofpath.datapaths import DATA_DIR, PACKAGE_DIR, official_zip

CACHE_VERSION = "1"


def _sha(*parts: bytes) -> str:
    h = hashlib.sha256()
    for p in parts:
        h.update(len(p).to_bytes(8, "big"))
        h.update(p)
    return h.hexdigest()


def engine_fingerprint(inventory_json: str = "") -> str:
    """Hash of everything shared by all findings: engine code, settings, inventory, past cases."""
    parts = [CACHE_VERSION.encode(), inventory_json.encode()]
    for p in sorted(PACKAGE_DIR.rglob("*.py")):
        parts += [str(p.relative_to(PACKAGE_DIR)).encode(), p.read_bytes()]
    for p in sorted(DATA_DIR.glob("*")):
        if p.is_file() and p.suffix in (".yaml", ".yml", ".json"):
            parts += [p.name.encode(), p.read_bytes()]
    z = official_zip()
    parts.append(hashlib.sha256(z.read_bytes()).hexdigest().encode() if z else b"no-official-zip")
    return _sha(*parts)


def snapshot_fingerprint(snapshot) -> str:
    if snapshot is None:
        return "no-snapshot"
    parts = []
    for rel in snapshot.files():
        parts += [rel.encode(), (snapshot.read(rel) or "").encode()]
    return _sha(*parts)


@dataclass
class BatchItem:
    finding_id: str
    label: str
    seconds: float
    cached: bool
    record: dict


@dataclass
class BatchResult:
    items: list[BatchItem] = field(default_factory=list)
    seconds: float = 0.0
    setup_seconds: float = 0.0

    @property
    def hits(self) -> int:
        return sum(i.cached for i in self.items)


def run_batch(ws, findings: Iterable, cache_dir: Optional[Path] = None, on_item=None) -> BatchResult:
    """Analyse each finding (or take it from the cache). Never raises for one finding."""
    from proofpath.verdict import analyse

    t0 = time.perf_counter()
    engine = engine_fingerprint(ws.inventory.model_dump_json())
    snap_fp: dict[str, str] = {}
    if cache_dir:
        cache_dir.mkdir(parents=True, exist_ok=True)
    out = BatchResult(setup_seconds=time.perf_counter() - t0)
    for f in findings:
        t = time.perf_counter()
        sid = f.snapshot_id or ""
        if sid not in snap_fp:
            snap_fp[sid] = snapshot_fingerprint(ws.registry.get(sid) if sid else None)
        key = _sha(engine.encode(), snap_fp[sid].encode(), f.model_dump_json().encode())
        path = cache_dir / f"{key}.json" if cache_dir else None
        record, cached = None, False
        if path and path.exists():
            try:
                record, cached = json.loads(path.read_text()), True
            except (OSError, ValueError):
                record = None  # unreadable entry: analyse again and overwrite it
        if record is None:
            record = analyse(ws, f).verdict.model_dump(mode="json")
            if path:
                tmp = path.with_suffix(".tmp")
                tmp.write_text(json.dumps(record, sort_keys=True))
                tmp.replace(path)
        item = BatchItem(f.finding_id, record["label"], time.perf_counter() - t, cached, record)
        out.items.append(item)
        if on_item:
            on_item(item)
    out.seconds = time.perf_counter() - t0
    return out
