"""Plan task 6.8: reproducibility seal (F29).

A SHA-256 over everything that decides a verdict: engine version, the finding, every file of
its snapshot, its inventory record, the rule catalogue, both score configs, the history map and the engine config.
Same inputs give the same seal; change any of them and the seal changes.
"""

from __future__ import annotations

import hashlib
import json

from proofpath import __version__
from proofpath.datapaths import DATA_DIR


def _h(data: str | bytes) -> str:
    return hashlib.sha256(data.encode() if isinstance(data, str) else data).hexdigest()


def seal_parts(inv, catalogue, fp_cfg, ref_cfg) -> dict[str, str]:
    snap = inv.snapshot
    files = sorted(snap.files()) if snap else []
    ctx = inv.enriched.context
    return {
        "engine": __version__,
        "finding": _h(inv.finding.model_dump_json()),
        "snapshot": _h(json.dumps([(f, _h(snap.read(f) or "")) for f in files])) if snap else "none",
        "inventory_record": _h(ctx.model_dump_json()) if ctx else "none",
        "rule_catalogue": _h(catalogue.model_dump_json()),
        "fp_config": _h(fp_cfg.model_dump_json()),
        "ref_config": _h(ref_cfg.model_dump_json()),
        "history_map": _h((DATA_DIR / "history_map.yaml").read_bytes()),
        "engine_config": _h((DATA_DIR / "engine_config.yaml").read_bytes()),
    }


def seal(parts: dict[str, str]) -> str:
    return "sha256:" + _h(json.dumps(parts, sort_keys=True))
