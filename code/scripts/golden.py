"""Fingerprint every verdict, to prove a refactor changed nothing (plan: byte-identical check).

    PYTHONPATH=src python scripts/golden.py            # compare with test/data/golden_verdicts.json
    PYTHONPATH=src python scripts/golden.py --write    # record the current verdicts as the new reference

Covers the team's synthetic findings always, the official 20 when the official zip is present and the
benchmark when its folder is present (see datapaths). Each verdict is hashed over GOLDEN_FIELDS, the
decision content; the seal is left out because it fingerprints the config files themselves, and fields
added to the record later do not disturb the reference.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

GOLDEN_FIELDS = ("finding_id", "label", "why", "what_would_change", "proof", "fp_confidence", "reference",
                 "thresholds", "guard_triggered", "paths", "rule_results", "missing_information", "assumptions",
                 "devils_advocate")
REFERENCE = Path(__file__).resolve().parents[1] / "test" / "data" / "golden_verdicts.json"


def fingerprint(verdict) -> str:
    d = verdict.model_dump(mode="json")
    return hashlib.sha256(json.dumps({k: d[k] for k in GOLDEN_FIELDS}, sort_keys=True).encode()).hexdigest()


def current() -> dict[str, dict[str, str]]:
    from proofpath.context import Workspace, load_all_findings
    from proofpath.datapaths import benchmark_dir, has_official_data
    from proofpath.ingest import load_file
    from proofpath.repos import RepoRegistry
    from proofpath.schemas import load_inventory
    from proofpath.verdict import analyse

    out: dict[str, dict[str, str]] = {"synthetic": {}, "official": {}, "benchmark": {}}
    ws = Workspace()
    for f in load_all_findings().findings:
        v = analyse(ws, f).verdict
        out["official" if f.finding_id.startswith("CASE-") else "synthetic"][f.finding_id] = \
            f"{v.label.value} {fingerprint(v)}"
    if not has_official_data():
        # past cases come from the official zip, so synthetic verdicts are recorded for both situations
        out.pop("official")
        out["synthetic_without_official"] = out.pop("synthetic")
    bench = benchmark_dir()
    if bench:
        wsb = Workspace(registry=RepoRegistry(samples_root=bench / "snapshots", load_official=False),
                        inventory=load_inventory(bench / "inventory.json"))
        for f in load_file(bench / "findings.json").findings:
            v = analyse(wsb, f).verdict
            out["benchmark"][f.finding_id] = f"{v.label.value} {fingerprint(v)}"
    else:
        out.pop("benchmark")
    return out


def main() -> None:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
    now = current()
    if "--write" in sys.argv:
        old = json.loads(REFERENCE.read_text()) if REFERENCE.exists() else {}
        REFERENCE.write_text(json.dumps({**old, **now}, indent=1, sort_keys=True) + "\n")
        print(f"Wrote {sum(len(v) for v in now.values())} fingerprints ({', '.join(now)}) to {REFERENCE}")
        return
    ref = json.loads(REFERENCE.read_text())
    bad = [(s, k) for s in now for k in sorted(set(now[s]) | set(ref.get(s, {}))) if now[s].get(k) != ref.get(s, {}).get(k)]
    for s, k in bad:
        print(f"  {s} {k}: reference {ref.get(s, {}).get(k)} now {now[s].get(k)}")
    print(f"{sum(len(v) for v in now.values())} verdicts checked ({', '.join(now)}), {len(bad)} differ")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
