"""Run ProofPath over a whole dataset in one command, with caching and timing.

    PYTHONPATH=src python scripts/batch_run.py --dir path/to/bench      (findings.json, inventory.json,
        snapshots/<repository>/: the team data layout, e.g. the 100-case benchmark)
    PYTHONPATH=src python scripts/batch_run.py --zip path/to/package.zip  (official layout: the 20 cases)
    PYTHONPATH=src python scripts/batch_run.py                           (official zip if found + synthetic)

Any number of scan files and code folders, without a fixed layout (each option can be repeated):
    --findings FILE        a scanner export (.json or .csv, our format or the organisers')
    --code PATH            one code folder; its name is the repository name findings match
    --code NAME=PATH       the same, with the repository name given explicitly
    --code-root DIR        every subfolder of DIR is a code folder
    --inventory FILE       application inventory; several files are merged
    PYTHONPATH=src python scripts/batch_run.py --findings a.json --findings b.csv \
        --code-root ./repos --code billing=../billing-main --inventory apps.json
When --findings is given, only those files are analysed (plus --dir's findings.json, if --dir is given), and
only the code given is loaded (no shipped samples). Repeated finding ids keep the first copy. Findings
whose code folder or application is missing are listed before the run, with the closest name.

Options: --out results.json (default batch_results.json), --csv summary.csv, --cache DIR
(default code/.cache/batch), --no-cache, --quiet. Prints one line per finding (verdict, seconds,
cached or fresh) and a total. A second run with nothing changed is served from the cache; see
proofpath/batch.py for what the cache key covers. Works offline.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import sys
from collections import Counter
from pathlib import Path

CODE = Path(__file__).resolve().parents[1]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    src = ap.add_mutually_exclusive_group()
    src.add_argument("--zip", type=Path)
    src.add_argument("--dir", type=Path)
    ap.add_argument("--findings", type=Path, action="append", default=[])
    ap.add_argument("--code", action="append", default=[])
    ap.add_argument("--code-root", type=Path, action="append", default=[])
    ap.add_argument("--inventory", type=Path, action="append", default=[])
    ap.add_argument("--out", type=Path, default=Path("batch_results.json"))
    ap.add_argument("--csv", type=Path)
    ap.add_argument("--cache", type=Path, default=CODE / ".cache" / "batch")
    ap.add_argument("--no-cache", action="store_true")
    ap.add_argument("--quiet", action="store_true")
    a = ap.parse_args(argv)
    if a.zip:
        os.environ["PROOFPATH_OFFICIAL_ZIP"] = str(a.zip.resolve())  # before the engine loads
    sys.path.insert(0, str(CODE / "src"))
    from proofpath.batch import run_batch
    from proofpath.context import Workspace, load_all_findings
    from proofpath.ingest import flag_duplicates, load_file
    from proofpath.matching import describe, unmatched
    from proofpath.repos import RepoRegistry
    from proofpath.schemas import load_inventory, merge_inventories

    custom = bool(a.findings or a.code or a.code_root or a.inventory)
    if not custom:
        if a.dir:
            ws = Workspace(registry=RepoRegistry(samples_root=a.dir / "snapshots", load_official=False),
                           inventory=load_inventory(a.dir / "inventory.json"))
            findings = load_file(a.dir / "findings.json").findings
        else:
            ws, findings = Workspace(), load_all_findings().findings
            if a.zip:
                findings = [f for f in findings if f.finding_id.startswith("CASE-")]
    else:
        try:
            ws, findings = _custom(a, RepoRegistry, Workspace, load_file, load_inventory, merge_inventories,
                                   flag_duplicates, load_all_findings)
        except (ValueError, FileNotFoundError) as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
    problems = unmatched(findings, ws.registry, ws.inventory)
    if problems:
        print(f"{len(problems)} finding(s) do not match loaded code or an application (they go to manual review):")
        for p in problems:
            print(f"  {describe(p)}")
        print()

    def show(item):
        if not a.quiet:
            print(f"  {item.finding_id:<14} {item.label:<22} {item.seconds * 1000:8.1f} ms  "
                  f"{'cached' if item.cached else 'fresh'}")

    res = run_batch(ws, findings, None if a.no_cache else a.cache, on_item=show)
    a.out.write_text(json.dumps([i.record for i in res.items], indent=1, sort_keys=True))
    if a.csv:
        with a.csv.open("w", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["finding_id", "label", "fp_confidence", "reference", "seconds", "cached", "why"])
            for i in res.items:
                w.writerow([i.finding_id, i.label, i.record["fp_confidence"]["total"],
                            i.record["reference"]["total"], f"{i.seconds:.4f}", i.cached, i.record["why"]])
    n = len(res.items)
    print(f"\n{n} findings in {res.seconds:.2f} s ({res.seconds / max(n, 1) * 1000:.0f} ms each on average; "
          f"setup {res.setup_seconds:.2f} s), {res.hits} from cache, {n - res.hits} analysed")
    print("Verdicts: " + ", ".join(f"{k} {v}" for k, v in sorted(Counter(i.label for i in res.items).items())))
    print(f"Records written to {a.out}" + (f", summary to {a.csv}" if a.csv else ""))
    return 0


def _custom(a, RepoRegistry, Workspace, load_file, load_inventory, merge_inventories, flag_duplicates,
            load_all_findings):
    """Workspace and findings from repeated --findings / --code / --code-root / --inventory options."""
    reg = RepoRegistry(samples_root=None, load_official=False) if (a.code or a.code_root or a.dir) else \
        RepoRegistry()
    if a.dir:
        for d in sorted(p for p in (a.dir / "snapshots").iterdir() if p.is_dir()):
            reg.add_local(d)
    for root in a.code_root:
        if not root.is_dir():
            raise FileNotFoundError(f"no folder at {str(root)!r}")
        for d in sorted(p for p in root.iterdir() if p.is_dir() and not p.name.startswith(".")):
            reg.add_local(d)
    for spec in a.code:
        name, _, path = spec.partition("=") if "=" in spec else ("", "", spec)
        reg.add_local(Path(path), name or None)
    invs = ([load_inventory(a.dir / "inventory.json")] if a.dir else []) + [load_inventory(p) for p in a.inventory]
    ws = Workspace(registry=reg, inventory=merge_inventories(invs) if invs else None)
    files = ([a.dir / "findings.json"] if a.dir else []) + list(a.findings)
    findings, seen = [], set()
    if not files:  # code or inventory given without findings: the usual findings
        findings = load_all_findings().findings
    for f in files:
        res = load_file(f)
        for err in res.errors:
            print(f"{f.name}: skipped {err}")
        for x in res.findings:
            if x.finding_id in seen:
                print(f"{f.name}: skipped {x.finding_id} (already loaded from an earlier file; first copy kept)")
                continue
            seen.add(x.finding_id)
            findings.append(x)
    flag_duplicates(findings)
    print(f"Loaded {len(findings)} finding(s) from {len(files)} file(s); {len(reg.ids())} code folder(s); "
          f"{len(ws.inventory.applications)} application(s)\n")
    return ws, findings


if __name__ == "__main__":
    sys.exit(main())
