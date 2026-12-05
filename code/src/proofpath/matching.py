"""Check that loaded findings point at code and an application the engine has (upload-time warnings).

A finding whose repository name matches no loaded code folder still loads, but it can only go to manual
review. These checks say so at load time, with the closest folder or application name as a hint.
They never change a finding or a verdict.
"""

from __future__ import annotations

import difflib
from typing import Iterable, Optional


def _closest(name: str, options: Iterable[str]) -> Optional[str]:
    opts = list(options)
    by_lower = {o.lower(): o for o in opts}
    if name.lower() in by_lower:  # differs only in case
        return by_lower[name.lower()]
    hit = difflib.get_close_matches(name, opts, n=1, cutoff=0.6)
    return hit[0] if hit else None


def unmatched(findings: Iterable, registry, inventory) -> list[dict]:
    """One entry per problem: {finding_id, field, value, problem, closest}."""
    snaps = registry.ids()
    apps = list(inventory.by_id())
    repo_names = {m.repository_name for a in inventory.applications for m in a.repository_mapping}
    out = []
    for f in findings:
        if not f.snapshot_id:
            out.append({"finding_id": f.finding_id, "field": "repository_name", "value": None,
                        "problem": "no repository name, so no code can be matched", "closest": None})
        elif registry.get(f.snapshot_id) is None:
            out.append({"finding_id": f.finding_id, "field": "repository_name", "value": f.snapshot_id,
                        "problem": f"no code folder named {f.snapshot_id!r} is loaded",
                        "closest": _closest(f.snapshot_id, snaps)})
        if f.application_id and f.application_id not in apps:
            out.append({"finding_id": f.finding_id, "field": "application_id", "value": f.application_id,
                        "problem": f"application {f.application_id!r} is not in the inventory",
                        "closest": _closest(f.application_id, apps)})
        elif not f.application_id and f.repository_name and f.repository_name not in repo_names:
            out.append({"finding_id": f.finding_id, "field": "application_id", "value": None,
                        "problem": "no application id, and the inventory maps no application to "
                                   f"{f.repository_name!r}", "closest": None})
    return out


def describe(entry: dict) -> str:
    hint = f" (did you mean {entry['closest']!r}?)" if entry.get("closest") else ""
    return f"{entry['finding_id']}: {entry['problem']}{hint}"
