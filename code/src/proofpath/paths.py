"""Plan task 4.4: every path from an entry point to the flagged code (F17).

Walks the call graph backwards from the method(s) containing the flagged lines, with a depth
limit and cycle handling. For each path it lists the calls made *before* the next hop, so a
reviewer can see what runs on that route before the flagged line. Guards on each route come
from guards.py (task 5.2); a route is GUARDED only by a guard that addresses the weakness.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional

from proofpath.callgraph import CodeIndex, EntryPoint, mkey
from proofpath.authorization import path_resource_scopes
from proofpath.engine_config import ENGINE
from proofpath.guards import AUTHZ_CWES, _CHECK_NAME, _ENCODER_NAME, annotation_guards, denies_access, hop_guards, path_status_kinds, route_guards  # noqa: F401
from proofpath.javaindex import MethodDecl
from proofpath.models import CodeLocation, GuardStatus, PathStatus, PathStep, PathTrace

MAX_DEPTH = ENGINE.max_path_depth  # code/src/data/engine_config.yaml
MAX_PATHS = ENGINE.max_paths


@dataclass
class RawPath:
    entry: EntryPoint
    hops: list[MethodDecl]  # entry ... target
    lines: list[int]  # lines[i] = line in hops[i] where it calls hops[i+1]; last = first flagged line in target
    target_end: int = 0  # last flagged line inside the target method


@dataclass
class PathAnalysis:
    targets: list[MethodDecl]
    target_note: str
    paths: list[PathTrace]
    raw: list[RawPath] = field(default_factory=list)
    dead_ends: list[str] = field(default_factory=list)  # top-most callers that no entry point reaches
    gaps: list[str] = field(default_factory=list)
    truncated: bool = False


# ---------------------------------------------------------------------- targets


def find_targets(ix: CodeIndex, file: str, start: int, end: int) -> tuple[list[MethodDecl], str]:
    fi = ix.files.get(file)
    if fi is None:
        return [], f"{file} is not Java source; there is no call path to trace."
    hits = [m for t in fi.types for m in t.methods if m.start_line <= end and start <= m.end_line]
    if hits:
        smallest = min(m.end_line - m.start_line for m in hits)
        hits = [m for m in hits if m.end_line - m.start_line == smallest]
        return hits, f"Flagged lines {start}-{end} are in {', '.join(m.qualified for m in hits)}."
    for t in fi.types:
        for f in t.fields:
            if start <= f.line <= end:
                users = [m for m in t.methods if re.search(rf"\b{re.escape(f.name)}\b", m.body)]
                if users:
                    return users, (f"Flagged lines {start}-{end} declare field {t.name}.{f.name}; "
                                   f"following the methods that use it: {', '.join(m.qualified for m in users)}.")
                return [], f"Flagged field {t.name}.{f.name} is not used by any method in {t.name}."
    return [], f"No method or field of {file} covers lines {start}-{end}."


# ---------------------------------------------------------------------- enumeration


def _walk(ix: CodeIndex, chain: list[MethodDecl], lines: list[int], out: list[RawPath], dead: list[str],
          state: dict) -> None:
    head = chain[0]
    if len(out) >= MAX_PATHS or len(chain) > MAX_DEPTH:
        state["truncated"] = True
        return
    ep = ix.entry_for(head)
    if ep:
        out.append(RawPath(ep, list(chain), list(lines)))
    callers = ix.callers.get(mkey(head), [])
    if not callers and not ep:
        dead.append(head.qualified)
    for edge in sorted(callers, key=lambda e: (e.caller.file, e.caller.decl_line, e.line)):
        if any(mkey(edge.caller) == mkey(c) for c in chain):
            continue  # cycle
        _walk(ix, [edge.caller, *chain], [edge.line, *lines], out, dead, state)


def analyse_paths(ix: CodeIndex, file: str, start: int, end: Optional[int] = None, cwe: Optional[str] = None,
                  artifacts=None, profile: Optional[str] = None) -> PathAnalysis:
    end = end or start
    targets, note = find_targets(ix, file, start, end)
    raw: list[RawPath] = []
    dead: list[str] = []
    state = {"truncated": False}
    for t in targets:
        first, last = _flagged_span(ix, t, start, end)
        before = len(raw)
        _walk(ix, [t], [first], raw, dead, state)
        for r in raw[before:]:
            r.target_end = last
    raw.sort(key=lambda r: (r.entry.label, [h.qualified for h in r.hops]))
    traces = [_to_trace(ix, r, cwe, artifacts, profile) for r in raw]
    gaps = []
    if state["truncated"]:
        gaps.append(f"Path search stopped at depth {MAX_DEPTH} / {MAX_PATHS} paths; some routes may be missing.")
    return PathAnalysis(targets, note, traces, raw, sorted(set(dead)), gaps, state["truncated"])


def _flagged_span(ix: CodeIndex, t: MethodDecl, start: int, end: int) -> tuple[int, int]:
    """Lines of the target method that the path leads to: the flagged lines, or where a flagged field is used."""
    if t.start_line <= end and start <= t.end_line:
        return max(start, t.start_line), min(end, t.end_line)
    names = [f.name for ty in ix.files[t.file].types for f in ty.fields if start <= f.line <= end]
    for k, text in enumerate(t.body.splitlines()):
        if any(re.search(rf"\b{re.escape(n)}\b", text) for n in names):
            return t.start_line + k, t.start_line + k
    return t.decl_line, t.decl_line


# ---------------------------------------------------------------------- per-path checks


def _to_trace(ix: CodeIndex, r: RawPath, cwe: Optional[str], artifacts, profile: Optional[str]) -> PathTrace:
    steps, guards, gaps = [], [], []
    scopes = (path_resource_scopes(ix, r.hops, r.lines, r.target_end)
              if cwe is None or str(cwe) in AUTHZ_CWES else [None] * len(r.hops))
    for i, (hop, line) in enumerate(zip(r.hops, r.lines)):
        last = i == len(r.hops) - 1
        loc = CodeLocation(file_path=hop.file, start_line=line, end_line=r.target_end if last else line,
                           symbol=hop.qualified)
        steps.append(PathStep(symbol=hop.qualified, location=loc))
        g, gp = hop_guards(ix, hop, r.target_end if last else line, cwe, is_target=last, gap_limit=line,
                           next_hop=None if last else r.hops[i + 1], resource_scope=scopes[i])
        guards += [guard for guard in annotation_guards(ix, hop, cwe) + g if guard not in guards]
        gaps += gp
    # Calls on the flagged lines themselves to code that is not in the snapshot (an interface with no
    # implementation, an external sanitizer): the sink's behaviour is unknown, so the route is not resolved.
    t = r.hops[-1]
    sink_gaps = [str(gap) for c, gap in ix.call_gaps.get(mkey(t), []) if r.lines[-1] <= c.line <= r.target_end
                 and (gap.kind == "NO_IMPLEMENTATION" or _ENCODER_NAME.match(c.name) or _CHECK_NAME.match(c.name))]
    route = route_guards(ix, r.entry, cwe, artifacts, profile)
    guards += route.guards
    gaps += route.gaps
    if path_status_kinds(guards, cwe):
        status = PathStatus.GUARDED
    elif gaps or any(g.status is GuardStatus.UNKNOWN for g in guards):
        status = PathStatus.UNRESOLVED
        if not gaps:
            gaps = [f"{g.name}: {g.reason}" for g in guards if g.status is GuardStatus.UNKNOWN]
    elif sink_gaps:
        status = PathStatus.UNRESOLVED
        gaps = [f"The flagged code calls code that is not in the snapshot: {g}" for g in sink_gaps]
    else:
        status = PathStatus.UNGUARDED
    if status is PathStatus.GUARDED and not any(g.status is GuardStatus.PRESENT for g in guards):
        status = PathStatus.UNRESOLVED
    return PathTrace(entry_point=r.entry.label, entry_kind=r.entry.kind, steps=steps, guards=guards,
                     gaps=gaps, status=status)


def describe(analysis: PathAnalysis) -> str:
    """Plain-text rendering, used in tests, the CLI and the evidence package."""
    out = [analysis.target_note, f"{len(analysis.paths)} route(s) reach the flagged code."]
    for i, p in enumerate(analysis.paths, 1):
        out.append(f"\nRoute {i}: {p.entry_point}  [{p.status.value}]")
        out.append("  " + " → ".join(f"{s.symbol} ({s.location.file_path.rsplit('/', 1)[-1]}:{s.location.start_line})"
                                     for s in p.steps))
        for g in p.guards:
            out.append(f"  guard {g.status.value}: {g.reason}")
        for gap in p.gaps:
            out.append(f"  gap: {gap}")
        if p.status is PathStatus.UNGUARDED:
            out.append("  no check found before the flagged code on this route")
    if analysis.dead_ends:
        out.append("\nReached only from code with no entry point: " + ", ".join(analysis.dead_ends))
    out.extend(f"\n{g}" for g in analysis.gaps)
    return "\n".join(out)
