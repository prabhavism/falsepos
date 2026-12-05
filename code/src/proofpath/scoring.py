"""Plan tasks 6.1-6.3: the two scores, each a receipt of weighted factors and penalties.

Scores are computed from a `Signals` record (plain data extracted once from an investigation),
so "what would flip this" can re-score a changed copy without touching the code again.
Deterministic: same signals and config, same numbers.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from proofpath.engine_config import ENGINE
from proofpath.history import HistoryMatch
from proofpath.models import (Evidence, GuardStatus, PathStatus, PathTrace, RuleFamily, RuleResult, ScoreBreakdown, ScoreFactor,
                              Verification, VerdictLabel)
from proofpath.schemas import FpConfig, RefConfig

# Settings from code/src/data/engine_config.yaml (see the comments there).
PATHLESS_CWES = set(ENGINE.pathless_cwes)
UNCERTAIN = set(ENGINE.uncertain_disqualifiers)
EXPLAINED_BY = dict(ENGINE.explained_by)
GUARD_STRENGTH = dict(ENGINE.guard_strength)
MAX_SUPPORT = ENGINE.max_rule_support


@dataclass
class Signals:
    cwe: Optional[str]
    paths: list[PathTrace]
    targets: list[str]  # qualified names of the flagged method(s)
    rules: list[RuleResult]
    support_weights: dict[str, float]  # rule id -> catalogue support weight
    generic_rules: set[str] = field(default_factory=set)  # rules that apply to every CWE (dead code, test, config)
    primary_rules: set[str] = field(default_factory=set)  # the catalogue's strongest rule(s) for this CWE
    history: list[HistoryMatch] = field(default_factory=list)
    verification: Verification = field(default_factory=Verification)
    path_gaps: list[str] = field(default_factory=list)  # search-level gaps (depth limit)
    citations: list[tuple[str, int, bool]] = field(default_factory=list)  # (file, line, resolves in snapshot)
    sources: set[str] = field(default_factory=set)  # code | configuration | manifest | inventory
    location_found: bool = True
    path_search_truncated: bool = False

    def open_unknowns(self) -> list[str]:
        return sorted({m for r in self.rules for m in r.missing_information} | set(self.all_gaps()))

    @property
    def pathless(self) -> bool:
        return str(self.cwe or "") in PATHLESS_CWES

    def clean(self, r: RuleResult) -> bool:
        return r.matched and not self.live_contradictions(r)

    def in_play(self, r: RuleResult) -> bool:
        """A rule whose hypothesis is actually under consideration for this finding."""
        if r.matched or (r.rule_id not in self.generic_rules and r.requirements_met):
            return True
        return r.rule_id in self.primary_rules and bool(r.contradictions)

    def supporting(self) -> list[RuleResult]:
        return [r for r in self.rules if r.requirements_met and (r.matched or r.rule_id not in self.generic_rules)]

    def live_contradictions(self, r: RuleResult) -> list:
        explained = {ref for ref, rid in EXPLAINED_BY.items()
                     if any(x.rule_id == rid and x.matched and not x.contradictions for x in self.rules)}
        return [c for c in r.contradictions if c.rule_ref not in explained]

    def affected_production_version(self) -> Optional[Evidence]:
        return next((c for r in self.rules if r.rule_id == "FP-DEP-001"
                     for c in r.contradictions if c.rule_ref == "version_matches"), None)

    def request_value_in_sql(self) -> Optional[Evidence]:
        return next((c for r in self.rules if r.rule_id == "FP-SAN-002"
                     for c in r.contradictions if c.rule_ref == "request_value_in_sql"), None)

    def sink_protected(self) -> bool:
        return any(self.clean(r) for r in self.rules if r.family is RuleFamily.SANITIZED_INPUT) or self.not_deployed()

    def not_deployed(self) -> bool:
        """The flagged component is switched off in the deployed profile (FP-CONF-001 clean match)."""
        return any(self.clean(r) for r in self.rules if r.rule_id == "FP-CONF-001")

    def proven_unreachable(self) -> bool:
        return not self.paths and any(self.clean(r) for r in self.rules
                                      if r.family in (RuleFamily.DEAD_CODE, RuleFamily.TEST_ONLY))

    def best_rule(self) -> Optional[RuleResult]:
        scored = [(self.rule_value(r), r.rule_id, r) for r in self.rules if self.in_play(r)]
        best = max(scored, key=lambda x: (x[0], x[1]), default=None)
        return best[2] if best and best[0] > 0 else None

    def rule_value(self, r: RuleResult) -> float:
        scale = self.support_weights.get(r.rule_id, MAX_SUPPORT) / MAX_SUPPORT
        if r.matched:
            return 0.0 if self.live_contradictions(r) else scale
        return round(0.5 * r.strength * scale, 4)

    def unguarded(self) -> list[PathTrace]:
        if self.sink_protected():
            return []
        return [p for p in self.paths if p.status is PathStatus.UNGUARDED]

    def all_gaps(self) -> list[str]:
        return sorted({g for p in self.paths for g in p.gaps} | set(self.path_gaps))

    def contradictions(self, hard_only: bool = False) -> list[tuple[str, int, str]]:
        """Unique pieces of evidence against the false-positive idea (file, line, why).

        Only rules in play count; once the code is proven unreachable, sink-level objections no
        longer apply; hard_only drops facts that are merely unknown (profile, missing classes)."""
        seen: dict[tuple[str, int], str] = {}
        unreachable = self.proven_unreachable()
        for r in self.rules:
            if not self.in_play(r) or (unreachable and r.family not in (RuleFamily.DEAD_CODE, RuleFamily.TEST_ONLY)):
                continue
            for c in self.live_contradictions(r):
                if hard_only and c.rule_ref in UNCERTAIN:
                    continue
                seen.setdefault((c.location.file_path, c.location.start_line or 0), c.explanation)
        if not self.pathless:
            for p in self.unguarded():
                s = p.steps[0].location
                seen.setdefault((s.file_path, s.start_line or 0), f"Route {p.entry_point} has no protection.")
        return [(f, n, why) for (f, n), why in sorted(seen.items())]


def _factor(spec, value: float, why: str) -> ScoreFactor:
    value = round(max(0.0, min(1.0, value)), 4)
    return ScoreFactor(key=spec.key, label=spec.label, weight=spec.weight, value=value,
                       contribution=round(spec.weight * value, 2), explanation=why)


def _penalty(key: str, spec, count: int, why: str) -> ScoreFactor:
    pts = max(spec.cap, spec.per_item * count)
    return ScoreFactor(key=key, label=spec.label, weight=abs(spec.cap), value=min(1.0, count and pts / spec.cap),
                       contribution=round(pts, 2), explanation=why)


def fp_confidence(s: Signals, cfg: FpConfig) -> ScoreBreakdown:
    spec = {f.key: f for f in cfg.factors}
    best = s.best_rule()
    n = len(s.paths)
    guarded = [p for p in s.paths if p.status is PathStatus.GUARDED]
    if s.pathless:
        v = 1.0 if best and s.clean(best) else 0.0
        cov = _factor(spec["path_coverage"], v, "Routes do not decide this kind of weakness; the rule evidence does: "
                      + (f"{best.rule_id} matched with no contradiction." if v else "no rule matched cleanly."))
        strength = (best.strength if best else 0.0) * (0.5 if best and best.contradictions else 1.0)
        gs = _factor(spec["guard_strength"], strength, f"{round(strength * 100)}% of the required evidence for the "
                     f"strongest rule was found" + (" (with contradictions)." if best and best.contradictions else "."))
    elif n and s.sink_protected():
        r = next(r for r in s.rules if s.clean(r) and (r.family is RuleFamily.SANITIZED_INPUT or
                                                       r.rule_id == "FP-CONF-001"))
        cov = _factor(spec["path_coverage"], 1.0, f"The component is not loaded in the deployed profile ({r.rule_id}), "
                      f"so none of its {n} route(s) exist there." if s.not_deployed() else
                      f"The protection is at the flagged code itself ({r.rule_id}), so it covers all {n} route(s).")
        gs = _factor(spec["guard_strength"], r.strength, f"{r.rule_id} found all its required evidence.")
    elif n:
        cov = _factor(spec["path_coverage"], len(guarded) / n, f"{len(guarded)} of {n} route(s) pass a protection "
                      f"that addresses this weakness.")
        per = [1.0 if p.status is PathStatus.GUARDED else
               min(0.3, max((GUARD_STRENGTH.get(g.status, 0.0) for g in p.guards), default=0.0)) for p in s.paths]
        gs = _factor(spec["guard_strength"], sum(per) / n, "Average strength of the best protection on each route "
                     "(full check 100%, partial 30%, unreadable 20%, none 0%).")
    else:
        v = 1.0 if s.proven_unreachable() else 0.0
        cov = _factor(spec["path_coverage"], v, "No route reaches the flagged code, and a rule proves it." if v else
                      "No route was found, but nothing proves the code is unreachable.")
        gs = _factor(spec["guard_strength"], v, "Unreachable code needs no protection." if v else
                     "No protection can be credited without a route.")
    rv = s.rule_value(best) if best else 0.0
    rs = _factor(spec["rule_support"], rv, f"{best.rule_id} ({best.title}): " + (
        "all required evidence found." if best.matched else f"{round(best.strength * 100)}% of required evidence found.")
        if best else "No catalogue rule found its required evidence.")
    lim = 0.0
    if not s.pathless and n and len(guarded) == n and all(
            all(g.location and g.location.symbol not in s.targets for g in p.guards if g.status is GuardStatus.PRESENT)
            for p in guarded):
        lim, why = 1.0, "The protection sits outside the flagged method; a scanner that checks one method at a time " \
                        "cannot see it."
    elif s.proven_unreachable():
        lim, why = 1.0, "The scanner does not check whether the code can be reached."
    elif s.pathless and best and s.clean(best) and any(e.role.value == "CONFIGURATION" for e in best.evidence):
        lim, why = 1.0, "The deciding fact is in configuration or a manifest, which a code scanner does not read."
    else:
        why = "No known scanner blind spot explains this finding."
    sl = _factor(spec["scanner_limitation"], lim, why)
    sup = [h for h in s.history if h.relation == "SUPPORTS" and h.disposition is VerdictLabel.LIKELY_FALSE_POSITIVE]
    hs = _factor(spec["history_support"], 1.0 if sup else 0.0, sup[0].explanation if sup else
                 "No past false-positive case was decided by a detail found here.")
    con = s.contradictions()
    pens = [_penalty("contradiction", cfg.penalties.contradiction, len(con),
                     f"{len(con)} piece(s) of evidence against the false-positive idea" +
                     (f", e.g. {con[0][0]}:{con[0][1]}: {con[0][2]}" if con else ".")),
            _penalty("unresolved_on_path", cfg.penalties.unresolved_on_path, len(s.all_gaps()),
                     f"{len(s.all_gaps())} missing class(es), method(s) or import(s) on the routes.")]
    pens += unverified_penalties(s, cfg)
    return ScoreBreakdown.build("fp_confidence", [cov, gs, rs, sl, hs], [p for p in pens if p.contribution])


def config_sensitive(s: Signals) -> bool:
    """A configuration rule's outcome depends on which profile is deployed."""
    return any(r.family is RuleFamily.NON_EXPLOITABLE_CONFIG and (r.requirements_met or r.disqualifiers_found)
               for r in s.rules)


def unverified_penalties(s: Signals, cfg: FpConfig) -> list[ScoreFactor]:
    """Plan task 6.3: every scan detail that could not be confirmed lowers confidence."""
    spec = cfg.penalties.unverified
    out = []
    for key in Verification.CHECKS:
        state = getattr(s.verification, key)
        if state is True:
            continue
        item = spec.items[key]
        pts = item.points
        if key == "deployment_profile" and config_sensitive(s):
            pts = spec.deployment_profile_when_config_rule
        note = s.verification.notes.get(key, "could not be checked" if state is None else "does not match")
        out.append(ScoreFactor(key=f"unverified_{key}", label=item.label, weight=abs(pts), value=1.0,
                               contribution=pts, explanation=f"{item.label}: {note}."))
    return out


def ref_score(s: Signals, cfg: RefConfig) -> ScoreBreakdown:
    spec = {f.key: f for f in cfg.factors}
    ok = [c for c in s.citations if c[2]]
    bad = [c for c in s.citations if not c[2]]
    cr = _factor(spec["citations_resolve"], len(ok) / len(s.citations) if s.citations else 0.0,
                 f"{len(ok)} of {len(s.citations)} cited file:line references exist in the snapshot.")
    n = len(s.paths)
    if n:
        full = [p for p in s.paths if not p.gaps]
        pc = _factor(spec["path_complete"], len(full) / n, f"{len(full)} of {n} route(s) traced with no missing code.")
    elif s.proven_unreachable():
        pc = _factor(spec["path_complete"], 1.0, "Every caller was followed; none starts at an entry point.")
    elif s.pathless and s.location_found:
        pc = _factor(spec["path_complete"], 1.0, "Routes do not decide this weakness; the flagged lines were found.")
    else:
        pc = _factor(spec["path_complete"], 0.0, "No route could be traced to the flagged code.")
    ep = n > 0 or s.proven_unreachable() or s.pathless
    ef = _factor(spec["entry_point_identified"], 1.0 if ep else 0.0,
                 f"{n} entry point(s) found." if n else ("Shown that no entry point exists." if s.proven_unreachable()
                 else "Not needed for this weakness." if s.pathless else "No entry point found and none ruled out."))
    ev = _factor(spec["evidence_variety"], min(1.0, len(s.sources) / 3),
                 f"Evidence comes from: {', '.join(sorted(s.sources)) or 'nothing'}.")
    checks = Verification.CHECKS
    passed = [c for c in checks if getattr(s.verification, c) is True]
    cv = _factor(spec["context_verified"], len(passed) / len(checks),
                 f"{len(passed)} of {len(checks)} checks passed: " + ", ".join(
                     f"{c.replace('_', ' ')} {'yes' if getattr(s.verification, c) is True else 'no'}" for c in checks))
    unk = s.open_unknowns()
    pens = [_penalty("open_unknown", cfg.penalties["open_unknown"], len(unk),
                     f"{len(unk)} open question(s)" + (f", e.g. {unk[0]}" if unk else ".")),
            _penalty("unresolved_citation", cfg.penalties["unresolved_citation"], len(bad),
                     f"{len(bad)} citation(s) do not resolve" + (f": {bad[0][0]}:{bad[0][1]}" if bad else "."))]
    return ScoreBreakdown.build("reference", [cr, pc, ef, ev, cv], [p for p in pens if p.contribution])


def primary_rules(catalogue, cwe: Optional[str]) -> set[str]:
    specific = [r for r in catalogue.rules if r.applies_to(cwe) and "*" not in r.applies_to_cwe]
    top = max((r.weights.support for r in specific), default=None)
    return {r.id for r in specific if r.weights.support == top}


def signals_from(inv, rule_results: list[RuleResult], history: list[HistoryMatch], catalogue) -> Signals:
    paths = list(inv.paths.paths) if inv.paths else []
    locs = [e.location for r in rule_results for e in [*r.evidence, *r.contradictions]]
    locs += [x.location for p in paths for x in [*p.steps, *p.guards] if x.location]
    kinds = inv.artifacts.files if inv.artifacts else {}
    citations, sources = [], set()
    for loc in {(l.file_path, l.start_line or 1, l.end_line or l.start_line or 1) for l in locs}:
        count = inv.snapshot.line_count(loc[0]) if inv.snapshot else None
        citations.append((loc[0], loc[1], count is not None and 1 <= loc[1] <= loc[2] <= count))
        sources.add({"config": "configuration", "manifest": "manifest"}.get(kinds.get(loc[0], ""), "code"))
    if inv.enriched.context is not None and any("Inventory" in a for r in rule_results for a in r.assumptions):
        sources.add("inventory")
    on_route = {x.location.file_path for p in paths for x in p.steps if x.location} | {inv.file}
    gaps = list(inv.paths.gaps) if inv.paths else []
    if inv.index:
        gaps += sorted({f"{g.symbol} is imported by {g.file} but is not in the snapshot" for g in inv.index.gaps
                        if g.kind == "MISSING_IMPORT" and g.file in on_route
                        and not any(g.symbol in x for p in paths for x in p.gaps)})
    return Signals(cwe=inv.cwe, paths=paths, targets=[m.qualified for m in inv.targets], rules=rule_results,
                   support_weights={r.id: r.weights.support for r in catalogue.rules},
                   generic_rules={r.id for r in catalogue.rules if "*" in r.applies_to_cwe},
                   primary_rules=primary_rules(catalogue, inv.cwe), history=history,
                   verification=inv.enriched.verification, path_gaps=gaps,
                   citations=sorted(citations), sources=sources, location_found=bool(inv.location.in_range),
                   path_search_truncated=bool(inv.paths and inv.paths.truncated))
