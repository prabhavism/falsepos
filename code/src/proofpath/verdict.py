"""Plan tasks 6.4-6.8: classification, proof, "what would flip this", devil's advocate, seal.

The system recommends; it never closes anything (rule 8). Every verdict carries one plain
sentence saying why and one saying what would change it.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from proofpath.guards import AUTHZ_CWES
from proofpath.models import (CodeLocation, Evidence, EvidenceRole, GuardKind, GuardStatus, PathStatus, ScoreBreakdown, Stance, Verification,
                              VerdictLabel)
from proofpath.schemas import FpThresholds
from proofpath.scoring import Signals


@dataclass(frozen=True)
class Decision:
    label: VerdictLabel
    guard_triggered: bool
    basis: str  # guard | proven_fp | unguarded_route | contradicted | mixed | open_gap | middle


def valid_proof(s: Signals) -> Optional[str]:
    """Concrete proof the finding is real: a fully resolved unguarded route, or (for weaknesses
    decided by rule evidence) contradicting evidence with nothing supporting the false-positive idea."""
    if not s.pathless:
        if s.cwe == "89" and any(r.rule_id == "FP-SAN-002" and r.missing_information for r in s.rules):
            return None
        return "unguarded_route" if s.unguarded() else None
    return "contradicted" if s.contradictions(hard_only=True) and not s.supporting() else None


def classify(s: Signals, fp: ScoreBreakdown, ref: ScoreBreakdown, th: FpThresholds) -> Decision:
    if s.affected_production_version():
        return Decision(VerdictLabel.LIKELY_VALID, False, "affected_production_version")
    if s.request_value_in_sql() and not (s.not_deployed() or s.proven_unreachable()):
        return Decision(VerdictLabel.LIKELY_VALID, False, "request_value_in_sql")
    if fp.total >= th.guard.high_fp_confidence and ref.total < th.guard.low_reference_score:
        return Decision(VerdictLabel.NEEDS_MANUAL_REVIEW, True, "guard")
    lfp = th.likely_false_positive
    # Hard evidence against the false-positive idea (e.g. user input joined into SQL text) vetoes a
    # false-positive call, however high the score: the finding goes to a person or is called valid.
    authorization_covered = (s.cwe not in AUTHZ_CWES or s.not_deployed() or
                             (not s.path_search_truncated and all(p.status is PathStatus.GUARDED for p in s.paths)))
    if fp.total >= lfp.min_fp_confidence and ref.total >= lfp.min_reference_score and \
            (s.pathless or not s.unguarded()) and not s.contradictions(hard_only=True) and authorization_covered:
        return Decision(VerdictLabel.LIKELY_FALSE_POSITIVE, False, "proven_fp")
    proof = valid_proof(s)
    lv = th.likely_valid
    if fp.total <= lv.max_fp_confidence and (proof or not lv.requires_unguarded_resolved_path):
        return Decision(VerdictLabel.LIKELY_VALID, False, proof or "low_confidence")
    support = bool(s.supporting()) or any(p.status is PathStatus.GUARDED for p in s.paths)
    if s.contradictions(hard_only=True) and support:
        return Decision(VerdictLabel.NEEDS_MANUAL_REVIEW, False, "mixed")
    if s.open_unknowns():
        return Decision(VerdictLabel.NEEDS_MANUAL_REVIEW, False, "open_gap")
    return Decision(VerdictLabel.NEEDS_MANUAL_REVIEW, False, "middle")


# ---------------------------------------------------------------------- 6.5 proof and plain sentences


def _where(loc) -> str:
    return f"{loc.file_path.rsplit('/', 1)[-1]}:{loc.start_line}" if loc and loc.start_line else \
        (loc.file_path if loc else "?")


def _guard_of(p, cwe):
    from proofpath.guards import path_status_kinds
    return next(iter(path_status_kinds(p.guards, cwe) or [g for g in p.guards if g.status.value == "PRESENT"]), None)


def _route_proof(s: Signals) -> bool:
    return bool(s.paths) and not s.pathless and not s.sink_protected() and all(_guard_of(p, s.cwe) for p in s.paths)


def proof_text(s: Signals, d: Decision) -> str:
    best = s.best_rule()
    if d.label is VerdictLabel.LIKELY_FALSE_POSITIVE:
        if _route_proof(s):
            parts = [f"{p.entry_point} passes {_guard_of(p, s.cwe).name} ({_where(_guard_of(p, s.cwe).location)})"
                     for p in s.paths]
            return f"All {len(s.paths)} route(s) pass a protection: " + "; ".join(parts) + "."
        if s.proven_unreachable():
            r = next(r for r in s.rules if s.clean(r) and r.family.value in ("DEAD_CODE", "TEST_ONLY"))
            return f"{r.rule_id}: {r.summary}"
        return f"{best.rule_id}: " + "; ".join(f"{e.explanation} ({_where(e.location)})" for e in best.evidence)
    if d.label is VerdictLabel.LIKELY_VALID:
        if d.basis in ("affected_production_version", "request_value_in_sql"):
            evidence = (s.affected_production_version() if d.basis == "affected_production_version"
                        else s.request_value_in_sql())
            return f"{evidence.explanation} ({_where(evidence.location)})"
        if d.basis == "unguarded_route":
            p = s.unguarded()[0]
            chain = " → ".join(f"{st.symbol} ({_where(st.location)})" for st in p.steps)
            return f"Unguarded route {p.entry_point}: {chain}. No effective check for the reported weakness " \
                   f"was verified before the flagged line."
        con = s.contradictions()
        return "Evidence against a false positive: " + "; ".join(f"{why} ({f.rsplit('/', 1)[-1]}:{n})"
                                                               for f, n, why in con[:3])
    gap = named_gap(s)
    return f"Named gap: {gap}" if gap else "Named gap: the evidence found points both ways and does not settle it."


def named_gap(s: Signals) -> Optional[str]:
    gaps = s.all_gaps()
    if gaps:
        return gaps[0]
    unknown = s.open_unknowns()
    if unknown:
        return unknown[0]
    return None


def why_sentence(s: Signals, d: Decision, fp: ScoreBreakdown, ref: ScoreBreakdown) -> str:
    best = s.best_rule()
    if d.basis == "guard":
        return (f"The case for a false positive looks strong ({fp.total:.0f}/100), but the evidence behind it is too "
                f"thin to rely on ({ref.total:.0f}/100), so a person must check it.")
    if d.basis == "proven_fp":
        if _route_proof(s):
            names = sorted({_guard_of(p, s.cwe).name for p in s.paths})
            return f"Every route into the flagged code ({len(s.paths)}) passes {', '.join(names)} first, so the " \
                   f"scanner's concern is handled before this line."
        if s.proven_unreachable():
            return "Nothing in the application can reach the flagged code, so it cannot be exploited as it stands."
        return f"{best.summary.rstrip('.')}, which is what rule {best.rule_id} requires."
    if d.basis == "unguarded_route":
        p = s.unguarded()[0]
        mismatch = next((g.reason for g in p.guards if g.kind is GuardKind.AUTHORIZATION
                         and g.status is GuardStatus.INSUFFICIENT and "flagged access uses" in g.reason), None)
        if mismatch:
            return f"The route {p.entry_point} reaches the flagged code without authorization for this record. {mismatch}"
        others = len(s.paths) - 1
        return f"The route {p.entry_point} reaches the flagged code without a verified effective check" + \
            (f", even though {others} other route(s) are checked." if others and any(
                q.status is PathStatus.GUARDED for q in s.paths) else ".")
    if d.basis == "affected_production_version":
        return s.affected_production_version().explanation
    if d.basis == "request_value_in_sql":
        return s.request_value_in_sql().explanation
    if d.basis in ("contradicted", "low_confidence"):
        con = s.contradictions(hard_only=True) or s.contradictions()
        return (con[0][2].rstrip(".") + ", and nothing found supports the false-positive idea.") if con else \
            "No evidence supports the false-positive idea."
    if d.basis == "mixed":
        sup = next(iter(s.supporting()), None)
        con = s.contradictions(hard_only=True)
        good = (f"{sup.rule_id} found part of its evidence" if sup else "some routes are protected")
        return f"The evidence points both ways: {good}, but {con[0][2][0].lower()}{con[0][2][1:].rstrip('.')}."
    gap = named_gap(s)
    if gap:
        return f"The answer depends on something the snapshot does not contain: {gap.rstrip('.')}."
    return "Neither side has enough evidence to decide; the scores sit between the thresholds."


@dataclass
class Analysis:
    verdict: "Verdict"
    investigation: object
    signals: Signals
    history: list
    decision: Decision


def analyse(ws, finding, fp_cfg=None, ref_cfg=None) -> Analysis:
    """Run the whole deterministic pipeline for one finding."""
    from proofpath.history import compare_history, look_alikes
    from proofpath.models import Verdict
    from proofpath.rules import run_rules
    from proofpath.schemas import load_fp_config, load_ref_config
    from proofpath.scoring import fp_confidence, ref_score, signals_from
    from proofpath.seal import seal, seal_parts

    fp_cfg = fp_cfg or load_fp_config()
    ref_cfg = ref_cfg or load_ref_config()
    try:
        inv = ws.investigate(finding)
        rr = run_rules(inv, ws.catalogue)
        hist = compare_history(inv.cwe, rr)
        s = signals_from(inv, rr, hist, ws.catalogue)
        fp, ref = fp_confidence(s, fp_cfg), ref_score(s, ref_cfg)
    except Exception as e:  # never crash on one finding: it goes to a person, with the reason
        return _failed_analysis(finding, e)
    d = classify(s, fp, ref, fp_cfg.thresholds)
    uncovered = no_rule_for(ws.catalogue, inv.cwe)
    if uncovered:
        d = Decision(VerdictLabel.NEEDS_MANUAL_REVIEW, False, "no_rule")
    th = fp_cfg.thresholds
    v = Verdict(finding_id=finding.finding_id, label=d.label,
                why=uncovered or why_sentence(s, d, fp, ref),
                what_would_change=("Adding a catalogue rule for this weakness would let the engine judge it."
                                   if uncovered else flip_sentence(s, d, fp_cfg, ref_cfg, fp, ref)),
                proof=uncovered or proof_text(s, d),
                fp_confidence=fp, reference=ref, guard_triggered=d.guard_triggered,
                thresholds={"likely_false_positive.min_fp_confidence": th.likely_false_positive.min_fp_confidence,
                            "likely_false_positive.min_reference_score": th.likely_false_positive.min_reference_score,
                            "likely_valid.max_fp_confidence": th.likely_valid.max_fp_confidence,
                            "guard.high_fp_confidence": th.guard.high_fp_confidence,
                            "guard.low_reference_score": th.guard.low_reference_score},
                paths=s.paths, rule_results=rr,
                missing_information=([uncovered] if uncovered else []) + s.open_unknowns(),
                assumptions=sorted({a for r in rr if r.matched or r.requirements_met for a in r.assumptions}),
                devils_advocate=devils_advocate(s, d, fp, inv.enriched.context),
                seal=seal(seal_parts(inv, ws.catalogue, fp_cfg, ref_cfg)),
                change_conditions=_no_rule_condition(uncovered) if uncovered else
                change_conditions(s, d, fp_cfg, ref_cfg),
                look_alikes=look_alikes(inv.cwe, rr))
    return Analysis(v, inv, s, hist, d)


NO_RULE_NOTE = "no rule for this weakness"


def no_rule_for(catalogue, cwe) -> Optional[str]:
    """A note when no catalogue rule is written for this weakness (rules for every CWE do not count)."""
    c = str(cwe or "").removeprefix("CWE-")
    if any(c in r.applies_to_cwe for r in catalogue.rules):
        return None
    return (f"{NO_RULE_NOTE.capitalize()} (CWE-{c or 'unknown'}): the catalogue has no rule written for it, "
            f"so the engine cannot judge it and a person must review it.")


def _no_rule_condition(note: str) -> list:
    from proofpath.models import ChangeCondition
    return [ChangeCondition(kind="missing_rule", evidence=note, if_resolved="Adding a catalogue rule for this "
                            "weakness would let the engine judge it; the verdict it would reach cannot be told now.")]


def _failed_analysis(finding, err: Exception) -> "Analysis":
    """The analysis could not run for this finding: recommend manual review and say why."""
    from proofpath.models import ChangeCondition, ScoreBreakdown, Verdict

    why = (f"The analysis could not run for this finding ({type(err).__name__}: {err}), so a person must review "
           f"it.")
    v = Verdict(finding_id=finding.finding_id, label=VerdictLabel.NEEDS_MANUAL_REVIEW, why=why,
                what_would_change="Fixing the analysis error would let the engine judge this finding.", proof=why,
                fp_confidence=ScoreBreakdown.build("fp_confidence", []),
                reference=ScoreBreakdown.build("reference", []), missing_information=[why],
                change_conditions=[ChangeCondition(kind="analysis_error", evidence=why, if_resolved=(
                    "Fixing the analysis error would let the engine judge this finding; the verdict it would "
                    "reach cannot be told now."))])
    return Analysis(v, None, None, [], Decision(VerdictLabel.NEEDS_MANUAL_REVIEW, False, "analysis_error"))


# ---------------------------------------------------------------------- 6.6 what would flip this


@dataclass
class Flip:
    fact: str  # the one fact
    label_after: VerdictLabel
    fp_before: float
    fp_after: float
    ref_before: float
    ref_after: float
    alternative: Optional["Flip"] = None  # for a gap: what happens if the fact goes the other way

    def sentence(self, label: VerdictLabel) -> str:
        def one(f: "Flip") -> str:
            change = "would not change the verdict" if f.label_after is label else \
                f"would make it {f.label_after.plain_label.lower()}"
            return (f"{f.fact} {change} (FP confidence {f.fp_before:.0f} → {f.fp_after:.0f}, "
                    f"evidence quality {f.ref_before:.0f} → {f.ref_after:.0f})")
        text = one(self)
        if self.alternative:
            text += f"; {one(self.alternative)}"
        return text[0].upper() + text[1:] + "."


def _hypothetical_guard(step):
    from proofpath.models import GuardKind, GuardResult, GuardStatus
    return GuardResult(name="(hypothetical) access check", kind=GuardKind.AUTHORIZATION, status=GuardStatus.PRESENT,
                       location=step.location, reason="Hypothetical check added for the what-if.")


def _rescore(s: Signals, fp_cfg, ref_cfg, **changes) -> tuple[Signals, ScoreBreakdown, ScoreBreakdown, Decision]:
    from dataclasses import replace
    from proofpath.scoring import fp_confidence, ref_score
    s2 = replace(s, **changes)
    fp, ref = fp_confidence(s2, fp_cfg), ref_score(s2, ref_cfg)
    return s2, fp, ref, classify(s2, fp, ref, fp_cfg.thresholds)


def _without(rules, keep):
    return [r.model_copy(update={"contradictions": [c for c in r.contradictions if keep(c)]}) for r in rules]


def _drop_contradiction(s: Signals, f0: str, n0: int) -> list:
    """The rules as they would be if the problem at (f0, n0) were fixed."""
    rules = []
    for r in _without(s.rules, lambda c: (c.location.file_path, c.location.start_line or 0) != (f0, n0)):
        if len(r.contradictions) < len(next(x for x in s.rules if x.rule_id == r.rule_id).contradictions) \
                and r.requirements_met:  # the removed problem was what blocked this rule
            ev = Evidence(role=EvidenceRole.CONTEXT, stance=Stance.SUPPORTS_FP, location=CodeLocation(
                file_path=f0, start_line=n0 or None), explanation="Hypothetical: the problem is fixed.")
            r = r.model_copy(update={"matched": True, "strength": 1.0, "evidence": [*r.evidence, ev]})
        rules.append(r)
    return rules


def change_conditions(s: Signals, d: Decision, fp_cfg, ref_cfg) -> list:
    """Step 4: each missing or contradicting piece of evidence, and what settling it alone would do.

    Reuses the what-if rescoring above (no new scoring): one item is settled at a time."""
    from proofpath.models import ChangeCondition

    out = []
    fp, ref = _rescore(s, fp_cfg, ref_cfg)[1:3]

    def effect(**changes):
        _, fp2, ref2, d2 = _rescore(s, fp_cfg, ref_cfg, **changes)
        return d2.label, fp2.total, ref2.total

    def sentence(start: str, label_after: VerdictLabel, fp2: float, ref2: float) -> str:
        tail = "would not change the verdict" if label_after is d.label else \
            f"would make it {label_after.plain_label.lower()}"
        return (f"{start} {tail} (FP confidence {fp.total:.0f} → {fp2:.0f}, "
                f"evidence quality {ref.total:.0f} → {ref2:.0f}).")

    for f0, n0, why in s.contradictions():
        rids = sorted({r.rule_id for r in s.rules for c in s.live_contradictions(r)
                       if (c.location.file_path, c.location.start_line or 0) == (f0, n0)})
        rules = _drop_contradiction(s, f0, n0)
        unguarded = [p for p in s.unguarded() if (p.steps[0].location.file_path,
                                                  p.steps[0].location.start_line or 0) == (f0, n0)]
        paths = [p.model_copy(update={"status": PathStatus.GUARDED,
                                      "guards": [*p.guards, _hypothetical_guard(p.steps[-1])]})
                 if p in unguarded else p for p in s.paths]
        label, fp2, ref2 = effect(rules=rules, paths=paths)
        out.append(ChangeCondition(
            kind="contradicting_evidence", evidence=why, file_path=f0, line=n0 or None, rule_ids=rids,
            if_resolved=sentence(f"Showing this is wrong, or fixing it at {f0.rsplit('/', 1)[-1]}:{n0},", label,
                                 fp2, ref2),
            label_after=label, fp_confidence_after=fp2, reference_after=ref2, changes_verdict=label is not d.label))
    gaps = set(s.all_gaps())
    for item in s.open_unknowns():
        rids = sorted(r.rule_id for r in s.rules if item in r.missing_information)
        rules = [r.model_copy(update={"missing_information": [m for m in r.missing_information if m != item]})
                 if item in r.missing_information else r for r in s.rules]
        paths = [p.model_copy(update={"gaps": [g for g in p.gaps if g != item]}) if item in p.gaps else p
                 for p in s.paths]
        label, fp2, ref2 = effect(rules=rules, paths=paths, path_gaps=[g for g in s.path_gaps if g != item])
        out.append(ChangeCondition(
            kind="missing_evidence", evidence=item, rule_ids=rids,
            if_resolved=sentence("Supplying this " + ("missing code" if item in gaps else "information"), label, fp2,
                                 ref2),
            label_after=label, fp_confidence_after=fp2, reference_after=ref2, changes_verdict=label is not d.label))
    if not any(c.changes_verdict for c in out):  # nothing on record flips it: add the engine's own what-if
        f = what_would_flip(s, d, fp, ref, fp_cfg, ref_cfg)
        out.append(ChangeCondition(
            kind="hypothetical", evidence=f.fact[0].upper() + f.fact[1:], if_resolved=f.sentence(d.label),
            label_after=f.label_after, fp_confidence_after=f.fp_after, reference_after=f.ref_after,
            changes_verdict=f.label_after is not d.label))
    return out


def what_would_flip(s: Signals, d: Decision, fp: ScoreBreakdown, ref: ScoreBreakdown, fp_cfg, ref_cfg) -> Flip:
    from proofpath.models import GuardStatus
    from proofpath.scoring import UNCERTAIN

    def flip(fact, **changes) -> Flip:
        _, fp2, ref2, d2 = _rescore(s, fp_cfg, ref_cfg, **changes)
        return Flip(fact, d2.label, fp.total, fp2.total, ref.total, ref2.total)

    if d.basis == "affected_production_version":
        evidence = s.affected_production_version()
        rules = _without(s.rules, lambda c: c != evidence)
        return flip(f"Evidence that the affected version at {_where(evidence.location)} is absent from the "
                    "production build", rules=rules)
    if d.basis == "request_value_in_sql":
        return flip("Evidence that the query binds the request value separately",
                    rules=_without(s.rules, lambda c: c.rule_ref != "request_value_in_sql"))
    if d.basis == "unguarded_route":
        bad = s.unguarded()
        starts = {(p.steps[0].location.file_path, p.steps[0].location.start_line) for p in bad}
        paths = [p.model_copy(update={"status": PathStatus.GUARDED, "guards": [*p.guards, _hypothetical_guard(p.steps[-1])]})
                 if p in bad else p for p in s.paths]
        rules = _without(s.rules, lambda c: (c.location.file_path, c.location.start_line) not in starts)
        where = " and ".join(p.entry_point for p in bad)
        return flip(f"Adding an access check on {where} before the flagged line", paths=paths, rules=rules)
    if d.label is VerdictLabel.LIKELY_FALSE_POSITIVE:
        if s.paths and not s.pathless and not s.sink_protected():
            p0 = s.paths[0]
            extra = p0.model_copy(update={"entry_point": p0.entry_point + " (new route)", "status": PathStatus.UNGUARDED,
                                          "guards": [], "gaps": []})
            return flip("A new route into the flagged code that skips the protection", paths=[*s.paths, extra])
        best = s.best_rule()
        ev = best.evidence[0]
        con = ev.model_copy(update={"stance": ev.stance.CONTRADICTS_FP, "rule_ref": "hypothetical",
                                    "explanation": "Hypothetical contradicting fact."})
        rules = [r.model_copy(update={"contradictions": [*r.contradictions, con]}) if r is best else r for r in s.rules]
        return flip(f"Evidence that breaks {best.rule_id} ({best.title.lower()})", rules=rules)
    if d.basis == "contradicted" or d.basis == "mixed":
        hard = s.contradictions(hard_only=True) or s.contradictions()
        f0, n0, why = hard[0]
        rules = _drop_contradiction(s, f0, n0)
        return flip(f"Removing the problem at {f0.rsplit('/', 1)[-1]}:{n0} ({why[0].lower()}{why[1:].rstrip('.')})",
                    rules=rules)
    gap = named_gap(s)
    if gap:
        unknown = any(g.status is GuardStatus.UNKNOWN for p in s.paths for g in p.guards)
        cleared = [r.model_copy(update={"missing_information": [], "contradictions":
                                        [c for c in r.contradictions if c.rule_ref not in UNCERTAIN]}) for r in s.rules]

        def resolve(protects: bool):
            out = []
            for p in s.paths:
                g = [x.model_copy(update={"status": GuardStatus.PRESENT if protects else GuardStatus.ABSENT})
                     if x.status is GuardStatus.UNKNOWN else x for x in p.guards]
                status = PathStatus.GUARDED if protects and p.status is PathStatus.UNRESOLVED else \
                    (PathStatus.UNGUARDED if p.status is PathStatus.UNRESOLVED else p.status)
                if status is PathStatus.GUARDED and not any(x.status is GuardStatus.PRESENT for x in g):
                    g.append(_hypothetical_guard(p.steps[-1]))
                out.append(p.model_copy(update={"guards": g, "gaps": [], "status": status}))
            return out
        subject = next((g.name for p in s.paths for g in p.guards if g.status is GuardStatus.UNKNOWN), None)
        if subject and subject.startswith(("requestMatchers", "anyRequest")):
            subject = "the security setting that decides this route"
        subject = subject or gap.split(" is ")[0].split(" (")[0].rstrip(".")
        yes = flip(f"if {subject} {'blocks unauthorised requests' if unknown else 'turns out to be harmless'}, that",
                   paths=resolve(True), rules=cleared, path_gaps=[])
        yes.alternative = flip("if it does not, that", paths=resolve(False), rules=cleared, path_gaps=[])
        return yes
    best = s.best_rule()
    if best:
        return flip(f"Finding the rest of the evidence for {best.rule_id} ({best.title.lower()})",
                    rules=[r.model_copy(update={"matched": True, "strength": 1.0}) if r is best and r.evidence else r
                           for r in s.rules])
    return Flip("One more piece of code, configuration or inventory evidence either way", d.label, fp.total, fp.total,
                ref.total, ref.total)


# ---------------------------------------------------------------------- 6.7 devil's advocate


def _case_for_valid(s: Signals) -> str:
    con = s.contradictions()
    if con:
        return f"{con[0][2].rstrip('.')} ({con[0][0].rsplit('/', 1)[-1]}:{con[0][1]})."
    bad = [c for c in Verification.CHECKS if getattr(s.verification, c) is not True]
    if bad:
        note = s.verification.notes.get(bad[0], "could not be confirmed")
        return f"The scan's {bad[0].replace('_', ' ')} {note.rstrip('.')}, so the code reviewed may not be the code " \
               f"that was scanned."
    best = s.best_rule()
    if best and best.assumptions:
        return f"The verdict rests on an assumption that was not checked: {best.assumptions[0].rstrip('.')}."
    return "A route the call graph cannot see (reflection, a framework callback, code outside the snapshot) " \
           "could still reach the flagged line."


def _case_for_fp(s: Signals, ctx) -> str:
    from proofpath.models import GuardStatus
    guarded = [p for p in s.paths if p.status is PathStatus.GUARDED]
    if guarded and s.paths:
        g = _guard_of(guarded[0], s.cwe)
        return f"{len(guarded)} of {len(s.paths)} route(s) are checked by {g.name}; if the other route is never used " \
               f"in practice, nobody can exploit it."
    weak = next((g for p in s.paths for g in p.guards if g.status is GuardStatus.INSUFFICIENT), None)
    if weak:
        return f"There is some protection: {weak.reason[0].lower()}{weak.reason[1:].rstrip('.')}."
    sup = next(iter(s.supporting()), None)
    if sup:
        return f"{sup.rule_id} found part of its evidence ({', '.join(sup.requirements_met)})."
    if ctx and ctx.internet_exposure and "internet" not in ctx.internet_exposure.lower():
        return f"The inventory says the application is {ctx.internet_exposure} ({ctx.hosting_zone or 'zone unknown'}), " \
               f"which limits who could reach it, though it does not remove the defect."
    return "A control outside the snapshot (an API gateway or firewall rule) might block the route; nothing in the " \
           "snapshot shows one."


def devils_advocate(s: Signals, d: Decision, fp: ScoreBreakdown, ctx=None) -> str:
    if d.label is VerdictLabel.LIKELY_FALSE_POSITIVE:
        return "Case for likely valid: " + _case_for_valid(s)
    if d.label is VerdictLabel.LIKELY_VALID:
        return "Case for likely false positive: " + _case_for_fp(s, ctx)
    if fp.total >= 50:
        return "Case for deciding now (likely false positive): " + _case_for_fp(s, ctx)
    return "Case for deciding now (likely valid): " + _case_for_valid(s)


def flip_sentence(s: Signals, d: Decision, fp_cfg, ref_cfg, fp=None, ref=None) -> str:
    return what_would_flip(s, d, fp, ref, fp_cfg, ref_cfg).sentence(d.label)
