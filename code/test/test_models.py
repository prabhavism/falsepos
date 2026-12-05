from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from proofpath.models import (
    GENESIS_HASH,
    AppContext,
    AuditEvent,
    CodeLocation,
    EntryPointKind,
    Evidence,
    EvidenceRole,
    Finding,
    GuardKind,
    GuardResult,
    GuardStatus,
    PathStatus,
    PathStep,
    PathTrace,
    Review,
    ReviewAction,
    RuleFamily,
    RuleResult,
    ScoreBreakdown,
    ScoreFactor,
    Severity,
    Stance,
    Verdict,
    VerdictLabel,
    Verification,
)

NOW = datetime(2026, 12, 4, 12, 0, tzinfo=timezone.utc)
LOC = CodeLocation(file_path="Svc.java", start_line=10, end_line=12)


# ---------------------------------------------------------------- CodeLocation


def test_location_formats_as_file_and_range():
    assert str(LOC) == "Svc.java:10-12"
    assert str(CodeLocation(file_path="A.java", start_line=5)) == "A.java:5"
    assert str(CodeLocation(file_path="A.java")) == "A.java"


@pytest.mark.parametrize(
    "kwargs",
    [
        {"file_path": "A.java", "start_line": 9, "end_line": 3},
        {"file_path": "A.java", "start_line": 0},
        {"file_path": "A.java", "end_line": 4},
        {"file_path": "  "},
    ],
)
def test_location_rejects_bad_ranges(kwargs):
    with pytest.raises(ValidationError):
        CodeLocation(**kwargs)


# ---------------------------------------------------------------- Finding


def test_finding_normalises_cwe_severity_confidence():
    f = Finding(finding_id="F-1", cwe="CWE-862", severity="high", scanner_confidence="MEDIUM")
    assert f.cwe == "862"
    assert f.severity is Severity.HIGH
    assert f.scanner_confidence.value == "medium"


def test_finding_missing_fields_stay_empty():
    f = Finding(finding_id="F-2")
    assert f.file_path is None and f.severity is None and f.location is None
    assert f.duplicate_key is None


def test_finding_rejects_bad_cwe_and_empty_id():
    with pytest.raises(ValidationError):
        Finding(finding_id="F-3", cwe="sql")
    with pytest.raises(ValidationError):
        Finding(finding_id=" ")


def test_finding_duplicate_key_uses_cwe_file_and_range():
    a = Finding(finding_id="A", cwe="89", file_path="R.java", line_number=22, end_line=25)
    b = Finding(finding_id="B", cwe="CWE-89", file_path="R.java", line_number=22, end_line=25)
    assert a.duplicate_key == b.duplicate_key
    assert str(a.location) == "R.java:22-25"


def test_severity_rank_orders_for_sorting():
    assert Severity.CRITICAL.rank > Severity.HIGH.rank > Severity.MEDIUM.rank > Severity.LOW.rank


# ---------------------------------------------------------------- Verdict labels


def test_verdict_labels_have_plain_text_colours_and_official_mapping():
    assert VerdictLabel.LIKELY_FALSE_POSITIVE.colour == "green"
    assert VerdictLabel.NEEDS_MANUAL_REVIEW.colour == "amber"
    assert VerdictLabel.LIKELY_VALID.colour == "red"
    assert VerdictLabel.NEEDS_MANUAL_REVIEW.plain_label == "Needs review"
    for label in VerdictLabel:
        assert VerdictLabel.from_any(label.official_value) is label
        assert VerdictLabel.from_any(label.value) is label


# ---------------------------------------------------------------- Context + verification


def test_app_context_allows_incomplete_records():
    ctx = AppContext(app_id="APP-1")
    assert ctx.internet_exposure is None and ctx.trust_boundaries == []


def test_verification_lists_everything_not_confirmed():
    v = Verification(commit=True, branch=False, inventory_record=True)
    assert v.unverified() == ["branch", "deployment_profile", "scanner_location"]
    assert Verification(
        commit=True, branch=True, deployment_profile=True, inventory_record=True, scanner_location=True
    ).unverified() == []


# ---------------------------------------------------------------- Guards + paths


def _guard(status=GuardStatus.PRESENT):
    return GuardResult(name="Policy.check", kind=GuardKind.AUTHORIZATION, status=status, location=LOC, reason="r")


def test_present_guard_must_cite_location():
    with pytest.raises(ValidationError):
        GuardResult(name="X", kind=GuardKind.AUTHORIZATION, status=GuardStatus.PRESENT, reason="r")
    # Absent/unknown guards have nothing to cite.
    GuardResult(name="X", kind=GuardKind.AUTHORIZATION, status=GuardStatus.ABSENT, reason="none found")


def test_path_arrow_chain_and_guarded_status():
    p = PathTrace(
        entry_point="GET /x",
        entry_kind=EntryPointKind.HTTP_ENDPOINT,
        steps=[PathStep(symbol="Ctl.get"), PathStep(symbol="Svc.load"), PathStep(symbol="Repo.find")],
        guards=[_guard()],
        status=PathStatus.GUARDED,
    )
    assert p.arrow_chain() == "Ctl.get → Svc.load → Repo.find"


def test_guarded_path_needs_a_present_guard():
    with pytest.raises(ValidationError):
        PathTrace(
            entry_point="e", entry_kind=EntryPointKind.MAIN, steps=[PathStep(symbol="m")],
            guards=[_guard(GuardStatus.UNKNOWN)], status=PathStatus.GUARDED,
        )


def test_unguarded_path_must_be_fully_resolved():
    with pytest.raises(ValidationError):
        PathTrace(
            entry_point="e", entry_kind=EntryPointKind.MAIN, steps=[PathStep(symbol="m")],
            gaps=["unresolved import org.demo.security.Gate"], status=PathStatus.UNGUARDED,
        )


# ---------------------------------------------------------------- Rules


def _evidence(stance=Stance.SUPPORTS_FP):
    return Evidence(role=EvidenceRole.CONTROL_PRESENT, stance=stance, location=LOC, explanation="calls the policy")


def test_matched_rule_needs_evidence():
    with pytest.raises(ValidationError):
        RuleResult(rule_id="R-UPSTREAM-1", family=RuleFamily.UPSTREAM_AUTH, matched=True)
    r = RuleResult(
        rule_id="R-UPSTREAM-1", family=RuleFamily.UPSTREAM_AUTH, matched=True,
        evidence=[_evidence()], assumptions=["policy is a Spring bean"],
        contradictions=[_evidence(Stance.CONTRADICTS_FP)],
    )
    assert r.contradictions[0].stance is Stance.CONTRADICTS_FP


def test_there_are_exactly_seven_rule_families():
    assert len(RuleFamily) == 7


# ---------------------------------------------------------------- Scores


def _factor(contribution, key="k"):
    return ScoreFactor(key=key, label="L", weight=abs(contribution), value=1.0, contribution=contribution)


def test_score_total_equals_sum_of_contributions():
    s = ScoreBreakdown.build("fp_confidence", [_factor(40, "a"), _factor(30, "b")], [_factor(-15, "p")])
    assert s.total == 55


def test_score_is_clamped_to_0_100():
    assert ScoreBreakdown.build("x", [_factor(80), _factor(70, "b")]).total == 100
    assert ScoreBreakdown.build("x", [_factor(10)], [_factor(-50, "p")]).total == 0


def test_score_rejects_total_that_does_not_match_factors():
    with pytest.raises(ValidationError):
        ScoreBreakdown(name="x", factors=[_factor(40)], total=90)


def test_score_build_is_deterministic():
    a = ScoreBreakdown.build("x", [_factor(33.333, "a"), _factor(20, "b")])
    b = ScoreBreakdown.build("x", [_factor(33.333, "a"), _factor(20, "b")])
    assert a == b and a.model_dump_json() == b.model_dump_json()


# ---------------------------------------------------------------- Verdict


def _verdict(**overrides):
    kwargs = dict(
        finding_id="F-1",
        label=VerdictLabel.NEEDS_MANUAL_REVIEW,
        why="Every route passes the policy, but the evidence is thin.",
        what_would_change="Citing the policy's implementation would allow a firmer call.",
        fp_confidence=ScoreBreakdown.build("fp_confidence", [_factor(85)]),
        reference=ScoreBreakdown.build("reference", [_factor(30)]),
    )
    kwargs.update(overrides)
    return Verdict(**kwargs)


def test_verdict_requires_why_and_what_would_change():
    with pytest.raises(ValidationError):
        _verdict(why="")
    with pytest.raises(ValidationError):
        _verdict(what_would_change="  ")


def test_high_fp_low_reference_guard_forces_manual_review():
    assert _verdict(guard_triggered=True).label is VerdictLabel.NEEDS_MANUAL_REVIEW
    with pytest.raises(ValidationError):
        _verdict(guard_triggered=True, label=VerdictLabel.LIKELY_FALSE_POSITIVE)


def test_verdict_has_no_final_decision_field():
    # Rule 8: the system recommends only. Final decisions live on Review.
    fields = set(Verdict.model_fields)
    assert not fields & {"final_label", "final_disposition", "closed", "status"}


# ---------------------------------------------------------------- Review


def _review(**overrides):
    kwargs = dict(
        finding_id="F-1", action=ReviewAction.ACCEPT, reviewer="analyst.one",
        recommended_label=VerdictLabel.LIKELY_FALSE_POSITIVE, timestamp=NOW,
    )
    kwargs.update(overrides)
    return Review(**kwargs)


def test_accept_keeps_recommended_label():
    r = _review()
    assert r.final_label is VerdictLabel.LIKELY_FALSE_POSITIVE and r.is_final


def test_accept_cannot_change_label():
    with pytest.raises(ValidationError):
        _review(final_label=VerdictLabel.LIKELY_VALID)


def test_override_needs_a_different_label_and_a_note():
    with pytest.raises(ValidationError):
        _review(action=ReviewAction.EDIT, final_label=VerdictLabel.LIKELY_VALID)  # no note
    with pytest.raises(ValidationError):
        _review(action=ReviewAction.REJECT, final_label=VerdictLabel.LIKELY_FALSE_POSITIVE, notes="same")
    with pytest.raises(ValidationError, match="meaningful note of at least 10 characters"):
        _review(action=ReviewAction.REJECT, final_label=VerdictLabel.LIKELY_VALID, notes="too short")
    with pytest.raises(ValidationError, match="meaningful note of at least 10 characters"):
        _review(action=ReviewAction.EDIT, final_label=VerdictLabel.LIKELY_VALID, notes="     short     ")
    r = _review(action=ReviewAction.EDIT, final_label=VerdictLabel.LIKELY_VALID, notes="export route is unguarded")
    assert r.final_label is VerdictLabel.LIKELY_VALID
    assert r.action.official_button == "Override Recommendation"


def test_needs_review_sets_no_final_outcome():
    r = _review(action=ReviewAction.NEEDS_REVIEW)
    assert r.final_label is None and not r.is_final


@pytest.mark.parametrize("actor", ["system", "ProofPath", "engine", "AUTO", ""])
def test_system_can_never_record_a_decision(actor):
    with pytest.raises(ValidationError):
        _review(reviewer=actor)


# ---------------------------------------------------------------- Audit


def test_audit_event_hash_is_deterministic_and_detects_tampering():
    e = AuditEvent(seq=0, timestamp=NOW, actor="analyst.one", action="REVIEW", finding_id="F-1",
                   payload={"b": 2, "a": 1}).sealed()
    assert e.prev_hash == GENESIS_HASH and len(e.hash) == 64 and e.is_intact()
    same = AuditEvent(seq=0, timestamp=NOW, actor="analyst.one", action="REVIEW", finding_id="F-1",
                      payload={"a": 1, "b": 2}).sealed()
    assert same.hash == e.hash  # key order does not matter
    tampered = e.model_copy(update={"payload": {"a": 1, "b": 3}})
    assert not tampered.is_intact()


def test_audit_events_chain():
    first = AuditEvent(seq=0, timestamp=NOW, actor="a", action="UPLOAD").sealed()
    second = AuditEvent(seq=1, timestamp=NOW, actor="a", action="ANALYSE", prev_hash=first.hash).sealed()
    assert second.prev_hash == first.hash and second.hash != first.hash
