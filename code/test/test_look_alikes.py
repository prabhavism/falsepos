"""Step 5: `look_alikes`, the resembling past case and the one detail that differs."""

import pytest
from fixtures import needs_official

from proofpath import history
from proofpath.history import PastCase, look_alikes
from proofpath.models import RuleFamily, RuleResult, VerdictLabel

FP = VerdictLabel.LIKELY_FALSE_POSITIVE
PAST = (
    PastCase("HIST-A", "89", FP, "Identifier from a fixed list", "ORDER BY built from a sort column.", "FP-SAN-001",
             ("matched",), "the dynamic identifier comes from a fixed server-side list"),
    PastCase("HIST-B", "89", VerdictLabel.LIKELY_VALID, "Value joined into SQL", "LIKE clause concatenated.",
             "FP-SAN-002", ("concatenation_in_sql",), "a request value is joined into the query text", "FP-SAN-001"),
    PastCase("HIST-C", "79", FP, "Encoded upstream", "Comment appended to HTML.", "FP-SAN-004", ("matched",),
             "every user field is HTML-encoded"),
    PastCase("HIST-D", "89", FP, "Unread", "No reading.", "", (), ""),
)


@pytest.fixture
def past(monkeypatch):
    monkeypatch.setattr(history, "load_history", lambda zip_path=None: PAST)


def rr(rule_id, matched=False, disq=(), missing=()):
    return RuleResult(rule_id=rule_id, family=RuleFamily.SANITIZED_INPUT, matched=matched,
                      disqualifiers_found=list(disq), missing_information=list(missing),
                      evidence=[] if not matched else [_ev()])


def _ev():
    from proofpath.models import CodeLocation, Evidence, EvidenceRole, Stance
    return Evidence(role=EvidenceRole.CONTROL_PRESENT, stance=Stance.SUPPORTS_FP,
                    location=CodeLocation(file_path="A.java", start_line=3), explanation="Looked up in SORTS first.")


def test_only_same_weakness_with_a_reading_and_an_applicable_rule(past):
    out = look_alikes("89", [rr("FP-SAN-001"), rr("FP-SAN-002", disq=["concatenation_in_sql"])])
    assert [x.case_id for x in out] == ["HIST-A", "HIST-B"]  # HIST-C other CWE, HIST-D unread


def test_the_differing_detail_is_named_and_differing_cases_come_first(past):
    out = look_alikes("89", [rr("FP-SAN-001", missing=["Where sortKey comes from."]),
                             rr("FP-SAN-002", disq=["concatenation_in_sql"])])
    a, b = out
    assert (a.case_id, a.relation, a.past_disposition) == ("HIST-A", "differs", FP)
    assert "fixed server-side list" in a.differing_detail and "Where sortKey comes from" in a.here
    assert (b.case_id, b.relation, b.differing_detail) == ("HIST-B", "same_deciding_detail", None)
    assert b.here.startswith("Here too a request value is joined")


def test_unless_rule_turns_a_look_alike_into_a_difference_and_says_why(past):
    out = look_alikes("89", [rr("FP-SAN-001", matched=True), rr("FP-SAN-002", disq=["concatenation_in_sql"])])
    b = next(x for x in out if x.case_id == "HIST-B")
    assert b.relation == "differs" and "Looked up in SORTS first" in b.here
    a = next(x for x in out if x.case_id == "HIST-A")
    assert a.relation == "same_deciding_detail"


def test_no_rule_result_means_no_look_alike(past):
    assert look_alikes("89", []) == []
    assert look_alikes(None, [rr("FP-SAN-001")]) == []


@needs_official
def test_official_look_alikes_agree_with_the_history_comparison():
    """Engine-agnostic: every look-alike mirrors the SUPPORTS / CONTRASTS reading the scoring uses."""
    from proofpath.context import Workspace, load_all_findings
    from proofpath.verdict import analyse

    ws = Workspace()
    seen = 0
    for f in load_all_findings().findings:
        if not f.finding_id.startswith("CASE-"):
            continue
        a = analyse(ws, f)
        rel = {h.case_id: h.relation for h in a.history}
        for la in a.verdict.look_alikes:
            assert rel[la.case_id] == ("CONTRASTS" if la.relation == "differs" else "SUPPORTS")
            assert (la.differing_detail is None) == (la.relation == "same_deciding_detail")
            seen += 1
        assert {k for k, r in rel.items() if r != "NOT_APPLICABLE"} == {la.case_id for la in a.verdict.look_alikes}
    assert seen > 0
    v = analyse(ws, {x.finding_id: x for x in load_all_findings().findings}["CASE-002"]).verdict
    assert (v.look_alikes[0].case_id, v.look_alikes[0].relation) == ("HIST-002", "differs")
