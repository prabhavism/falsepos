"""Step 4: `change_conditions`, what would change this verdict, from missing and contradicting evidence."""

import re

import pytest
from fixtures import investigate

from proofpath.context import Workspace
from proofpath.datapaths import DATA_DIR
from proofpath.ingest import load_file
from proofpath.models import VerdictLabel
from proofpath.verdict import analyse
from test_robustness import FILES

WS = Workspace()
ANALYSES = [analyse(WS, f) for f in load_file(DATA_DIR / "findings_dump.json").findings]
KINDS = {"missing_evidence", "contradicting_evidence", "hypothetical", "missing_rule", "analysis_error"}


@pytest.mark.parametrize("a", ANALYSES, ids=lambda a: a.verdict.finding_id)
def test_every_verdict_says_what_would_change_it(a):
    v = a.verdict
    assert v.change_conditions, "every record carries at least one condition"
    for c in v.change_conditions:
        assert c.kind in KINDS and c.evidence and c.if_resolved.endswith(".")
        if c.label_after is not None:
            assert c.changes_verdict is (c.label_after is not v.label)
            assert 0 <= c.fp_confidence_after <= 100 and 0 <= c.reference_after <= 100


@pytest.mark.parametrize("a", ANALYSES, ids=lambda a: a.verdict.finding_id)
def test_conditions_are_derived_from_missing_and_contradicting_evidence(a):
    v, s = a.verdict, a.signals
    con = [(c.file_path, c.line or 0, c.evidence) for c in v.change_conditions if c.kind == "contradicting_evidence"]
    assert con == s.contradictions()
    missing = [c.evidence for c in v.change_conditions if c.kind == "missing_evidence"]
    assert missing == v.missing_information
    hypo = [c for c in v.change_conditions if c.kind == "hypothetical"]
    assert len(hypo) <= 1
    if hypo:  # only added when nothing on record would change the verdict, and agrees with what_would_change
        assert not any(c.changes_verdict for c in v.change_conditions if c.kind != "hypothetical")
        assert hypo[0].if_resolved == v.what_would_change


def test_contradiction_effect_matches_the_what_would_change_sentence():
    hits = 0
    for a in ANALYSES:
        v = a.verdict
        if a.decision.basis not in ("contradicted", "mixed", "unguarded_route"):
            continue
        if len(a.signals.contradictions()) != 1:  # the sentence settles all of them at once
            continue
        m = re.search(r"FP confidence \d+ → (\d+), evidence quality \d+ → (\d+)", v.what_would_change)
        first = next(c for c in v.change_conditions if c.kind == "contradicting_evidence")
        assert (round(first.fp_confidence_after), round(first.reference_after)) == (int(m[1]), int(m[2]))
        hits += 1
    assert hits > 0


def test_no_rule_and_analysis_error_have_one_condition(monkeypatch):
    inv, ws = investigate(FILES, "Repo.java", 3, 5, cwe="1333")
    (c,) = analyse(ws, inv.finding).verdict.change_conditions
    assert c.kind == "missing_rule" and c.label_after is None

    inv, ws = investigate(FILES, "Repo.java", 3, 5)
    monkeypatch.setattr(ws, "investigate", lambda _: (_ for _ in ()).throw(RuntimeError("x")))
    (c,) = analyse(ws, inv.finding).verdict.change_conditions
    assert c.kind == "analysis_error" and c.label_after is None


def test_field_is_in_the_detail_record():
    from proofpath.models import Verdict
    assert "change_conditions" in Verdict.model_fields
    assert all(a.verdict.model_dump(mode="json")["change_conditions"] for a in ANALYSES)
    assert any(c.label_after is VerdictLabel.LIKELY_FALSE_POSITIVE for a in ANALYSES for c in a.verdict.change_conditions)
