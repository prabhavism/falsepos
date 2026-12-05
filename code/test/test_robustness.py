"""Step 0: the engine never crashes on one finding, and a weakness with no catalogue rule goes to a person."""

from fixtures import investigate

from proofpath.artifacts import Dependency, compare_version, version_tuple
from proofpath.models import VerdictLabel
from proofpath.verdict import NO_RULE_NOTE, analyse
from test_rule_checks import API, AUTHZ

FILES = {**AUTHZ, "Api.java": API.format(m1="safe", m2="safe")}


def test_mixed_version_strings_compare_without_error():
    # teammate's comparison: only plain numeric releases are ordered; anything else is "cannot compare"
    assert version_tuple("fixture-1.0") is None
    assert version_tuple("1.10.0") > version_tuple("1.9.3")
    dep = Dependency(group="org.x", artifact="codec", version="fixture-2.0", scope="compile", file="pom.xml", line=4)
    assert compare_version("org.x:codec:2.3", [dep]).status == "UNKNOWN"  # no TypeError, no guess


def test_unresolved_version_property_is_unknown_not_newer():
    dep = Dependency(group="org.x", artifact="codec", version=None, scope="compile", file="pom.xml", line=4,
                     version_expression="${codec.release}")
    check = compare_version("org.x:codec:1.4.0", [dep])
    assert check.status == "UNKNOWN" and "${codec.release}" in check.detail


def test_weakness_without_a_rule_goes_to_manual_review():
    inv, ws = investigate(FILES, "Repo.java", 3, 5, cwe="1333")  # no catalogue rule is written for CWE-1333
    v = analyse(ws, inv.finding).verdict
    assert v.label is VerdictLabel.NEEDS_MANUAL_REVIEW
    assert NO_RULE_NOTE in v.why.lower() and NO_RULE_NOTE in v.missing_information[0].lower()


def test_weakness_with_a_rule_is_unaffected():
    inv, ws = investigate(FILES, "Repo.java", 3, 5, cwe="862")
    assert analyse(ws, inv.finding).verdict.label is VerdictLabel.LIKELY_FALSE_POSITIVE


def test_an_analysis_error_becomes_manual_review(monkeypatch):
    inv, ws = investigate(FILES, "Repo.java", 3, 5)

    def boom(_):
        raise RuntimeError("parser exploded")
    monkeypatch.setattr(ws, "investigate", boom)
    a = analyse(ws, inv.finding)
    assert a.verdict.label is VerdictLabel.NEEDS_MANUAL_REVIEW
    assert "parser exploded" in a.verdict.why and a.decision.basis == "analysis_error"
