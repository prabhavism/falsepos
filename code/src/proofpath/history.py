"""Plan task 5.5: compare a finding with the 12 official historical cases (F28)."""

from __future__ import annotations

import json
import zipfile
from dataclasses import dataclass
from functools import lru_cache
from typing import Optional

import yaml

from proofpath.datapaths import DATA_DIR, official_zip
from proofpath.models import RuleResult, VerdictLabel


@dataclass(frozen=True)
class PastCase:
    case_id: str
    cwe: str
    disposition: VerdictLabel
    pattern: str
    summary: str
    rule: str
    when: tuple[str, ...]  # "matched" or disqualifier ids
    detail: str
    unless: Optional[str] = None  # a rule whose clean match means the deciding detail is absent


@dataclass(frozen=True)
class HistoryMatch:
    case_id: str
    relation: str  # SUPPORTS | CONTRASTS | NOT_APPLICABLE
    disposition: VerdictLabel
    pattern: str
    explanation: str


@lru_cache(maxsize=1)
def load_history(zip_path: Optional[str] = None) -> tuple[PastCase, ...]:
    mapping = yaml.safe_load((DATA_DIR / "history_map.yaml").read_text())["cases"]
    catalogue = yaml.safe_load((DATA_DIR / "rule_catalogue.yaml").read_text())
    rule_cwes = {r["id"]: {str(c) for c in r.get("applies_to_cwe", [])} for r in catalogue.get("rules", [])}
    out = []
    zip_path = zip_path or official_zip()
    if zip_path is None:  # past cases come only from the official package; without it there are none
        return ()
    with zipfile.ZipFile(zip_path) as z:
        for name in sorted(n for n in z.namelist() if "/04_historical_cases/" in n and n.endswith(".json")):
            d = json.loads(z.read(name))
            disp = VerdictLabel.from_any(d["historical_disposition"])
            m = _reading_for(mapping.get(d["historical_case_id"]), str(d["cwe"]), disp, rule_cwes)
            if m is None:  # a past case the team has not read (e.g. another dataset): shown, never used
                out.append(PastCase(d["historical_case_id"], str(d["cwe"]), disp, d["relevant_pattern"],
                                    d["finding_summary"], "", (), "no team reading of this past case"))
                continue
            when = m["when"] if isinstance(m["when"], list) else [m["when"]]
            out.append(PastCase(d["historical_case_id"], str(d["cwe"]), disp,
                                d["relevant_pattern"], d["finding_summary"], m["rule"], tuple(when), m["detail"],
                                m.get("unless")))
    return tuple(out)


def _reading_for(m: Optional[dict], cwe: str, disp: VerdictLabel, rule_cwes: dict) -> Optional[dict]:
    """The team's reading of a past case, only if it still fits that case: the rule covers the case's
    CWE, and a "matched" reading belongs to a false-positive precedent (a disqualifier to any other).
    Past cases are keyed by id, so another dataset that reuses ids with different content is not misread."""
    if not m:
        return None
    cwes = rule_cwes.get(m["rule"], set())
    if cwe not in cwes and "*" not in cwes:
        return None
    if (m["when"] == "matched") != (disp is VerdictLabel.LIKELY_FALSE_POSITIVE):
        return None
    return m


def _present(case: PastCase, results: dict[str, RuleResult]) -> Optional[bool]:
    r = results.get(case.rule) if case.rule else None
    if r is None:
        return None
    u = results.get(case.unless) if case.unless else None
    if u is not None and u.matched and not u.contradictions:
        return False
    if case.when == ("matched",):
        return r.matched and not r.contradictions
    return any(d in r.disqualifiers_found for d in case.when)


def compare_history(cwe: Optional[str], rule_results: list[RuleResult]) -> list[HistoryMatch]:
    results = {r.rule_id: r for r in rule_results}
    out = []
    for c in load_history():
        if c.cwe != str(cwe or ""):
            out.append(HistoryMatch(c.case_id, "NOT_APPLICABLE", c.disposition, c.pattern,
                                    f"Different weakness (CWE-{c.cwe})."))
            continue
        present = _present(c, results)
        if not c.rule:
            out.append(HistoryMatch(c.case_id, "NOT_APPLICABLE", c.disposition, c.pattern,
                                    "The team has no reading of this past case's deciding detail, so it is not used."))
        elif present is None:
            out.append(HistoryMatch(c.case_id, "NOT_APPLICABLE", c.disposition, c.pattern,
                                    f"Rule {c.rule} does not apply to this finding."))
        elif present:
            out.append(HistoryMatch(c.case_id, "SUPPORTS", c.disposition, c.pattern,
                                    f"Same deciding detail as {c.case_id} ({c.disposition.plain_label}): {c.detail}."))
        else:
            out.append(HistoryMatch(c.case_id, "CONTRASTS", c.disposition, c.pattern,
                                    f"{c.case_id} was decided because {c.detail}; that is not the case here."))
    order = {"SUPPORTS": 0, "CONTRASTS": 1, "NOT_APPLICABLE": 2}
    return sorted(out, key=lambda h: (order[h.relation], h.case_id))


def _plain(rule_ref: str) -> str:
    return rule_ref.replace("_", " ")


def _here(c: PastCase, results: dict[str, RuleResult], same: bool) -> str:
    r = results[c.rule]
    if same:
        found = [d for d in c.when if d in r.disqualifiers_found]
        what = ", ".join(_plain(d) for d in found) if found else f"{c.rule} matched"
        return f"Here too {c.detail} ({what})."
    u = results.get(c.unless) if c.unless else None
    if u is not None and u.matched and not u.contradictions:
        why = next((e.explanation for e in u.evidence if e.explanation), u.summary or u.title)
        return f"{c.unless} shows otherwise: {why.rstrip('.')}."
    if c.when == ("matched",):
        if r.contradictions:
            return r.contradictions[0].explanation
        if r.missing_information:
            return f"Not shown here: {r.missing_information[0].rstrip('.')}."
        return f"{c.rule} did not find all of its evidence here."
    return f"{c.rule} found none of: {', '.join(_plain(d) for d in c.when)}."


def look_alikes(cwe: Optional[str], rule_results: list[RuleResult]) -> list:
    """Step 5: past cases of the same weakness whose deciding detail the engine could check here.

    Built from the same reading as compare_history (it does not score). Differing ones come first,
    because those are the look-alikes that ended differently."""
    from proofpath.models import LookAlike

    results = {r.rule_id: r for r in rule_results}
    out = []
    for c in load_history():
        if c.cwe != str(cwe or "") or not c.rule:
            continue
        present = _present(c, results)
        if present is None:
            continue
        out.append(LookAlike(
            case_id=c.case_id, past_disposition=c.disposition,
            relation="same_deciding_detail" if present else "differs",
            resembles=f"Same weakness (CWE-{c.cwe}). Past case: {c.summary.rstrip('.')}.",
            past_pattern=c.pattern, deciding_detail=c.detail,
            differing_detail=None if present else
            f"In {c.case_id} {c.detail} ({c.disposition.plain_label.lower()}); that is not so here.",
            here=_here(c, results, present), rule_id=c.rule))
    return sorted(out, key=lambda x: (x.relation != "differs", x.case_id))
