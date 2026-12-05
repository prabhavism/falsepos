"""Core data models for ProofPath.

Design rules enforced here (see docs/BUILD_PLAN.md section 1):
- Missing data stays empty (None) and is listed, never invented.
- A score's total always equals the sum of its listed factor contributions,
  so the "explain this" view can never disagree with the number shown.
- The system never sets a final decision: only a Review made by a named human does.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from enum import Enum
from typing import Any, ClassVar, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

# --------------------------------------------------------------------------- enums


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"

    @property
    def rank(self) -> int:
        """Higher is more severe. Used for risk-aware sorting."""
        return {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}[self.value]


class ScannerConfidence(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class VerdictLabel(str, Enum):
    """The three recommendations. Values follow the problem statement PDF."""

    LIKELY_FALSE_POSITIVE = "LIKELY_FALSE_POSITIVE"
    NEEDS_MANUAL_REVIEW = "NEEDS_MANUAL_REVIEW"
    LIKELY_VALID = "LIKELY_VALID"

    @property
    def plain_label(self) -> str:
        return {
            "LIKELY_FALSE_POSITIVE": "Likely false positive",
            "NEEDS_MANUAL_REVIEW": "Needs review",
            "LIKELY_VALID": "Likely valid",
        }[self.value]

    @property
    def colour(self) -> str:
        """UI colour, used consistently everywhere: green / amber / red."""
        return {
            "LIKELY_FALSE_POSITIVE": "green",
            "NEEDS_MANUAL_REVIEW": "amber",
            "LIKELY_VALID": "red",
        }[self.value]

    @property
    def official_value(self) -> str:
        """Equivalent value used by the organisers' data package (FAQ Q2)."""
        return {
            "LIKELY_FALSE_POSITIVE": "LIKELY_FALSE_POSITIVE",
            "NEEDS_MANUAL_REVIEW": "NEEDS_MORE_EVIDENCE",
            "LIKELY_VALID": "LIKELY_VALID_DEFECT",
        }[self.value]

    @classmethod
    def from_any(cls, value: str) -> "VerdictLabel":
        """Accept either our values or the organisers' values."""
        aliases = {
            "NEEDS_MORE_EVIDENCE": cls.NEEDS_MANUAL_REVIEW,
            "LIKELY_VALID_DEFECT": cls.LIKELY_VALID,
        }
        key = value.strip().upper()
        return aliases.get(key) or cls(key)


class InvestigationStatus(str, Enum):
    NOT_STARTED = "NOT_STARTED"
    IN_PROGRESS = "IN_PROGRESS"
    ANALYZED = "ANALYZED"
    HUMAN_REVIEW_PENDING = "HUMAN_REVIEW_PENDING"
    REVIEWED = "REVIEWED"  # a human has recorded a decision


class EvidenceRole(str, Enum):
    """What a piece of code does in the investigation (problem statement section 4)."""

    SCANNER_FLAGGED = "SCANNER_FLAGGED"
    ENTRY_POINT = "ENTRY_POINT"
    DATA_FLOW = "DATA_FLOW"
    CONTROL_PRESENT = "CONTROL_PRESENT"
    CONTROL_MISSING = "CONTROL_MISSING"
    CONTROL_INSUFFICIENT = "CONTROL_INSUFFICIENT"
    EXTERNAL_DEPENDENCY = "EXTERNAL_DEPENDENCY"
    CONFIGURATION = "CONFIGURATION"
    CONTEXT = "CONTEXT"


class Stance(str, Enum):
    """Whether evidence supports or contradicts the false-positive hypothesis."""

    SUPPORTS_FP = "SUPPORTS_FP"
    CONTRADICTS_FP = "CONTRADICTS_FP"
    NEUTRAL = "NEUTRAL"


class EntryPointKind(str, Enum):
    HTTP_ENDPOINT = "HTTP_ENDPOINT"
    FILTER = "FILTER"
    SCHEDULED_JOB = "SCHEDULED_JOB"
    MESSAGE_LISTENER = "MESSAGE_LISTENER"
    MAIN = "MAIN"
    OTHER = "OTHER"


class GuardKind(str, Enum):
    AUTHENTICATION = "AUTHENTICATION"
    AUTHORIZATION = "AUTHORIZATION"
    ALLOWLIST = "ALLOWLIST"
    SANITIZER = "SANITIZER"
    VALIDATOR = "VALIDATOR"
    CANONICALIZER = "CANONICALIZER"
    ENCODER = "ENCODER"
    MASKER = "MASKER"
    PARAMETERIZATION = "PARAMETERIZATION"
    CONFIGURATION = "CONFIGURATION"


class GuardStatus(str, Enum):
    PRESENT = "PRESENT"  # found on the path and judged sufficient
    INSUFFICIENT = "INSUFFICIENT"  # found but bypassable or incomplete
    ABSENT = "ABSENT"  # not found on the path
    UNKNOWN = "UNKNOWN"  # depends on code/config we do not have


class PathStatus(str, Enum):
    GUARDED = "GUARDED"
    UNGUARDED = "UNGUARDED"
    UNRESOLVED = "UNRESOLVED"  # a gap on the path stops us deciding


class RuleFamily(str, Enum):
    """The seven minimum false-positive rule families (PDF core requirement 5)."""

    DEAD_CODE = "DEAD_CODE"
    TEST_ONLY = "TEST_ONLY"
    SANITIZED_INPUT = "SANITIZED_INPUT"
    EXTERNALIZED_SECRET = "EXTERNALIZED_SECRET"
    UPSTREAM_AUTH = "UPSTREAM_AUTH"
    DEPENDENCY_MISMATCH = "DEPENDENCY_MISMATCH"
    NON_EXPLOITABLE_CONFIG = "NON_EXPLOITABLE_CONFIG"


class ReviewAction(str, Enum):
    """Reviewer actions. PDF terms, mapped to the organisers' UI buttons."""

    ACCEPT = "ACCEPT"
    REJECT = "REJECT"
    EDIT = "EDIT"
    NEEDS_REVIEW = "NEEDS_REVIEW"

    @property
    def official_button(self) -> str:
        return {
            "ACCEPT": "Accept Recommendation",
            "REJECT": "Override Recommendation",
            "EDIT": "Override Recommendation",
            "NEEDS_REVIEW": "Needs Further Review",
        }[self.value]


class FindingSource(str, Enum):
    OFFICIAL = "OFFICIAL"  # organisers' package, kept untouched
    TEAM_SYNTHETIC = "TEAM_SYNTHETIC"  # team-created synthetic data


# Names the system itself might use. None of them may ever record a final decision.
SYSTEM_ACTORS = frozenset({"system", "proofpath", "engine", "auto", "automation", "bot"})

# --------------------------------------------------------------------------- base


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", use_enum_values=False, validate_assignment=True)


def _require_text(value: str, name: str) -> str:
    if value is None or not str(value).strip():
        raise ValueError(f"{name} must not be empty")
    return str(value).strip()


# --------------------------------------------------------------------------- code + evidence


class CodeLocation(_Model):
    """A file and an optional 1-based, inclusive line range."""

    file_path: str
    start_line: Optional[int] = Field(default=None, ge=1)
    end_line: Optional[int] = Field(default=None, ge=1)
    symbol: Optional[str] = None  # e.g. "PayrollExportService.exportPeriod"

    @field_validator("file_path")
    @classmethod
    def _file_path_not_empty(cls, v: str) -> str:
        return _require_text(v, "file_path")

    @model_validator(mode="after")
    def _range_is_ordered(self) -> "CodeLocation":
        if self.end_line is not None and self.start_line is None:
            raise ValueError("end_line given without start_line")
        if self.start_line is not None and self.end_line is not None and self.end_line < self.start_line:
            raise ValueError("end_line must be >= start_line")
        return self

    def __str__(self) -> str:
        if self.start_line is None:
            return self.file_path
        if self.end_line is None or self.end_line == self.start_line:
            return f"{self.file_path}:{self.start_line}"
        return f"{self.file_path}:{self.start_line}-{self.end_line}"


class Evidence(_Model):
    """One cited piece of code or configuration, and why it matters."""

    role: EvidenceRole
    stance: Stance = Stance.NEUTRAL
    location: CodeLocation
    code_construct: str = ""  # the code construct, e.g. "policy.requirePayrollAdmin(auth)"
    snippet: str = ""
    rule_ref: str = ""  # catalogue requirement / disqualifier id this evidence answers
    explanation: str

    @field_validator("explanation")
    @classmethod
    def _explanation_not_empty(cls, v: str) -> str:
        return _require_text(v, "explanation")


# --------------------------------------------------------------------------- findings + context


class Finding(_Model):
    """A scanner finding in canonical form (PDF core requirement 1, plus official-package extras).

    Every field except finding_id may be missing. Missing fields stay None and are
    listed in `missing_fields` by the loader; they are never guessed.
    """

    finding_id: str
    application_id: Optional[str] = None
    component_id: Optional[str] = None
    scan_type: Optional[str] = None  # e.g. SAST, SCA, secrets
    cwe: Optional[str] = None  # digits only, e.g. "862"
    title: Optional[str] = None
    severity: Optional[Severity] = None
    scanner_confidence: Optional[ScannerConfidence] = None
    description: Optional[str] = None
    file_path: Optional[str] = None
    line_number: Optional[int] = Field(default=None, ge=1)
    end_line: Optional[int] = Field(default=None, ge=1)
    affected_version: Optional[str] = None
    remediation_guidance: Optional[str] = None

    # Extras present in the organisers' package.
    repository_name: Optional[str] = None
    branch: Optional[str] = None
    commit: Optional[str] = None
    scanner_rule_id: Optional[str] = None
    category: Optional[str] = None

    # Which code snapshot the finding points into (team repo name, or official case folder).
    snapshot_id: Optional[str] = None

    # Provenance and data-quality flags set by the loader.
    source: FindingSource = FindingSource.TEAM_SYNTHETIC
    missing_fields: list[str] = Field(default_factory=list)
    duplicate_of: Optional[str] = None

    @field_validator("finding_id")
    @classmethod
    def _id_not_empty(cls, v: str) -> str:
        return _require_text(v, "finding_id")

    @field_validator("cwe")
    @classmethod
    def _normalise_cwe(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        text = str(v).strip().upper().removeprefix("CWE-").strip()
        if not text:
            return None
        if not text.isdigit():
            raise ValueError(f"cwe must be a number like '862' or 'CWE-862', got {v!r}")
        return text

    @field_validator("severity", mode="before")
    @classmethod
    def _normalise_severity(cls, v: Any) -> Any:
        return v.strip().upper() if isinstance(v, str) and v.strip() else (None if v == "" else v)

    @field_validator("scanner_confidence", mode="before")
    @classmethod
    def _normalise_confidence(cls, v: Any) -> Any:
        return v.strip().lower() if isinstance(v, str) and v.strip() else (None if v == "" else v)

    @model_validator(mode="after")
    def _line_range_ordered(self) -> "Finding":
        if self.line_number is not None and self.end_line is not None and self.end_line < self.line_number:
            raise ValueError("end_line must be >= line_number")
        return self

    @property
    def location(self) -> Optional[CodeLocation]:
        if not self.file_path:
            return None
        return CodeLocation(file_path=self.file_path, start_line=self.line_number, end_line=self.end_line)

    @property
    def duplicate_key(self) -> Optional[tuple[str, str, int, int]]:
        """Same CWE + file + line range = duplicate (plan task 3.1)."""
        if not (self.cwe and self.file_path and self.line_number):
            return None
        return (self.cwe, self.file_path, self.line_number, self.end_line or self.line_number)


class RepositoryMapping(_Model):
    repository_name: str
    expected_commit: Optional[str] = None
    expected_branch: Optional[str] = None


class AppContext(_Model):
    """Inventory record for one application (PDF core requirement 2). Any field may be missing."""

    app_id: str
    application_type: Optional[str] = None
    internet_exposure: Optional[str] = None  # e.g. "internet-facing", "internal"
    hosting_zone: Optional[str] = None
    technology_stack: list[str] = Field(default_factory=list)
    authentication_pattern: Optional[str] = None
    data_classification: Optional[str] = None
    deployment_profile: Optional[str] = None
    repository_mapping: list[RepositoryMapping] = Field(default_factory=list)
    upstream_dependencies: list[str] = Field(default_factory=list)
    downstream_dependencies: list[str] = Field(default_factory=list)
    trust_boundaries: list[str] = Field(default_factory=list)
    source: FindingSource = FindingSource.TEAM_SYNTHETIC
    notes: str = ""

    # Fields whose absence makes the record incomplete (shown as "unverified" in the UI).
    CORE_FIELDS: ClassVar[tuple[str, ...]] = (
        "application_type", "internet_exposure", "hosting_zone", "authentication_pattern",
        "data_classification", "deployment_profile", "repository_mapping", "trust_boundaries",
    )

    def missing_fields(self) -> list[str]:
        return [name for name in self.CORE_FIELDS if getattr(self, name) in (None, "", [])]

    @field_validator("app_id")
    @classmethod
    def _id_not_empty(cls, v: str) -> str:
        return _require_text(v, "app_id")


class Verification(_Model):
    """What could and could not be verified for a finding (PDF core requirement 9).

    True = verified, False = checked and does not match, None = could not be checked.
    Anything other than True lowers confidence later (plan task 6.3).
    """

    commit: Optional[bool] = None
    branch: Optional[bool] = None
    deployment_profile: Optional[bool] = None
    inventory_record: Optional[bool] = None
    scanner_location: Optional[bool] = None
    notes: dict[str, str] = Field(default_factory=dict)

    CHECKS: ClassVar[tuple[str, ...]] = ("commit", "branch", "deployment_profile", "inventory_record", "scanner_location")

    def unverified(self) -> list[str]:
        return [name for name in self.CHECKS if getattr(self, name) is not True]


# --------------------------------------------------------------------------- paths + guards


class GuardResult(_Model):
    """One security control checked on one path."""

    name: str  # e.g. "PayrollAccessPolicy.requirePayrollAdmin"
    kind: GuardKind
    status: GuardStatus
    location: Optional[CodeLocation] = None
    reason: str

    @model_validator(mode="after")
    def _present_needs_location(self) -> "GuardResult":
        # A guard we claim protects the code must be citable.
        if self.status in (GuardStatus.PRESENT, GuardStatus.INSUFFICIENT) and self.location is None:
            raise ValueError(f"a {self.status.value} guard must cite a code location")
        return self


class PathStep(_Model):
    symbol: str  # e.g. "PayrollExportController.export"
    location: Optional[CodeLocation] = None


class PathTrace(_Model):
    """One route from an entry point to the flagged code."""

    entry_point: str
    entry_kind: EntryPointKind
    steps: list[PathStep] = Field(min_length=1)
    guards: list[GuardResult] = Field(default_factory=list)
    gaps: list[str] = Field(default_factory=list)  # unresolved symbols / missing imports
    status: PathStatus

    @model_validator(mode="after")
    def _status_matches_contents(self) -> "PathTrace":
        has_present_guard = any(g.status == GuardStatus.PRESENT for g in self.guards)
        if self.status == PathStatus.GUARDED and not has_present_guard:
            raise ValueError("a GUARDED path needs at least one PRESENT guard")
        if self.status == PathStatus.UNGUARDED and self.gaps:
            # Rule 6/7: we only claim an unguarded path when the whole path is resolved.
            raise ValueError("an UNGUARDED path must be fully resolved (no gaps)")
        return self

    def arrow_chain(self) -> str:
        return " → ".join(step.symbol for step in self.steps)


# --------------------------------------------------------------------------- rules + scores


class RuleResult(_Model):
    """Output of one catalogue rule for one finding (PDF core requirement 6)."""

    rule_id: str
    family: RuleFamily
    matched: bool  # every required piece of evidence was found
    title: str = ""
    summary: str = ""
    strength: float = Field(default=0.0, ge=0.0, le=1.0)  # share of required evidence found
    requirements_met: list[str] = Field(default_factory=list)
    disqualifiers_found: list[str] = Field(default_factory=list)
    evidence: list[Evidence] = Field(default_factory=list)
    assumptions: list[str] = Field(default_factory=list)
    contradictions: list[Evidence] = Field(default_factory=list)
    missing_information: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _match_needs_evidence(self) -> "RuleResult":
        if self.matched and not self.evidence:
            raise ValueError("a matched rule must cite at least one piece of evidence")
        return self

    @property
    def overturned(self) -> bool:
        """Matched, but disqualifying evidence was also found."""
        return self.matched and bool(self.contradictions)


class ScoreFactor(_Model):
    """One line of a score receipt."""

    key: str
    label: str  # plain language, shown in the UI
    weight: float  # configured weight (max points this factor can add or remove)
    value: float = Field(ge=0.0, le=1.0)  # how strongly the factor applied, 0..1
    contribution: float  # signed points added to the score
    explanation: str = ""


class ScoreBreakdown(_Model):
    """A 0-100 score and every factor that produced it."""

    name: str  # "fp_confidence" or "reference"
    base: float = 0.0
    factors: list[ScoreFactor] = Field(default_factory=list)
    penalties: list[ScoreFactor] = Field(default_factory=list)
    total: float = Field(ge=0.0, le=100.0)

    @model_validator(mode="after")
    def _total_matches_factors(self) -> "ScoreBreakdown":
        raw = self.base + sum(f.contribution for f in self.factors) + sum(p.contribution for p in self.penalties)
        expected = round(min(100.0, max(0.0, raw)), 2)
        if abs(expected - round(self.total, 2)) > 0.01:
            raise ValueError(f"total {self.total} does not equal base + contributions ({expected})")
        return self

    @classmethod
    def build(
        cls, name: str, factors: list[ScoreFactor], penalties: list[ScoreFactor] | None = None, base: float = 0.0
    ) -> "ScoreBreakdown":
        penalties = penalties or []
        raw = base + sum(f.contribution for f in factors) + sum(p.contribution for p in penalties)
        return cls(name=name, base=base, factors=factors, penalties=penalties, total=round(min(100.0, max(0.0, raw)), 2))


class ChangeCondition(_Model):
    """One piece of evidence that would change this verdict (output record field `change_conditions`).

    Derived from the verdict's missing information and the evidence that contradicts the false-positive
    idea. When none of those would change the verdict, one `hypothetical` item gives the engine's own
    what-if (the same fact as `what_would_change`). `label_after` and the two scores are what the same scoring gives with this one item settled
    (missing evidence supplied, or the contradiction shown wrong or fixed); None when the engine cannot
    tell (no rule for the weakness, or the analysis failed)."""

    kind: str  # missing_evidence | contradicting_evidence | hypothetical | missing_rule | analysis_error
    evidence: str  # the missing item, or why the evidence contradicts a false positive
    file_path: Optional[str] = None
    line: Optional[int] = None
    rule_ids: list[str] = Field(default_factory=list)  # rules that reported it
    if_resolved: str  # one plain sentence: what settling it means and what it would do
    label_after: Optional[VerdictLabel] = None
    fp_confidence_after: Optional[float] = None
    reference_after: Optional[float] = None
    changes_verdict: Optional[bool] = None


class LookAlike(_Model):
    """A past case that resembles this finding, and the one detail that decides between them
    (output record field `look_alikes`). Past cases are look-alikes by design: several resemble a current
    finding but ended differently, so the deciding detail is named rather than the outcome copied."""

    case_id: str  # e.g. HIST-006
    past_disposition: VerdictLabel  # how the past case was decided
    relation: str  # differs | same_deciding_detail
    resembles: str  # why it looks alike: same weakness and the past case's summary
    past_pattern: str  # the past case's relevant pattern, as given in the package
    deciding_detail: str  # the detail that decided the past case (team reading, history_map.yaml)
    differing_detail: Optional[str] = None  # when relation is differs: the one detail that is not the same here
    here: str  # what this finding shows for that detail
    rule_id: str  # the catalogue rule that checks the detail


class Verdict(_Model):
    """The system's recommendation. Decision support only: it never closes anything."""

    finding_id: str
    label: VerdictLabel
    why: str  # one plain sentence
    what_would_change: str  # one plain sentence: the fact that would flip it
    proof: str = ""  # "all N paths pass G" / unguarded trace / named gap
    fp_confidence: ScoreBreakdown
    reference: ScoreBreakdown
    thresholds: dict[str, float] = Field(default_factory=dict)
    guard_triggered: bool = False  # high FP + low reference forced manual review
    paths: list[PathTrace] = Field(default_factory=list)
    rule_results: list[RuleResult] = Field(default_factory=list)
    missing_information: list[str] = Field(default_factory=list)
    assumptions: list[str] = Field(default_factory=list)
    devils_advocate: str = ""
    seal: Optional[str] = None  # reproducibility hash (plan task 6.8)
    change_conditions: list[ChangeCondition] = Field(default_factory=list)  # what would change this verdict
    look_alikes: list[LookAlike] = Field(default_factory=list)  # resembling past cases, differing ones first

    @field_validator("why", "what_would_change")
    @classmethod
    def _sentences_not_empty(cls, v: str, info: Any) -> str:
        return _require_text(v, info.field_name)

    @model_validator(mode="after")
    def _guard_forces_manual_review(self) -> "Verdict":
        if self.guard_triggered and self.label != VerdictLabel.NEEDS_MANUAL_REVIEW:
            raise ValueError("when the high-FP/low-reference guard fires, the label must be NEEDS_MANUAL_REVIEW")
        return self


# --------------------------------------------------------------------------- review + audit


class Review(_Model):
    """A human decision. The only way a finding gets a final disposition."""

    finding_id: str
    action: ReviewAction
    reviewer: str
    recommended_label: VerdictLabel
    final_label: Optional[VerdictLabel] = None
    notes: str = ""
    timestamp: datetime

    @field_validator("reviewer")
    @classmethod
    def _reviewer_is_a_person(cls, v: str) -> str:
        name = _require_text(v, "reviewer")
        if name.lower() in SYSTEM_ACTORS:
            raise ValueError("only a human reviewer can record a decision; the system never does")
        return name

    @model_validator(mode="before")
    @classmethod
    def _accept_keeps_recommendation(cls, data: Any) -> Any:
        if isinstance(data, dict) and str(data.get("action", "")).upper().endswith("ACCEPT"):
            if data.get("final_label") is None:
                data = {**data, "final_label": data.get("recommended_label")}
        return data

    @model_validator(mode="after")
    def _action_rules(self) -> "Review":
        if self.action == ReviewAction.ACCEPT:
            if self.final_label != self.recommended_label:
                raise ValueError("ACCEPT keeps the recommended label; use EDIT to choose another")
        elif self.action in (ReviewAction.REJECT, ReviewAction.EDIT):
            if self.final_label is None:
                raise ValueError(f"{self.action.value} needs the outcome the reviewer chose (final_label)")
            if self.final_label == self.recommended_label:
                raise ValueError(f"{self.action.value} must choose a different outcome than recommended")
            if len(self.notes.strip()) < 10:
                raise ValueError(f"{self.action.value} needs a meaningful note of at least 10 characters")
        elif self.action == ReviewAction.NEEDS_REVIEW:
            if self.final_label is not None:
                raise ValueError("NEEDS_REVIEW does not set a final outcome")
        return self

    @property
    def is_final(self) -> bool:
        return self.final_label is not None


GENESIS_HASH = "0" * 64


class AuditEvent(_Model):
    """One append-only, hash-chained audit record (plan task 7.3)."""

    seq: int = Field(ge=0)
    timestamp: datetime
    actor: str
    action: str  # e.g. "UPLOAD", "ANALYSE", "REVIEW", "EXPORT"
    finding_id: Optional[str] = None
    payload: dict[str, Any] = Field(default_factory=dict)
    prev_hash: str = GENESIS_HASH
    hash: str = ""

    @field_validator("actor", "action")
    @classmethod
    def _not_empty(cls, v: str, info: Any) -> str:
        return _require_text(v, info.field_name)

    def canonical_body(self) -> str:
        """Deterministic serialisation of everything except the hash itself."""
        body = {
            "seq": self.seq,
            "timestamp": self.timestamp.isoformat(),
            "actor": self.actor,
            "action": self.action,
            "finding_id": self.finding_id,
            "payload": self.payload,
            "prev_hash": self.prev_hash,
        }
        return json.dumps(body, sort_keys=True, separators=(",", ":"), default=str)

    def compute_hash(self) -> str:
        return hashlib.sha256(self.canonical_body().encode("utf-8")).hexdigest()

    def sealed(self) -> "AuditEvent":
        """Return a copy with `hash` filled in."""
        return self.model_copy(update={"hash": self.compute_hash()})

    def is_intact(self) -> bool:
        return self.hash == self.compute_hash()
