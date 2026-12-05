"""Schemas for the data and configuration files in code/src/data (plan Phase 2).

Each loader validates its file completely and raises a clear error on the first problem.
Nothing here guesses a missing value.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Optional

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from proofpath.datapaths import DATA_DIR, REPOS_DIR
from proofpath.models import AppContext, Finding, FindingSource, RuleFamily, VerdictLabel

PROVENANCE = "team-created synthetic (T35)"


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


# --------------------------------------------------------------------------- snapshot manifests


class SnapshotManifest(_Strict):
    """One folder = one repository snapshot (plan task 2.3 / 4.1)."""

    provenance: str = Field(alias="_provenance")
    repository_name: str
    application_id: str
    commit: str = Field(pattern=r"^[0-9a-f]{40}$")
    branch: str
    captured_at: str
    language: str
    build_tool: str
    description: str = ""


def load_snapshot(repo_dir: Path) -> SnapshotManifest:
    return SnapshotManifest.model_validate(json.loads((repo_dir / "snapshot.json").read_text()))


def sample_repo_dirs() -> list[Path]:
    return sorted(p for p in REPOS_DIR.iterdir() if p.is_dir())


# --------------------------------------------------------------------------- inventory


class InventoryFile(_Strict):
    provenance: str = Field(alias="_provenance")
    applications: list[AppContext]

    @model_validator(mode="after")
    def _unique_ids(self) -> "InventoryFile":
        ids = [a.app_id for a in self.applications]
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate app_id in inventory")
        return self

    def by_id(self) -> dict[str, AppContext]:
        return {a.app_id: a for a in self.applications}


def load_inventory(path: Path = DATA_DIR / "inventory.json") -> InventoryFile:
    return InventoryFile.model_validate(json.loads(path.read_text()))


def merge_inventories(files: list[InventoryFile]) -> InventoryFile:
    """Several inventory files as one. The same application in two files must be described identically."""
    apps: dict[str, Any] = {}
    for inv in files:
        for a in inv.applications:
            if a.app_id in apps and apps[a.app_id] != a:
                raise ValueError(f"application {a.app_id!r} is described differently in two inventory files")
            apps.setdefault(a.app_id, a)
    provenance = "; ".join(dict.fromkeys(i.provenance for i in files)) or "merged"
    return InventoryFile.model_validate({"_provenance": provenance,
                                         "applications": [a.model_dump() for a in apps.values()]})


# --------------------------------------------------------------------------- findings dump

CANONICAL_FIELDS = (
    "finding_id", "application_id", "component_id", "scan_type", "cwe", "title", "severity",
    "scanner_confidence", "description", "file_path", "line_number", "affected_version",
    "remediation_guidance",
)
EXTRA_FIELDS = ("end_line", "repository_name", "branch", "commit", "scanner_rule_id", "category", "data_source")


def _blank_to_none(value: Any) -> Any:
    if value is None:
        return None
    if isinstance(value, str) and not value.strip():
        return None
    return value


def canonical_row_to_finding(row: dict[str, Any]) -> Finding:
    """Turn one row in canonical form (JSON object or CSV row) into a Finding.

    Empty values stay None and are listed in missing_fields. Unknown columns are an error.
    """
    unknown = set(row) - set(CANONICAL_FIELDS) - set(EXTRA_FIELDS)
    if unknown:
        raise ValueError(f"unknown columns: {sorted(unknown)}")
    clean = {k: _blank_to_none(v) for k, v in row.items()}
    for key in ("line_number", "end_line"):
        if clean.get(key) is not None:
            try:
                clean[key] = int(clean[key])
            except (TypeError, ValueError):
                raise ValueError(f"{key} must be a whole number, got {row[key]!r}") from None
    clean.pop("data_source", None)  # every canonical-dump row is team-made; official rows use their own loader
    missing = [f for f in CANONICAL_FIELDS if clean.get(f) is None]
    return Finding(
        finding_id=clean["finding_id"],
        application_id=clean.get("application_id"),
        component_id=clean.get("component_id"),
        scan_type=clean.get("scan_type"),
        cwe=clean.get("cwe"),
        title=clean.get("title"),
        severity=clean.get("severity"),
        scanner_confidence=clean.get("scanner_confidence"),
        description=clean.get("description"),
        file_path=clean.get("file_path"),
        line_number=clean.get("line_number"),
        end_line=clean.get("end_line"),
        affected_version=clean.get("affected_version"),
        remediation_guidance=clean.get("remediation_guidance"),
        repository_name=clean.get("repository_name"),
        branch=clean.get("branch"),
        commit=clean.get("commit"),
        scanner_rule_id=clean.get("scanner_rule_id"),
        category=clean.get("category"),
        snapshot_id=clean.get("repository_name"),
        source=FindingSource.TEAM_SYNTHETIC,
        missing_fields=missing,
    )


# --------------------------------------------------------------------------- rule catalogue


class EvidenceSpec(_Strict):
    id: str
    description: str


class RuleWeights(_Strict):
    support: float = Field(gt=0, le=100)
    contradiction: float = Field(gt=0, le=100)


class CatalogueRule(_Strict):
    id: str = Field(pattern=r"^FP-[A-Z]+-\d{3}$")
    family: RuleFamily
    title: str
    description: str
    applies_to_cwe: list[str] = Field(min_length=1)
    excludes_cwe: list[str] = Field(default_factory=list)
    required_evidence: list[EvidenceSpec] = Field(min_length=1)
    disqualifying_evidence: list[EvidenceSpec] = Field(min_length=1)
    assumptions: list[str] = Field(min_length=1)
    weights: RuleWeights

    @field_validator("applies_to_cwe", "excludes_cwe")
    @classmethod
    def _cwe_format(cls, values: list[str]) -> list[str]:
        for v in values:
            if v != "*" and not v.isdigit():
                raise ValueError(f"CWE entries must be digits or '*', got {v!r}")
        return values

    def applies_to(self, cwe: Optional[str]) -> bool:
        if cwe is None:
            return False
        if cwe in self.excludes_cwe:
            return False
        return "*" in self.applies_to_cwe or cwe in self.applies_to_cwe


class RuleCatalogue(_Strict):
    version: str
    families: dict[RuleFamily, str]
    rules: list[CatalogueRule]

    @model_validator(mode="after")
    def _complete(self) -> "RuleCatalogue":
        missing = set(RuleFamily) - set(self.families)
        if missing:
            raise ValueError(f"families not described: {sorted(m.value for m in missing)}")
        uncovered = set(RuleFamily) - {r.family for r in self.rules}
        if uncovered:
            raise ValueError(f"families with no rule: {sorted(m.value for m in uncovered)}")
        ids = [r.id for r in self.rules]
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate rule id")
        return self


def load_rule_catalogue(path: Path = DATA_DIR / "rule_catalogue.yaml") -> RuleCatalogue:
    return RuleCatalogue.model_validate(yaml.safe_load(path.read_text()))


# --------------------------------------------------------------------------- score configs


class FactorSpec(_Strict):
    key: str
    label: str
    weight: float = Field(gt=0)
    explanation: str


class PerItemPenalty(_Strict):
    label: str
    per_item: float = Field(lt=0)
    cap: float = Field(lt=0)
    explanation: str


class UnverifiedItem(_Strict):
    label: str
    points: float = Field(lt=0)


class UnverifiedPenalty(_Strict):
    label: str
    explanation: str
    items: dict[str, UnverifiedItem]
    deployment_profile_when_config_rule: float = Field(lt=0)

    @model_validator(mode="after")
    def _covers_all_checks(self) -> "UnverifiedPenalty":
        from proofpath.models import Verification

        missing = set(Verification.CHECKS) - set(self.items)
        if missing:
            raise ValueError(f"no penalty configured for: {sorted(missing)}")
        return self


class FpThresholds(_Strict):
    class _LikelyFp(_Strict):
        min_fp_confidence: float = Field(ge=0, le=100)
        min_reference_score: float = Field(ge=0, le=100)

    class _LikelyValid(_Strict):
        max_fp_confidence: float = Field(ge=0, le=100)
        requires_unguarded_resolved_path: bool

    class _Guard(_Strict):
        high_fp_confidence: float = Field(ge=0, le=100)
        low_reference_score: float = Field(ge=0, le=100)

    likely_false_positive: _LikelyFp
    likely_valid: _LikelyValid
    guard: _Guard

    @model_validator(mode="after")
    def _ordered(self) -> "FpThresholds":
        if self.likely_valid.max_fp_confidence >= self.likely_false_positive.min_fp_confidence:
            raise ValueError("likely_valid.max_fp_confidence must be below likely_false_positive.min_fp_confidence")
        # The guard must catch everything the FP band would otherwise let through on weak evidence.
        if self.guard.low_reference_score < self.likely_false_positive.min_reference_score:
            raise ValueError("guard.low_reference_score must be >= likely_false_positive.min_reference_score")
        return self


def _weights_sum_to_100(factors: list[FactorSpec]) -> None:
    total = sum(f.weight for f in factors)
    if abs(total - 100) > 1e-9:
        raise ValueError(f"factor weights must sum to 100, got {total}")
    keys = [f.key for f in factors]
    if len(keys) != len(set(keys)):
        raise ValueError("duplicate factor key")


class FpPenalties(_Strict):
    contradiction: PerItemPenalty
    unresolved_on_path: PerItemPenalty
    unverified: UnverifiedPenalty


class FpConfig(_Strict):
    version: str
    score: str = Field(pattern="^fp_confidence$")
    label: str
    explanation: str
    factors: list[FactorSpec]
    penalties: FpPenalties
    thresholds: FpThresholds

    @model_validator(mode="after")
    def _check(self) -> "FpConfig":
        _weights_sum_to_100(self.factors)
        return self


class RefConfig(_Strict):
    version: str
    score: str = Field(pattern="^reference$")
    label: str
    explanation: str
    factors: list[FactorSpec]
    penalties: dict[str, PerItemPenalty]
    evidence_requirements: dict[str, list[str]]

    @model_validator(mode="after")
    def _check(self) -> "RefConfig":
        _weights_sum_to_100(self.factors)
        for key in ("open_unknown", "unresolved_citation"):
            if key not in self.penalties:
                raise ValueError(f"penalty {key!r} missing")
        wanted = {"likely_false_positive", "likely_valid", "needs_manual_review"}
        if set(self.evidence_requirements) != wanted:
            raise ValueError(f"evidence_requirements must cover exactly {sorted(wanted)}")
        return self


def load_fp_config(path: Path = DATA_DIR / "fp_config.yaml") -> FpConfig:
    return FpConfig.model_validate(yaml.safe_load(path.read_text()))


def load_ref_config(path: Path = DATA_DIR / "ref_config.yaml") -> RefConfig:
    return RefConfig.model_validate(yaml.safe_load(path.read_text()))


# --------------------------------------------------------------------------- labels


class Label(_Strict):
    finding_id: str
    label: VerdictLabel
    planted_pattern: str
    duplicate_of: Optional[str] = None
    rationale: str = Field(min_length=10)
    deciding_files: list[str]


class LabelFile(_Strict):
    provenance: str = Field(alias="_provenance")
    split: str = Field(pattern="^(train|test)$")
    note: str = ""
    labels: list[Label]


def load_labels(split: str) -> LabelFile:
    path = DATA_DIR / f"labels_{split}.json"
    data = LabelFile.model_validate(json.loads(path.read_text()))
    if data.split != split:
        raise ValueError(f"{path.name} says split={data.split!r}")
    return data
