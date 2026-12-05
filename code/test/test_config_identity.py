"""Step 1: engine settings come from config, and moving them there changed no verdict or score.

The reference fingerprints in test/data/golden_verdicts.json were recorded with the engine *before*
the settings moved to engine_config.yaml. The official 20 and the benchmark are checked when present."""

import json
import sys
from pathlib import Path

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import golden  # noqa: E402

from proofpath.datapaths import benchmark_dir, has_official_data
from proofpath.engine_config import ENGINE_CONFIG_PATH, EngineConfig

REF = json.loads(golden.REFERENCE.read_text())
NOW = golden.current()


@pytest.mark.parametrize("dataset", [pytest.param("synthetic", marks=pytest.mark.skipif(
                                         not has_official_data(), reason="official zip not present")),
                                     pytest.param("synthetic_without_official", marks=pytest.mark.skipif(
                                         has_official_data(), reason="official zip present")),
                                     pytest.param("official", marks=pytest.mark.skipif(
                                         not has_official_data(), reason="official zip not present")),
                                     pytest.param("benchmark", marks=pytest.mark.skipif(
                                         benchmark_dir() is None, reason="benchmark folder not present"))])
def test_every_verdict_and_score_is_unchanged(dataset):
    assert NOW[dataset] == REF[dataset]


def test_reference_covers_all_datasets():
    assert len(REF["synthetic"]) == len(REF["synthetic_without_official"]) == 52
    assert len(REF["official"]) == 20 and len(REF["benchmark"]) == 100


def test_a_typo_in_the_engine_config_fails_loudly():
    raw = yaml.safe_load(ENGINE_CONFIG_PATH.read_text())
    raw["relevant_guards"]["89"] = ["ALOWLIST"]
    with pytest.raises(Exception):
        EngineConfig.model_validate(raw)
    raw = yaml.safe_load(ENGINE_CONFIG_PATH.read_text())
    raw["unknown_setting"] = 1
    with pytest.raises(Exception):
        EngineConfig.model_validate(raw)


def test_a_config_change_does_change_scores(monkeypatch):
    from proofpath import scoring
    from proofpath.models import GuardStatus
    from proofpath.context import Workspace, load_all_findings
    from proofpath.verdict import analyse
    f = next(x for x in load_all_findings().findings if x.finding_id == "T35-TIX-007")
    before = analyse(Workspace(), f).verdict.fp_confidence.total
    monkeypatch.setitem(scoring.GUARD_STRENGTH, GuardStatus.INSUFFICIENT, 0.0)
    monkeypatch.setitem(scoring.GUARD_STRENGTH, GuardStatus.UNKNOWN, 0.0)
    monkeypatch.setitem(scoring.GUARD_STRENGTH, GuardStatus.PRESENT, 0.5)
    assert analyse(Workspace(), f).verdict.fp_confidence.total != before
