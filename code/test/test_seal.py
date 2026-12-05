"""Plan task 6.8: reproducibility seal."""

from fixtures import investigate

from proofpath.schemas import load_fp_config, load_ref_config
from proofpath.seal import seal, seal_parts
from proofpath.verdict import analyse
from test_rule_checks import API, AUTHZ

FILES = {**AUTHZ, "Api.java": API.format(m1="safe", m2="safe")}


def _seal(files, fp_cfg=None):
    inv, ws = investigate(files, "Repo.java", 3, 5)
    return analyse(ws, inv.finding, fp_cfg=fp_cfg).verdict.seal


def test_same_inputs_same_seal():
    assert _seal(FILES) == _seal(FILES) and _seal(FILES).startswith("sha256:")


def test_any_code_change_changes_the_seal():
    assert _seal(FILES) != _seal({**FILES, "Repo.java": FILES["Repo.java"] + "\n"})


def test_a_threshold_change_changes_the_seal():
    cfg = load_fp_config()
    th = cfg.thresholds.model_copy(update={"likely_valid": cfg.thresholds.likely_valid.model_copy(
        update={"max_fp_confidence": 25.0})})
    assert _seal(FILES) != _seal(FILES, cfg.model_copy(update={"thresholds": th}))


def test_parts_are_listed_for_display():
    inv, ws = investigate(FILES, "Repo.java", 3, 5)
    parts = seal_parts(inv, ws.catalogue, load_fp_config(), load_ref_config())
    assert set(parts) == {"engine", "finding", "snapshot", "inventory_record", "rule_catalogue", "fp_config",
                          "ref_config", "history_map", "engine_config"}
    assert seal(parts) == seal(dict(reversed(list(parts.items()))))
