"""Engine settings from code/src/data/engine_config.yaml (guard relevance, pathless CWEs, search limits).

Loaded once at import. Values are validated here so a typo fails loudly at start-up, not mid-analysis.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Optional

import yaml
from pydantic import BaseModel, ConfigDict

from proofpath.datapaths import DATA_DIR
from proofpath.models import GuardKind, GuardStatus

ENGINE_CONFIG_PATH = DATA_DIR / "engine_config.yaml"


class EngineConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: str
    authorization_cwes: list[str]
    relevant_guards: dict[str, list[GuardKind]]
    default_relevant_guards: list[GuardKind]
    pathless_cwes: list[str]
    uncertain_disqualifiers: list[str]
    explained_by: dict[str, str]
    guard_strength: dict[GuardStatus, float]
    max_rule_support: float
    max_path_depth: int
    max_paths: int


@lru_cache(maxsize=1)
def load_engine_config(path: Optional[str] = None) -> EngineConfig:
    return EngineConfig.model_validate(yaml.safe_load(open(path or ENGINE_CONFIG_PATH).read()))


ENGINE = load_engine_config()
