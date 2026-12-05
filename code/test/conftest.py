"""Shared fixtures. Everything is local and offline."""

from __future__ import annotations

import csv
import importlib.util
import json
import os
import tempfile
import zipfile
from pathlib import Path

import pytest

# Uploaded code goes to a throw-away folder in tests, never to code/.uploads.
os.environ["PROOFPATH_UPLOAD_DIR"] = tempfile.mkdtemp(prefix="proofpath-uploads-")

from proofpath.datapaths import DATA_DIR, OFFICIAL_MISSING, official_zip

SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "scripts"


@pytest.fixture(scope="session")
def official_cases() -> list[dict]:
    """The organisers' 20 findings, read straight from their zip (never modified)."""
    path = official_zip()
    if path is None:
        pytest.skip(OFFICIAL_MISSING)
    with zipfile.ZipFile(path) as z:
        names = sorted(n for n in z.namelist() if "/02_current_vulnerabilities/CASE-" in n)
        return [json.loads(z.read(n)) for n in names]


@pytest.fixture(scope="session")
def official_java_names() -> set[str]:
    if official_zip() is None:
        pytest.skip(OFFICIAL_MISSING)
    with zipfile.ZipFile(official_zip()) as z:
        return {Path(n).name for n in z.namelist() if n.endswith(".java")}


@pytest.fixture(scope="session")
def dump_json_rows() -> list[dict]:
    return json.loads((DATA_DIR / "findings_dump.json").read_text())["findings"]


@pytest.fixture(scope="session")
def dump_csv_rows() -> list[dict]:
    with (DATA_DIR / "findings_dump.csv").open(newline="") as fh:
        return list(csv.DictReader(fh))


@pytest.fixture(scope="session")
def generator():
    """The data generator script, imported as a module (it does not run on import)."""
    spec = importlib.util.spec_from_file_location("build_team_data", SCRIPTS_DIR / "build_team_data.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module
