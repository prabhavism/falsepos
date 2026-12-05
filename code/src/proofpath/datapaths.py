"""Where ProofPath finds its data. Local files only: nothing here ever touches the network."""

from __future__ import annotations

import os
from pathlib import Path

PACKAGE_DIR = Path(__file__).resolve().parent
DATA_DIR = PACKAGE_DIR.parent / "data"  # code/src/data (team-created synthetic)
REPOS_DIR = DATA_DIR / "repos"


def upload_dir() -> Path:
    """Where uploaded source code is unpacked: $PROOFPATH_UPLOAD_DIR, else code/.uploads/repos (git-ignored).
    Kept apart from the shipped samples, which are never written."""
    return Path(os.environ.get("PROOFPATH_UPLOAD_DIR") or PACKAGE_DIR.parents[1] / ".uploads" / "repos")

OFFICIAL_ZIP_NAME = "Campus_Grad_AI_Vulnerability_Investigator_upload.zip"


def official_zip() -> Path | None:
    """Locate the organisers' data zip without copying or changing it.

    The zip is NOT included in this repository. Order searched:
    $PROOFPATH_OFFICIAL_ZIP, then <repo>/official_data/<zip name>, then /app/official/<zip name> (a Docker volume).
    Returns None when it is absent: the app then runs on the team-created synthetic data only.
    """
    candidates = []
    if os.environ.get("PROOFPATH_OFFICIAL_ZIP"):
        candidates.append(Path(os.environ["PROOFPATH_OFFICIAL_ZIP"]))
    candidates.append(PACKAGE_DIR.parents[2] / "official_data" / OFFICIAL_ZIP_NAME)
    candidates.append(Path("/app/official") / OFFICIAL_ZIP_NAME)
    for path in candidates:
        if path.is_file():
            return path
    return None


def benchmark_dir() -> Path | None:
    """The teammates' 100-finding benchmark folder (findings.json, inventory.json, snapshots/), if present.

    Not included in this repository. Order searched: $PROOFPATH_BENCH_DIR, then <repo>/official_data/benchmark.
    """
    candidates = [Path(os.environ["PROOFPATH_BENCH_DIR"])] if os.environ.get("PROOFPATH_BENCH_DIR") else []
    candidates.append(PACKAGE_DIR.parents[2] / "official_data" / "benchmark")
    return next((p for p in candidates if (p / "findings.json").is_file()), None)


def has_official_data() -> bool:
    return official_zip() is not None


OFFICIAL_MISSING = ("official data zip not found: set PROOFPATH_OFFICIAL_ZIP to its path, or put "
                    f"{OFFICIAL_ZIP_NAME} in official_data/ (see README, 'Official data')")
