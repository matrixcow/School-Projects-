"""
Shared test fixtures.

The dataset defaults to data/dataset.txt. To check a different set of
reports against the dataset-independent tests, run:

    INTEL_DATASET=path/to/reports.txt python -m pytest -q
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from intel.pipeline import Pipeline

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DATASET = ROOT / "data" / "dataset.txt"
DATASET = Path(os.environ.get("INTEL_DATASET", DEFAULT_DATASET))


@pytest.fixture(scope="session")
def pipeline_run():
    """Run the pipeline once; return (pipeline, bundle)."""
    pipeline = Pipeline(ROOT / "config")
    bundle = pipeline.run(DATASET)
    return pipeline, bundle


@pytest.fixture(scope="session")
def bundle(pipeline_run):
    return pipeline_run[1]
