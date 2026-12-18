"""
Regression tests for the provided dataset (data/dataset.txt) only.

They pin down findings confirmed by reading the reports, so a change to the
code or config that breaks one is caught immediately. They are skipped when
INTEL_DATASET points at a different file.
"""

from __future__ import annotations

import pytest

from tests.conftest import DATASET, DEFAULT_DATASET

pytestmark = pytest.mark.skipif(DATASET.resolve() != DEFAULT_DATASET.resolve(),
                                reason="findings are specific to the provided dataset")


def _person(bundle, name):
    return next(p for p in bundle["persons"] if p["name"] == name)


def test_all_reports_parsed(bundle):
    assert bundle["meta"]["report_count"] == 111


@pytest.mark.parametrize("canonical, alias", [
    ("Abu Hafs", "Abdillah Zinedine"),
    ("Abu Hafs", "Mehdi Rafiki"),
    ("Satam Derwish", "R. Derwish"),
    ("Rifai Qasim", "Omar Blakely"),
    ("Raeed Beandali", "Ralph Bean"),
    ("Saeed Hasham", "Yasir Salman"),
    ("Riduan Sungkar", "Omar Evertts"),
    ("Adnan Hijazi", "A. H."),
])
def test_aliases_resolved(bundle, canonical, alias):
    assert alias in _person(bundle, canonical)["aliases"]


def test_false_merges_avoided(bundle):
    names = {p["name"] for p in bundle["persons"]}
    # 'a man identified as Hector Lopez' is a different person from Cesar Arze
    assert {"Hector Lopez", "Cesar Arze"} <= names
    # Shared surnames, different people
    assert {"Fahd Jehani", "Khaled Jehani", "Jamal al Shibh", "Ramzi al Shibh"} <= names


def test_bystanders_ranked_low(bundle):
    for name in ("Ruth Tucker", "Howard Clark", "Mike Sanders"):
        assert _person(bundle, name)["status"] == "witness"


def test_cruise_returns_are_planned_events(bundle):
    planned = {(e["report_id"], e["date"]) for e in bundle["events"] if e["status"] == "planned"}
    assert ("FBI_40", "2004-12-19") in planned
    assert ("FBI_41", "2004-12-19") in planned


def test_spelling_mismatch_flagged(bundle):
    assert any("O'alley" in issue["detail"] for issue in bundle["quality"]["name_issues"])


def test_place_errors_fixed_automatically(bundle):
    corrections = {(c["before"], c["after"]) for c in bundle["quality"]["place_corrections"]}
    assert ("Marocco", "Morocco") in corrections
    assert ("Columbia", "Colombia") in corrections
    assert ("Santa Domingo", "Santo Domingo") in corrections
    assert ("Cuidad Acuna", "Ciudad Acuna") in corrections
    regions = {region["key"] for region in bundle["regions"]}
    assert {"US-Missouri", "Colombia", "Morocco", "Dominican Republic"} <= regions   # Kansas City -> Missouri


def test_code_words_found(bundle):
    found = {item["term"] for item in bundle["quality"]["code_words"]}
    assert {"antibiotics", "medical supplies", "guests"} <= found


def test_cruise_lines_found_in_text(bundle):
    found = {(f["report_id"], f["name"]) for f in bundle["quality"]["organizations_found_in_text"]}
    assert {("FBI_40", "Majestic Lines"), ("FBI_41", "Royal Norwegian Lines"), ("FBI_41", "Sea Aire Lines")} <= found
