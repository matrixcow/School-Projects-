"""
Invariant tests: rules that must hold for ANY set of reports in the
expected format. Run them against new data with:

    INTEL_DATASET=path/to/reports.txt python -m pytest tests/test_invariants.py -q
"""

from __future__ import annotations

import json
import re
from collections import Counter

from tests.conftest import DATASET, ROOT


def test_every_report_block_is_parsed(bundle):
    text = DATASET.read_text(encoding="utf-8", errors="replace")
    blocks = len(re.findall(r"^\s*REPORT\s*$", text, flags=re.MULTILINE))
    ids = [report["id"] for report in bundle["reports"]]
    assert len(ids) == blocks
    assert len(set(ids)) == len(ids), "report IDs must be unique"


def test_no_name_belongs_to_two_people(bundle):
    owners = Counter(alias.lower() for person in bundle["persons"] for alias in {person["name"], *person["aliases"]})
    assert [name for name, count in owners.items() if count > 1] == []


def test_mentions_point_at_the_right_text(bundle):
    for report in bundle["reports"]:
        for mention in report["mentions"]:
            start = mention["start"]
            assert report["description"][start:start + len(mention["surface"])] == mention["surface"]


def test_event_status_matches_dates(bundle):
    report_date = {report["id"]: report["date"] for report in bundle["reports"]}
    for event in bundle["events"]:
        if event["status"] == "planned" and event["date"] and report_date[event["report_id"]]:
            shared = min(len(event["date"]), len(report_date[event["report_id"]]))
            assert event["date"][:shared] > report_date[event["report_id"]][:shared], event
        if event["status"] == "occurred":
            assert event["date"] is not None


def test_storylines_partition_the_reports(bundle):
    assigned = Counter(rid for thread in bundle["threads"] for rid in thread["report_ids"])
    assert set(assigned) == {report["id"] for report in bundle["reports"]}
    assert max(assigned.values()) == 1, "a report must be in exactly one storyline"


def test_suspect_scores_are_bounded_and_sorted(bundle):
    scores = [person["score"] for person in bundle["persons"]]
    assert all(0 <= score <= 100 for score in scores)
    assert scores == sorted(scores, reverse=True)
    assert {person["tier"] for person in bundle["persons"]} <= {"high", "medium", "low"}


def test_every_region_exists_on_the_map(bundle):
    reference = json.loads((ROOT / "config" / "countries.json").read_text(encoding="utf-8"))
    map_countries = {country["map_name"] for country in reference["countries"]}
    for region in bundle["regions"]:
        expected = set(reference["us_states"]) if region["layer"] == "state" else map_countries
        assert region["map_name"] in expected, region["key"]


def test_every_place_is_mapped_or_reported(bundle):
    mapped = {rid for region in bundle["regions"] for rid in region["report_ids"]}
    flagged = {(issue["report_id"], issue["place"]) for issue in bundle["quality"]["place_issues"]}
    for report in bundle["reports"]:
        for place in report["places"]:
            assert report["id"] in mapped or (report["id"], place["raw"]) in flagged, place["raw"]


def test_graph_links_reference_existing_nodes(bundle):
    node_ids = {node["id"] for node in bundle["graph"]["nodes"]}
    assert {person["entity_id"] for person in bundle["persons"]} <= node_ids
    for link in bundle["graph"]["links"]:
        assert link["source"] in node_ids and link["target"] in node_ids


def test_discovered_terms_are_not_names(bundle, pipeline_run):
    pipeline = pipeline_run[0]
    name_words = {word for person in bundle["persons"] for alias in person["aliases"] + [person["name"]]
                  for word in alias.lower().split()}
    name_words |= {city.lower() for city in pipeline.places.known_city_names()}
    for item in bundle["quality"]["code_words"] + bundle["quality"]["suggested_terms"]:
        assert not set(item["term"].split()) & name_words, item["term"]


def test_gui_data_file_is_valid(bundle, tmp_path):
    from intel.pipeline import write_outputs

    paths = write_outputs(bundle, tmp_path / "out", tmp_path / "web")
    script = paths[-1].read_text(encoding="utf-8")
    assert script.startswith("// Generated")
    payload = script.split("window.INTEL_DATA = ", 1)[1].rstrip().rstrip(";")
    assert json.loads(payload)["meta"]["report_count"] == len(bundle["reports"])


def test_organisations_are_not_duplicated(bundle):
    keys = Counter(re.sub(r"[^a-z0-9]", "", org["name"].lower()) for org in bundle["organizations"])
    assert [key for key, count in keys.items() if count > 1] == []
