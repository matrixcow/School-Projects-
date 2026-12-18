"""
Unit tests: single functions checked with small, hand-made inputs.
They do not depend on any dataset.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from intel.dates import extract_text_dates, parse_field_date
from intel.discovery import TermDiscovery
from intel.entities import normalise_name
from intel.models import PartialDate, Report
from intel.organizations import OrganizationResolver
from intel.parser import quoted_passages, remove_quotes
from intel.places import PlaceResolver, normalise_street

ROOT = Path(__file__).resolve().parents[1]


def make_resolver() -> PlaceResolver:
    return PlaceResolver(ROOT / "config" / "gazetteer.json", ROOT / "config" / "countries.json")


# --------------------------------------------------------------------------- #
# Dates
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("raw, expected", [
    ("4/28/2003", "2003-04-28"),
    ("4/ /2000", "2000-04"),
    (" / /1999", "1999"),
    ("", None),
])
def test_parse_field_date(raw, expected):
    parsed = parse_field_date(raw)
    assert (parsed.iso if parsed else None) == expected


def test_text_dates_ranges_and_relative_days():
    anchor = PartialDate(2003, 12, 15)
    found = extract_text_dates("Mother will meet you in Buffalo on the 28th.", anchor)
    assert found[0].date.iso == "2003-12-28" and found[0].inferred

    found = extract_text_dates("Madrid, Spain [1 - 5 December, 2003]", anchor)
    assert (found[0].date.iso, found[0].end_date.iso) == ("2003-12-01", "2003-12-05")

    assert extract_text_dates("I got the first payment", anchor) == []


def test_partial_date_comparison_uses_shared_precision():
    assert not PartialDate(2003, 4, 2).is_after(PartialDate(2003, 4))
    assert PartialDate(2003, 5, 1).is_after(PartialDate(2003, 4))


# --------------------------------------------------------------------------- #
# Text helpers
# --------------------------------------------------------------------------- #
def test_name_and_street_normalisation():
    assert normalise_name("Mahmud al-Dahab") == "mahmud al dahab"
    assert normalise_name("Dr. Badawi") == "badawi"
    assert normalise_street("# 721 St. Clare St.") == normalise_street("721 St Clare St.")
    assert normalise_street("65 Avenue San Martin") == normalise_street("65 Ave. San Martin")


def test_quotes_are_paired_in_order():
    text = 'He signed "Juan". The letter called it a "little greeting" from them.'
    assert quoted_passages(text) == ["little greeting"]          # "Juan" is under 8 characters
    assert "This letter" not in " ".join(quoted_passages(text))
    assert "little greeting" not in remove_quotes(text)


# --------------------------------------------------------------------------- #
# Automatic place cleaning (changes 1 and 2)
# --------------------------------------------------------------------------- #
def test_country_and_state_spelling_is_corrected():
    resolver = make_resolver()
    assert resolver.normalise_country("Marocco", "X") == "Morocco"
    assert resolver.normalise_country("The Dominican Republic", "X") == "Dominican Republic"
    assert resolver.normalise_country("United States", "X") == "USA"
    assert resolver.normalise_state("TX", "X") == "Texas"
    assert resolver.normalise_state("Illinios", "X") == "Illinois"
    assert {c["type"] for c in resolver.corrections} >= {"country spelling", "state name", "state spelling"}


def test_places_are_learned_from_other_reports():
    resolver = make_resolver()
    places = [resolver.parse(raw, "R1") for raw in [
        " /Springfield/Illinois/USA",          # teaches Springfield -> Illinois
        " /Springfield/ /USA",                  # gets the state filled in
        " /Smallville/ /Narnia",                # unknown country -> issue
        " / /Madrid/Spain",                     # city in the state slot
        " /Madrid/ /Spain",
        " /Santa Domingo/ /Dominican Republic",
        " /Santo Domingo/ /Dominican Republic",
        " /Santo Domingo/ /Dominican Republic",
    ]]
    resolver.resolve_all(places)
    assert places[1].state == "Illinois"
    assert places[3].city == "Madrid" and places[3].state == ""
    assert places[5].city == "Santo Domingo"                       # majority spelling wins
    assert any(issue["type"] == "unknown country" for issue in resolver.issues)
    assert resolver.region_of("USA", "Illinois")["key"] == "US-Illinois"
    assert resolver.region_of("Dominican Republic")["map_name"] == "Dominican Rep."


def test_contradictory_country_is_overridden():
    resolver = make_resolver()
    places = [resolver.parse(raw, "R1") for raw in [" /Cartagena/ /Colombia", " /Cartagena/Columbia/USA"]]
    resolver.resolve_all(places)
    assert (places[1].country, places[1].state) == ("Colombia", "")


# --------------------------------------------------------------------------- #
# Term discovery (changes 3 and 4)
# --------------------------------------------------------------------------- #
def _report(report_id: str, text: str) -> Report:
    return Report(report_id, PartialDate(2004, 1, 1), [], "", text, [], [], [], [])


def test_code_words_found_from_repeated_quotes():
    reports = [
        _report("R1", 'Intercepted call. The caller says: "The guests will arrive with the parcels soon."'),
        _report("R2", 'Intercepted call. The reply is: "Our guests are ready for the trip."'),
        _report("R3", 'Intercepted call. The caller says: "Two more guests are coming next week."'),
        _report("R4", "A report about the trip and the parcels sent by mail."),
    ]
    found = {item["term"] for item in TermDiscovery(set()).find_code_words(reports)}
    assert "guests" in found               # quoted in three reports, never in narrative
    assert "parcels" not in found          # only quoted once


def test_names_are_never_proposed():
    discovery = TermDiscovery({"hijazi"})
    assert "hijazi" not in discovery.candidate_terms("Hijazi wired the money to Hijazi")


# --------------------------------------------------------------------------- #
# Organisations
# --------------------------------------------------------------------------- #
def _org_report(report_id: str, text: str, field: list[str]) -> Report:
    return Report(report_id, PartialDate(2004, 1, 1), [], "", text, [], [], [], field)


def test_organisations_found_in_text_and_merged():
    rules = {"aliases": {}, "threat_groups": ["Free Land Front"], "type_rules": [["Lines", "transport"]]}
    reports = [
        _org_report("R1", "They booked with the Royal Norwegian Lines. The Free Land Front [FLF] met.", []),
        _org_report("R2", "Members of the FLF were seen.", ["Central Russian Airlines", "MI 5"]),
        _org_report("R3", "A First Officer of Central Russia Airlines visited.", ["Central Russia Airlines", "MI 6"]),
        _org_report("R4", "Nothing here.", ["Al Badr II training camp", "Al-Badr I training camp"]),
    ]
    organizations, report_orgs, review = OrganizationResolver(rules).build(reports)
    names = {org.name for org in organizations.values()}
    assert "Royal Norwegian Lines" in names                                  # found in text
    assert "First Officer of Central Russia Airlines" not in names           # 'X of Y' keeps Y
    assert {"MI 5", "MI 6", "Al Badr II training camp", "Al-Badr I training camp"} <= names   # numbers differ
    merged = [{m["canonical"], *m["variants"]} for m in review["organization_merges"]]
    assert {"Central Russian Airlines", "Central Russia Airlines"} in merged    # near-identical spellings
    assert "O_Free_Land_Front" in report_orgs["R2"]                          # FLF learned from [FLF]


def test_people_linked_only_to_organisations_named_near_them():
    from intel.network import people_near_organization
    persons = ["P_a", "P_b", "P_c"]
    sentence_sets = {"P_a": {0}, "P_b": {2}, "P_c": {4}}
    # Org in sentence 3, which names nobody: look back to sentence 2.
    assert people_near_organization([3], set(), sentence_sets, persons) == ["P_b"]
    # Sentence 2 names another organisation: use the sentence after instead.
    assert people_near_organization([3], {2}, sentence_sets, persons) == ["P_c"]
    # Not named in the text: everyone in the report.
    assert people_near_organization([], set(), sentence_sets, persons) == persons
