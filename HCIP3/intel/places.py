"""
Place parsing and automatic cleaning.

The PLACES field uses ``street/city/state/country`` but is inconsistent:

* extra slashes      ``562 Fenkell Ave./ /Detroit/Michigan/USA``
* shifted parts      ``Catalan Hotel/ /Madrid/Spain``  (city in the state slot)
* missing parts      `` /Kansas City/ /USA``            (no state)
* misspellings       ``Marocco``, ``Santa Domingo``, ``Cuidad Acuna``
* wrong country      ``/Cartagena/Columbia/USA``

Cleaning is automatic and needs no dataset-specific rules:

1. **Spelling** of countries and US states is checked against
   ``config/countries.json`` (generated from the map outline files). Close
   misspellings are corrected (``Marocco`` -> ``Morocco``); abbreviations are
   expanded (``TX`` -> ``Texas``).
2. **City spellings** that are almost identical (``Santa Domingo`` /
   ``Santo Domingo``) are unified, preferring the gazetteer spelling, then
   the most common one.
3. **Learning from the dataset**: if a city appears anywhere with its
   country (and US state), that is used to fill the same city elsewhere.
4. The small **gazetteer** (``config/gazetteer.json``) is consulted only for
   cities that never appear with a country or state.

Every change is recorded in ``corrections`` and every place that could not
be resolved in ``issues``; both are shown in the GUI's Data quality tab.
"""

from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from difflib import SequenceMatcher, get_close_matches
from pathlib import Path
from typing import Optional

from intel.models import Place

# Fuzzy-match thresholds (SequenceMatcher ratio, 0-1).
COUNTRY_MATCH = 0.8
STATE_MATCH = 0.85
CITY_MATCH = 0.8

# Common street-word variants mapped to one canonical abbreviation.
_STREET_WORDS = {
    "street": "st", "st.": "st", "avenue": "ave", "ave.": "ave", "av": "ave",
    "road": "rd", "rd.": "rd", "boulevard": "blvd", "blvd.": "blvd",
    "drive": "dr", "dr.": "dr", "circle": "cir",
}


def normalise_street(street: str) -> str:
    """Normalise a street address so variants compare equal.

    >>> normalise_street("# 721 St. Clare St.")
    '721 st clare st'
    >>> normalise_street("65 Avenue San Martin")
    '65 ave san martin'
    """
    text = street.lower().replace("#", " ").replace(",", " ")
    words = [_STREET_WORDS.get(word, word.rstrip(".")) for word in text.split()]
    return " ".join(word for word in words if word)


def street_search_pattern(street: str) -> Optional[re.Pattern]:
    """Regex that finds a PLACES street inside the description text.

    Matches on the house number plus the first word of the street name, which
    tolerates the punctuation differences between the two fields
    ('#11 Apple St.' vs '11 Apple St').
    """
    match = re.match(r"#?\s*(\d+)\s+([\w'\-]+)", street)
    if match:
        number, first_word = match.groups()
        return re.compile(rf"#?\s?\b{number}\s+{re.escape(first_word)}", re.IGNORECASE)
    if street:
        # Named landmarks such as 'Seashore Hotel' or 'Sears Tower'.
        return re.compile(re.escape(street.rstrip(".")), re.IGNORECASE)
    return None


class PlaceResolver:
    """Cleans raw place strings and assigns each place a map region."""

    def __init__(self, gazetteer_path: Path, countries_path: Path):
        with open(gazetteer_path, encoding="utf-8") as handle:
            gazetteer = json.load(handle)
        with open(countries_path, encoding="utf-8") as handle:
            reference = json.load(handle)

        # Gazetteer: lower-case city -> {'name', 'country', 'state'}.
        self.gazetteer: dict[str, dict] = {
            name.lower(): {"name": name, **entry}
            for name, entry in gazetteer.items() if not name.startswith("_")
        }

        # Country lookup: any known form (lower case) -> canonical name.
        self.country_lookup: dict[str, str] = {}
        self.map_names: dict[str, str] = {}
        for country in reference["countries"]:
            self.map_names[country["name"]] = country["map_name"]
            for form in [country["name"], country["map_name"], *country["aliases"]]:
                self.country_lookup[form.lower()] = country["name"]

        # US states by name and by postal abbreviation.
        self.us_states: set[str] = set(reference["us_states"])
        self.state_lookup: dict[str, str] = {}
        for state, abbreviation in reference["us_states"].items():
            self.state_lookup[state.lower()] = state
            self.state_lookup[abbreviation.lower()] = state

        self.corrections: list[dict] = []
        self.issues: list[dict] = []
        self.city_variants: dict[str, str] = {}      # any seen spelling -> canonical city
        self.city_regions: dict[str, tuple[str, str]] = {}   # canonical city -> (country, state)
        self.gazetteer_used: Counter = Counter()

    # ------------------------------------------------------------------ #
    # Spelling helpers
    # ------------------------------------------------------------------ #
    def _record(self, kind: str, report_id: str, before: str, after: str) -> None:
        self.corrections.append({"type": kind, "report_id": report_id, "before": before, "after": after})

    def normalise_country(self, value: str, report_id: str) -> str:
        """Canonical country name, correcting close misspellings."""
        text = re.sub(r"^the\s+", "", value.strip(), flags=re.IGNORECASE)
        if not text:
            return ""
        exact = self.country_lookup.get(text.lower())
        if exact:
            if exact != value.strip():
                self._record("country name", report_id, value.strip(), exact)
            return exact
        close = get_close_matches(text.lower(), self.country_lookup.keys(), n=1, cutoff=COUNTRY_MATCH)
        if close:
            corrected = self.country_lookup[close[0]]
            self._record("country spelling", report_id, value.strip(), corrected)
            return corrected
        return text                      # unknown; reported as an issue later

    def normalise_state(self, value: str, report_id: str) -> str:
        """Canonical US state name, expanding abbreviations and fixing typos."""
        text = value.strip()
        if not text:
            return ""
        exact = self.state_lookup.get(text.lower().rstrip("."))
        if exact:
            if exact != text:
                self._record("state name", report_id, text, exact)
            return exact
        close = get_close_matches(text, list(self.us_states), n=1, cutoff=STATE_MATCH)
        if close:
            self._record("state spelling", report_id, text, close[0])
            return close[0]
        return text

    # ------------------------------------------------------------------ #
    # Step A: parse one PLACES entry (slots and spelling only)
    # ------------------------------------------------------------------ #
    def parse(self, raw: str, report_id: str = "") -> Optional[Place]:
        """Split one PLACES entry into a Place with normalised spellings."""
        parts = [part.strip() for part in raw.split("/")]
        if not any(parts):
            return None
        # Collapse to exactly four slots by dropping surplus empty slots.
        while len(parts) > 4 and "" in parts[1:]:
            parts.pop(parts.index("", 1))
        street, city, state, country = (parts + [""] * 4)[:4]

        country = self.normalise_country(country, report_id)
        if country == "USA":
            state = self.normalise_state(state, report_id)
        return Place(raw=raw.strip(), street=street, city=city, state=state, country=country,
                     report_id=report_id)

    # ------------------------------------------------------------------ #
    # Step B: dataset-wide resolution
    # ------------------------------------------------------------------ #
    def resolve_all(self, places: list[Place]) -> None:
        """Fill and correct places using everything seen in the dataset."""
        self._backfill_street_cities(places)
        self._move_cities_out_of_state_slot(places)
        self._unify_city_spellings(places)
        self._learn_city_regions(places)
        self._fill_from_learning(places)
        self._report_issues(places)

    def _backfill_street_cities(self, places: list[Place]) -> None:
        """Give a city to street-only places using the same street seen elsewhere.

        Example: '73 Rue Duhesme/ / /' in CIA_7 borrows 'Paris' from NSA_1.
        """
        donors: dict[str, Place] = {}
        for place in places:
            if place.street and place.city:
                donors.setdefault(normalise_street(place.street), place)
        for place in places:
            if place.street and not place.city:
                donor = donors.get(normalise_street(place.street))
                if donor:
                    place.city, place.state, place.country = donor.city, donor.state, donor.country
                    self._record("filled from same street", place.report_id, place.raw, place.label)

    def _known_city_names(self, places: list[Place]) -> set[str]:
        names = {place.city.lower() for place in places if place.city}
        return names | set(self.gazetteer)

    def _move_cities_out_of_state_slot(self, places: list[Place]) -> None:
        """'Catalan Hotel/ /Madrid/Spain': a known city in the state slot moves to the city slot."""
        known = self._known_city_names(places)
        for place in places:
            if not place.city and place.state and place.state not in self.us_states \
                    and place.state.lower() in known:
                place.city, place.state = place.state, ""
                self._record("city moved from state slot", place.report_id, place.raw, place.city)

    def _unify_city_spellings(self, places: list[Place]) -> None:
        """Merge near-identical city spellings ('Cuidad Acuna' -> 'Ciudad Acuna')."""
        counts = Counter(place.city for place in places if place.city)
        countries: dict[str, set[str]] = defaultdict(set)
        for place in places:
            if place.city and place.country:
                countries[place.city].add(place.country)

        def preference(name: str) -> tuple:
            return (name.lower() in self.gazetteer, counts[name], name)

        canonical = {name: name for name in counts}
        names = sorted(counts, key=preference, reverse=True)
        for index, name in enumerate(names):
            for better in names[:index]:
                if canonical[better] != better:
                    continue
                compatible = not countries[name] or not countries[better] or countries[name] & countries[better]
                if compatible and SequenceMatcher(None, name.lower(), better.lower()).ratio() >= CITY_MATCH:
                    canonical[name] = better
                    break
        for place in places:
            if place.city and canonical[place.city] != place.city:
                self._record("city spelling", place.report_id, place.city, canonical[place.city])
                self.city_variants[place.city] = canonical[place.city]
                place.city = canonical[place.city]
        for name, target in canonical.items():
            self.city_variants.setdefault(name, target)

    def _learn_city_regions(self, places: list[Place]) -> None:
        """Majority vote of (country, state) for each city across the dataset."""
        votes: dict[str, Counter] = defaultdict(Counter)
        for place in places:
            if not place.city or not self._is_known_country(place.country):
                continue
            if place.country == "USA" and place.state not in self.us_states:
                continue                          # a US place without a valid state teaches nothing
            votes[place.city][(place.country, place.state if place.country == "USA" else "")] += 1
        self.city_regions = {city: counter.most_common(1)[0][0] for city, counter in votes.items()}

    def _fill_from_learning(self, places: list[Place]) -> None:
        """Fill missing or contradictory country / state values."""
        for place in places:
            if not place.city:
                continue
            learned = self.city_regions.get(place.city)
            source = "other reports"
            if learned is None:
                entry = self.gazetteer.get(place.city.lower())
                if entry:
                    learned, source = (entry["country"], entry.get("state", "")), "gazetteer"
            if learned is None:
                continue
            country, state = learned
            # A US place whose 'state' is not a US state is really somewhere else
            # ('/Cartagena/Columbia/USA' -> Cartagena, Colombia).
            contradicts = place.country == "USA" and place.state and place.state not in self.us_states \
                and country != "USA"
            missing = not place.country or (place.country == "USA" and place.state not in self.us_states
                                            and country == "USA")
            if contradicts or missing:
                before = place.label
                place.country = country
                place.state = state if country == "USA" else ("" if contradicts else place.state)
                if source == "gazetteer":
                    self.gazetteer_used[place.city] += 1
                self._record(f"filled from {source}", place.report_id, before, place.label)

    def _report_issues(self, places: list[Place]) -> None:
        for place in places:
            if not place.country:
                self.issues.append({"type": "no country", "report_id": place.report_id, "place": place.raw,
                                    "detail": "Country could not be determined; add the city to gazetteer.json."})
            elif not self._is_known_country(place.country):
                self.issues.append({"type": "unknown country", "report_id": place.report_id, "place": place.raw,
                                    "detail": f"'{place.country}' is not a recognised country (add it as an alias "
                                              "in config/countries.json if it is one)."})
            elif place.country == "USA" and place.state not in self.us_states:
                self.issues.append({"type": "no US state", "report_id": place.report_id, "place": place.raw,
                                    "detail": "The report names the USA without a city or state, so it cannot "
                                              "be shaded on the map. Nothing to fix unless the state is known."})

    # ------------------------------------------------------------------ #
    # Lookups used by later stages
    # ------------------------------------------------------------------ #
    def _is_known_country(self, country: str) -> bool:
        return bool(country) and country in self.map_names

    def region_of(self, country: str, state: str = "") -> Optional[dict]:
        """Map region for a place: its US state, or its country elsewhere.

        Returns {'key', 'name', 'layer', 'map_name'}, or None for places with
        no recognised country (e.g. 'Caribbean').
        """
        if country == "USA" and state in self.us_states:
            return {"key": f"US-{state}", "name": state, "layer": "state", "map_name": state}
        if not self._is_known_country(country):
            return None
        return {"key": country, "name": country, "layer": "country", "map_name": self.map_names[country]}

    def region_of_city(self, city_name: str) -> Optional[dict]:
        """Map region for a city named in a sentence."""
        city = self.city_variants.get(city_name, city_name)
        learned = self.city_regions.get(city)
        if learned is None and city.lower() in self.gazetteer:
            entry = self.gazetteer[city.lower()]
            learned = (entry["country"], entry.get("state", ""))
        return self.region_of(*learned) if learned else None

    def known_city_names(self) -> list[str]:
        """Every city spelling seen in the data or the gazetteer (for spotting cities in text)."""
        names = set(self.city_variants) | set(self.city_regions)
        names |= {entry["name"] for entry in self.gazetteer.values()}
        return sorted(name for name in names if name)
