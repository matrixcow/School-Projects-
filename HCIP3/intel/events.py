"""
Event extraction: turn sentences into dated events for the timeline and map.

Each sentence that contains a date becomes one event per date. An event is
classed as:

* ``planned``    - its date is after the report was written, or it is an
                   undated statement of intent ('there would be big events
                   in Houston, Chicago ... during the next year');
* ``occurred``   - an action dated on or before the report date;
* ``background`` - a year-only biographical fact ('born in 1970').

Citations of other reports ('[see CIA report for 17 April, 2003]') are not
events and are skipped.
"""

from __future__ import annotations

import re
from intel.dates import extract_text_dates
from intel.models import Event, Mention, PartialDate, Report
from intel.parser import split_sentences
from intel.places import street_search_pattern
from intel.threats import ReportThreat

_CITATION_BEFORE = re.compile(r"report(?:\s+(?:of|for|dated))?:?\s*[\d\s,A-Za-z]{0,6}$", re.IGNORECASE)


class EventExtractor:
    """Builds ``Event`` objects for one report at a time."""

    def __init__(self, city_names: list[str]):
        # Longest names first so 'Miami Beach' wins over 'Miami'.
        self.city_patterns = [
            (name, re.compile(rf"\b{re.escape(name)}\b"))
            for name in sorted(city_names, key=len, reverse=True)
        ]

    # ------------------------------------------------------------------ #
    def extract(self, report: Report, mentions: list[Mention], threat: ReportThreat,
                person_names: dict[str, str]) -> list[Event]:
        events: list[Event] = []
        anchor: PartialDate = report.report_date
        sentences = split_sentences(report.description)

        for index, (offset, sentence) in enumerate(sentences):
            sentence_threat = threat.sentences[index] if index < len(threat.sentences) else None
            persons = self._persons_near(index, mentions, person_names)
            places = self.places_in(sentence, report)
            categories = sorted(sentence_threat.categories) if sentence_threat else []
            score = sentence_threat.score if sentence_threat else 0

            found_dates, seen = [], set()
            for item in extract_text_dates(sentence, anchor):
                key = (item.date, item.end_date)
                if self._is_citation(sentence, item.start) or key in seen:
                    continue  # skip report citations and repeated dates
                seen.add(key)
                found_dates.append(item)
            for item in found_dates:
                status = self._classify(item.date, report.report_date)
                events.append(Event(
                    report_id=report.report_id, date=item.date, end_date=item.end_date,
                    status=status, sentence=sentence, persons=persons, places=places,
                    threat_categories=categories, date_text=item.text,
                    inferred=item.inferred, threat_score=score,
                ))
                # A fully specified date becomes the anchor for later relative
                # dates ('on the 28th' after 'on 15 December, 2003').
                if item.date.precision == "day" and not item.inferred:
                    anchor = item.date

            # Undated intent with threat content ('would be big events ...').
            if not found_dates and sentence_threat and sentence_threat.planned and score >= 2:
                events.append(Event(
                    report_id=report.report_id, date=None, end_date=None, status="planned",
                    sentence=sentence, persons=persons, places=places,
                    threat_categories=categories, threat_score=score,
                ))
        return events

    # ------------------------------------------------------------------ #
    @staticmethod
    def _persons_near(index: int, mentions: list[Mention], person_names: dict[str, str]) -> list[str]:
        """People named in the sentence; if none, in the closest sentence within two.

        Handles follow-up sentences such as 'This ship leaves Freeport on
        17 December, 2004', whose subjects were named just before.
        """
        for offset in (0, -1, 1, -2, 2):
            names = {person_names[m.entity_id] for m in mentions if m.sentence_index == index + offset}
            if names:
                return sorted(names)
        return []

    @staticmethod
    def _classify(date: PartialDate, report_date: PartialDate) -> str:
        if date.precision == "year" and not date.is_after(report_date):
            return "background"
        if report_date.year and date.is_after(report_date):
            return "planned"
        return "occurred"

    @staticmethod
    def _is_citation(sentence: str, start: int) -> bool:
        """True for dates that only cite another report."""
        return bool(_CITATION_BEFORE.search(sentence[max(0, start - 30):start]))

    def places_in(self, sentence: str, report: Report) -> list[str]:
        """Labels of report places (or gazetteer cities) named in the sentence."""
        labels: list[str] = []
        taken = [False] * len(sentence)
        for place in report.places:
            pattern = street_search_pattern(place.street)
            if pattern and pattern.search(sentence) and place.label not in labels:
                labels.append(place.label)
        for name, pattern in self.city_patterns:
            for match in pattern.finditer(sentence):
                if any(taken[match.start():match.end()]):
                    continue
                for i in range(match.start(), match.end()):
                    taken[i] = True
                if not any(name in label for label in labels):
                    labels.append(name)
        return labels


def planned_event_key(event: Event) -> tuple:
    """Sort key: dated events by date, undated planned events last."""
    if event.date is None:
        return (9999, 99, 99)
    return event.date.sort_key()

