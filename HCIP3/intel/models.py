"""
Core data structures shared by every stage of the pipeline.

All classes are plain dataclasses so they can be serialised to JSON with
``dataclasses.asdict`` and consumed directly by the D3.js front end.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional


# --------------------------------------------------------------------------- #
# Dates
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class PartialDate:
    """A calendar date where the month and/or day may be unknown.

    The dataset contains values such as ``4/28/2003`` (full), ``4/ /2000``
    (month + year) and `` / /1999`` (year only), so precision must be kept.
    """

    year: Optional[int]
    month: Optional[int] = None
    day: Optional[int] = None

    @property
    def precision(self) -> str:
        """Return 'day', 'month', 'year' or 'unknown'."""
        if self.year is None:
            return "unknown"
        if self.month is None:
            return "year"
        if self.day is None:
            return "month"
        return "day"

    @property
    def iso(self) -> Optional[str]:
        """ISO-8601 string truncated to the known precision (e.g. '2003-04')."""
        if self.year is None:
            return None
        text = f"{self.year:04d}"
        if self.month is not None:
            text += f"-{self.month:02d}"
            if self.day is not None:
                text += f"-{self.day:02d}"
        return text

    def sort_key(self) -> tuple:
        """Key that orders partial dates chronologically (unknown parts first)."""
        return (self.year or 0, self.month or 0, self.day or 0)

    def is_after(self, other: "PartialDate") -> bool:
        """True when this date is strictly later than ``other``.

        Only the parts known in both dates are compared, so 2003-04-02 is not
        "after" a report dated simply April 2003.
        """
        if self.year is None or other.year is None:
            return False
        shared = 1
        if self.month is not None and other.month is not None:
            shared = 2
            if self.day is not None and other.day is not None:
                shared = 3
        return self.sort_key()[:shared] > other.sort_key()[:shared]


# --------------------------------------------------------------------------- #
# Places
# --------------------------------------------------------------------------- #
@dataclass
class Place:
    """A location split into its components (filled in by PlaceResolver)."""

    raw: str
    street: str = ""
    city: str = ""
    state: str = ""
    country: str = ""
    report_id: str = ""

    @property
    def label(self) -> str:
        """Human-readable label, most specific part first."""
        parts = [self.street, self.city, self.state, self.country]
        return ", ".join(part for part in parts if part)

    @property
    def address_key(self) -> Optional[str]:
        """Normalised key used to match the same street address across reports.

        Only places with a street component get a key, because city-level
        matches (e.g. 'Chicago') are far too common to signal a link.
        """
        from intel.places import normalise_street  # local import avoids a cycle

        if not self.street:
            return None
        return f"{normalise_street(self.street)}|{self.city.lower()}"


# --------------------------------------------------------------------------- #
# Reports
# --------------------------------------------------------------------------- #
@dataclass
class Report:
    """One intelligence report exactly as parsed (before any analysis)."""

    report_id: str
    report_date: PartialDate
    reference_ids: list[str]
    source: str
    description: str
    persons: list[str]
    dates: list[PartialDate]
    places: list[Place]
    organizations: list[str]


# --------------------------------------------------------------------------- #
# Analysis results
# --------------------------------------------------------------------------- #
@dataclass
class Mention:
    """An occurrence of a canonical entity inside a report description."""

    entity_id: str
    surface: str          # text as it appears in the report
    sentence_index: int
    start: int            # character offset in the description


@dataclass
class AliasLink:
    """Evidence that two names refer to the same person."""

    name_a: str
    name_b: str
    method: str           # 'explicit', 'document', 'initials', 'surname', 'curated'
    confidence: str       # 'confirmed', 'probable'
    report_id: Optional[str] = None
    evidence: str = ""


@dataclass
class Event:
    """A dated (or explicitly planned) happening extracted from a sentence."""

    report_id: str
    date: Optional[PartialDate]
    end_date: Optional[PartialDate]
    status: str                       # 'occurred', 'planned' or 'background'
    sentence: str
    date_text: str = ""               # the words the date came from
    inferred: bool = False            # year/month filled in from context
    threat_score: int = 0
    persons: list[str] = field(default_factory=list)
    places: list[str] = field(default_factory=list)
    threat_categories: list[str] = field(default_factory=list)
