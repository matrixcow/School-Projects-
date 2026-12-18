"""
Date handling: parsing the structured DATES field and finding dates in text.

Free-text dates in the reports come in many shapes, for example::

    "1 April, 2003"        "July 18, 1999"       "1 - 5 December, 2003"
    "20 August to 18 September, 2004"            "January of 2001"
    "15 July"   (year implied by the report)     "on the 28th" (month implied)
    "November 21st"        "May first"           "the tenth of this month"

Every extracted date keeps the character span it came from so that the
event extractor can tie it back to a sentence.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional

from intel.models import PartialDate

# --------------------------------------------------------------------------- #
# Lookup tables
# --------------------------------------------------------------------------- #
MONTHS = {
    name: index
    for index, name in enumerate(
        ["january", "february", "march", "april", "may", "june", "july",
         "august", "september", "october", "november", "december"],
        start=1,
    )
}
MONTH_ABBREVIATIONS = {name[:3]: index for name, index in MONTHS.items()}
MONTH_ABBREVIATIONS["sept"] = 9

ORDINAL_WORDS = {
    "first": 1, "second": 2, "third": 3, "fourth": 4, "fifth": 5, "sixth": 6,
    "seventh": 7, "eighth": 8, "ninth": 9, "tenth": 10, "eleventh": 11,
    "twelfth": 12, "fifteenth": 15, "twentieth": 20, "thirtieth": 30,
}

_MONTH_RE = (
    r"(?P<{name}>January|February|March|April|May|June|July|August|September|"
    r"October|November|December|Jan|Feb|Mar|Apr|Jun|Jul|Aug|Sept|Sep|Oct|Nov|Dec)\.?"
)
_DAY_RE = r"(?P<{name}>\d{{1,2}})(?:st|nd|rd|th)?"
_YEAR_RE = r"(?P<{name}>(?:19|20)\d{{2}})"


def _month_number(token: str) -> int:
    """Convert a month name or abbreviation to 1-12."""
    token = token.lower().rstrip(".")
    if token in MONTHS:
        return MONTHS[token]
    if token.startswith("sept"):
        return 9
    return MONTH_ABBREVIATIONS[token[:3]]


# --------------------------------------------------------------------------- #
# Structured DATES field
# --------------------------------------------------------------------------- #
def parse_field_date(value: str) -> Optional[PartialDate]:
    """Parse one value from the DATES / REPORTDATE fields.

    Accepted forms: ``M/D/YYYY``, ``M/ /YYYY``, `` / /YYYY``.
    Returns ``None`` for empty or malformed values.
    """
    parts = [part.strip() for part in value.split("/")]
    if len(parts) != 3 or not parts[2].isdigit():
        return None
    month = int(parts[0]) if parts[0].isdigit() else None
    day = int(parts[1]) if parts[1].isdigit() else None
    return PartialDate(int(parts[2]), month, day)


# --------------------------------------------------------------------------- #
# Free-text extraction
# --------------------------------------------------------------------------- #
@dataclass
class TextDate:
    """A date found in free text, with its location and optional range end."""

    date: PartialDate
    start: int
    end: int
    text: str
    end_date: Optional[PartialDate] = None
    inferred: bool = False      # True when year or month came from context


def _fmt(pattern: str) -> re.Pattern:
    """Compile a pattern after filling in the named month/day/year groups."""
    return re.compile(
        pattern.format(
            m1=_MONTH_RE.format(name="m1"), m2=_MONTH_RE.format(name="m2"),
            d1=_DAY_RE.format(name="d1"), d2=_DAY_RE.format(name="d2"),
            y=_YEAR_RE.format(name="y"), y2=_YEAR_RE.format(name="y2"),
        ),
        re.IGNORECASE,
    )


# Order matters: the most specific patterns run first and claim their spans.
_PATTERNS: list[tuple[str, re.Pattern]] = [
    # 20 August to 18 September, 2004
    ("range_two_months", _fmt(r"\b{d1}\s+{m1}\s*(?:to|-|–)\s*{d2}\s+{m2},?\s+{y}")),
    # 1 - 5 December, 2003
    ("range_one_month", _fmt(r"\b{d1}\s*(?:-|–|to)\s*{d2}\s+{m1},?\s+{y}")),
    # June 20 to July 2, 2000
    ("range_us", _fmt(r"\b{m1}\s+{d1}\s*(?:to|-|–)\s*{m2}\s+{d2},?\s+{y}")),
    # 1 April, 2003
    ("day_month_year", _fmt(r"\b{d1}\s+{m1},?\s+{y}")),
    # July 18, 1999
    ("month_day_year", _fmt(r"\b{m1}\s+{d1},\s*{y}")),
    # January of 2001 / April, 2000 / March 2000
    ("month_year", _fmt(r"\b{m1}(?:,|\s+of)?\s+{y}")),
    # 1993 - 1998
    ("year_range", _fmt(r"(?<![\d$,]){y}\s*(?:-|–|to)\s*{y2}\b")),
    # 20 - 24 October  (range, year from context)
    ("range_no_year", _fmt(r"\b{d1}\s*(?:-|–|to)\s*{d2}\s+{m1}\b(?!,?\s*(?:19|20)\d\d)")),
    # 15 July  (no year)
    ("day_month", _fmt(r"\b{d1}\s+{m1}\b(?!,?\s*(?:19|20)\d\d)")),
    # November 21st / May first
    ("month_day", re.compile(
        _MONTH_RE.format(name="m1")
        + r"\s+(?P<d1>\d{1,2}(?:st|nd|rd|th)|first|second|third|tenth|fifteenth|twentieth)\b",
        re.IGNORECASE,
    )),
    # on the 28th / the tenth of this month  ('the first payment' is not a date)
    ("day_only", re.compile(
        r"\b(?:(?:on|by|until|before|after)\s+the\s+(?P<d1>\d{1,2}(?:st|nd|rd|th))\b"
        r"|the\s+(?P<d2>\d{1,2}(?:st|nd|rd|th)|" + "|".join(ORDINAL_WORDS) + r")\s+of\s+this\s+month)",
        re.IGNORECASE,
    )),
    # a bare year: in 1999
    ("year", _fmt(r"(?<![\d$,#./]){y}(?![\d,])")),
]


def _day_value(token: str) -> int:
    """Turn '21st', '5' or 'tenth' into an integer day."""
    token = token.lower()
    if token in ORDINAL_WORDS:
        return ORDINAL_WORDS[token]
    return int(re.match(r"\d+", token).group())


def _next_occurrence(day: int, anchor: PartialDate) -> PartialDate:
    """Next calendar date with the given day-of-month on/after the anchor."""
    year, month = anchor.year, anchor.month or 1
    if anchor.day is not None and day < anchor.day:
        month += 1
        if month > 12:
            month, year = 1, year + 1
    return PartialDate(year, month, day)


def extract_text_dates(text: str, anchor: Optional[PartialDate]) -> list[TextDate]:
    """Find every date in ``text``.

    ``anchor`` (normally the report date or the date of an intercepted call)
    supplies the missing year/month for partial expressions.
    """
    found: list[TextDate] = []
    claimed = [False] * len(text)

    for kind, pattern in _PATTERNS:
        for match in pattern.finditer(text):
            if any(claimed[match.start():match.end()]):
                continue  # already covered by a more specific pattern
            groups = match.groupdict()
            date: Optional[PartialDate] = None
            end_date: Optional[PartialDate] = None
            inferred = False

            if kind == "range_two_months":
                year = int(groups["y"])
                date = PartialDate(year, _month_number(groups["m1"]), _day_value(groups["d1"]))
                end_date = PartialDate(year, _month_number(groups["m2"]), _day_value(groups["d2"]))
            elif kind == "range_one_month":
                year, month = int(groups["y"]), _month_number(groups["m1"])
                date = PartialDate(year, month, _day_value(groups["d1"]))
                end_date = PartialDate(year, month, _day_value(groups["d2"]))
            elif kind == "range_us":
                year = int(groups["y"])
                date = PartialDate(year, _month_number(groups["m1"]), _day_value(groups["d1"]))
                end_date = PartialDate(year, _month_number(groups["m2"]), _day_value(groups["d2"]))
            elif kind in ("day_month_year", "month_day_year"):
                date = PartialDate(int(groups["y"]), _month_number(groups["m1"]), _day_value(groups["d1"]))
            elif kind == "month_year":
                date = PartialDate(int(groups["y"]), _month_number(groups["m1"]))
            elif kind == "year_range":
                date, end_date = PartialDate(int(groups["y"])), PartialDate(int(groups["y2"]))
            elif kind == "range_no_year" and anchor and anchor.year:
                month = _month_number(groups["m1"])
                date = PartialDate(anchor.year, month, _day_value(groups["d1"]))
                end_date = PartialDate(anchor.year, month, _day_value(groups["d2"]))
                inferred = True
            elif kind in ("day_month", "month_day") and anchor and anchor.year:
                # "May" is also a modal verb: require a capital M and a day.
                if groups["m1"].lower() == "may" and not groups["m1"][0].isupper():
                    continue
                date = PartialDate(anchor.year, _month_number(groups["m1"]), _day_value(groups["d1"]))
                inferred = True
            elif kind == "day_only" and anchor and anchor.year and anchor.month:
                date = _next_occurrence(_day_value(groups["d1"] or groups["d2"]), anchor)
                inferred = True
            elif kind == "year":
                date = PartialDate(int(groups["y"]))

            if date is None:
                continue
            for index in range(match.start(), match.end()):
                claimed[index] = True
            found.append(TextDate(date, match.start(), match.end(), match.group(), end_date, inferred))

    found.sort(key=lambda item: item.start)
    return found
