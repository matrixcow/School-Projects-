"""
Parser for the plain-text report format::

    REPORT
    ID: FBI_1
    REPORTDATE: 4/28/2003
    REFERENCEID: CIA_7
    REPORTSOURCE: ...
    REPORTDESCRIPTION: ...
    PERSONS: name;name
    DATES: 4/2/2003;4/1/2003
    PLACES: street/city/state/country;...
    ORGANIZATIONS: org;org

Field values may wrap over several lines and may be empty.
"""

from __future__ import annotations

import re
from pathlib import Path

from intel.dates import parse_field_date
from intel.models import PartialDate, Report
from intel.places import PlaceResolver

FIELD_NAMES = [
    "ID", "REPORTDATE", "REFERENCEID", "REPORTSOURCE", "REPORTDESCRIPTION",
    "PERSONS", "DATES", "PLACES", "ORGANIZATIONS",
]

# A field starts at the beginning of a line with 'NAME:'; its value runs until
# the next field name or the end of the block.
_FIELD_PATTERN = re.compile(
    r"^(?P<name>%s):[ \t]*(?P<value>.*?)(?=^(?:%s):|\Z)"
    % ("|".join(FIELD_NAMES), "|".join(FIELD_NAMES)),
    re.MULTILINE | re.DOTALL,
)
_BLOCK_SPLIT = re.compile(r"^\s*REPORT\s*$", re.MULTILINE)


def _split_list(value: str) -> list[str]:
    """Split a ';'-separated field, dropping blanks and stray whitespace."""
    return [item.strip() for item in value.split(";") if item.strip()]


def _clean_text(value: str) -> str:
    """Collapse whitespace and repair the missing space after '].' joins."""
    text = " ".join(value.split())
    return re.sub(r"\](?=[A-Z])", "]. ", text.replace("].", "]. ")).replace("  ", " ")


def parse_reports(path: Path, resolver: PlaceResolver) -> list[Report]:
    """Read the dataset file and return one ``Report`` per block."""
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    reports: list[Report] = []

    for block in _BLOCK_SPLIT.split(text):
        if not block.strip():
            continue
        fields = {match["name"]: match["value"].strip() for match in _FIELD_PATTERN.finditer(block)}
        report_id = fields.get("ID", "").strip()
        if not report_id:
            continue

        places = [resolver.parse(raw, report_id) for raw in _split_list(fields.get("PLACES", ""))]
        dates = [parse_field_date(raw) for raw in _split_list(fields.get("DATES", ""))]

        reports.append(
            Report(
                report_id=report_id,
                report_date=parse_field_date(fields.get("REPORTDATE", "")) or PartialDate(None),
                reference_ids=_split_list(fields.get("REFERENCEID", "")),
                source=_clean_text(fields.get("REPORTSOURCE", "")),
                description=_clean_text(fields.get("REPORTDESCRIPTION", "")),
                persons=_split_list(fields.get("PERSONS", "")),
                dates=[date for date in dates if date is not None],
                places=[place for place in places if place is not None],
                organizations=_split_list(fields.get("ORGANIZATIONS", "")),
            )
        )
    return reports


def split_sentences(text: str) -> list[tuple[int, str]]:
    """Split a description into sentences, returning (start_offset, sentence).

    Abbreviations common in this dataset ('St.', 'Ave.', 'Dr.', 'Fr.', 'Mr.',
    'Co.', 'Maj.', 'Gen.', initials like 'A.') do not end a sentence.
    """
    abbreviations = r"(?<!\bSt)(?<!\bAve)(?<!\bRd)(?<!\bDr)(?<!\bFr)(?<!\bMr)(?<!\bMs)" \
                    r"(?<!\bCo)(?<!\bMaj)(?<!\bGen)(?<!\bInc)(?<!\bNo)(?<!\bFt)(?<!\bU\.S)(?<!\b[A-Z])"
    boundary = re.compile(abbreviations + r"[.!?][\"']?\s+(?=[A-Z\"\[(])")
    sentences, start = [], 0
    for match in boundary.finditer(text):
        end = match.end()
        sentences.append((start, text[start:end].strip()))
        start = end
    if text[start:].strip():
        sentences.append((start, text[start:].strip()))
    return sentences


def quoted_passages(text: str, min_length: int = 8) -> list[str]:
    """Text between quotation marks, pairing the marks in order (1st-2nd, 3rd-4th ...).

    Pairing in order avoids reading the narrative *between* two short quotes
    ('signed "Juan". This letter ... a "little greeting"') as a quotation.
    """
    marks = [index for index, char in enumerate(text) if char == '"']
    passages = []
    for open_mark, close_mark in zip(marks[0::2], marks[1::2]):
        passage = text[open_mark + 1:close_mark]
        if len(passage) >= min_length:
            passages.append(passage)
    return passages


def remove_quotes(text: str) -> str:
    """The text with every quoted passage removed (the narrative only)."""
    marks = [index for index, char in enumerate(text) if char == '"']
    pieces, cursor = [], 0
    for open_mark, close_mark in zip(marks[0::2], marks[1::2]):
        pieces.append(text[cursor:open_mark])
        cursor = close_mark + 1
    pieces.append(text[cursor:])
    return " ".join(pieces)
