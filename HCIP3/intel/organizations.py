"""
Organisation resolution: collect organisation names, merge their variants
and assign each one a type.

Names come from three places:

1. the ORGANIZATIONS field of each report;
2. the report text - capitalised names ending in an organisation word such
   as *Lines*, *Bank*, *Co.*, *Hotel*, *Airlines*, *Fund* or *Inc.*
   ('the Royal Norwegian Lines', 'the Canal Bank');
3. threat groups from ``config/organizations.json`` named in the text.

Variants are merged automatically, in this order:

* abbreviations written in brackets: 'God's Aryan Militia [GAM]' teaches
  that GAM and God's Aryan Militia are one organisation;
* analyst aliases from ``config/organizations.json``;
* identical names apart from case, spacing and punctuation
  ('TexEast Petroleum Co' / 'TexEast Petroleum Co.', 'MI-5' / 'MI 5');
* near-identical spellings ('Central Russian Airlines' / 'Central Russia
  Airlines'). Names whose numbers differ ('Al Badr II' / 'Al-Badr I',
  'MI 5' / 'MI 6') are never merged.

Every merge and every name found only in the text is returned for the
Data quality tab.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from difflib import SequenceMatcher

from intel.models import Report
from intel.parser import split_sentences

ORG_NAME_MATCH = 0.9           # SequenceMatcher ratio for merging spellings
MIN_FUZZY_KEY_LENGTH = 8       # shorter names ('MI 5') must match exactly

# Words that end an organisation name in running text.
ORG_SUFFIXES = [
    "Shipping Lines", "Freight Lines", "Lines", "Airlines", "Airline", "Airways", "Bank", "Co.", "Co",
    "Company", "Corporation", "Corp.", "Inc.", "Inc", "Ltd.", "Ltd", "Hotel", "Motel", "Fund", "Charities",
    "Institute", "Rental Agency", "Rental", "Exports", "Mosque",
]
# Capitalised words that start a sentence or phrase but are not part of a name.
_LEADING_WORDS = {"The", "A", "An", "At", "In", "From", "To", "By", "On", "Of", "For", "During", "While",
                  "When", "Our", "His", "Her", "Their", "This", "That", "These", "Both", "With", "And"}

_CAPITALISED = r"[A-Z][A-Za-z0-9'&\-]*\.?"
_SUFFIX_PATTERN = "|".join(re.escape(suffix) for suffix in sorted(ORG_SUFFIXES, key=len, reverse=True))
_ORG_IN_TEXT = re.compile(
    rf"\b((?:{_CAPITALISED}\s+(?:(?:of|de|and|&)\s+)?){{1,5}}(?:{_SUFFIX_PATTERN}))(?![\w])"
)
# 'National Liberation Army [ELN]': a capitalised name followed by an abbreviation in brackets.
_BRACKET_ABBREVIATION = re.compile(r"((?:[A-Z][\w'\-]*\s+(?:of\s+|the\s+)?){1,6})\[([A-Z]{2,6})\]")
_NUMBER_TOKEN = re.compile(r"^(?:[ivx]+|\d+)$")


@dataclass
class OrganizationEntity:
    """A resolved organisation with its type."""

    entity_id: str
    name: str
    org_type: str
    is_threat_group: bool
    variants: list[str] = field(default_factory=list)
    report_ids: list[str] = field(default_factory=list)


def _key(name: str) -> str:
    """Comparison key: lower case, letters and digits only ('MI-5' -> 'mi5')."""
    return re.sub(r"[^a-z0-9]", "", name.lower())


def _number_tokens(name: str) -> frozenset[str]:
    """Numbers and roman numerals in a name; names that differ here are different organisations."""
    return frozenset(token for token in re.split(r"[\s\-]+", name.lower()) if _NUMBER_TOKEN.match(token))


def _clean(name: str) -> str:
    return " ".join(name.split())


class OrganizationResolver:
    """Builds organisation entities from the reports and config rules."""

    def __init__(self, rules: dict):
        self.aliases: dict[str, str] = rules["aliases"]
        self.threat_groups: set[str] = set(rules["threat_groups"])
        self.type_rules: list[list[str]] = rules["type_rules"]

    # ------------------------------------------------------------------ #
    def build(self, reports: list[Report]):
        """Return (organizations by id, report id -> org ids, review dict)."""
        field_names = {report.report_id: [_clean(raw) for raw in report.organizations] for report in reports}
        text_names = {report.report_id: self._names_in_text(report) for report in reports}

        # Every distinct name, with the number of reports using it.
        usage: Counter = Counter()
        for report in reports:
            usage.update(set(field_names[report.report_id]) | {name for name, _ in text_names[report.report_id]})
        for name in list(self.aliases) + list(self.aliases.values()) + list(self.threat_groups):
            usage.setdefault(name, 0)

        group_of = self._merge_variants(usage, reports)
        canonical = self._choose_canonical(group_of, usage)

        organizations: dict[str, OrganizationEntity] = {}
        report_orgs: dict[str, list[str]] = {}
        found_in_text: list[dict] = []
        for report in reports:
            rid = report.report_id
            names = {canonical[group_of[name]] for name in field_names[rid]}
            in_field = set(names)
            for name, sentence in text_names[rid]:
                resolved = canonical[group_of[name]]
                names.add(resolved)
                if resolved not in in_field and not any(f["name"] == resolved and f["report_id"] == rid
                                                         for f in found_in_text):
                    found_in_text.append({"name": resolved, "report_id": rid, "sentence": sentence})
            names |= self._threat_groups_in_text(report, group_of, canonical)

            ids = []
            for name in sorted(names):
                entity_id = "O_" + re.sub(r"\W+", "_", name).strip("_")
                if entity_id not in organizations:
                    is_threat = name in self.threat_groups
                    variants = sorted(n for n, g in group_of.items() if canonical[g] == name and n != name and usage[n])
                    organizations[entity_id] = OrganizationEntity(
                        entity_id, name, self._org_type(name, is_threat), is_threat, variants)
                organizations[entity_id].report_ids.append(rid)
                ids.append(entity_id)
            report_orgs[rid] = ids

        merges = [
            {"canonical": org.name, "variants": org.variants}
            for org in organizations.values() if org.variants
        ]
        review = {"organization_merges": sorted(merges, key=lambda m: m["canonical"]),
                  "organizations_found_in_text": found_in_text}
        return organizations, report_orgs, review

    # ------------------------------------------------------------------ #
    # Finding names
    # ------------------------------------------------------------------ #
    def _names_in_text(self, report: Report) -> list[tuple[str, str]]:
        """(organisation name, sentence) for names found in the description."""
        found = []
        for _, sentence in split_sentences(report.description):
            for match in _ORG_IN_TEXT.finditer(sentence):
                name = match.group(1)
                # 'First Officer of Central Russia Airlines' -> 'Central Russia Airlines'
                if " of " in name:
                    tail = name.rsplit(" of ", 1)[1]
                    if len(tail.split()) >= 2:
                        name = tail
                words = name.split()
                while words and words[0] in _LEADING_WORDS:
                    words = words[1:]
                # A name needs at least one word before the organisation word ('Canal Bank', not 'Bank').
                suffix_words = next(len(suffix.split()) for suffix in sorted(ORG_SUFFIXES, key=len, reverse=True)
                                    if " ".join(words).endswith(suffix))
                if len(words) > suffix_words:
                    found.append((" ".join(words), sentence))
        return found

    def _threat_groups_in_text(self, report: Report, group_of: dict, canonical: dict) -> set[str]:
        """Threat groups (or any of their variants) named in the description."""
        found = set()
        for name, group in group_of.items():
            target = canonical[group]
            if target not in self.threat_groups:
                continue
            flags = 0 if name.isupper() else re.IGNORECASE      # acronyms must match in capitals
            if re.search(rf"(?<![\w-]){re.escape(name)}(?![\w-])", report.description, flags):
                found.add(target)
        return found

    # ------------------------------------------------------------------ #
    # Merging
    # ------------------------------------------------------------------ #
    def _merge_variants(self, usage: Counter, reports: list[Report]) -> dict[str, int]:
        """Union-find over names; returns name -> group number."""
        names = list(usage)
        parent = {name: name for name in names}

        def find(name: str) -> str:
            while parent[name] != name:
                parent[name] = parent[parent[name]]
                name = parent[name]
            return name

        def union(first: str, second: str) -> None:
            for name in (first, second):
                parent.setdefault(name, name)
                usage.setdefault(name, 0)
            parent[find(second)] = find(first)

        # 1. Abbreviations in brackets, in the field or in the text.
        bracket_sources = [name for name in names] + [report.description for report in reports]
        for text in bracket_sources:
            for match in _BRACKET_ABBREVIATION.finditer(text):
                long_name, abbreviation = _clean(match.group(1)), match.group(2)
                words = long_name.split()
                while words and words[0] in _LEADING_WORDS:
                    words = words[1:]
                if len(words) >= 2:
                    union(" ".join(words), abbreviation)
                    if text in usage:                        # the field value 'X [Y]' itself
                        union(" ".join(words), text)

        # 2. Analyst aliases.
        for variant, target in self.aliases.items():
            union(target, variant)

        # 3. Same name apart from case, spaces and punctuation; 4. near-identical spellings.
        names = list(parent)
        by_key: dict[str, str] = {}
        for name in names:
            key = _key(name)
            if key in by_key:
                union(by_key[key], name)
            else:
                by_key[key] = name
        keys = list(by_key.items())
        for index, (key_a, name_a) in enumerate(keys):
            for key_b, name_b in keys[index + 1:]:
                if min(len(key_a), len(key_b)) < MIN_FUZZY_KEY_LENGTH:
                    continue
                if _number_tokens(name_a) != _number_tokens(name_b):
                    continue
                if SequenceMatcher(None, name_a.lower(), name_b.lower()).ratio() >= ORG_NAME_MATCH:
                    union(name_a, name_b)

        roots = {}
        return {name: roots.setdefault(find(name), len(roots)) for name in parent}

    def _choose_canonical(self, group_of: dict[str, int], usage: Counter) -> dict[int, str]:
        """Pick one display name per group.

        Preference: no brackets, then an analyst alias target, then a threat-group
        name, then the name used in most reports, then more capitals, then longer.
        """
        members: dict[int, list[str]] = defaultdict(list)
        for name, group in group_of.items():
            members[group].append(name)
        alias_targets = set(self.aliases.values())

        def preference(name: str) -> tuple:
            return ("[" not in name, name in alias_targets, name in self.threat_groups, usage[name],
                    sum(ch.isupper() for ch in name), len(name))

        return {group: max(names, key=preference) for group, names in members.items()}

    # ------------------------------------------------------------------ #
    def _org_type(self, name: str, is_threat_group: bool) -> str:
        if is_threat_group:
            return "threat group"
        for keyword, org_type in self.type_rules:
            if re.search(rf"\b{re.escape(keyword)}", name, re.IGNORECASE):
                return org_type
        return "business / other"
