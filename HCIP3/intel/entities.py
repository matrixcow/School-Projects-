"""
Entity resolution: decide which names refer to the same person and find
where each person / organisation is mentioned in the report text.

Resolution runs in four passes, all feeding one union-find structure:

1. **Explicit aliases** written in the text
   ('Abdillah Zinedine, alias: Abu Hafs', 'Satam [alias Ronald] Derwish',
   'Cooper [al Dahab]').
2. **Document aliases**: a false passport/licence or an identification
   ('a French passport in the name of Mehdi Rafiki',
   'subsequently identified as Mahmud al-Dahab'). The alias is tied to the
   nearest person mentioned up to two sentences earlier.
3. **Name matching across reports**: initials ('R. Derwish'), surname only
   ('Escalante'), first name + initial ('Khalid S.') and missing middle names
   ('Abdul Nasser'). A merge happens only when exactly one candidate exists.
4. **Analyst overrides** from ``config/aliases.json`` (merges that need
   judgement, plus pairs that must never be merged).

Every merge is stored as an ``AliasLink`` with its evidence so the GUI can
show *why* two names were joined.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from pathlib import Path
from typing import Optional

from intel.models import AliasLink, Mention, Report
from intel.organizations import OrganizationEntity, OrganizationResolver
from intel.parser import split_sentences

TITLE_WORDS = {"dr", "fr", "mr", "mrs", "ms", "maj", "gen", "sgt", "capt"}
NAME_PARTICLES = {"al", "el", "abu", "bin", "ibn", "abd"}


# --------------------------------------------------------------------------- #
# Name helpers
# --------------------------------------------------------------------------- #
def normalise_name(name: str) -> str:
    """Lower-case, drop titles/punctuation, treat hyphens as spaces.

    >>> normalise_name("Mahmud al-Dahab")
    'mahmud al dahab'
    >>> normalise_name("Dr. Badawi")
    'badawi'
    """
    text = name.lower().replace("-", " ").replace("’", "'")
    text = re.sub(r"[^\w\s']", " ", text)
    return " ".join(token for token in text.split() if token not in TITLE_WORDS)


def surname_of(normalised: str) -> str:
    """Last token of a name, ignoring particles ('al nami' -> 'nami')."""
    tokens = [token for token in normalised.split() if token not in NAME_PARTICLES]
    return tokens[-1] if tokens else normalised


def is_full_name(normalised: str) -> bool:
    """True for names with a real first and last name (not initials)."""
    tokens = normalised.split()
    return len(tokens) >= 2 and len(tokens[0]) > 1 and len(tokens[-1]) > 1


# --------------------------------------------------------------------------- #
# Union-find with "never merge" constraints
# --------------------------------------------------------------------------- #
class ConstrainedUnionFind:
    """Union-find over normalised names that refuses forbidden merges."""

    def __init__(self, distinct_pairs: list[tuple[str, str]]):
        self.parent: dict[str, str] = {}
        self.members: dict[str, set[str]] = {}
        self.forbidden = {frozenset(pair) for pair in distinct_pairs}
        self.rejected: list[tuple[str, str]] = []

    def add(self, name: str) -> None:
        if name not in self.parent:
            self.parent[name] = name
            self.members[name] = {name}

    def find(self, name: str) -> str:
        self.add(name)
        while self.parent[name] != name:
            self.parent[name] = self.parent[self.parent[name]]
            name = self.parent[name]
        return name

    def union(self, name_a: str, name_b: str) -> bool:
        """Merge two names; returns False if already joined or forbidden."""
        root_a, root_b = self.find(name_a), self.find(name_b)
        if root_a == root_b:
            return False
        for member_a in self.members[root_a]:
            for member_b in self.members[root_b]:
                if frozenset((member_a, member_b)) in self.forbidden:
                    self.rejected.append((name_a, name_b))
                    return False
        self.parent[root_b] = root_a
        self.members[root_a] |= self.members.pop(root_b)
        return True

    def groups(self) -> list[set[str]]:
        return [set(members) for root, members in self.members.items() if self.parent[root] == root]


# --------------------------------------------------------------------------- #
# Output containers
# --------------------------------------------------------------------------- #
@dataclass
class PersonEntity:
    """A resolved person with every name they appear under."""

    entity_id: str
    name: str
    aliases: list[str]
    report_ids: list[str] = field(default_factory=list)
    alias_links: list[AliasLink] = field(default_factory=list)


@dataclass
class EntityIndex:
    """Everything the later stages need to know about entities."""

    persons: dict[str, PersonEntity]
    organizations: dict[str, OrganizationEntity]
    person_mentions: dict[str, list[Mention]]      # report_id -> mentions
    report_persons: dict[str, list[str]]           # report_id -> entity ids
    report_orgs: dict[str, list[str]]              # report_id -> entity ids
    quality_flags: list[dict]
    org_review: dict                               # organisation merges / names found in text


# --------------------------------------------------------------------------- #
# Resolver
# --------------------------------------------------------------------------- #
# 'X, alias: Y' / 'X [alias Y]' / 'X [aliases: Y, Z]'
_EXPLICIT_ALIAS = re.compile(r"[\[,]?\s*\balias(?:es)?:?\s+(?P<names>[^\]\.;]+)", re.IGNORECASE)
# 'Satam [alias Ronald] Derwish'
_SPLIT_NAME_ALIAS = re.compile(r"\b(?P<first>[A-Z][a-z]+)\s+\[alias\s+(?P<alt>[A-Z][a-z]+)\]\s+(?P<last>[A-Z][\w\-]+)")
# Document / identification patterns; group 'alias' is the new name.
_DOCUMENT_PATTERNS = [
    re.compile(r"(?:passport|license|licence)[^.]{0,45}?\b(?:in|under) the name(?: of)?:?\s+", re.IGNORECASE),
    re.compile(r"\busing the (?:name|alias)\s+\"?", re.IGNORECASE),
    # Only identifications of someone already mentioned. 'A man identified as X'
    # or 'a friend he identified as X' introduce a new person, not an alias.
    re.compile(r"\bidentified (?:this man|him|this person) as\s+", re.IGNORECASE),
    re.compile(r"\b(?:was|is|been) (?:subsequently |later |now )?identified as\s+", re.IGNORECASE),
    re.compile(r"\bname is in fact\s+", re.IGNORECASE),
]


class EntityResolver:
    """Builds an ``EntityIndex`` from parsed reports and config files."""

    def __init__(self, alias_config: Path, org_config: Path, city_names: list[str]):
        with open(alias_config, encoding="utf-8") as handle:
            self.alias_rules = json.load(handle)
        with open(org_config, encoding="utf-8") as handle:
            self.org_rules = json.load(handle)
        self.city_names = set(city_names)

    # ------------------------------------------------------------------ #
    # Public entry point
    # ------------------------------------------------------------------ #
    def build(self, reports: list[Report]) -> EntityIndex:
        display_names = self._collect_person_names(reports)
        distinct = [(normalise_name(a), normalise_name(b)) for a, b in self.alias_rules["distinct"]]
        union_find = ConstrainedUnionFind(distinct)
        for key in display_names:
            union_find.add(key)

        links: list[AliasLink] = []
        primary_votes: dict[str, int] = defaultdict(int)

        self._pass_text_aliases(reports, display_names, union_find, links, primary_votes)
        self._pass_name_matching(display_names, union_find, links)
        self._pass_curated(display_names, union_find, links, primary_votes)

        persons = self._build_person_entities(reports, display_names, union_find, links, primary_votes)
        name_to_entity = {
            normalise_name(alias): entity.entity_id
            for entity in persons.values() for alias in entity.aliases
        }

        report_persons, person_mentions, flags = {}, {}, []
        self._spelling_variants: dict[tuple[str, str], str] = {}
        for report in reports:
            flags.extend(self._quality_flags(report, name_to_entity))
            entity_ids = sorted({name_to_entity[normalise_name(self._clean_raw(raw))] for raw in report.persons
                                 if normalise_name(self._clean_raw(raw)) in name_to_entity})
            report_persons[report.report_id] = entity_ids
            person_mentions[report.report_id] = self._find_mentions(report, entity_ids, persons)
            for entity_id in entity_ids:
                persons[entity_id].report_ids.append(report.report_id)

        organizations, report_orgs, org_review = OrganizationResolver(self.org_rules).build(reports)
        for flag in union_find.rejected:
            flags.append({"type": "merge_blocked", "detail": f"Kept apart by config: {flag[0]} / {flag[1]}"})

        return EntityIndex(persons, organizations, person_mentions, report_persons, report_orgs, flags,
                           org_review)

    # ------------------------------------------------------------------ #
    # Name collection
    # ------------------------------------------------------------------ #
    def _clean_raw(self, raw: str) -> str:
        """Strip a trailing ', City' qualifier ('J. T., Detroit' -> 'J. T.')."""
        match = re.match(r"^(.*?),\s*([A-Z][\w ]+)$", raw.strip())
        if match and match.group(2) in self.city_names:
            return match.group(1).strip()
        return raw.strip()

    def _collect_person_names(self, reports: list[Report]) -> dict[str, str]:
        """Map normalised name -> best display form across the dataset."""
        display: dict[str, str] = {}
        self._first_report: dict[str, str] = {}      # normalised name -> first report listing it
        for report in reports:
            for raw in report.persons:
                name = self._clean_raw(raw)
                key = normalise_name(name)
                if not key:
                    continue
                self._first_report.setdefault(key, report.report_id)
                # Prefer the variant with more capital letters ('Ralph Bean' over 'Ralph bean').
                if key not in display or sum(c.isupper() for c in name) > sum(c.isupper() for c in display[key]):
                    display[key] = name
        for group in self.alias_rules["same_person"]:
            for name in group["names"]:
                display.setdefault(normalise_name(name), name)
        return display

    # ------------------------------------------------------------------ #
    # Pass 1 + 2: aliases written in the text
    # ------------------------------------------------------------------ #
    def _pass_text_aliases(self, reports, display_names, union_find, links, primary_votes) -> None:
        for report in reports:
            text = report.description
            sentences = split_sentences(text)
            local_names = {normalise_name(self._clean_raw(raw)): self._clean_raw(raw) for raw in report.persons}
            mentions = self._raw_mentions(text, local_names, sentences)

            # 'Satam [alias Ronald] Derwish' -> Satam Derwish == Ronald Derwish (== Ronald)
            for match in _SPLIT_NAME_ALIAS.finditer(text):
                real = normalise_name(f"{match['first']} {match['last']}")
                alt = normalise_name(f"{match['alt']} {match['last']}")
                display_names.setdefault(alt, f"{match['alt']} {match['last']}")
                display_names.setdefault(real, f"{match['first']} {match['last']}")
                self._link(union_find, links, real, alt, "explicit", "confirmed", report.report_id, match.group())
                primary_votes[real] += 2
                if normalise_name(match["alt"]) in local_names:
                    self._link(union_find, links, real, normalise_name(match["alt"]), "explicit",
                               "confirmed", report.report_id, match.group())

            # 'X, alias: Y' and 'X [aliases: Y, Z]'
            for match in _EXPLICIT_ALIAS.finditer(text):
                if _SPLIT_NAME_ALIAS.search(text[max(0, match.start() - 20):match.end() + 20]):
                    continue
                owner = self._nearest_mention_before(mentions, match.start(), exclude=set(), max_chars=40)
                if owner is None:
                    continue
                for piece in re.split(r",|\band\b", match["names"]):
                    alias_key = normalise_name(piece.strip().strip('"'))
                    if alias_key in local_names and alias_key != owner:
                        self._link(union_find, links, owner, alias_key, "explicit", "confirmed",
                                   report.report_id, self._sentence_at(sentences, match.start()))
                        primary_votes[owner] += 2

            # 'Cooper [al Dahab]' and 'Qasim/Blakely'
            for first, second in zip(mentions, mentions[1:]):
                between = text[first[2]:second[1]]
                if between.strip() in ("[", "/") and first[0] != second[0]:
                    self._link(union_find, links, first[0], second[0], "explicit", "confirmed",
                               report.report_id, text[first[1]:second[2] + 1])

            # Passports, licences and identifications
            for pattern in _DOCUMENT_PATTERNS:
                for match in pattern.finditer(text):
                    alias_mention = next((m for m in mentions if m[1] >= match.end() and m[1] - match.end() <= 2), None)
                    if alias_mention is None:
                        continue
                    sentence_index = self._sentence_index(sentences, match.start())
                    owner = self._nearest_mention_before(
                        mentions, match.start(), exclude={alias_mention[0]},
                        min_sentence=sentence_index - 2, sentences=sentences,
                    )
                    if owner is None:
                        continue
                    identification = "identified" in match.group().lower() or "in fact" in match.group().lower()
                    added = self._link(union_find, links, owner, alias_mention[0], "document", "confirmed",
                                       report.report_id, self._sentence_at(sentences, match.start()))
                    if added:
                        # An identification reveals the true name; a document reveals a false one.
                        primary_votes[alias_mention[0] if identification else owner] += 1

    # ------------------------------------------------------------------ #
    # Pass 3: matching name forms across the dataset
    # ------------------------------------------------------------------ #
    def _pass_name_matching(self, display_names, union_find, links) -> None:
        full_names = [key for key in display_names if is_full_name(key) and len(key.split()[-1]) > 1]
        by_surname: dict[str, list[str]] = defaultdict(list)
        for key in full_names:
            by_surname[surname_of(key)].append(key)

        def unique_group(candidates: list[str]) -> Optional[str]:
            roots = {union_find.find(candidate) for candidate in candidates}
            return candidates[0] if len(roots) == 1 else None

        for key in list(display_names):
            tokens = key.split()
            match: Optional[str] = None
            method = ""
            if len(tokens) >= 2 and all(len(t) == 1 for t in tokens[:-1]) and len(tokens[-1]) > 1:
                # 'r derwish' -> first initial + surname
                candidates = [c for c in by_surname.get(surname_of(key), []) if c[0] == key[0] and c != key]
                match, method = (unique_group(candidates) if candidates else None), "initials"
            elif len(tokens) == 2 and len(tokens[1]) == 1 and len(tokens[0]) > 1:
                # 'khalid s' -> first name + surname initial
                candidates = [c for c in full_names if c.split()[0] == tokens[0] and surname_of(c)[0] == tokens[1]]
                match, method = (unique_group(candidates) if candidates else None), "initials"
            elif len(tokens) == 1 or (len(tokens) == 2 and tokens[0] in NAME_PARTICLES):
                # 'escalante', 'al quso' -> surname only
                candidates = [c for c in by_surname.get(surname_of(key), []) if c != key]
                match, method = (unique_group(candidates) if candidates else None), "surname"
            elif len(tokens) >= 2 and is_full_name(key):
                # 'abdul nasser' vs 'abdul ahmed nasser' -> missing middle name
                candidates = [c for c in by_surname.get(surname_of(key), [])
                              if c != key and c.split()[0] == tokens[0] and abs(len(c.split()) - len(tokens)) == 1]
                match, method = (unique_group(candidates) if candidates else None), "middle name"
            if match:
                self._link(union_find, links, match, key, method, "probable", self._first_report.get(key),
                           f"'{display_names[key]}' matches '{display_names[match]}' ({method})")

    # ------------------------------------------------------------------ #
    # Pass 4: analyst overrides
    # ------------------------------------------------------------------ #
    def _pass_curated(self, display_names, union_find, links, primary_votes) -> None:
        for group in self.alias_rules["same_person"]:
            keys = [normalise_name(name) for name in group["names"]]
            for other in keys[1:]:
                self._link(union_find, links, keys[0], other, "curated", group["confidence"],
                           group.get("report_id"), group["evidence"])
            if group.get("primary"):
                primary_votes[normalise_name(group["primary"])] += 10

    # ------------------------------------------------------------------ #
    # Building entities
    # ------------------------------------------------------------------ #
    def _build_person_entities(self, reports, display_names, union_find, links, primary_votes):
        report_counts: dict[str, int] = defaultdict(int)
        for report in reports:
            for raw in report.persons:
                report_counts[normalise_name(self._clean_raw(raw))] += 1

        persons: dict[str, PersonEntity] = {}
        for members in union_find.groups():
            # Canonical name: primary votes, then a full name, then frequency, then length.
            canonical = max(
                members,
                key=lambda key: (primary_votes[key], is_full_name(key), report_counts[key], len(key)),
            )
            entity_id = "P_" + re.sub(r"\W+", "_", canonical).strip("_")
            group_links = [
                AliasLink(display_names[link.name_a], display_names[link.name_b], link.method,
                          link.confidence, link.report_id, link.evidence)
                for link in links if link.name_a in members or link.name_b in members
            ]
            persons[entity_id] = PersonEntity(
                entity_id=entity_id,
                name=display_names[canonical],
                aliases=sorted({display_names[key] for key in members}),
                alias_links=group_links,
            )
        return persons

    # ------------------------------------------------------------------ #
    # Mentions
    # ------------------------------------------------------------------ #
    @staticmethod
    def _variant_pattern(variant: str) -> re.Pattern:
        """Regex for a name that tolerates '-', '.', and spacing differences."""
        tokens = [re.escape(token) for token in normalise_name(variant).split()]
        body = r"[\s\-\.]*".join(tokens)
        return re.compile(rf"(?<![\w']){body}(?![\w'])", re.IGNORECASE)

    def _raw_mentions(self, text, local_names, sentences):
        """Mentions of names listed in this report: (key, start, end), longest first."""
        variants: list[tuple[str, str]] = []
        for key, display in local_names.items():
            variants.append((key, display))
            if is_full_name(key):
                surname = surname_of(key)
                with_particle = " ".join(key.split()[-2:]) if key.split()[-2] in NAME_PARTICLES else None
                variants.append((key, surname))
                if with_particle:
                    variants.append((key, with_particle))
        return self._match_variants(text, variants)

    def _match_variants(self, text, variants):
        claimed = [False] * len(text)
        found = []
        for key, variant in sorted(variants, key=lambda item: -len(item[1])):
            if len(normalise_name(variant)) < 3:
                continue
            for match in self._variant_pattern(variant).finditer(text):
                if any(claimed[match.start():match.end()]):
                    continue
                for index in range(match.start(), match.end()):
                    claimed[index] = True
                found.append((key, match.start(), match.end()))
        return sorted(found, key=lambda item: item[1])

    def _find_mentions(self, report, entity_ids, persons) -> list[Mention]:
        """Mentions of canonical entities, using all their aliases and surnames."""
        sentences = split_sentences(report.description)
        variants = []
        for entity_id in entity_ids:
            for alias in persons[entity_id].aliases:
                key = normalise_name(alias)
                variants.append((entity_id, alias))
                if is_full_name(key):
                    variants.append((entity_id, surname_of(key)))
                    if key.split()[-2] in NAME_PARTICLES:
                        variants.append((entity_id, " ".join(key.split()[-2:])))
            misspelt = self._spelling_variants.get((report.report_id, entity_id))
            if misspelt:
                variants.append((entity_id, misspelt))
        return [
            Mention(entity_id, report.description[start:end], self._sentence_index(sentences, start), start)
            for entity_id, start, end in self._match_variants(report.description, variants)
        ]

    # ------------------------------------------------------------------ #
    # Data-quality checks
    # ------------------------------------------------------------------ #
    def _quality_flags(self, report: Report, name_to_entity: dict[str, str]) -> list[dict]:
        """Names in the PERSONS field that never appear in the description.

        A close spelling in the text ("O'alley" for "O'Malley") is flagged and
        also remembered as a mention variant for that report.
        """
        flags = []
        words = re.findall(r"[A-Z][\w']+", report.description)
        for raw in report.persons:
            name = self._clean_raw(raw)
            if not normalise_name(name) or self._variant_pattern(name).search(report.description):
                continue
            surname = surname_of(normalise_name(name))
            if re.search(rf"\b{re.escape(surname)}\b", report.description, re.IGNORECASE):
                continue
            best = max(words, key=lambda word: SequenceMatcher(None, word.lower(), surname).ratio(), default="")
            score = SequenceMatcher(None, best.lower(), surname).ratio() if best else 0
            detail = f"'{name}' is listed in PERSONS but not found in the text"
            if score >= 0.75:
                detail += f" (text has '{best}' - possible spelling mismatch)"
                entity_id = name_to_entity.get(normalise_name(name))
                if entity_id:
                    self._spelling_variants[(report.report_id, entity_id)] = best
            flags.append({"type": "name_mismatch", "report_id": report.report_id, "detail": detail})
        return flags

    # ------------------------------------------------------------------ #
    # Small utilities
    # ------------------------------------------------------------------ #
    @staticmethod
    def _sentence_index(sentences, offset: int) -> int:
        index = 0
        for position, (start, _) in enumerate(sentences):
            if start <= offset:
                index = position
        return index

    def _sentence_at(self, sentences, offset: int) -> str:
        return sentences[self._sentence_index(sentences, offset)][1] if sentences else ""

    def _nearest_mention_before(self, mentions, offset, exclude, max_chars=None,
                                min_sentence=None, sentences=None) -> Optional[str]:
        """Closest mention ending before ``offset`` that satisfies the limits."""
        for key, start, end in reversed(mentions):
            if end > offset or key in exclude:
                continue
            if max_chars is not None and offset - end > max_chars:
                return None
            if min_sentence is not None and self._sentence_index(sentences, start) < min_sentence:
                return None
            return key
        return None

    @staticmethod
    def _link(union_find, links, key_a, key_b, method, confidence, report_id, evidence) -> bool:
        """Union two names and record the evidence if the merge happened."""
        if key_a == key_b:
            return False
        if union_find.union(key_a, key_b):
            links.append(AliasLink(key_a, key_b, method, confidence, report_id, evidence))
            return True
        return False
