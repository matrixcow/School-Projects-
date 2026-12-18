"""
Threat analysis: score each sentence and report against a weighted lexicon,
pull out named targets, and flag intercepted speech that uses code words.

The lexicon lives in ``config/lexicon.json`` so an analyst can tune terms and
weights without touching code.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from intel.parser import quoted_passages, split_sentences


@dataclass
class SentenceThreat:
    """Threat signals found in one sentence."""

    index: int
    text: str
    score: int
    categories: dict[str, list[str]]       # category -> matched terms
    planned: bool                          # contains future / intent language


@dataclass
class ReportThreat:
    """Threat signals aggregated over one report."""

    report_id: str
    score: int
    category_scores: dict[str, int]
    category_terms: dict[str, list[str]]
    targets: list[dict] = field(default_factory=list)
    intercepts: list[dict] = field(default_factory=list)
    sentences: list[SentenceThreat] = field(default_factory=list)

    @property
    def primary_category(self) -> str:
        if not self.category_scores:
            return "none"
        return max(self.category_scores, key=self.category_scores.get)


def _word_regex(pattern: str) -> re.Pattern:
    """Compile a lexicon term with word boundaries that work for '$' and '-'."""
    return re.compile(rf"(?<![\w-]){pattern}(?![\w-])", re.IGNORECASE)


class ThreatAnalyzer:
    """Scores report text against the lexicon."""

    def __init__(self, lexicon_path: Path):
        with open(lexicon_path, encoding="utf-8") as handle:
            lexicon = json.load(handle)
        self.labels = {key: value["label"] for key, value in lexicon["threat_categories"].items()}
        self.category_terms = {
            category: [(_word_regex(term), weight) for term, weight in spec["terms"].items()]
            for category, spec in lexicon["threat_categories"].items()
        }
        # Code words: the analyst-confirmed list; discovered ones are added by add_code_words().
        self.code_word_terms: list[str] = list(lexicon.get("confirmed_code_words", []))
        self.code_words = [_word_regex(re.escape(word)) for word in self.code_word_terms]
        self.planned_markers = _word_regex("(?:" + "|".join(lexicon["planned_markers"]) + ")")
        self.target_pattern = re.compile(lexicon["target_pattern"])
        self.target_context = _word_regex("(?:" + "|".join(lexicon["target_context"]) + ")")
        self.status_patterns = {
            status: _word_regex("(?:" + "|".join(terms) + ")")
            for status, terms in lexicon["status"].items()
        }
        self.bystander_pattern = _word_regex("(?:" + "|".join(lexicon["bystander_terms"]) + ")")

    # ------------------------------------------------------------------ #
    def add_code_words(self, terms: list[str]) -> None:
        """Add code words found automatically (see intel/discovery.py)."""
        for term in terms:
            if term not in self.code_word_terms:
                self.code_word_terms.append(term)
                self.code_words.append(_word_regex(re.escape(term)))

    def all_term_patterns(self) -> list[re.Pattern]:
        """Every lexicon term pattern (used to skip terms already known)."""
        return [pattern for patterns in self.category_terms.values() for pattern, _ in patterns]

    # ------------------------------------------------------------------ #
    def score_sentence(self, index: int, text: str) -> SentenceThreat:
        """Score one sentence; each distinct term counts once."""
        categories: dict[str, list[str]] = {}
        score = 0
        for category, patterns in self.category_terms.items():
            for pattern, weight in patterns:
                match = pattern.search(text)
                if match:
                    categories.setdefault(category, []).append(match.group().lower())
                    score += weight
        return SentenceThreat(index, text, score, categories, bool(self.planned_markers.search(text)))

    # ------------------------------------------------------------------ #
    def analyze(self, report_id: str, description: str) -> ReportThreat:
        """Full threat profile for one report description."""
        sentences = [self.score_sentence(i, text) for i, (_, text) in enumerate(split_sentences(description))]

        category_scores: dict[str, int] = {}
        category_terms: dict[str, list[str]] = {}
        for category, patterns in self.category_terms.items():
            terms = []
            total = 0
            for pattern, weight in patterns:
                hits = pattern.findall(description)
                if hits:
                    terms.append(hits[0].lower() if isinstance(hits[0], str) else pattern.pattern)
                    total += weight * min(len(hits), 2)    # repeated terms count at most twice
            if total:
                category_scores[category] = total
                category_terms[category] = terms

        return ReportThreat(
            report_id=report_id,
            score=sum(category_scores.values()),
            category_scores=category_scores,
            category_terms=category_terms,
            targets=self._find_targets(sentences),
            intercepts=self._find_intercepts(description),
            sentences=sentences,
        )

    # ------------------------------------------------------------------ #
    def _find_targets(self, sentences: list[SentenceThreat]) -> list[dict]:
        """Named places that appear next to targeting language."""
        targets = []
        for sentence in sentences:
            if not self.target_context.search(sentence.text):
                continue
            for match in self.target_pattern.finditer(sentence.text):
                name = re.sub(r"^(?:The|the|of|and|Also|In)\s+", "", match.group(1)).strip()
                targets.append({"name": name, "sentence": sentence.text})
        return targets

    def _find_intercepts(self, description: str) -> list[dict]:
        """Quoted speech, with any code words it contains."""
        intercepts = []
        for quote in quoted_passages(description):
            code_terms = sorted({pattern.search(quote).group().lower()
                                 for pattern in self.code_words if pattern.search(quote)})
            intercepts.append({
                "quote": quote,
                "code_terms": code_terms,
                "planned": bool(self.planned_markers.search(quote)),
            })
        return intercepts

    # ------------------------------------------------------------------ #
    def status_terms(self, text: str) -> list[str]:
        """Status labels ('in_custody', 'deceased', ...) signalled by the text."""
        return [status for status, pattern in self.status_patterns.items() if pattern.search(text)]

    def is_bystander_context(self, text: str) -> bool:
        """True when the text describes a witness, landlord, teacher, etc."""
        return bool(self.bystander_pattern.search(text))
