"""
Term discovery: find code words and new threat terms from the data itself.

Two statistics, both independent of any particular dataset:

* **Code words** - words or two-word phrases that keep turning up inside
  quoted intercepts (in at least ``MIN_QUOTE_REPORTS`` different reports)
  but rarely in the narrative text around them. Everyday words used as
  cover ('medical supplies', 'guests', 'the usual place') behave this way.
  One-off code words cannot be detected statistically; an analyst can add
  those to ``confirmed_code_words`` in ``config/lexicon.json``.

* **Suggested threat terms** - words or phrases that are much more common in
  sentences already scored as threatening than in other sentences
  (smoothed log-odds, weighted by how often they occur). They are only
  suggestions: the analyst decides which to add to the lexicon.

Names of people, places and countries, and common English words, are
excluded from both.
"""

from __future__ import annotations

import math
import re
from collections import defaultdict

from intel.models import Report
from intel.parser import quoted_passages, remove_quotes

MIN_QUOTE_REPORTS = 2          # a code word must be quoted in at least this many reports
MIN_THREAT_SENTENCES = 2       # a suggested term must occur in at least this many threat sentences
THREAT_SENTENCE_SCORE = 3      # sentence score that counts as "threatening"
MAX_SUGGESTIONS = 25

# Common English words, including conversational fillers seen in intercepts.
STOPWORDS = set("""
a about above according across actually after again against ago all almost along already also although always am
among an and another any anyone anything appear appears are around as ask asked at away back bad be became because
become been before being believe believed best better between big both bring bringing but by call called came can
cannot can't come coming could course day days did didn't do does doing don't done down during each either else
even ever every few find fine first five following for four from further get getting give given glad go going gone
good got great guess had happen happened has have having he hear heard hello help her here him his hold hope how i
if i'll i'm in included instead into involved is isn't it it's its just keep kind know known last later least let
like little long look looks lot made make many may me mean meet might more most much must my name named nature near
need needed never new news next nice no none not nothing now of off often oh ok okay on once one only or other ought
our out over own part people perhaps person persons place please possibly put quite rather really receive received
recently reply report reported reports reveal revealed right said same saw say says see seem seems seen send sent
several shall she short should since six so some someone something soon sorry still such suppose supposed sure take
taken tell ten than thanks that that's the their them then there these they thing things think this those though
three through time times to today together told tomorrow too took toward try two under understand until up upon us
use used usual very want wanted was wasn't way we we're week weeks well went were what when where whether which while
who whom whose why will wish with without won't wonder work works would yes yet you you're your worry
""".split()) | set("""
action actions address addresses alert area areas business call called calls case check checks company contain
contained contains designed file files found group groups house include includes including information interview
investigation investigators item items letter located member members message number office officers phone police
project record records residence source sources staff system systems
""".split())   # general report vocabulary

_WORD = re.compile(r"[a-z][a-z'\-]*[a-z]")


class TermDiscovery:
    """Finds code words and candidate threat terms."""

    def __init__(self, excluded_words: set[str]):
        # Words never proposed: stopwords plus every word of a person, city or country name.
        self.excluded = STOPWORDS | {word.lower() for word in excluded_words}

    # ------------------------------------------------------------------ #
    def candidate_terms(self, text: str) -> set[str]:
        """Words (4+ letters) and two-word phrases made only of non-excluded words."""
        tokens = _WORD.findall(text.lower())
        terms = set()
        for index, token in enumerate(tokens):
            if token not in self.excluded and len(token) >= 4:
                terms.add(token)
            if index + 1 < len(tokens):
                first, second = token, tokens[index + 1]
                if first not in self.excluded and second not in self.excluded and len(first) > 2 and len(second) > 2:
                    terms.add(f"{first} {second}")
        return terms

    # ------------------------------------------------------------------ #
    def find_code_words(self, reports: list[Report]) -> list[dict]:
        """Terms quoted in several reports but rare in the surrounding narrative."""
        quoted: dict[str, set[str]] = defaultdict(set)
        narrative: dict[str, set[str]] = defaultdict(set)
        for report in reports:
            for quote in quoted_passages(report.description):
                if quote.istitle():
                    continue                     # quoted names such as "Viking Holiday"
                for term in self.candidate_terms(quote):
                    quoted[term].add(report.report_id)
            for term in self.candidate_terms(remove_quotes(report.description)):
                narrative[term].add(report.report_id)

        found = []
        for term, report_ids in quoted.items():
            in_quotes, in_narrative = len(report_ids), len(narrative.get(term, ()))
            if in_quotes >= MIN_QUOTE_REPORTS and in_narrative <= in_quotes // 2:
                found.append({"term": term, "quoted_in": in_quotes, "narrative_in": in_narrative,
                              "reports": sorted(report_ids)})
        # Drop single words that only occur as part of a found phrase ('supplies' in 'medical supplies').
        phrase_counts = {item["term"]: item["quoted_in"] for item in found if " " in item["term"]}

        def part_of_phrase(item: dict) -> bool:
            return any(item["term"] in phrase.split() and item["quoted_in"] <= count
                       for phrase, count in phrase_counts.items())

        found = [item for item in found if " " in item["term"] or not part_of_phrase(item)]
        return sorted(found, key=lambda item: (-item["quoted_in"], item["term"]))

    # ------------------------------------------------------------------ #
    def suggest_threat_terms(self, reports: list[Report], sentence_scores: dict[str, list],
                             known_term_patterns: list[re.Pattern]) -> list[dict]:
        """Rank terms by how strongly they are tied to threatening sentences.

        ``sentence_scores`` maps report id -> list of SentenceThreat.
        ``known_term_patterns`` are the lexicon patterns; terms already
        covered (or that only occur inside a lexicon phrase) are skipped.
        """
        in_threat: dict[str, list[tuple[str, str]]] = defaultdict(list)
        in_other: dict[str, int] = defaultdict(int)
        threat_total = other_total = 0
        inside_known: dict[str, int] = defaultdict(int)

        for report in reports:
            for sentence in sentence_scores[report.report_id]:
                terms = self.candidate_terms(sentence.text)
                if sentence.score >= THREAT_SENTENCE_SCORE:
                    threat_total += 1
                    known_spans = " ".join(match.group().lower() for pattern in known_term_patterns
                                           for match in pattern.finditer(sentence.text))
                    for term in terms:
                        in_threat[term].append((report.report_id, sentence.text))
                        if term in known_spans:
                            inside_known[term] += 1
                else:
                    other_total += 1
                    for term in terms:
                        in_other[term] += 1

        suggestions = []
        for term, hits in in_threat.items():
            threat_count, other_count = len(hits), in_other.get(term, 0)
            distinct_reports = {report_id for report_id, _ in hits}
            if threat_count < MIN_THREAT_SENTENCES or len(distinct_reports) < 2:
                continue
            if any(pattern.fullmatch(term) or pattern.search(term) for pattern in known_term_patterns):
                continue                         # already in the lexicon
            if inside_known[term] * 2 >= threat_count:
                continue                         # mostly a fragment of a lexicon phrase
            log_odds = (math.log((threat_count + 0.5) / (threat_total - threat_count + 0.5))
                        - math.log((other_count + 0.5) / (other_total - other_count + 0.5)))
            if log_odds <= 0:
                continue
            suggestions.append({
                "term": term,
                "threat_sentences": threat_count,
                "other_sentences": other_count,
                "score": round(log_odds * math.sqrt(threat_count), 2),
                "examples": [{"report_id": report_id, "sentence": text} for report_id, text in hits[:3]],
            })
        suggestions.sort(key=lambda item: -item["score"])
        return suggestions[:MAX_SUGGESTIONS]
