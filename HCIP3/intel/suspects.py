"""
Suspect ranking.

Each person gets a transparent, explainable score built from six features,
each scaled to 0-1 across the dataset before weighting:

=====================  ======  ===================================================
feature                weight  meaning
=====================  ======  ===================================================
threat_exposure        0.35    threat-lexicon score of the sentences naming them
planned_involvement    0.15    planned (future-dated or intent) events naming them
centrality             0.15    betweenness in the entity graph (broker role)
report_count           0.15    number of reports naming them
alias_count            0.10    number of identities used
threat_group_links     0.10    reports that also name a threat group
=====================  ======  ===================================================

Two adjustments follow: a person who only appears in bystander context
(landlord, motel owner, teacher) and never in a sentence with threat
score >= 3 is multiplied by 0.25, and a person the
reports clear is multiplied by 0.5. The components are exported so the GUI
can show *why* someone ranks highly.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

import networkx as nx

from intel.entities import EntityIndex
from intel.models import Event, Report
from intel.parser import split_sentences
from intel.threats import ReportThreat, ThreatAnalyzer

WEIGHTS = {
    "threat_exposure": 0.35,
    "planned_involvement": 0.15,
    "centrality": 0.15,
    "report_count": 0.15,
    "alias_count": 0.10,
    "threat_group_links": 0.10,
}
BYSTANDER_FACTOR = 0.25
CLEARED_FACTOR = 0.5


@dataclass
class SuspectProfile:
    """Ranking result for one person."""

    entity_id: str
    name: str
    aliases: list[str]
    score: float
    tier: str
    status: str
    status_evidence: str
    features: dict[str, float]
    components: dict[str, float]
    report_ids: list[str]
    key_sentences: list[dict] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def rank_suspects(reports: list[Report], index: EntityIndex, threats: dict[str, ReportThreat],
                  events: list[Event], graph: nx.Graph, analyzer: ThreatAnalyzer) -> list[SuspectProfile]:
    """Score every person and return them best-first."""
    by_id = {report.report_id: report for report in reports}
    raw: dict[str, dict[str, float]] = defaultdict(lambda: defaultdict(float))
    sentences_for: dict[str, list[dict]] = defaultdict(list)
    bystander_seen: dict[str, bool] = defaultdict(bool)
    max_sentence_threat: dict[str, int] = defaultdict(int)
    statuses: dict[str, list[tuple]] = defaultdict(list)
    threat_group_ids = {oid for oid, org in index.organizations.items() if org.is_threat_group}

    for report in sorted(reports, key=lambda r: r.report_date.sort_key()):
        report_id = report.report_id
        threat = threats[report_id]
        sentence_texts = [text for _, text in split_sentences(report.description)]
        mentioned_sentences: dict[str, set[int]] = defaultdict(set)
        for mention in index.person_mentions[report_id]:
            mentioned_sentences[mention.entity_id].add(mention.sentence_index)
        has_threat_group = bool(threat_group_ids & set(index.report_orgs[report_id]))

        for person_id in index.report_persons[report_id]:
            features = raw[person_id]
            features["report_count"] += 1
            if has_threat_group:
                features["threat_group_links"] += 1

            sentence_ids = mentioned_sentences.get(person_id, set())
            # Sentences that name the person, plus the next one (pronoun follow-ups).
            window = sorted({i for s in sentence_ids for i in (s, s + 1) if i < len(sentence_texts)})
            exposure = sum(threat.sentences[i].score for i in window)
            # Listed but never matched in text: fall back to a share of the report score.
            features["threat_exposure"] += exposure if sentence_ids else threat.score * 0.3

            for i in sorted(sentence_ids):
                text = sentence_texts[i]
                if analyzer.is_bystander_context(text):
                    bystander_seen[person_id] = True
                max_sentence_threat[person_id] = max(max_sentence_threat[person_id], threat.sentences[i].score)
                for status in analyzer.status_terms(text):
                    statuses[person_id].append((report.report_date.sort_key(), status, report_id, text))
                if threat.sentences[i].score >= 3:
                    sentences_for[person_id].append(
                        {"report_id": report_id, "sentence": text, "score": threat.sentences[i].score})

    names = {pid: entity.name for pid, entity in index.persons.items()}
    for event in events:
        if event.status == "planned":
            for pid in {pid for pid, name in names.items() if name in event.persons}:
                raw[pid]["planned_involvement"] += 1

    for pid, entity in index.persons.items():
        raw[pid]["alias_count"] = len(entity.aliases) - 1
        raw[pid]["centrality"] = graph.nodes[pid].get("betweenness", 0.0) if pid in graph else 0.0

    # Scale each feature to 0-1 by its dataset maximum.
    maxima = {feature: max((raw[pid][feature] for pid in index.persons), default=0) or 1
              for feature in WEIGHTS}

    profiles = []
    for pid, entity in index.persons.items():
        features = {f: round(raw[pid][f], 3) for f in WEIGHTS}
        components = {f: round(WEIGHTS[f] * raw[pid][f] / maxima[f] * 100, 2) for f in WEIGHTS}
        score = sum(components.values())
        notes = []
        status, evidence = _current_status(statuses[pid])
        # Described as a landlord / owner / teacher and never in a threatening sentence.
        if bystander_seen[pid] and max_sentence_threat[pid] < 3:
            score *= BYSTANDER_FACTOR
            status, evidence = "witness", ""
            notes.append("Described as a witness / bystander.")
        if status == "cleared":
            score *= CLEARED_FACTOR
            notes.append("Reports indicate this person was cleared.")
        top_sentences = sorted(sentences_for[pid], key=lambda item: -item["score"])[:4]
        profiles.append(SuspectProfile(
            entity_id=pid, name=entity.name, aliases=[a for a in entity.aliases if a != entity.name],
            score=round(score, 1), tier="", status=status, status_evidence=evidence,
            features=features, components=components,
            report_ids=sorted(set(entity.report_ids), key=lambda rid: by_id[rid].report_date.sort_key()),
            key_sentences=top_sentences, notes=notes,
        ))

    profiles.sort(key=lambda profile: profile.score, reverse=True)
    _assign_tiers(profiles)
    return profiles


def _current_status(observations: list[tuple]) -> tuple[str, str]:
    """Latest status wins, except that 'deceased' is permanent."""
    if not observations:
        return "unknown", ""
    deceased = [obs for obs in observations if obs[1] == "deceased"]
    chosen = deceased[-1] if deceased else sorted(observations, key=lambda obs: obs[0])[-1]
    return chosen[1], f"{chosen[2]}: {chosen[3]}"


def _assign_tiers(profiles: list[SuspectProfile]) -> None:
    """High = top 15 %, Medium = next 25 %, Low = the rest (by rank)."""
    total = len(profiles)
    for rank, profile in enumerate(profiles):
        share = rank / total
        profile.tier = "high" if share < 0.15 else "medium" if share < 0.40 else "low"
