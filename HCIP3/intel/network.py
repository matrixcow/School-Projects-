"""
Link analysis.

Two graphs are built:

1. **Entity graph** (persons, organisations, street addresses). Used for the
   force-directed network view and for centrality / community metrics.
   Persons are linked when they appear in the same report (stronger when in
   the same sentence), to organisations they appear with, and to addresses
   named in the same sentence as them. Shared addresses are often the only
   link between reports (e.g. '455 11th St., Miami Beach' appears in a 2003
   MI-5 note and in a 2004 FBI report about Muhammed Dandani).

2. **Report graph**. Reports are linked by explicit REFERENCEID, shared
   persons and shared addresses. Community detection on this graph splits the
   dataset into investigative *threads* (story lines).
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
import re
from itertools import combinations

import networkx as nx
from networkx.algorithms.community import greedy_modularity_communities

from intel.entities import EntityIndex
from intel.models import Report
from intel.parser import split_sentences
from intel.places import street_search_pattern
from intel.threats import ReportThreat

# Organisation types that describe *who reported* rather than *who is involved*.
NON_ACTOR_ORG_TYPES = {"agency", "education", "infrastructure"}


@dataclass
class Thread:
    """A cluster of related reports (one investigative story line)."""

    thread_id: str
    report_ids: list[str]
    person_ids: list[str]
    category_scores: dict[str, int]
    places: list[str]
    start: str | None
    end: str | None
    threat_score: int
    title: str = ""
    links: list[dict] = field(default_factory=list)


# --------------------------------------------------------------------------- #
# Person <-> address links
# --------------------------------------------------------------------------- #
def link_persons_to_addresses(report: Report, index: EntityIndex) -> list[tuple[str, str, str]]:
    """(person_id, address_key, address_label) for addresses named alongside a person.

    A person is tied to an address when both appear in the same sentence, or
    when the address sentence names nobody and the previous sentence names
    exactly one person ('He listed his Montreal contact address as ...').
    """
    sentences = split_sentences(report.description)
    mentions = index.person_mentions[report.report_id]
    by_sentence: dict[int, set[str]] = defaultdict(set)
    for mention in mentions:
        by_sentence[mention.sentence_index].add(mention.entity_id)

    links = []
    for place in report.places:
        pattern = street_search_pattern(place.street)
        if not pattern or not place.address_key:
            continue
        for sentence_index, (_, sentence) in enumerate(sentences):
            if not pattern.search(sentence):
                continue
            people = by_sentence.get(sentence_index) or set()
            if not people and len(by_sentence.get(sentence_index - 1, set())) == 1:
                people = by_sentence[sentence_index - 1]
            for person_id in people:
                links.append((person_id, place.address_key, place.label))
    return links


def organization_sentences(org, sentences: list[str]) -> list[int]:
    """Indices of the sentences that name an organisation (or one of its variants)."""
    names = [org.name, *org.variants]
    pattern = re.compile("|".join(rf"(?<![\w-]){re.escape(name)}(?![\w-])" for name in names), re.IGNORECASE)
    return [index for index, sentence in enumerate(sentences) if pattern.search(sentence)]


def people_near_organization(hits: list[int], other_org_sentences: set[int],
                             sentence_sets: dict[str, set[int]], persons: list[str]) -> list[str]:
    """People to link to an organisation within one report.

    ``hits`` are the sentences naming the organisation. Only people named in
    the same sentence are linked; if that sentence names nobody, the sentence
    before, then the one after - unless that neighbour names a different
    organisation ('He is employed ... at the Seashore Hotel' links Omar
    Hanif, not everyone else in the report). If the organisation is not named
    in the text, or nobody is named near it, everyone in the report is linked.
    """
    if not hits:
        return persons

    def named_in(index: int) -> set[str]:
        return {pid for pid in persons if index in sentence_sets[pid]}

    linked: set[str] = set()
    for index in hits:
        neighbours = [n for n in (index - 1, index + 1) if n not in other_org_sentences]
        linked |= named_in(index) or next((named_in(n) for n in neighbours if named_in(n)), set())
    if not linked:
        return persons                    # nobody named nearby: link the whole report
    return [person_id for person_id in persons if person_id in linked]


# --------------------------------------------------------------------------- #
# Entity graph
# --------------------------------------------------------------------------- #
def build_entity_graph(reports: list[Report], index: EntityIndex,
                       person_addresses: dict[str, list[tuple[str, str, str]]]) -> nx.Graph:
    """Weighted graph of persons, organisations and street addresses."""
    graph = nx.Graph()

    for entity in index.persons.values():
        graph.add_node(entity.entity_id, kind="person", label=entity.name)
    for org in index.organizations.values():
        graph.add_node(org.entity_id, kind="organization", label=org.name,
                       org_type=org.org_type, threat_group=org.is_threat_group)

    def add_edge(node_a: str, node_b: str, weight: float, report_id: str, relation: str) -> None:
        if graph.has_edge(node_a, node_b):
            data = graph[node_a][node_b]
            data["weight"] += weight
            if report_id not in data["reports"]:
                data["reports"].append(report_id)
        else:
            graph.add_edge(node_a, node_b, weight=weight, reports=[report_id], relation=relation)

    for report in reports:
        report_id = report.report_id
        persons = index.report_persons[report_id]
        mentions = index.person_mentions[report_id]
        sentence_sets: dict[str, set[int]] = defaultdict(set)
        for mention in mentions:
            sentence_sets[mention.entity_id].add(mention.sentence_index)

        # Person <-> person
        for person_a, person_b in combinations(persons, 2):
            same_sentence = bool(sentence_sets[person_a] & sentence_sets[person_b])
            add_edge(person_a, person_b, 2.0 if same_sentence else 1.0, report_id, "co-mention")

        # Person <-> organisation
        sentences = [text for _, text in split_sentences(report.description)]
        org_hits = {org_id: organization_sentences(index.organizations[org_id], sentences)
                    for org_id in index.report_orgs[report_id]}
        for org_id, hits in org_hits.items():
            if index.organizations[org_id].org_type in NON_ACTOR_ORG_TYPES:
                continue
            others = {i for other_id, other_hits in org_hits.items() if other_id != org_id for i in other_hits}
            for person_id in people_near_organization(hits, others, sentence_sets, persons):
                add_edge(person_id, org_id, 1.0, report_id, "associated")

        # Person <-> address
        for person_id, address_key, label in person_addresses[report_id]:
            node_id = "A_" + address_key
            graph.add_node(node_id, kind="address", label=label)
            add_edge(person_id, node_id, 1.5, report_id, "address")

    # Addresses mentioned without any person still connect their reports.
    for report in reports:
        for place in report.places:
            if place.address_key and graph.has_node("A_" + place.address_key):
                graph.nodes["A_" + place.address_key].setdefault("reports", set()).add(report.report_id)
    for node_id, data in graph.nodes(data=True):
        data["reports"] = sorted(data.get("reports", set()))

    _add_metrics(graph)
    return graph


def _add_metrics(graph: nx.Graph) -> None:
    """Centrality and community labels, computed on actors only.

    Threat-group and agency nodes are left out of the metric graph: 'Al Qaeda'
    appears in dozens of reports and would otherwise make every unrelated
    person look central.
    """
    actors = [
        node for node, data in graph.nodes(data=True)
        if data["kind"] in ("person", "address")
        or (data["kind"] == "organization" and not data.get("threat_group"))
    ]
    metric_graph = graph.subgraph(actors).copy()
    distance = {(a, b): 1.0 / data["weight"] for a, b, data in metric_graph.edges(data=True)}
    nx.set_edge_attributes(metric_graph, distance, "distance")

    betweenness = nx.betweenness_centrality(metric_graph, weight="distance", normalized=True)
    degree = dict(metric_graph.degree(weight="weight"))
    communities = greedy_modularity_communities(metric_graph, weight="weight") if metric_graph.number_of_edges() else []

    for number, members in enumerate(sorted(communities, key=len, reverse=True)):
        for node in members:
            graph.nodes[node]["community"] = number
    for node in graph.nodes:
        graph.nodes[node]["betweenness"] = round(betweenness.get(node, 0.0), 4)
        graph.nodes[node]["degree"] = round(degree.get(node, graph.degree(node, weight="weight")), 2)
        graph.nodes[node].setdefault("community", -1)


# --------------------------------------------------------------------------- #
# Report graph and threads
# --------------------------------------------------------------------------- #
def build_threads(reports: list[Report], index: EntityIndex,
                  threats: dict[str, ReportThreat]) -> list[Thread]:
    """Group reports into story lines using references, people and addresses."""
    graph = nx.Graph()
    by_id = {report.report_id: report for report in reports}
    for report in reports:
        graph.add_node(report.report_id)

    def connect(report_a: str, report_b: str, weight: float, reason: str) -> None:
        if report_a == report_b or report_b not in by_id:
            return
        if graph.has_edge(report_a, report_b):
            graph[report_a][report_b]["weight"] += weight
            graph[report_a][report_b]["reasons"].append(reason)
        else:
            graph.add_edge(report_a, report_b, weight=weight, reasons=[reason])

    # Explicit references
    for report in reports:
        for reference in report.reference_ids:
            connect(report.report_id, reference, 3.0, f"references {reference}")

    # Shared persons and shared street addresses
    person_reports: dict[str, list[str]] = defaultdict(list)
    address_reports: dict[str, list[str]] = defaultdict(list)
    address_labels: dict[str, str] = {}
    for report in reports:
        for person_id in index.report_persons[report.report_id]:
            person_reports[person_id].append(report.report_id)
        for place in report.places:
            if place.address_key:
                address_reports[place.address_key].append(report.report_id)
                address_labels[place.address_key] = place.label
    for person_id, report_ids in person_reports.items():
        for report_a, report_b in combinations(sorted(set(report_ids)), 2):
            connect(report_a, report_b, 2.0, f"shared person: {index.persons[person_id].name}")
    for key, report_ids in address_reports.items():
        for report_a, report_b in combinations(sorted(set(report_ids)), 2):
            connect(report_a, report_b, 2.0, f"shared address: {address_labels[key]}")

    communities = greedy_modularity_communities(graph, weight="weight", resolution=1.0)
    threads: list[Thread] = []
    for members in communities:
        report_ids = sorted(members, key=lambda rid: by_id[rid].report_date.sort_key())
        categories: Counter = Counter()
        places: Counter = Counter()
        persons: Counter = Counter()
        for rid in report_ids:
            categories.update(threats[rid].category_scores)
            places.update({p.city for p in by_id[rid].places if p.city})
            persons.update(index.report_persons[rid])
        dated = [by_id[rid].report_date for rid in report_ids if by_id[rid].report_date.year]
        links = [
            {"source": a, "target": b, "reasons": data["reasons"]}
            for a, b, data in graph.subgraph(members).edges(data=True)
        ]
        threads.append(Thread(
            thread_id="",
            report_ids=report_ids,
            person_ids=[pid for pid, _ in persons.most_common()],
            category_scores=dict(categories.most_common()),
            places=[city for city, _ in places.most_common(8)],
            start=min(dated, key=lambda d: d.sort_key()).iso if dated else None,
            end=max(dated, key=lambda d: d.sort_key()).iso if dated else None,
            threat_score=sum(threats[rid].score for rid in report_ids),
            links=links,
        ))

    threads.sort(key=lambda thread: thread.threat_score, reverse=True)
    for number, thread in enumerate(threads, start=1):
        thread.thread_id = f"T{number:02d}"
    return threads
