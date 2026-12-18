"""
Pipeline orchestration: parse -> resolve -> score -> extract -> link -> rank
-> export.

Outputs:

* ``output/intel_data.json`` - the full analysis bundle;
* ``output/suspects.csv``    - the suspect ranking for spreadsheet review;
* ``web/data/intel_data.js`` - the same bundle as a script, so the GUI works
  when ``web/index.html`` is opened straight from disk (browsers block
  ``fetch`` of local JSON files).
"""

from __future__ import annotations

import csv
import json
import re
from collections import Counter
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from intel.discovery import TermDiscovery
from intel.entities import EntityResolver
from intel.events import EventExtractor, planned_event_key
from intel.models import Event, PartialDate
from intel.network import build_entity_graph, build_threads, link_persons_to_addresses
from intel.parser import parse_reports
from intel.places import PlaceResolver
from intel.suspects import rank_suspects
from intel.threats import ThreatAnalyzer


class Pipeline:
    """Runs every stage and keeps the intermediate results for inspection."""

    def __init__(self, config_dir: Path):
        self.config_dir = Path(config_dir)
        self.places = PlaceResolver(self.config_dir / "gazetteer.json", self.config_dir / "countries.json")
        self.analyzer = ThreatAnalyzer(self.config_dir / "lexicon.json")

    # ------------------------------------------------------------------ #
    def run(self, dataset_path: Path) -> dict:
        # 1. Parse and clean
        reports = parse_reports(dataset_path, self.places)
        self.places.resolve_all([place for report in reports for place in report.places])
        # City names are known only after the dataset has been read.
        city_names = self.places.known_city_names()
        self.resolver = EntityResolver(self.config_dir / "aliases.json", self.config_dir / "organizations.json",
                                       city_names)
        self.extractor = EventExtractor(city_names)

        # 2. Entities
        index = self.resolver.build(reports)
        names = {pid: entity.name for pid, entity in index.persons.items()}

        # 3. Code words found in the intercepts, then threat scoring
        discovery = TermDiscovery(self._entity_words(index))
        code_words = discovery.find_code_words(reports)
        self.analyzer.add_code_words([item["term"] for item in code_words])
        threats = {report.report_id: self.analyzer.analyze(report.report_id, report.description)
                   for report in reports}
        suggested_terms = discovery.suggest_threat_terms(
            reports, {rid: threat.sentences for rid, threat in threats.items()}, self.analyzer.all_term_patterns())

        # 4. Events
        events_by_report: dict[str, list[Event]] = {
            report.report_id: self.extractor.extract(
                report, index.person_mentions[report.report_id], threats[report.report_id], names)
            for report in reports
        }
        events = [event for report_events in events_by_report.values() for event in report_events]

        # 5. Links
        person_addresses = {report.report_id: link_persons_to_addresses(report, index) for report in reports}
        graph = build_entity_graph(reports, index, person_addresses)
        threads = build_threads(reports, index, threats)
        thread_of = {rid: thread.thread_id for thread in threads for rid in thread.report_ids}
        for thread in threads:
            top_people = [names[pid] for pid in thread.person_ids[:3]]
            top_category = next(iter(thread.category_scores), "none")
            thread.title = f"{', '.join(top_people) or 'Unnamed'} - {self.analyzer.labels.get(top_category, 'misc.')}"

        # 6. Suspects
        suspects = rank_suspects(reports, index, threats, events, graph, self.analyzer)

        quality = self._quality(index, code_words, suggested_terms)
        return self._bundle(reports, index, threats, events, graph, threads, thread_of, suspects, quality)

    # ------------------------------------------------------------------ #
    def _entity_words(self, index) -> set[str]:
        """Every word of a person, organisation, city or country name (never proposed as a term)."""
        names = [alias for person in index.persons.values() for alias in person.aliases]
        names += [org.name for org in index.organizations.values()]
        names += self.places.known_city_names() + list(self.places.country_lookup)
        return {word for name in names for word in re.findall(r"[a-z][a-z'\-]+", name.lower())}

    def _quality(self, index, code_words, suggested_terms) -> dict:
        """Everything an analyst should review, for the Data quality tab."""
        probable = []
        for person in index.persons.values():
            for link in person.alias_links:
                if link.confidence == "probable":
                    probable.append({"person_id": person.entity_id, "person": person.name, **asdict(link)})
        confirmed = set(self.analyzer.code_word_terms) - {item["term"] for item in code_words}
        return {
            "place_issues": self.places.issues,
            "place_corrections": self.places.corrections,
            "name_issues": [flag for flag in index.quality_flags if flag["type"] == "name_mismatch"],
            "blocked_merges": [flag for flag in index.quality_flags if flag["type"] == "merge_blocked"],
            "organization_merges": index.org_review["organization_merges"],
            "organizations_found_in_text": index.org_review["organizations_found_in_text"],
            "probable_merges": probable,
            "code_words": code_words,
            "confirmed_code_words": sorted(confirmed),
            "suggested_terms": suggested_terms,
        }

    # ------------------------------------------------------------------ #
    # Export
    # ------------------------------------------------------------------ #
    def _bundle(self, reports, index, threats, events, graph, threads, thread_of, suspects, quality) -> dict:
        names = {pid: entity.name for pid, entity in index.persons.items()}
        region_of_label = self._region_lookup(reports)

        report_rows = []
        for report in reports:
            rid = report.report_id
            threat = threats[rid]
            report_rows.append({
                "id": rid,
                "date": report.report_date.iso,
                "references": report.reference_ids,
                "source": report.source,
                "description": report.description,
                "persons": index.report_persons[rid],
                "organizations": index.report_orgs[rid],
                "places": [{**asdict(place), "label": place.label, "address_key": place.address_key}
                           for place in report.places],
                "thread_id": thread_of.get(rid),
                "threat": {
                    "score": threat.score,
                    "primary": threat.primary_category,
                    "categories": threat.category_scores,
                    "terms": threat.category_terms,
                    "targets": threat.targets,
                    "intercepts": threat.intercepts,
                },
                "mentions": [asdict(m) for m in index.person_mentions[rid]],
            })

        event_rows = []
        for event in sorted(events, key=planned_event_key):
            regions = []
            for label in event.places:
                region = region_of_label.get(label) or self.places.region_of_city(label)
                if region and region["key"] not in regions:
                    regions.append(region["key"])
            event_rows.append({
                "report_id": event.report_id,
                "date": event.date.iso if event.date else None,
                "end_date": event.end_date.iso if event.end_date else None,
                "precision": event.date.precision if event.date else "none",
                "status": event.status,
                "date_text": event.date_text,
                "inferred_date": event.inferred,
                "sentence": event.sentence,
                "persons": event.persons,
                "places": event.places,
                "regions": regions,
                "categories": event.threat_categories,
                "threat_score": event.threat_score,
                "thread_id": thread_of.get(event.report_id),
            })

        community_of = {node: data.get("community", -1) for node, data in graph.nodes(data=True)}
        person_rows = []
        for profile in suspects:
            row = asdict(profile)
            row["community"] = community_of.get(profile.entity_id, -1)
            row["betweenness"] = graph.nodes[profile.entity_id].get("betweenness", 0)
            row["alias_links"] = [asdict(link) for link in index.persons[profile.entity_id].alias_links]
            row["threads"] = sorted({thread_of[rid] for rid in profile.report_ids if rid in thread_of})
            person_rows.append(row)

        graph_json = {
            "nodes": [{"id": node, **{k: v for k, v in data.items()}} for node, data in graph.nodes(data=True)],
            "links": [{"source": a, "target": b, **data} for a, b, data in graph.edges(data=True)],
        }

        return {
            "meta": {
                "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "report_count": len(reports),
                "person_count": len(index.persons),
                "category_labels": self.analyzer.labels,
            },
            "reports": report_rows,
            "persons": person_rows,
            "organizations": [asdict(org) for org in index.organizations.values()],
            "graph": graph_json,
            "threads": [asdict(thread) for thread in threads],
            "events": event_rows,
            "regions": self._region_rows(reports, index, threats, names),
            "quality": quality,
            "brief": self._brief(person_rows, event_rows, threads, names),
        }

    def _region_lookup(self, reports) -> dict[str, dict]:
        """Map every place label and city name in the reports to its map region."""
        lookup: dict[str, dict] = {}
        for report in reports:
            for place in report.places:
                region = self.places.region_of(place.country, place.state)
                if region:
                    lookup.setdefault(place.label, region)
                    if place.city:
                        lookup.setdefault(place.city, region)
        return lookup

    def _region_rows(self, reports, index, threats, names) -> list[dict]:
        """One row per US state or country for the map.

        Each row lists the reports, people, cities and street addresses in that
        region and the total threat points of its reports.
        """
        rows: dict[str, dict] = {}
        for report in reports:
            for place in report.places:
                region = self.places.region_of(place.country, place.state)
                if not region:
                    continue
                row = rows.setdefault(region["key"], {
                    **region, "report_ids": [], "cities": [], "addresses": [], "persons": [], "threat_score": 0,
                })
                if report.report_id not in row["report_ids"]:
                    row["report_ids"].append(report.report_id)
                    row["threat_score"] += threats[report.report_id].score
                    row["persons"] = sorted(set(row["persons"]) |
                                            {names[p] for p in index.report_persons[report.report_id]})
                if place.city and place.city not in row["cities"]:
                    row["cities"].append(place.city)
                if place.street and place.label not in row["addresses"]:
                    row["addresses"].append(place.label)
        return sorted(rows.values(), key=lambda row: -row["threat_score"])

    @staticmethod
    def _brief(person_rows, event_rows, threads, names) -> dict:
        """Starting points for the analyst: who, what, when/where."""
        # Every future-dated event, plus undated statements of intent (already
        # filtered to sentences with threat content by the event extractor).
        planned = [e for e in event_rows if e["status"] == "planned"]
        return {
            "top_suspects": [
                {"name": p["name"], "score": p["score"], "tier": p["tier"], "status": p["status"],
                 "aliases": p["aliases"], "threads": p["threads"]}
                for p in person_rows[:15]
            ],
            "top_threads": [
                {"id": t.thread_id, "title": t.title, "threat_score": t.threat_score,
                 "reports": len(t.report_ids), "span": [t.start, t.end], "places": t.places[:5],
                 "people": [names[p] for p in t.person_ids[:8]]}
                for t in threads[:8]
            ],
            "planned_events": planned,
        }


def write_outputs(bundle: dict, out_dir: Path, web_data_dir: Path | None = None) -> list[Path]:
    """Write the JSON bundle, the suspects CSV and (optionally) the GUI data script.

    Returns the paths written.
    """
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(bundle, indent=1, default=_json_default)

    json_path = out_dir / "intel_data.json"
    json_path.write_text(payload, encoding="utf-8")

    csv_path = out_dir / "suspects.csv"
    with open(csv_path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["rank", "name", "score", "tier", "status", "aliases", "reports", "threads",
                         *[f"pts_{k}" for k in bundle["persons"][0]["components"]]])
        for rank, person in enumerate(bundle["persons"], start=1):
            writer.writerow([rank, person["name"], person["score"], person["tier"], person["status"],
                             "; ".join(person["aliases"]), " ".join(person["report_ids"]),
                             " ".join(person["threads"]), *person["components"].values()])
    paths = [json_path, csv_path]

    if web_data_dir is not None:
        web_data_dir = Path(web_data_dir)
        web_data_dir.mkdir(parents=True, exist_ok=True)
        script_path = web_data_dir / "intel_data.js"
        script_path.write_text(
            "// Generated by run_pipeline.py - do not edit by hand.\n"
            f"window.INTEL_DATA = {payload};\n",
            encoding="utf-8",
        )
        paths.append(script_path)
    return paths


def _json_default(value):
    """Serialise sets and partial dates."""
    if isinstance(value, set):
        return sorted(value)
    if isinstance(value, PartialDate):
        return value.iso
    raise TypeError(f"Cannot serialise {type(value)}")


def category_counter(bundle: dict) -> Counter:
    """Total threat points per category across all reports (used in the CLI)."""
    totals: Counter = Counter()
    for report in bundle["reports"]:
        totals.update(report["threat"]["categories"])
    return totals
