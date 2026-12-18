#!/usr/bin/env python3
"""
Command-line entry point.

Usage
-----
    python run_pipeline.py
    python run_pipeline.py --data other.txt --out results/

Writes ``output/intel_data.json``, ``output/suspects.csv`` and the GUI data
file ``web/data/intel_data.js``, then prints a short console brief. Open
``web/index.html`` in a browser afterwards to explore the results.
"""

from __future__ import annotations

import argparse
from pathlib import Path

from intel.pipeline import Pipeline, category_counter, write_outputs

PROJECT_ROOT = Path(__file__).resolve().parent


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Process intelligence reports into GUI-ready JSON.")
    parser.add_argument("--data", type=Path, default=PROJECT_ROOT / "data" / "dataset.txt",
                        help="Path to the report dataset (default: data/dataset.txt)")
    parser.add_argument("--config", type=Path, default=PROJECT_ROOT / "config",
                        help="Folder holding the JSON config files")
    parser.add_argument("--out", type=Path, default=PROJECT_ROOT / "output",
                        help="Output folder (default: output/)")
    parser.add_argument("--quiet", action="store_true", help="Do not print the console brief")
    return parser.parse_args()


def print_brief(bundle: dict) -> None:
    """Console overview of the main findings."""
    meta, brief = bundle["meta"], bundle["brief"]
    print(f"\nProcessed {meta['report_count']} reports, {meta['person_count']} resolved persons.")

    print("\nThreat points by category:")
    for category, points in category_counter(bundle).most_common():
        print(f"  {meta['category_labels'][category]:<45} {points:>4}")

    print("\nTop suspects:")
    for rank, person in enumerate(brief["top_suspects"], start=1):
        aliases = f"  aka {', '.join(person['aliases'])}" if person["aliases"] else ""
        print(f"  {rank:>2}. {person['name']:<22} {person['score']:>5}  [{person['status']}]{aliases}")

    print("\nTop threads:")
    for thread in brief["top_threads"]:
        print(f"  {thread['id']}  score {thread['threat_score']:>4}  {thread['reports']:>2} reports  "
              f"{thread['span'][0]} -> {thread['span'][1]}  {thread['title']}")

    print("\nPlanned / future-dated events:")
    for event in brief["planned_events"]:
        where = ", ".join(event["places"][:3]) or "-"
        print(f"  {event['date'] or 'undated':<10}  {event['report_id']:<8} {where:<35} {event['sentence'][:90]}")

    quality = bundle["quality"]
    print("\nFor review (see the Data quality tab):")
    print(f"  {len(quality['place_issues'])} place issue(s), {len(quality['place_corrections'])} automatic place correction(s)")
    print(f"  {len(quality['name_issues'])} name mismatch(es), {len(quality['probable_merges'])} probable alias merge(s)")
    print(f"  {len(quality['organizations_found_in_text'])} organisation(s) found only in the text, "
          f"{len(quality['organization_merges'])} organisation name merge(s)")
    print(f"  code words found: {', '.join(item['term'] for item in quality['code_words']) or 'none'}")
    print(f"  suggested threat terms: {', '.join(item['term'] for item in quality['suggested_terms'][:12]) or 'none'}")


def main() -> None:
    args = parse_args()
    bundle = Pipeline(args.config).run(args.data)
    paths = write_outputs(bundle, args.out, PROJECT_ROOT / "web" / "data")
    if not args.quiet:
        print_brief(bundle)
    print("\nWrote:", *[str(path) for path in paths], sep="\n  ")


if __name__ == "__main__":
    main()
