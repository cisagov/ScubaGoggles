"""Utility functions for verifying the mappings CSV stays in sync with baselines.

Used by the run_mappings_check GitHub Actions workflow.  Every control ID
defined in the baseline Markdown files must have a row in each mappings CSV,
and every row in a mappings CSV must refer to a control ID in the baselines.
"""

import csv
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
PACKAGE_DIR = REPO_ROOT / "scubagoggles"
BASELINES_DIR = PACKAGE_DIR / "baselines"
MAPPINGS_DIR = PACKAGE_DIR / "mappings"

# Markdown files in the baselines directory that are not product baselines.
NON_BASELINE_FILES = {"readme", "removedpolicies"}

# Column in the mappings CSV that holds the control ID.
ID_COLUMN = "scuba-control-id"

sys.path.insert(0, str(REPO_ROOT))

# pylint: disable=wrong-import-position,import-error
from scubagoggles.reporter.md_parser import MarkdownParser


class MappingsOutOfSyncError(Exception):
    """Raised when a mappings CSV and the baselines do not match."""


def discover_products(baselines_dir: Path) -> list[str]:
    """Return product names derived from the baseline Markdown file names."""

    return sorted(path.stem for path in baselines_dir.glob("*.md")
                  if path.stem.lower() not in NON_BASELINE_FILES)


def get_baseline_ids(baselines_dir: Path) -> set[str]:
    """Return all control IDs defined in the baseline Markdown files."""

    products = discover_products(baselines_dir)
    baselines = MarkdownParser(baselines_dir).parse_baselines(products)

    return {control["Id"]
            for groups in baselines.values()
            for group in groups
            for control in group["Controls"]}


def get_csv_ids(csv_path: Path) -> set[str]:
    """Return all control IDs listed in the given mappings CSV."""

    with open(csv_path, "r", encoding="utf-8", newline="") as csv_file:
        reader = csv.DictReader(csv_file)
        if not reader.fieldnames or ID_COLUMN not in reader.fieldnames:
            raise MappingsOutOfSyncError(
                f"{csv_path.name}: missing required column '{ID_COLUMN}'")
        return {row[ID_COLUMN] for row in reader if row[ID_COLUMN]}


def check_mapping(csv_path: Path, baseline_ids: set[str]) -> list[str]:
    """Return a list of problem descriptions (empty if in sync)."""

    csv_ids = get_csv_ids(csv_path)
    problems = []

    missing = sorted(baseline_ids - csv_ids)
    if missing:
        problems.append(
            f"{csv_path.name}: controls in the baselines but missing from "
            f"the CSV (add them): {', '.join(missing)}")

    extra = sorted(csv_ids - baseline_ids)
    if extra:
        problems.append(
            f"{csv_path.name}: controls in the CSV but not in the baselines "
            f"(remove or rename them): {', '.join(extra)}")

    return problems


def check_all(baselines_dir: Path = BASELINES_DIR,
              mappings_dir: Path = MAPPINGS_DIR) -> None:
    """Raise MappingsOutOfSyncError if any mappings CSV is out of sync."""

    csv_files = sorted(mappings_dir.glob("*.csv"))
    if not csv_files:
        raise MappingsOutOfSyncError(f"No mappings CSV files in {mappings_dir}")

    baseline_ids = get_baseline_ids(baselines_dir)

    problems = []
    for csv_path in csv_files:
        problems.extend(check_mapping(csv_path, baseline_ids))

    if problems:
        raise MappingsOutOfSyncError(
            "Mappings CSV is out of sync with the baselines:\n  "
            + "\n  ".join(problems))


def main() -> int:
    """Entry point; returns the process exit code."""

    try:
        check_all()
    except MappingsOutOfSyncError as err:
        print(err, file=sys.stderr)
        return 1

    print("Mappings CSV files are in sync with the baselines.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
