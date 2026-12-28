"""Export existing SCuBA related NIST references as an OSCAL mapping collection."""

# pylint: disable=wrong-import-position

from __future__ import annotations

import argparse
import json
import re
import sys
import uuid
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path

UTILITY_DIR = Path(__file__).resolve().parent
if str(UTILITY_DIR) not in sys.path:
    sys.path.insert(0, str(UTILITY_DIR))

from generate_oscal_profiles import (
    DEFAULT_OSCAL_VERSION, SCUBA_NS, JsonObject, JsonValue,
    iter_controls, make_prop, relative_file_uri, require_object, require_string,
)


MAPPING_PROPERTY = "nist-sp800-53-rev5-fedramp-high-mapping"
DEFAULT_MATCHING_RATIONALE = "syntactic"
MATCHING_RATIONALES = ("syntactic", "semantic", "functional")
OUTPUT_FILE = f"scubagoggles-oscal-mappings-nist-sp800-53-rev5-oscal-{DEFAULT_OSCAL_VERSION}.json"
SUMMARY_FILE = "mapping-generation-summary.json"
NIST_LABEL = re.compile(r"([A-Z]+)-(\d+)(?:\((\d+)\))?(?:\(([a-z]+)\)|([a-z]+))?")


def unique_json_fields(pairs: list[tuple[str, JsonValue]]) -> JsonObject:
    """Reject duplicate fields rather than silently accepting the final value."""

    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON field: {key}")
        result[key] = value
    return result


def read_catalog(path: Path) -> JsonObject:
    """Read a local catalog without fetching any external resources."""

    document = require_object(json.loads(
        path.read_text(encoding="utf-8"), object_pairs_hook=unique_json_fields
    ), str(path))
    catalog = require_object(document.get("catalog"), "catalog")
    uuid.UUID(require_string(catalog.get("uuid"), "catalog.uuid"))
    metadata = require_object(catalog.get("metadata"), "catalog.metadata")
    require_string(metadata.get("version"), "catalog.metadata.version")
    return catalog


def parts_in(node: JsonObject) -> Iterator[JsonObject]:
    """Visit control parts in source order."""

    parts = node.get("parts", [])
    if not isinstance(parts, list):
        raise ValueError("parts must be an array")
    for part in parts:
        item = require_object(part, "part")
        yield item
        yield from parts_in(item)


def catalog_index(catalog: JsonObject) -> tuple[dict[str, JsonObject], dict[str, str]]:
    """Index controls and requirement-statement parts with their owning controls."""

    controls = {}
    statements = {}
    for control in iter_controls(catalog):
        control_id = require_string(control.get("id"), "control.id")
        if control_id in controls or control_id in statements:
            raise ValueError(f"Duplicate catalog identifier: {control_id}")
        controls[control_id] = control
        for statement in control.get("parts", []):
            statement = require_object(statement, "control part")
            if statement.get("name") != "statement":
                continue
            for part in [statement, *parts_in(statement)]:
                if "id" not in part:
                    continue
                part_id = require_string(part["id"], "statement part.id")
                if part_id in controls or part_id in statements:
                    raise ValueError(f"Duplicate catalog identifier: {part_id}")
                statements[part_id] = control_id
    return controls, statements


def scuba_property(control: JsonObject, name: str, required: bool = False) -> str | None:
    """Read an unambiguous SCuBA-namespaced property."""

    props = control.get("props", [])
    if not isinstance(props, list):
        raise ValueError("control.props must be an array")
    matches = []
    for value in props:
        prop = require_object(value, "control property")
        if prop.get("name") == name and prop.get("ns") == SCUBA_NS:
            matches.append(prop)
    if len(matches) > 1 or (required and not matches):
        raise ValueError(f"Expected one {name} property on {control['id']}")
    return require_string(matches[0].get("value"), name) if matches else None


def nist_target(
    label: str, controls: dict[str, JsonObject], statements: dict[str, str]
) -> JsonObject:
    """Resolve source notation against real NIST control and statement identifiers."""

    match = NIST_LABEL.fullmatch(label)
    if not match:
        raise ValueError(f"Unsupported NIST reference: {label}")
    family, number, enhancement, letter1, letter2 = match.groups()
    control_id = f"{family.lower()}-{int(number)}"
    if enhancement:
        control_id += f".{int(enhancement)}"
    letter = letter1 or letter2
    target_id = f"{control_id}_smt.{letter}" if letter else control_id
    if control_id not in controls or (letter and statements.get(target_id) != control_id):
        raise ValueError(f"NIST reference {label} does not resolve in the target catalog")
    return {
        "type": "statement" if letter else "control",
        "id-ref": target_id,
        "props": [make_prop("source-nist-reference", label)],
    }


def mapping_entries(source: JsonObject, target: JsonObject) -> tuple[list[JsonObject], list[str]]:
    """Transcribe each existing reference without inferring additional relationships."""

    source_controls, source_statements = catalog_index(source)
    target_controls, target_statements = catalog_index(target)
    entries = []
    unmapped = []
    for control_id, control in source_controls.items():
        references = scuba_property(control, MAPPING_PROPERTY)
        if references is None:
            unmapped.append(control_id)
            continue
        policy_id = scuba_property(control, "source-policy-id", required=True)
        statements = [
            part["id"] for part in control.get("parts", [])
            if part.get("name") == "statement" and part.get("id") in source_statements
        ]
        if len(statements) != 1:
            raise ValueError(f"Expected one identified policy statement on {control_id}")
        labels = [label.strip() for label in references.split(",")]
        if any(not label for label in labels) or len(labels) != len(set(labels)):
            raise ValueError(f"Empty or duplicate NIST references on {control_id}")
        for label in labels:
            entries.append({
                "uuid": str(uuid.uuid5(
                    uuid.UUID(source["uuid"]), f"related-nist:{statements[0]}:{label}"
                )),
                "relationship": "related-to",
                "ns": SCUBA_NS,
                "sources": [{
                    "type": "statement", "id-ref": statements[0],
                    "props": [make_prop("source-control-id", control_id),
                              make_prop("source-policy-id", policy_id)],
                }],
                "targets": [nist_target(label, target_controls, target_statements)],
            })
    if not entries:
        raise ValueError("No related NIST references were found in the source catalog")
    return entries, unmapped


def build_mapping_collection(
    source: JsonObject, target: JsonObject, source_href: str, target_href: str,
    matching_rationale: str = DEFAULT_MATCHING_RATIONALE,
) -> tuple[JsonObject, JsonObject]:
    """Build native mapping structures with an explicit export modeling assumption."""

    if matching_rationale not in MATCHING_RATIONALES:
        raise ValueError(f"Unsupported matching rationale: {matching_rationale}")
    if source["metadata"].get("oscal-version") != DEFAULT_OSCAL_VERSION:
        raise ValueError("Source catalog OSCAL version differs from the configured version")
    entries, unmapped = mapping_entries(source, target)
    source_version = require_string(source["metadata"].get("version"), "source version")
    target_version = require_string(target["metadata"].get("version"), "target version")
    uuid.UUID(target["uuid"])
    mapped_count = len({entry["sources"][0]["id-ref"] for entry in entries})
    summary = {
        "output": OUTPUT_FILE,
        "source-catalog-uuid": source["uuid"], "source-catalog-version": source_version,
        "target-catalog-uuid": target["uuid"], "target-catalog-version": target_version,
        "oscal-version": DEFAULT_OSCAL_VERSION,
        "matching-rationale": matching_rationale,
        "source-policies": mapped_count + len(unmapped), "mapped-policies": mapped_count,
        "source-references": len(entries), "unmapped-controls": unmapped,
    }
    document = {"mapping-collection": {
        "uuid": str(uuid.uuid4()),
        "metadata": {
            "title": "Google Workspace SCuBA Related NIST SP 800-53 Rev. 5 Controls",
            "last-modified": datetime.now(timezone.utc).isoformat(timespec="seconds")
            .replace("+00:00", "Z"),
            "version": source_version,
            "oscal-version": DEFAULT_OSCAL_VERSION,
            "props": [make_prop(key, str(summary[key])) for key in (
                "source-catalog-uuid", "source-catalog-version",
                "target-catalog-uuid", "target-catalog-version",
                "mapped-policies", "source-references",
            )] + [make_prop("matching-rationale-origin", "export-modeling-assumption")],
            "links": [{"href": source_href, "rel": "source", "text": "Source SCuBA catalog"},
                      {"href": target_href, "rel": "reference", "text": "Target NIST catalog"}],
        },
        "provenance": {
            "method": "automation", "matching-rationale": matching_rationale,
            "status": "draft",
            "mapping-description": (
                "Automatically transcribed from the source catalog's existing related NIST "
                "references. The SCuBA-namespaced related-to relationship preserves that "
                "association without asserting equivalence, inclusion, coverage, or "
                "implementation. The matching-rationale is an explicit modeling assumption "
                "for this export, not a comparison method documented by the source."
            ),
        },
        "mappings": {
            "uuid": str(uuid.uuid5(uuid.UUID(source["uuid"]), f"related-nist:{target['uuid']}")),
            "source-resource": {"type": "catalog", "href": source_href},
            "target-resource": {"type": "catalog", "href": target_href},
            "maps": entries,
        },
    }}
    return document, summary


def generate_mappings(
    catalog_path: Path, nist_catalog_path: Path, output_dir: Path,
    matching_rationale: str = DEFAULT_MATCHING_RATIONALE,
) -> JsonObject:
    """Read two local catalogs and publish only after reference checks succeed."""

    catalog_path = catalog_path.resolve(strict=True)
    nist_catalog_path = nist_catalog_path.resolve(strict=True)
    output_dir = output_dir.resolve()
    output_path = output_dir / OUTPUT_FILE
    summary_path = output_dir / SUMMARY_FILE
    destinations = (output_path.resolve(), summary_path.resolve())
    if catalog_path in destinations or nist_catalog_path in destinations:
        raise ValueError("Output must not overwrite an input catalog")
    document, summary = build_mapping_collection(
        read_catalog(catalog_path), read_catalog(nist_catalog_path),
        relative_file_uri(catalog_path, output_dir),
        relative_file_uri(nist_catalog_path, output_dir),
        matching_rationale,
    )
    output_dir.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(document, indent=2, ensure_ascii=True) + "\n", encoding="utf-8", newline="\n"
    )
    summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8", newline="\n")
    return summary


def main() -> None:
    """Generate related-control mappings without changing or uploading source content."""

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--catalog", type=Path, required=True)
    parser.add_argument("--nist-catalog", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--matching-rationale", choices=MATCHING_RATIONALES,
                        default=DEFAULT_MATCHING_RATIONALE)
    args = parser.parse_args()
    print(json.dumps(generate_mappings(
        args.catalog, args.nist_catalog, args.output_dir, args.matching_rationale
    ), indent=2))


if __name__ == "__main__":
    main()
