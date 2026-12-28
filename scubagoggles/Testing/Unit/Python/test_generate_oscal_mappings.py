"""Tests for lossless export of existing related NIST references."""

import copy
import importlib.util
import json
import re
from pathlib import Path
from urllib.parse import unquote

import pytest

from scubagoggles.scuba_constants import DEFAULT_OSCAL_VERSION


REPO_ROOT = Path(__file__).resolve().parents[4]
UTILITY_DIR = REPO_ROOT / "scubagoggles/utils"
SCUBA_NS = "https://cisa.gov/scuba"
POLICY_ID = "gws.commoncontrols.1.1v1"
RAW_POLICY_ID = "GWS.COMMONCONTROLS.1.1v1"
MAPPING_PROPERTY = "nist-sp800-53-rev5-fedramp-high-mapping"


def load_module(name):
    """Load a standalone utility by path."""

    spec = importlib.util.spec_from_file_location(name, UTILITY_DIR / name)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(name="generator")
def generator_fixture():
    """Provide the mapping generator."""

    return load_module("generate_oscal_mappings.py")


@pytest.fixture(name="catalogs")
def catalogs_fixture():
    """Provide source statements and a synthetic subset of real NIST identifiers."""

    source = {
        "uuid": "1a21eb2b-368d-5781-84c9-2ccadb555670",
        "metadata": {"title": "SCuBA fixture", "version": "1.1.0 (development build)",
                     "oscal-version": DEFAULT_OSCAL_VERSION},
        "groups": [{"id": "baseline", "controls": [{
            "id": POLICY_ID, "title": "MFA SHALL be required.",
            "props": [
                {"name": "source-policy-id", "value": RAW_POLICY_ID, "ns": SCUBA_NS},
                {"name": MAPPING_PROPERTY,
                 "value": "IA-2(1), IA-2(2), IA-5c, IA-5g, IA-2(8)", "ns": SCUBA_NS},
            ],
            "parts": [{"name": "statement", "id": POLICY_ID + "_statement",
                       "prose": "MFA SHALL be required."}],
        }]}],
    }
    controls = [
        {"id": control_id, "title": control_id} for control_id in (
            "ac-2", "ac-3", "ac-4", "ac-5", "ac-6", "ac-6.10", "ac-6.5", "at-2",
            "au-11", "au-2", "au-9", "cm-7", "cp-10", "cp-9", "ia-11", "ia-2",
            "ia-2.1", "ia-2.2", "ia-2.8", "ia-3", "ia-5", "ia-5.1", "ia-8", "ir-6",
            "sc-15", "sc-7.10", "sc-8", "si-12", "si-3", "si-4", "si-4.5", "si-8",
        )
    ]
    statement_letters = {"ac-2": "d", "at-2": "b", "cm-7": "b", "ia-5": "cdg", "sc-7.10": "a"}
    for control in controls:
        control_id = control["id"]
        if control_id in statement_letters:
            control["parts"] = [{
                "name": "statement", "id": control_id + "_smt",
                "parts": [{"name": "item", "id": f"{control_id}_smt.{letter}",
                           "prose": "Synthetic requirement."}
                          for letter in statement_letters[control_id]],
            }]
    target = {
        "uuid": "ea7c7688-79c5-463b-a91b-0650f2d98623",
        "metadata": {"title": "Synthetic NIST identifier fixture", "version": "fixture-5.2.0",
                     "oscal-version": "1.2.2"},
        "groups": [{"id": "nist", "controls": controls}],
    }
    return source, target


def test_representative_mapping_preserves_identifiers(generator, catalogs):
    """Keep the exact five source references and both sides' statement identifiers."""

    source, target = catalogs
    original_source, original_target = copy.deepcopy(catalogs)
    document, summary = generator.build_mapping_collection(
        source, target, "../source.json", "../nist.json"
    )
    collection = document["mapping-collection"]
    assert list(collection)[:2] == ["uuid", "metadata"]
    assert list(collection["metadata"])[:4] == [
        "title", "last-modified", "version", "oscal-version"
    ]
    assert "published" not in collection["metadata"]
    assert collection["metadata"]["version"] == source["metadata"]["version"]
    assert collection["metadata"]["oscal-version"] == DEFAULT_OSCAL_VERSION
    assert collection["provenance"]["matching-rationale"] == "syntactic"
    assert collection["provenance"]["status"] == "draft"
    assert "modeling assumption" in collection["provenance"]["mapping-description"]
    assert "coverage" not in collection["provenance"]
    assert isinstance(collection["mappings"], dict)
    entries = collection["mappings"]["maps"]
    assert [entry["targets"][0]["id-ref"] for entry in entries] == [
        "ia-2.1", "ia-2.2", "ia-5_smt.c", "ia-5_smt.g", "ia-2.8",
    ]
    assert [entry["targets"][0]["props"][0]["value"] for entry in entries] == [
        "IA-2(1)", "IA-2(2)", "IA-5c", "IA-5g", "IA-2(8)",
    ]
    for entry in entries:
        assert entry["relationship"] == "related-to"
        assert entry["ns"] == SCUBA_NS
        assert entry["sources"][0]["type"] == "statement"
        assert entry["sources"][0]["id-ref"] == POLICY_ID + "_statement"
        assert [prop["value"] for prop in entry["sources"][0]["props"]] == [
            POLICY_ID, RAW_POLICY_ID
        ]
    assert summary["mapped-policies"] == 1
    assert summary["source-references"] == 5
    assert source == original_source
    assert target == original_target
    again, _ = generator.build_mapping_collection(source, target, "../source.json", "../nist.json")
    assert collection["mappings"] == again["mapping-collection"]["mappings"]


def test_documented_json_excerpt_matches_generated_mapping(generator, catalogs):
    """Keep the collapsible example aligned with real source policy references."""

    markdown = (REPO_ROOT / "docs/misc/oscal-mappings.md").read_text(encoding="utf-8")
    examples = [json.loads(block, object_pairs_hook=generator.unique_json_fields)
                for block in re.findall(r"```json\s*\n(.*?)```", markdown, re.S)]
    assert len(examples) == 1
    source, _ = load_module("generate_oscal_baselines.py").build_catalog(
        REPO_ROOT / "scubagoggles/baselines"
    )
    document, _ = generator.build_mapping_collection(
        source["catalog"], catalogs[1],
        f"../oscal-baseline-catalog/scubagoggles-oscal-catalog-oscal-{DEFAULT_OSCAL_VERSION}.json",
        "../reference-catalogs/NIST_SP-800-53_rev5_catalog.json",
    )
    expected = document["mapping-collection"]["mappings"]
    expected["maps"] = [entry for entry in expected["maps"]
                        if entry["sources"][0]["id-ref"] == POLICY_ID + "_statement"
                        and entry["targets"][0]["id-ref"] == "ia-5_smt.c"]
    assert len(expected["maps"]) == 1
    assert examples[0] == {"mappings": expected}, (
        "Refresh the documented MFA mapping excerpt from generated output."
    )


@pytest.mark.parametrize("label,kind,target_id", [
    ("IA-2(1)", "control", "ia-2.1"),
    ("IA-5c", "statement", "ia-5_smt.c"),
    ("SC-7(10)(a)", "statement", "sc-7.10_smt.a"),
    ("SC-7(10)a", "statement", "sc-7.10_smt.a"),
    ("AC-6(10)", "control", "ac-6.10"),
])
def test_nist_notation_resolves_to_real_identifiers(generator, catalogs, label, kind, target_id):
    """Handle controls, enhancements, and both lettered-statement source forms."""

    controls, statements = generator.catalog_index(catalogs[1])
    result = generator.nist_target(label, controls, statements)
    assert (result["type"], result["id-ref"]) == (kind, target_id)
    assert result["props"][0]["value"] == label


@pytest.mark.parametrize("label", ["IA-999", "IA-2(999)", "IA-5z", "IA-5c-extra", "", "None"])
def test_unresolved_or_malformed_nist_references_fail(generator, catalogs, label):
    """Never silently drop a reference or invent a target to make the export succeed."""

    with pytest.raises(ValueError):
        generator.nist_target(label, *generator.catalog_index(catalogs[1]))


@pytest.mark.parametrize("case", ["duplicate-control", "duplicate-statement", "missing-statement",
                                  "ambiguous-statement", "duplicate-property", "missing-policy-id",
                                  "duplicate-reference", "empty-reference", "source-version"])
def test_ambiguous_source_data_fails(generator, catalogs, case):
    """Reject source data that cannot be represented unambiguously."""

    source, target = catalogs
    control = source["groups"][0]["controls"][0]
    if case == "duplicate-control":
        source["groups"][0]["controls"].append(copy.deepcopy(control))
    elif case == "duplicate-statement":
        control["parts"][0]["parts"] = [copy.deepcopy(control["parts"][0])]
    elif case == "missing-statement":
        control["parts"] = []
    elif case == "ambiguous-statement":
        control["parts"].append({"name": "statement", "id": "other", "prose": "Other."})
    elif case == "duplicate-property":
        control["props"].append(copy.deepcopy(control["props"][-1]))
    elif case == "missing-policy-id":
        control["props"].pop(0)
    elif case == "duplicate-reference":
        control["props"][-1]["value"] = "IA-2(1), IA-2(1)"
    elif case == "empty-reference":
        control["props"][-1]["value"] = "IA-2(1), "
    else:
        source["metadata"]["oscal-version"] = "0.0.0"
    with pytest.raises(ValueError):
        generator.build_mapping_collection(source, target, "source.json", "nist.json")


def test_unmapped_policies_are_reported_without_inferred_relationships(generator, catalogs):
    """No references means no mapping, not an invented no-relationship assertion."""

    source, target = catalogs
    control = copy.deepcopy(source["groups"][0]["controls"][0])
    control["id"] = "unmapped"
    control["parts"][0]["id"] = "unmapped_statement"
    control["props"] = []
    source["groups"][0]["controls"].append(control)
    _, summary = generator.build_mapping_collection(source, target, "source.json", "nist.json")
    assert summary["source-policies"] == 2
    assert summary["mapped-policies"] == 1
    assert summary["unmapped-controls"] == ["unmapped"]
    assert summary["source-references"] == 5


def test_generation_is_portable_and_does_not_change_inputs(generator, catalogs, tmp_path):
    """Write versioned output with URI-escaped local source and target references."""

    inputs = tmp_path / "input catalogs"
    inputs.mkdir()
    source_path, target_path = inputs / "scuba.json", inputs / "nist.json"
    for path, value in zip((source_path, target_path), catalogs):
        path.write_text(json.dumps({"catalog": value}), encoding="utf-8")
    originals = [path.read_bytes() for path in (source_path, target_path)]
    output = tmp_path / "mappings"
    summary = generator.generate_mappings(source_path, target_path, output)
    assert DEFAULT_OSCAL_VERSION in summary["output"]
    collection = json.loads((output / summary["output"]).read_text())["mapping-collection"]
    for key, path in (("source-resource", source_path), ("target-resource", target_path)):
        href = collection["mappings"][key]["href"]
        assert "%20" in href
        assert (output / unquote(href)).resolve() == path
    assert (output / generator.SUMMARY_FILE).exists()
    for path in output.glob("*.json"):
        content = path.read_bytes()
        assert b"\r" not in content
        assert content.endswith(b"\n")
    assert [path.read_bytes() for path in (source_path, target_path)] == originals


def test_invalid_references_do_not_replace_existing_output(generator, catalogs, tmp_path):
    """Reference failures leave prior generated files untouched."""

    source, target = catalogs
    source["groups"][0]["controls"][0]["props"][-1]["value"] = "IA-999"
    source_path, target_path = tmp_path / "scuba.json", tmp_path / "nist.json"
    for path, value in ((source_path, source), (target_path, target)):
        path.write_text(json.dumps({"catalog": value}), encoding="utf-8")
    output = tmp_path / "output"
    output.mkdir()
    old = output / generator.OUTPUT_FILE
    old.write_text("existing", encoding="utf-8")
    with pytest.raises(ValueError, match="does not resolve"):
        generator.generate_mappings(source_path, target_path, output)
    assert old.read_text() == "existing"
    assert not (output / generator.SUMMARY_FILE).exists()


def test_duplicate_json_fields_are_rejected(generator, tmp_path):
    """Duplicate fields must not silently replace a source value."""

    path = tmp_path / "duplicate.json"
    path.write_text('{"catalog": {}, "catalog": {}}', encoding="utf-8")
    with pytest.raises(ValueError, match="Duplicate JSON field"):
        generator.read_catalog(path)


@pytest.mark.parametrize("input_name", ["source", "target"])
def test_input_catalog_cannot_be_overwritten(generator, catalogs, tmp_path, input_name):
    """Output paths must not replace either of the catalogs being referenced."""

    source_path = tmp_path / (generator.OUTPUT_FILE if input_name == "source" else "source.json")
    target_path = tmp_path / (generator.OUTPUT_FILE if input_name == "target" else "target.json")
    for path, catalog in zip((source_path, target_path), catalogs):
        path.write_text(json.dumps({"catalog": catalog}), encoding="utf-8")
    originals = [path.read_bytes() for path in (source_path, target_path)]
    with pytest.raises(ValueError, match="overwrite an input"):
        generator.generate_mappings(source_path, target_path, tmp_path)
    assert [path.read_bytes() for path in (source_path, target_path)] == originals


@pytest.mark.parametrize("case", ["control", "statement"])
def test_duplicate_target_identifiers_fail(generator, catalogs, case):
    """NIST identifier resolution cannot silently choose between duplicate targets."""

    source, target = catalogs
    controls = target["groups"][0]["controls"]
    if case == "control":
        controls.append(copy.deepcopy(controls[0]))
    else:
        control = next(item for item in controls if item["id"] == "ia-5")
        control["parts"][0]["parts"].append(copy.deepcopy(control["parts"][0]["parts"][0]))
    with pytest.raises(ValueError, match="Duplicate catalog identifier"):
        generator.build_mapping_collection(source, target, "source.json", "target.json")


def test_target_statement_must_belong_to_the_expected_control(generator, catalogs):
    """A matching part ID under a different NIST control is not a valid target."""

    source, target = catalogs
    controls = target["groups"][0]["controls"]
    ia5 = next(item for item in controls if item["id"] == "ia-5")
    at2 = next(item for item in controls if item["id"] == "at-2")
    statement = ia5["parts"][0]["parts"].pop(0)
    at2["parts"][0]["parts"].append(statement)
    with pytest.raises(ValueError, match="does not resolve"):
        generator.build_mapping_collection(source, target, "source.json", "target.json")


def test_no_mapping_references_is_an_error(generator, catalogs):
    """Do not publish a seemingly complete mapping collection with no entries."""

    source, target = catalogs
    source["groups"][0]["controls"][0]["props"].pop()
    with pytest.raises(ValueError, match="No related NIST references"):
        generator.build_mapping_collection(source, target, "source.json", "target.json")


def test_whole_catalog_references_are_exported_consistently(generator, catalogs):
    """Export every current catalog reference with unchanged policy and statement IDs."""

    source, _ = load_module("generate_oscal_baselines.py").build_catalog(
        REPO_ROOT / "scubagoggles/baselines"
    )
    source = source["catalog"]
    expected = [
        (control["id"], label.strip())
        for control in generator.iter_controls(source)
        for prop in control.get("props", []) if prop.get("name") == MAPPING_PROPERTY
        for label in prop["value"].split(",")
    ]
    document, summary = generator.build_mapping_collection(
        source, catalogs[1], "source.json", "nist.json"
    )
    entries = document["mapping-collection"]["mappings"]["maps"]
    actual = [
        (entry["sources"][0]["props"][0]["value"], entry["targets"][0]["props"][0]["value"])
        for entry in entries
    ]
    assert actual == expected
    assert summary["source-references"] == len(expected)
    assert all(entry["sources"][0]["id-ref"] == control_id + "_statement"
               for entry, (control_id, _) in zip(entries, expected))


@pytest.mark.parametrize("rationale", ["syntactic", "semantic", "functional"])
def test_matching_rationale_is_an_explicit_export_assumption(generator, catalogs, rationale):
    """An explicit caller choice does not become an undocumented source claim."""

    document, _ = generator.build_mapping_collection(
        *catalogs, "source.json", "nist.json", rationale
    )
    collection = document["mapping-collection"]
    assert collection["provenance"]["matching-rationale"] == rationale
    assert any(prop["name"] == "matching-rationale-origin" and
               prop["value"] == "export-modeling-assumption"
               for prop in collection["metadata"]["props"])


def test_unknown_matching_rationale_is_rejected(generator, catalogs):
    """Unsupported categories must fail instead of producing invalid OSCAL."""

    with pytest.raises(ValueError, match="Unsupported matching rationale"):
        generator.build_mapping_collection(*catalogs, "source.json", "nist.json", "unknown")
