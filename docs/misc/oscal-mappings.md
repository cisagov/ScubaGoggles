# OSCAL Related-Control Mappings

The mapping generator reads the existing [SCuBA catalog](oscal-catalog.md) and a
local NIST SP 800-53 Rev. 5 OSCAL catalog. It exports the related NIST references
already present in the source catalog as an OSCAL `mapping-collection`. It does
not parse baseline Markdown again or establish new related controls.

This extends the representative MFA example in [OSCAL Profiles](oscal-profiles.md)
for [the related-control mappings sub-issue](https://github.com/cisagov/ScubaGoggles/issues/1292).

## Generate Mappings

Run from the repository root after obtaining the exact NIST catalog revision you
want to reference:

```text
python scubagoggles/utils/generate_oscal_baselines.py --output-dir dist/oscal-baseline-catalog
python scubagoggles/utils/generate_oscal_mappings.py --catalog dist/oscal-baseline-catalog/scubagoggles-oscal-catalog-oscal-1.2.3.json --nist-catalog path/to/NIST_SP-800-53_rev5_catalog.json --output-dir dist/oscal-mappings
```

For release content, pass the exact release catalog filename to `--catalog`.
The utility generates the mapping JSON and `mapping-generation-summary.json`.
Existing output files with those names are overwritten after input and reference
checks succeed. No source files are modified and nothing is uploaded to GitHub.

The mapping and summary use UTF-8 with LF line endings on every platform, matching
the catalog, profile, and tailored-catalog utilities. Regeneration can still change
the document UUID and timestamp; checksums describe the exact files distributed.

Both inputs must be local OSCAL catalogs. The script does not download catalogs,
follow external links, or resolve profiles. To map a profile selection, pass its
resolved tailored catalog instead of the complete source catalog.

Source and target references are relative, URI-escaped paths when the files are
on the same drive. Preserve that layout when sharing the mapping document and
its catalogs. References across Windows drives use absolute file URIs and are
machine-local. The utility does not package or copy either input catalog.

## Preserved Information

Each existing source reference produces one mapping entry. The source property
is `nist-sp800-53-rev5-fedramp-high-mapping` in the SCuBA namespace. The export
preserves each original label in a `source-nist-reference` property, including
alternative source spellings that refer to the same target.

| Source information | Mapping representation |
| --- | --- |
| SCuBA policy statement ID | `maps[].sources[].id-ref`, with type `statement` |
| SCuBA control ID and original policy ID | Source properties `source-control-id` and `source-policy-id` |
| NIST control or enhancement | Target type `control`, checked against the NIST catalog |
| Lettered NIST requirement | Target type `statement`, checked within its owning NIST control |
| Exact original NIST label | Target property `source-nist-reference` |
| Source and target documents | `source-resource` and `target-resource` references |
| Catalog identities and versions | Metadata properties and generation summary |

A single source/target catalog pair uses a single `mappings` object, as required
by OSCAL's singleton-or-array representation. Its `maps` array holds the individual
related-control references in source order.

Unmapped source controls are listed in the summary. The generator does not
invent a relationship for them. Empty or repeated source labels, ambiguous policy
statements or properties, duplicate identifiers, and unresolved NIST references
cause generation to fail before existing output is replaced.

## Modeling Assumptions

Every entry uses `relationship: related-to` with `ns: https://cisa.gov/scuba`.
This is a SCuBA-defined relationship: the source identifies the NIST target as
related. It is not a claim that requirements are equivalent, equal, subsets,
supersets, or assessed as implemented. No coverage or confidence score is inferred.

OSCAL requires a `provenance.matching-rationale` category. This export defaults to
`syntactic` (wording-based), an explicit modeling choice for this implementation.
The source catalog and Markdown do not document the original comparison method;
the export does not claim that they do. The metadata property
`matching-rationale-origin: export-modeling-assumption` and the provenance
description make this distinction explicit. Use `--matching-rationale` to choose
another supported category deliberately; the assumption marker remains present.

Provenance `method: automation` describes this mechanical export, not the original
authors' mapping process. Provenance `status: draft` describes the exported mapping
document, not the status of SCuBA requirements. No publication date is inherited.

## Representative Policy

`GWS.COMMONCONTROLS.1.1v1` retains control ID `gws.commoncontrols.1.1v1` and statement
ID `gws.commoncontrols.1.1v1_statement`. Its existing references produce these targets:

| Original reference | NIST target | Target type |
| --- | --- | --- |
| IA-2(1) | `ia-2.1` | Control |
| IA-2(2) | `ia-2.2` | Control |
| IA-5c | `ia-5_smt.c` | Statement |
| IA-5g | `ia-5_smt.g` | Statement |
| IA-2(8) | `ia-2.8` | Control |

The generator checks these identifiers against the supplied NIST catalog rather
than assuming that a normalized label identifies a real requirement. Likewise,
`SC-7(10)(a)` and `SC-7(10)a` both identify `sc-7.10_smt.a`, while their original
labels remain unchanged in the respective entries.

<details>
<summary>Show representative MFA-to-NIST mapping JSON excerpt</summary>

This excerpt shows the `mappings` object with only the MFA policy's `IA-5c`
entry, one of its five references listed above. The source statement ID, original
policy ID, NIST statement ID, original NIST label, namespaces, and stable mapping
UUIDs match generated output. The catalog paths illustrate sibling folders;
the generator calculates the actual paths from the supplied input files.

```json
{
  "mappings": {
    "uuid": "a54d19e3-645b-5981-b6bf-acb193c84e43",
    "source-resource": {
      "type": "catalog",
      "href": "../oscal-baseline-catalog/scubagoggles-oscal-catalog-oscal-1.2.3.json"
    },
    "target-resource": {
      "type": "catalog",
      "href": "../reference-catalogs/NIST_SP-800-53_rev5_catalog.json"
    },
    "maps": [
      {
        "uuid": "08ff965b-497e-533c-8223-8ad804d4c01c",
        "relationship": "related-to",
        "ns": "https://cisa.gov/scuba",
        "sources": [
          {
            "type": "statement",
            "id-ref": "gws.commoncontrols.1.1v1_statement",
            "props": [
              {
                "name": "source-control-id",
                "value": "gws.commoncontrols.1.1v1",
                "ns": "https://cisa.gov/scuba"
              },
              {
                "name": "source-policy-id",
                "value": "GWS.COMMONCONTROLS.1.1v1",
                "ns": "https://cisa.gov/scuba"
              }
            ]
          }
        ],
        "targets": [
          {
            "type": "statement",
            "id-ref": "ia-5_smt.c",
            "props": [
              {
                "name": "source-nist-reference",
                "value": "IA-5c",
                "ns": "https://cisa.gov/scuba"
              }
            ]
          }
        ]
      }
    ]
  }
}
```

This is valid JSON but not a standalone OSCAL document. The complete generated
file places `mappings` inside `mapping-collection`, alongside the collection
UUID, metadata, and provenance, and includes all exported references. The
`related-to` entry records an existing association, not equivalence or coverage.

</details>

## Validation and Scope

The utility uses the shared configured OSCAL version for output metadata and
filenames. The source SCuBA catalog must declare that version. The NIST catalog's
own content and OSCAL versions remain unchanged; its content version and UUID are
recorded separately from the generated document's format version.

After generation, validate with the installed OSCAL CLI:

```text
oscal-cli validate dist/oscal-mappings/scubagoggles-oscal-mappings-nist-sp800-53-rev5-oscal-1.2.3.json
python -m pytest scubagoggles/Testing/Unit/Python/test_generate_oscal_mappings.py
```

The pinned OSCAL CLI remains 3.2.0, with its bundled OSCAL 1.2.1 model. Its success
does not prove complete validation against OSCAL 1.2.3. No additional schema
validator or workflow changes are introduced here. Identifier existence and
catalog consistency are checked by this utility independently of the CLI.

Automatic packaging and release distribution remain part of the
[integration sub-issue](https://github.com/cisagov/ScubaGoggles/issues/1294).

References: [NIST Control Mapping model](https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/),
[JSON outline](https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-outline/).
