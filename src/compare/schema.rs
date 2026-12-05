//! Closed CLI-owned comparison objects with the pinned public review definitions.

use serde_json::{Map, Value, json};

use super::FORMAT;
use crate::result::SchemaError;

pub(super) fn schema() -> Result<Value, SchemaError> {
    let mut single = crate::result::schema()?;
    let mut definitions = single["$defs"].take();
    let owned = json!({
        "ComparisonSnapshot": object(json!({
            "review_url": {"type": "string", "format": "uri"},
            "review": {"$ref": "#/$defs/CustomerReviewDetail"}
        })),
        "ComparisonLaneSide": object(json!({
            "assessment_ids": array(json!({"type": "string", "format": "uuid"})),
            "completeness": {"enum": ["COMPLETE", "GAPPED", "UNAVAILABLE"]},
            "fingerprint_coverage": {"enum": ["COMPLETE", "PARTIAL", "NONE"]},
            "visible_occurrences": {"type": ["integer", "null"], "minimum": 0},
            "reason_codes": array(json!({"type": "string"}))
        })),
        "ComparisonLaneReport": object(json!({
            "lane": {"enum": ["CODE", "ENVIRONMENT"]},
            "comparison_scope": {"enum": ["CODE_ONLY", "REVIEW_WIDE"]},
            "baseline": {"$ref": "#/$defs/ComparisonLaneSide"},
            "target": {"$ref": "#/$defs/ComparisonLaneSide"}
        })),
        "ComparisonOccurrence": object(json!({
            "assessment_id": {"type": "string", "format": "uuid"},
            "finding_id": {"type": "string", "format": "uuid"},
            "environment_display_name": {"type": ["string", "null"]}
        })),
        "ComparisonFieldChange": object(json!({
            "field": {"enum": ["severity", "risk_domain", "claim", "impact", "remediation", "lifecycle_state"]},
            "before": {"type": ["string", "null"]},
            "after": {"type": ["string", "null"]}
        })),
        "ComparisonEvidenceDelta": object(json!({
            "status": {"enum": ["UNCHANGED", "CHANGED", "NOT_COMPARED"]},
            "added": array(json!({"$ref": "#/$defs/CustomerEvidenceRef"})),
            "removed": array(json!({"$ref": "#/$defs/CustomerEvidenceRef"}))
        })),
        "ComparisonEntry": entry(),
        "ComparisonSummary": summary()
    });
    if let (Some(definitions), Some(owned)) = (definitions.as_object_mut(), owned.as_object()) {
        definitions.extend(owned.clone());
    }
    let mut report = object(json!({
        "schema": {"const": FORMAT},
        "outcome": {"enum": ["COMPLETE", "PARTIAL"]},
        "baseline": {"$ref": "#/$defs/ComparisonSnapshot"},
        "target": {"$ref": "#/$defs/ComparisonSnapshot"},
        "lane_reports": array(json!({"$ref": "#/$defs/ComparisonLaneReport"})),
        "entries": array(json!({"$ref": "#/$defs/ComparisonEntry"})),
        "summary": {"$ref": "#/$defs/ComparisonSummary"},
        "warnings": array(json!({"type": "string"}))
    }));
    report["$schema"] = json!("https://json-schema.org/draft/2020-12/schema");
    report["title"] = json!(FORMAT);
    report["$defs"] = definitions;
    Ok(report)
}

fn object(properties: Value) -> Value {
    let required: Vec<_> = properties
        .as_object()
        .into_iter()
        .flat_map(Map::keys)
        .cloned()
        .collect();
    json!({
        "type": "object",
        "required": required,
        "additionalProperties": false,
        "properties": properties
    })
}

fn array(items: Value) -> Value {
    json!({"type": "array", "items": items})
}

fn summary() -> Value {
    let mut properties = Map::new();
    for name in [
        "matched",
        "only_in_baseline",
        "only_in_target",
        "ambiguous",
        "unmatchable",
        "persisting",
        "resolution_recorded",
        "reopened",
        "unchanged_resolved",
        "baseline_occurrences_represented",
        "target_occurrences_represented",
    ] {
        properties.insert(name.to_owned(), json!({"type": "integer", "minimum": 0}));
    }
    object(Value::Object(properties))
}

fn entry() -> Value {
    let mut entry = object(json!({
        "lane": {"enum": ["CODE", "ENVIRONMENT"]},
        "comparison_kind": {"enum": ["MATCHED", "ONLY_IN_BASELINE", "ONLY_IN_TARGET", "AMBIGUOUS", "UNMATCHABLE"]},
        "fingerprint": {"type": ["string", "null"], "minLength": 1},
        "match_basis": {"enum": ["FINGERPRINT", "NONE"]},
        "baseline": array(json!({"$ref": "#/$defs/ComparisonOccurrence"})),
        "target": array(json!({"$ref": "#/$defs/ComparisonOccurrence"})),
        "lifecycle_delta": {"enum": ["PERSISTING", "RESOLUTION_RECORDED", "REOPENED", "UNCHANGED_RESOLVED", "UNKNOWN", "NOT_APPLICABLE"]},
        "field_changes": array(json!({"$ref": "#/$defs/ComparisonFieldChange"})),
        "evidence_delta": {"$ref": "#/$defs/ComparisonEvidenceDelta"},
        "reason_codes": array(json!({"type": "string"}))
    }));
    entry["allOf"] = json!([
        {
            "if": {"properties": {"comparison_kind": {"const": "MATCHED"}}},
            "then": {"properties": {
                "baseline": {"minItems": 1, "maxItems": 1},
                "target": {"minItems": 1, "maxItems": 1},
                "fingerprint": {"type": "string"},
                "match_basis": {"const": "FINGERPRINT"},
                "lifecycle_delta": {"not": {"const": "NOT_APPLICABLE"}},
                "evidence_delta": {"properties": {"status": {"enum": ["UNCHANGED", "CHANGED"]}}}
            }},
            "else": {"properties": {
                "lifecycle_delta": {"const": "NOT_APPLICABLE"},
                "field_changes": {"maxItems": 0},
                "evidence_delta": {"properties": {
                    "status": {"const": "NOT_COMPARED"},
                    "added": {"maxItems": 0}, "removed": {"maxItems": 0}
                }}
            }}
        },
        {
            "if": {"properties": {"comparison_kind": {"const": "ONLY_IN_BASELINE"}}},
            "then": {"properties": {
                "baseline": {"minItems": 1, "maxItems": 1}, "target": {"maxItems": 0},
                "fingerprint": {"type": "string"}, "match_basis": {"const": "NONE"}
            }}
        },
        {
            "if": {"properties": {"comparison_kind": {"const": "ONLY_IN_TARGET"}}},
            "then": {"properties": {
                "target": {"minItems": 1, "maxItems": 1}, "baseline": {"maxItems": 0},
                "fingerprint": {"type": "string"}, "match_basis": {"const": "NONE"}
            }}
        },
        {
            "if": {"properties": {"comparison_kind": {"const": "AMBIGUOUS"}}},
            "then": {
                "properties": {"fingerprint": {"type": "string"}, "match_basis": {"const": "NONE"}},
                "anyOf": [
                    {"properties": {"baseline": {"minItems": 2}}},
                    {"properties": {"target": {"minItems": 2}}}
                ]
            }
        },
        {
            "if": {"properties": {"comparison_kind": {"const": "UNMATCHABLE"}}},
            "then": {"properties": {"match_basis": {"const": "NONE"}}}
        },
        {
            "if": {"properties": {"fingerprint": {"type": "null"}}},
            "then": {
                "properties": {"comparison_kind": {"const": "UNMATCHABLE"}},
                "oneOf": [
                    {"properties": {"baseline": {"minItems": 1, "maxItems": 1}, "target": {"maxItems": 0}}},
                    {"properties": {"target": {"minItems": 1, "maxItems": 1}, "baseline": {"maxItems": 0}}}
                ]
            }
        }
    ]);
    entry
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::schema;

    #[test]
    fn public_definitions_are_reused_without_changes() {
        let single = crate::result::schema().unwrap();
        let comparison = schema().unwrap();
        for (name, definition) in single["$defs"].as_object().unwrap() {
            assert_eq!(&comparison["$defs"][name], definition, "{name}");
        }
        assert_eq!(comparison["title"], super::super::FORMAT);
        assert_eq!(comparison["additionalProperties"], false);
        assert_eq!(
            comparison["$defs"]["ComparisonSnapshot"]["properties"]["review"]["$ref"],
            "#/$defs/CustomerReviewDetail"
        );
        jsonschema::validator_for(&comparison).unwrap();
    }

    fn occurrence() -> Value {
        json!({
            "assessment_id": "11111111-1111-4111-8111-111111111111",
            "finding_id": "22222222-2222-4222-8222-222222222222",
            "environment_display_name": null
        })
    }

    fn matched() -> Value {
        json!({
            "lane": "CODE", "comparison_kind": "MATCHED", "fingerprint": "retained",
            "match_basis": "FINGERPRINT", "baseline": [occurrence()], "target": [occurrence()],
            "lifecycle_delta": "PERSISTING", "field_changes": [],
            "evidence_delta": {"status": "UNCHANGED", "added": [], "removed": []},
            "reason_codes": []
        })
    }

    fn entry_schema() -> Value {
        let mut comparison = schema().unwrap();
        json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$ref": "#/$defs/ComparisonEntry", "$defs": comparison["$defs"].take()
        })
    }

    #[test]
    fn matched_entries_require_a_unique_fingerprint_pair_and_compared_evidence() {
        let validator = jsonschema::validator_for(&entry_schema()).unwrap();
        assert!(validator.is_valid(&matched()));
        for (property, invalid) in [
            ("baseline", json!([])),
            ("target", json!([occurrence(), occurrence()])),
            ("fingerprint", Value::Null),
            ("match_basis", json!("NONE")),
            ("lifecycle_delta", json!("NOT_APPLICABLE")),
            (
                "evidence_delta",
                json!({"status": "NOT_COMPARED", "added": [], "removed": []}),
            ),
            ("extra", json!(true)),
        ] {
            let mut entry = matched();
            entry[property] = invalid;
            assert!(!validator.is_valid(&entry), "accepted invalid {property}");
        }
    }

    #[test]
    fn nonmatched_entries_cannot_invent_pairs_or_deltas() {
        let validator = jsonschema::validator_for(&entry_schema()).unwrap();
        let mut entry = matched();
        entry["comparison_kind"] = json!("ONLY_IN_BASELINE");
        entry["target"] = json!([]);
        entry["match_basis"] = json!("NONE");
        entry["lifecycle_delta"] = json!("NOT_APPLICABLE");
        entry["evidence_delta"]["status"] = json!("NOT_COMPARED");
        assert!(validator.is_valid(&entry));
        let mut invalid = entry.clone();
        invalid["target"] = json!([occurrence()]);
        assert!(!validator.is_valid(&invalid));
        invalid = entry.clone();
        invalid["field_changes"] =
            json!([{"field": "severity", "before": "warning", "after": "serious"}]);
        assert!(!validator.is_valid(&invalid));
        entry["comparison_kind"] = json!("AMBIGUOUS");
        assert!(!validator.is_valid(&entry));
        entry["baseline"] = json!([occurrence(), occurrence()]);
        assert!(validator.is_valid(&entry));
        entry["comparison_kind"] = json!("UNMATCHABLE");
        entry["fingerprint"] = Value::Null;
        assert!(!validator.is_valid(&entry));
        entry["baseline"] = json!([occurrence()]);
        assert!(validator.is_valid(&entry));
    }
}
