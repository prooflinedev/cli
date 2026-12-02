//! An explicit CI requirement, separate from the review's own completeness.

use serde::Deserialize;
use serde_json::Value;

use crate::text;

/// Decode only on the opt-in path. An older response without environment
/// evidence must still work when the caller has not required an environment.
/// Unknown fields and future state/reason strings remain readable.
/// Malformed decoded fields anywhere in the list prevent establishing the requirement.
#[derive(Debug, Deserialize)]
struct Environment {
    environment_external_key: String,
    state: String,
    reason: Option<String>,
    #[serde(default)]
    reason_unrecorded: bool,
    #[serde(default)]
    unfinished_inventory_incomplete: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Gap {
    Unavailable,
    Malformed,
    Missing,
    Ambiguous,
    Unchecked {
        state: String,
        reason: Option<String>,
    },
    Contradictory,
}

impl Gap {
    pub(crate) fn message(&self, key: &str) -> String {
        let why = match self {
            Self::Unavailable => "the review has no environment evidence".to_owned(),
            Self::Malformed => "the review's environment evidence could not be read".to_owned(),
            Self::Missing => "the review has no entry with that exact external key".to_owned(),
            Self::Ambiguous => {
                "the review has more than one entry with that external key".to_owned()
            }
            Self::Unchecked { state, reason } => {
                let mut detail = format!(
                    "the review reports {} rather than CHECKED",
                    text::one_line(state)
                );
                if let Some(reason) = reason {
                    detail.push_str(" (");
                    detail.push_str(&text::one_line(reason));
                    detail.push(')');
                }
                detail
            }
            Self::Contradictory => {
                "the CHECKED entry also records evidence that it was not checked".to_owned()
            }
        };
        format!(
            "Required environment `{}` was not established: {why}.",
            text::one_line(key)
        )
        // Actions' legacy command parser also searches within a line.
        .replace("##[", "##\\[")
    }
}

/// Require one exact key in the final response, independently of display names.
/// The caller must first check the review's identity and completeness; CHECKED
/// alone neither completes the review nor establishes a safe deployment.
pub(crate) fn check(review: &Value, key: &str) -> Result<(), Gap> {
    let evidence = review
        .get("environments")
        .filter(|value| !value.is_null())
        .ok_or(Gap::Unavailable)?;
    let entries = evidence.as_array().ok_or(Gap::Malformed)?;
    // Serde also accepts positional arrays for derived structs. The API
    // requires objects with named evidence fields, including unrelated entries.
    if entries.iter().any(|entry| !entry.is_object()) {
        return Err(Gap::Malformed);
    }
    let environments = Vec::<Environment>::deserialize(evidence).map_err(|_| Gap::Malformed)?;
    let mut matching = environments
        .into_iter()
        .filter(|environment| environment.environment_external_key == key);
    let environment = matching.next().ok_or(Gap::Missing)?;
    // Never choose a favorable entry from conflicting duplicates.
    if matching.next().is_some() {
        return Err(Gap::Ambiguous);
    }
    if environment.state != "CHECKED" {
        return Err(Gap::Unchecked {
            state: environment.state,
            reason: environment.reason,
        });
    }
    // These fields describe why an environment was not checked. A conflicting
    // CHECKED value must not turn them into evidence for the requirement.
    if environment.reason.is_some()
        || environment.reason_unrecorded
        || environment.unfinished_inventory_incomplete
    {
        return Err(Gap::Contradictory);
    }
    Ok(())
}

/// A key is an exact identifier. Reject an empty argument without normalising
/// one that is supplied: display names, case folding and trimming can select
/// another environment.
pub(crate) fn key(value: &str) -> Result<String, String> {
    if value.trim().is_empty() {
        Err("name a non-empty environment external key".to_owned())
    } else {
        Ok(value.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn checked(key: &str) -> Value {
        json!({"environment_external_key": key, "environment_display_name": "production", "state": "CHECKED"})
    }

    #[test]
    fn only_one_exact_key_satisfies_the_requirement() {
        let document = json!({"environments": [checked("staging"), checked("production")]});
        assert_eq!(check(&document, "production"), Ok(()));
        for key in ["Production", " production", "production "] {
            assert_eq!(check(&document, key), Err(Gap::Missing));
        }
        assert_eq!(
            check(&json!({"environments": [checked("staging")]}), "production"),
            Err(Gap::Missing)
        );
        for state in ["CHECKED", "NOT_CHECKED"] {
            let mut duplicate = checked("production");
            duplicate["state"] = json!(state);
            assert_eq!(
                check(
                    &json!({"environments": [checked("production"), duplicate]}),
                    "production"
                ),
                Err(Gap::Ambiguous)
            );
        }
    }

    #[test]
    fn unavailable_or_unreadable_metadata_never_passes() {
        assert_eq!(check(&json!({}), "production"), Err(Gap::Unavailable));
        assert_eq!(
            check(&json!({"environments": null}), "production"),
            Err(Gap::Unavailable)
        );
        assert_eq!(
            check(&json!({"environments": []}), "production"),
            Err(Gap::Missing)
        );
        for evidence in [
            json!({}),
            json!(false),
            json!([null]),
            json!([{"state": "CHECKED"}]),
            json!([{"environment_external_key": 42, "state": "CHECKED"}]),
            json!([{"environment_external_key": "production"}]),
            json!([{"environment_external_key": "production", "state": null}]),
            json!([checked("production"), {"state": "CHECKED"}]),
        ] {
            assert_eq!(
                check(&json!({"environments": evidence}), "production"),
                Err(Gap::Malformed)
            );
        }
        for (field, value) in [
            ("reason", json!(3)),
            ("reason_unrecorded", Value::Null),
            ("unfinished_inventory_incomplete", json!("false")),
        ] {
            let mut environment = checked("production");
            environment[field] = value;
            assert_eq!(
                check(&json!({"environments": [environment]}), "production"),
                Err(Gap::Malformed)
            );
        }
    }

    #[test]
    fn positional_environment_arrays_are_malformed() {
        for evidence in [
            json!([["production", "CHECKED", null, false, false]]),
            json!([
                checked("production"),
                ["staging", "CHECKED", null, false, false]
            ]),
        ] {
            assert_eq!(
                check(&json!({"environments": evidence}), "production"),
                Err(Gap::Malformed)
            );
        }
    }

    #[test]
    fn only_checked_passes_including_future_states() {
        for state in [
            "CHECKING",
            "NOT_CHECKED",
            "NOT_APPLICABLE",
            "FUTURE_STATE",
            "checked",
            "",
        ] {
            let mut environment = checked("production");
            environment["state"] = json!(state);
            environment["reason"] = json!("FUTURE_REASON");
            assert_eq!(
                check(&json!({"environments": [environment]}), "production"),
                Err(Gap::Unchecked {
                    state: state.to_owned(),
                    reason: Some("FUTURE_REASON".to_owned())
                })
            );
        }
    }

    #[test]
    fn checked_must_not_contradict_its_recorded_evidence() {
        for (field, value) in [
            ("reason", json!("UNFINISHED")),
            ("reason_unrecorded", json!(true)),
            ("unfinished_inventory_incomplete", json!(true)),
        ] {
            let mut environment = checked("production");
            environment[field] = value;
            assert_eq!(
                check(&json!({"environments": [environment]}), "production"),
                Err(Gap::Contradictory)
            );
        }
        let mut environment = checked("production");
        environment["reason"] = Value::Null;
        environment["reason_unrecorded"] = json!(false);
        environment["unfinished_inventory_incomplete"] = json!(false);
        environment["future_metadata"] = json!({"retained": true});
        assert_eq!(
            check(&json!({"environments": [environment]}), "production"),
            Ok(())
        );
    }

    #[test]
    fn diagnostics_cannot_inject_terminal_or_workflow_commands() {
        let hostile = "production\n::error::injected\u{1b}[2J\u{202e}\t";
        let message = Gap::Unchecked {
            state: hostile.to_owned(),
            reason: Some(hostile.to_owned()),
        }
        .message(hostile);
        assert_eq!(message.lines().count(), 1);
        assert!(!message.chars().any(|c| c.is_control() || c == '\u{202e}'));
        assert!(message.starts_with("Required environment `"));
    }

    #[test]
    fn diagnostics_do_not_form_legacy_workflow_commands() {
        // Actions' legacy parser finds ##[ anywhere, then reads a command
        // name through the next space or ]. A fixed line prefix is not enough.
        // https://github.com/actions/runner/blob/main/src/Runner.Common/ActionCommand.cs
        fn legacy_command(message: &str) -> Option<&str> {
            let (_, rest) = message.split_once("##[")?;
            let (info, _) = rest.split_once(']')?;
            let command = info.split(' ').next()?;
            ["warning", "error", "notice"]
                .contains(&command)
                .then_some(command)
        }

        let hostile = "production##[warning]forged";
        // Confirm this consumer-rule check catches an embedded command.
        assert_eq!(
            legacy_command(&format!("prefix {hostile}")),
            Some("warning")
        );
        for (key, state, reason) in [
            (hostile, "NOT_CHECKED", None),
            ("production", hostile, None),
            ("production", "NOT_CHECKED", Some(hostile)),
        ] {
            let message = Gap::Unchecked {
                state: state.to_owned(),
                reason: reason.map(str::to_owned),
            }
            .message(key);
            assert_eq!(legacy_command(&message), None, "{message}");
        }
    }

    #[test]
    fn keys_are_validated_without_rewriting_them() {
        for empty in ["", " ", "\t\n", "\u{a0}"] {
            assert!(key(empty).is_err());
        }
        for literal in ["production", "Production", " production "] {
            assert_eq!(key(literal), Ok(literal.to_owned()));
        }
    }

    #[test]
    fn requirement_uses_fields_in_the_bundled_contract() {
        let contract: Value = serde_json::from_str(include_str!(concat!(
            env!("OUT_DIR"),
            "/openapi.public.json"
        )))
        .unwrap();
        let schemas = &contract["components"]["schemas"];
        assert_eq!(
            schemas["CustomerReviewDetail"]["properties"]["environments"]["items"]["$ref"],
            "#/components/schemas/EnvironmentCheck"
        );
        let fields = schemas["EnvironmentCheck"]["properties"]
            .as_object()
            .unwrap();
        for field in [
            "environment_external_key",
            "state",
            "reason",
            "reason_unrecorded",
            "unfinished_inventory_incomplete",
        ] {
            assert!(fields.contains_key(field), "{field}");
        }
        assert!(
            schemas["EnvironmentCheckState"]["oneOf"]
                .as_array()
                .unwrap()
                .iter()
                .any(|state| state["const"] == "CHECKED")
        );
    }
}
