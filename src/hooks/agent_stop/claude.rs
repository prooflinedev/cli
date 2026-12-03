//! Claude Code's stop hook contract: `cwd` and `stop_hook_active` in, one
//! JSON object out, with `decision: "block"` and `reason` to keep the agent
//! working and `systemMessage` for the developer.

use std::path::PathBuf;

use serde::Deserialize;
use serde_json::{Map, Value};

use super::agents::{StopInput, StopReply};

/// The part of the stop input this hook uses.
#[derive(Debug, Deserialize)]
struct Input {
    cwd: Option<PathBuf>,
    #[serde(default)]
    stop_hook_active: bool,
}

pub(super) fn decode(raw: &[u8]) -> Option<StopInput> {
    let input: Input = serde_json::from_slice(raw).ok()?;
    Some(StopInput {
        cwd: input.cwd,
        active: input.stop_hook_active,
    })
}

pub(super) fn encode(reply: &StopReply) -> Value {
    reply_with(reply, "block")
}

/// The reply in Claude Code's shape, with `decision` as the agent that
/// shares it spells "keep working".
pub(super) fn reply_with(reply: &StopReply, decision: &str) -> Value {
    let mut object = Map::new();
    match reply {
        StopReply::Silent => {}
        StopReply::Note(message) => {
            object.insert("systemMessage".to_owned(), message.clone().into());
        }
        StopReply::Block { reason, message } => {
            object.insert("decision".to_owned(), decision.into());
            object.insert("reason".to_owned(), reason.clone().into());
            object.insert("systemMessage".to_owned(), message.clone().into());
        }
    }
    Value::Object(object)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn input_ignores_unknown_fields_and_defaults_the_continuation_flag() {
        let input = decode(br#"{ "cwd": "/repo", "session_id": "s", "extra": 1 }"#).unwrap();
        assert_eq!(input.cwd, Some(PathBuf::from("/repo")));
        assert!(!input.active);
        assert!(decode(b"not json").is_none());
    }

    #[test]
    fn replies_use_claude_codes_field_names() {
        assert_eq!(encode(&StopReply::silent()), json!({}));
        assert_eq!(
            encode(&StopReply::note("n")),
            json!({ "systemMessage": "n" })
        );
        assert_eq!(
            encode(&StopReply::block("why".to_owned(), "note")),
            json!({ "decision": "block", "reason": "why", "systemMessage": "note" })
        );
    }
}
