//! Cursor's `stop` hook. User hooks run from `~/.cursor`, so the checkout
//! comes from `workspace_roots` (or `CURSOR_PROJECT_DIR`), and `loop_count`
//! above 0 means a stop hook already continued the agent. The only reply is
//! `followup_message`, sent as the next user message; Cursor shows the
//! developer nothing from a stop hook, so a note becomes silence.

use std::path::PathBuf;

use serde::Deserialize;
use serde_json::{Value, json};

use super::agents::{StopInput, StopReply};

#[derive(Debug, Deserialize)]
struct Input {
    #[serde(default)]
    workspace_roots: Vec<PathBuf>,
    #[serde(default)]
    loop_count: u64,
}

pub(super) fn decode(raw: &[u8]) -> Option<StopInput> {
    let input: Input = serde_json::from_slice(raw).ok()?;
    let cwd = input
        .workspace_roots
        .into_iter()
        .next()
        .or_else(|| std::env::var_os("CURSOR_PROJECT_DIR").map(PathBuf::from));
    Some(StopInput {
        cwd,
        active: input.loop_count > 0,
    })
}

pub(super) fn encode(reply: &StopReply) -> Value {
    match reply {
        StopReply::Block { reason, .. } => json!({ "followup_message": reason }),
        StopReply::Silent | StopReply::Note(_) => json!({}),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_workspace_root_is_the_checkout_and_a_follow_up_counts_as_continuing() {
        let input = decode(
            br#"{ "workspace_roots": ["/a", "/b"], "loop_count": 1, "status": "completed" }"#,
        )
        .unwrap();
        assert_eq!(input.cwd, Some(PathBuf::from("/a")));
        assert!(input.active);
        assert!(!decode(br#"{ "workspace_roots": ["/a"] }"#).unwrap().active);
    }

    #[test]
    fn only_a_block_is_answered() {
        assert_eq!(
            encode(&StopReply::block("why".to_owned(), "note")),
            json!({ "followup_message": "why" })
        );
        assert_eq!(encode(&StopReply::note("n")), json!({}));
        assert_eq!(encode(&StopReply::silent()), json!({}));
    }
}
