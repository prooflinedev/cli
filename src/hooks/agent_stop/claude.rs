//! Claude Code's side of the stop hook: the Stop input it sends and the
//! one JSON reply it reads. Supporting another agent means another module
//! like this one; the review decisions stay in the parent.

use std::io::Write as _;
use std::path::PathBuf;

use anyhow::Context as _;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt as _;

/// The most hook input this reads; Claude Code's Stop input is far smaller.
const MAX_INPUT_BYTES: u64 = 1024 * 1024;

/// The part of Claude Code's Stop input this hook uses.
#[derive(Debug, Deserialize)]
pub(super) struct StopInput {
    pub(super) cwd: Option<PathBuf>,
    /// True when the agent is already continuing because a stop hook held the
    /// turn open: this hook then never holds it open again.
    #[serde(default)]
    pub(super) stop_hook_active: bool,
}

/// The one JSON object the hook prints. Empty means "say nothing".
#[derive(Debug, Default, Serialize, PartialEq, Eq)]
pub(super) struct StopReply {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) decision: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) reason: Option<String>,
    #[serde(rename = "systemMessage", skip_serializing_if = "Option::is_none")]
    pub(super) system_message: Option<String>,
}

impl StopReply {
    pub(super) fn silent() -> Self {
        Self::default()
    }

    pub(super) fn note(message: impl Into<String>) -> Self {
        Self {
            system_message: Some(message.into()),
            ..Self::default()
        }
    }

    pub(super) fn block(reason: String, message: impl Into<String>) -> Self {
        Self {
            decision: Some("block"),
            reason: Some(reason),
            system_message: Some(message.into()),
        }
    }
}

pub(super) async fn read_input() -> Option<StopInput> {
    let mut raw = Vec::new();
    tokio::io::stdin()
        .take(MAX_INPUT_BYTES)
        .read_to_end(&mut raw)
        .await
        .ok()?;
    serde_json::from_slice(&raw).ok()
}

/// Prints `reply` as the one line Claude Code reads.
pub(super) fn print(reply: &StopReply) -> anyhow::Result<()> {
    let mut line = serde_json::to_string(reply).context("could not encode the hook reply")?;
    line.push('\n');
    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(line.as_bytes())
        .and_then(|()| stdout.flush())
        .context("could not write the hook reply")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn input_ignores_unknown_fields_and_defaults_the_continuation_flag() {
        let input: StopInput =
            serde_json::from_value(json!({ "cwd": "/repo", "session_id": "s", "extra": 1 }))
                .unwrap();
        assert_eq!(input.cwd, Some(PathBuf::from("/repo")));
        assert!(!input.stop_hook_active);
    }

    #[test]
    fn replies_serialise_to_claude_codes_field_names() {
        assert_eq!(
            serde_json::to_value(StopReply::silent()).unwrap(),
            json!({})
        );
        assert_eq!(
            serde_json::to_value(StopReply::block("why".to_owned(), "note")).unwrap(),
            json!({ "decision": "block", "reason": "why", "systemMessage": "note" })
        );
    }
}
