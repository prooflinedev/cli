//! Gemini CLI's `AfterAgent` hook. Its input matches Claude Code's; its
//! reply spells "keep working" `decision: "deny"`, which rejects the
//! response and retries the turn with `reason` as the prompt.

use serde_json::Value;

use super::agents::StopReply;
use super::claude;

pub(super) use super::claude::decode;

pub(super) fn encode(reply: &StopReply) -> Value {
    claude::reply_with(reply, "deny")
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn a_block_is_a_deny_and_a_note_a_system_message() {
        assert_eq!(
            encode(&StopReply::block("why".to_owned(), "note")),
            json!({ "decision": "deny", "reason": "why", "systemMessage": "note" })
        );
        assert_eq!(
            encode(&StopReply::note("n")),
            json!({ "systemMessage": "n" })
        );
    }
}
