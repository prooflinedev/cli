//! Codex CLI's `Stop` hook. Its input (`cwd`, `stop_hook_active`) and reply
//! (`decision: "block"`, `reason`, `systemMessage`) match Claude Code's, so
//! it reuses that translation.

pub(super) use super::claude::{decode, encode};
