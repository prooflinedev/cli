//! The coding agents the stop hook serves. Each agent module translates its
//! own stop input and reply; the hook decides in the agent-neutral
//! `StopInput` and `StopReply` below.

use std::io::Write as _;
use std::path::PathBuf;

use anyhow::Context as _;
use clap::ValueEnum;
use serde_json::Value;
use tokio::io::AsyncReadExt as _;

use super::{claude, codex, cursor, gemini};

/// The most hook input this reads; every agent's stop input is far smaller.
const MAX_INPUT_BYTES: u64 = 1024 * 1024;

/// The agent running the hook, which fixes the input and reply formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(super) enum Agent {
    ClaudeCode,
    Codex,
    Gemini,
    Cursor,
}

/// What the hook needs from any agent's stop input.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct StopInput {
    /// The checkout the agent works in.
    pub(super) cwd: Option<PathBuf>,
    /// The agent is already continuing because a stop hook held its turn:
    /// this hook then never holds it again.
    pub(super) active: bool,
}

/// What the hook decided, before an agent's reply format.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum StopReply {
    Silent,
    /// A note for the developer; the turn ends.
    Note(String),
    /// Text for the agent, which keeps working, and a note for the developer.
    Block {
        reason: String,
        message: String,
    },
}

impl StopReply {
    pub(super) const fn silent() -> Self {
        Self::Silent
    }

    pub(super) fn note(message: impl Into<String>) -> Self {
        Self::Note(message.into())
    }

    pub(super) fn block(reason: String, message: impl Into<String>) -> Self {
        Self::Block {
            reason,
            message: message.into(),
        }
    }
}

impl Agent {
    fn decode(self, raw: &[u8]) -> Option<StopInput> {
        match self {
            Self::ClaudeCode => claude::decode(raw),
            Self::Codex => codex::decode(raw),
            Self::Gemini => gemini::decode(raw),
            Self::Cursor => cursor::decode(raw),
        }
    }

    fn encode(self, reply: &StopReply) -> Value {
        match self {
            Self::ClaudeCode => claude::encode(reply),
            Self::Codex => codex::encode(reply),
            Self::Gemini => gemini::encode(reply),
            Self::Cursor => cursor::encode(reply),
        }
    }

    /// The agent's stop input from standard input, or `None` when it is
    /// unreadable.
    pub(super) async fn read_input(self) -> Option<StopInput> {
        let mut raw = Vec::new();
        tokio::io::stdin()
            .take(MAX_INPUT_BYTES)
            .read_to_end(&mut raw)
            .await
            .ok()?;
        self.decode(&raw)
    }

    /// Prints `reply` as the one JSON line the agent reads.
    pub(super) fn print(self, reply: &StopReply) -> anyhow::Result<()> {
        let mut line = serde_json::to_string(&self.encode(reply))
            .context("could not encode the hook reply")?;
        line.push('\n');
        let mut stdout = std::io::stdout().lock();
        stdout
            .write_all(line.as_bytes())
            .and_then(|()| stdout.flush())
            .context("could not write the hook reply")?;
        Ok(())
    }
}
