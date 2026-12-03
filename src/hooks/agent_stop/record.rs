//! What a checkout last reviewed, kept in its Git directory, so the same
//! changes are never reviewed or handed back twice.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

use crate::git::LocalChanges;

/// What this checkout last reviewed, kept in its Git directory. It holds a
/// hash, an ID and times, never source text.
#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub(super) struct Record {
    pub(super) fingerprint: Option<String>,
    pub(super) review_id: Option<Uuid>,
    /// Whether the review was complete when last read, or the changes were
    /// refused before any review.
    pub(super) complete: bool,
    pub(super) requested_at: Option<u64>,
    /// Whether these changes' findings or refusal went to the agent.
    pub(super) handed: Handed,
    pub(super) sign_in_noted: bool,
}

/// What became of the findings or refusal for the recorded changes.
#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum Handed {
    /// Not handed to the agent.
    #[default]
    No,
    /// They would have held the agent, but it was already continuing, so
    /// they were only reported; the next stop that may hold it hands them
    /// back from the same review.
    Withheld,
    /// Handed to the agent.
    Given,
}

impl Record {
    fn path(git_dir: &Path) -> PathBuf {
        git_dir.join("proofline").join("agent-stop.json")
    }

    /// The record, or an empty one when it is missing or unreadable.
    pub(super) async fn load(git_dir: &Path) -> Self {
        tokio::fs::read(Self::path(git_dir)).await.map_or_else(
            |_| Self::default(),
            |bytes| serde_json::from_slice(&bytes).unwrap_or_default(),
        )
    }

    /// Replaces the record through a rename, so a concurrent session reads
    /// either the old record or this one. A record that cannot be written
    /// costs at most one repeated review, so failure is not an error.
    pub(super) async fn save(&self, git_dir: &Path) {
        let path = Self::path(git_dir);
        let Some(parent) = path.parent() else {
            return;
        };
        let Ok(bytes) = serde_json::to_vec(self) else {
            return;
        };
        let temporary = parent.join(format!("agent-stop.{}.tmp", Uuid::now_v7()));
        let written = async {
            tokio::fs::create_dir_all(parent).await?;
            tokio::fs::write(&temporary, &bytes).await?;
            tokio::fs::rename(&temporary, &path).await
        };
        if written.await.is_err() {
            let _ = tokio::fs::remove_file(&temporary).await;
        }
    }
}

/// The hash that identifies one set of changes against one base.
pub(super) fn fingerprint(changes: &LocalChanges) -> String {
    let mut hash = Sha256::new();
    hash.update(changes.base_commit_sha.as_bytes());
    hash.update([0]);
    hash.update(changes.patch.as_bytes());
    format!("{:x}", hash.finalize())
}

pub(super) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn the_fingerprint_names_the_base_and_the_patch() {
        let changes = |base: &str, patch: &str| LocalChanges {
            base_commit_sha: base.to_owned(),
            patch: patch.to_owned(),
            paths: Vec::new(),
        };
        let one = fingerprint(&changes("a", "diff"));
        assert_eq!(one, fingerprint(&changes("a", "diff")));
        assert_ne!(one, fingerprint(&changes("b", "diff")));
        assert_ne!(
            fingerprint(&changes("ab", "c")),
            fingerprint(&changes("a", "bc"))
        );
    }

    #[tokio::test]
    async fn an_unreadable_record_reads_as_none_and_a_saved_one_reads_back() {
        let directory = tempfile::tempdir().unwrap();
        assert_eq!(Record::load(directory.path()).await, Record::default());
        tokio::fs::create_dir_all(directory.path().join("proofline"))
            .await
            .unwrap();
        tokio::fs::write(Record::path(directory.path()), b"{\"fingerprint\":")
            .await
            .unwrap();
        assert_eq!(Record::load(directory.path()).await, Record::default());
        let record = Record {
            fingerprint: Some("f".to_owned()),
            review_id: Some(Uuid::nil()),
            complete: true,
            requested_at: Some(7),
            handed: Handed::Given,
            sign_in_noted: false,
        };
        record.save(directory.path()).await;
        assert_eq!(Record::load(directory.path()).await, record);
    }
}
