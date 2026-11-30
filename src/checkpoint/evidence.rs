use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::evaluate::{AcceptanceStatus, Evaluation, PolicyStatus};

pub(super) const FORMAT: &str = "proofline.checkpoint-evidence.v1";
const MAX_EVIDENCE_BYTES: u64 = 2 << 20;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Evidence {
    pub(super) schema: String,
    pub(super) cli_version: String,
    pub(super) source_class: String,
    pub(super) task: String,
    pub(super) milestone: String,
    pub(super) purpose: String,
    pub(super) repository: RepositoryEvidence,
    pub(super) revision: RevisionEvidence,
    pub(super) manifest: SourceEvidence,
    pub(super) workflow: Option<WorkflowEvidence>,
    pub(super) run: Option<RunEvidence>,
    pub(super) dependencies: Vec<DependencyEvidence>,
    pub(super) evaluation: Evaluation,
    pub(super) verification_scope: String,
    pub(super) limitations: Vec<String>,
    pub(super) observed_at_unix: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RepositoryEvidence {
    pub(super) host: String,
    pub(super) requested_full_name: String,
    pub(super) canonical_full_name: Option<String>,
    pub(super) github_id: Option<u64>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RevisionEvidence {
    pub(super) head: String,
    pub(super) base: String,
    pub(super) kind: String,
    pub(super) convention: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SourceEvidence {
    pub(super) commit: String,
    pub(super) path: String,
    pub(super) git_object: String,
    pub(super) sha256: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WorkflowEvidence {
    pub(super) id: u64,
    pub(super) path: String,
    pub(super) state: String,
    pub(super) html_url: Option<String>,
    pub(super) source: SourceEvidence,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RunEvidence {
    pub(super) id: u64,
    pub(super) attempt: u64,
    pub(super) event: String,
    pub(super) head_sha: String,
    pub(super) status: String,
    pub(super) conclusion: Option<String>,
    pub(super) html_url: Option<String>,
    pub(super) created_at: Option<String>,
    pub(super) updated_at: Option<String>,
    pub(super) run_started_at: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DependencyEvidence {
    pub(super) milestone: String,
    pub(super) sha256: String,
    pub(super) head: String,
    pub(super) policy: PolicyStatus,
    pub(super) source_class: String,
    pub(super) github_repository_id: u64,
}

impl Evidence {
    pub(super) fn now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    pub(super) fn read(path: &Path) -> anyhow::Result<(Self, Vec<u8>)> {
        let metadata = std::fs::metadata(path)
            .with_context(|| format!("could not read checkpoint evidence {}", path.display()))?;
        if !metadata.is_file() || metadata.len() > MAX_EVIDENCE_BYTES {
            bail!(
                "checkpoint evidence {} is not an ordinary file of at most {MAX_EVIDENCE_BYTES} bytes",
                path.display()
            );
        }
        let bytes = std::fs::read(path)
            .with_context(|| format!("could not read checkpoint evidence {}", path.display()))?;
        let evidence: Self =
            serde_json::from_slice(&bytes).context("invalid checkpoint evidence")?;
        if evidence.schema != FORMAT {
            bail!(
                "unsupported checkpoint evidence schema {:?}",
                evidence.schema
            );
        }
        Ok((evidence, bytes))
    }

    pub(super) fn json(&self) -> anyhow::Result<Vec<u8>> {
        let mut bytes = serde_json::to_vec_pretty(self)?;
        bytes.push(b'\n');
        Ok(bytes)
    }

    pub(super) fn summary(&self) -> String {
        let mut output = String::new();
        output.push_str("# Proofline checkpoint\n\n");
        field(&mut output, "Task", &self.task);
        field(&mut output, "Milestone", &self.milestone);
        field(
            &mut output,
            "Repository",
            self.repository
                .canonical_full_name
                .as_deref()
                .unwrap_or(&self.repository.requested_full_name),
        );
        field(&mut output, "Head", &self.revision.head);
        field(&mut output, "Policy", policy(self.evaluation.policy));
        field(
            &mut output,
            "Acceptance",
            acceptance(self.evaluation.acceptance.status),
        );
        field(&mut output, "Observed", &self.observed_at_unix.to_string());
        output.push_str("\n## Acceptance criteria\n\n");
        output.push_str("| Criterion | Required | Result | GitHub job |\n");
        output.push_str("|---|---:|---|---|\n");
        for criterion in &self.evaluation.acceptance.criteria {
            writeln!(
                output,
                "| {} | {} | {:?} | {} |",
                markdown(&criterion.id),
                if criterion.required { "yes" } else { "no" },
                criterion.status,
                markdown(&criterion.job_name)
            )
            .expect("writing to a String cannot fail");
        }
        if !self.evaluation.reasons.is_empty() {
            output.push_str("\n## Result details\n\n");
            for reason in &self.evaluation.reasons {
                output.push_str("- ");
                output.push_str(&markdown(reason));
                output.push('\n');
            }
        }
        output.push_str("\n## Trust scope and limitations\n\n");
        output.push_str("Verification scope: `acceptance_checks_only`.\n\n");
        for limitation in &self.limitations {
            output.push_str("- ");
            output.push_str(&markdown(limitation));
            output.push('\n');
        }
        output
    }

    pub(super) fn write_stdout(&self) -> anyhow::Result<()> {
        std::io::stdout().lock().write_all(&self.json()?)?;
        Ok(())
    }
}

pub(super) fn persist(out: &Path, evidence: &Evidence) -> anyhow::Result<PathBuf> {
    let out = if out.is_absolute() {
        out.to_owned()
    } else {
        std::env::current_dir()?.join(out)
    };
    if out.exists() {
        bail!(
            "checkpoint output directory already exists: {}",
            out.display()
        );
    }
    let parent = out
        .parent()
        .context("checkpoint output directory has no parent")?;
    if !parent.is_dir() {
        bail!(
            "checkpoint output parent does not exist: {}",
            parent.display()
        );
    }
    let stage = tempfile::Builder::new()
        .prefix(".proofline-checkpoint-")
        .tempdir_in(parent)?;
    let checkpoint = evidence.json()?;
    let summary = evidence.summary().into_bytes();
    std::fs::write(stage.path().join("checkpoint.json"), &checkpoint)?;
    std::fs::write(stage.path().join("summary.md"), &summary)?;
    let checksums = format!(
        "{}  checkpoint.json\n{}  summary.md\n",
        sha256(&checkpoint),
        sha256(&summary)
    );
    std::fs::write(stage.path().join("SHA256SUMS"), checksums)?;
    std::fs::rename(stage.path(), &out).with_context(|| {
        format!(
            "could not atomically publish checkpoint output {}",
            out.display()
        )
    })?;
    Ok(out)
}

pub(super) fn sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn field(output: &mut String, name: &str, value: &str) {
    output.push_str("**");
    output.push_str(name);
    output.push_str(":** `");
    output.push_str(&markdown(value));
    output.push_str("`  \n");
}

fn markdown(value: &str) -> String {
    crate::text::one_line(value)
        .replace('\\', "\\\\")
        .replace('`', "\\`")
        .replace('|', "\\|")
}

const fn policy(status: PolicyStatus) -> &'static str {
    match status {
        PolicyStatus::Satisfied => "SATISFIED",
        PolicyStatus::Unsatisfied => "UNSATISFIED",
        PolicyStatus::Incomplete => "INCOMPLETE",
        PolicyStatus::Rejected => "REJECTED",
        PolicyStatus::Unavailable => "UNAVAILABLE",
    }
}

const fn acceptance(status: AcceptanceStatus) -> &'static str {
    match status {
        AcceptanceStatus::Passed => "PASSED",
        AcceptanceStatus::Failed => "FAILED",
        AcceptanceStatus::Incomplete => "INCOMPLETE",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checkpoint::evaluate::{
        AcceptanceEvaluation, CheckStatus, CriterionObservation, DependencyStatus, ReviewEvaluation,
    };

    fn sample() -> Evidence {
        Evidence {
            schema: FORMAT.to_owned(),
            cli_version: "test".to_owned(),
            source_class: "github_api".to_owned(),
            task: "task".to_owned(),
            milestone: "expand".to_owned(),
            purpose: "purpose".to_owned(),
            repository: RepositoryEvidence {
                host: "github.com".to_owned(),
                requested_full_name: "acme/demo".to_owned(),
                canonical_full_name: Some("acme/demo".to_owned()),
                github_id: Some(1),
            },
            revision: RevisionEvidence {
                head: "a".repeat(40),
                base: "b".repeat(40),
                kind: "commit".to_owned(),
                convention: "first_parent".to_owned(),
            },
            manifest: SourceEvidence {
                commit: "a".repeat(40),
                path: ".proofline/checkpoints.json".to_owned(),
                git_object: "c".repeat(40),
                sha256: "d".repeat(64),
            },
            workflow: None,
            run: None,
            dependencies: Vec::new(),
            evaluation: Evaluation {
                acceptance: AcceptanceEvaluation {
                    status: AcceptanceStatus::Incomplete,
                    criteria: vec![CriterionObservation {
                        id: "unsafe|id".to_owned(),
                        description: "description".to_owned(),
                        required: true,
                        job_name: "job\u{1b}[2J".to_owned(),
                        status: CheckStatus::Incomplete,
                        reason: "missing".to_owned(),
                        job_id: None,
                        github_status: None,
                        github_conclusion: None,
                        job_url: None,
                        started_at: None,
                        completed_at: None,
                    }],
                },
                review: ReviewEvaluation {
                    required: false,
                    status: "ABSENT".to_owned(),
                    source: "none".to_owned(),
                    reason: "optional".to_owned(),
                },
                dependency_status: DependencyStatus::Satisfied,
                policy: PolicyStatus::Incomplete,
                reasons: vec!["missing".to_owned()],
            },
            verification_scope: "acceptance_checks_only".to_owned(),
            limitations: vec!["limited".to_owned()],
            observed_at_unix: 1,
        }
    }

    #[test]
    fn summary_escapes_markdown_and_terminal_controls() {
        let summary = sample().summary();
        assert!(summary.contains("unsafe\\|id"), "{summary}");
        assert!(!summary.contains('\u{1b}'), "{summary:?}");
    }

    #[test]
    fn persistence_refuses_overwrite_and_checks_generated_files() {
        let directory = tempfile::tempdir().unwrap();
        let out = directory.path().join("checkpoint");
        persist(&out, &sample()).unwrap();
        assert!(out.join("checkpoint.json").is_file());
        let sums = std::fs::read_to_string(out.join("SHA256SUMS")).unwrap();
        assert!(sums.contains("checkpoint.json"));
        assert!(!sums.contains("SHA256SUMS  SHA256SUMS"));
        assert!(persist(&out, &sample()).is_err());
    }
}
