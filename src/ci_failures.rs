//! Failed CI jobs as recorded in a pull request's dated observation.

use std::io::{self, Write};

use anyhow::{Context as _, bail};
use serde::Deserialize;
use uuid::Uuid;

use crate::api::Api;
use crate::text::one_line;
use crate::{Verdict, read_review_once};

/// The pull request review's dated account of its failed CI jobs. The fields
/// that may be absent are optional so an older observation still reads.
#[derive(Deserialize)]
struct Observation {
    observed_at: String,
    head_state: String,
    #[serde(default)]
    reviewed_head_sha: Option<String>,
    #[serde(default)]
    current_head_sha: Option<String>,
    #[serde(default)]
    ci_failures: Vec<FailedJob>,
    #[serde(default)]
    ci_failures_omitted: u64,
    #[serde(default)]
    ci_runs_pending: u64,
    #[serde(default)]
    ci_runs_unfinished: u64,
}

#[derive(Deserialize)]
struct FailedJob {
    job_name: String,
    run_attempt: u64,
    #[serde(default)]
    timed_out: bool,
    #[serde(default)]
    failed_step: Option<String>,
    attribution: String,
    #[serde(default)]
    undiagnosed: Option<String>,
}

pub(super) async fn show(api: &Api, review: Uuid) -> anyhow::Result<Verdict> {
    let (raw, detail, _) = read_review_once(api, review, false).await?;
    if detail.kind != "PULL_REQUEST" {
        bail!(
            "review {review} has kind {}; CI failure inspection requires a retained pull request review",
            one_line(&detail.kind)
        );
    }
    let mut out = io::stdout().lock();
    let Some(observation) = read_observation(&raw, &mut out)? else {
        return Ok(Verdict::Done);
    };

    match observation.head_state.as_str() {
        "CURRENT" => writeln!(
            out,
            "Reviewed head: {}",
            head(observation.reviewed_head_sha.as_deref())
        )?,
        "OUTDATED" => {
            writeln!(
                out,
                "Reviewed head: {} (PR head has moved; observation is stale)",
                head(observation.reviewed_head_sha.as_deref())
            )?;
            writeln!(
                out,
                "Current head: {}",
                head(observation.current_head_sha.as_deref())
            )?;
        }
        "UNKNOWN" => writeln!(
            out,
            "Reviewed head: {} (PR head could not be confirmed)",
            head(observation.reviewed_head_sha.as_deref())
        )?,
        state => writeln!(
            out,
            "Reviewed head: {} (PR head could not be confirmed; head state {})",
            head(observation.reviewed_head_sha.as_deref()),
            one_line(state)
        )?,
    }
    writeln!(out, "Observed at: {}", one_line(&observation.observed_at))?;

    if observation.ci_failures.is_empty() {
        writeln!(out, "No CI job diagnoses are listed.")?;
    }
    for job in &observation.ci_failures {
        let timed_out = if job.timed_out { ", timed out" } else { "" };
        writeln!(
            out,
            "Job {} (attempt {}{}): {}",
            one_line(&job.job_name),
            job.run_attempt,
            timed_out,
            cause(&job.attribution, job.undiagnosed.as_deref())
        )?;
        if let Some(step) = &job.failed_step {
            writeln!(out, "  Failed step: {}", one_line(step))?;
        }
    }
    if observation.ci_failures_omitted > 0 {
        writeln!(
            out,
            "Additional diagnosed jobs omitted: {}",
            observation.ci_failures_omitted
        )?;
    }
    if observation.ci_runs_pending > 0 {
        writeln!(
            out,
            "Failed run attempts awaiting diagnosis: {}",
            observation.ci_runs_pending
        )?;
    }
    if observation.ci_runs_unfinished > 0 {
        writeln!(
            out,
            "Failed run attempts with unfinished diagnoses: {}",
            observation.ci_runs_unfinished
        )?;
    }
    Ok(Verdict::Done)
}

/// A missing or null observation is a valid answer from the review. A
/// malformed observation is an error and must not be reported as empty.
fn read_observation<W: Write>(
    raw: &serde_json::Value,
    out: &mut W,
) -> anyhow::Result<Option<Observation>> {
    match raw.get("open_items_observation") {
        None | Some(serde_json::Value::Null) => {
            writeln!(
                out,
                "No CI failure observation is recorded; CI status cannot be established from this review."
            )?;
            Ok(None)
        }
        Some(value) => Observation::deserialize(value)
            .context("reading the review’s CI failure observation")
            .map(Some),
    }
}

fn head(sha: Option<&str>) -> String {
    sha.map_or_else(|| "unknown".to_owned(), one_line)
}

fn cause(attribution: &str, undiagnosed: Option<&str>) -> String {
    match attribution {
        "CAUSED_BY_CHANGE" => "caused by the change".to_owned(),
        "PRE_EXISTING_ON_BASE" => "already failing on the merge base".to_owned(),
        "FLAKY_OR_INFRASTRUCTURE" => "flaky or infrastructure".to_owned(),
        "ENVIRONMENT_STATE" => "environment state".to_owned(),
        "UNKNOWN" => undiagnosed.map_or_else(
            || "not diagnosed; no reason recorded".to_owned(),
            |reason| format!("not diagnosed: {}", undiagnosed_reason(reason)),
        ),
        other => one_line(other),
    }
}

fn undiagnosed_reason(reason: &str) -> String {
    let readable = match reason {
        "LOG_UNAVAILABLE" => "GitHub returned no log for the job",
        "LOG_TOO_LARGE" => "the complete log exceeds the read bound",
        "LOG_NOT_ADMITTED" => {
            "the log could not cross the credential mask or protected-value admission"
        }
        "DECISION_UNAVAILABLE" => {
            "the attribution decision fell back: the decision service was unavailable or refused"
        }
        "SHADOW" => "the attribution decision runs in shadow mode, so its answer is not applied",
        "UNDETERMINED" => "the decision applied no cause",
        other => return one_line(other),
    };
    format!("{readable} ({reason})")
}
