//! Read and explain the CI failure diagnosis retained with one review.

use std::io::{self, Write};

use anyhow::{Context as _, bail};
use clap::Args as ClapArgs;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{Verdict, api::Api, outcome, text};

#[derive(Debug, ClapArgs)]
pub(crate) struct Args {
    /// The retained review to inspect.
    #[arg(long, value_name = "ID")]
    review: Uuid,
    /// Print JSON instead of text.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Deserialize, Serialize)]
struct Observation {
    observed_at: String,
    #[serde(default)]
    reviewed_head_sha: Option<String>,
    #[serde(default)]
    current_head_sha: Option<String>,
    head_state: String,
    #[serde(default)]
    ci_failures: Vec<Failure>,
    #[serde(default)]
    ci_failures_omitted: u64,
    #[serde(default)]
    ci_runs_pending: u64,
    #[serde(default)]
    ci_runs_unfinished: u64,
}

#[derive(Debug, Deserialize, Serialize)]
struct Failure {
    job_name: String,
    timed_out: bool,
    run_attempt: u64,
    attribution: String,
    #[serde(default)]
    failed_step: Option<String>,
    #[serde(default)]
    undiagnosed: Option<String>,
}

#[derive(Serialize)]
struct Report {
    review_id: Uuid,
    review_url: String,
    ci_verdict: &'static str,
    observation_available: bool,
    observation: Option<Observation>,
}

impl Observation {
    fn validate_and_sanitize(&mut self) -> anyhow::Result<()> {
        self.observed_at = text::one_line(&self.observed_at);
        if self.observed_at.is_empty() {
            bail!("the CI failure observation has no observation time");
        }
        if let Some(value) = &mut self.reviewed_head_sha {
            *value = text::one_line(value);
        }
        if let Some(value) = &mut self.current_head_sha {
            *value = text::one_line(value);
        }
        self.head_state = text::one_line(&self.head_state);

        for failure in &mut self.ci_failures {
            if failure.run_attempt == 0 {
                bail!("a CI failure has an invalid run attempt");
            }
            let has_reason = failure.undiagnosed.is_some();
            if (failure.attribution == "UNKNOWN") != has_reason {
                bail!("a CI failure has inconsistent attribution details");
            }
            failure.job_name = text::one_line(&failure.job_name);
            failure.failed_step = failure
                .failed_step
                .take()
                .map(|value| text::one_line(&value));
            failure.undiagnosed = failure
                .undiagnosed
                .take()
                .map(|value| text::one_line(&value));
        }
        Ok(())
    }

    fn head_state_label(&self) -> &'static str {
        match self.head_state.as_str() {
            "CURRENT" => "CURRENT",
            "OUTDATED" => "OUTDATED",
            _ => "UNKNOWN",
        }
    }
}

/// Reads one retained review and reports only the CI diagnosis recorded with
/// that review. It does not request another review or fetch CI logs.
pub(crate) async fn run(api: &Api, args: Args) -> anyhow::Result<Verdict> {
    let (raw, detail) = api.review(args.review).await?;
    outcome::same_review(&detail, args.review)?;

    let mut observation = raw
        .get("open_items_observation")
        .filter(|value| !value.is_null())
        .map(|value| {
            serde_json::from_value::<Observation>(value.clone())
                .context("Proofline returned an invalid CI failure observation")
        })
        .transpose()?;
    if let Some(observation) = &mut observation {
        observation.validate_and_sanitize()?;
    }

    let report = Report {
        review_id: args.review,
        review_url: api.review_url(args.review).to_string(),
        ci_verdict: "NOT_EVALUATED",
        observation_available: observation.is_some(),
        observation,
    };
    let mut stdout = io::stdout().lock();
    if args.json {
        writeln!(stdout, "{}", serde_json::to_string_pretty(&report)?)?;
    } else {
        write_text(&mut stdout, &report)?;
    }
    Ok(Verdict::Done)
}

fn write_text(out: &mut impl Write, report: &Report) -> io::Result<()> {
    writeln!(out, "Review: {}", report.review_id)?;
    writeln!(out, "{}", report.review_url)?;
    writeln!(out, "CI verdict: not evaluated by this command")?;
    let Some(observation) = &report.observation else {
        writeln!(out, "CI failure observation: unavailable")?;
        writeln!(out, "This does not establish that CI passed.")?;
        return Ok(());
    };

    writeln!(out, "CI observation: {}", observation.observed_at)?;
    writeln!(
        out,
        "Reviewed head: {}",
        observation
            .reviewed_head_sha
            .as_deref()
            .unwrap_or("unknown")
    )?;
    writeln!(
        out,
        "Current pull-request head: {}",
        observation.current_head_sha.as_deref().unwrap_or("unknown")
    )?;
    writeln!(out, "Head state: {}", observation.head_state_label())?;
    writeln!(
        out,
        "Diagnosed failed jobs: {}",
        observation.ci_failures.len()
    )?;
    writeln!(
        out,
        "Omitted diagnosed jobs: {}",
        observation.ci_failures_omitted
    )?;
    writeln!(
        out,
        "Failed run attempts pending diagnosis: {}",
        observation.ci_runs_pending
    )?;
    writeln!(
        out,
        "Failed run attempts with unfinished diagnosis: {}",
        observation.ci_runs_unfinished
    )?;

    for (index, failure) in observation.ci_failures.iter().enumerate() {
        let outcome = if failure.timed_out {
            "timed out"
        } else {
            "failed"
        };
        writeln!(
            out,
            "\n{}. {} - attempt {} - {} - {}",
            index + 1,
            failure.job_name,
            failure.run_attempt,
            outcome,
            text::one_line(&failure.attribution)
        )?;
        if let Some(step) = &failure.failed_step {
            writeln!(out, "   First failed step: {step}")?;
        }
        if let Some(reason) = &failure.undiagnosed {
            writeln!(out, "   Diagnosis unavailable: {}", text::one_line(reason))?;
        }
    }

    if observation.ci_failures.is_empty() {
        writeln!(out, "No failed jobs were diagnosed in this observation.")?;
        writeln!(out, "This does not establish that CI passed.")?;
    }
    Ok(())
}
