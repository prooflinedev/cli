//! `proofline incident`: one commit's evidence as a dossier. It joins the
//! review of the commit, the findings and gaps it recorded, the frozen merge
//! gate decision and the deploy checks, so a postmortem starts from what
//! Proofline knew rather than from memory.

use std::fmt::Write as _;
use std::io::Write as _;

use anyhow::Context as _;
use clap::Args;
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::api::Api;
use crate::model::{Assessment, CommitDeploy, CommitDeployVerifications, Finding, ReviewDetail};
use crate::outcome::{self, Outcome};
use crate::severity::Severity;
use crate::text::{one_line, terminal_safe};
use crate::{RepositoryArgs, RepositoryRead, Verdict, git, resolve_repository};

/// The JSON document's schema name.
pub(crate) const FORMAT: &str = "proofline.incident.v1";

#[derive(Debug, Args)]
pub(crate) struct IncidentArgs {
    /// Full commit SHA whose review, gate and deploys make the dossier.
    #[arg(long, value_name = "SHA")]
    pub commit: String,
    #[command(flatten)]
    pub repository: RepositoryArgs,
    /// Print JSON instead of Markdown.
    #[arg(long)]
    pub json: bool,
}

/// The merge gate the review captured. Every field stays optional: an older
/// server omits the gate, and a decision can name only some of it.
#[derive(Debug, Default, Deserialize)]
struct MergeGate {
    status: Option<String>,
    decision: Option<String>,
    reason_code: Option<String>,
    blocking_severity: Option<String>,
    severity_applied: Option<String>,
    policy_version: Option<String>,
    decided_at: Option<String>,
    finding_count: Option<i64>,
    assessment_count: Option<i64>,
    bypassed_at: Option<String>,
    merged_pull_request_number: Option<i64>,
    merged_by_login: Option<String>,
    merged_by_github_user_id: Option<i64>,
    merge_commit_sha: Option<String>,
}

struct ReviewRead {
    id: Uuid,
    raw: Value,
    detail: ReviewDetail,
    gate: Option<MergeGate>,
}

pub(crate) async fn run(api: &Api, args: &IncidentArgs) -> anyhow::Result<Verdict> {
    let sha = git::commit_sha(&args.commit)?;
    let (name, repository_id) =
        resolve_repository(api, &args.repository, RepositoryRead::Connected).await?;
    let review = match crate::latest(api, repository_id, &sha, |item| {
        item.audit_mode.is_none() && item.head_commit_sha.as_deref() == Some(sha.as_str())
    })
    .await?
    {
        Some(id) => Some(read_review(api, id).await?),
        None => None,
    };
    let (deploy_raw, deploys) = api.commit_deploy_verifications(repository_id, &sha).await?;

    if args.json {
        let document = json!({
            "schema": FORMAT,
            "commit_sha": sha,
            "repository": {
                "id": repository_id,
                "full_name": name,
            },
            "review": review.as_ref().map(|review| {
                json!({
                    "id": review.id,
                    "url": api.review_url(review.id).to_string(),
                    "kind": &review.detail.kind,
                    "status": &review.detail.status,
                    "outcome": outcome::terminal(&review.detail).map(Outcome::as_str),
                    "merge_gate": review.raw.get("merge_gate").cloned().unwrap_or(Value::Null),
                })
            }),
            "review_document": review.as_ref().map(|review| review.raw.clone()),
            "deploy_verifications": deploy_raw,
        });
        let mut stdout = std::io::stdout().lock();
        writeln!(stdout, "{}", serde_json::to_string_pretty(&document)?)?;
    } else {
        let dossier = render(api, &name, repository_id, &sha, review.as_ref(), &deploys);
        write!(std::io::stdout().lock(), "{dossier}")?;
    }
    Ok(Verdict::Done)
}

async fn read_review(api: &Api, id: Uuid) -> anyhow::Result<ReviewRead> {
    let (raw, detail) = api.review(id).await?;
    outcome::same_review(&detail, id)?;
    let gate = match raw.get("merge_gate") {
        Some(value) if !value.is_null() => Some(
            serde_json::from_value(value.clone())
                .context("the review's merge gate is not the recorded shape")?,
        ),
        _ => None,
    };
    Ok(ReviewRead {
        id,
        raw,
        detail,
        gate,
    })
}

fn render(
    api: &Api,
    name: &str,
    repository_id: Uuid,
    sha: &str,
    review: Option<&ReviewRead>,
    deploys: &CommitDeployVerifications,
) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# Incident evidence\n");
    let _ = writeln!(
        out,
        "- Repository: `{}` (`{repository_id}`)",
        terminal_safe(name)
    );
    let _ = writeln!(out, "- Commit: `{sha}`");
    match review {
        Some(review) => {
            let _ = writeln!(
                out,
                "- Review: {} (`{}`, {}, {})",
                api.review_url(review.id),
                review.id,
                terminal_safe(&review.detail.kind),
                terminal_safe(&review.detail.status)
            );
            let _ = writeln!(
                out,
                "- CLI outcome: {}",
                outcome::terminal(&review.detail).map_or("running", Outcome::as_str)
            );
            match &review.gate {
                Some(gate) => {
                    let _ = writeln!(
                        out,
                        "- Merge gate: {} ({})",
                        gate.status.as_deref().unwrap_or("unknown"),
                        gate.decision.as_deref().unwrap_or("no decision")
                    );
                }
                None => {
                    let _ = writeln!(out, "- Merge gate: none captured");
                }
            }
        }
        None => {
            let _ = writeln!(out, "- Review: none recorded at this commit");
        }
    }
    let _ = writeln!(
        out,
        "- Deploys: {}\n",
        if deploys.recorded {
            format!("{} recorded", deploys.deploys.len())
        } else {
            "none recorded".to_owned()
        }
    );

    review_section(&mut out, review);
    gate_section(&mut out, review);
    deploy_section(&mut out, deploys);
    gaps_section(&mut out, review, deploys);
    out
}

fn review_section(out: &mut String, review: Option<&ReviewRead>) {
    let _ = writeln!(out, "## Review\n");
    let Some(review) = review else {
        let _ = writeln!(
            out,
            "No review of this commit is recorded. The deploy record below still says what was checked at runtime.\n"
        );
        return;
    };
    let detail = &review.detail;
    let _ = writeln!(out, "- Status: {}", terminal_safe(&detail.status));
    if let Some(coverage) = detail.environment_coverage {
        let _ = writeln!(out, "- Environment coverage: {}", coverage.label());
    }
    if let Some(items) = &detail.open_items {
        let _ = writeln!(
            out,
            "- Open items: {} open finding(s), {} serious",
            items.open_findings, items.serious_findings
        );
    }
    let _ = writeln!(out);

    let findings = findings(detail);
    if findings.is_empty() {
        let _ = writeln!(out, "No findings were recorded by this review.\n");
    } else {
        let _ = writeln!(out, "### Findings\n");
        for (source, finding) in findings {
            let _ = writeln!(
                out,
                "- **{}** `{}` — {}",
                terminal_safe(&finding.severity),
                terminal_safe(&finding.risk_domain),
                one_line(&terminal_safe(&finding.claim))
            );
            let _ = writeln!(out, "  - Source: {}", terminal_safe(&source));
            let _ = writeln!(
                out,
                "  - Impact: {}",
                one_line(&terminal_safe(&finding.impact))
            );
            let _ = writeln!(
                out,
                "  - Lifecycle: {}",
                terminal_safe(&finding.lifecycle_state)
            );
            let evidence = evidence(finding);
            if !evidence.is_empty() {
                let _ = writeln!(out, "  - Evidence: {}", evidence.join("; "));
            }
            if let Some(remediation) = &finding.remediation {
                let _ = writeln!(
                    out,
                    "  - Remediation: {}",
                    one_line(&terminal_safe(remediation))
                );
            }
        }
        let _ = writeln!(out);
    }
}

fn findings(detail: &ReviewDetail) -> Vec<(String, &Finding)> {
    let mut found: Vec<(String, &Finding)> = Vec::new();
    for assessment in &detail.assessments {
        for finding in &assessment.findings {
            found.push((assessment.environment_display_name.clone(), finding));
        }
    }
    if let Some(code) = detail
        .code_assessment
        .as_ref()
        .and_then(|code| code.recorded())
    {
        for finding in &code.findings {
            found.push(("code-only".to_owned(), finding));
        }
    }
    found.sort_by_key(|(_, finding)| {
        std::cmp::Reverse(Severity::display_rank(&finding.severity).unwrap_or(0))
    });
    found
}

fn evidence(finding: &Finding) -> Vec<String> {
    finding
        .evidence_refs
        .iter()
        .map(|evidence| {
            let mut rendered = String::new();
            if let Some(repository) = &evidence.companion_repository {
                let _ = write!(rendered, "{}:", terminal_safe(repository));
            }
            if let Some(path) = &evidence.repository_path {
                let _ = write!(rendered, "`{}", terminal_safe(path));
                match (evidence.start_line, evidence.end_line) {
                    (Some(start), Some(end)) if end != start => {
                        let _ = write!(rendered, ":{start}-{end}");
                    }
                    (Some(start), _) => {
                        let _ = write!(rendered, ":{start}");
                    }
                    _ => {}
                }
                rendered.push('`');
            }
            if let Some(commit) = &evidence.commit_sha {
                let _ = write!(rendered, " @ `{}`", terminal_safe(commit));
            }
            if !evidence.kind.is_empty() {
                let _ = write!(rendered, " ({})", terminal_safe(&evidence.kind));
            }
            rendered
        })
        .collect()
}

fn gate_section(out: &mut String, review: Option<&ReviewRead>) {
    let _ = writeln!(out, "## Merge gate\n");
    let Some(gate) = review.and_then(|review| review.gate.as_ref()) else {
        let _ = writeln!(
            out,
            "No merge gate decision is captured for this review. The absence does not establish that a merge was permitted.\n"
        );
        return;
    };
    for (label, value) in [
        ("Status", gate.status.as_deref()),
        ("Decision", gate.decision.as_deref()),
        ("Reason code", gate.reason_code.as_deref()),
        ("Blocking severity", gate.blocking_severity.as_deref()),
        ("Severity applied", gate.severity_applied.as_deref()),
        ("Policy version", gate.policy_version.as_deref()),
        ("Decided at", gate.decided_at.as_deref()),
    ] {
        if let Some(value) = value {
            let _ = writeln!(out, "- {label}: {}", terminal_safe(value));
        }
    }
    if let (Some(findings), Some(assessments)) = (gate.finding_count, gate.assessment_count) {
        let _ = writeln!(
            out,
            "- Counted: {findings} blocking finding(s) across {assessments} assessment(s)"
        );
    }
    if let Some(at) = &gate.bypassed_at {
        let _ = write!(out, "- Bypass: recorded at {}", terminal_safe(at));
        if let Some(number) = gate.merged_pull_request_number {
            let _ = write!(out, ", merged as pull request #{number}");
        }
        if let Some(login) = &gate.merged_by_login {
            let _ = write!(out, " by {}", terminal_safe(login));
        }
        if let Some(user) = gate.merged_by_github_user_id {
            let _ = write!(out, " (GitHub user {user})");
        }
        if let Some(commit) = &gate.merge_commit_sha {
            let _ = write!(out, "; merge commit `{}`", terminal_safe(commit));
        }
        let _ = writeln!(out);
    }
    let _ = writeln!(out);
}

fn deploy_section(out: &mut String, deploys: &CommitDeployVerifications) {
    let _ = writeln!(out, "## Deploys\n");
    if !deploys.recorded {
        let _ = writeln!(
            out,
            "No deploy of this commit is recorded in the organization's environments. That does not establish that it was never deployed.\n"
        );
        return;
    }
    for deploy in &deploys.deploys {
        render_deploy(out, deploy);
    }
}

fn render_deploy(out: &mut String, deploy: &CommitDeploy) {
    let environment = deploy
        .github_environment
        .as_deref()
        .map_or_else(|| deploy.environment_id.to_string(), str::to_owned);
    let task = deploy.deployment_task.as_deref().unwrap_or("deploy");
    let _ = writeln!(
        out,
        "### {} / {}\n",
        terminal_safe(&environment),
        terminal_safe(task)
    );
    let _ = writeln!(
        out,
        "- State: {}; regressed: {}",
        terminal_safe(&deploy.state),
        if deploy.regressed { "yes" } else { "no" }
    );
    if deploy.verification_ended {
        let _ = writeln!(out, "- Verification ended: yes");
    }
    if let Some(url) = &deploy.deploy_url {
        let _ = writeln!(out, "- Deploy: {}", terminal_safe(url));
    }
    for checkpoint in &deploy.checkpoints {
        let _ = write!(
            out,
            "- {}: {} (due {})",
            terminal_safe(&checkpoint.checkpoint),
            checkpoint
                .result
                .as_deref()
                .map_or_else(|| "not recorded".to_owned(), terminal_safe),
            terminal_safe(&checkpoint.due_at)
        );
        if let Some(gaps) = &checkpoint.gaps
            && !gaps.is_empty()
        {
            let _ = write!(
                out,
                "; gaps: {}",
                gaps.iter()
                    .map(|gap| terminal_safe(gap))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        let _ = writeln!(out);
    }
    if !deploy.gaps.is_empty() {
        let _ = writeln!(
            out,
            "- Deploy gaps: {}",
            deploy
                .gaps
                .iter()
                .map(|gap| terminal_safe(gap))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    if let Some(rollback) = &deploy.rollback {
        if let Some(restores) = &rollback.restores {
            let _ = writeln!(out, "- Rollback restores: {}", rollback_target(restores));
        }
        if !rollback.rolls_back.is_empty() {
            let _ = writeln!(
                out,
                "- Rollback rolls back: {}",
                rollback
                    .rolls_back
                    .iter()
                    .map(rollback_target)
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
    }
    if deploy.rolled_back {
        let _ = writeln!(out, "- Rolled back: yes");
    }
    if let Some(by) = &deploy.rolled_back_by {
        let _ = writeln!(out, "- Rolled back by: {}", rollback_target(by));
    }
    let _ = writeln!(out);
}

fn rollback_target(deploy: &crate::model::RollbackDeploy) -> String {
    let commit = deploy.commit_sha.as_deref().map_or_else(
        || "unknown commit".to_owned(),
        |sha| format!("`{}`", terminal_safe(sha)),
    );
    match &deploy.deploy_url {
        Some(url) => format!("{commit} ({})", terminal_safe(url)),
        None => commit,
    }
}

fn gaps_section(
    out: &mut String,
    review: Option<&ReviewRead>,
    deploys: &CommitDeployVerifications,
) {
    let mut gaps: Vec<String> = Vec::new();
    if let Some(review) = review {
        let detail = &review.detail;
        if detail.status != "COMPLETED" {
            gaps.push(format!(
                "The review's status is {}.",
                terminal_safe(&detail.status)
            ));
        }
        if outcome::terminal(detail).is_none() {
            gaps.push("The review has not finished, so it has no complete result.".to_owned());
        }
        for assessment in &detail.assessments {
            assessment_gaps(&mut gaps, assessment);
        }
        if let Some(code) = detail
            .code_assessment
            .as_ref()
            .and_then(|code| code.recorded())
        {
            if code.status != crate::model::CodeAssessmentStatus::Completed {
                gaps.push(format!(
                    "The code-only assessment is {}.",
                    code.status.as_str()
                ));
            }
            for reason in code.reason_codes.iter().flatten() {
                gaps.push(format!("Code-only reason: {}.", terminal_safe(reason)));
            }
            if let Some(kind) = &code.incompleteness_kind {
                gaps.push(format!(
                    "Code-only incompleteness: {}.",
                    terminal_safe(kind)
                ));
            }
        }
    } else {
        gaps.push(
            "No review of this commit is recorded, so its code risk was never assessed by Proofline."
                .to_owned(),
        );
    }
    if !deploys.recorded {
        gaps.push(
            "No deploy of this commit is recorded, so runtime checks cannot be established from this record."
                .to_owned(),
        );
    }
    for deploy in &deploys.deploys {
        for checkpoint in &deploy.checkpoints {
            if checkpoint.result.is_none() {
                gaps.push(format!(
                    "The {} check of environment {} has no recorded result.",
                    terminal_safe(&checkpoint.checkpoint),
                    terminal_safe(
                        deploy
                            .github_environment
                            .as_deref()
                            .unwrap_or("with no GitHub environment")
                    )
                ));
            }
        }
    }

    let _ = writeln!(out, "## Not established\n");
    if gaps.is_empty() {
        let _ = writeln!(out, "Every recorded result above is complete.\n");
    } else {
        for gap in gaps {
            let _ = writeln!(out, "- {gap}");
        }
        let _ = writeln!(out);
    }
}

fn assessment_gaps(gaps: &mut Vec<String>, assessment: &Assessment) {
    let name = terminal_safe(&assessment.environment_display_name);
    if assessment.status != "COMPLETED" {
        gaps.push(format!(
            "Assessment {name} is {}.",
            terminal_safe(&assessment.status)
        ));
    }
    if let Some(values) = outcome::gap(assessment)
        && !values.is_empty()
    {
        gaps.push(format!(
            "Assessment {name} is not clean: {}.",
            values
                .iter()
                .map(|value| terminal_safe(value))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if !assessment.checks.receipt_recorded {
        gaps.push(format!(
            "Assessment {name} recorded no check receipt, so its checks cannot be established."
        ));
    }
    for family in &assessment.checks.families {
        if !matches!(
            family.outcome.as_str(),
            "READY" | "BLOCKED" | "NOT_APPLICABLE"
        ) {
            gaps.push(format!(
                "Check {} of assessment {name} is {}.",
                terminal_safe(&family.name),
                terminal_safe(&family.outcome)
            ));
        }
    }
}
